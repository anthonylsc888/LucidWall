use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Mode global de fonctionnement du pare-feu (pilotable via Kill-Switch).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Observe, journalise et calcule les scores sans bloquer aucun flux.
    Audit,
    /// Applique les règles strictes et envoie les cache-miss à l'UI.
    Interactive,
    /// Désactive immédiatement tout blocage (secours / recovery).
    Bypass,
}

/// Portée d'une règle de filtrage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    /// Règle exacte : (sha256, destination, port, proto).
    Exact,
    /// Règle origine : (sha256, *).
    Origin,
}

/// Action appliquée lorsqu'une règle correspond.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
}

/// Protocole de transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

/// Schéma canonique d'une règle LucidWall (JSON / SQLite).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: Uuid,
    pub scope: RuleScope,
    pub action: RuleAction,
    pub sha256: String,
    pub signer_thumbprint: Option<String>,
    /// Domaine, IP ou "*" pour une règle Origin.
    pub target: String,
    pub port: Option<u16>,
    pub protocol: TransportProtocol,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub note: Option<String>,
}

impl FirewallRule {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.map_or(false, |exp| now >= exp)
    }

    pub fn is_origin(&self) -> bool {
        self.scope == RuleScope::Origin || self.target == "*"
    }
}

/// Clé de recherche O(1) utilisée sur le Fast-Path en RAM.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FastPathKey {
    pub sha256: String,
    pub target: String,
    pub port: u16,
    pub protocol: TransportProtocol,
}

impl FastPathKey {
    pub fn origin_wildcard(sha256: impl Into<String>) -> Self {
        Self {
            sha256: sha256.into(),
            target: "*".to_string(),
            port: 0,
            protocol: TransportProtocol::Any,
        }
    }
}

/// Origine déterministe de la décision rendue par le Fast-Path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionSource {
    /// 1. Deny explicite (sha256, destination)
    ExplicitDeny,
    /// 2. Allow explicite (sha256, destination)
    ExplicitAllow,
    /// 3. Allow origine (sha256, *)
    OriginAllow,
    /// 4. Allow OS strict (binaire critique vérifié + chemin système protégé)
    StrictOsAllow,
    /// Exclusion anti-boucle (daemon / loopback local)
    LoopbackSelfExclude,
    /// Mode Audit ou Bypass actif (fail-open explicite)
    FailOpenMode,
    /// Aucune règle : Slow-Path / Prompt UI ou Fail-Closed
    CacheMissPrompt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionResult {
    pub action: RuleAction,
    pub source: DecisionSource,
    pub rule_id: Option<Uuid>,
    pub decision_time_ns: u64,
}

/// État de signature numérique Windows (WinVerifyTrust).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Verified {
        publisher: String,
        thumbprint: String,
    },
    Unsigned,
    Invalid {
        reason: String,
    },
    Unknown,
}

/// Évaluation comportementale (socle pour l'Étape 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub score: u8,
    pub reasons: Vec<String>,
}

/// Événement réseau observé ou intercepté.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowEvent {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub burst_count: u32,
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub sha256: String,
    pub signature: SignatureStatus,
    pub destination_ip: String,
    pub domain: Option<String>,
    pub port: u16,
    pub protocol: TransportProtocol,
    pub decision: DecisionResult,
    pub risk: RiskAssessment,
}

/// Messages IPC envoyés via le Named Pipe sécurisé \\.\pipe\lucidwall-ipc.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    SetMode {
        mode: FirewallMode,
        reason: String,
    },
    UpsertRule {
        rule: FirewallRule,
    },
    DeleteRule {
        rule_id: Uuid,
    },
    GetStatus,
    ListRules,
    ListFlows {
        limit: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Ack {
        ok: bool,
        message: String,
    },
    Status {
        mode: FirewallMode,
        rules_count: usize,
        cache_hit_rate: f64,
        fast_path_p95_us: f64,
        degraded: bool,
    },
    Rules {
        rules: Vec<FirewallRule>,
    },
    Flows {
        flows: Vec<FlowEvent>,
    },
    Error {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn rule_expiry_works() {
        let now = Utc::now();
        let expired_rule = FirewallRule {
            id: Uuid::new_v4(),
            scope: RuleScope::Exact,
            action: RuleAction::Allow,
            sha256: "abc".into(),
            signer_thumbprint: None,
            target: "example.com".into(),
            port: Some(443),
            protocol: TransportProtocol::Tcp,
            created_at: now - Duration::minutes(10),
            expires_at: Some(now - Duration::seconds(1)),
            note: None,
        };
        assert!(expired_rule.is_expired(now));
    }
}
