use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Instant;

use chrono::{DateTime, Utc};
use shared_types::{
    DecisionResult, DecisionSource, FastPathKey, FirewallMode, FirewallRule, RuleAction,
    RuleScope, TransportProtocol,
};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct LookupRequest<'a> {
    pub pid: u32,
    pub sha256: &'a str,
    pub target: &'a str,
    pub port: u16,
    pub protocol: TransportProtocol,
    pub is_strict_os_binary: bool,
}

#[derive(Debug, Default)]
struct RuleSnapshot {
    exact_deny: HashMap<FastPathKey, (Uuid, Option<DateTime<Utc>>)>,
    exact_allow: HashMap<FastPathKey, (Uuid, Option<DateTime<Utc>>)>,
    origin_allow: HashMap<String, (Uuid, Option<DateTime<Utc>>)>,
    strict_os_hashes: HashSet<String>,
}

const MAX_LATENCY_SAMPLES: usize = 1000;

/// Moteur Fast-Path strictement en RAM.
/// Garanties :
/// - Zéro appel disque
/// - Zéro appel réseau
/// - Zéro blocage UI
/// - Ordre de priorité déterministe
pub struct FastPathEngine {
    daemon_pid: u32,
    mode: RwLock<FirewallMode>,
    snapshot: RwLock<RuleSnapshot>,
    total_evals: AtomicU64,
    cache_hits: AtomicU64,
    latency_samples_ns: Mutex<VecDeque<u64>>,
}

impl FastPathEngine {
    pub fn new(daemon_pid: u32, initial_mode: FirewallMode) -> Self {
        Self {
            daemon_pid,
            mode: RwLock::new(initial_mode),
            snapshot: RwLock::new(RuleSnapshot::default()),
            total_evals: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            latency_samples_ns: Mutex::new(VecDeque::with_capacity(MAX_LATENCY_SAMPLES)),
        }
    }

    pub fn metrics(&self) -> (f64, f64) {
        let total = self.total_evals.load(Ordering::Relaxed);
        let hits = self.cache_hits.load(Ordering::Relaxed);
        let hit_rate = if total == 0 {
            0.0
        } else {
            (hits as f64 / total as f64) * 100.0
        };

        let samples = self.latency_samples_ns.lock().expect("latency lock poisoned");
        let p95_us = if samples.is_empty() {
            0.0
        } else {
            let mut sorted: Vec<u64> = samples.iter().copied().collect();
            sorted.sort_unstable();
            let idx = ((sorted.len() as f64) * 0.95).ceil() as usize;
            let val = sorted[idx.saturating_sub(1).min(sorted.len() - 1)];
            val as f64 / 1000.0
        };

        (hit_rate, p95_us)
    }

    fn record_metric(&self, source: DecisionSource, elapsed_ns: u64) {
        self.total_evals.fetch_add(1, Ordering::Relaxed);
        if matches!(
            source,
            DecisionSource::ExplicitDeny
                | DecisionSource::ExplicitAllow
                | DecisionSource::OriginAllow
                | DecisionSource::StrictOsAllow
                | DecisionSource::LoopbackSelfExclude
        ) {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        }
        let mut ring = self.latency_samples_ns.lock().expect("latency lock poisoned");
        if ring.len() >= MAX_LATENCY_SAMPLES {
            ring.pop_front();
        }
        ring.push_back(elapsed_ns);
    }

    pub fn mode(&self) -> FirewallMode {
        *self.mode.read().expect("mode lock poisoned")
    }

    pub fn set_mode(&self, next: FirewallMode) {
        let mut guard = self.mode.write().expect("mode lock poisoned");
        *guard = next;
    }

    /// Reconstruit le snapshot en RAM à partir d'une liste de règles.
    pub fn replace_rules(&self, rules: &[FirewallRule], strict_os_hashes: HashSet<String>) {
        let now = Utc::now();
        let mut next = RuleSnapshot {
            strict_os_hashes,
            ..RuleSnapshot::default()
        };

        for rule in rules {
            if rule.is_expired(now) {
                continue;
            }
            match (rule.scope, rule.action) {
                (RuleScope::Exact, RuleAction::Deny) => {
                    let key = FastPathKey {
                        sha256: rule.sha256.clone(),
                        target: rule.target.to_lowercase(),
                        port: rule.port.unwrap_or(0),
                        protocol: rule.protocol,
                    };
                    next.exact_deny.insert(key, (rule.id, rule.expires_at));
                }
                (RuleScope::Exact, RuleAction::Allow) => {
                    let key = FastPathKey {
                        sha256: rule.sha256.clone(),
                        target: rule.target.to_lowercase(),
                        port: rule.port.unwrap_or(0),
                        protocol: rule.protocol,
                    };
                    next.exact_allow.insert(key, (rule.id, rule.expires_at));
                }
                (RuleScope::Origin, RuleAction::Allow) => {
                    next.origin_allow
                        .insert(rule.sha256.clone(), (rule.id, rule.expires_at));
                }
                (RuleScope::Origin, RuleAction::Deny) => {
                    let key = FastPathKey::origin_wildcard(&rule.sha256);
                    next.exact_deny.insert(key, (rule.id, rule.expires_at));
                }
            }
        }

        let mut guard = self.snapshot.write().expect("snapshot lock poisoned");
        *guard = next;
    }

    pub fn rules_count(&self) -> usize {
        let snap = self.snapshot.read().expect("snapshot lock poisoned");
        snap.exact_deny.len() + snap.exact_allow.len() + snap.origin_allow.len()
    }

    /// Évalue une demande de connexion selon l'ordre déterministe LucidWall.
    pub fn evaluate(&self, req: &LookupRequest<'_>) -> DecisionResult {
        let started = Instant::now();
        let make = |action, source, rule_id| {
            let ns = started.elapsed().as_nanos() as u64;
            self.record_metric(source, ns);
            DecisionResult {
                action,
                source,
                rule_id,
                decision_time_ns: ns,
            }
        };

        // Garde-fou anti-boucle : exclusion explicite du daemon et de loopback.
        if req.pid == self.daemon_pid || is_loopback(req.target) {
            return make(RuleAction::Allow, DecisionSource::LoopbackSelfExclude, None);
        }

        // Kill-Switch : en mode Bypass, tout passe immédiatement.
        let current_mode = self.mode();
        if current_mode == FirewallMode::Bypass {
            return make(RuleAction::Allow, DecisionSource::FailOpenMode, None);
        }

        let now = Utc::now();
        let snap = self.snapshot.read().expect("snapshot lock poisoned");
        let exact_key = FastPathKey {
            sha256: req.sha256.to_string(),
            target: req.target.to_lowercase(),
            port: req.port,
            protocol: req.protocol,
        };

        // 1. Deny explicite (sha256, destination)
        if let Some((rule_id, exp)) = snap.exact_deny.get(&exact_key) {
            if exp.map_or(true, |t| now < t) {
                return make(RuleAction::Deny, DecisionSource::ExplicitDeny, Some(*rule_id));
            }
        }

        // 2. Allow explicite (sha256, destination)
        if let Some((rule_id, exp)) = snap.exact_allow.get(&exact_key) {
            if exp.map_or(true, |t| now < t) {
                return make(RuleAction::Allow, DecisionSource::ExplicitAllow, Some(*rule_id));
            }
        }

        // 3. Allow origine (sha256, *)
        if let Some((rule_id, exp)) = snap.origin_allow.get(req.sha256) {
            if exp.map_or(true, |t| now < t) {
                return make(RuleAction::Allow, DecisionSource::OriginAllow, Some(*rule_id));
            }
        }

        // 4. Allow OS strict (binaire critique vérifié + chemin système protégé) ou auto-exclusion LucidWall.
        if req.is_strict_os_binary || snap.strict_os_hashes.contains(req.sha256) {
            return make(RuleAction::Allow, DecisionSource::StrictOsAllow, None);
        }

        // 5. Cache miss : Fail-Open explicite en Audit, Prompt / Fail-Closed en Interactive.
        match current_mode {
            FirewallMode::Audit | FirewallMode::Bypass => {
                make(RuleAction::Allow, DecisionSource::FailOpenMode, None)
            }
            FirewallMode::Interactive => {
                make(RuleAction::Deny, DecisionSource::CacheMissPrompt, None)
            }
        }
    }
}

fn is_loopback(target: &str) -> bool {
    let t = target.trim().to_ascii_lowercase();
    t == "127.0.0.1" || t == "::1" || t == "localhost"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(scope: RuleScope, action: RuleAction, sha: &str, target: &str) -> FirewallRule {
        FirewallRule {
            id: Uuid::new_v4(),
            scope,
            action,
            sha256: sha.into(),
            signer_thumbprint: None,
            target: target.into(),
            port: Some(443),
            protocol: TransportProtocol::Tcp,
            created_at: Utc::now(),
            expires_at: None,
            note: None,
        }
    }

    #[test]
    fn explicit_deny_beats_origin_allow() {
        let engine = FastPathEngine::new(9999, FirewallMode::Interactive);
        let rules = vec![
            rule(RuleScope::Origin, RuleAction::Allow, "hash-app", "*"),
            rule(RuleScope::Exact, RuleAction::Deny, "hash-app", "evil.example"),
        ];
        engine.replace_rules(&rules, HashSet::new());

        let decision = engine.evaluate(&LookupRequest {
            pid: 1234,
            sha256: "hash-app",
            target: "evil.example",
            port: 443,
            protocol: TransportProtocol::Tcp,
            is_strict_os_binary: false,
        });
        assert_eq!(decision.action, RuleAction::Deny);
        assert_eq!(decision.source, DecisionSource::ExplicitDeny);
    }

    #[test]
    fn daemon_and_loopback_are_excluded() {
        let engine = FastPathEngine::new(42, FirewallMode::Interactive);
        let daemon_req = engine.evaluate(&LookupRequest {
            pid: 42,
            sha256: "daemon-hash",
            target: "dns.example",
            port: 53,
            protocol: TransportProtocol::Udp,
            is_strict_os_binary: false,
        });
        assert_eq!(daemon_req.source, DecisionSource::LoopbackSelfExclude);

        let loop_req = engine.evaluate(&LookupRequest {
            pid: 123,
            sha256: "any",
            target: "127.0.0.1",
            port: 8080,
            protocol: TransportProtocol::Tcp,
            is_strict_os_binary: false,
        });
        assert_eq!(loop_req.source, DecisionSource::LoopbackSelfExclude);
    }

    #[test]
    fn audit_mode_fails_open_on_cache_miss() {
        let engine = FastPathEngine::new(1, FirewallMode::Audit);
        let res = engine.evaluate(&LookupRequest {
            pid: 55,
            sha256: "unknown",
            target: "api.example.com",
            port: 443,
            protocol: TransportProtocol::Tcp,
            is_strict_os_binary: false,
        });
        assert_eq!(res.action, RuleAction::Allow);
        assert_eq!(res.source, DecisionSource::FailOpenMode);
    }
}
