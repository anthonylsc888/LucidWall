use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use shared_types::{FirewallRule, RuleAction, RuleScope, TransportProtocol};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Serialization error: {0}")]
    InvalidValue(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// Stockage persistant des règles en SQLite (mode WAL).
/// Utilisé uniquement sur le Slow-Path et au démarrage pour charger le snapshot RAM.
pub struct RulesStore {
    conn: Mutex<Connection>,
}

impl RulesStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init()?;
        Ok(store)
    }

    fn init(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("rules store mutex poisoned");
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS rules (
                id                TEXT PRIMARY KEY,
                scope             TEXT NOT NULL CHECK (scope IN ('exact', 'origin')),
                action            TEXT NOT NULL CHECK (action IN ('allow', 'deny')),
                sha256            TEXT NOT NULL,
                signer_thumbprint TEXT,
                target            TEXT NOT NULL,
                port              INTEGER,
                protocol          TEXT NOT NULL CHECK (protocol IN ('TCP', 'UDP', 'ICMP', 'ANY')),
                created_at        TEXT NOT NULL,
                expires_at        TEXT,
                note              TEXT
            );

            CREATE TABLE IF NOT EXISTS seen_binaries (
                sha256     TEXT PRIMARY KEY,
                first_seen TEXT NOT NULL,
                last_seen  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_rules_sha256 ON rules(sha256);
            CREATE INDEX IF NOT EXISTS idx_rules_expires_at ON rules(expires_at);

            -- Nettoyage automatique des éventuels doublons existants (garde la règle la plus récente).
            DELETE FROM rules
            WHERE rowid NOT IN (
                SELECT MAX(rowid)
                FROM rules
                GROUP BY sha256, scope, LOWER(target), COALESCE(port, 0), protocol
            );
            ",
        )?;
        Ok(())
    }

    pub fn get_persisted_mode(&self) -> Result<Option<shared_types::FirewallMode>, StoreError> {
        let conn = self.conn.lock().expect("rules store mutex poisoned");
        let mut stmt = conn.prepare("SELECT value FROM settings WHERE key = 'firewall_mode'")?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            let val: String = row.get(0)?;
            let mode = match val.as_str() {
                "audit" => shared_types::FirewallMode::Audit,
                "interactive" => shared_types::FirewallMode::Interactive,
                "bypass" => shared_types::FirewallMode::Bypass,
                _ => return Ok(None),
            };
            Ok(Some(mode))
        } else {
            Ok(None)
        }
    }

    pub fn set_persisted_mode(&self, mode: shared_types::FirewallMode) -> Result<(), StoreError> {
        let val = match mode {
            shared_types::FirewallMode::Audit => "audit",
            shared_types::FirewallMode::Interactive => "interactive",
            shared_types::FirewallMode::Bypass => "bypass",
        };
        let conn = self.conn.lock().expect("rules store mutex poisoned");
        conn.execute(
            "
            INSERT INTO settings (key, value) VALUES ('firewall_mode', ?1)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            ",
            params![val],
        )?;
        Ok(())
    }

    /// Enregistre un hash SHA-256 observé et retourne `true` s'il est vu pour la première fois.
    pub fn mark_binary_seen(&self, sha256: &str, now: DateTime<Utc>) -> Result<bool, StoreError> {
        if sha256.is_empty() || sha256 == "unknown" {
            return Ok(false);
        }
        let conn = self.conn.lock().expect("rules store mutex poisoned");
        let now_str = now.to_rfc3339();
        let inserted = conn.execute(
            "
            INSERT OR IGNORE INTO seen_binaries (sha256, first_seen, last_seen)
            VALUES (?1, ?2, ?2)
            ",
            params![sha256, now_str],
        )?;
        if inserted == 0 {
            conn.execute(
                "UPDATE seen_binaries SET last_seen = ?2 WHERE sha256 = ?1",
                params![sha256, now_str],
            )?;
            Ok(false)
        } else {
            Ok(true)
        }
    }

    pub fn upsert_rule(&self, rule: &FirewallRule) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("rules store mutex poisoned");
        // Évite les règles en doublon sur la même clé logique (sha256, scope, target, port, proto).
        conn.execute(
            "
            DELETE FROM rules
            WHERE id != ?1
              AND sha256 = ?2
              AND scope = ?3
              AND LOWER(target) = LOWER(?4)
              AND COALESCE(port, 0) = COALESCE(?5, 0)
              AND protocol = ?6
            ",
            params![
                rule.id.to_string(),
                rule.sha256,
                scope_to_str(rule.scope),
                rule.target,
                rule.port.map(|p| p as i64),
                proto_to_str(rule.protocol),
            ],
        )?;
        // Si l'utilisateur clique "Toute l'app" (Origin Allow), supprime les anciens Deny
        // pour ce même binaire afin que la nouvelle décision l'emporte vraiment.
        if rule.scope == RuleScope::Origin && rule.action == RuleAction::Allow {
            conn.execute(
                "DELETE FROM rules WHERE id != ?1 AND sha256 = ?2 AND action = 'deny'",
                params![rule.id.to_string(), rule.sha256],
            )?;
        }
        conn.execute(
            "
            INSERT INTO rules (
                id, scope, action, sha256, signer_thumbprint,
                target, port, protocol, created_at, expires_at, note
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(id) DO UPDATE SET
                scope = excluded.scope,
                action = excluded.action,
                sha256 = excluded.sha256,
                signer_thumbprint = excluded.signer_thumbprint,
                target = excluded.target,
                port = excluded.port,
                protocol = excluded.protocol,
                expires_at = excluded.expires_at,
                note = excluded.note
            ",
            params![
                rule.id.to_string(),
                scope_to_str(rule.scope),
                action_to_str(rule.action),
                rule.sha256,
                rule.signer_thumbprint,
                rule.target,
                rule.port.map(|p| p as i64),
                proto_to_str(rule.protocol),
                rule.created_at.to_rfc3339(),
                rule.expires_at.map(|d| d.to_rfc3339()),
                rule.note,
            ],
        )?;
        Ok(())
    }

    pub fn delete_rule(&self, rule_id: Uuid) -> Result<bool, StoreError> {
        let conn = self.conn.lock().expect("rules store mutex poisoned");
        let changed = conn.execute("DELETE FROM rules WHERE id = ?1", params![rule_id.to_string()])?;
        Ok(changed > 0)
    }

    pub fn load_active_rules(&self, now: DateTime<Utc>) -> Result<Vec<FirewallRule>, StoreError> {
        let conn = self.conn.lock().expect("rules store mutex poisoned");
        let mut stmt = conn.prepare(
            "
            SELECT id, scope, action, sha256, signer_thumbprint,
                   target, port, protocol, created_at, expires_at, note
            FROM rules
            ORDER BY created_at DESC
            ",
        )?;

        let mut rules = Vec::new();
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<String>>(10)?,
            ))
        })?;

        for row in rows {
            let (id_s, scope_s, action_s, sha256, signer, target, port, proto_s, created_s, expires_s, note) = row?;
            let id = Uuid::parse_str(&id_s).map_err(|e| StoreError::InvalidValue(e.to_string()))?;
            let scope = str_to_scope(&scope_s)?;
            let action = str_to_action(&action_s)?;
            let protocol = str_to_proto(&proto_s)?;
            let created_at = DateTime::parse_from_rfc3339(&created_s)
                .map_err(|e| StoreError::InvalidValue(e.to_string()))?
                .with_timezone(&Utc);
            let expires_at = match expires_s {
                Some(s) => Some(
                    DateTime::parse_from_rfc3339(&s)
                        .map_err(|e| StoreError::InvalidValue(e.to_string()))?
                        .with_timezone(&Utc),
                ),
                None => None,
            };

            let rule = FirewallRule {
                id,
                scope,
                action,
                sha256,
                signer_thumbprint: signer,
                target,
                port: port.map(|p| p as u16),
                protocol,
                created_at,
                expires_at,
                note,
            };

            if !rule.is_expired(now) {
                rules.push(rule);
            }
        }

        Ok(rules)
    }
}

fn scope_to_str(scope: RuleScope) -> &'static str {
    match scope {
        RuleScope::Exact => "exact",
        RuleScope::Origin => "origin",
    }
}

fn str_to_scope(s: &str) -> Result<RuleScope, StoreError> {
    match s {
        "exact" => Ok(RuleScope::Exact),
        "origin" => Ok(RuleScope::Origin),
        other => Err(StoreError::InvalidValue(format!("Invalid scope: {other}"))),
    }
}

fn action_to_str(action: RuleAction) -> &'static str {
    match action {
        RuleAction::Allow => "allow",
        RuleAction::Deny => "deny",
    }
}

fn str_to_action(s: &str) -> Result<RuleAction, StoreError> {
    match s {
        "allow" => Ok(RuleAction::Allow),
        "deny" => Ok(RuleAction::Deny),
        other => Err(StoreError::InvalidValue(format!("Invalid action: {other}"))),
    }
}

fn proto_to_str(proto: TransportProtocol) -> &'static str {
    match proto {
        TransportProtocol::Tcp => "TCP",
        TransportProtocol::Udp => "UDP",
        TransportProtocol::Icmp => "ICMP",
        TransportProtocol::Any => "ANY",
    }
}

fn str_to_proto(s: &str) -> Result<TransportProtocol, StoreError> {
    match s {
        "TCP" => Ok(TransportProtocol::Tcp),
        "UDP" => Ok(TransportProtocol::Udp),
        "ICMP" => Ok(TransportProtocol::Icmp),
        "ANY" => Ok(TransportProtocol::Any),
        other => Err(StoreError::InvalidValue(format!("Invalid protocol: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn sqlite_store_round_trip_and_expiry_filter() {
        let store = RulesStore::open_in_memory().unwrap();
        let now = Utc::now();

        let active = FirewallRule {
            id: Uuid::new_v4(),
            scope: RuleScope::Exact,
            action: RuleAction::Allow,
            sha256: "abc123".into(),
            signer_thumbprint: Some("thumb".into()),
            target: "api.example.com".into(),
            port: Some(443),
            protocol: TransportProtocol::Tcp,
            created_at: now,
            expires_at: Some(now + Duration::hours(1)),
            note: Some("test rule".into()),
        };
        let expired = FirewallRule {
            id: Uuid::new_v4(),
            target: "expired.example.com".into(),
            expires_at: Some(now - Duration::seconds(5)),
            ..active.clone()
        };

        store.upsert_rule(&active).unwrap();
        store.upsert_rule(&expired).unwrap();

        let loaded = store.load_active_rules(now).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, active.id);

        assert!(store.delete_rule(active.id).unwrap());
        assert!(store.load_active_rules(now).unwrap().is_empty());

        assert!(store.mark_binary_seen("deadbeef", now).unwrap());
        assert!(!store.mark_binary_seen("deadbeef", now).unwrap());

        assert_eq!(store.get_persisted_mode().unwrap(), None);
        store
            .set_persisted_mode(shared_types::FirewallMode::Interactive)
            .unwrap();
        assert_eq!(
            store.get_persisted_mode().unwrap(),
            Some(shared_types::FirewallMode::Interactive)
        );
    }
}
