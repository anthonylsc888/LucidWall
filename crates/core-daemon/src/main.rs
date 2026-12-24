mod dns_cache;
mod fast_path;
mod identity;
mod integrity;
mod ipc;
mod observer;
mod rules_store;

use std::collections::{HashSet, VecDeque};
use std::env;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use fast_path::FastPathEngine;
use ipc::{run_pipe_server, DaemonState, DEFAULT_PIPE_NAME};
use observer::run_tcp_observer;
use rules_store::RulesStore;
use shared_types::FirewallMode;
use tracing::{info, warn};
use wfp_adapter::{MockWfpAdapter, PacketFilterAdapter, WfpUserModeAdapter};

fn has_flag(flag: &str) -> bool {
    env::args().any(|a| a == flag)
}

fn parse_arg(flag: &str) -> Option<String> {
    let args: Vec<String> = env::args().collect();
    args.iter()
        .position(|a| a == flag)
        .and_then(|pos| args.get(pos + 1).cloned())
}

fn parse_requested_mode() -> Option<FirewallMode> {
    match parse_arg("--mode")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("audit") => Some(FirewallMode::Audit),
        Some("interactive") => Some(FirewallMode::Interactive),
        Some("bypass") => Some(FirewallMode::Bypass),
        None => None,
        Some(other) => {
            warn!(mode = other, "Mode inconnu, repli sécurisé sur Audit");
            Some(FirewallMode::Audit)
        }
    }
}

fn default_db_path() -> PathBuf {
    if let Some(custom) = parse_arg("--db") {
        return PathBuf::from(custom);
    }
    if let Ok(program_data) = env::var("PROGRAMDATA") {
        return PathBuf::from(program_data)
            .join("LucidWall")
            .join("rules.db");
    }
    PathBuf::from("data/rules.db")
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let requested_mode = parse_requested_mode();
    let daemon_pid = std::process::id();
    let db_path = default_db_path();

    // 1. Fail-safe de démarrage : vérifier l'intégrité locale et initier en Audit.
    let mut degraded_integrity = false;
    match integrity::verify_manifest(&db_path) {
        Ok(integrity::IntegrityStatus::Mismatch { expected, actual }) => {
            warn!(
                path = %db_path.display(),
                %expected,
                %actual,
                "Alerte intégrité rules.db : bascule forcée en mode Audit dégradé"
            );
            degraded_integrity = true;
        }
        Ok(integrity::IntegrityStatus::Uninitialized) => {
            info!(path = %db_path.display(), "Aucun manifeste d'intégrité trouvé (initialisation)");
        }
        Ok(integrity::IntegrityStatus::Valid) => {
            info!(path = %db_path.display(), "Intégrité rules.db vérifiée");
        }
        Err(err) => {
            warn!(%err, "Impossible de vérifier le manifeste d'intégrité rules.db");
        }
    }

    let engine = FastPathEngine::new(daemon_pid, FirewallMode::Audit);
    let store = match RulesStore::open(&db_path) {
        Ok(s) => {
            if !degraded_integrity {
                let _ = integrity::write_manifest(&db_path);
            }
            s
        }
        Err(err) => {
            warn!(%err, path = %db_path.display(), "Impossible d'ouvrir SQLite WAL : bascule mémoire (Audit)");
            RulesStore::open_in_memory().expect("in-memory SQLite failed")
        }
    };

    // 2. Charger les règles actives en RAM.
    let initial_rules = store.load_active_rules(Utc::now()).unwrap_or_default();
    engine.replace_rules(&initial_rules, HashSet::new());

    // 3. Démarrer l'adaptateur WFP (Mock par défaut, WFP dynamique si --wfp).
    let use_wfp = has_flag("--wfp");
    let mut adapter: Box<dyn PacketFilterAdapter> = if use_wfp {
        Box::new(WfpUserModeAdapter::new())
    } else {
        Box::new(MockWfpAdapter::new())
    };
    if let Err(err) = adapter.start(FirewallMode::Audit) {
        warn!(%err, "Erreur d'initialisation WFP : repli sécurisé sur MockWfpAdapter en Audit");
        adapter = Box::new(MockWfpAdapter::new());
        let _ = adapter.start(FirewallMode::Audit);
    }

    let state = Arc::new(DaemonState {
        engine,
        store,
        db_path: if degraded_integrity {
            None
        } else {
            Some(db_path.clone())
        },
        adapter: Mutex::new(adapter),
        flows: Mutex::new(VecDeque::new()),
    });

    // 4. Démarrer le serveur IPC Named Pipe, l'observateur TCP et le watchdog TTL.
    let pipe_name = parse_arg("--pipe").unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string());
    let ipc_task = tokio::spawn(run_pipe_server(Arc::clone(&state), pipe_name));
    let observer_task = tokio::spawn(run_tcp_observer(Arc::clone(&state), Duration::from_secs(2)));
    let ttl_state = Arc::clone(&state);
    let ttl_task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            ttl_state.reload_rules_into_fast_path();
        }
    });

    // 5. Tout est prêt : restaure le mode persisté (ou --mode CLI si précisé), sauf alerte intégrité.
    let persisted_mode = state.store.get_persisted_mode().ok().flatten();
    let effective_mode = if degraded_integrity {
        FirewallMode::Audit
    } else {
        requested_mode.or(persisted_mode).unwrap_or(FirewallMode::Audit)
    };
    state.engine.set_mode(effective_mode);
    let _ = state
        .adapter
        .lock()
        .expect("adapter poisoned")
        .set_mode(effective_mode);

    let resolver = identity::IdentityResolver::new();
    let self_id = resolver.resolve_pid(daemon_pid).ok();
    info!(
        daemon_pid,
        mode = ?state.engine.mode(),
        rules_count = state.engine.rules_count(),
        db = %db_path.display(),
        self_sha256 = self_id.as_ref().map(|i| i.sha256.as_str()).unwrap_or("unknown"),
        "LucidWall core-daemon prêt (Ctrl+C pour arrêt propre)"
    );

    let _ = tokio::signal::ctrl_c().await;
    ttl_task.abort();
    observer_task.abort();
    ipc_task.abort();
    let _ = state.adapter.lock().expect("adapter poisoned").teardown();
    info!("LucidWall core-daemon arrêté proprement");
}
