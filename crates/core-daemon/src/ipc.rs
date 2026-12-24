use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use shared_types::{FlowEvent, IpcRequest, IpcResponse};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{error, info, warn};
use wfp_adapter::PacketFilterAdapter;

use crate::fast_path::FastPathEngine;
use crate::integrity;
use crate::rules_store::RulesStore;

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\lucidwall-ipc";
const MAX_FLOW_HISTORY: usize = 500;
const FLOW_MERGE_WINDOW_SECS: i64 = 60;

pub struct DaemonState {
    pub engine: FastPathEngine,
    pub store: RulesStore,
    pub db_path: Option<PathBuf>,
    pub adapter: Mutex<Box<dyn PacketFilterAdapter>>,
    pub flows: Mutex<VecDeque<FlowEvent>>,
}

impl DaemonState {
    /// Insère un flux ou fusionne avec un flux identique récent (pid, IP, port, proto)
    /// pour éviter le spam visuel et incrémenter `burst_count`.
    pub fn record_flow(&self, event: FlowEvent) {
        let mut ring = self.flows.lock().expect("flows ring poisoned");
        if let Some(existing) = ring.iter_mut().find(|f| {
            f.pid == event.pid
                && f.destination_ip == event.destination_ip
                && f.port == event.port
                && f.protocol == event.protocol
                && (event.last_seen - f.last_seen).num_seconds() <= FLOW_MERGE_WINDOW_SECS
        }) {
            existing.last_seen = event.last_seen;
            existing.timestamp = event.timestamp;
            existing.burst_count = existing.burst_count.saturating_add(1);
            existing.decision = event.decision;
            if existing.domain.is_none() && event.domain.is_some() {
                existing.domain = event.domain;
            }
            return;
        }
        ring.push_front(event);
        while ring.len() > MAX_FLOW_HISTORY {
            ring.pop_back();
        }
    }

    pub fn update_flow_domain(&self, ip: &str, domain: &str) {
        let mut ring = self.flows.lock().expect("flows ring poisoned");
        for f in ring.iter_mut() {
            if f.destination_ip == ip && f.domain.is_none() {
                f.domain = Some(domain.to_string());
            }
        }
    }
    pub fn handle_request(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::SetMode { mode, reason } => {
                self.engine.set_mode(mode);
                if let Err(err) = self.store.set_persisted_mode(mode) {
                    warn!(%err, "Erreur sauvegarde du mode dans SQLite");
                } else if let Some(ref path) = self.db_path {
                    let _ = integrity::write_manifest(path);
                }
                if let Err(err) = self.adapter.lock().expect("adapter poisoned").set_mode(mode) {
                    warn!(%err, "Erreur mise à jour mode sur WFP adapter");
                }
                // Lorsque l'on passe en mode Interactive, synchroniser toutes les règles actives dans WFP.
                if mode == shared_types::FirewallMode::Interactive {
                    if let Ok(rules) = self.store.load_active_rules(Utc::now()) {
                        let mut adapter = self.adapter.lock().expect("adapter poisoned");
                        for rule in &rules {
                            if let Err(err) = adapter.apply_rule(rule, None) {
                                warn!(%err, rule_id = %rule.id, "Erreur sync règle WFP");
                            }
                        }
                    }
                }
                info!(?mode, %reason, "Mode pare-feu mis à jour et persisté via IPC");
                self.re_evaluate_stored_flows();
                IpcResponse::Ack {
                    ok: true,
                    message: format!("mode={mode:?}"),
                }
            }
            IpcRequest::UpsertRule { rule } => {
                if let Err(err) = self.store.upsert_rule(&rule) {
                    return IpcResponse::Error {
                        message: format!("SQLite upsert failed: {err}"),
                    };
                }
                if let Some(ref path) = self.db_path {
                    let _ = integrity::write_manifest(path);
                }
                if let Err(err) = self
                    .adapter
                    .lock()
                    .expect("adapter poisoned")
                    .apply_rule(&rule, None)
                {
                    warn!(%err, rule_id = %rule.id, "Erreur apply_rule sur WFP adapter");
                }
                self.reload_rules_into_fast_path();
                IpcResponse::Ack {
                    ok: true,
                    message: format!("rule_id={}", rule.id),
                }
            }
            IpcRequest::DeleteRule { rule_id } => {
                if let Err(err) = self.store.delete_rule(rule_id) {
                    return IpcResponse::Error {
                        message: format!("SQLite delete failed: {err}"),
                    };
                }
                if let Some(ref path) = self.db_path {
                    let _ = integrity::write_manifest(path);
                }
                let _ = self
                    .adapter
                    .lock()
                    .expect("adapter poisoned")
                    .remove_rule(rule_id);
                self.reload_rules_into_fast_path();
                IpcResponse::Ack {
                    ok: true,
                    message: format!("deleted={rule_id}"),
                }
            }
            IpcRequest::GetStatus => {
                let (cache_hit_rate, fast_path_p95_us) = self.engine.metrics();
                IpcResponse::Status {
                    mode: self.engine.mode(),
                    rules_count: self.engine.rules_count(),
                    cache_hit_rate: (cache_hit_rate * 10.0).round() / 10.0,
                    fast_path_p95_us: (fast_path_p95_us * 100.0).round() / 100.0,
                    degraded: false,
                }
            }
            IpcRequest::ListRules => match self.store.load_active_rules(Utc::now()) {
                Ok(rules) => IpcResponse::Rules { rules },
                Err(err) => IpcResponse::Error {
                    message: format!("SQLite list failed: {err}"),
                },
            },
            IpcRequest::ListFlows { limit } => {
                let ring = self.flows.lock().expect("flows ring poisoned");
                let flows = ring.iter().take(limit.min(MAX_FLOW_HISTORY)).cloned().collect();
                IpcResponse::Flows { flows }
            }
        }
    }

    pub fn reload_rules_into_fast_path(&self) {
        match self.store.load_active_rules(Utc::now()) {
            Ok(rules) => {
                self.engine.replace_rules(&rules, HashSet::new());
                self.re_evaluate_stored_flows();
            }
            Err(err) => {
                error!(%err, "Impossible de recharger les règles dans le Fast-Path");
            }
        }
    }

    /// Ré-évalue les flux déjà enregistrés après un changement de règle ou de mode
    /// afin que l'UI ne repasse jamais temporairement d'« Autorisée » à « Bloquée ».
    pub fn re_evaluate_stored_flows(&self) {
        use crate::fast_path::LookupRequest;
        use crate::identity::{is_lucidwall_binary, is_protected_system_path};
        use shared_types::SignatureStatus;

        let mut ring = self.flows.lock().expect("flows ring poisoned");
        for flow in ring.iter_mut() {
            let is_strict_os = is_lucidwall_binary(&flow.image_path)
                || (is_protected_system_path(&flow.image_path)
                    && matches!(flow.signature, SignatureStatus::Verified { .. }));

            flow.decision = self.engine.evaluate(&LookupRequest {
                pid: flow.pid,
                sha256: &flow.sha256,
                target: &flow.destination_ip,
                port: flow.port,
                protocol: flow.protocol,
                is_strict_os_binary: is_strict_os,
            });
        }
    }
}

#[cfg(windows)]
fn build_pipe_security_descriptor() -> Option<*mut core::ffi::c_void> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };

    // DACL stricte : Full Control uniquement pour SYSTEM (SY), Administrators (BA) et le propriétaire (OW).
    let sddl: Vec<u16> = OsStr::new("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && !sd.is_null() {
        Some(sd)
    } else {
        None
    }
}

#[cfg(windows)]
pub async fn run_pipe_server(state: Arc<DaemonState>, pipe_name: String) {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let sd = build_pipe_security_descriptor().map(|p| p as usize);
    if sd.is_some() {
        info!(pipe = %pipe_name, "Serveur IPC Named Pipe sécurisé (DACL SY/BA/OW) en écoute");
    } else {
        warn!(pipe = %pipe_name, "DACL SDDL indisponible, démarrage Named Pipe standard");
    }

    loop {
        let server_res = if let Some(sd_addr) = sd {
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd_addr as *mut core::ffi::c_void,
                bInheritHandle: 0,
            };
            unsafe {
                ServerOptions::new()
                    .first_pipe_instance(false)
                    .create_with_security_attributes_raw(
                        &pipe_name,
                        &mut sa as *mut _ as *mut core::ffi::c_void,
                    )
            }
        } else {
            ServerOptions::new()
                .first_pipe_instance(false)
                .create(&pipe_name)
        };

        let server = match server_res {
            Ok(s) => s,
            Err(err) => {
                error!(%err, "Échec création Named Pipe");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
        };

        if let Err(err) = server.connect().await {
            warn!(%err, "Échec connexion client Named Pipe");
            continue;
        }

        let state_clone = Arc::clone(&state);
        tokio::spawn(async move {
            let mut reader = BufReader::new(server);
            let mut line = String::new();
            while let Ok(n) = reader.read_line(&mut line).await {
                if n == 0 {
                    break;
                }
                let trimmed = line.trim().trim_start_matches('\u{feff}');
                let response = match serde_json::from_str::<IpcRequest>(trimmed) {
                    Ok(req) => state_clone.handle_request(req),
                    Err(err) => IpcResponse::Error {
                        message: format!("JSON invalide: {err}"),
                    },
                };
                if let Ok(mut payload) = serde_json::to_string(&response) {
                    payload.push('\n');
                    if reader.get_mut().write_all(payload.as_bytes()).await.is_err() {
                        break;
                    }
                }
                line.clear();
            }
        });
    }

    #[allow(unreachable_code)]
    if let Some(sd_addr) = sd {
        unsafe {
            LocalFree(sd_addr as *mut core::ffi::c_void);
        }
    }
}

#[cfg(not(windows))]
pub async fn run_pipe_server(_state: Arc<DaemonState>, _pipe_name: String) {
    warn!("Named Pipe IPC disponible uniquement sous Windows");
}
