use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use shared_types::{FlowEvent, RiskAssessment, SignatureStatus, TransportProtocol};
use tracing::{debug, info};
use uuid::Uuid;

use crate::dns_cache::DnsCache;
use crate::fast_path::LookupRequest;
use crate::identity::{is_lucidwall_binary, IdentityResolver};
use crate::ipc::DaemonState;

#[derive(Debug, Clone)]
pub struct TcpFlowSample {
    pub pid: u32,
    pub remote_ip: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    pid: u32,
    remote_ip: String,
    remote_port: u16,
}

/// Évalue un score de risque initial (0–100) selon des signaux simples et explicables.
pub fn assess_risk(
    image_path: &str,
    signature: &SignatureStatus,
    port: u16,
    is_protected_system_path: bool,
    is_first_seen: bool,
) -> RiskAssessment {
    // Allowlist OS stricte & auto-exclusion LucidWall : pas de faux positifs.
    if is_lucidwall_binary(image_path) {
        return RiskAssessment {
            score: 0,
            reasons: vec!["Processus interne LucidWall".to_string()],
        };
    }
    if is_protected_system_path && matches!(signature, SignatureStatus::Verified { .. }) {
        return RiskAssessment {
            score: 0,
            reasons: vec!["Binaire système Windows vérifié".to_string()],
        };
    }

    let mut score: u8 = 0;
    let mut reasons = Vec::new();

    if is_first_seen && !is_protected_system_path {
        score = score.saturating_add(20);
        reasons.push("Binaire first-seen".to_string());
    }

    match signature {
        SignatureStatus::Unsigned => {
            score = score.saturating_add(35);
            reasons.push("Binaire non signé".to_string());
        }
        SignatureStatus::Invalid { reason } => {
            score = score.saturating_add(55);
            reasons.push(format!("Signature invalide ({reason})"));
        }
        SignatureStatus::Verified { .. } | SignatureStatus::Unknown => {}
    }

    let lower = image_path.replace('/', "\\").to_ascii_lowercase();
    if lower.contains("\\temp\\") || lower.contains("\\appdata\\local\\temp\\") {
        score = score.saturating_add(30);
        reasons.push("Exécution depuis Temp".to_string());
    } else if lower.contains("\\downloads\\") {
        score = score.saturating_add(20);
        reasons.push("Exécution depuis Downloads".to_string());
    }

    if !is_protected_system_path && !matches!(port, 53 | 80 | 123 | 443 | 8080 | 8443) {
        score = score.saturating_add(15);
        reasons.push(format!("Port inhabituel ({port})"));
    }

    if reasons.is_empty() {
        reasons.push("Aucun signal atypique".to_string());
    }

    RiskAssessment {
        score: score.min(100),
        reasons,
    }
}

/// Boucle d'observation passive TCP (lecture seule via GetExtendedTcpTable, zéro risque BSOD).
pub async fn run_tcp_observer(state: Arc<DaemonState>, poll_interval: Duration) {
    let resolver = IdentityResolver::new();
    let dns_cache = Arc::new(DnsCache::new());
    let mut seen: HashMap<DedupKey, Instant> = HashMap::new();
    let dedup_window = Duration::from_secs(10);

    info!(
        interval_ms = poll_interval.as_millis() as u64,
        "Observateur TCP passif démarré (mode lecture seule)"
    );

    loop {
        let samples = snapshot_outbound_tcp_v4();
        let now = Instant::now();
        seen.retain(|_, last| now.duration_since(*last) < dedup_window);

        for sample in samples {
            let key = DedupKey {
                pid: sample.pid,
                remote_ip: sample.remote_ip.clone(),
                remote_port: sample.remote_port,
            };
            if seen.contains_key(&key) {
                continue;
            }
            seen.insert(key, now);

            let (image_path, sha256, signature, is_protected) = match resolver.resolve_pid(sample.pid) {
                Ok(id) => (
                    id.image_path,
                    id.sha256,
                    id.signature,
                    id.is_protected_system_path,
                ),
                Err(_) => (
                    format!("<pid:{}>", sample.pid),
                    "unknown".to_string(),
                    SignatureStatus::Unknown,
                    false,
                ),
            };

            let process_name = Path::new(&image_path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| image_path.clone());

            let is_os_or_self = is_lucidwall_binary(&image_path)
                || (is_protected && matches!(signature, SignatureStatus::Verified { .. }));

            let decision = state.engine.evaluate(&LookupRequest {
                pid: sample.pid,
                sha256: &sha256,
                target: &sample.remote_ip,
                port: sample.remote_port,
                protocol: TransportProtocol::Tcp,
                is_strict_os_binary: is_os_or_self,
            });

            let now_utc = Utc::now();
            let is_first_seen = state
                .store
                .mark_binary_seen(&sha256, now_utc)
                .unwrap_or(false);
            let risk = assess_risk(
                &image_path,
                &signature,
                sample.remote_port,
                is_protected,
                is_first_seen,
            );
            if risk.score >= 50 {
                debug!(
                    pid = sample.pid,
                    process = %process_name,
                    target = %sample.remote_ip,
                    port = sample.remote_port,
                    risk = risk.score,
                    "Flux atypique observé"
                );
            }

            let domain =
                dns_cache.lookup_or_resolve_async(sample.remote_ip.clone(), Arc::clone(&state));

            state.record_flow(FlowEvent {
                id: Uuid::new_v4(),
                timestamp: now_utc,
                last_seen: now_utc,
                burst_count: 1,
                pid: sample.pid,
                process_name,
                image_path,
                sha256,
                signature,
                destination_ip: sample.remote_ip,
                domain,
                port: sample.remote_port,
                protocol: TransportProtocol::Tcp,
                decision,
                risk,
            });
        }

        tokio::time::sleep(poll_interval).await;
    }
}

#[cfg(windows)]
fn snapshot_outbound_tcp_v4() -> Vec<TcpFlowSample> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 0;
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }

    let mut buf = vec![0u8; size as usize + 1024];
    let mut actual_size = buf.len() as u32;
    let ret = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut actual_size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        for i in 0..count {
            let row: &MIB_TCPROW_OWNER_PID = &*rows_ptr.add(i);
            if row.dwState != MIB_TCP_STATE_ESTAB as u32 {
                continue;
            }
            let ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            let remote_port = u16::from_be(row.dwRemotePort as u16);
            out.push(TcpFlowSample {
                pid: row.dwOwningPid,
                remote_ip: ip.to_string(),
                remote_port,
            });
        }
    }
    out
}

#[cfg(not(windows))]
fn snapshot_outbound_tcp_v4() -> Vec<TcpFlowSample> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_scoring_flags_unsigned_temp_binary() {
        let risk = assess_risk(
            r"C:\Users\Anthony\AppData\Local\Temp\dropper.exe",
            &SignatureStatus::Unsigned,
            4444,
            false,
            true,
        );
        assert!(risk.score >= 70);
        assert!(risk.reasons.iter().any(|r| r.contains("first-seen")));
    }

    #[test]
    fn risk_scoring_is_low_for_verified_system_https() {
        let risk = assess_risk(
            r"C:\Windows\System32\svchost.exe",
            &SignatureStatus::Verified {
                publisher: "Microsoft".into(),
                thumbprint: "".into(),
            },
            443,
            true,
            false,
        );
        assert_eq!(risk.score, 0);
    }
}
