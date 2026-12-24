use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::ipc::DaemonState;

const DNS_TTL: Duration = Duration::from_secs(600);

struct CacheEntry {
    domain: Option<String>,
    expires_at: Instant,
}

/// Cache DNS en RAM (IP <-> domaine) utilisé uniquement sur le Slow-Path.
/// Les résolutions reverse DNS s'exécutent dans `spawn_blocking` pour ne jamais
/// ralentir l'observateur ni le Fast-Path.
pub struct DnsCache {
    entries: RwLock<HashMap<String, CacheEntry>>,
    in_flight: Mutex<HashSet<String>>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            in_flight: Mutex::new(HashSet::new()),
        }
    }

    pub fn get(&self, ip: &str) -> Option<Option<String>> {
        let now = Instant::now();
        let guard = self.entries.read().expect("dns cache poisoned");
        guard
            .get(ip)
            .filter(|e| now < e.expires_at)
            .map(|e| e.domain.clone())
    }

    pub fn insert(&self, ip: String, domain: Option<String>, ttl: Duration) {
        self.entries.write().expect("dns cache poisoned").insert(
            ip,
            CacheEntry {
                domain,
                expires_at: Instant::now() + ttl,
            },
        );
    }

    /// Retourne le domaine si déjà en cache ; sinon lance une résolution async en tâche de fond.
    pub fn lookup_or_resolve_async(
        self: &Arc<Self>,
        ip: String,
        state: Arc<DaemonState>,
    ) -> Option<String> {
        if let Some(cached) = self.get(&ip) {
            return cached;
        }

        let mut pending = self.in_flight.lock().expect("dns in_flight poisoned");
        if !pending.insert(ip.clone()) {
            return None;
        }
        drop(pending);

        let cache = Arc::clone(self);
        tokio::spawn(async move {
            let ip_lookup = ip.clone();
            let resolved = tokio::task::spawn_blocking(move || reverse_dns_lookup(&ip_lookup))
                .await
                .ok()
                .flatten();

            if let Some(ref domain) = resolved {
                state.update_flow_domain(&ip, domain);
            }
            cache.insert(ip.clone(), resolved, DNS_TTL);
            cache.in_flight.lock().expect("dns in_flight poisoned").remove(&ip);
        });

        None
    }
}

#[cfg(windows)]
fn reverse_dns_lookup(ip_str: &str) -> Option<String> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Networking::WinSock::{
        getnameinfo, AF_INET, NI_NAMEREQD, SOCKADDR_IN,
    };

    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let mut sin: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sin.sin_family = AF_INET;
    sin.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());

    let mut host = [0u8; 256];
    let ret = unsafe {
        getnameinfo(
            &sin as *const _ as *const _,
            std::mem::size_of::<SOCKADDR_IN>() as i32,
            host.as_mut_ptr(),
            host.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };
    if ret != 0 {
        return None;
    }

    let end = host.iter().position(|&b| b == 0).unwrap_or(host.len());
    let name = std::str::from_utf8(&host[..end]).ok()?.trim().to_string();
    if name.is_empty() || name == ip_str {
        None
    } else {
        Some(name)
    }
}

#[cfg(not(windows))]
fn reverse_dns_lookup(_ip_str: &str) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_cache_stores_and_returns_domain() {
        let cache = DnsCache::new();
        assert_eq!(cache.get("1.1.1.1"), None);
        cache.insert("1.1.1.1".into(), Some("one.one.one.one".into()), DNS_TTL);
        assert_eq!(cache.get("1.1.1.1"), Some(Some("one.one.one.one".into())));
    }
}
