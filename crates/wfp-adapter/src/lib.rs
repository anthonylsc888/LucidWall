use chrono::{DateTime, Duration, Utc};
use shared_types::{FirewallMode, FirewallRule};
use thiserror::Error;
use tracing::info;
#[cfg(not(windows))]
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("WFP adapter not initialized")]
    NotInitialized,
    #[error("Platform WFP operation failed: {0}")]
    Platform(String),
}

/// Filtre associé à un bail (lease) temporaire en dev :
/// si le daemon s'arrête ou ne renouvelle pas le bail, le filtre expire automatiquement.
#[derive(Debug, Clone)]
pub struct LeasedFilter {
    pub rule_id: Uuid,
    pub filter_id: u64,
    pub lease_expires_at: DateTime<Utc>,
}

/// Interface abstraite entre le moteur cœur et la couche de filtrage réseau.
/// Permet de développer et tester sans toucher au pare-feu réel de la machine.
pub trait PacketFilterAdapter: Send + Sync {
    fn start(&mut self, initial_mode: FirewallMode) -> Result<(), AdapterError>;
    fn set_mode(&mut self, mode: FirewallMode) -> Result<(), AdapterError>;
    fn apply_rule(
        &mut self,
        rule: &FirewallRule,
        lease_ttl: Option<Duration>,
    ) -> Result<(), AdapterError>;
    fn remove_rule(&mut self, rule_id: Uuid) -> Result<(), AdapterError>;
    fn teardown(&mut self) -> Result<(), AdapterError>;
}

/// Adaptateur simulé (par défaut pour le dev local sans risque réseau).
#[derive(Debug, Default)]
pub struct MockWfpAdapter {
    initialized: bool,
    mode: Option<FirewallMode>,
    active_leases: Vec<LeasedFilter>,
}

impl MockWfpAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune_expired_leases(&mut self, now: DateTime<Utc>) -> usize {
        let before = self.active_leases.len();
        self.active_leases.retain(|f| f.lease_expires_at > now);
        before - self.active_leases.len()
    }

    pub fn active_filter_count(&self) -> usize {
        self.active_leases.len()
    }
}

impl PacketFilterAdapter for MockWfpAdapter {
    fn start(&mut self, initial_mode: FirewallMode) -> Result<(), AdapterError> {
        self.initialized = true;
        self.mode = Some(initial_mode);
        info!(
            ?initial_mode,
            "MockWfpAdapter démarré (aucun filtre système installé)"
        );
        Ok(())
    }

    fn set_mode(&mut self, mode: FirewallMode) -> Result<(), AdapterError> {
        if !self.initialized {
            return Err(AdapterError::NotInitialized);
        }
        self.mode = Some(mode);
        info!(?mode, "MockWfpAdapter mode mis à jour");
        Ok(())
    }

    fn apply_rule(
        &mut self,
        rule: &FirewallRule,
        lease_ttl: Option<Duration>,
    ) -> Result<(), AdapterError> {
        if !self.initialized {
            return Err(AdapterError::NotInitialized);
        }
        let lease_expires_at = Utc::now() + lease_ttl.unwrap_or_else(|| Duration::minutes(5));
        self.active_leases.retain(|f| f.rule_id != rule.id);
        self.active_leases.push(LeasedFilter {
            rule_id: rule.id,
            filter_id: 0,
            lease_expires_at,
        });
        Ok(())
    }

    fn remove_rule(&mut self, rule_id: Uuid) -> Result<(), AdapterError> {
        if !self.initialized {
            return Err(AdapterError::NotInitialized);
        }
        self.active_leases.retain(|f| f.rule_id != rule_id);
        Ok(())
    }

    fn teardown(&mut self) -> Result<(), AdapterError> {
        self.active_leases.clear();
        self.initialized = false;
        info!("MockWfpAdapter arrêté proprement");
        Ok(())
    }
}

#[cfg(windows)]
mod win_wfp {
    use std::ffi::OsStr;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::OsStrExt;

    use shared_types::{FirewallRule, RuleAction};
    use windows_sys::core::GUID;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
        FwpmSubLayerAdd0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32,
        FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
        FWP_VALUE0, FWP_VALUE0_0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SUBLAYER0,
    };

    /// GUID stable pour le sublayer dédié LucidWall.
    pub const LUCIDWALL_SUBLAYER_KEY: GUID = GUID {
        data1: 0x7c8f1a42,
        data2: 0x4b1d,
        data3: 0x4e9a,
        data4: [0x9f, 0x22, 0x6a, 0x10, 0x4d, 0x55, 0x8e, 0x01],
    };

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub unsafe fn add_sublayer(engine_handle: *mut core::ffi::c_void) -> Result<(), u32> {
        let mut name = to_wide_null("LucidWall Sublayer");
        let mut desc = to_wide_null("Sublayer dynamique pour filtres applicatifs LucidWall");

        let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
        sublayer.subLayerKey = LUCIDWALL_SUBLAYER_KEY;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.displayData.description = desc.as_mut_ptr();
        sublayer.weight = 0x8000;

        let status = FwpmSubLayerAdd0(engine_handle, &sublayer, std::ptr::null_mut());
        if status == 0 || status == 0x8032_0009 {
            // 0 = OK, FWP_E_ALREADY_EXISTS = 0x80320009
            Ok(())
        } else {
            Err(status)
        }
    }

    pub unsafe fn add_loopback_permit_filter(
        engine_handle: *mut core::ffi::c_void,
    ) -> Result<u64, u32> {
        let mut name = to_wide_null("LucidWall Anti-Loopback Permit");
        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(Ipv4Addr::new(127, 0, 0, 0)),
            mask: u32::from(Ipv4Addr::new(255, 0, 0, 0)),
        };

        let condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut addr_mask,
                },
            },
        };

        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.subLayerKey = LUCIDWALL_SUBLAYER_KEY;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: u8::MAX },
        };
        filter.numFilterConditions = 1;
        filter.filterCondition = &condition as *const _ as *mut _;
        filter.action.r#type = FWP_ACTION_PERMIT;

        let mut filter_id: u64 = 0;
        let status = FwpmFilterAdd0(engine_handle, &filter, std::ptr::null_mut(), &mut filter_id);
        if status == 0 {
            Ok(filter_id)
        } else {
            Err(status)
        }
    }

    pub unsafe fn add_loopback_v6_permit_filter(
        engine_handle: *mut core::ffi::c_void,
    ) -> Result<u64, u32> {
        let mut name = to_wide_null("LucidWall Anti-Loopback IPv6 Permit");
        let mut addr_mask = FWP_V6_ADDR_AND_MASK {
            addr: Ipv6Addr::LOCALHOST.octets(),
            prefixLength: 128,
        };

        let condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut addr_mask,
                },
            },
        };

        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        filter.subLayerKey = LUCIDWALL_SUBLAYER_KEY;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: u8::MAX },
        };
        filter.numFilterConditions = 1;
        filter.filterCondition = &condition as *const _ as *mut _;
        filter.action.r#type = FWP_ACTION_PERMIT;

        let mut filter_id: u64 = 0;
        let status = FwpmFilterAdd0(engine_handle, &filter, std::ptr::null_mut(), &mut filter_id);
        if status == 0 {
            Ok(filter_id)
        } else {
            Err(status)
        }
    }

    pub unsafe fn add_app_permit_filter(
        engine_handle: *mut core::ffi::c_void,
        exe_path: &str,
        layer_key: GUID,
    ) -> Result<u64, u32> {
        let wide_path = to_wide_null(exe_path);
        let mut app_id_ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let status = FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut app_id_ptr);
        if status != 0 || app_id_ptr.is_null() {
            return Err(status);
        }

        let mut name = to_wide_null("LucidWall Daemon Self-Exclusion");
        let condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_id_ptr,
                },
            },
        };

        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = layer_key;
        filter.subLayerKey = LUCIDWALL_SUBLAYER_KEY;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: u8::MAX },
        };
        filter.numFilterConditions = 1;
        filter.filterCondition = &condition as *const _ as *mut _;
        filter.action.r#type = FWP_ACTION_PERMIT;

        let mut filter_id: u64 = 0;
        let add_status =
            FwpmFilterAdd0(engine_handle, &filter, std::ptr::null_mut(), &mut filter_id);
        FwpmFreeMemory0(&mut (app_id_ptr as *mut core::ffi::c_void));

        if add_status == 0 {
            Ok(filter_id)
        } else {
            Err(add_status)
        }
    }

    pub unsafe fn add_rule_filter(
        engine_handle: *mut core::ffi::c_void,
        rule: &FirewallRule,
    ) -> Result<u64, u32> {
        let mut name = to_wide_null(&format!("LucidWall Rule {}", rule.id));
        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let mut layer_key = FWPM_LAYER_ALE_AUTH_CONNECT_V4;

        let mut v6_mask: Option<FWP_V6_ADDR_AND_MASK>;

        if let Ok(ip) = rule.target.parse::<Ipv4Addr>() {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: u32::from(ip),
                    },
                },
            });
        } else if let Ok(ip6) = rule.target.parse::<Ipv6Addr>() {
            layer_key = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
            v6_mask = Some(FWP_V6_ADDR_AND_MASK {
                addr: ip6.octets(),
                prefixLength: 128,
            });
            if let Some(ref mut mask) = v6_mask {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: mask },
                    },
                });
            }
        }

        if let Some(port) = rule.port {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            });
        }

        if conditions.is_empty() {
            // Sécurité critique : ne jamais installer un filtre WFP sans aucune condition
            // (un filtre vide matcherait TOUT le trafic de la machine).
            return Ok(0);
        }

        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = layer_key;
        filter.subLayerKey = LUCIDWALL_SUBLAYER_KEY;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: match rule.action {
                    RuleAction::Deny => 200,
                    RuleAction::Allow => 100,
                },
            },
        };
        filter.numFilterConditions = conditions.len() as u32;
        if !conditions.is_empty() {
            filter.filterCondition = conditions.as_mut_ptr();
        }
        filter.action.r#type = match rule.action {
            RuleAction::Allow => FWP_ACTION_PERMIT,
            RuleAction::Deny => FWP_ACTION_BLOCK,
        };

        let mut filter_id: u64 = 0;
        let status = FwpmFilterAdd0(engine_handle, &filter, std::ptr::null_mut(), &mut filter_id);
        if status == 0 {
            Ok(filter_id)
        } else {
            Err(status)
        }
    }

    pub unsafe fn delete_filter(engine_handle: *mut core::ffi::c_void, filter_id: u64) {
        if filter_id != 0 {
            let _ = FwpmFilterDeleteById0(engine_handle, filter_id);
        }
    }
}

/// Adaptateur WFP User-Mode Windows (Phase 1-2).
/// Utilise une session dynamique (`FWPM_SESSION_FLAG_DYNAMIC`) : si le daemon
/// s'arrête ou crashe, Windows supprime automatiquement tous les filtres installés.
#[derive(Debug)]
pub struct WfpUserModeAdapter {
    initialized: bool,
    mode: Option<FirewallMode>,
    active_leases: Vec<LeasedFilter>,
    #[cfg(windows)]
    engine_handle: *mut core::ffi::c_void,
}

unsafe impl Send for WfpUserModeAdapter {}
unsafe impl Sync for WfpUserModeAdapter {}

impl Default for WfpUserModeAdapter {
    fn default() -> Self {
        Self {
            initialized: false,
            mode: None,
            active_leases: Vec::new(),
            #[cfg(windows)]
            engine_handle: std::ptr::null_mut(),
        }
    }
}

impl WfpUserModeAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune_expired_leases(&mut self, now: DateTime<Utc>) -> usize {
        let before = self.active_leases.len();
        let expired: Vec<Uuid> = self
            .active_leases
            .iter()
            .filter(|f| f.lease_expires_at <= now)
            .map(|f| f.rule_id)
            .collect();
        for id in expired {
            let _ = self.remove_rule(id);
        }
        before - self.active_leases.len()
    }
}

impl PacketFilterAdapter for WfpUserModeAdapter {
    fn start(&mut self, initial_mode: FirewallMode) -> Result<(), AdapterError> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
                FwpmEngineClose0, FwpmEngineOpen0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
            };
            use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

            let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.txnWaitTimeoutInMSec = 5000;

            let mut handle: *mut core::ffi::c_void = std::ptr::null_mut();
            let status = unsafe {
                FwpmEngineOpen0(
                    std::ptr::null(),
                    RPC_C_AUTHN_DEFAULT as u32,
                    std::ptr::null(),
                    &session,
                    &mut handle,
                )
            };

            if status != 0 || handle.is_null() {
                return Err(AdapterError::Platform(format!(
                    "FwpmEngineOpen0 failed (status=0x{status:08x}) — droits Administrateur requis pour --wfp"
                )));
            }

            if let Err(err) = unsafe { win_wfp::add_sublayer(handle) } {
                unsafe {
                    FwpmEngineClose0(handle);
                }
                return Err(AdapterError::Platform(format!(
                    "FwpmSubLayerAdd0 failed (status=0x{err:08x})"
                )));
            }

            if let Err(err) = unsafe { win_wfp::add_loopback_permit_filter(handle) } {
                unsafe {
                    FwpmEngineClose0(handle);
                }
                return Err(AdapterError::Platform(format!(
                    "Anti-loopback IPv4 filter failed (status=0x{err:08x})"
                )));
            }

            if let Err(err) = unsafe { win_wfp::add_loopback_v6_permit_filter(handle) } {
                unsafe {
                    FwpmEngineClose0(handle);
                }
                return Err(AdapterError::Platform(format!(
                    "Anti-loopback IPv6 filter failed (status=0x{err:08x})"
                )));
            }

            if let Ok(exe) = std::env::current_exe() {
                let exe_str = exe.to_string_lossy();
                use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                };
                let _ = unsafe {
                    win_wfp::add_app_permit_filter(handle, &exe_str, FWPM_LAYER_ALE_AUTH_CONNECT_V4)
                };
                let _ = unsafe {
                    win_wfp::add_app_permit_filter(handle, &exe_str, FWPM_LAYER_ALE_AUTH_CONNECT_V6)
                };
            }

            self.engine_handle = handle;
            self.mode = Some(initial_mode);
            self.initialized = true;
            info!(
                ?initial_mode,
                "WfpUserModeAdapter ouvert (session dynamique + sublayer + anti-loopback v4/v6 + self-exclude)"
            );
            return Ok(());
        }

        #[cfg(not(windows))]
        {
            warn!(
                ?initial_mode,
                "WfpUserModeAdapter disponible uniquement sous Windows"
            );
            self.mode = Some(initial_mode);
            self.initialized = true;
            Ok(())
        }
    }

    fn set_mode(&mut self, mode: FirewallMode) -> Result<(), AdapterError> {
        if !self.initialized {
            return Err(AdapterError::NotInitialized);
        }
        let prev = self.mode;
        self.mode = Some(mode);

        // Si on quitte le mode Interactive vers Audit ou Bypass, retirer immédiatement
        // tous les filtres de règles actifs pour un Kill-Switch instantané.
        #[cfg(windows)]
        if prev == Some(FirewallMode::Interactive) && mode != FirewallMode::Interactive {
            for lease in &mut self.active_leases {
                if lease.filter_id != 0 && !self.engine_handle.is_null() {
                    unsafe {
                        win_wfp::delete_filter(self.engine_handle, lease.filter_id);
                    }
                    lease.filter_id = 0;
                }
            }
            info!(?mode, "Filtres WFP de règles retirés (Kill-Switch / Audit)");
        }

        info!(?mode, "WfpUserModeAdapter mode mis à jour");
        Ok(())
    }

    fn apply_rule(
        &mut self,
        rule: &FirewallRule,
        lease_ttl: Option<Duration>,
    ) -> Result<(), AdapterError> {
        if !self.initialized {
            return Err(AdapterError::NotInitialized);
        }

        // Supprime d'abord un éventuel ancien filtre pour cette règle.
        let _ = self.remove_rule(rule.id);

        let mut filter_id = 0u64;
        #[cfg(windows)]
        {
            if self.mode == Some(FirewallMode::Interactive) {
                match unsafe { win_wfp::add_rule_filter(self.engine_handle, rule) } {
                    Ok(id) => filter_id = id,
                    Err(err) => {
                        return Err(AdapterError::Platform(format!(
                            "FwpmFilterAdd0 failed (status=0x{err:08x})"
                        )));
                    }
                }
            }
        }

        let lease_expires_at = Utc::now() + lease_ttl.unwrap_or_else(|| Duration::minutes(5));
        self.active_leases.push(LeasedFilter {
            rule_id: rule.id,
            filter_id,
            lease_expires_at,
        });
        Ok(())
    }

    fn remove_rule(&mut self, rule_id: Uuid) -> Result<(), AdapterError> {
        if !self.initialized {
            return Err(AdapterError::NotInitialized);
        }
        if let Some(pos) = self.active_leases.iter().position(|f| f.rule_id == rule_id) {
            let removed = self.active_leases.remove(pos);
            #[cfg(windows)]
            if removed.filter_id != 0 && !self.engine_handle.is_null() {
                unsafe {
                    win_wfp::delete_filter(self.engine_handle, removed.filter_id);
                }
            }
        }
        Ok(())
    }

    fn teardown(&mut self) -> Result<(), AdapterError> {
        #[cfg(windows)]
        {
            if !self.engine_handle.is_null() {
                use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0;
                unsafe {
                    FwpmEngineClose0(self.engine_handle);
                }
                self.engine_handle = std::ptr::null_mut();
            }
        }
        self.active_leases.clear();
        self.initialized = false;
        info!("WfpUserModeAdapter fermé proprement (filtres dynamiques supprimés)");
        Ok(())
    }
}
