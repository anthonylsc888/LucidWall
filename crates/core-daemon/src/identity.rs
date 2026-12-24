use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::sync::RwLock;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};
use shared_types::SignatureStatus;

#[derive(Debug, Clone)]
pub struct BinaryIdentity {
    pub image_path: String,
    pub sha256: String,
    pub signature: SignatureStatus,
    pub is_protected_system_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    path: String,
    size: u64,
    modified_secs: u64,
}

/// Résolveur d'identité Slow-Path (PID -> chemin -> SHA-256 -> état signature).
/// Met les empreintes en cache RAM par (chemin, taille, mtime) pour éviter de re-hasher
/// les exécutables inchangés.
pub struct IdentityResolver {
    cache: RwLock<HashMap<CacheKey, BinaryIdentity>>,
}

impl IdentityResolver {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn resolve_pid(&self, pid: u32) -> io::Result<BinaryIdentity> {
        let path = query_process_image_path(pid)?;
        self.resolve_path(Path::new(&path))
    }

    pub fn resolve_path(&self, path: &Path) -> io::Result<BinaryIdentity> {
        let meta = fs::metadata(path)?;
        let size = meta.len();
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let path_str = path.to_string_lossy().to_string();
        let key = CacheKey {
            path: path_str.to_ascii_lowercase(),
            size,
            modified_secs,
        };

        if let Some(hit) = self.cache.read().expect("identity cache poisoned").get(&key) {
            return Ok(hit.clone());
        }

        let sha256 = compute_file_sha256(path)?;
        let is_protected_system_path = is_protected_system_path(&path_str);
        let signature = verify_authenticode_signature(&path_str);

        let identity = BinaryIdentity {
            image_path: path_str,
            sha256,
            signature,
            is_protected_system_path,
        };

        self.cache
            .write()
            .expect("identity cache poisoned")
            .insert(key, identity.clone());

        Ok(identity)
    }

    #[cfg(test)]
    pub fn cache_len(&self) -> usize {
        self.cache.read().expect("identity cache poisoned").len()
    }
}

pub fn compute_file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

pub fn is_protected_system_path(path: &str) -> bool {
    let normalized = path.replace('/', "\\").to_ascii_lowercase();
    normalized.contains("\\windows\\system32\\")
        || normalized.contains("\\windows\\syswow64\\")
        || normalized.contains("\\windows\\immersivecontrolpanel\\")
        || normalized.contains("\\windows\\systemapps\\")
        || normalized.contains("\\windows\\winsxs\\")
        || normalized.ends_with("\\windows\\explorer.exe")
}

pub fn is_lucidwall_binary(path: &str) -> bool {
    let normalized = path.replace('/', "\\").to_ascii_lowercase();
    normalized.ends_with("\\lucidwall\\core-daemon.exe")
        || normalized.ends_with("\\lucidwall\\lucidwall-tauri.exe")
        || normalized.ends_with("\\lucidwall\\lucidwall.exe")
        || normalized.ends_with("\\core-daemon.exe")
        || normalized.ends_with("\\lucidwall-tauri.exe")
}

#[cfg(windows)]
fn query_process_image_path(pid: u32) -> io::Result<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }

        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);

        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(String::from_utf16_lossy(&buf[..size as usize]))
    }
}

#[cfg(not(windows))]
fn query_process_image_path(_pid: u32) -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "QueryFullProcessImageNameW is Windows-only",
    ))
}

#[cfg(windows)]
fn verify_authenticode_signature(path: &str) -> SignatureStatus {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CERT_E_EXPIRED, CERT_E_REVOKED, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE,
        TRUST_E_SUBJECT_NOT_TRUSTED,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: std::ptr::null_mut(),
        pwszURLReference: std::ptr::null_mut(),
        dwProvFlags: 0,
        dwUIContext: 0,
        pSignatureSettings: std::ptr::null_mut(),
    };

    let mut policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut policy_guid,
            &mut data as *mut _ as *mut _,
        )
    };

    // Libère le state interne de WinVerifyTrust.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut policy_guid,
            &mut data as *mut _ as *mut _,
        );
    }

    match status {
        0 => SignatureStatus::Verified {
            publisher: "Authentic (WinVerifyTrust)".to_string(),
            thumbprint: String::new(),
        },
        s if s == TRUST_E_NOSIGNATURE => SignatureStatus::Unsigned,
        s if s == TRUST_E_EXPLICIT_DISTRUST => SignatureStatus::Invalid {
            reason: "explicit_distrust".to_string(),
        },
        s if s == TRUST_E_SUBJECT_NOT_TRUSTED => SignatureStatus::Invalid {
            reason: "subject_not_trusted".to_string(),
        },
        s if s == CERT_E_REVOKED => SignatureStatus::Invalid {
            reason: "cert_revoked".to_string(),
        },
        s if s == CERT_E_EXPIRED => SignatureStatus::Invalid {
            reason: "cert_expired".to_string(),
        },
        other => SignatureStatus::Invalid {
            reason: format!("wintrust_0x{:08x}", other as u32),
        },
    }
}

#[cfg(not(windows))]
fn verify_authenticode_signature(_path: &str) -> SignatureStatus {
    SignatureStatus::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_system_path_detection() {
        assert!(is_protected_system_path(r"C:\Windows\System32\svchost.exe"));
        assert!(is_protected_system_path(r"C:\Windows\SysWOW64\cmd.exe"));
        assert!(is_protected_system_path(
            r"C:\Windows\ImmersiveControlPanel\SystemSettings.exe"
        ));
        assert!(is_protected_system_path(
            r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe"
        ));
        assert!(!is_protected_system_path(
            r"C:\Users\Anthony\AppData\Local\Temp\updater.exe"
        ));
    }

    #[test]
    fn detects_lucidwall_own_binaries() {
        assert!(is_lucidwall_binary(
            r"C:\Users\Anthony\AppData\Local\LucidWall\core-daemon.exe"
        ));
        assert!(is_lucidwall_binary(
            r"C:\Program Files\LucidWall\lucidwall-tauri.exe"
        ));
        assert!(!is_lucidwall_binary(
            r"C:\Users\Anthony\AppData\Local\Temp\malware.exe"
        ));
    }

    #[test]
    fn resolves_current_process_and_caches_hash() {
        let resolver = IdentityResolver::new();
        let pid = std::process::id();
        let id1 = resolver.resolve_pid(pid).expect("resolve self PID");
        assert_eq!(id1.sha256.len(), 64);
        assert_eq!(resolver.cache_len(), 1);

        let id2 = resolver.resolve_pid(pid).expect("cached resolve self PID");
        assert_eq!(id1.sha256, id2.sha256);
        assert_eq!(resolver.cache_len(), 1);
    }
}
