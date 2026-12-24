use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::identity::compute_file_sha256;

#[derive(Debug, PartialEq, Eq)]
pub enum IntegrityStatus {
    /// Empreinte conforme au manifeste local.
    Valid,
    /// Aucun manifeste encore créé (premier lancement).
    Uninitialized,
    /// Diverge du manifeste local (altération ou corruption possible).
    Mismatch { expected: String, actual: String },
}

pub fn manifest_path(db_path: &Path) -> PathBuf {
    let mut name = db_path.as_os_str().to_os_string();
    name.push(".sha256");
    PathBuf::from(name)
}

pub fn write_manifest(db_path: &Path) -> io::Result<String> {
    let hash = compute_file_sha256(db_path)?;
    fs::write(manifest_path(db_path), format!("{hash}\n"))?;
    Ok(hash)
}

pub fn verify_manifest(db_path: &Path) -> io::Result<IntegrityStatus> {
    let mpath = manifest_path(db_path);
    if !mpath.exists() {
        return Ok(IntegrityStatus::Uninitialized);
    }
    if !db_path.exists() {
        return Ok(IntegrityStatus::Mismatch {
            expected: fs::read_to_string(mpath)?.trim().to_string(),
            actual: "<missing>".to_string(),
        });
    }
    let expected = fs::read_to_string(mpath)?.trim().to_ascii_lowercase();
    let actual = compute_file_sha256(db_path)?;
    if expected == actual {
        Ok(IntegrityStatus::Valid)
    } else {
        Ok(IntegrityStatus::Mismatch { expected, actual })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_valid_and_tampered_rules_db() {
        let dir = std::env::temp_dir().join(format!("lucidwall-int-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("rules.db");
        fs::write(&db, b"initial-rules-content").unwrap();

        assert_eq!(verify_manifest(&db).unwrap(), IntegrityStatus::Uninitialized);
        write_manifest(&db).unwrap();
        assert_eq!(verify_manifest(&db).unwrap(), IntegrityStatus::Valid);

        fs::write(&db, b"tampered-rules-content").unwrap();
        assert!(matches!(
            verify_manifest(&db).unwrap(),
            IntegrityStatus::Mismatch { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
