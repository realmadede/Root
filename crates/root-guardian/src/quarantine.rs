use root_core::error::{Result, RootError};
use root_platform::LinuxFilesystem;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use crate::{
    crypto::sha256_file,
    journal::{JournalRecord, RecoveryJournal},
    sandbox::FixtureSandbox,
    transaction::TransactionState,
};

/// Quarantine staging store managing isolated artifact relocation.
pub struct QuarantineStore;

impl QuarantineStore {
    /// Generates a collision-resistant destination path within the sandbox quarantine area.
    pub fn allocate_quarantine_path(
        sandbox: &FixtureSandbox,
        transaction_id: &str,
        source_path: &Path,
        inode: u64,
    ) -> Result<PathBuf> {
        let file_name = source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artifact");

        // Sanitize file name to avoid path traversal characters
        let sanitized: String = file_name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();

        let dest_name = format!("{}_{}_{}", transaction_id, inode, sanitized);
        let dest_path = sandbox.quarantine_dir().join(dest_name);

        if dest_path.exists() {
            return Err(RootError::DestinationCollision { path: dest_path });
        }

        Ok(dest_path)
    }

    /// Moves a synthetic candidate file atomically into the quarantine staging directory.
    ///
    /// Preserves file permissions and verifies that destination does not already exist.
    pub fn relocate_into_quarantine(
        source_path: &Path,
        dest_path: &Path,
        expected_dev: u64,
    ) -> Result<()> {
        let source_meta = fs::symlink_metadata(source_path).map_err(|e| RootError::Io {
            path: source_path.to_path_buf(),
            source: e,
        })?;

        // 1. Verify filesystem boundary
        if source_meta.dev() != expected_dev {
            return Err(RootError::CrossDeviceUnsupported {
                source_dev: source_meta.dev(),
                dest_dev: expected_dev,
            });
        }

        // 2. Perform same-filesystem atomic rename
        LinuxFilesystem::atomic_rename_no_replace(source_path, dest_path)?;

        // 3. Preserve original permissions on the quarantined file
        let _ = fs::set_permissions(
            dest_path,
            fs::Permissions::from_mode(source_meta.mode() & 0o777),
        );

        Ok(())
    }

    /// Moves a synthetic candidate file atomically into the quarantine staging directory using pinned descriptors.
    ///
    /// Preserves file permissions and verifies that destination does not already exist via `RENAME_NOREPLACE`.
    #[cfg(target_os = "linux")]
    pub fn relocate_pinned(
        source_parent_dir: &root_platform::PinnedDirectory,
        source_filename: &str,
        dest_dir: &root_platform::PinnedDirectory,
        dest_filename: &str,
        expected_dev: u64,
        original_mode: u32,
    ) -> Result<()> {
        // 1. Verify filesystem boundary
        if source_parent_dir.identity().device_id != expected_dev {
            return Err(RootError::CrossDeviceUnsupported {
                source_dev: source_parent_dir.identity().device_id,
                dest_dev: expected_dev,
            });
        }
        if dest_dir.identity().device_id != expected_dev {
            return Err(RootError::CrossDeviceUnsupported {
                source_dev: expected_dev,
                dest_dev: dest_dir.identity().device_id,
            });
        }

        // 2. Perform descriptor-pinned atomic rename
        source_parent_dir
            .rename_child_to(source_filename, dest_dir, dest_filename)
            .map_err(RootError::from)?;

        // 3. Preserve original permissions on the quarantined file descriptor directly
        let _ = dest_dir.set_child_permissions_mode(dest_filename, original_mode);

        Ok(())
    }

    /// Verifies the integrity of a quarantined resource against pre-mutation snapshots.
    pub fn verify_quarantined_resource(
        dest_path: &Path,
        expected_size: u64,
        expected_sha256: &str,
    ) -> Result<()> {
        if !dest_path.exists() {
            return Err(RootError::IntegrityVerificationFailed {
                path: dest_path.to_path_buf(),
                reason: "Quarantined destination file does not exist after move".into(),
            });
        }

        let meta = fs::metadata(dest_path).map_err(|e| RootError::Io {
            path: dest_path.to_path_buf(),
            source: e,
        })?;

        if meta.len() != expected_size {
            return Err(RootError::IntegrityVerificationFailed {
                path: dest_path.to_path_buf(),
                reason: format!(
                    "Quarantined file length ({} bytes) does not match expected length ({} bytes)",
                    meta.len(),
                    expected_size
                ),
            });
        }

        let computed_sha256 = sha256_file(dest_path)?;
        if computed_sha256 != expected_sha256 {
            return Err(RootError::IntegrityVerificationFailed {
                path: dest_path.to_path_buf(),
                reason: format!(
                    "Quarantined SHA-256 hash '{}' does not match snapshot '{}'",
                    computed_sha256, expected_sha256
                ),
            });
        }

        Ok(())
    }

    /// Permanently removes a verified file strictly from within the quarantine staging vault.
    ///
    /// Enforces four preconditions prior to unlinking:
    /// 1. Latest journal state for `transaction_id` is `TransactionState::Verified`.
    /// 2. The quarantined file's canonical parent matches `sandbox.quarantine_dir()`.
    /// 3. The quarantined target is not a symbolic link.
    /// 4. If a SHA-256 digest was recorded, the file's current hash matches before unlinking.
    pub fn purge_quarantined_resource(
        sandbox: &FixtureSandbox,
        journal: &mut RecoveryJournal,
        transaction_id: &str,
    ) -> Result<JournalRecord> {
        let latest =
            journal
                .find_latest(transaction_id)?
                .ok_or_else(|| RootError::TransactionFailed {
                    tx_id: transaction_id.to_string(),
                    reason: "No journal record found for transaction".into(),
                })?;

        if latest.state != TransactionState::Verified {
            return Err(RootError::InvalidStateTransition {
                from: format!("{:?}", latest.state),
                to: "Purged".into(),
            });
        }

        let quarantine_path =
            latest
                .quarantine_path
                .as_ref()
                .ok_or_else(|| RootError::TransactionFailed {
                    tx_id: transaction_id.to_string(),
                    reason: "Journal record is missing quarantine path".into(),
                })?;

        let q_parent = quarantine_path
            .parent()
            .and_then(|p| p.canonicalize().ok())
            .ok_or_else(|| RootError::SandboxViolation {
                path: quarantine_path.clone(),
                sandbox_root: sandbox.quarantine_dir().to_path_buf(),
            })?;

        if q_parent != sandbox.quarantine_dir() {
            return Err(RootError::SandboxViolation {
                path: quarantine_path.clone(),
                sandbox_root: sandbox.quarantine_dir().to_path_buf(),
            });
        }

        let meta = fs::symlink_metadata(quarantine_path).map_err(|e| RootError::Io {
            path: quarantine_path.clone(),
            source: e,
        })?;
        if meta.is_symlink() {
            return Err(RootError::PolicyViolation {
                reason: "Refusing to purge symbolic link inside quarantine staging".into(),
            });
        }

        if meta.is_dir() {
            fs::remove_dir_all(quarantine_path).map_err(|e| RootError::Io {
                path: quarantine_path.clone(),
                source: e,
            })?;
        } else {
            if let Some(ref expected_sha) = latest.sha256 {
                let actual_sha = sha256_file(quarantine_path)?;
                if actual_sha != *expected_sha {
                    return Err(RootError::IntegrityVerificationFailed {
                        path: quarantine_path.clone(),
                        reason: format!(
                            "Quarantine integrity mismatch before purge: '{}' != '{}'",
                            actual_sha, expected_sha
                        ),
                    });
                }
            }

            fs::remove_file(quarantine_path).map_err(|e| RootError::Io {
                path: quarantine_path.clone(),
                source: e,
            })?;
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let purge_record = JournalRecord {
            transaction_id: transaction_id.to_string(),
            timestamp_epoch_secs: now,
            state: TransactionState::Purged,
            original_path: latest.original_path,
            quarantine_path: Some(quarantine_path.clone()),
            device_id: latest.device_id,
            inode: latest.inode,
            size_bytes: latest.size_bytes,
            sha256: latest.sha256,
            reason: "Explicitly purged from quarantine staging after verification".into(),
            failure_reason: None,
        };
        journal.append(&purge_record)?;

        Ok(purge_record)
    }
}
