use root_guardian::{RecoveryJournal, TransactionState};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Summary of a verified item currently held in the local quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEntry {
    pub transaction_id: String,
    pub original_path: PathBuf,
    pub size_bytes: u64,
}

pub fn user_state_dirs() -> (PathBuf, PathBuf, PathBuf) {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = std::env::var_os("HOME").unwrap_or_default();
            PathBuf::from(home).join(".local").join("state")
        });
    let root_state = base.join("root");
    (
        root_state.join("quarantine"),
        root_state.join("audit"),
        root_state.join("root.lock"),
    )
}

/// Lists all transactions whose latest journal state is `TransactionState::Verified`.
pub fn list_verified_vault_entries() -> Vec<VaultEntry> {
    let (_, journal_dir, _) = user_state_dirs();
    let journal_path = journal_dir.join("journal.jsonl");
    if !journal_path.exists() {
        return Vec::new();
    }

    let Ok(journal) = RecoveryJournal::new(&journal_path) else {
        return Vec::new();
    };
    let Ok(records) = journal.read_all() else {
        return Vec::new();
    };

    let mut latest_by_tx = HashMap::new();
    for rec in records {
        latest_by_tx.insert(rec.transaction_id.clone(), rec);
    }

    let mut entries: Vec<VaultEntry> = latest_by_tx
        .into_values()
        .filter(|r| r.state == TransactionState::Verified)
        .map(|r| VaultEntry {
            transaction_id: r.transaction_id,
            original_path: r.original_path,
            size_bytes: r.size_bytes,
        })
        .collect();
    entries.sort_by(|a, b| b.transaction_id.cmp(&a.transaction_id));
    entries
}

#[cfg(target_os = "linux")]
mod linux_vault {
    use super::user_state_dirs;
    use root_core::{
        discovery::{GitSafetyCache, GitWorktreeStatus, ResourceClassifier},
        model::{
            FileType, ProposedAction, ProtectionTier, ResourceCandidate, ResourceId,
            ResourceLocation, ResourceMetadata, ResourceOwnership, StorageMeasurement,
        },
    };
    use root_guardian::{
        AuthorizationRequest, ConsentRecord, FixtureSandbox, GuardianPolicy, QuarantineStore,
        RecoveryJournal, RestorationEngine, TransactionEngine,
    };
    use root_platform::{AdvisoryLock, EnvironmentProvider, NativeEnvironment};
    use std::{
        fs,
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    fn resolve_scope_root(target: &Path) -> Result<PathBuf, String> {
        let canonical = if target.exists() {
            target.canonicalize().map_err(|e| e.to_string())?
        } else {
            let parent = target
                .parent()
                .ok_or_else(|| "Target path has no parent directory".to_string())?;
            let cp = parent.canonicalize().map_err(|e| e.to_string())?;
            let name = target
                .file_name()
                .ok_or_else(|| "Target path has no filename".to_string())?;
            cp.join(name)
        };

        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
            if let Ok(c_xdg) = PathBuf::from(xdg).canonicalize() {
                if canonical.starts_with(&c_xdg) {
                    return Ok(c_xdg);
                }
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            if let Ok(c_home) = PathBuf::from(home).canonicalize() {
                if canonical.starts_with(&c_home) {
                    return Ok(c_home);
                }
            }
        }
        Err("Target resides outside user workspace boundary".into())
    }

    pub fn quarantine_file(path: &Path) -> Result<String, String> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        if uid == 0 {
            return Err("Root refuses to execute maintenance as UID 0".into());
        }

        let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if meta.is_symlink() || (!meta.is_file() && !meta.is_dir()) {
            return Err("Only regular non-symlink files and directories can be quarantined".into());
        }

        let canonical_target = path.canonicalize().map_err(|e| e.to_string())?;
        let scope_root = resolve_scope_root(&canonical_target)?;
        let (quarantine_dir, journal_dir, lock_path) = user_state_dirs();

        let file_type = if meta.is_dir() {
            FileType::Directory
        } else {
            FileType::RegularFile
        };

        let resource_meta = ResourceMetadata {
            file_type,
            storage: StorageMeasurement::from_raw(meta.len(), meta.blocks(), meta.nlink()),
            mtime_epoch_secs: meta.mtime(),
            atime_epoch_secs: meta.atime(),
            ctime_epoch_secs: meta.ctime(),
            permissions_mode: meta.mode() & 0o7777,
        };

        let read_only = GuardianPolicy::new();
        let finding = ResourceClassifier::classify_entry(
            &canonical_target,
            &resource_meta,
            meta.dev(),
            meta.ino(),
            uid,
            &[],
            &|t, tier, a, u| read_only.evaluate(t, tier, a, u),
        );

        let mut git_cache = GitSafetyCache::new();
        if let GitWorktreeStatus::Dirty { reason, .. } = git_cache.check_path(&canonical_target) {
            return Err(format!(
                "Blocked by Git safety invariant (FR-07): {}",
                reason
            ));
        }

        if matches!(
            finding.protection_tier,
            ProtectionTier::StrictlyProtected | ProtectionTier::NonActionable
        ) {
            return Err(format!(
                "Protected resource ({:?}, rule '{}') cannot be quarantined",
                finding.protection_tier, finding.rule_id
            ));
        }

        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let _lock = AdvisoryLock::acquire(&lock_path).map_err(|e| e.to_string())?;

        let boundary =
            FixtureSandbox::with_state_dirs(&scope_root, &quarantine_dir, &journal_dir, uid)
                .map_err(|e| e.to_string())?;
        let mut journal =
            RecoveryJournal::new(boundary.journal_path()).map_err(|e| e.to_string())?;

        let candidate = ResourceCandidate {
            id: ResourceId::from_path_and_inode(&canonical_target, meta.dev(), meta.ino()),
            location: ResourceLocation::new(canonical_target.clone(), None, meta.dev(), meta.ino()),
            category: finding.category,
            metadata: resource_meta,
            ownership: ResourceOwnership {
                uid,
                gid: meta.gid(),
                is_current_user: true,
            },
            associated_agent: Some(finding.target_name),
        };

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let nonce = format!("gui-{}-{}-{}", std::process::id(), meta.ino(), nanos);
        let consent = ConsentRecord::new(
            candidate.id.clone(),
            ProposedAction::Quarantine,
            canonical_target,
            nonce,
            60,
        );

        let request = AuthorizationRequest {
            candidate,
            requested_action: ProposedAction::Quarantine,
            classification: finding.protection_tier,
            invoking_uid: uid,
            explicit_user_consent: true,
            consent_record: Some(consent),
            sandbox_root: Some(boundary.root().to_path_buf()),
            allow_multi_link: false,
        };

        let tx = TransactionEngine::quarantine(&boundary, &mut journal, &request)
            .map_err(|e| e.to_string())?;
        Ok(tx.transaction_id)
    }

    pub fn undo_transaction(tx_id: &str) -> Result<PathBuf, String> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        let (quarantine_dir, journal_dir, lock_path) = user_state_dirs();
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let _lock = AdvisoryLock::acquire(&lock_path).map_err(|e| e.to_string())?;

        let mut journal =
            RecoveryJournal::new(&journal_dir.join("journal.jsonl")).map_err(|e| e.to_string())?;
        let latest = journal
            .find_latest(tx_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Transaction '{}' not found", tx_id))?;

        let scope_root = resolve_scope_root(&latest.original_path)?;
        let boundary =
            FixtureSandbox::with_state_dirs(&scope_root, &quarantine_dir, &journal_dir, uid)
                .map_err(|e| e.to_string())?;
        let restored = RestorationEngine::restore_resource(&boundary, &mut journal, tx_id)
            .map_err(|e| e.to_string())?;
        Ok(restored.original_path)
    }

    pub fn purge_transaction(tx_id: &str) -> Result<(), String> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        let (quarantine_dir, journal_dir, lock_path) = user_state_dirs();
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let _lock = AdvisoryLock::acquire(&lock_path).map_err(|e| e.to_string())?;

        let mut journal =
            RecoveryJournal::new(&journal_dir.join("journal.jsonl")).map_err(|e| e.to_string())?;
        let latest = journal
            .find_latest(tx_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Transaction '{}' not found", tx_id))?;

        let scope_root = resolve_scope_root(&latest.original_path)?;
        let boundary =
            FixtureSandbox::with_state_dirs(&scope_root, &quarantine_dir, &journal_dir, uid)
                .map_err(|e| e.to_string())?;
        QuarantineStore::purge_quarantined_resource(&boundary, &mut journal, tx_id)
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

pub fn quarantine_file(path: &Path) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        linux_vault::quarantine_file(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err("Guardian quarantine is supported only on Linux".into())
    }
}

pub fn undo_transaction(tx_id: &str) -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        linux_vault::undo_transaction(tx_id)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = tx_id;
        Err("Guardian undo is supported only on Linux".into())
    }
}

pub fn purge_transaction(tx_id: &str) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux_vault::purge_transaction(tx_id)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = tx_id;
        Err("Guardian purge is supported only on Linux".into())
    }
}
