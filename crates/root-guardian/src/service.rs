use root_core::error::Result;
#[cfg(not(target_os = "linux"))]
use root_core::error::RootError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::{RecoveryJournal, TransactionState};

/// Summary of a verified item currently held in the user's local quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntry {
    pub transaction_id: String,
    pub original_path: PathBuf,
    pub quarantine_path: Option<PathBuf>,
    pub size_bytes: u64,
    pub timestamp_epoch_secs: i64,
}

/// Verified outcome returned after a successful Guardian quarantine transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineOutcome {
    pub transaction_id: String,
    pub original_path: PathBuf,
    pub quarantine_path: Option<PathBuf>,
    pub rule_id: String,
    pub protection_tier: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
}

/// Verified outcome returned for each item purged from the quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeOutcome {
    pub transaction_id: String,
    pub purged_path: PathBuf,
    pub size_bytes: u64,
}

/// Unified high-level Guardian maintenance facade shared by both `root-cli` and `root-gui`.
///
/// Centralizes XDG state directory resolution, FR-07 Git safety checks, `AdvisoryLock`
/// serialization, `ConsentRecord` issuance, atomic quarantine, conflict-aware undo,
/// and verified vault-only purge.
pub struct MaintenanceService;

impl MaintenanceService {
    /// Returns `(quarantine_dir, journal_dir, lock_path)` under `$XDG_STATE_HOME/root`.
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
        let (_, journal_dir, _) = Self::user_state_dirs();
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
                quarantine_path: r.quarantine_path,
                size_bytes: r.size_bytes,
                timestamp_epoch_secs: r.timestamp_epoch_secs,
            })
            .collect();
        entries.sort_by(|a, b| {
            b.timestamp_epoch_secs
                .cmp(&a.timestamp_epoch_secs)
                .then_with(|| b.transaction_id.cmp(&a.transaction_id))
        });
        entries
    }

    /// Returns total lifetime bytes reclaimed across all transactions whose latest
    /// journal state is `Verified` or `Purged` (excluding restored/rolled-back items).
    pub fn lifetime_reclaimed_bytes() -> u64 {
        let (_, journal_dir, _) = Self::user_state_dirs();
        let journal_path = journal_dir.join("journal.jsonl");
        if !journal_path.exists() {
            return 0;
        }
        let Ok(journal) = RecoveryJournal::new(&journal_path) else {
            return 0;
        };
        let Ok(records) = journal.read_all() else {
            return 0;
        };
        let mut latest_by_tx = HashMap::new();
        for rec in records {
            latest_by_tx.insert(rec.transaction_id.clone(), rec);
        }
        latest_by_tx
            .into_values()
            .filter(|r| {
                matches!(
                    r.state,
                    TransactionState::Verified | TransactionState::Purged
                )
            })
            .map(|r| r.size_bytes)
            .fold(0u64, u64::saturating_add)
    }

    /// Checks whether the tool owning `path` (e.g. `claude`, `ollama`, `cargo`, `npm`)
    /// appears to be running on Linux, returning a human-readable warning if active.
    pub fn owning_process_warning(path: &Path) -> Option<String> {
        let path_str = path.to_string_lossy();
        let expected_comm: &[&str] = if path_str.contains("/.claude") {
            &["claude"]
        } else if path_str.contains("/.ollama") {
            &["ollama"]
        } else if path_str.contains("/.cargo") {
            &["cargo", "rustc"]
        } else if path_str.contains("/.npm") {
            &["npm"]
        } else if path_str.contains("/.gemini") {
            &["gemini"]
        } else {
            return None;
        };

        #[cfg(target_os = "linux")]
        {
            let Ok(proc_rd) = std::fs::read_dir("/proc") else {
                return None;
            };
            for entry in proc_rd.flatten() {
                let name = entry.file_name();
                let Some(pid_str) = name.to_str() else {
                    continue;
                };
                if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let comm_path = entry.path().join("comm");
                if let Ok(comm) = std::fs::read_to_string(&comm_path) {
                    let comm = comm.trim();
                    if expected_comm.contains(&comm) {
                        return Some(format!(
                            "Process '{}' (PID {}) is currently running and may be using this cache.",
                            comm, pid_str
                        ));
                    }
                }
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = expected_comm;
            None
        }
    }

    /// Atomically quarantines an eligible regular file or directory through the full Guardian
    /// pipeline (FR-07 Git guard, `ConsentRecord`, `AdvisoryLock`, `TransactionEngine`).
    pub fn quarantine_path(path: &Path, consent_origin: &str) -> Result<QuarantineOutcome> {
        #[cfg(target_os = "linux")]
        {
            linux_service::quarantine_path(path, consent_origin)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (path, consent_origin);
            Err(RootError::PolicyViolation {
                reason: "Guardian quarantine is supported only on Linux.".into(),
            })
        }
    }

    /// Restores a previously quarantined transaction back to its original path without overwriting.
    pub fn undo_transaction(tx_id: &str) -> Result<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            linux_service::undo_transaction(tx_id)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = tx_id;
            Err(RootError::PolicyViolation {
                reason: "Guardian undo is supported only on Linux.".into(),
            })
        }
    }

    /// Permanently removes verified item(s) strictly from the local quarantine vault.
    pub fn purge_transactions(
        tx_id: Option<&str>,
        all: bool,
        older_than_days: Option<u64>,
    ) -> Result<Vec<PurgeOutcome>> {
        #[cfg(target_os = "linux")]
        {
            linux_service::purge_transactions(tx_id, all, older_than_days)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (tx_id, all, older_than_days);
            Err(RootError::PolicyViolation {
                reason: "Guardian vault purge is supported only on Linux.".into(),
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_service {
    use super::{MaintenanceService, PurgeOutcome, QuarantineOutcome};
    use crate::{
        AuthorizationRequest, ConsentRecord, FixtureSandbox, GuardianPolicy, QuarantineStore,
        RecoveryJournal, RestorationEngine, TransactionEngine, TransactionState,
    };
    use root_core::{
        discovery::{GitSafetyCache, GitWorktreeStatus, ResourceClassifier},
        error::{Result, RootError},
        model::{
            FileType, ProposedAction, ProtectionTier, ResourceCandidate, ResourceId,
            ResourceLocation, ResourceMetadata, ResourceOwnership, StorageMeasurement,
        },
    };
    use root_platform::{AdvisoryLock, EnvironmentProvider, NativeEnvironment};
    use std::{
        collections::HashMap,
        fs,
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    fn resolve_scope_root(target: &Path) -> Result<PathBuf> {
        let canonical = if target.exists() {
            target.canonicalize().map_err(|e| RootError::Io {
                path: target.to_path_buf(),
                source: e,
            })?
        } else {
            let parent = target.parent().ok_or_else(|| {
                RootError::InvalidPath(format!("Path '{}' has no parent", target.display()))
            })?;
            let cp = parent.canonicalize().map_err(|e| RootError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
            let name = target
                .file_name()
                .ok_or_else(|| RootError::InvalidPath("Target path has no filename".into()))?;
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
        Err(RootError::SandboxViolation {
            path: canonical,
            sandbox_root: std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/home")),
        })
    }

    pub fn quarantine_path(path: &Path, consent_origin: &str) -> Result<QuarantineOutcome> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        if uid == 0 {
            return Err(RootError::PolicyViolation {
                reason: "Root refuses to execute maintenance as UID 0 (root).".into(),
            });
        }

        let meta = fs::symlink_metadata(path).map_err(|e| RootError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if meta.is_symlink() || (!meta.is_file() && !meta.is_dir()) {
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "Only regular non-symlink files and directories can be quarantined: '{}'",
                    path.display()
                ),
            });
        }
        if meta.uid() != uid {
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "Ownership mismatch for '{}': UID {} != invoking UID {}",
                    path.display(),
                    meta.uid(),
                    uid
                ),
            });
        }

        let canonical_target = path.canonicalize().map_err(|e| RootError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        let scope_root = resolve_scope_root(&canonical_target)?;
        let (quarantine_dir, journal_dir, lock_path) = MaintenanceService::user_state_dirs();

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
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "Git safety invariant (FR-07) blocked quarantine of '{}': {}",
                    canonical_target.display(),
                    reason
                ),
            });
        }

        if matches!(
            finding.protection_tier,
            ProtectionTier::StrictlyProtected | ProtectionTier::NonActionable
        ) {
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "Resource '{}' is classified as {:?} (rule '{}') and cannot be quarantined",
                    canonical_target.display(),
                    finding.protection_tier,
                    finding.rule_id
                ),
            });
        }

        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| RootError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        let _lock = AdvisoryLock::acquire(&lock_path)?;

        let boundary =
            FixtureSandbox::with_state_dirs(&scope_root, &quarantine_dir, &journal_dir, uid)?;
        let mut journal = RecoveryJournal::new(boundary.journal_path())?;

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
        let nonce = format!(
            "{}-{}-{}-{}",
            consent_origin,
            std::process::id(),
            meta.ino(),
            nanos
        );
        let consent = ConsentRecord::new(
            candidate.id.clone(),
            ProposedAction::Quarantine,
            canonical_target.clone(),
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

        let tx = TransactionEngine::quarantine(&boundary, &mut journal, &request)?;

        Ok(QuarantineOutcome {
            transaction_id: tx.transaction_id,
            original_path: canonical_target,
            quarantine_path: tx.quarantine_path,
            rule_id: finding.rule_id,
            protection_tier: format!("{:?}", finding.protection_tier),
            size_bytes: meta.len(),
            sha256: tx.verified_sha256,
        })
    }

    pub fn undo_transaction(tx_id: &str) -> Result<PathBuf> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        if uid == 0 {
            return Err(RootError::PolicyViolation {
                reason: "Root refuses to execute maintenance as UID 0 (root).".into(),
            });
        }

        let (quarantine_dir, journal_dir, lock_path) = MaintenanceService::user_state_dirs();
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| RootError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        let _lock = AdvisoryLock::acquire(&lock_path)?;

        let mut journal = RecoveryJournal::new(&journal_dir.join("journal.jsonl"))?;
        let latest = journal
            .find_latest(tx_id)?
            .ok_or_else(|| RootError::TransactionFailed {
                tx_id: tx_id.to_string(),
                reason: "No journal record found for transaction".into(),
            })?;

        let scope_root = resolve_scope_root(&latest.original_path)?;
        let boundary =
            FixtureSandbox::with_state_dirs(&scope_root, &quarantine_dir, &journal_dir, uid)?;
        let restored = RestorationEngine::restore_resource(&boundary, &mut journal, tx_id)?;
        Ok(restored.original_path)
    }

    pub fn purge_transactions(
        tx_id: Option<&str>,
        all: bool,
        older_than_days: Option<u64>,
    ) -> Result<Vec<PurgeOutcome>> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        if uid == 0 {
            return Err(RootError::PolicyViolation {
                reason: "Root refuses to execute maintenance as UID 0 (root).".into(),
            });
        }

        let (quarantine_dir, journal_dir, lock_path) = MaintenanceService::user_state_dirs();
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| RootError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        let _lock = AdvisoryLock::acquire(&lock_path)?;

        let mut journal = RecoveryJournal::new(&journal_dir.join("journal.jsonl"))?;
        let target_ids: Vec<String> = if let Some(id) = tx_id {
            vec![id.to_string()]
        } else {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let min_age_secs = older_than_days.map(|d| (d as i64) * 86_400);

            let mut latest_by_tx = HashMap::new();
            for rec in journal.read_all()? {
                latest_by_tx.insert(rec.transaction_id.clone(), rec);
            }
            latest_by_tx
                .into_values()
                .filter(|r| r.state == TransactionState::Verified)
                .filter(|r| match min_age_secs {
                    Some(age) => now_secs.saturating_sub(r.timestamp_epoch_secs) >= age,
                    None => all,
                })
                .map(|r| r.transaction_id)
                .collect()
        };

        let mut outcomes = Vec::new();
        for id in target_ids {
            let latest = journal
                .find_latest(&id)?
                .ok_or_else(|| RootError::TransactionFailed {
                    tx_id: id.clone(),
                    reason: "No journal record found for transaction".into(),
                })?;
            let scope_root = resolve_scope_root(&latest.original_path)?;
            let boundary =
                FixtureSandbox::with_state_dirs(&scope_root, &quarantine_dir, &journal_dir, uid)?;
            let purged = QuarantineStore::purge_quarantined_resource(&boundary, &mut journal, &id)?;
            outcomes.push(PurgeOutcome {
                transaction_id: purged.transaction_id,
                purged_path: purged.quarantine_path.unwrap_or_default(),
                size_bytes: purged.size_bytes,
            });
        }

        Ok(outcomes)
    }
}
