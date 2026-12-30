use root_core::error::Result;
#[cfg(not(target_os = "linux"))]
use root_core::error::RootError;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
mod linux_impl {
    use root_core::{
        discovery::{GitSafetyCache, GitWorktreeStatus, ResourceClassifier},
        error::{Result, RootError},
        model::{
            FileType, ProposedAction, ProtectionTier, ResourceCandidate, ResourceId,
            ResourceLocation, ResourceMetadata, ResourceOwnership, StorageMeasurement,
        },
    };
    use root_guardian::{
        AuthorizationRequest, ConsentRecord, FixtureSandbox, GuardianPolicy, QuarantineStore,
        RecoveryJournal, RestorationEngine, TransactionEngine, TransactionState,
    };
    use root_platform::{
        AdvisoryLock, EnvironmentProvider, LinuxProcess, NativeEnvironment, ProcessProvider,
    };
    use serde::Serialize;
    use std::{
        fs,
        io::{self, Write},
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    #[derive(Debug, Serialize)]
    struct QuarantineCliReport {
        mode: &'static str,
        transaction_id: Option<String>,
        path: String,
        quarantine_path: Option<String>,
        rule_id: String,
        protection_tier: String,
        size_bytes: u64,
        sha256: Option<String>,
        undo_command: Option<String>,
    }

    #[derive(Debug, Serialize)]
    struct UndoCliReport {
        transaction_id: String,
        restored_path: String,
        state: String,
    }

    #[derive(Debug, Serialize)]
    struct PurgeCliReport {
        transaction_id: String,
        purged_path: String,
        size_bytes: u64,
        state: String,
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

    fn resolve_scope_root(target: &Path) -> Result<PathBuf> {
        let canonical_target = if target.exists() {
            target.canonicalize().map_err(|e| RootError::Io {
                path: target.to_path_buf(),
                source: e,
            })?
        } else {
            let parent = target.parent().ok_or_else(|| {
                RootError::InvalidPath(format!("Path '{}' has no parent", target.display()))
            })?;
            let canonical_parent = parent.canonicalize().map_err(|e| RootError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
            let file_name = target
                .file_name()
                .ok_or_else(|| RootError::InvalidPath("Target path has no filename".into()))?;
            canonical_parent.join(file_name)
        };

        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
            if let Ok(canonical_xdg) = PathBuf::from(xdg).canonicalize() {
                if canonical_target.starts_with(&canonical_xdg) {
                    return Ok(canonical_xdg);
                }
            }
        }

        if let Some(home) = std::env::var_os("HOME") {
            if let Ok(canonical_home) = PathBuf::from(home).canonicalize() {
                if canonical_target.starts_with(&canonical_home) {
                    return Ok(canonical_home);
                }
            }
        }

        Err(RootError::SandboxViolation {
            path: canonical_target,
            sandbox_root: std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/home")),
        })
    }

    fn prompt_confirmation(prompt: &str) -> Result<bool> {
        print!("{}", prompt);
        io::stdout().flush().map_err(|e| RootError::Io {
            path: PathBuf::from("/dev/stdout"),
            source: e,
        })?;

        let mut input = String::new();
        io::stdin()
            .read_line(&mut input)
            .map_err(|e| RootError::Io {
                path: PathBuf::from("/dev/stdin"),
                source: e,
            })?;

        Ok(input.trim().eq_ignore_ascii_case("yes"))
    }

    pub fn run_quarantine(
        path: PathBuf,
        dry_run: bool,
        yes: bool,
        json_output: bool,
    ) -> Result<()> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        if uid == 0 {
            return Err(RootError::PolicyViolation {
                reason: "Root refuses to execute maintenance operations as UID 0 (root).".into(),
            });
        }

        let meta = fs::symlink_metadata(&path).map_err(|e| RootError::Io {
            path: path.clone(),
            source: e,
        })?;

        if meta.is_symlink() {
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "Refusing to quarantine symbolic link '{}'; symlinks are never mutated",
                    path.display()
                ),
            });
        }

        if !meta.is_file() && !meta.is_dir() {
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "Quarantine supports regular files and directories only; '{}' is unsupported",
                    path.display()
                ),
            });
        }

        if meta.uid() != uid {
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "Ownership mismatch for '{}': file UID {} != invoking UID {}",
                    path.display(),
                    meta.uid(),
                    uid
                ),
            });
        }

        let canonical_target = path.canonicalize().map_err(|e| RootError::Io {
            path: path.clone(),
            source: e,
        })?;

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

        let read_only_policy = GuardianPolicy::new();
        let mut finding = ResourceClassifier::classify_entry(
            &canonical_target,
            &resource_meta,
            meta.dev(),
            meta.ino(),
            uid,
            &[],
            &|t, tier, a, invoking_uid| read_only_policy.evaluate(t, tier, a, invoking_uid),
        );

        // Enforce FR-07 Git safety invariant prior to authorization
        let mut git_cache = GitSafetyCache::new();
        if let GitWorktreeStatus::Dirty { reason, .. } = git_cache.check_path(&canonical_target) {
            finding.protection_tier = ProtectionTier::StrictlyProtected;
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

        if dry_run {
            let report = QuarantineCliReport {
                mode: "dry_run",
                transaction_id: None,
                path: canonical_target.display().to_string(),
                quarantine_path: Some(quarantine_dir.display().to_string()),
                rule_id: finding.rule_id.clone(),
                protection_tier: format!("{:?}", finding.protection_tier),
                size_bytes: meta.len(),
                sha256: None,
                undo_command: None,
            };
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| RootError::Serialization(e.to_string()))?
                );
            } else {
                println!("Dry-run quarantine preview (no files moved):");
                println!("  Target : {}", report.path);
                println!("  Rule   : {} ({})", report.rule_id, report.protection_tier);
                println!("  Size   : {} bytes", report.size_bytes);
                println!("  Vault  : {}", quarantine_dir.display());
            }
            return Ok(());
        }

        if !yes {
            let prompt = format!(
                "Quarantine '{}' ({} bytes, rule '{}', tier {:?}) into '{}'? Type 'yes' to confirm: ",
                canonical_target.display(),
                meta.len(),
                finding.rule_id,
                finding.protection_tier,
                quarantine_dir.display()
            );
            if !prompt_confirmation(&prompt)? {
                return Err(RootError::PolicyViolation {
                    reason: "Quarantine cancelled by operator (confirmation not granted)".into(),
                });
            }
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
            associated_agent: Some(finding.target_name.clone()),
        };

        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let nonce = format!("cli-{}-{}-{}", std::process::id(), meta.ino(), now_nanos);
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
        let undo_cmd = format!("root undo {}", tx.transaction_id);

        let report = QuarantineCliReport {
            mode: "quarantined",
            transaction_id: Some(tx.transaction_id.clone()),
            path: canonical_target.display().to_string(),
            quarantine_path: tx.quarantine_path.as_ref().map(|p| p.display().to_string()),
            rule_id: finding.rule_id,
            protection_tier: format!("{:?}", finding.protection_tier),
            size_bytes: meta.len(),
            sha256: tx.verified_sha256.clone(),
            undo_command: Some(undo_cmd.clone()),
        };

        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| RootError::Serialization(e.to_string()))?
            );
        } else {
            println!("Resource quarantined successfully:");
            println!("  Transaction ID : {}", tx.transaction_id);
            println!("  Original Path  : {}", report.path);
            if let Some(ref qp) = report.quarantine_path {
                println!("  Quarantine Path: {}", qp);
            }
            if let Some(ref h) = report.sha256 {
                println!("  SHA-256        : {}", h);
            }
            println!("  Restore Command: {}", undo_cmd);
        }

        Ok(())
    }

    pub fn run_undo(transaction_id: String, json_output: bool) -> Result<()> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        if uid == 0 {
            return Err(RootError::PolicyViolation {
                reason: "Root refuses to execute maintenance operations as UID 0 (root).".into(),
            });
        }

        let (quarantine_dir, journal_dir, lock_path) = user_state_dirs();
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| RootError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        let _lock = AdvisoryLock::acquire(&lock_path)?;

        let journal_path = journal_dir.join("journal.jsonl");
        let mut journal = RecoveryJournal::new(&journal_path)?;
        let latest =
            journal
                .find_latest(&transaction_id)?
                .ok_or_else(|| RootError::TransactionFailed {
                    tx_id: transaction_id.clone(),
                    reason: "No journal record found for transaction".into(),
                })?;

        let scope_root = resolve_scope_root(&latest.original_path)?;
        let boundary =
            FixtureSandbox::with_state_dirs(&scope_root, &quarantine_dir, &journal_dir, uid)?;

        let restored =
            RestorationEngine::restore_resource(&boundary, &mut journal, &transaction_id)?;

        let report = UndoCliReport {
            transaction_id: restored.transaction_id.clone(),
            restored_path: restored.original_path.display().to_string(),
            state: format!("{:?}", restored.state),
        };

        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| RootError::Serialization(e.to_string()))?
            );
        } else {
            println!("Resource restored successfully:");
            println!("  Transaction ID: {}", report.transaction_id);
            println!("  Restored Path : {}", report.restored_path);
        }

        Ok(())
    }

    pub fn run_purge(
        transaction_id: Option<String>,
        all: bool,
        older_than_days: Option<u64>,
        yes: bool,
        json_output: bool,
    ) -> Result<()> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        if uid == 0 {
            return Err(RootError::PolicyViolation {
                reason: "Root refuses to execute maintenance operations as UID 0 (root).".into(),
            });
        }

        if transaction_id.is_none() && !all && older_than_days.is_none() {
            return Err(RootError::InvalidPath(
                "Specify a <TRANSACTION_ID>, '--all', or '--older-than <DAYS>' to purge from the quarantine vault.".into(),
            ));
        }

        let (quarantine_dir, journal_dir, lock_path) = user_state_dirs();
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| RootError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        let _lock = AdvisoryLock::acquire(&lock_path)?;

        let journal_path = journal_dir.join("journal.jsonl");
        let mut journal = RecoveryJournal::new(&journal_path)?;

        let target_ids: Vec<String> = if let Some(tx_id) = transaction_id {
            vec![tx_id]
        } else {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let min_age_secs = older_than_days.map(|d| (d as i64) * 86_400);

            let mut latest_by_tx = std::collections::HashMap::new();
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

        if target_ids.is_empty() {
            if json_output {
                println!("[]");
            } else {
                println!("No verified quarantined items matched purge criteria.");
            }
            return Ok(());
        }

        if !yes {
            let prompt = format!(
                "Permanently purge {} verified item(s) from the quarantine vault? This cannot be undone. Type 'yes' to confirm: ",
                target_ids.len()
            );
            if !prompt_confirmation(&prompt)? {
                return Err(RootError::PolicyViolation {
                    reason: "Purge cancelled by operator (confirmation not granted)".into(),
                });
            }
        }

        let mut reports = Vec::new();
        for tx_id in target_ids {
            let latest =
                journal
                    .find_latest(&tx_id)?
                    .ok_or_else(|| RootError::TransactionFailed {
                        tx_id: tx_id.clone(),
                        reason: "No journal record found for transaction".into(),
                    })?;

            if latest.state != TransactionState::Verified {
                return Err(RootError::InvalidStateTransition {
                    from: format!("{:?}", latest.state),
                    to: "Purged".into(),
                });
            }

            let scope_root = resolve_scope_root(&latest.original_path)?;
            let boundary =
                FixtureSandbox::with_state_dirs(&scope_root, &quarantine_dir, &journal_dir, uid)?;

            let purged =
                QuarantineStore::purge_quarantined_resource(&boundary, &mut journal, &tx_id)?;

            reports.push(PurgeCliReport {
                transaction_id: purged.transaction_id.clone(),
                purged_path: purged
                    .quarantine_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                size_bytes: purged.size_bytes,
                state: format!("{:?}", purged.state),
            });
        }

        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&reports)
                    .map_err(|e| RootError::Serialization(e.to_string()))?
            );
        } else {
            println!(
                "Permanently purged {} verified item(s) from quarantine vault:",
                reports.len()
            );
            for r in &reports {
                println!(
                    "  - {} ({} bytes) -> {}",
                    r.transaction_id, r.size_bytes, r.purged_path
                );
            }
        }

        Ok(())
    }

    #[derive(Debug, Serialize)]
    struct StopOrphanCliReport {
        mode: &'static str,
        pid: u32,
        process_name: String,
        uid: u32,
        ppid: u32,
        start_time_ticks: u64,
        signal: &'static str,
    }

    pub fn run_stop_orphan(pid: u32, dry_run: bool, yes: bool, json_output: bool) -> Result<()> {
        let env = NativeEnvironment::new();
        let uid = env.current_uid();
        if uid == 0 {
            return Err(RootError::PolicyViolation {
                reason: "Root refuses to signal processes as UID 0 (root).".into(),
            });
        }

        let proc_provider = LinuxProcess::new();
        let candidate = proc_provider.inspect_process(pid)?.ok_or_else(|| {
            RootError::Platform(format!("Process {} does not exist or is not readable", pid))
        })?;

        if candidate.identity.real_uid != uid {
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "Ownership mismatch for PID {}: process UID {} != invoking UID {}",
                    pid, candidate.identity.real_uid, uid
                ),
            });
        }

        if !candidate.is_abandoned {
            return Err(RootError::PolicyViolation {
                reason: format!(
                    "PID {} ('{}') is not a corroborated abandoned dev/agent orphan (PPID={}, TTY={}); refusing to signal",
                    pid, candidate.identity.name, candidate.identity.ppid, candidate.identity.tty_nr
                ),
            });
        }

        if dry_run {
            let report = StopOrphanCliReport {
                mode: "dry_run",
                pid,
                process_name: candidate.identity.name,
                uid,
                ppid: candidate.identity.ppid,
                start_time_ticks: candidate.identity.start_time_ticks,
                signal: "SIGTERM (via pidfd_send_signal)",
            };
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| RootError::Serialization(e.to_string()))?
                );
            } else {
                println!("Dry-run orphan stop preview (no signal sent):");
                println!("  PID    : {} ({})", report.pid, report.process_name);
                println!("  PPID   : {} | UID: {}", report.ppid, report.uid);
                println!("  Signal : {}", report.signal);
            }
            return Ok(());
        }

        if !yes {
            let prompt = format!(
                "Send graceful SIGTERM via pidfd to abandoned orphan PID {} ('{}', PPID={})? Type 'yes' to confirm: ",
                pid, candidate.identity.name, candidate.identity.ppid
            );
            if !prompt_confirmation(&prompt)? {
                return Err(RootError::PolicyViolation {
                    reason: "Process stop cancelled by operator (confirmation not granted)".into(),
                });
            }
        }

        proc_provider.terminate_orphaned_gracefully(
            pid,
            uid,
            candidate.identity.start_time_ticks,
        )?;

        let report = StopOrphanCliReport {
            mode: "signaled",
            pid,
            process_name: candidate.identity.name,
            uid,
            ppid: candidate.identity.ppid,
            start_time_ticks: candidate.identity.start_time_ticks,
            signal: "SIGTERM (via pidfd_send_signal)",
        };

        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| RootError::Serialization(e.to_string()))?
            );
        } else {
            println!(
                "Sent graceful SIGTERM via pidfd to orphaned PID {} ({}).",
                report.pid, report.process_name
            );
        }

        Ok(())
    }
}

pub fn run_quarantine(path: PathBuf, dry_run: bool, yes: bool, json_output: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::run_quarantine(path, dry_run, yes, json_output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, dry_run, yes, json_output);
        Err(RootError::PolicyViolation {
            reason: "Guardian quarantine is currently supported only on Linux.".into(),
        })
    }
}

pub fn run_undo(transaction_id: String, json_output: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::run_undo(transaction_id, json_output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (transaction_id, json_output);
        Err(RootError::PolicyViolation {
            reason: "Guardian undo is currently supported only on Linux.".into(),
        })
    }
}

pub fn run_purge(
    transaction_id: Option<String>,
    all: bool,
    older_than_days: Option<u64>,
    yes: bool,
    json_output: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::run_purge(transaction_id, all, older_than_days, yes, json_output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (transaction_id, all, older_than_days, yes, json_output);
        Err(RootError::PolicyViolation {
            reason: "Guardian quarantine purge is currently supported only on Linux.".into(),
        })
    }
}

pub fn run_stop_orphan(pid: u32, dry_run: bool, yes: bool, json_output: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::run_stop_orphan(pid, dry_run, yes, json_output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, dry_run, yes, json_output);
        Err(RootError::PolicyViolation {
            reason: "pidfd orphaned process signaling is supported only on Linux.".into(),
        })
    }
}
