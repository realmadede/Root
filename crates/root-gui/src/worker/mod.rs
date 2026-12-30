use root_core::discovery::{DiscoveryContext, DiscoveryEngine, DiscoveryFilter, DiscoveryFinding};
use root_core::model::{FindingTarget, MonitorEvent, MonitorScope, ProposedAction, ProtectionTier};
use root_guardian::GuardianPolicy;
use root_platform::traits::{EnvironmentProvider, ProcessProvider, ResourceAccountant};
use root_platform::{
    NativeAccountant, NativeEnvironment, NativeFilesystem, NativeMonitorSession, NativeProcess,
    TraversalOptions,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Cancellation token shared between UI thread and background workers.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn reset(&self) {
        self.cancelled.store(false, Ordering::SeqCst);
    }
}

/// Messages streamed from background workers to the UI thread.
#[derive(Debug, Clone)]
pub enum WorkerMessage {
    /// Incremental scan progress update.
    ScanProgress {
        generation: u64,
        entries_examined: usize,
        current_path: String,
    },
    /// Scan completed with findings.
    ScanComplete {
        generation: u64,
        findings: Vec<DiscoveryFinding>,
        total_bytes: u64,
        duration_ms: u64,
    },
    /// Scan was cancelled before completion.
    ScanCancelled { generation: u64 },
    /// Scan encountered an error.
    ScanFailed { generation: u64, error: String },
    /// Live Mode C monitoring event streamed from the background watcher.
    MonitorEvent(MonitorEvent),
    /// Live Mode C monitoring session stopped or encountered an error.
    MonitorStopped { reason: Option<String> },
}

/// Background inspection worker orchestrating safe, non-blocking traversal.
pub struct InspectionWorker;

impl InspectionWorker {
    /// Spawns an asynchronous background scan thread for a single directory.
    pub fn spawn_scan(
        target_path: PathBuf,
        generation: u64,
        token: CancellationToken,
        sender: Sender<WorkerMessage>,
    ) -> JoinHandle<()> {
        Self::spawn_multi_scan(vec![target_path], generation, token, sender)
    }

    /// Spawns an asynchronous background audit across one or more target roots with
    /// incremental `ScanProgress` updates, cancellation, and stale-result fencing.
    pub fn spawn_multi_scan(
        target_paths: Vec<PathBuf>,
        generation: u64,
        token: CancellationToken,
        sender: Sender<WorkerMessage>,
    ) -> JoinHandle<()> {
        thread::spawn(move || {
            let start = std::time::Instant::now();

            if token.is_cancelled() {
                let _ = sender.send(WorkerMessage::ScanCancelled { generation });
                return;
            }

            let existing_roots: Vec<PathBuf> =
                target_paths.into_iter().filter(|p| p.exists()).collect();
            if existing_roots.is_empty() {
                let _ = sender.send(WorkerMessage::ScanFailed {
                    generation,
                    error: "No target paths exist to scan".to_string(),
                });
                return;
            }

            let env = NativeEnvironment::new();
            let fs = NativeFilesystem::new();
            let proc_provider = NativeProcess::new();
            let accountant = NativeAccountant::new();
            let policy = GuardianPolicy::new();

            let current_uid = env.current_uid();
            let capabilities = match accountant.get_capabilities() {
                Ok(caps) => caps,
                Err(e) => {
                    let _ = sender.send(WorkerMessage::ScanFailed {
                        generation,
                        error: e.to_string(),
                    });
                    return;
                }
            };

            // Collect active processes
            let mut active_processes = Vec::new();
            if let Ok(pids) = proc_provider.list_pids() {
                for pid in pids {
                    if let Ok(Some(candidate)) = proc_provider.inspect_process(pid) {
                        active_processes.push(candidate);
                    }
                }
            }

            let traversal_options = TraversalOptions {
                max_depth: 16,
                max_entries: 50_000,
                allow_cross_device: false,
                timeout: Some(std::time::Duration::from_secs(60)),
            };

            let mut all_entries = Vec::new();
            let mut total_skipped = 0u64;
            let mut all_complete = true;
            let mut first_incomplete_reason = None;

            for root in &existing_roots {
                if token.is_cancelled() {
                    let _ = sender.send(WorkerMessage::ScanCancelled { generation });
                    return;
                }
                let _ = sender.send(WorkerMessage::ScanProgress {
                    generation,
                    entries_examined: all_entries.len(),
                    current_path: root.display().to_string(),
                });

                match fs.traverse(root, &traversal_options) {
                    Ok(outcome) => {
                        total_skipped += outcome.metrics.skipped_count;
                        if !outcome.metrics.is_complete {
                            all_complete = false;
                            if first_incomplete_reason.is_none() {
                                first_incomplete_reason = outcome.metrics.incomplete_reason;
                            }
                        }
                        for (idx, entry) in outcome.entries.into_iter().enumerate() {
                            if idx % 500 == 0 {
                                if token.is_cancelled() {
                                    let _ =
                                        sender.send(WorkerMessage::ScanCancelled { generation });
                                    return;
                                }
                                let _ = sender.send(WorkerMessage::ScanProgress {
                                    generation,
                                    entries_examined: all_entries.len(),
                                    current_path: entry.path.to_string_lossy().to_string(),
                                });
                            }
                            all_entries.push((entry.path, entry.metadata, entry.dev, entry.ino));
                        }
                    }
                    Err(e) => {
                        if existing_roots.len() == 1 {
                            let _ = sender.send(WorkerMessage::ScanFailed {
                                generation,
                                error: e.to_string(),
                            });
                            return;
                        }
                    }
                }
            }

            if token.is_cancelled() {
                let _ = sender.send(WorkerMessage::ScanCancelled { generation });
                return;
            }

            let filter = DiscoveryFilter::default();
            let ctx = DiscoveryContext {
                root_paths: existing_roots,
                filter: &filter,
                current_uid,
                active_processes: &active_processes,
                capabilities,
                skipped_count: total_skipped,
                is_complete: all_complete,
                incomplete_reason: first_incomplete_reason,
            };

            match DiscoveryEngine::evaluate_findings(
                &all_entries,
                &ctx,
                &|target: &FindingTarget,
                  tier: ProtectionTier,
                  action: ProposedAction,
                  uid: u32| { policy.evaluate(target, tier, action, uid) },
            ) {
                Ok(report) => {
                    let total_bytes: u64 = report.summary.reclaimable_bytes_estimate;
                    let duration_ms = start.elapsed().as_millis() as u64;

                    let _ = sender.send(WorkerMessage::ScanComplete {
                        generation,
                        findings: report.findings,
                        total_bytes,
                        duration_ms,
                    });
                }
                Err(e) => {
                    let _ = sender.send(WorkerMessage::ScanFailed {
                        generation,
                        error: e.to_string(),
                    });
                }
            }
        })
    }

    /// Spawns a non-blocking Mode C live monitoring thread backed by `NativeMonitorSession`.
    pub fn spawn_monitor(
        scope: MonitorScope,
        token: CancellationToken,
        sender: Sender<WorkerMessage>,
    ) -> JoinHandle<()> {
        thread::spawn(move || {
            let uid = NativeEnvironment::new().current_uid();
            let mut session = match NativeMonitorSession::new(scope, uid) {
                Ok(s) => s,
                Err(e) => {
                    let _ = sender.send(WorkerMessage::MonitorStopped {
                        reason: Some(e.to_string()),
                    });
                    return;
                }
            };

            if let Err(e) = session.start() {
                let _ = sender.send(WorkerMessage::MonitorStopped {
                    reason: Some(e.to_string()),
                });
                return;
            }

            while !token.is_cancelled() {
                match session.poll_events() {
                    Ok(events) => {
                        for ev in events {
                            if sender.send(WorkerMessage::MonitorEvent(ev)).is_err() {
                                let _ = session.stop();
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = session.stop();
                        let _ = sender.send(WorkerMessage::MonitorStopped {
                            reason: Some(e.to_string()),
                        });
                        return;
                    }
                }
                thread::sleep(Duration::from_millis(250));
            }

            let _ = session.stop();
            let _ = sender.send(WorkerMessage::MonitorStopped { reason: None });
        })
    }
}
