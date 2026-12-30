use crate::model::navigation::NavigationItem;
use crate::model::state::{AppState, ScanExecutionState};
use crate::view_model::{
    ActivityViewModel, AgentsViewModel, OverviewViewModel, ProcessesViewModel, ResourcesViewModel,
    ScheduleViewModel, SettingsViewModel,
};
use crate::worker::{CancellationToken, InspectionWorker, WorkerMessage};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread::JoinHandle;

/// Central application controller coordinating view-models, background workers, and UI state.
pub struct RootAppController {
    pub state: AppState,
    pub overview_vm: OverviewViewModel,
    pub resources_vm: ResourcesViewModel,
    pub agents_vm: AgentsViewModel,
    pub processes_vm: ProcessesViewModel,
    pub activity_vm: ActivityViewModel,
    pub schedule_vm: ScheduleViewModel,
    pub settings_vm: SettingsViewModel,

    worker_sender: Sender<WorkerMessage>,
    worker_receiver: Receiver<WorkerMessage>,
    current_token: Option<CancellationToken>,
    active_worker_handle: Option<JoinHandle<()>>,
    monitor_token: Option<CancellationToken>,
    monitor_handle: Option<JoinHandle<()>>,
    pub activity_dirty: bool,
}

impl Default for RootAppController {
    fn default() -> Self {
        Self::new()
    }
}

impl RootAppController {
    pub fn new() -> Self {
        let (tx, rx) = channel();

        let mut controller = Self {
            state: AppState::default(),
            overview_vm: OverviewViewModel::default(),
            resources_vm: ResourcesViewModel::new(),
            agents_vm: AgentsViewModel::new(),
            processes_vm: ProcessesViewModel::new(),
            activity_vm: ActivityViewModel::new(),
            schedule_vm: ScheduleViewModel::new(),
            settings_vm: SettingsViewModel::new(),

            worker_sender: tx,
            worker_receiver: rx,
            current_token: None,
            active_worker_handle: None,
            monitor_token: None,
            monitor_handle: None,
            activity_dirty: false,
        };

        // Load persisted appearance/budget preferences and initialize system telemetry
        controller.settings_vm.load_from_disk();
        controller.refresh_all();
        controller
    }

    /// Navigates to a specific section.
    pub fn navigate_to(&mut self, item: NavigationItem) {
        self.state.navigation.navigate_to(item);
    }

    /// Refreshes all system-level telemetry and status across tabs.
    pub fn refresh_all(&mut self) {
        self.overview_vm.refresh_system_metrics(Path::new("/"));
        self.processes_vm.refresh();
        self.schedule_vm.refresh_from_system();
    }

    /// Triggers an asynchronous inspection of target path.
    pub fn start_scan(&mut self, target_path: PathBuf) -> u64 {
        self.start_multi_scan(vec![target_path])
    }

    /// Triggers a one-click audit across all detected AI coding agent, ML model,
    /// developer package-cache, user-defined custom folders, and `~/.config/root/rules.d/` roots.
    pub fn start_default_audit(&mut self) -> Result<u64, String> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "HOME environment variable is not set".to_string())?;
        let mut roots = root_core::default_audit_roots(&home);
        for custom in &self.settings_vm.custom_scan_folders {
            if custom.exists() && !roots.contains(custom) {
                roots.push(custom.clone());
            }
        }
        let user_rules = root_core::discovery::load_user_rules_from_dir(
            &root_core::discovery::default_user_rules_dir(),
        );
        for spec in &user_rules {
            if let Some(resolved) = root_core::discovery::resolve_custom_rule_path(spec, &home) {
                if !roots.contains(&resolved) {
                    roots.push(resolved);
                }
            }
        }
        if roots.is_empty() {
            return Err(
                "No default agent or package-cache directories found under HOME".to_string(),
            );
        }
        Ok(self.start_multi_scan(roots))
    }

    /// Triggers an asynchronous inspection across multiple target roots.
    pub fn start_multi_scan(&mut self, target_paths: Vec<PathBuf>) -> u64 {
        self.cancel_scan();

        let gen = self.state.next_generation();
        let token = CancellationToken::new();
        self.current_token = Some(token.clone());

        let label = target_paths
            .first()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "Workstation Audit".to_string());

        self.state.scan_state = ScanExecutionState::Scanning {
            generation: gen,
            current_path: label,
            entries_examined: 0,
        };

        let handle = InspectionWorker::spawn_multi_scan(
            target_paths,
            gen,
            token,
            self.worker_sender.clone(),
        );
        self.active_worker_handle = Some(handle);

        gen
    }

    /// Cancels currently running scan, if any.
    pub fn cancel_scan(&mut self) {
        if let Some(token) = self.current_token.take() {
            token.cancel();
        }
        if matches!(self.state.scan_state, ScanExecutionState::Scanning { .. }) {
            self.state.scan_state = ScanExecutionState::Cancelled {
                generation: self.state.current_generation,
            };
        }
    }

    /// Starts real Mode C live monitoring on a background worker thread.
    pub fn start_live_monitoring(&mut self) -> Result<(), String> {
        self.stop_live_monitoring();
        let scope = self.activity_vm.validate_scope()?;
        self.activity_vm.start()?;

        let token = CancellationToken::new();
        self.monitor_token = Some(token.clone());
        let handle = InspectionWorker::spawn_monitor(scope, token, self.worker_sender.clone());
        self.monitor_handle = Some(handle);
        self.activity_dirty = true;
        Ok(())
    }

    /// Stops the active Mode C live monitoring worker thread cleanly.
    pub fn stop_live_monitoring(&mut self) {
        if let Some(token) = self.monitor_token.take() {
            token.cancel();
        }
        if let Some(handle) = self.monitor_handle.take() {
            let _ = handle.join();
        }
        self.activity_vm.stop();
        self.activity_dirty = true;
    }

    /// Polls pending worker messages from background threads and updates view models.
    /// Employs generation fencing to guarantee stale results never overwrite newer state.
    pub fn poll_worker_messages(&mut self) {
        while let Ok(msg) = self.worker_receiver.try_recv() {
            self.handle_worker_message(msg);
        }
    }

    /// Processes a single message from a background worker with generation fencing.
    pub fn handle_worker_message(&mut self, msg: WorkerMessage) {
        match msg {
            WorkerMessage::ScanProgress {
                generation,
                entries_examined,
                current_path,
            } => {
                // Fencing: ignore if superseded
                if self.state.is_generation_current(generation) {
                    self.state.scan_state = ScanExecutionState::Scanning {
                        generation,
                        current_path,
                        entries_examined,
                    };
                }
            }
            WorkerMessage::ScanComplete {
                generation,
                findings,
                total_bytes,
                duration_ms,
            } => {
                if self.state.is_generation_current(generation) {
                    // Update resources view model
                    self.resources_vm.load_findings(&findings);

                    // Update agents view model
                    self.agents_vm.update_from_findings(&findings);

                    // Update overview summary
                    let detected = self.agents_vm.detected_count();
                    let active = self
                        .agents_vm
                        .visible_cards()
                        .iter()
                        .filter(|a| a.status == crate::view_model::AgentStatus::Active)
                        .count();
                    self.overview_vm.update_discovery_summary(
                        detected,
                        active,
                        findings.len(),
                        total_bytes,
                    );

                    self.state.scan_state = ScanExecutionState::Completed {
                        generation,
                        total_items: findings.len(),
                        total_bytes,
                        duration_ms,
                    };
                }
            }
            WorkerMessage::ScanCancelled { generation } => {
                if self.state.is_generation_current(generation) {
                    self.state.scan_state = ScanExecutionState::Cancelled { generation };
                }
            }
            WorkerMessage::ScanFailed { generation, error } => {
                if self.state.is_generation_current(generation) {
                    self.state.scan_state = ScanExecutionState::Failed {
                        generation,
                        error: error.clone(),
                    };
                    self.state.active_error = Some(error);
                }
            }
            WorkerMessage::MonitorEvent(ev) => {
                self.activity_vm.push_event(&ev);
                self.activity_dirty = true;
            }
            WorkerMessage::MonitorStopped { reason } => {
                self.activity_vm.stop();
                if let Some(err) = reason {
                    self.state.active_error = Some(err);
                }
                self.activity_dirty = true;
            }
        }
    }

    /// Graceful application shutdown handler.
    pub fn shutdown(&mut self) {
        self.cancel_scan();
        self.stop_live_monitoring();
        if let Some(handle) = self.active_worker_handle.take() {
            let _ = handle.join();
        }
    }
}
