use crate::model::state::ThemePreference;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

/// Subset of user-editable settings persisted to `$XDG_CONFIG_HOME/root/settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedSettings {
    theme: ThemePreference,
    max_traversal_depth: usize,
    max_entries_limit: usize,
    traversal_timeout_seconds: u64,
    notifications_enabled: bool,
    #[serde(default)]
    custom_scan_folders: Vec<PathBuf>,
}

/// Application settings view-model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsViewModel {
    // Appearance
    pub theme: ThemePreference,

    // Inspection Limits
    pub max_traversal_depth: usize,
    pub max_entries_limit: usize,
    pub traversal_timeout_seconds: u64,

    // Privacy & Security Invariants (Read-Only)
    pub metadata_only_enforced: bool,
    pub credential_redaction_enforced: bool,
    pub telemetry_free_enforced: bool,
    pub zero_ai_dependencies_enforced: bool,
    pub unprivileged_user_enforced: bool,

    // Custom Scan Folders (included in Quick Scan)
    #[serde(default)]
    pub custom_scan_folders: Vec<PathBuf>,

    // Notifications
    pub notifications_enabled: bool,
    pub notification_service_available: bool,

    // About
    pub app_name: &'static str,
    pub app_version: &'static str,
    pub license: &'static str,
    pub repository_url: &'static str,
    pub target_platform: &'static str,
}

impl Default for SettingsViewModel {
    fn default() -> Self {
        Self::new()
    }
}

impl SettingsViewModel {
    pub fn new() -> Self {
        Self {
            theme: ThemePreference::SystemDefault,
            max_traversal_depth: 16,
            max_entries_limit: 50_000,
            traversal_timeout_seconds: 60,

            metadata_only_enforced: true,
            credential_redaction_enforced: true,
            telemetry_free_enforced: true,
            zero_ai_dependencies_enforced: true,
            unprivileged_user_enforced: true,

            custom_scan_folders: Vec::new(),

            notifications_enabled: true,
            notification_service_available: true,

            app_name: "Root",
            app_version: env!("CARGO_PKG_VERSION"),
            license: "MIT",
            repository_url: "https://github.com/realmadede/Root",
            target_platform: "Linux (x86_64 / aarch64)",
        }
    }

    /// Sets theme preference.
    pub fn set_theme(&mut self, theme: ThemePreference) {
        self.theme = theme;
    }

    /// Updates traversal budgets within validated safety boundaries.
    pub fn set_inspection_budgets(
        &mut self,
        depth: usize,
        entries: usize,
        timeout: u64,
    ) -> Result<(), &'static str> {
        if !(2..=64).contains(&depth) {
            return Err("Traversal depth must be between 2 and 64.");
        }
        if !(1_000..=250_000).contains(&entries) {
            return Err("Entries limit must be between 1,000 and 250,000.");
        }
        if !(5..=300).contains(&timeout) {
            return Err("Timeout must be between 5s and 300s.");
        }

        self.max_traversal_depth = depth;
        self.max_entries_limit = entries;
        self.traversal_timeout_seconds = timeout;
        Ok(())
    }

    /// Toggles desktop notifications.
    pub fn set_notifications_enabled(&mut self, enabled: bool) {
        self.notifications_enabled = enabled;
    }

    /// Adds a user-chosen folder to Quick Scan (deduplicated).
    pub fn add_custom_folder(&mut self, path: PathBuf) -> bool {
        if !self.custom_scan_folders.contains(&path) {
            self.custom_scan_folders.push(path);
            true
        } else {
            false
        }
    }

    /// Removes a user-chosen folder from Quick Scan.
    pub fn remove_custom_folder(&mut self, path: &PathBuf) {
        self.custom_scan_folders.retain(|p| p != path);
    }

    /// Resolves `$XDG_CONFIG_HOME/root/settings.json` (falling back to `$HOME/.config/root/settings.json`).
    pub fn settings_file_path() -> PathBuf {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME").unwrap_or_default();
                PathBuf::from(home).join(".config")
            });
        base.join("root").join("settings.json")
    }

    /// Loads persisted user preferences from disk if the file exists and is valid.
    pub fn load_from_disk(&mut self) {
        let path = Self::settings_file_path();
        let Ok(content) = fs::read_to_string(&path) else {
            return;
        };
        let Ok(persisted) = serde_json::from_str::<PersistedSettings>(&content) else {
            return;
        };
        self.theme = persisted.theme;
        let _ = self.set_inspection_budgets(
            persisted.max_traversal_depth,
            persisted.max_entries_limit,
            persisted.traversal_timeout_seconds,
        );
        self.notifications_enabled = persisted.notifications_enabled;
        self.custom_scan_folders = persisted.custom_scan_folders;
    }

    /// Saves current user preferences to `$XDG_CONFIG_HOME/root/settings.json` with mode `0o600`.
    pub fn save_to_disk(&self) -> Result<(), String> {
        let path = Self::settings_file_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let persisted = PersistedSettings {
            theme: self.theme,
            max_traversal_depth: self.max_traversal_depth,
            max_entries_limit: self.max_entries_limit,
            traversal_timeout_seconds: self.traversal_timeout_seconds,
            notifications_enabled: self.notifications_enabled,
            custom_scan_folders: self.custom_scan_folders.clone(),
        };
        let json = serde_json::to_string_pretty(&persisted).map_err(|e| e.to_string())?;
        fs::write(&path, json).map_err(|e| e.to_string())?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }

        Ok(())
    }
}
