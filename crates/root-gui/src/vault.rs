use std::path::{Path, PathBuf};

pub use root_guardian::{MaintenanceService, PurgeOutcome, VaultEntry};

pub fn list_verified_vault_entries() -> Vec<VaultEntry> {
    MaintenanceService::list_verified_vault_entries()
}

pub fn quarantine_file(path: &Path) -> Result<String, String> {
    MaintenanceService::quarantine_path(path, "gui")
        .map(|o| o.transaction_id)
        .map_err(|e| e.to_string())
}

pub fn undo_transaction(tx_id: &str) -> Result<PathBuf, String> {
    MaintenanceService::undo_transaction(tx_id).map_err(|e| e.to_string())
}

pub fn purge_transaction(tx_id: &str) -> Result<(), String> {
    MaintenanceService::purge_transactions(Some(tx_id), false, None)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn purge_bulk(all: bool, older_than_days: Option<u64>) -> Result<Vec<PurgeOutcome>, String> {
    MaintenanceService::purge_transactions(None, all, older_than_days).map_err(|e| e.to_string())
}
