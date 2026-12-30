//! Lightweight scan-size snapshot persistence and delta calculation ("What grew?").

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::ArtifactGroup;

/// Persisted size snapshot of a completed workstation audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub timestamp_epoch_secs: i64,
    pub total_bytes: u64,
    pub group_sizes: BTreeMap<PathBuf, u64>,
}

/// Growth/shrinkage comparison between two consecutive scan snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanDiff {
    pub previous_timestamp_epoch_secs: i64,
    pub delta_bytes: i64,
    pub top_growers: Vec<(PathBuf, i64)>,
}

impl ScanSnapshot {
    /// Builds a snapshot from the current aggregated `ArtifactGroup` list.
    pub fn from_groups(groups: &[ArtifactGroup]) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut group_sizes = BTreeMap::new();
        let mut total_bytes = 0u64;
        for g in groups {
            let sz = g.total_allocated_bytes.max(g.total_apparent_bytes);
            total_bytes = total_bytes.saturating_add(sz);
            group_sizes.insert(g.root_path.clone(), sz);
        }
        Self {
            timestamp_epoch_secs: now,
            total_bytes,
            group_sizes,
        }
    }

    /// Computes growth relative to an earlier `previous` snapshot.
    pub fn diff_since(&self, previous: &ScanSnapshot) -> ScanDiff {
        let delta_bytes = (self.total_bytes as i128 - previous.total_bytes as i128)
            .clamp(i64::MIN as i128, i64::MAX as i128) as i64;

        let mut growers: Vec<(PathBuf, i64)> = self
            .group_sizes
            .iter()
            .filter_map(|(path, &cur)| {
                let prev = previous.group_sizes.get(path).copied().unwrap_or(0);
                let diff =
                    (cur as i128 - prev as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
                if diff > 0 {
                    Some((path.clone(), diff))
                } else {
                    None
                }
            })
            .collect();

        growers.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        growers.truncate(5);

        ScanDiff {
            previous_timestamp_epoch_secs: previous.timestamp_epoch_secs,
            delta_bytes,
            top_growers: growers,
        }
    }

    /// Default XDG state file path (`$XDG_STATE_HOME/root/scan_history.json`).
    pub fn default_history_path() -> PathBuf {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME").unwrap_or_default();
                PathBuf::from(home).join(".local").join("state")
            });
        base.join("root").join("scan_history.json")
    }

    /// Loads the latest persisted snapshot from `path`, if present and valid.
    pub fn load_latest(path: &Path) -> Option<Self> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    /// Saves this snapshot to `path` with user-private `0600` permissions on Unix.
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_growth_delta_and_roundtrips_json() {
        let prev = ScanSnapshot {
            timestamp_epoch_secs: 100,
            total_bytes: 1_000,
            group_sizes: BTreeMap::from([(PathBuf::from("/tmp/a"), 1_000)]),
        };
        let cur = ScanSnapshot {
            timestamp_epoch_secs: 200,
            total_bytes: 3_500,
            group_sizes: BTreeMap::from([
                (PathBuf::from("/tmp/a"), 2_500),
                (PathBuf::from("/tmp/b"), 1_000),
            ]),
        };
        let diff = cur.diff_since(&prev);
        assert_eq!(diff.delta_bytes, 2_500);
        assert_eq!(diff.top_growers[0], (PathBuf::from("/tmp/a"), 1_500));
        assert_eq!(diff.top_growers[1], (PathBuf::from("/tmp/b"), 1_000));

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("scan_history.json");
        cur.save_to(&file).unwrap();
        assert_eq!(ScanSnapshot::load_latest(&file), Some(cur));
    }
}
