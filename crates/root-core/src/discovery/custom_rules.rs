//! Declarative user-defined JSON rule loader (`~/.config/root/rules.d/*.json`).
//!
//! Inspired by Kudu's plain-JSON rule model while enforcing Root's strict
//! unprivileged safety boundaries: rules cannot target system roots (`/etc`,
//! `/usr`, `/boot`, `/sys`, `/proc`, `/dev`) or weaken `StrictlyProtected` paths.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// A single user-defined JSON cleaning rule stored under `~/.config/root/rules.d/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRuleSpec {
    pub id: String,
    pub name: String,
    /// Relative or home-relative path pattern (e.g. `"~/.cache/my-tool"`).
    pub path: String,
    #[serde(default)]
    pub description: String,
    /// Optional process binary name to guard against while running.
    #[serde(default)]
    pub running_process: Option<String>,
}

/// Returns the default XDG user rules directory (`$XDG_CONFIG_HOME/root/rules.d`).
pub fn default_user_rules_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = std::env::var_os("HOME").unwrap_or_default();
            PathBuf::from(home).join(".config")
        });
    base.join("root").join("rules.d")
}

/// Returns true if a rule path targets a prohibited OS system prefix.
fn is_prohibited_system_target(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed.contains("..") {
        return true;
    }
    const FORBIDDEN: &[&str] = &[
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/sys", "/proc", "/dev",
        "/root", "/var/lib",
    ];
    FORBIDDEN
        .iter()
        .any(|prefix| trimmed == *prefix || trimmed.starts_with(&format!("{}/", prefix)))
}

/// Loads all valid, safe `CustomRuleSpec` entries from `*.json` files in `dir`.
/// Invalid JSON files or rules targeting prohibited system paths are safely skipped.
pub fn load_user_rules_from_dir(dir: &Path) -> Vec<CustomRuleSpec> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten().take(256) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if let Ok(list) = serde_json::from_str::<Vec<CustomRuleSpec>>(&raw) {
            for spec in list {
                if !spec.id.trim().is_empty() && !is_prohibited_system_target(&spec.path) {
                    out.push(spec);
                }
            }
        } else if let Ok(single) = serde_json::from_str::<CustomRuleSpec>(&raw) {
            if !single.id.trim().is_empty() && !is_prohibited_system_target(&single.path) {
                out.push(single);
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Expands a leading `~/` against `home` and returns the resolved path if it exists.
pub fn resolve_custom_rule_path(spec: &CustomRuleSpec, home: &Path) -> Option<PathBuf> {
    let trimmed = spec.path.trim();
    if is_prohibited_system_target(trimmed) {
        return None;
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(trimmed)
    };
    if expanded.exists() {
        Some(expanded)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_safe_json_rules_and_rejects_system_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("rules.d");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("dev.json"),
            r#"[
                {"id": "my-cache", "name": "My Tool Cache", "path": "~/.cache/my-tool"},
                {"id": "bad-etc", "name": "Bad", "path": "/etc/passwd"},
                {"id": "bad-traversal", "name": "Bad2", "path": "~/../etc"}
            ]"#,
        )
        .unwrap();

        let loaded = load_user_rules_from_dir(&rules_dir);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "my-cache");
    }
}
