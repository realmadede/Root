use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::{
    finding::DiscoveryFinding,
    target::{DiscoveryTargetId, TargetKind},
};
use crate::model::{ProtectionTier, ResourceCategory};
use serde::{Deserialize, Serialize};

/// A logical, user-actionable artifact group (e.g. an entire `target/` build tree,
/// `node_modules/`, or `~/.gemini/antigravity/brain/<uuid>/scratch` directory) aggregated
/// from individual file-level discovery findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGroup {
    pub root_path: PathBuf,
    pub target_id: DiscoveryTargetId,
    pub target_name: String,
    pub target_kind: TargetKind,
    pub rule_id: String,
    pub category: ResourceCategory,
    pub protection_tier: ProtectionTier,
    pub total_apparent_bytes: u64,
    pub total_allocated_bytes: u64,
    pub entry_count: usize,
    pub newest_mtime_epoch_secs: i64,
    pub evidence_summary: String,
    pub is_quarantinable: bool,
}

impl ArtifactGroup {
    /// Aggregates file-level discovery findings into deduplicated, logical artifact roots
    /// sorted descending by physical allocated bytes.
    ///
    /// Safety invariant: if any finding inside a group is `StrictlyProtected` or
    /// `NonActionable`, the entire group conservatively inherits that stricter protection tier.
    pub fn aggregate(findings: &[DiscoveryFinding]) -> Vec<Self> {
        struct Accumulator {
            group: ArtifactGroup,
            seen_inodes: HashSet<(u64, u64)>,
        }

        let mut map: HashMap<PathBuf, Accumulator> = HashMap::new();

        for f in findings {
            let root_path = derive_artifact_root(&f.location.path, &f.rule_id);
            let dev = f.location.device_id;
            let ino = f.location.inode;

            let acc = map.entry(root_path.clone()).or_insert_with(|| Accumulator {
                group: ArtifactGroup {
                    root_path,
                    target_id: f.target_id,
                    target_name: f.target_name.clone(),
                    target_kind: f.target_kind,
                    rule_id: f.rule_id.clone(),
                    category: f.category,
                    protection_tier: f.protection_tier,
                    total_apparent_bytes: 0,
                    total_allocated_bytes: 0,
                    entry_count: 0,
                    newest_mtime_epoch_secs: f.metadata.mtime_epoch_secs,
                    evidence_summary: f.evidence_explanation.clone(),
                    is_quarantinable: false,
                },
                seen_inodes: HashSet::new(),
            });

            acc.group.entry_count += 1;
            if f.metadata.mtime_epoch_secs > acc.group.newest_mtime_epoch_secs {
                acc.group.newest_mtime_epoch_secs = f.metadata.mtime_epoch_secs;
            }

            // Conservative tier merge: stricter protection always wins
            acc.group.protection_tier = stricter_tier(acc.group.protection_tier, f.protection_tier);

            let is_new_inode = if dev != 0 || ino != 0 {
                acc.seen_inodes.insert((dev, ino))
            } else {
                true
            };
            if is_new_inode {
                acc.group.total_apparent_bytes = acc
                    .group
                    .total_apparent_bytes
                    .saturating_add(f.metadata.storage.bytes);
                acc.group.total_allocated_bytes = acc
                    .group
                    .total_allocated_bytes
                    .saturating_add(f.metadata.storage.allocated_bytes);
            }
        }

        let mut groups: Vec<ArtifactGroup> = map
            .into_values()
            .map(|mut acc| {
                acc.group.is_quarantinable = matches!(
                    acc.group.protection_tier,
                    ProtectionTier::UserConfirmRequired
                        | ProtectionTier::ObsoleteTransient
                        | ProtectionTier::SafeRecoverable
                );
                acc.group
            })
            .collect();

        groups.sort_by(|a, b| {
            b.total_allocated_bytes
                .cmp(&a.total_allocated_bytes)
                .then_with(|| b.total_apparent_bytes.cmp(&a.total_apparent_bytes))
                .then_with(|| a.root_path.cmp(&b.root_path))
        });

        groups
    }
}

fn tier_strictness(tier: ProtectionTier) -> u8 {
    match tier {
        ProtectionTier::StrictlyProtected => 4,
        ProtectionTier::NonActionable => 3,
        ProtectionTier::UserConfirmRequired => 2,
        ProtectionTier::ObsoleteTransient => 1,
        ProtectionTier::SafeRecoverable => 0,
    }
}

fn stricter_tier(a: ProtectionTier, b: ProtectionTier) -> ProtectionTier {
    if tier_strictness(a) >= tier_strictness(b) {
        a
    } else {
        b
    }
}

/// Derives the logical directory root for known multi-file artifact patterns so users see
/// one actionable entry (`.../target`, `.../brain/<uuid>/scratch`, `~/.npm/_cacache`)
/// instead of thousands of individual build objects.
pub fn derive_artifact_root(path: &Path, rule_id: &str) -> PathBuf {
    let markers: &[&str] = match rule_id {
        "rust-target" => &["target"],
        "node-modules" => &["node_modules"],
        "dev-server-cache" => &[".vite", ".next", ".nuxt", ".turbo", ".parcel-cache"],
        "python-venv" => &[".venv", "venv"],
        "python-pycache" => &["__pycache__"],
        "antigravity-scratch" => &["scratch"],
        "npm-cache" => &["_cacache"],
        "pip-cache" => &["pip"],
        "cargo-cache" => &["cache"],
        "pnpm-store" => &["pnpm-store", "store"],
        _ => &[],
    };

    if !markers.is_empty() {
        let mut current = Some(path);
        while let Some(p) = current {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if markers.contains(&name) {
                    return p.to_path_buf();
                }
            }
            current = p.parent();
        }
    }

    // Group Claude session-env/<uuid> directories by UUID folder
    if rule_id == "claude-session-env" {
        let mut current = Some(path);
        while let Some(p) = current {
            if let Some(parent_name) = p
                .parent()
                .and_then(|par| par.file_name())
                .and_then(|n| n.to_str())
            {
                if parent_name == "session-env" {
                    return p.to_path_buf();
                }
            }
            current = p.parent();
        }
    }

    path.to_path_buf()
}

/// Returns all existing standard Linux AI coding agent, ML model cache, and
/// developer package-cache directories under `home` for one-click workstation audits.
pub fn default_audit_roots(home: &Path) -> Vec<PathBuf> {
    let candidates = [
        home.join(".gemini"),
        home.join(".claude"),
        home.join(".codex"),
        home.join(".cache").join("openai"),
        home.join(".cache").join("huggingface").join("hub"),
        home.join(".ollama").join("models"),
        home.join(".cache").join("whisper"),
        home.join(".cache").join("torch"),
        home.join(".cache").join("ms-playwright"),
        home.join(".cache").join("puppeteer"),
        home.join(".cargo").join("registry").join("cache"),
        home.join(".npm").join("_cacache"),
        home.join(".cache").join("pip"),
        home.join(".cache").join("uv"),
        home.join(".cache").join("yarn"),
        home.join(".local").join("share").join("pnpm").join("store"),
    ];

    candidates.into_iter().filter(|p| p.exists()).collect()
}
