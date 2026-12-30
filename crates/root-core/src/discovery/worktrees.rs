//! Deterministic Git worktree analyzer for spare checkouts left by AI coding agents
//! (e.g. `.claude/worktrees/*`, Codex, Antigravity sandboxes, and `git worktree`).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Deterministic safety verdict for a spare Git worktree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorktreeVerdict {
    /// Clean working tree and branch is merged into the repository's HEAD/default branch.
    SafeMerged,
    /// Worktree directory is missing on disk; only git's administrative record remains.
    StaleRecord,
    /// Contains uncommitted changes, unmerged commits, or could not be verified safely.
    KeepDirtyOrUnmerged,
}

/// Analyzed metadata for a single spare Git worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeEntry {
    pub path: PathBuf,
    pub branch: Option<String>,
    pub verdict: WorktreeVerdict,
    pub dirty_files_count: usize,
    pub reason: String,
}

pub struct WorktreeAnalyzer;

impl WorktreeAnalyzer {
    /// Lists and classifies all secondary (non-main) worktrees attached to `repo_root`.
    pub fn scan_repo(repo_root: &Path) -> Vec<WorktreeEntry> {
        let Ok(out) = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["worktree", "list", "--porcelain"])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed = parse_porcelain_worktrees(&stdout);
        if parsed.len() <= 1 {
            return Vec::new();
        }

        let merged_branches = merged_branch_names(repo_root);

        // Skip index 0 (the primary checkout)
        parsed
            .into_iter()
            .skip(1)
            .map(|(path, branch)| classify_worktree(path, branch, &merged_branches))
            .collect()
    }
}

fn parse_porcelain_worktrees(stdout: &str) -> Vec<(PathBuf, Option<String>)> {
    let mut results = Vec::new();
    let mut current_path: Option<PathBuf> = None;
    let mut current_branch: Option<String> = None;

    for line in stdout.lines() {
        if let Some(p) = line.strip_prefix("worktree ") {
            if let Some(prev) = current_path.take() {
                results.push((prev, current_branch.take()));
            }
            current_path = Some(PathBuf::from(p.trim()));
            current_branch = None;
        } else if let Some(b) = line.strip_prefix("branch ") {
            let short = b
                .trim()
                .strip_prefix("refs/heads/")
                .unwrap_or(b.trim())
                .to_string();
            current_branch = Some(short);
        }
    }
    if let Some(prev) = current_path.take() {
        results.push((prev, current_branch.take()));
    }
    results
}

fn merged_branch_names(repo_root: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["branch", "--merged", "HEAD", "--format=%(refname:short)"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn classify_worktree(
    path: PathBuf,
    branch: Option<String>,
    merged_branches: &[String],
) -> WorktreeEntry {
    if !path.exists() {
        return WorktreeEntry {
            path,
            branch,
            verdict: WorktreeVerdict::StaleRecord,
            dirty_files_count: 0,
            reason: "Worktree directory is already absent; safe to prune git record".to_string(),
        };
    }

    let status_out = Command::new("git")
        .arg("-C")
        .arg(&path)
        .args(["status", "--porcelain"])
        .output();
    let dirty_files_count = match status_out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count(),
        _ => {
            return WorktreeEntry {
                path,
                branch,
                verdict: WorktreeVerdict::KeepDirtyOrUnmerged,
                dirty_files_count: 0,
                reason: "Could not verify git status cleanly".to_string(),
            };
        }
    };

    if dirty_files_count > 0 {
        return WorktreeEntry {
            path,
            branch,
            verdict: WorktreeVerdict::KeepDirtyOrUnmerged,
            dirty_files_count,
            reason: format!("{} uncommitted change(s) present", dirty_files_count),
        };
    }

    let is_merged = branch
        .as_ref()
        .is_some_and(|b| merged_branches.iter().any(|m| m == b));
    if is_merged {
        WorktreeEntry {
            path,
            branch,
            verdict: WorktreeVerdict::SafeMerged,
            dirty_files_count: 0,
            reason: "Clean working tree and branch is merged into HEAD".to_string(),
        }
    } else {
        WorktreeEntry {
            path,
            branch,
            verdict: WorktreeVerdict::KeepDirtyOrUnmerged,
            dirty_files_count: 0,
            reason: "Branch has unmerged commits or detached HEAD".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_porcelain_worktree_blocks() {
        let sample = "worktree /tmp/repo\nHEAD abcdef\nbranch refs/heads/main\n\nworktree /tmp/repo/.claude/worktrees/feat\nHEAD 123456\nbranch refs/heads/feat\n";
        let parsed = parse_porcelain_worktrees(sample);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, PathBuf::from("/tmp/repo"));
        assert_eq!(parsed[0].1.as_deref(), Some("main"));
        assert_eq!(
            parsed[1].0,
            PathBuf::from("/tmp/repo/.claude/worktrees/feat")
        );
        assert_eq!(parsed[1].1.as_deref(), Some("feat"));
    }
}
