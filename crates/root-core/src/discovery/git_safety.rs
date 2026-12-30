use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Result of checking the enclosing Git working tree for a candidate path (FR-07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitWorktreeStatus {
    /// Path does not reside inside any Git repository.
    NotAGitRepo,
    /// Enclosing Git repository has a clean working tree (`git status --porcelain` is empty).
    Clean,
    /// Enclosing Git repository has uncommitted, staged, conflicted, or untracked changes.
    Dirty { repo_root: PathBuf, reason: String },
    /// Git status could not be determined (e.g., `git` unavailable or unreadable repo).
    Unknown { reason: String },
}

/// Per-discovery-pass cache avoiding repeated `git status` invocations for files
/// residing inside the same repository.
#[derive(Debug, Default)]
pub struct GitSafetyCache {
    repo_status: HashMap<PathBuf, GitWorktreeStatus>,
}

impl GitSafetyCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Walks ancestor directories of `path` looking for a `.git` entry (directory or worktree file)
    /// without following symbolic links on `.git`.
    pub fn find_enclosing_git_root(path: &Path) -> Option<PathBuf> {
        let mut current = if path.is_dir() {
            Some(path)
        } else {
            path.parent()
        };

        while let Some(dir) = current {
            let dot_git = dir.join(".git");
            if let Ok(meta) = std::fs::symlink_metadata(&dot_git) {
                if !meta.file_type().is_symlink() {
                    return Some(dir.to_path_buf());
                }
            }
            current = dir.parent();
        }
        None
    }

    /// Checks whether `path` resides inside a dirty Git working tree.
    ///
    /// Uses `git --no-optional-locks status --porcelain` so inspection never creates or
    /// updates `.git/index.lock` on the repository.
    pub fn check_path(&mut self, path: &Path) -> GitWorktreeStatus {
        let Some(repo_root) = Self::find_enclosing_git_root(path) else {
            return GitWorktreeStatus::NotAGitRepo;
        };

        if let Some(cached) = self.repo_status.get(&repo_root) {
            return cached.clone();
        }

        let status = Self::probe_repo_status(&repo_root);
        self.repo_status.insert(repo_root, status.clone());
        status
    }

    fn probe_repo_status(repo_root: &Path) -> GitWorktreeStatus {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .arg("--no-optional-locks")
            .args(["status", "--porcelain"])
            .output();

        match output {
            Ok(out) if out.status.success() => {
                if out.stdout.iter().any(|b| !b.is_ascii_whitespace()) {
                    GitWorktreeStatus::Dirty {
                        repo_root: repo_root.to_path_buf(),
                        reason: format!(
                            "Enclosing Git repository '{}' has uncommitted or untracked changes",
                            repo_root.display()
                        ),
                    }
                } else {
                    GitWorktreeStatus::Clean
                }
            }
            Ok(out) => GitWorktreeStatus::Unknown {
                reason: format!(
                    "git status exited with status {} for '{}'",
                    out.status,
                    repo_root.display()
                ),
            },
            Err(err) => GitWorktreeStatus::Unknown {
                reason: format!(
                    "Unable to invoke git for '{}': {}",
                    repo_root.display(),
                    err
                ),
            },
        }
    }
}
