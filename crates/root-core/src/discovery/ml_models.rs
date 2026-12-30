//! Deterministic local ML model cache scanner (Hugging Face, Ollama, Whisper, PyTorch).
//!
//! Operates strictly on filesystem metadata (`stat` sizes, `mtime`, `atime`) and
//! Ollama JSON manifest references — never reads model weights or private files.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Minimum seconds after download (`mtime`) before a later `atime` counts as real usage.
const USED_AFTER_DOWNLOAD_SECS: u64 = 3_600;

/// Metadata summary for a single locally cached ML model or dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlModelEntry {
    pub provider: String,
    pub name: String,
    pub path: PathBuf,
    pub total_bytes: u64,
    /// Bytes owned exclusively by this model (shared Ollama layers excluded).
    pub exclusive_bytes: u64,
    pub used_since_download: bool,
    pub downloaded_days_ago: Option<u64>,
}

/// Aggregated report of locally cached ML models across supported Linux toolchains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlModelReport {
    pub total_bytes: u64,
    pub unused_bytes: u64,
    pub usage_tracking_reliable: bool,
    pub models: Vec<MlModelEntry>,
}

pub struct MlModelScanner;

impl MlModelScanner {
    /// Scans standard Linux ML model caches under `home`.
    pub fn scan(home: &Path) -> MlModelReport {
        let mut models = Vec::new();
        scan_huggingface(home, &mut models);
        scan_simple_dir(home.join(".cache/whisper"), "Whisper", &mut models);
        scan_simple_dir(home.join(".cache/torch/hub"), "PyTorch", &mut models);
        scan_ollama(home, &mut models);

        models.sort_by(|a, b| {
            b.exclusive_bytes
                .cmp(&a.exclusive_bytes)
                .then_with(|| a.name.cmp(&b.name))
        });

        let usage_tracking_reliable = models.iter().any(|m| m.used_since_download);
        let total_bytes: u64 = models.iter().map(|m| m.exclusive_bytes).sum();
        let unused_bytes: u64 = if usage_tracking_reliable {
            models
                .iter()
                .filter(|m| !m.used_since_download)
                .map(|m| m.exclusive_bytes)
                .sum()
        } else {
            0
        };

        MlModelReport {
            total_bytes,
            unused_bytes,
            usage_tracking_reliable,
            models,
        }
    }
}

struct DirStamps {
    bytes: u64,
    newest_mtime: Option<SystemTime>,
    newest_atime: Option<SystemTime>,
}

fn dir_stamps(root: &Path, max_depth: usize) -> DirStamps {
    let mut acc = DirStamps {
        bytes: 0,
        newest_mtime: None,
        newest_atime: None,
    };
    walk_stamps(root, 0, max_depth, &mut acc);
    acc
}

fn walk_stamps(path: &Path, depth: usize, max_depth: usize, acc: &mut DirStamps) {
    if depth > max_depth {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        acc.bytes = acc.bytes.saturating_add(meta.len());
        if let Ok(m) = meta.modified() {
            if acc.newest_mtime.is_none_or(|cur| m > cur) {
                acc.newest_mtime = Some(m);
            }
        }
        if let Ok(a) = meta.accessed() {
            if acc.newest_atime.is_none_or(|cur| a > cur) {
                acc.newest_atime = Some(a);
            }
        }
        return;
    }
    if meta.is_dir() {
        let Ok(rd) = fs::read_dir(path) else {
            return;
        };
        for entry in rd.flatten().take(4_096) {
            walk_stamps(&entry.path(), depth + 1, max_depth, acc);
        }
    }
}

fn to_epoch(t: Option<SystemTime>) -> u64 {
    t.and_then(|v| v.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn days_ago(t: Option<SystemTime>) -> Option<u64> {
    let t = t?;
    SystemTime::now()
        .duration_since(t)
        .ok()
        .map(|d| d.as_secs() / 86_400)
}

fn scan_huggingface(home: &Path, out: &mut Vec<MlModelEntry>) {
    let hub = home.join(".cache").join("huggingface").join("hub");
    let Ok(rd) = fs::read_dir(&hub) else {
        return;
    };
    for entry in rd.flatten() {
        let fname = entry.file_name().to_string_lossy().into_owned();
        let (provider, stripped) = if let Some(rest) = fname.strip_prefix("models--") {
            ("Hugging Face", rest)
        } else if let Some(rest) = fname.strip_prefix("datasets--") {
            ("Hugging Face Dataset", rest)
        } else {
            continue;
        };
        let path = entry.path();
        let st = dir_stamps(&path, 8);
        if st.bytes == 0 {
            continue;
        }
        let used = to_epoch(st.newest_atime) > to_epoch(st.newest_mtime) + USED_AFTER_DOWNLOAD_SECS;
        out.push(MlModelEntry {
            provider: provider.to_string(),
            name: stripped.replace("--", "/"),
            path,
            total_bytes: st.bytes,
            exclusive_bytes: st.bytes,
            used_since_download: used,
            downloaded_days_ago: days_ago(st.newest_mtime),
        });
    }
}

fn scan_simple_dir(dir: PathBuf, provider: &str, out: &mut Vec<MlModelEntry>) {
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let st = dir_stamps(&path, 6);
        if st.bytes == 0 {
            continue;
        }
        let used = to_epoch(st.newest_atime) > to_epoch(st.newest_mtime) + USED_AFTER_DOWNLOAD_SECS;
        out.push(MlModelEntry {
            provider: provider.to_string(),
            name: entry.file_name().to_string_lossy().into_owned(),
            path,
            total_bytes: st.bytes,
            exclusive_bytes: st.bytes,
            used_since_download: used,
            downloaded_days_ago: days_ago(st.newest_mtime),
        });
    }
}

/// Scans `~/.ollama/models/manifests` and counts blob reference counts so shared
/// layers are excluded from `exclusive_bytes`.
fn scan_ollama(home: &Path, out: &mut Vec<MlModelEntry>) {
    let models_root = home.join(".ollama").join("models");
    let manifests_root = models_root.join("manifests");
    let blobs_root = models_root.join("blobs");
    if !manifests_root.is_dir() || !blobs_root.is_dir() {
        return;
    }

    let mut manifest_files = Vec::new();
    collect_files(&manifests_root, 0, 6, &mut manifest_files);

    let mut model_digests: Vec<(String, PathBuf, Vec<String>)> = Vec::new();
    let mut ref_counts: HashMap<String, usize> = HashMap::new();

    for mpath in manifest_files {
        let Ok(raw) = fs::read_to_string(&mpath) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let mut digests = Vec::new();
        if let Some(d) = val
            .get("config")
            .and_then(|c| c.get("digest"))
            .and_then(|d| d.as_str())
        {
            digests.push(d.replace(':', "-"));
        }
        if let Some(layers) = val.get("layers").and_then(|l| l.as_array()) {
            for layer in layers {
                if let Some(d) = layer.get("digest").and_then(|d| d.as_str()) {
                    digests.push(d.replace(':', "-"));
                }
            }
        }
        for d in &digests {
            *ref_counts.entry(d.clone()).or_insert(0) += 1;
        }
        let rel = mpath
            .strip_prefix(&manifests_root)
            .unwrap_or(&mpath)
            .to_string_lossy()
            .into_owned();
        model_digests.push((rel, mpath, digests));
    }

    for (name, mpath, digests) in model_digests {
        let mut total_bytes = 0u64;
        let mut exclusive_bytes = 0u64;
        let mut newest_mtime = None;
        let mut newest_atime = None;
        for d in &digests {
            let blob = blobs_root.join(d);
            if let Ok(meta) = fs::symlink_metadata(&blob) {
                let sz = meta.len();
                total_bytes = total_bytes.saturating_add(sz);
                if ref_counts.get(d).copied().unwrap_or(0) <= 1 {
                    exclusive_bytes = exclusive_bytes.saturating_add(sz);
                }
                if let Ok(m) = meta.modified() {
                    if newest_mtime.is_none_or(|cur| m > cur) {
                        newest_mtime = Some(m);
                    }
                }
                if let Ok(a) = meta.accessed() {
                    if newest_atime.is_none_or(|cur| a > cur) {
                        newest_atime = Some(a);
                    }
                }
            }
        }
        if total_bytes == 0 {
            continue;
        }
        let used = to_epoch(newest_atime) > to_epoch(newest_mtime) + USED_AFTER_DOWNLOAD_SECS;
        out.push(MlModelEntry {
            provider: "Ollama".to_string(),
            name,
            path: mpath,
            total_bytes,
            exclusive_bytes,
            used_since_download: used,
            downloaded_days_ago: days_ago(newest_mtime),
        });
    }
}

fn collect_files(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten().take(1_024) {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                out.push(p);
            } else if meta.is_dir() {
                collect_files(&p, depth + 1, max_depth, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_huggingface_and_ollama_shared_layers() {
        let tmp = tempfile::tempdir().unwrap();
        let hf = tmp
            .path()
            .join(".cache/huggingface/hub/models--meta-llama--Llama-3");
        fs::create_dir_all(&hf).unwrap();
        fs::write(hf.join("weights.bin"), vec![0u8; 2048]).unwrap();

        let ollama_blobs = tmp.path().join(".ollama/models/blobs");
        let ollama_manifests = tmp.path().join(".ollama/models/manifests/library");
        fs::create_dir_all(&ollama_blobs).unwrap();
        fs::create_dir_all(&ollama_manifests).unwrap();
        fs::write(ollama_blobs.join("sha256-shared"), vec![0u8; 4096]).unwrap();
        fs::write(ollama_blobs.join("sha256-only-a"), vec![0u8; 1024]).unwrap();
        fs::write(ollama_blobs.join("sha256-only-b"), vec![0u8; 512]).unwrap();
        fs::write(
            ollama_manifests.join("model-a"),
            r#"{"layers":[{"digest":"sha256:shared"},{"digest":"sha256:only-a"}]}"#,
        )
        .unwrap();
        fs::write(
            ollama_manifests.join("model-b"),
            r#"{"layers":[{"digest":"sha256:shared"},{"digest":"sha256:only-b"}]}"#,
        )
        .unwrap();

        let report = MlModelScanner::scan(tmp.path());
        assert_eq!(report.models.len(), 3);
        let hf_m = report
            .models
            .iter()
            .find(|m| m.provider == "Hugging Face")
            .unwrap();
        assert_eq!(hf_m.name, "meta-llama/Llama-3");
        assert_eq!(hf_m.exclusive_bytes, 2048);

        let ol_a = report
            .models
            .iter()
            .find(|m| m.name.ends_with("model-a"))
            .unwrap();
        assert_eq!(ol_a.total_bytes, 5120);
        assert_eq!(ol_a.exclusive_bytes, 1024);
    }
}
