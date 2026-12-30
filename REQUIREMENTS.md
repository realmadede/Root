# Root System Requirements

This document tracks functional, non-functional, and platform requirements against the current `v0.1.0-rc.1` implementation.

## 1. Functional Requirements (FR)

### 1.1 Resource Discovery & Inspection
- **FR-01 (Agent Artifact Discovery) [Implemented]**: Discover and classify storage artifacts from AI coding agents (Google Antigravity, Claude Code, OpenAI Codex tooling, Gemini CLI, Aider) across user configuration and state directories.
- **FR-02 (Toolchain Build Artifacts) [Implemented]**: Discover build caches, incremental compilation artifacts, and dependency directories (`target/`, `node_modules/`, `__pycache__/`, `.venv/`) across developer workspaces.
- **FR-03 (Accurate Memory Calculation) [Implemented]**: Measure process memory using Proportional Set Size (PSS) and Unique Set Size (USS) from `/proc/[pid]/smaps_rollup`, preventing shared-library double counting.
- **FR-04 (Orphaned Process Identification) [Implemented]**: Identify abandoned development processes, language servers, and test runners re-parented to PID 1 without an active controlling terminal or attached agent session.
- **FR-05 (System Pressure Monitoring) [Implemented]**: Read Linux Pressure Stall Information (PSI) from `/proc/pressure/memory` to report memory contention and thrashing.

### 1.2 Policy & Safety Enforcement
- **FR-06 (Deterministic 4-Tier Classification) [Implemented]**: Classify every candidate entity into deterministic protection tiers (`StrictlyProtected`, `UserConfirmRequired`, `ObsoleteTransient`, `SafeRecoverable`, `NonActionable`) as defined in [docs/cleanup-policy.md](docs/cleanup-policy.md).
- **FR-07 (Git Safety Invariant) [Implemented]**: Upgrade build artifacts or directories residing within a Git repository that has uncommitted changes (`git status --porcelain` non-empty) to `StrictlyProtected`.
- **FR-08 (Path Traversal & Symlink Protection) [Implemented]**: Refuse to traverse across filesystem mount boundaries (`st_dev`), follow symbolic links, or operate outside designated target roots.
- **FR-09 (PID Reuse Protection) [Partial — Read-Only Disambiguation]**: Process start times (`starttime` ticks on Linux, BSD start ticks on macOS, `FILETIME` on Windows) disambiguate recycled PIDs. `pidfd_send_signal` is unused while process termination remains disabled in production.

### 1.3 Recovery, Quarantine & Rollback
- **FR-10 (Quarantine-First Mutation) [Sandbox-Only]**: Implemented in `root-guardian` using `openat2` descriptor pinning, `renameat2(RENAME_NOREPLACE)`, and `0700` quarantine staging. Isolated to synthetic fixtures and unreachable in production read-only releases.
- **FR-11 (Deterministic Undo) [Deferred]**: `RestorationEngine` and framed `RecoveryJournal` exist in `root-guardian`, but a production `root undo` CLI command is deferred until a separately authorized maintenance phase.
- **FR-12 (Audit Explanations) [Implemented]**: `root explain` and GUI resource details provide rule provenance, lifecycle evidence, size accounting, and Guardian policy decisions.

### 1.4 Operating Modes
- **FR-13 (Mode A: On-Demand) [Implemented]**: Manual inspection via CLI (`root`) and native desktop GUI (`root-gui`).
- **FR-14 (Mode B: Scheduled) [Implemented]**: Opt-in passive, read-only background scans via `systemd --user` timers (`root schedule`), dispatching privacy-preserving desktop notifications.
- **FR-15 (Mode C: Live Monitoring) [Implemented — Foreground]**: Opt-in foreground live monitoring (`root monitor` and GUI Activity view) using non-blocking `inotify`, `/proc`, and PSI with zero resident background daemons.

---

## 2. Non-Functional Requirements (NFR)

### 2.1 Security & Least Privilege
- **NFR-01 (Zero Elevated Privilege) [Enforced]**: Executes exclusively in unprivileged user space without `root`, `sudo`, `pkexec`, or `setuid`.
- **NFR-02 (Zero Network I/O) [Enforced]**: Zero network requests, zero telemetry, zero cloud dependencies.
- **NFR-03 (Zero AI Runtime Dependency) [Enforced]**: 100% deterministic and algorithmic.

### 2.2 Performance & Resource Overhead
- **NFR-04 (Low Idle Overhead) [Enforced]**: Event-driven `inotify` monitoring with 150 ms coalescing and non-blocking polling.
- **NFR-05 (Bounded Scan Performance) [Implemented — Single-Threaded Iterative]**: Bounded iterative traversal (`max_depth = 64`, `max_entries = 250_000`) preventing memory exhaustion; parallel traversal is deferred.
- **NFR-06 (Memory Footprint) [Verified]**: CLI runs within ~12–25 MiB PSS; native GTK4/libadwaita GUI runs at ~127 MiB RSS due to toolkit runtime overhead.

### 2.3 User Experience & Design
- **NFR-07 (GNOME Human Interface Guidelines) [Implemented]**: `root-gui` uses GTK4 and libadwaita (`AdwApplicationWindow`, `AdwPreferencesPage`, `AdwActionRow`, `AdwViewStack`).
- **NFR-08 (Animation Frame Budget) [Implemented]**: Transitions under 250 ms, zero animation on keyboard shortcuts (`Ctrl+1`..`Ctrl+7`).
- **NFR-09 (Tabular Figures) [Implemented]**: Pango `tnum=1` and `.numeric` CSS enforced across live counters and byte measurements.

---

## 3. Platform & Target Requirements

- **Reference Operating System**: Kali GNU/Linux Rolling (Kernel 5.10+, tested on `7.1.5+kali-amd64`, glibc 2.39+).
- **Desktop Environment**: GNOME 47+ on Wayland / X11.
- **Init & Service Manager**: `systemd` v240+ with cgroups v2 unified hierarchy.
- **Primary Toolchain**: Rust 1.85+.
- **Target Architectures**: Linux `x86_64` (Tier 1 validated release); macOS and Windows (Tier 3 source support).
