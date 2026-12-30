# Changelog

All notable engineering milestones for Root are recorded here. Detailed per-phase commit history is preserved in Git.

## [Unreleased] — Pre-v1.0 Hardening & Consolidation
- Consolidated repository documentation from 67 files to a clean, cross-linked specification set and removed broken machine-local `file://` links.
- Fixed CLI test isolation so `cargo test` never mutates host `~/.local/state/root/` scan history.
- Replaced stale internal phase labels in CLI output with consistent release and policy wording.
- Gated synthetic test fixtures (`root-core::fixtures`) behind a Cargo feature so `tempfile` is excluded from production library dependencies.
- Implemented Git working-tree safety check (FR-07) so build artifacts inside dirty Git repositories are protected as `StrictlyProtected`.
- Wired interactive Start/Stop and Enable/Disable controls into the GTK GUI `Activity` (Mode C) and `Schedule` (Mode B) views while preserving the strict read-only boundary.

## [0.1.0-rc.1] — Phases 00–15 Complete (Read-Only Release Candidate)
- **Phase 15 — Guardian Filesystem Safety & Continuous Assurance**: Added Linux `PinnedDirectory` / `PinnedFile` (`openat2`), descriptor-pinned Guardian pipeline, CRC-32 framed `RecoveryJournal`, read-only `JournalReconciler`, synthetic `FaultInterceptor` (101 fault-injection tests), and `test_invariants.py` (12 CI invariants).
- **Phase 14 — Evidence Quality & Resource Attribution**: Implemented physical-vs-logical storage accounting (sparse files and `st_nlink > 1` shared inodes), multi-factor lifecycle attribution, and the maintenance safety contract.
- **Phase 13 — Read-Only Hardening**: Added early CLI interception rejecting mutation subcommands (`clean`, `quarantine`, `restore`, `delete`, `prune`, `destroy`, `purge`, `kill`), unified `root scan` onto `RuleRegistry`, and eliminated silent `cwd`/fixture fallbacks.
- **Phase 12 — Packaging & Distribution**: Added release profile (`lto = "thin"`, `codegen-units = 1`), `.deb` and portable `.tar.gz` packaging scripts, `verify-glibc.sh`, man pages, desktop entry, AppStream metadata, and SHA-pinned GitHub Actions release workflow.
- **Phase 11 — Mutation Security Architecture (Sandbox Only)**: Designed and verified the 11-stage authorization pipeline, 8-factor `AuthorizationEngine`, streaming pure-Rust SHA-256, `ConsentRecord` nonces/TTL, and adversarial Guardian test suites.
- **Phase 10 — Cross-Platform Expansion**: Added read-only macOS (`libproc`, `sysctl`, `launchd`) and Windows (`Toolhelp32`, `FILE_ID_INFO`, Task Scheduler XML, reparse-point isolation) adapters, 5-state `CapabilityStatus`, and portable `AdvisoryLock`.
- **Phases 08–09 — Native Desktop Application (`root-gui`)**: Built GTK4/libadwaita desktop GUI with left vertical sidebar, 7 views, decoupled headless view-models, Designing-Skills compliance (`tnum`, middle truncation, instant keyboard shortcuts), and background `InspectionWorker` with cancellation and generation fencing.
- **Phase 07 — Live Event Monitoring (Mode C)**: Implemented `root monitor` using non-blocking `inotify`, 150 ms write coalescing, `IN_Q_OVERFLOW` degradation, `/proc` PID-reuse tracking, and PSI memory sampling.
- **Phase 06 — Scheduled Inspections (Mode B)**: Implemented `root schedule` generating hardened `systemd --user` timers with `flock` serialization, bounded `0600` history, and privacy-preserving desktop notifications.
- **Phase 05 — CLI Experience (`root-cli`)**: Implemented `status`, `doctor`, `scan`, `discover` (including `--interactive`), `inspect` (`memory`, `processes`, `storage`, `transactions`), `explain`, and `report` with `NO_COLOR` and `--json` support.
- **Phase 04 — Guardian Engine & Quarantine Rollback (Sandbox Only)**: Implemented 8-state transaction machine, `FixtureSandbox`, `renameat2(RENAME_NOREPLACE)`, and conflict-aware `RestorationEngine`.
- **Phases 00–03 — Foundation, Linux Engine & Discovery**: Established workspace architecture, threat model, `/proc` + `statvfs` + PSI Linux backend, bounded traversal engine, and 12-target AI agent and developer toolchain discovery catalog (36 rules).
