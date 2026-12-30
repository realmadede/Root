# Root Guardian Safety, Authorization & Transaction Guarantees

> [!IMPORTANT]
> **Production Boundary Invariant**: Production releases (`v0.1.0-rc.1`) enforce a strict read-only boundary for all inspected candidate resources. The Guardian transaction engine (`TransactionEngine`, `FixtureSandbox`, `QuarantineStore`, `RestorationEngine`) is compiled only on Linux, is unreachable from CLI and GUI entry points, and is pruned by the linker in release binaries. Any future enablement of production maintenance requires separate phase authorization.

---

## 1. Maintenance Safety Contract

1. **Eligibility Does Not Equal Authorization**: Discovering a dormant or transient artifact never authorizes mutation. Every action requires explicit, per-operation user consent bound to exact filesystem identity.
2. **Uncertainty Resolves to Protection**: Ambiguous ownership, unknown lifecycle, active processes, dirty Git repositories, or shared hard-link stores default to `StrictlyProtected` or `NonActionable`.
3. **Zero Content Inspection**: Discovery and classification operate strictly on filesystem metadata (paths, sizes, timestamps, inodes, permissions) and `/proc` telemetry. Private documents, conversation transcripts, and credentials are never read or logged.
4. **No Implicit Destructive Defaults**: A resource is never eligible solely because it is old, large, hidden, or inside a cache folder.

---

## 2. The 11-Stage Authorization Pipeline

```mermaid
flowchart TD
    S1["1. Resource Observed<br>(Discovery & Traversal)"] --> S2["2. Resource Classified<br>(Tier & Rule Assessment)"]
    S2 --> S3["3. Eligibility Filter"]
    S3 -->|Ambiguous or Protected| S4["4. Protected / Excluded"]
    S3 -->|Eligible Candidate| S5["5. Presented to User"]
    S5 --> S6["6. User Authorizes Action<br>(Nonce & ConsentRecord)"]
    S6 --> S7["7. Guardian 8-Factor Validation<br>(AuthorizationReceipt)"]
    S7 --> S8["8. Operation Prepared<br>(Quarantine Path & Journal Intent)"]
    S8 --> S9["9. Descriptor-Pinned Execution<br>(Revalidation & renameat2)"]
    S9 --> S10["10. Post-Move Verification<br>(Inode, Size & SHA-256)"]
    S10 --> S11["11. Restoration / Recovery Evaluation"]
```

### Eight-Factor Authorization Criteria
Every mutation request evaluated by `AuthorizationEngine` must satisfy all eight criteria:
1. **Exact Resource Identity**: Non-empty canonical path and `FileIdentity` (POSIX `(st_dev, st_ino)` or Windows volume serial + 128-bit file ID).
2. **Verified Ownership**: `st_uid == invoking_uid` — never act on files owned by other users or root.
3. **Symlink Non-Follow & Identity Match**: Target is not a symlink (`!is_symlink()`) and disk metadata matches the snapshot.
4. **Permitted Protection Tier**: Only `UserConfirmRequired` or `SafeRecoverable`; `StrictlyProtected` and `NonActionable` are unconditionally rejected.
5. **Supported Operation**: Only sandboxed quarantine is permitted; direct permanent deletion, pruning, and process termination are rejected.
6. **Scope Boundary Containment**: Canonical path resides strictly inside an approved workspace or sandbox root.
7. **Valid Consent Record**: Structured `ConsentRecord` with single-use nonce, matching resource ID, canonical path, action constraint, and active TTL (default 60s).
8. **Durable Transaction Binding**: Bound to a unique `tx_*` transaction ID to prevent replay.

### Descriptor Pinning and TOCTOU Hardening
- `crates/root-platform/src/linux/descriptor.rs` provides `PinnedDirectory` and `PinnedFile` built on `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with a verified single-component fallback.
- Immediately prior to `renameat2(RENAME_NOREPLACE)`, `AuthorizationEngine::revalidate_pinned` re-verifies target inode, device ID, parent directory inode/device, UID, and symlink status.
- **Residual VFS Window**: Because Linux `renameat2` resolves child names within pinned parent directory descriptors, a microsecond swap window remains between revalidation and rename. Post-mutation verification (`dest_dir.stat_child`, source unlink check, and streaming SHA-256 check) detects any substitution immediately, transitions the transaction to `RecoveryRequired`, records an anomaly in the journal, and leaves the quarantined file intact without deletion.

---

## 3. Transaction State Machine & Durability

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Authorized: 8-Factor Approval
    Proposed --> Failed: Policy / Scope Rejection
    Authorized --> Prepared: Allocate Staging & Sync Journal Intent
    Authorized --> Failed: Prep / Collision Error
    Prepared --> Quarantined: Revalidate & renameat2(RENAME_NOREPLACE)
    Prepared --> Failed: TOCTOU Mismatch
    Prepared --> RecoveryRequired: Interrupted Move
    Quarantined --> Verified: Inode, Unlink & SHA-256 Verified
    Quarantined --> RecoveryRequired: Hash / Inode Anomaly
    Verified --> Restored: Conflict-Aware Rollback
    Verified --> RecoveryRequired: Staging Corruption
    RecoveryRequired --> Restored: Diagnostic Rollback
    RecoveryRequired --> Failed: Unrecoverable Anomaly
    Restored --> [*]
    Failed --> [*]
```

### Framed Recovery Journal & Read-Only Reconciler
- `RecoveryJournal` writes versioned, CRC-32 checksummed frames with `sync_data()` and parent directory `fsync` ordering before and after filesystem moves.
- `JournalReconciler` (`crates/root-guardian/src/reconciler.rs`) provides strictly read-only crash-state classification (`KnownNotPerformed`, `KnownPerformed`, `Uncertain`, `JournalInvalid`, `RecoveryRequired`) without performing automatic repairs.
- `Sha256Hasher` (`crates/root-guardian/src/crypto.rs`) is a pure-Rust FIPS 180-4 streaming implementation (64 KiB chunks) with descriptor identity checks before and after hashing.
- `RestorationEngine` never overwrites an occupied destination path; collisions abort with `RootError::RestorationConflict` while preserving the quarantined copy.

---

## 4. Platform Mutation Readiness Matrix

| Capability | Linux | macOS | Windows |
|---|---|---|---|
| Compile-time mutation boundary | Sandbox-only (`#[cfg(target_os = "linux")]`), unreachable from CLI/GUI | Compiled out (read-only only) | Compiled out (read-only only) |
| Pinned directory traversal | `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` | Read-only `lstat` / `PosixProbe` | Read-only `FILE_FLAG_OPEN_REPARSE_POINT` |
| Atomic non-overwriting move | `SYS_renameat2(RENAME_NOREPLACE)` | Deferred | Deferred |
| Advisory locking | `flock` (lock file preserved) | `flock` (lock file preserved) | `LockFileEx` (lock file preserved) |
| Process identity anchoring | PID + `starttime` + `pidfd` | PID + BSD start ticks | PID + 64-bit `FILETIME` |
| Production cleanup status | **Disabled** | **Disabled** | **Disabled** |
