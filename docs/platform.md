# Root Cross-Platform Architecture & Readiness

Root isolates all operating system interfaces inside a single `root-platform` crate (`crates/root-platform/src/`), organized by sibling platform modules (`linux/`, `macos/`, `windows/`, `mock/`) and resolved at compile time via `root_platform::native`.

---

## 1. Platform Readiness Tiers

| Platform | Readiness Tier | CLI | GUI | Scheduler | Live Monitor | Packaging |
|---|---|---|---|---|---|---|
| **Linux (`x86_64`)** | **Tier 1 — Validated Release** | Full (`root`) | Native GTK4 + libadwaita (`root-gui`) | `systemd --user` timers | `inotify` + `/proc` + PSI | `.deb`, portable `.tar.gz`, source |
| **macOS (`x86_64` / `arm64`)** | **Tier 3 — Source Support Only** | Read-only adapter (CI verified) | Not bundled | `launchd` user `LaunchAgents` | Metadata polling | Source (`cargo build`) |
| **Windows 11 (`x86_64`)** | **Tier 3 — Source Support Only** | Read-only adapter (CI verified) | Not bundled | Unprivileged Task Scheduler XML | Metadata polling | Source (`cargo build`) |

---

## 2. Core Platform Abstractions

`crates/root-platform/src/traits.rs` defines platform-neutral contracts consumed by `root-core`, `root-guardian`, `root-cli`, and `root-gui`:

- **`FilesystemProvider`**: Bounded traversal (`max_depth = 64`, `max_entries = 250_000`), symlink non-follow, mount-boundary isolation, and cycle detection.
- **`ProcessProvider`**: Unprivileged process enumeration with PID-reuse protection and command-line credential sanitization.
- **`ResourceAccountant`**: System RAM, swap, and pressure metrics.
- **`EnvironmentProvider`**: XDG / platform user directory resolution and unprivileged UID validation.
- **`Scheduler`**: Opt-in, unprivileged user-level periodic inspection scheduling (disabled by default).
- **`AdvisoryLock`** (`src/lock.rs`): Portable file locking (`flock` on POSIX, `LockFileEx` on Windows); lock files are never deleted on release to avoid inode races.

---

## 3. Platform-Neutral Models & OS Guarantees

1. **Resource Identity (`FileIdentity`)**: POSIX platforms use `(st_dev, st_ino)`. Windows uses 32-bit volume serial numbers paired with 128-bit file IDs (`FILE_ID_INFO`).
2. **Explicit 5-State Capabilities (`CapabilityStatus`)**: `SupportedAndAccessible`, `PermissionRestricted`, `Unavailable`, `Unsupported`, and `NotTested`. Unsupported metrics are never fabricated as zero.
3. **Linux Backend (`src/linux/`)**:
   - `/proc/meminfo`, `/proc/[pid]/stat`, `/proc/[pid]/status`, `/proc/[pid]/smaps_rollup` (PSS/USS), `/proc/pressure/memory` (PSI), `statvfs`.
   - `PinnedDirectory` / `PinnedFile` using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
   - Non-blocking `inotify` watcher (`IN_NONBLOCK | IN_CLOEXEC`, `IN_DONT_FOLLOW`) with 150 ms write coalescing and `IN_Q_OVERFLOW` degradation handling.
   - Reference host verification: Kali GNU/Linux Rolling (GNOME 47 / Wayland). CLI binary links only to `libc.so.6` and `libgcc_s.so.1` (glibc `VERNEED` floor: `2.39`).
4. **macOS Backend (`src/macos/`)**:
   - `libproc` (`proc_pidinfo`), `sysctl`, BSD process start ticks, `lstat` symlink jails (`PosixProbe`), APFS clone/shared-extent accounting awareness, and `~/Library/LaunchAgents` plist generation.
5. **Windows Backend (`src/windows/`)**:
   - Toolhelp32 snapshots, `GetProcessTimes` 64-bit creation `FILETIME`, `GlobalMemoryStatusEx`, `FILE_FLAG_OPEN_REPARSE_POINT` isolation for junctions/symlinks/reparse points, extended-length `\\?\` and UNC path normalization, and least-privilege Task Scheduler XML (`InteractiveToken`).
6. **Non-Linux Compile-Time Read-Only Boundary**:
   - All Guardian fixture mutation modules are gated behind `#[cfg(target_os = "linux")]`. macOS and Windows builds contain zero mutation code paths.
