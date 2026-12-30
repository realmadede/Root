<div align="center">

<img src="data/icons/io.github.realmadede.Root.svg" alt="Root logo" width="112" height="112" />

# Root

**Deterministic disk, memory, and agent-footprint hygiene for Linux.**<br />
Audit AI coding agent scratchpads, package caches, and build trees, quarantine safely with instant undo, inspect live RAM and disk graphs, and stop orphaned dev servers — rootless, reversible, and 100% offline.

[![Release](https://flat.badgen.net/badge/RELEASE/v1.0.0/2ea44f?icon=github&scale=1.3)](https://github.com/realmadede/Root/releases/latest)
[![Platform](https://flat.badgen.net/badge/PLATFORM/LINUX%20TIER%201/0066eb?scale=1.3)](docs/platform.md)
[![Docs](https://flat.badgen.net/badge/DOCS/GUIDES/24292f?icon=book&scale=1.3)](#documentation)

[![Root CI](https://github.com/realmadede/Root/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/realmadede/Root/actions/workflows/ci.yml)
![Linux GNOME](https://flat.badgen.net/badge/Linux/GNOME%2047%2B%20%C2%B7%20GTK4/367bf0)
![Stack](https://flat.badgen.net/badge/built%20with/Rust%20%C2%B7%20GTK4%20%C2%B7%20libadwaita/e05d44)
![Rootless](https://flat.badgen.net/badge/safety/rootless%20%C2%B7%20reversible/2ea44f)
[![License: MIT](https://flat.badgen.net/badge/license/MIT/0066eb)](LICENSE)
[![GitHub stars](https://flat.badgen.net/github/stars/realmadede/Root?color=blue&label=stars)](https://github.com/realmadede/Root/stargazers)

[Install](#install) · [Compatibility](#compatibility--requirements) · [Desktop &amp; CLI](#desktop-app--cli) · [Shortcuts](#keyboard-shortcuts) · [Safety](#safety-guarantees) · [Architecture](#for-developers--architecture) · [Docs](#documentation)

<br />

![Root Native GTK4 Desktop App on Linux GNOME](assets/root-desktop.jpg)

</div>

---

## Why Root

> **Why *Root*?** Autonomous AI coding agents and modern developer toolchains quietly accumulate gigabytes of scratchpads, build caches, and orphaned background servers. Root audits and cleans them deterministically — without touching your source code or running as root.

<p align="center"><b>Rootless by default · 100% offline &amp; deterministic · Reversible Quarantine Vault · Zero AI runtime dependencies</b></p>

<table>
  <tr>
    <td width="33%" valign="top">
      <b>AI Agent &amp; Cache Audit</b><br />
      One-click audit across <code>~/.gemini</code>, <code>~/.claude</code>, <code>~/.codex</code>, <code>~/.cache/openai</code>, Cargo, npm, pip, uv, yarn, and pnpm — collapsing thousands of nested files into logical <code>ArtifactGroup</code> roots.
    </td>
    <td width="33%" valign="top">
      <b>Reversible Quarantine Vault</b><br />
      Every file or directory cleanup routes through an 11-stage Guardian pipeline: atomic <code>rename</code>, SHA-256 journaling, open-FD checks, Git dirty-tree protection, conflict-aware <code>undo</code>, and verified <code>purge</code>.
    </td>
    <td width="33%" valign="top">
      <b>5-Tab Native GTK4 App</b><br />
      Rust + GTK4/libadwaita desktop app (<code>root-gui</code>) with Overview graphs, expandable Audit &amp; Cleanup rows, a dedicated Quarantine Vault, Processes &amp; Live monitoring, and Settings &amp; Schedule.
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>Orphan Process Control (<code>pidfd</code>)</b><br />
      Inspects <code>/proc</code> with PSS/USS memory attribution and credential redaction, and gracefully stops corroborated orphaned dev/agent servers via Linux <code>pidfd_open</code> + <code>SIGTERM</code>.
    </td>
    <td width="33%" valign="top">
      <b>Live Disk, RAM &amp; PSI Graphs</b><br />
      Visual bar gauges and percentages for physical RAM, swap, PSI memory pressure stalls, filesystem capacity, and inode utilization across both the CLI and native GUI.
    </td>
    <td width="33%" valign="top">
      <b>Headless CLI &amp; Systemd Timers</b><br />
      The standalone <code>root</code> binary links zero GTK or display libraries — ideal for SSH sessions, servers, containers, JSON pipelines (<code>--json</code>), and opt-in <code>systemd --user</code> scheduled audits.
    </td>
  </tr>
</table>

---

## Compatibility & Requirements

| Dimension | Supported |
|---|---|
| **Tier 1 (Validated Release)** | Linux (`x86_64`) — Kali Linux, Debian (12/13), Ubuntu (24.04 LTS+), Fedora (40+), Arch Linux |
| **Desktop GUI (`root-gui`)** | GNOME / Wayland or X11 with **GTK 4.12+** and **Libadwaita 1.4+** |
| **Headless CLI (`root`)** | Any modern Linux kernel (`/proc`, `statvfs`, PSI, `pidfd`, `inotify`, `systemd --user`) with zero display dependencies |
| **Tier 3 (Source Only)** | macOS (`x86_64` / `arm64`) and Windows 11 (`x86_64`) headless platform adapters via Cargo |

### Operating Modes & Capabilities

Everything runs unprivileged in user space — choose between interactive desktop, headless CLI, or background monitoring:

| Capability | Execution Mode | Interface |
|---|---|---|
| One-click agent & package-cache audit (`default_audit_roots`) | Mode A (On-Demand) | **Overview → Audit Agents & Caches** / `root discover` |
| Explicit workspace & folder inspection | Mode A (On-Demand) | **Overview → Scan Folder...** / `root scan --path <DIR>` |
| Atomic file/directory quarantine, undo & vault purge | Guardian-Authorized | **Quarantine Vault** / `root quarantine`, `root undo`, `root purge` |
| Corroborated orphan process stop (`pidfd` `SIGTERM`) | Explicit Confirmation | **Processes & Live → Stop Orphan** / `root stop-orphan` |
| Scheduled periodic inspections (`systemd --user`) | Mode B (Opt-In) | **Settings & Schedule → Schedule** / `root schedule` |
| Real-time bounded resource event stream | Mode C (Opt-In) | **Processes & Live → Live Activity** / `root monitor` |

---

## Desktop App & CLI

### Native Desktop Application (`root-gui`)

Built with Rust, GTK4, and Libadwaita following the [Designing-Skills](https://github.com/realmadede/Designing-Skills.git) foundation (tabular numbers, middle path truncation, instant keyboard navigation, and split-pane headerbar integration):

| Tab | Shortcut | What It Does |
|---|---|---|
| **Overview** | `Ctrl+1` | One-click **Audit Agents & Caches** and **Scan Folder...**, live RAM/swap/PSI/storage bar gauges, category breakdown, and top reclaimable artifacts. |
| **Audit & Cleanup** | `Ctrl+2` | Grouped `ArtifactGroup` expandable rows with live search, category/tier filtering, rule provenance, Guardian safety badges, and direct **Quarantine**. |
| **Quarantine Vault** | `Ctrl+3` | Dedicated vault manager showing verified quarantined items with per-item **Undo** / **Purge** and bulk **Purge > 30d** / **Empty Vault** behind confirmation dialogs. |
| **Processes & Live** | `Ctrl+4` | Segmented switcher: **Processes** (`/proc` attribution, PSS/USS memory, `pidfd` **Stop Orphan**) and **Live Activity** (Mode C event feed). |
| **Settings & Schedule** | `Ctrl+5` | Segmented switcher: **Preferences** (persistent Light/Dark/System theme, budgets, invariants) and **Schedule** (Mode B `systemd --user` timers). |

### Command Line Interface (`root`)

Supports human-readable tables with visual bar graphs, machine-readable JSON (`--json`), and `NO_COLOR`:

```bash
# System overview with RAM, swap, disk, and PSI bar graphs
root status
root doctor

# Discover AI coding agent and package-cache artifacts across default roots
root discover --agents --tools
root discover --interactive

# Inspect a specific workspace, storage geometry, memory, or running processes
root scan --path /path/to/project
root inspect storage --path /path/to/project
root inspect memory
root inspect processes --user-only

# Safely quarantine an eligible file or directory (agent scratchpad, target/, node_modules/)
root quarantine --path ~/.gemini/antigravity/brain/<uuid>/scratch --dry-run
root quarantine --path ~/.gemini/antigravity/brain/<uuid>/scratch

# Roll back from quarantine (conflict-aware; never overwrites) or purge verified vault entries
root undo <TRANSACTION_ID>
root purge <TRANSACTION_ID>
root purge --older-than 30
root purge --all

# Gracefully stop a corroborated orphaned dev/agent process via Linux pidfd SIGTERM
root stop-orphan --pid <PID> --dry-run

# Explain rule provenance, generate a diagnostic report, or run Mode B/C services
root explain <rule-id-or-path>
root report
root schedule status
root monitor
```

---

## Install

### 1. Building from Source (Recommended)

```bash
git clone https://github.com/realmadede/Root.git
cd Root

# Build headless CLI only (zero GTK dependencies, ideal for servers/containers)
cargo build --release -p root-cli

# Build native GTK4 + Libadwaita desktop app
cargo build --release -p root-gui --features gtk

# Launch desktop app directly
cargo run -p root-gui --features gtk
```

### 2. Debian / Ubuntu / Kali Linux (`.deb` Package)

Installs both the headless CLI (`/usr/bin/root`) and desktop GUI (`/usr/bin/root-gui`), along with desktop launchers, scalable SVG icons, and manual pages:

```bash
sha256sum -c SHA256SUMS
sudo apt install ./root_1.0.0-1_amd64.deb
```

### 3. Portable Standalone Tarball (Unprivileged)

Requires zero elevated privileges and installs strictly under `~/.local` (or any custom `--prefix`):

```bash
tar -xzf root-v1.0.0-x86_64-unknown-linux-gnu.tar.gz
cd root-v1.0.0-x86_64-unknown-linux-gnu
./install.sh --prefix ~/.local
~/.local/bin/root doctor
```

> [!TIP]
> On headless Linux servers, containers, or WSL without a display server, build or install `root-cli` alone — core crates (`root-core`, `root-platform`, `root-guardian`, `root-cli`) have zero GTK or Wayland/X11 dependencies.

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl + 1` | Switch to **Overview** |
| `Ctrl + 2` | Switch to **Audit & Cleanup** |
| `Ctrl + 3` | Switch to **Quarantine Vault** |
| `Ctrl + 4` | Switch to **Processes & Live** |
| `Ctrl + 5` | Switch to **Settings & Schedule** |
| `Ctrl + R` | Refresh live host metrics, processes, and vault state |
| `Ctrl + Q` | Quit `root-gui` gracefully |

---

## What Root audits & protects

<details>
<summary><b>AI Coding Agent Artifacts</b> · Scratchpads, worktrees, logs, and leaked shell environments</summary>

<br />

- Audits default Linux agent directories including `~/.gemini`, `~/.claude`, `~/.codex`, and `~/.cache/openai`, plus explicit project workspaces.
- Classifies ephemeral agent scratchpads (such as Antigravity `brain/<uuid>/scratch`), stale test sandboxes, rotated CLI logs, and orphaned execution traces using deterministic, auditable rules.
- **Privacy boundary:** Inspects filesystem metadata (paths, sizes, timestamps, inodes, permissions) only — never reads or indexes conversation histories (`transcript.jsonl`), credentials, OAuth tokens, or private documents.

</details>

<details>
<summary><b>Package Caches &amp; Build Trees</b> · Cargo, npm, pip, uv, yarn, pnpm, <code>target/</code> &amp; <code>node_modules/</code></summary>

<br />

- Audits `~/.cargo/registry/cache`, `~/.npm/_cacache`, `~/.cache/pip`, `~/.cache/uv`, `~/.cache/yarn`, `~/.local/share/pnpm/store`, and workspace build outputs (`target/`, `node_modules/`, `.next/`, `dist/`).
- Aggregates individual files into logical `ArtifactGroup` roots and assigns the most conservative `ProtectionTier` across every entry in the group so a single protected file blocks accidental cleanup of its parent.

</details>

<details>
<summary><b>Guardian 11-Stage Safety Engine &amp; Quarantine Vault</b> · Atomic moves, journaling &amp; Git protection</summary>

<br />

- Every mutation passes through `root_guardian::MaintenanceService` and an 11-stage authorization pipeline verifying path canonicalization, pinned parent descriptors (`openat2`), hard-link counts, `/proc/<pid>/fd` open-file checks, and Git dirty-tree status.
- Items are moved atomically into the user-local Quarantine Vault (`$XDG_STATE_HOME/root/quarantine`) with CRC-32 framed transaction journals and SHA-256 verification before any permanent purge is permitted.

</details>

<details>
<summary><b>Linux Process &amp; Memory Telemetry</b> · <code>/proc</code>, PSS/USS, PSI stalls &amp; <code>pidfd</code> orphan stop</summary>

<br />

- Reads `/proc` natively to report RSS, Proportional Set Size (PSS), Unique Set Size (USS), swap usage, and Pressure Stall Information (PSI) while redacting sensitive command-line arguments.
- Identifies corroborated orphaned development and language servers (`vite`, `next`, `rust-analyzer`, `tsserver`, `pyright`) and supports race-free graceful termination via Linux `pidfd_open` + `pidfd_send_signal(SIGTERM)`.

</details>

---

## Rollback & Vault Management

```bash
root undo <TRANSACTION_ID>       # Restore a quarantined item back to its original path (never overwrites)
root purge <TRANSACTION_ID>      # Permanently delete one verified vault entry
root purge --older-than 30       # Permanently purge vault entries older than 30 days
root purge --all                 # Empty all verified entries from the local quarantine vault
./uninstall.sh --prefix ~/.local # Remove portable tarball installation cleanly
```

---

## For developers & architecture

```mermaid
flowchart LR
    gui["root-gui<br/>GTK4 · Libadwaita (optional)"] --> guardian["root-guardian<br/>11-Stage Auth · Vault · Journal"]
    cli["root-cli<br/>Headless Terminal &amp; JSON"] --> guardian
    gui --> core["root-core<br/>Models · 12 Rules · ArtifactGroup"]
    cli --> core
    guardian --> platform["root-platform<br/>/proc · statvfs · PSI · pidfd · systemd"]
    core --> platform
```

| Crate | Responsibility | Dependencies |
|---|---|---|
| [`crates/root-core`](crates/root-core) | Domain models, 12 deterministic discovery rules, `ArtifactGroup` aggregation, Git dirty-tree safety, and lifecycle policy engine. | Minimal (pure Rust, `serde`) |
| [`crates/root-platform`](crates/root-platform) | Native Linux `/proc`, `statvfs`, PSI, `pidfd`, `openat2`, `inotify`, and `systemd --user` timers; macOS/Windows source adapters; bounded traversal (250k entries, depth 64). | `libc`, POSIX syscalls |
| [`crates/root-guardian`](crates/root-guardian) | 11-stage authorization pipeline, unified `MaintenanceService`, descriptor-pinned quarantine, CRC-32 framed recovery journal, and adversarial fault-injection tests. | `root-core`, `root-platform` |
| [`crates/root-cli`](crates/root-cli) | Headless CLI (`status`, `doctor`, `scan`, `discover`, `inspect`, `quarantine`, `undo`, `purge`, `stop-orphan`, `explain`, `report`, `schedule`, `monitor`). | `root-core`, `root-platform`, `root-guardian`, `clap` |
| [`crates/root-gui`](crates/root-gui) | Optional 5-tab GTK4 + Libadwaita desktop app with background `InspectionWorker`, live progress/cancellation, and headless view-model testability. | Optional `gtk4`, `libadwaita` |

---

## Documentation

- [Architecture](ARCHITECTURE.md) — System architecture, crate topology, operating modes, and transactional lifecycle
- [CLI Reference](docs/cli-reference.md) — Complete subcommand reference, flags, JSON schemas, and terminal invariants
- [Desktop GUI Guide](docs/gui.md) — 5-tab GTK4/Libadwaita layout, Designing-Skills compliance, and concurrency model
- [Guardian Safety](docs/guardian-safety.md) — 11-stage authorization pipeline, quarantine vault, and journal durability
- [Cleanup Policy](docs/cleanup-policy.md) — Classification tiers, Git dirty-tree protection, and quarantine semantics
- [Threat Model](docs/threat-model.md) — Defenses against path traversal, TOCTOU, symlinks, PID reuse, and mount escapes
- [Platform Support](docs/platform.md) — Cross-platform abstraction layer and Tier 1–3 validation matrix
- [Installation Guide](docs/installation.md) — `.deb`, unprivileged tarball, and source build instructions
- [Testing Strategy](docs/testing-strategy.md) — Sandboxed multi-tier testing and continuous assurance gates
- [Release Process](docs/release-process.md) — Repeatable release workflow, quality gates, and checksum verification
- [Requirements](REQUIREMENTS.md) · [Roadmap](docs/roadmap.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)
- Research: [AI Agent Footprints](docs/research/agent-footprints.md) · [Linux Resource Management](docs/research/linux-resource-management.md)

---

## Safety guarantees

- **Rootless & Unprivileged:** Executes entirely in user space (`~/.config/root`, `$XDG_STATE_HOME/root`, `systemd --user`). Root never requests `sudo`, never uses `setuid`, and never modifies system directories.
- **100% Offline & Metadata-Only:** Zero network calls, zero telemetry, and zero AI/LLM runtime dependencies. Inspects file metadata only and redacts sensitive process command lines.
- **Guardian-Authorized & Reversible:** Every cleanup moves files atomically to the Quarantine Vault first with open-FD checks, Git dirty-tree protection, and conflict-aware `undo` before any permanent `purge`.

---

## Contributing & Changelog

Bug reports, platform fixes, and pull requests are welcome. Before opening a PR, verify the test suites and all 12 continuous assurance invariants pass locally:

```bash
cargo test --workspace --all-targets             # 440 headless workspace tests
cargo test --features gtk -p root-gui            # 33 native GTK4 GUI tests
python3 .github/scripts/test_invariants.py       # Invariant checker unit tests
python3 .github/scripts/check_invariants.py      # All 12 repository invariants
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines, [SECURITY.md](SECURITY.md) for responsible disclosure, [CHANGELOG.md](CHANGELOG.md) for release history, or open an issue on [GitHub Issues](https://github.com/realmadede/Root/issues).

---

## Star history

<a href="https://www.star-history.com/#realmadede/Root&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=realmadede/Root&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=realmadede/Root&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=realmadede/Root&type=Date" />
 </picture>
</a>

---

## Attribution & License

- **Design Foundation:** Desktop UI adheres to the [Designing-Skills](https://github.com/realmadede/Designing-Skills.git) reference specification and GNOME Human Interface Guidelines.
- **Platform & UI Stack:** Built with [Rust](https://www.rust-lang.org/), [GTK4](https://www.gtk.org/), and [Libadwaita](https://gnome.pages.gitlab.gnome.org/libadwaita/) using native Linux kernel interfaces.
- **License:** Released under the [MIT License](LICENSE).

---

<div align="center">

<img src="data/icons/io.github.realmadede.Root.svg" alt="Root" width="36" height="36" />

<br />

Made for Linux · [Docs](#documentation) · [Report a bug](https://github.com/realmadede/Root/issues) · Star the repo on [GitHub](https://github.com/realmadede/Root) if Root helps you

</div>
