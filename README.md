<div align="center">
  <img src="data/icons/io.github.realmadede.Root.svg" width="96" height="96" alt="Root" />

  <h1>Root</h1>

  <p>
    <strong>Deterministic disk, memory, and agent-footprint hygiene for Linux.</strong><br />
    Inspect storage &amp; RAM with live graphs, quarantine stale scratchpads and build trees, undo safely, and stop orphaned dev processes — rootless, reversible, and 100% offline.
  </p>

  <p>
    <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/RELEASE-v0.1.0--rc.1-2ea043?style=for-the-badge&logo=github&logoColor=white" alt="Release v0.1.0-rc.1" /></a>
    <a href="docs/platform.md"><img src="https://img.shields.io/badge/PLATFORM-LINUX%20%28TIER%201%29-1f6feb?style=for-the-badge&logo=linux&logoColor=white" alt="Platform Linux Tier 1" /></a>
    <a href="docs/cli-reference.md"><img src="https://img.shields.io/badge/DOCS-GUIDES-4a5568?style=for-the-badge" alt="Docs Guides" /></a>
  </p>

  <p>
    <a href="docs/testing-strategy.md"><img src="https://img.shields.io/badge/Root%20Tests-439%20passing-2ea043?style=flat-square&logo=github&logoColor=white" alt="Tests Passing" /></a>
    <a href="docs/gui.md"><img src="https://img.shields.io/badge/Linux-GNOME%2047%2B%20%7C%20GTK4-3584e4?style=flat-square" alt="Linux GNOME GTK4" /></a>
    <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/built%20with-Rust%20%C2%B7%20GTK4%20%C2%B7%20libadwaita-e05d44?style=flat-square" alt="Built with Rust GTK4 libadwaita" /></a>
    <a href="docs/guardian-safety.md"><img src="https://img.shields.io/badge/safety-rootless%20%C2%B7%20reversible-2ea043?style=flat-square" alt="Safety Rootless Reversible" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4a5568?style=flat-square" alt="License MIT" /></a>
  </p>

  <p>
    <a href="#installation-methods">Install</a> &middot;
    <a href="#what-root-does">Features</a> &middot;
    <a href="#basic-usage">CLI &amp; GUI</a> &middot;
    <a href="#security-model-and-production-invariants">Security</a> &middot;
    <a href="#workspace-architecture">Architecture</a> &middot;
    <a href="#documentation-index">Docs</a>
  </p>
</div>

---

## What Root Does

Autonomous AI coding agents (such as Google Antigravity, Claude Code, OpenAI Codex, Gemini CLI, and Aider) and modern developer toolchains (Node.js/npm, pnpm, Rust/Cargo, Python) generate significant ephemeral storage and background processes:

1. **Agent Scratchpads and Worktrees**: Cloned repositories, test sandboxes, and transient worktrees that accumulate across iterative coding sessions.
2. **Diagnostic Logs and Traces**: Multi-megabyte raw execution outputs, rotated CLI logs, and telemetry caches.
3. **Leaked Shell Environments**: Orphaned UUID directory structures and captured environment wrappers.
4. **Orphaned Background Daemons**: Abandoned development servers (Vite, Next.js) and language servers (`rust-analyzer`, `tsserver`, `pyright`) left running under init after terminal closures.

Root identifies, classifies, and audits these resources deterministically—providing developers and system administrators with complete visibility into agentic footprints.

---

## Local-First and Offline Guarantees

- **100% Offline**: Root never communicates over external networks. There are zero remote API calls, zero cloud telemetry pipelines, and zero analytics pings.
- **Deterministic and Algorithmic**: Resource classification derives entirely from explicit, audited rules. Root uses zero heuristic AI models or non-deterministic scoring.
- **Privacy-Preserving Metadata Inspection**: Root inspects filesystem metadata (paths, sizes, timestamps, inodes, permissions) only. It never reads, logs, or indexes private user documents, conversation histories (`transcript.jsonl`), authentication tokens, or credential files.
- **Zero Elevated Privileges**: Root executes entirely in unprivileged user space. It never requests `sudo`, never runs `setuid`, and never writes to system-wide directories.

---

## Platform Support Strategy

Root categorizes platform support into three operational tiers:

| Tier | Platforms | Packaging & Delivery | Interface Support | Validation Status |
|---|---|---|---|---|
| **Tier 1: Validated Release** | Linux (x86_64)<br>Debian, Kali, Ubuntu, Fedora, Arch | Debian package (`.deb`), portable archive (`.tar.gz`), source | Headless CLI (`root`) and native desktop GUI (`root-gui`) | **Verified**: Tested on Kali Linux with GNOME 47 / Wayland |
| **Tier 2: Experimental Package** | None in v1.0 | None | None | N/A |
| **Tier 3: Source Support Only** | macOS (Darwin x86_64 / arm64)<br>Windows 11 (x86_64) | Build from source via Cargo | Headless CLI (`root`) platform adapters | **Verified in CI**: Platform adapters compile and pass unit tests |

For full platform matrix and capability breakdown, see [docs/platform.md](docs/platform.md).

---

## Installation Methods

### Method 1: Debian / Ubuntu / Kali Linux (`.deb` Package)

The Debian package installs both the headless CLI (`/usr/bin/root`) and native desktop GUI (`/usr/bin/root-gui`), along with desktop launchers, scalable icons, and manual pages.

```bash
# Verify cryptographic checksum
sha256sum -c SHA256SUMS

# Install via apt or dpkg
sudo apt install ./dist/root_0.1.0-rc.1-1_amd64.deb
# or
sudo dpkg -i dist/root_0.1.0-rc.1-1_amd64.deb
```

### Method 2: Portable Standalone Tarball (Unprivileged)

The portable distribution requires zero elevated privileges and can be installed into any custom directory (default: `~/.local`):

```bash
# Unpack the archive
tar -xzf dist/root-v0.1.0-rc.1-x86_64-unknown-linux-gnu.tar.gz
cd root-v0.1.0-rc.1-x86_64-unknown-linux-gnu

# Install to ~/.local
./install.sh --prefix ~/.local

# Optional: Verify installation
~/.local/bin/root doctor
```

To remove:
```bash
./uninstall.sh --prefix ~/.local
```

### Method 3: Building from Source

```bash
# Clone the repository
git clone https://github.com/realmadede/Root.git
cd Root

# Build optimized production release binaries
cargo build --release

# Headless CLI only (zero GTK dependencies, suitable for servers/containers)
cargo build --release -p root-cli
```

For complete installation and uninstallation details, see [docs/installation.md](docs/installation.md).

---

## Basic Usage

### Command Line Interface (`root`)

Root provides a comprehensive headless CLI supporting plain text tables, JSON formatting (`--json`), and adherence to the `NO_COLOR` standard.

```bash
# Check host system health, RAM/Swap/Disk bar graphs, memory pressure, and safety boundaries
root status

# Audit platform interfaces, kernel capabilities, and scheduler status
root doctor

# Deterministically scan an explicit workspace directory
root scan --path /path/to/project

# Discover AI coding agent and development tool artifacts across user directories
root discover --agents --tools

# Launch interactive terminal discovery browser
root discover --interactive

# Inspect disk usage bars, inode allocation, and physical storage geometry
root inspect storage --path /path/to/project

# Inspect kernel memory distribution (PSS/USS, swap, PSI pressure stalls)
root inspect memory

# Inspect active processes with RSS/PSS/USS columns, orphan flags, and credential redaction
root inspect processes --user-only

# Safely quarantine an eligible file or directory (agent scratchpad, target/, node_modules/)
root quarantine --path ~/.gemini/antigravity/brain/<uuid>/scratch --dry-run
root quarantine --path ~/.gemini/antigravity/brain/<uuid>/scratch

# Restore a quarantined item back to its original path (conflict-aware; never overwrites)
root undo <TRANSACTION_ID>

# Permanently purge verified items strictly from the local quarantine vault
root purge <TRANSACTION_ID>
root purge --older-than 30
root purge --all

# Gracefully stop a corroborated orphaned dev/agent process via Linux pidfd SIGTERM
root stop-orphan --pid <PID> --dry-run

# Explain resource provenance, classification rule, and safety decision
root explain <rule-id-or-path>

# Generate a comprehensive diagnostic and resource audit report
root report

# Check status of opt-in scheduled inspection service
root schedule status

# Launch live event monitoring terminal dashboard
root monitor
```

For detailed command options and examples, see [docs/cli-reference.md](docs/cli-reference.md).

### Native Desktop Application (`root-gui`)

Root includes a native GNOME desktop application built with GTK4 and Libadwaita adhering to the [Designing-Skills](https://github.com/realmadede/Designing-Skills.git) reference foundation. It features a persistent left vertical sidebar with mutually coordinated page navigation and an operational safety status indicator:

```bash
# Launch the desktop graphical interface
root-gui
```

The desktop interface provides seven dedicated navigation views:
- **Overview**: System memory metrics, swap utilization, PSI pressure stalls, storage gauges, and operational status.
- **Resources**: Bounded resource explorer with explicit folder selection, multi-criteria filtering, and Guardian safety badges.
- **Agents**: Inventory and footprint breakdown across 12 AI coding agents and development toolchains.
- **Processes**: Real-time `/proc` process inspection with attribution confidence and credential redaction.
- **Activity**: Live monitoring dashboard displaying circular event queues and system alerts.
- **Schedule**: User-controlled scheduled inspection interface managing `systemd --user` timers.
- **Settings**: System appearance configuration (light/dark mode), resource budget thresholds, and security policy guarantees.

---

## Security Model and Production Invariants

Root v1.0 enforces an uncompromising security architecture:

1. **Strict Read-Only Production Boundary**: Production releases contain zero filesystem deletion, zero production quarantine, and zero process termination capabilities. All production commands are strictly read-only inspection and monitoring routines.
2. **Guardian Authorization Architecture**: Root's internal Guardian engine (`root-guardian`) enforces an 11-stage authorization pipeline, parent directory pinning, and cryptographic transaction logging. Mutation routines are isolated to synthetic test fixtures and permanently disabled in production builds.
3. **Safe Target Selection**: Root requires explicit target selection for scans (`root scan --path <DIR>` or native file chooser in GUI). It never defaults silently to the current working directory or creates synthetic fixtures during production scans.
4. **Unprivileged Scheduling**: Background scheduling operates strictly as an opt-in `systemd --user` service. It runs under the unprivileged user account and never executes without explicit operator configuration.
5. **Dynamic Link Isolation**: The headless CLI executable (`root`) links exclusively to standard system libraries (`libc`), ensuring zero display server or GTK runtime dependencies on servers or containers.

For comprehensive security analysis, see [SECURITY.md](SECURITY.md), [docs/threat-model.md](docs/threat-model.md), and [docs/guardian-safety.md](docs/guardian-safety.md).

---

## Current Limitations

- **Read-Only Invariant**: Production cleanup, automated pruning, and process termination are disabled in v1.0. Root audits and reports resources; it does not delete them.
- **Desktop Display Requirements**: The desktop GUI (`root-gui`) requires a functional Wayland or X11 display server with GTK 4.12+ and Libadwaita 1.4+. On headless environments, use the standalone `root` CLI.
- **macOS and Windows Binaries**: Native packages (`.pkg`, `.msi`) and native desktop GUIs for macOS and Windows are deferred to future releases. macOS and Windows are supported via source builds of headless platform adapters.
- **Filesystem Traversal Bounds**: Traversal is defensively bounded to 250,000 entries and a maximum recursion depth of 64 levels to prevent memory exhaustion on massive filesystems.

---

## Workspace Architecture

Root is architected as a modular Cargo workspace cleanly separating domain policies, platform bindings, security boundaries, and user interfaces:

```mermaid
flowchart TD
    subgraph UserInterfaces["User Interfaces"]
        GUI["root-gui<br>(GTK4 + Libadwaita)"]
        CLI["root-cli<br>(Terminal Application)"]
    end

    subgraph SecurityAndPolicy["Security & Governance"]
        Guardian["root-guardian<br>(Authorization, Verification, Synthetic Fixtures)"]
    end

    subgraph CoreEngine["Core Engine & Platform"]
        Core["root-core<br>(Domain Models, 12 Discovery Rules, Lifecycle Engine)"]
        Platform["root-platform<br>(/proc, statvfs, PSI, systemd Timers, inotify)"]
    end

    GUI --> Core
    GUI --> Platform
    GUI --> Guardian

    CLI --> Core
    CLI --> Platform
    CLI --> Guardian

    Guardian --> Core
    Guardian --> Platform
    Platform --> Core
```

| Crate | Responsibility | Dependencies |
|---|---|---|
| [**`root-core`**](crates/root-core) | Domain models (`ResourceCandidate`, `ClassificationTier`), catalog of 12 discovery rules, multi-factor lifecycle engine, and synthetic test fixtures. | Minimal (pure Rust, `serde`) |
| [**`root-platform`**](crates/root-platform) | Platform abstraction layer: Linux `/proc`, `statvfs`, PSI, `systemd --user` timers, and `inotify`; pinned directory descriptor abstraction (`PinnedDirectory`, `openat2`); macOS `libproc`, `sysctl`, and `launchd`; Windows Toolhelp32, Task Scheduler XML, and reparse points; bounded traversal engine. | `libc`, POSIX syscalls, `windows-sys` (Windows) |
| [**`root-guardian`**](crates/root-guardian) | Security enforcement: 11-stage authorization pipeline, descriptor-pinned directory relocation, framed recovery journal with CRC-32 integrity and durability, read-only crash reconciler, synthetic fault injection framework, and over 200 adversarial and fault-injection tests. | `root-core`, `root-platform` |
| [**`root-cli`**](crates/root-cli) | Terminal application providing status overview, capability diagnostics (`doctor`), resource inspection, discovery browsing, schedule configuration, explainability, reports, and live monitoring. | `root-core`, `root-platform`, `root-guardian`, `clap` |
| [**`root-gui`**](crates/root-gui) | Native desktop application built with GTK4 and Libadwaita adhering to Designing-Skills reference design. Features 7 dedicated navigation views and headless compilation support. | Optional `gtk4`, `libadwaita` |

---

## Automated Verification and Quality Gates

Root maintains a comprehensive automated test suite and invariant enforcement pipeline:

```bash
# Run all 433 headless workspace tests
cargo test --workspace --all-targets

# Run native GTK GUI test suite (31 tests)
cargo test --features gtk -p root-gui

# Run unit tests for continuous assurance invariant rules
python3 .github/scripts/test_invariants.py

# Verify repository continuous assurance invariants
python3 .github/scripts/check_invariants.py
```

All 434 unique Rust tests and all 12 continuous assurance invariants pass cleanly.

---

## Reporting Bugs and Vulnerabilities

- **Security Vulnerabilities**: For vulnerabilities or security concerns, review [SECURITY.md](SECURITY.md) and report directly to the security contact. Do not open public issues for undisclosed security flaws.
- **Functional Bugs and Feature Requests**: Report general bugs, regressions, or documentation errors via GitHub Issues at [https://github.com/realmadede/Root/issues](https://github.com/realmadede/Root/issues). Please include platform details (`root doctor` output) and reproduction steps.

---

## Documentation Index

### Core Specifications & Policies
| Document | Purpose |
|---|---|
| [**ARCHITECTURE.md**](ARCHITECTURE.md) | System architecture, crate topology, operating modes, and transactional lifecycle. |
| [**SECURITY.md**](SECURITY.md) | Security policy, least-privilege guarantees, and vulnerability reporting. |
| [**REQUIREMENTS.md**](REQUIREMENTS.md) | Functional, non-functional, and platform requirements with implementation status. |
| [**CONTRIBUTING.md**](CONTRIBUTING.md) | Contribution workflow, code standards, and setup instructions. |
| [**CHANGELOG.md**](CHANGELOG.md) | Milestone history across Phases 00–15 and pre-v1.0 hardening. |
| [**docs/roadmap.md**](docs/roadmap.md) | Phased engineering roadmap and governance gates. |
| [**docs/threat-model.md**](docs/threat-model.md) | Threat model (path traversal, TOCTOU, symlinks, PID reuse, mount escapes). |
| [**docs/cleanup-policy.md**](docs/cleanup-policy.md) | Classification tiers, Git safety invariant, and quarantine semantics. |
| [**docs/guardian-safety.md**](docs/guardian-safety.md) | Maintenance safety contract, 11-stage authorization pipeline, and journal durability. |

### Architecture, Usage & Release Guides
| Document | Purpose |
|---|---|
| [**docs/cli-reference.md**](docs/cli-reference.md) | CLI command reference, output formats, and terminal invariants. |
| [**docs/gui.md**](docs/gui.md) | Native GTK4/libadwaita desktop architecture and Designing-Skills foundation. |
| [**docs/platform.md**](docs/platform.md) | Cross-platform abstraction layer and Tier 1–3 readiness matrix. |
| [**docs/installation.md**](docs/installation.md) | Installation and uninstallation instructions (`.deb`, tarball, source). |
| [**docs/testing-strategy.md**](docs/testing-strategy.md) | Sandboxed multi-tier testing and verification strategy. |
| [**docs/release-process.md**](docs/release-process.md) | Repeatable release workflow, quality gates, and checksum verification. |
| [**docs/research/agent-footprints.md**](docs/research/agent-footprints.md) | AI coding agent and developer toolchain storage/process footprints. |
| [**docs/research/linux-resource-management.md**](docs/research/linux-resource-management.md) | Linux `/proc`, PSS/USS, PSI, cgroups v2, and `pidfd` research. |

---

## License

Root is open-source software licensed under the [MIT License](LICENSE).
