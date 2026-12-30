# Root Native Desktop GUI Architecture & Design Foundation

`root-gui` is an optional Linux desktop application built with GTK4 and libadwaita (`--features gtk`), strictly decoupled from the headless core crates (`root-core`, `root-platform`, `root-guardian`).

---

## 1. Architectural Isolation & Compilation Modes

- **Headless Core Guarantee**: Core crates never depend on `gtk4`, `libadwaita`, or display libraries. `cargo test --workspace --all-targets` compiles and tests all view-models without GTK installed (`default = []`).
- **Native GTK Mode**: Enabling `--features gtk` compiles the GTK4/libadwaita window, split sidebar navigation, and five purpose-built views (`cargo build --release -p root-gui --features gtk`).
- **Guardian-Authorized Reversible Maintenance**: Every file or directory quarantine, undo rollback, and vault purge routes through `root_guardian::MaintenanceService` (atomic `rename` with SHA-256 journaling and open-FD checks). Orphan process termination uses Linux `pidfd_open` + `pidfd_send_signal(SIGTERM)` with explicit user confirmation.

---

## 2. Design Foundation (Designing-Skills Compliance)

The desktop interface adheres to GNOME Human Interface Guidelines and the Designing-Skills reference (`https://github.com/realmadede/Designing-Skills.git`, commit `2d228630ba1446365f614a108cb8252f1feda202`):

- **Tabular Numbers (`tnum`)**: Live memory counters, byte sizes, PIDs, PSS/USS footprints, and stall percentages use Pango `font_features="tnum=1"` and `.numeric` CSS classes to eliminate horizontal layout jitter.
- **Middle Truncation**: Long filesystem paths use `format_path_middle` to preserve workspace roots and leaf filenames on narrow viewports.
- **Markup Safety**: Dynamic strings passed to Pango/GTK labels and `adw::ActionRow` titles/subtitles are escaped via `escape_markup`.
- **Animation Discipline**: Keyboard navigation (`<Control>1`..`<Control>5`, `<Control>R`, `<Control>Q`) switches pages instantaneously with zero animation delay; UI transitions remain under 250ms with ease-out curves.
- **Theme Support & Window Chrome**: Integrates `AdwStyleManager` for System Default, Light, and Dark modes, and splits `adw::HeaderBar` start/end decoration controls cleanly across the sidebar and content panes to honor custom desktop window button layouts.
- **Grouped Artifact Rendering**: Filesystem findings are aggregated into logical `ArtifactGroup` roots (e.g., an agent scratchpad folder, `target/`, `node_modules/`, or package cache root) rendered as expandable `adw::ExpanderRow` entries capped at 250 visible groups with live search and category/tier filtering.

---

## 3. Navigation Shell & Five Views

The window (`crates/root-gui/src/gtk/window.rs`) pairs a persistent left sidebar (`gtk4::ListBox`) with an `adw::ViewStack`, live scan progress banner with Cancel control, and `RootAppController`:

| View | Shortcut | ViewModel | Capabilities |
|---|---|---|---|
| **Overview** | `Ctrl+1` | `OverviewViewModel` | One-click **Audit Agents & Caches** and **Scan Folder...** actions, RAM/swap/PSI/storage visual bar gauges, category footprint breakdown, and top reclaimable artifacts. |
| **Audit & Cleanup** | `Ctrl+2` | `ResourcesViewModel` | Grouped `ArtifactGroup` `adw::ExpanderRow` list with live search, category/tier filtering, provenance & Guardian safety details, and direct **Quarantine** actions. |
| **Quarantine Vault** | `Ctrl+3` | `VaultEntry` (`MaintenanceService`) | Dedicated vault manager showing verified quarantined items, per-item **Undo** and **Purge**, and bulk **Purge > 30d** / **Empty Vault** controls with modal confirmation. |
| **Processes & Live** | `Ctrl+4` | `ProcessesViewModel` / `ActivityViewModel` | Segmented `adw::ViewSwitcher`: **Processes** shows `/proc` attribution, PSS/USS memory, and `pidfd` **Stop Orphan** for corroborated orphans; **Live Activity** manages Mode C real-time monitoring and bounded event stream. |
| **Settings & Schedule** | `Ctrl+5` | `SettingsViewModel` / `ScheduleViewModel` | Segmented `adw::ViewSwitcher`: **Preferences** configures persistent appearance (`~/.config/root/settings.json`), budgets, and security invariants; **Schedule** manages Mode B `systemd --user` timers. |

---

## 4. Concurrency & Background Workers

- Single-directory and multi-root default audits (`~/.gemini`, `~/.claude`, `~/.codex`, `~/.cache/openai`, `~/.cargo/registry/cache`, `~/.npm/_cacache`, `~/.cache/pip`, `~/.cache/uv`, `~/.cache/yarn`, `~/.local/share/pnpm/store`) run off the GTK main thread in `InspectionWorker` (`crates/root-gui/src/worker/mod.rs`).
- Every scan carries a monotonic `generation` ID, an atomic `CancellationToken`, and periodic `ScanProgress` updates, preventing stale results from overwriting newer UI state and allowing instant cancellation.
- Empirical baseline on Kali Linux (GNOME 47 / Wayland): ~500 ms GUI launch, ~127 MiB idle RSS, ~15.5 ms graceful shutdown.
