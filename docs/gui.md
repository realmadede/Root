# Root Native Desktop GUI Architecture & Design Foundation

`root-gui` is an optional Linux desktop application built with GTK4 and libadwaita (`--features gtk`), strictly decoupled from the headless core crates (`root-core`, `root-platform`, `root-guardian`).

---

## 1. Architectural Isolation & Compilation Modes

- **Headless Core Guarantee**: Core crates never depend on `gtk4`, `libadwaita`, or display libraries. `cargo test --workspace --all-targets` compiles and tests all view-models without GTK installed (`default = []`).
- **Native GTK Mode**: Enabling `--features gtk` compiles the GTK4/libadwaita window, sidebar navigation, and seven views (`cargo build --release -p root-gui --features gtk`).
- **Production Read-Only Boundary**: The GUI exposes zero file deletion, quarantine, or process termination controls.

---

## 2. Design Foundation (Designing-Skills Compliance)

The desktop interface adheres to GNOME Human Interface Guidelines and the Designing-Skills reference (`https://github.com/realmadede/Designing-Skills.git`, commit `2d228630ba1446365f614a108cb8252f1feda202`):

- **Tabular Numbers (`tnum`)**: Live memory counters, byte sizes, PIDs, and stall percentages use Pango `font_features="tnum=1"` and `.numeric` CSS classes to eliminate horizontal layout jitter.
- **Middle Truncation**: Long filesystem paths use `format_path_middle` to preserve workspace roots and leaf filenames on narrow viewports.
- **Markup Safety**: Dynamic strings passed to Pango/GTK labels are escaped via `escape_markup`.
- **Animation Discipline**: Keyboard navigation (`<Control>1`..`<Control>7`, `<Control>R`, `<Control>Q`) switches pages instantaneously with zero animation delay; UI transitions remain under 250ms with ease-out curves.
- **Theme Support**: Integrates `AdwStyleManager` for System Default, Light, and Dark modes.
- **Bounded Rendering**: Resource lists are capped at 500 visible rows with live search and protection-tier filtering to sustain 60fps rendering.

---

## 3. Navigation Shell & Views

The window (`crates/root-gui/src/gtk/window.rs`) uses a persistent left vertical sidebar (`gtk4::ListBox`) coordinated with an `adw::ViewStack` and `RootAppController`:

| View | Shortcut | ViewModel | Capabilities |
|---|---|---|---|
| **Overview** | `Ctrl+1` | `OverviewViewModel` | Physical RAM, swap, PSI stalls, storage capacity, agent footprint summary. |
| **Resources** | `Ctrl+2` | `ResourcesViewModel` | Explicit folder scan (native GTK folder chooser), live text search, protection-tier dropdown filter, Guardian safety badges. |
| **Agents** | `Ctrl+3` | `AgentsViewModel` | Breakdown across 12 AI coding agents and developer toolchains. |
| **Processes** | `Ctrl+4` | `ProcessesViewModel` | Unprivileged `/proc` process inspection with attribution and credential redaction. |
| **Activity** | `Ctrl+5` | `ActivityViewModel` | Mode C live monitoring status, interactive Start/Stop controls, bounded event feed, degraded-state banner. |
| **Schedule** | `Ctrl+6` | `ScheduleViewModel` | Mode B `systemd --user` timer status, interactive Enable/Disable controls, interval/profile display, execution history. |
| **Settings** | `Ctrl+7` | `SettingsViewModel` | Appearance switcher (System/Light/Dark), resource budgets, and security policy invariants. |

---

## 4. Concurrency & Background Workers

- Filesystem traversals run off the GTK main thread in `InspectionWorker` (`crates/root-gui/src/worker/mod.rs`).
- Every scan carries a monotonic `generation` ID and an atomic `CancellationToken`, preventing stale results from overwriting newer UI state and allowing instant cancellation.
- Empirical baseline on Kali Linux (GNOME 47 / Wayland): ~500 ms GUI launch, ~127 MiB idle RSS, ~15.5 ms graceful shutdown.
