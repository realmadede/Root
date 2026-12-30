use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "root",
    author = "Madede <bagomwaraphael@gmail.com>",
    version = env!("CARGO_PKG_VERSION"),
    about = "Deterministic, security-first Linux resource management utility",
    long_about = "Root is a deterministic, security-first Linux system utility engineered to help developers understand, audit, and safely inspect system resources accumulated through agentic coding workflows."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Inspect system capabilities, kernel interfaces, memory distribution, and XDG paths
    Doctor,

    /// Concise system overview, memory pressure, supported targets, and scan activity
    Status {
        /// Output status summary as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Scan and audit development resources within a target directory (Production Read-Only)
    Scan {
        /// Target directory path to scan (e.g. '--path /path/to/project')
        #[arg(short, long)]
        path: Option<PathBuf>,

        /// Dry-run simulation (mandated in Phase 05)
        #[arg(long, default_value_t = true)]
        dry_run: bool,

        /// Output results as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,

        /// Launch interactive read-only resource browser
        #[arg(short, long, default_value_t = false)]
        interactive: bool,
    },

    /// Discover and classify resources created by AI coding agents and development tools
    Discover {
        /// Optional root path to scan (defaults to standard agent base locations when omitted)
        #[arg(short, long)]
        path: Option<PathBuf>,

        /// Filter discovery to AI coding agents only
        #[arg(long, default_value_t = false)]
        agents: bool,

        /// Filter discovery to development tooling only
        #[arg(long, default_value_t = false)]
        tools: bool,

        /// Filter discovery to a specific AI coding agent (e.g. antigravity, claude, codex, gemini, aider)
        #[arg(long)]
        agent: Option<String>,

        /// Filter discovery to a specific development tool (e.g. rust, cargo, node, npm, pnpm, python, git, lsp, dev)
        #[arg(long)]
        tool: Option<String>,

        /// Output results as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,

        /// Launch interactive read-only resource browser
        #[arg(short, long, default_value_t = false)]
        interactive: bool,
    },

    /// Inspect Linux platform resources, memory distribution, running processes, storage, or transaction journals
    Inspect {
        #[command(subcommand)]
        target: InspectCommands,
    },

    /// Explain the origin, matched rule, evidence provenance, and Guardian safety decision for a resource
    Explain {
        /// Resource identifier, discovery rule ID (e.g. antigravity-scratch, claude-session-data), or filesystem path
        #[arg(value_name = "RESOURCE_ID")]
        identifier: String,

        /// Output explanation as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Generate a comprehensive diagnostic and resource audit report
    Report {
        /// Optional target path for resource accounting (defaults to detected agent roots)
        #[arg(short, long)]
        path: Option<PathBuf>,

        /// Output report as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Manage Mode B scheduled inspections and systemd user timers
    Schedule {
        #[command(subcommand)]
        command: ScheduleCommands,
    },

    /// Lightweight live resource event monitoring (Mode C)
    Monitor {
        /// Explicit directory path(s) to monitor
        #[arg(short, long, value_delimiter = ',')]
        path: Vec<PathBuf>,

        /// Restrict observation to a specific agent target (e.g. antigravity, claude)
        #[arg(short, long)]
        agent: Option<String>,

        /// Enable lightweight process observation
        #[arg(short = 'P', long, default_value_t = false)]
        processes: bool,

        /// Enable periodic memory snapshots
        #[arg(short = 'M', long, default_value_t = false)]
        memory: bool,

        /// Sampling interval in seconds (default: 1.0)
        #[arg(short, long, default_value_t = 1.0)]
        interval: f64,

        /// Maximum monitoring duration in seconds (optional session timeout)
        #[arg(short, long)]
        duration: Option<u64>,

        /// Maximum queued events buffer limit
        #[arg(long, default_value_t = 5000)]
        max_events: usize,

        /// Maximum inotify watch count limit
        #[arg(long, default_value_t = 512)]
        max_watches: usize,

        /// Stream events as newline-delimited JSON (JSON Lines)
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Atomically move an eligible file or directory (e.g. agent scratchpad, target/) into the local quarantine vault
    Quarantine {
        /// Target file or directory path to quarantine
        #[arg(short, long)]
        path: PathBuf,

        /// Preview eligibility, rule match, and destination without moving files
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Grant explicit operator confirmation without interactive stdin prompt
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,

        /// Output transaction details as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Roll back a quarantined file to its original path (conflict-aware; never overwrites)
    Undo {
        /// Transaction ID returned by 'root quarantine' or 'root inspect transactions'
        #[arg(value_name = "TRANSACTION_ID")]
        transaction_id: String,

        /// Output restoration result as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Permanently remove verified item(s) strictly from the local quarantine vault
    Purge {
        /// Transaction ID of a verified quarantined resource (omit when using --all or --older-than)
        #[arg(value_name = "TRANSACTION_ID")]
        transaction_id: Option<String>,

        /// Purge all verified items currently in the quarantine vault
        #[arg(long, default_value_t = false)]
        all: bool,

        /// Purge verified items quarantined more than N days ago
        #[arg(long, value_name = "DAYS")]
        older_than: Option<u64>,

        /// Grant explicit operator confirmation without interactive stdin prompt
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,

        /// Output purge result as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Gracefully stop a corroborated orphaned dev/agent process via Linux pidfd SIGTERM
    StopOrphan {
        /// Process ID of an abandoned dev/agent process (PPID=1, TTY=0, invoking UID)
        #[arg(short, long)]
        pid: u32,

        /// Preview process identity and orphan verification without sending SIGTERM
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Grant explicit operator confirmation without interactive stdin prompt
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,

        /// Output result as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ScheduleCommands {
    /// Show current scheduling status, active frequency, and next trigger
    Status {
        /// Output status as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Enable periodic scheduled inspection
    Enable {
        /// Recurrence interval: hourly, daily, weekly, or valid OnCalendar expression
        #[arg(short, long)]
        interval: Option<String>,

        /// Inspection profile: lightweight, standard, or comprehensive
        #[arg(short, long)]
        profile: Option<String>,

        /// Comma-separated list of target directories to scan
        #[arg(short, long, value_delimiter = ',')]
        targets: Vec<PathBuf>,

        /// Enable desktop notifications upon scan completion
        #[arg(long, default_value_t = false)]
        notify: bool,

        /// Enable catch-up execution after workstation wake or power-on (disabled by default)
        #[arg(long, default_value_t = false)]
        catch_up: bool,

        /// Restrict scheduled scans to AC power only (skip on battery)
        #[arg(long, default_value_t = false)]
        ac_only: bool,

        /// Maximum duration budget in seconds
        #[arg(long)]
        max_duration: Option<u64>,

        /// Maximum scanned entries budget
        #[arg(long)]
        max_entries: Option<usize>,

        /// Maximum traversal depth budget
        #[arg(long)]
        max_depth: Option<usize>,

        /// Explicit path to Root binary (defaults to current running executable)
        #[arg(long)]
        exec_path: Option<PathBuf>,

        /// Bypass interactive confirmation prompt
        #[arg(long, default_value_t = false)]
        non_interactive: bool,
    },

    /// Disable scheduled inspection timer and stop future executions
    Disable,

    /// List configured inspection profiles and targets
    List,

    /// Execute scheduled inspection pass immediately (read-only)
    Run {
        /// Dry-run simulation (mandated in Phase 06)
        #[arg(long, default_value_t = true)]
        dry_run: bool,

        /// Dispatch desktop notification upon completion
        #[arg(long, default_value_t = false)]
        notify: bool,
    },

    /// View historical execution logs for scheduled runs
    History {
        /// Maximum number of records to display
        #[arg(short, long)]
        limit: Option<usize>,

        /// Output history as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Remove all Root systemd user units and delete schedule configuration
    Remove,
}

#[derive(Subcommand, Debug, Clone)]
pub enum InspectCommands {
    /// Inspect host RAM, swap accounting, and PSI memory pressure stalls
    Memory {
        /// Output results as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Enumerate and inspect running processes via /proc with privacy protections
    Processes {
        /// Restrict inspection to processes owned by the current invoking user
        #[arg(long, default_value_t = false)]
        user_only: bool,

        /// Output results as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Inspect filesystem capacity, free space, and directory allocation (apparent vs allocated, sparse, multi-link)
    Storage {
        /// Optional path to inspect (defaults to current working directory)
        #[arg(short, long)]
        path: Option<PathBuf>,

        /// Output results as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Read-only diagnostic inspection of synthetic transaction recovery journals
    Transactions {
        /// Path to synthetic transaction journal (defaults to .root_journal if present)
        #[arg(short, long)]
        journal_path: Option<PathBuf>,

        /// Output results as structured JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}
