use root_core::{
    error::{Result, RootError},
    model::PressureMetrics,
    DiscoveryTargetId,
};
use root_platform::{
    traits::{EnvironmentProvider, FilesystemProvider, ResourceAccountant},
    NativeAccountant, NativeEnvironment, NativeFilesystem,
};
use serde::{Deserialize, Serialize};

use crate::{
    history::{load_last_scan, ScanHistoryRecord},
    terminal::{format_bytes, format_percent, render_bar, usage_percent, Style},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub root_version: String,
    pub operating_system: String,
    pub kernel_release: String,
    pub invoking_uid: u32,
    pub total_memory_bytes: u64,
    pub available_memory_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub disk_mount_path: String,
    pub disk_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_available_bytes: u64,
    pub disk_used_pct: f64,
    pub memory_pressure: Option<PressureMetrics>,
    pub supported_discovery_targets: Vec<String>,
    pub last_completed_scan: Option<ScanHistoryRecord>,
    pub safety_mode: String,
}

pub fn run_status(json_output: bool) -> Result<()> {
    let env = NativeEnvironment::new();
    let accountant = NativeAccountant::new();
    let fs = NativeFilesystem::new();

    let caps = accountant.get_capabilities()?;
    let mem = accountant.get_system_memory()?;
    let pressure = accountant.get_pressure_metrics()?;
    let last_scan = load_last_scan();

    let disk_path = env.home_dir();
    let disk_usage = fs
        .get_filesystem_usage(&disk_path)
        .or_else(|_| fs.get_filesystem_usage(std::path::Path::new("/")))
        .ok();
    let (disk_total, disk_available) = disk_usage
        .map(|u| (u.total_bytes, u.available_bytes))
        .unwrap_or((0, 0));
    let disk_used = disk_total.saturating_sub(disk_available);
    let disk_used_pct = usage_percent(disk_used, disk_total);

    let supported_targets = DiscoveryTargetId::all()
        .iter()
        .map(|t| t.name().to_string())
        .collect::<Vec<_>>();

    let swap_used = mem.swap_total_bytes.saturating_sub(mem.swap_free_bytes);

    let report = StatusReport {
        root_version: env!("CARGO_PKG_VERSION").to_string(),
        operating_system: caps.os_name.clone(),
        kernel_release: caps.kernel_version.clone(),
        invoking_uid: env.current_uid(),
        total_memory_bytes: mem.total_bytes,
        available_memory_bytes: mem.available_bytes,
        swap_total_bytes: mem.swap_total_bytes,
        swap_used_bytes: swap_used,
        disk_mount_path: disk_path.display().to_string(),
        disk_total_bytes: disk_total,
        disk_used_bytes: disk_used,
        disk_available_bytes: disk_available,
        disk_used_pct,
        memory_pressure: pressure,
        supported_discovery_targets: supported_targets,
        last_completed_scan: last_scan.clone(),
        safety_mode: "Guardian Quarantine-First (Reversible quarantine, conflict-aware undo, FR-07 Git guard)".to_string(),
    };

    if json_output {
        let json_str = serde_json::to_string_pretty(&report)
            .map_err(|e| RootError::Serialization(e.to_string()))?;
        println!("{}", json_str);
        return Ok(());
    }

    render_status_terminal(&report);
    Ok(())
}

fn render_status_terminal(report: &StatusReport) {
    println!("================================================================================");
    println!(" {}", Style::bold("ROOT SYSTEM STATUS OVERVIEW"));
    println!("================================================================================");
    println!("Platform Identity:");
    println!("  Operating System      : {}", report.operating_system);
    println!("  Kernel Release        : {}", report.kernel_release);
    println!("  Invoking UID          : {}", report.invoking_uid);
    println!("  Root Version          : v{}", report.root_version);
    let sched_config = crate::schedule::load_schedule_config();
    println!(
        "  Scheduled Mode (B)    : {}",
        if sched_config.enabled {
            Style::green("Enabled")
        } else {
            Style::dim("Disabled (by default)")
        }
    );
    println!(
        "  Safety Policy         : {}",
        Style::green(&report.safety_mode)
    );

    println!("\nHost Memory, Disk & Pressure:");
    let ram_used = report
        .total_memory_bytes
        .saturating_sub(report.available_memory_bytes);
    println!(
        "  Physical RAM          : {}  ({:>9} / {:>9}, Avail: {})",
        render_bar(ram_used, report.total_memory_bytes, 20),
        format_bytes(ram_used),
        format_bytes(report.total_memory_bytes),
        format_bytes(report.available_memory_bytes)
    );
    println!(
        "  Swap Storage          : {}  ({:>9} / {:>9})",
        render_bar(report.swap_used_bytes, report.swap_total_bytes, 20),
        format_bytes(report.swap_used_bytes),
        format_bytes(report.swap_total_bytes)
    );
    if report.disk_total_bytes > 0 {
        println!(
            "  Disk Usage (Home FS)  : {}  ({:>9} / {:>9}, Avail: {})",
            render_bar(report.disk_used_bytes, report.disk_total_bytes, 20),
            format_bytes(report.disk_used_bytes),
            format_bytes(report.disk_total_bytes),
            format_bytes(report.disk_available_bytes)
        );
    }

    if let Some(press) = report.memory_pressure {
        println!(
            "  Memory Stalls (PSI)   : 10s: {:>5} | 60s: {:>5} | Full Thrashing: {:>5}",
            format_percent(press.some_10s_pct),
            format_percent(press.some_60s_pct),
            format_percent(press.full_10s_pct)
        );
    } else {
        println!("  Memory Stalls (PSI)   : Not available (CONFIG_PSI unconfigured)");
    }

    println!("\nSupported Discovery Targets (12 Categories):");
    println!("  Agents: Google Antigravity, Claude Code, OpenAI Codex, Gemini CLI, Aider");
    println!(
        "  Tools : Node.js, npm, pnpm (Store Protection), Rust/Cargo, Python/pip, Git, LSP Servers, Dev Servers"
    );

    println!("\nScan Activity:");
    if let Some(ref scan) = report.last_completed_scan {
        println!(
            "  Last Completed Scan   : Completed via '{}'",
            scan.command_source
        );
        println!("  Scanned Root Path     : {}", scan.scan_root);
        println!(
            "  Identified Findings   : {} findings across {} inspected entries",
            scan.total_findings, scan.total_scanned
        );
        println!(
            "  Completeness Status   : {}",
            if scan.is_complete {
                Style::green("COMPLETE")
            } else {
                Style::yellow("INCOMPLETE (halted early)")
            }
        );
    } else {
        println!("  Last Completed Scan   : No previous scan available (run 'root scan' or 'root discover')");
    }

    println!("================================================================================");
}
