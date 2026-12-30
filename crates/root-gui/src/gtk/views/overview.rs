#[cfg(feature = "gtk")]
use gtk4::prelude::*;
#[cfg(feature = "gtk")]
use libadwaita as adw;
#[cfg(feature = "gtk")]
use libadwaita::prelude::*;
#[cfg(feature = "gtk")]
use root_core::discovery::{ArtifactGroup, TargetKind};
#[cfg(feature = "gtk")]
use root_core::model::{ProtectionTier, ResourceCategory};
#[cfg(feature = "gtk")]
use root_guardian::MaintenanceService;
#[cfg(feature = "gtk")]
use std::rc::Rc;

use crate::model::presentation::{escape_markup, format_bytes_tabular, format_path_middle};
use crate::view_model::OverviewViewModel;

#[cfg(feature = "gtk")]
use crate::gtk::charts::{
    build_kpi_card, build_ring_gauge, build_stacked_storage_bar, StorageSegment,
};

#[cfg(feature = "gtk")]
pub struct OverviewCallbacks {
    pub on_audit_defaults: Rc<dyn Fn()>,
    pub on_scan_folder: Rc<dyn Fn()>,
    pub on_open_audit: Rc<dyn Fn()>,
}

/// Computes a clamped usage percentage (0.0..=100.0).
#[cfg(feature = "gtk")]
fn usage_pct(used: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        ((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
    }
}

#[cfg(feature = "gtk")]
pub fn build_overview_view(vm: &OverviewViewModel) -> gtk4::Widget {
    build_overview_view_interactive(vm, &[], None)
}

#[cfg(feature = "gtk")]
pub fn build_overview_view_interactive(
    vm: &OverviewViewModel,
    groups: &[ArtifactGroup],
    callbacks: Option<OverviewCallbacks>,
) -> gtk4::Widget {
    let page = adw::PreferencesPage::new();

    let ram_used = vm.total_ram_bytes.saturating_sub(vm.available_ram_bytes);
    let ram_pct = usage_pct(ram_used, vm.total_ram_bytes);
    let swap_pct = usage_pct(vm.swap_used_bytes, vm.swap_total_bytes);
    let disk_used = vm
        .filesystem_capacity_bytes
        .saturating_sub(vm.filesystem_available_bytes);
    let disk_pct = usage_pct(disk_used, vm.filesystem_capacity_bytes);

    let saved_bytes = MaintenanceService::lifetime_reclaimed_bytes();

    // Compute cleanable breakdown by safety & category
    let mut safe_bytes = 0u64;
    let mut care_bytes = 0u64;
    let mut protected_bytes = 0u64;
    let mut agent_bytes = 0u64;
    let mut cache_bytes = 0u64;
    let mut build_bytes = 0u64;
    let mut other_bytes = 0u64;

    for g in groups {
        let sz = g.total_allocated_bytes.max(g.total_apparent_bytes);
        match g.protection_tier {
            ProtectionTier::SafeRecoverable | ProtectionTier::ObsoleteTransient => {
                safe_bytes = safe_bytes.saturating_add(sz);
            }
            ProtectionTier::UserConfirmRequired => {
                care_bytes = care_bytes.saturating_add(sz);
            }
            ProtectionTier::StrictlyProtected | ProtectionTier::NonActionable => {
                protected_bytes = protected_bytes.saturating_add(sz);
            }
        }
        if g.target_kind == TargetKind::Agent {
            agent_bytes = agent_bytes.saturating_add(sz);
        } else if g.category == ResourceCategory::PackageCache {
            cache_bytes = cache_bytes.saturating_add(sz);
        } else if g.category == ResourceCategory::BuildArtifact {
            build_bytes = build_bytes.saturating_add(sz);
        } else {
            other_bytes = other_bytes.saturating_add(sz);
        }
    }

    let reclaimable_now = safe_bytes.saturating_add(care_bytes);

    // 1. 4-Card KPI Metric Strip
    let kpi_group = adw::PreferencesGroup::new();
    let kpi_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    kpi_row.set_homogeneous(true);

    kpi_row.append(&build_kpi_card(
        "Free Space",
        &format_bytes_tabular(vm.filesystem_available_bytes),
        &format!("{:.1}% used", disk_pct),
        None,
    ));
    kpi_row.append(&build_kpi_card(
        "Saved by Root",
        &format_bytes_tabular(saved_bytes),
        "Lifetime reclaimed",
        None,
    ));
    kpi_row.append(&build_kpi_card(
        "Safe to Clean",
        &format_bytes_tabular(reclaimable_now),
        &format!(
            "{} group(s)",
            groups.iter().filter(|g| g.is_quarantinable).count()
        ),
        if reclaimable_now > 0 {
            Some("success")
        } else {
            None
        },
    ));
    kpi_row.append(&build_kpi_card(
        "Memory Load",
        &format!("{:.0}%", ram_pct),
        &format!(
            "{} / {}",
            format_bytes_tabular(ram_used),
            format_bytes_tabular(vm.total_ram_bytes)
        ),
        None,
    ));
    kpi_group.add(&kpi_row);
    page.add(&kpi_group);

    // 2. Quick Scan Action Bar
    if let Some(ref cb) = callbacks {
        let cta_group = adw::PreferencesGroup::new();
        let cta_row = adw::ActionRow::new();
        cta_row.set_title("Scan");

        let btn_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        btn_box.set_valign(gtk4::Align::Center);

        let audit_btn = gtk4::Button::with_label("Quick Scan");
        audit_btn.add_css_class("suggested-action");
        let on_audit = cb.on_audit_defaults.clone();
        audit_btn.connect_clicked(move |_| on_audit());

        let folder_btn = gtk4::Button::with_label("Choose Folder");
        let on_folder = cb.on_scan_folder.clone();
        folder_btn.connect_clicked(move |_| on_folder());

        btn_box.append(&audit_btn);
        btn_box.append(&folder_btn);
        cta_row.add_suffix(&btn_box);
        cta_group.add(&cta_row);
        page.add(&cta_group);
    }

    // 3. 2-Column Visual Dashboard (Ring Gauges + Cleanable by Safety)
    let dash_group = adw::PreferencesGroup::new();
    let dash_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
    dash_box.set_homogeneous(true);

    // Left Card: Disk / RAM / Swap Donut Ring Gauges
    let rings_card = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    rings_card.add_css_class("card");
    let rings_inner = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    rings_inner.set_margin_top(14);
    rings_inner.set_margin_bottom(14);
    rings_inner.set_margin_start(16);
    rings_inner.set_margin_end(16);

    let rings_title = gtk4::Label::new(Some("System Gauges"));
    rings_title.add_css_class("heading");
    rings_title.set_xalign(0.0);
    rings_inner.append(&rings_title);

    let rings_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    rings_row.set_homogeneous(true);
    rings_row.append(&build_ring_gauge(
        disk_pct,
        "Disk",
        &format!(
            "{} free",
            format_bytes_tabular(vm.filesystem_available_bytes)
        ),
    ));
    rings_row.append(&build_ring_gauge(
        ram_pct,
        "RAM",
        &format!("{} avail", format_bytes_tabular(vm.available_ram_bytes)),
    ));
    rings_row.append(&build_ring_gauge(
        swap_pct,
        "Swap",
        &format!("{} used", format_bytes_tabular(vm.swap_used_bytes)),
    ));
    rings_inner.append(&rings_row);
    rings_card.append(&rings_inner);
    dash_box.append(&rings_card);

    // Right Card: Cleanable by Safety
    let safety_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    safety_card.add_css_class("card");
    let safety_inner = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    safety_inner.set_margin_top(14);
    safety_inner.set_margin_bottom(14);
    safety_inner.set_margin_start(16);
    safety_inner.set_margin_end(16);

    let safety_title = gtk4::Label::new(Some("Cleanable by Safety"));
    safety_title.add_css_class("heading");
    safety_title.set_xalign(0.0);
    safety_inner.append(&safety_title);

    let safety_total = safe_bytes
        .saturating_add(care_bytes)
        .saturating_add(protected_bytes)
        .max(1);

    for (label, bytes, css_class) in [
        ("Safe", safe_bytes, "success"),
        ("With Care", care_bytes, "warning"),
        ("Protected", protected_bytes, "error"),
    ] {
        let row_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
        let lbl = gtk4::Label::new(Some(label));
        lbl.set_xalign(0.0);
        lbl.set_width_chars(10);

        let bar = gtk4::ProgressBar::new();
        bar.set_fraction((bytes as f64 / safety_total as f64).clamp(0.0, 1.0));
        bar.set_hexpand(true);
        bar.set_valign(gtk4::Align::Center);
        bar.add_css_class(css_class);

        let sz = gtk4::Label::new(Some(&format_bytes_tabular(bytes)));
        sz.add_css_class("numeric");
        sz.add_css_class("dim-label");
        sz.set_width_chars(10);
        sz.set_xalign(1.0);

        row_box.append(&lbl);
        row_box.append(&bar);
        row_box.append(&sz);
        safety_inner.append(&row_box);
    }

    // Compact PSI line at bottom of right card
    let psi_lbl = gtk4::Label::new(Some(&if vm.psi_supported {
        format!(
            "Memory Pressure · {} (10s {:.1}% · 60s {:.1}%)",
            vm.pressure_severity.label(),
            vm.psi_10s_stall,
            vm.psi_60s_stall
        )
    } else {
        "Memory Pressure · Unavailable".to_string()
    }));
    psi_lbl.add_css_class("caption");
    psi_lbl.add_css_class("dim-label");
    psi_lbl.add_css_class("numeric");
    psi_lbl.set_xalign(0.0);
    psi_lbl.set_margin_top(6);
    safety_inner.append(&psi_lbl);

    safety_card.append(&safety_inner);
    dash_box.append(&safety_card);

    dash_group.add(&dash_box);
    page.add(&dash_group);

    // 4. macOS-Style Stacked Storage Breakdown Bar
    let bar_group = adw::PreferencesGroup::new();
    let bar_card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    bar_card.add_css_class("card");
    let bar_inner = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    bar_inner.set_margin_top(14);
    bar_inner.set_margin_bottom(14);
    bar_inner.set_margin_start(16);
    bar_inner.set_margin_end(16);

    let bar_title = gtk4::Label::new(Some("Storage Breakdown"));
    bar_title.add_css_class("heading");
    bar_title.set_xalign(0.0);
    bar_inner.append(&bar_title);

    let audited_total = agent_bytes
        .saturating_add(cache_bytes)
        .saturating_add(build_bytes)
        .saturating_add(other_bytes);
    let user_data_bytes = disk_used.saturating_sub(audited_total);

    let mut segments = vec![StorageSegment {
        label: "System & Data".to_string(),
        bytes: user_data_bytes,
        rgb: (0.48, 0.50, 0.55),
    }];
    if agent_bytes > 0 {
        segments.push(StorageSegment {
            label: "AI Agents".to_string(),
            bytes: agent_bytes,
            rgb: (0.88, 0.42, 0.28),
        });
    }
    if cache_bytes > 0 {
        segments.push(StorageSegment {
            label: "Dev Caches".to_string(),
            bytes: cache_bytes,
            rgb: (0.18, 0.72, 0.49),
        });
    }
    if build_bytes > 0 {
        segments.push(StorageSegment {
            label: "Build Trees".to_string(),
            bytes: build_bytes,
            rgb: (0.26, 0.56, 0.90),
        });
    }
    if other_bytes > 0 {
        segments.push(StorageSegment {
            label: "Other".to_string(),
            bytes: other_bytes,
            rgb: (0.58, 0.44, 0.86),
        });
    }
    segments.push(StorageSegment {
        label: "Free".to_string(),
        bytes: vm.filesystem_available_bytes,
        rgb: (0.30, 0.32, 0.36),
    });

    bar_inner.append(&build_stacked_storage_bar(
        segments,
        vm.filesystem_capacity_bytes,
    ));
    bar_card.append(&bar_inner);
    bar_group.add(&bar_card);
    page.add(&bar_group);

    // 5. Top Reclaimable Quick List (when audit groups exist)
    let reclaimable: Vec<&ArtifactGroup> = groups
        .iter()
        .filter(|g| g.is_quarantinable)
        .take(5)
        .collect();
    if !reclaimable.is_empty() {
        let top_group = adw::PreferencesGroup::new();
        top_group.set_title("Top Reclaimable");
        for g in reclaimable {
            let row = adw::ActionRow::new();
            row.set_title(&escape_markup(&format_path_middle(&g.root_path, 52)));
            row.set_subtitle(&escape_markup(&format!(
                "{} · {} entries",
                g.target_name, g.entry_count
            )));

            let suffix_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
            suffix_box.set_valign(gtk4::Align::Center);

            let sz = gtk4::Label::new(Some(&format_bytes_tabular(
                g.total_allocated_bytes.max(g.total_apparent_bytes),
            )));
            sz.add_css_class("numeric");
            suffix_box.append(&sz);

            if let Some(ref cb) = callbacks {
                let review_btn = gtk4::Button::with_label("Review");
                review_btn.add_css_class("flat");
                let on_open = cb.on_open_audit.clone();
                review_btn.connect_clicked(move |_| on_open());
                suffix_box.append(&review_btn);
            }

            row.add_suffix(&suffix_box);
            top_group.add(&row);
        }
        page.add(&top_group);
    }

    page.upcast()
}
