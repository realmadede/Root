#[cfg(feature = "gtk")]
use gtk4::prelude::*;
#[cfg(feature = "gtk")]
use libadwaita as adw;
#[cfg(feature = "gtk")]
use libadwaita::prelude::*;
#[cfg(feature = "gtk")]
use root_core::discovery::TargetKind;
#[cfg(feature = "gtk")]
use root_core::model::{ProtectionTier, ResourceCategory};
#[cfg(feature = "gtk")]
use std::cell::RefCell;
#[cfg(feature = "gtk")]
use std::path::PathBuf;
#[cfg(feature = "gtk")]
use std::rc::Rc;

use crate::model::presentation::{
    badge_for_protection_tier, escape_markup, format_bytes_tabular, format_path_middle,
};
use crate::vault::VaultEntry;
use crate::view_model::ResourcesViewModel;

#[cfg(feature = "gtk")]
pub struct ResourcesCallbacks {
    pub on_quarantine: Rc<dyn Fn(PathBuf)>,
    pub on_undo: Rc<dyn Fn(String)>,
    pub on_purge: Rc<dyn Fn(String)>,
}

#[cfg(feature = "gtk")]
pub fn build_resources_view(vm: &ResourcesViewModel) -> gtk4::Widget {
    build_resources_view_interactive(vm, &[], None)
}

#[cfg(feature = "gtk")]
pub fn build_resources_view_interactive(
    vm: &ResourcesViewModel,
    _vault_entries: &[VaultEntry],
    callbacks: Option<ResourcesCallbacks>,
) -> gtk4::Widget {
    let page = adw::PreferencesPage::new();
    let groups = vm.artifact_groups();

    // 1. Summary Header
    let count_group = adw::PreferencesGroup::new();
    count_group.set_title(&escape_markup("Audit & Cleanup"));
    count_group.set_description(Some(
        "Logical artifact groups (agent scratchpads, package caches, build trees) sorted by disk footprint",
    ));

    let total_bytes: u64 = groups
        .iter()
        .map(|g| g.total_allocated_bytes.max(g.total_apparent_bytes))
        .sum();
    let reclaimable_count = groups.iter().filter(|g| g.is_quarantinable).count();

    let count_row = adw::ActionRow::new();
    count_row.set_title("Audited Artifact Groups");
    count_row.set_subtitle(&format!(
        "{} logical group(s) ({} raw entries) | {} eligible for Quarantine | Total: {}",
        groups.len(),
        vm.total_unfiltered_count(),
        reclaimable_count,
        format_bytes_tabular(total_bytes)
    ));
    let count_badge = gtk4::Label::new(Some(&format!("{}", groups.len())));
    count_badge.add_css_class("numeric");
    count_row.add_suffix(&count_badge);
    count_group.add(&count_row);
    page.add(&count_group);

    if groups.is_empty() {
        let status_group = adw::PreferencesGroup::new();
        let empty_row = adw::ActionRow::new();
        empty_row.set_title("No Artifacts Audited Yet");
        empty_row.set_subtitle(&escape_markup(
            "Click 'Audit Agents & Caches' on Overview or the Search icon in the top bar to scan a workspace.",
        ));
        status_group.add(&empty_row);
        page.add(&status_group);
        return page.upcast();
    }

    // 2. Filter & Search Controls
    let filter_group = adw::PreferencesGroup::new();
    filter_group.set_title(&escape_markup("Filter & Search"));

    let search_entry = gtk4::SearchEntry::new();
    search_entry.set_placeholder_text(Some("Search by path, agent, tool, or rule..."));
    search_entry.set_hexpand(true);

    let search_row = adw::ActionRow::new();
    search_row.set_title("Search");
    search_row.add_suffix(&search_entry);
    filter_group.add(&search_row);

    let category_dropdown = gtk4::DropDown::from_strings(&[
        "All Artifacts",
        "AI Agents",
        "Package Caches",
        "Build Trees",
        "Reclaimable Only",
        "Strictly Protected",
    ]);

    let cat_row = adw::ActionRow::new();
    cat_row.set_title("Category Filter");
    cat_row.add_suffix(&category_dropdown);
    filter_group.add(&cat_row);
    page.add(&filter_group);

    // 3. Grouped Artifact ExpanderRows
    let list_group = adw::PreferencesGroup::new();
    list_group.set_title("Discovered Artifacts");
    list_group.set_description(Some(
        "Expand any artifact for rule provenance and safety details, or Quarantine directly",
    ));

    struct GroupFilterRow {
        row: adw::ExpanderRow,
        search_text: String,
        target_kind: TargetKind,
        category: ResourceCategory,
        tier: ProtectionTier,
        is_quarantinable: bool,
    }

    let mut filter_rows = Vec::new();

    for group in groups.iter().take(250) {
        let expander = adw::ExpanderRow::new();
        expander.set_title(&escape_markup(&format_path_middle(&group.root_path, 52)));
        expander.set_subtitle(&escape_markup(&format!(
            "{} | {} entries | Rule: {}",
            group.target_name, group.entry_count, group.rule_id
        )));

        let size_bytes = group.total_allocated_bytes.max(group.total_apparent_bytes);
        let size_label = gtk4::Label::new(Some(&format_bytes_tabular(size_bytes)));
        size_label.add_css_class("numeric");
        expander.add_action(&size_label);

        let badge = badge_for_protection_tier(group.protection_tier);
        let tier_label = gtk4::Label::new(Some(badge.label));
        tier_label.add_css_class("tag");
        tier_label.add_css_class(badge.css_class);
        expander.add_action(&tier_label);

        if group.is_quarantinable && (group.root_path.is_file() || group.root_path.is_dir()) {
            if let Some(ref cb) = callbacks {
                let q_btn = gtk4::Button::with_label("Quarantine");
                q_btn.set_valign(gtk4::Align::Center);
                let on_q = cb.on_quarantine.clone();
                let target_path = group.root_path.clone();
                q_btn.connect_clicked(move |_| {
                    on_q(target_path.clone());
                });
                expander.add_action(&q_btn);
            }
        }

        // Expandable provenance details
        let path_detail = adw::ActionRow::new();
        path_detail.set_title("Full Path");
        path_detail.set_subtitle(&escape_markup(&group.root_path.display().to_string()));
        expander.add_row(&path_detail);

        let ev_detail = adw::ActionRow::new();
        ev_detail.set_title("Classification Evidence");
        ev_detail.set_subtitle(&escape_markup(&group.evidence_summary));
        expander.add_row(&ev_detail);

        let size_detail = adw::ActionRow::new();
        size_detail.set_title("Storage Accounting");
        size_detail.set_subtitle(&format!(
            "Physical Allocated: {} | Apparent Logical: {} | Entries: {}",
            format_bytes_tabular(group.total_allocated_bytes),
            format_bytes_tabular(group.total_apparent_bytes),
            group.entry_count
        ));
        expander.add_row(&size_detail);

        let search_text = format!(
            "{} {} {} {:?} {}",
            group.root_path.to_string_lossy().to_lowercase(),
            group.target_name.to_lowercase(),
            group.rule_id.to_lowercase(),
            group.category,
            badge.label.to_lowercase()
        );

        filter_rows.push(GroupFilterRow {
            row: expander.clone(),
            search_text,
            target_kind: group.target_kind,
            category: group.category,
            tier: group.protection_tier,
            is_quarantinable: group.is_quarantinable,
        });

        list_group.add(&expander);
    }

    page.add(&list_group);

    let rows_rc = Rc::new(RefCell::new(filter_rows));
    let active_query = Rc::new(RefCell::new(String::new()));
    let active_cat_idx = Rc::new(RefCell::new(0u32));

    let update_visibility = {
        let rows = rows_rc.clone();
        let query_rc = active_query.clone();
        let cat_rc = active_cat_idx.clone();
        move || {
            let query = query_rc.borrow().to_lowercase();
            let cat_idx = *cat_rc.borrow();
            let rows = rows.borrow();

            for item in rows.iter() {
                let matches_query = query.is_empty() || item.search_text.contains(&query);
                let matches_cat = match cat_idx {
                    0 => true,
                    1 => item.target_kind == TargetKind::Agent,
                    2 => item.category == ResourceCategory::PackageCache,
                    3 => item.category == ResourceCategory::BuildArtifact,
                    4 => item.is_quarantinable,
                    5 => item.tier == ProtectionTier::StrictlyProtected,
                    _ => true,
                };
                item.row.set_visible(matches_query && matches_cat);
            }
        }
    };

    {
        let query_rc = active_query.clone();
        let update = update_visibility.clone();
        search_entry.connect_search_changed(move |entry| {
            *query_rc.borrow_mut() = entry.text().to_string();
            update();
        });
    }

    {
        let cat_rc = active_cat_idx.clone();
        let update = update_visibility;
        category_dropdown.connect_selected_notify(move |drop| {
            *cat_rc.borrow_mut() = drop.selected();
            update();
        });
    }

    page.upcast()
}
