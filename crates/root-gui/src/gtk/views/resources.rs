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
use std::collections::BTreeMap;
#[cfg(feature = "gtk")]
use std::path::PathBuf;
#[cfg(feature = "gtk")]
use std::rc::Rc;

#[cfg(feature = "gtk")]
use crate::gtk::charts::build_treemap_widget;
use crate::model::presentation::{
    badge_for_protection_tier, escape_markup, format_bytes_tabular, format_path_middle,
};
use crate::vault::VaultEntry;
use crate::view_model::ResourcesViewModel;

#[cfg(feature = "gtk")]
pub struct ResourcesCallbacks {
    pub on_quarantine: Rc<dyn Fn(PathBuf)>,
    pub on_quarantine_batch: Rc<dyn Fn(Vec<PathBuf>)>,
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
    let groups = vm.artifact_groups();

    if groups.is_empty() {
        let status = adw::StatusPage::builder()
            .icon_name("folder-saved-search-symbolic")
            .title("No Artifacts Yet")
            .description("Run Quick Scan on Overview or Choose Folder in the top bar.")
            .vexpand(true)
            .build();
        let wrapper = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        wrapper.set_vexpand(true);
        wrapper.append(&status);
        return wrapper.upcast();
    }

    let outer = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    outer.set_vexpand(true);
    outer.set_hexpand(true);

    // Top Mode Switcher: List | Map (Treemap)
    let mode_stack = adw::ViewStack::new();
    mode_stack.set_vexpand(true);

    let list_page = adw::PreferencesPage::new();

    let total_bytes: u64 = groups
        .iter()
        .map(|g| g.total_allocated_bytes.max(g.total_apparent_bytes))
        .sum();
    let reclaimable_count = groups.iter().filter(|g| g.is_quarantinable).count();

    // 1. Compact Toolbar (Summary + Inline Search & Category Filter)
    let filter_group = adw::PreferencesGroup::new();
    filter_group.set_title("Audited Artifacts");
    filter_group.set_description(Some(&format!(
        "{} groups ({} files) | {} reclaimable | {}",
        groups.len(),
        vm.total_unfiltered_count(),
        reclaimable_count,
        format_bytes_tabular(total_bytes)
    )));

    let toolbar_row = adw::ActionRow::new();
    toolbar_row.set_title("Filter");

    let ctrl_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    ctrl_box.set_valign(gtk4::Align::Center);

    let search_entry = gtk4::SearchEntry::new();
    search_entry.set_placeholder_text(Some("Search path, agent, or rule..."));
    search_entry.set_width_chars(24);

    let category_dropdown = gtk4::DropDown::from_strings(&[
        "All Artifacts",
        "AI Agents",
        "Package Caches",
        "Build Trees",
        "Reclaimable Only",
        "Large (>= 50 MiB)",
        "Empty Folders",
        "Strictly Protected",
    ]);

    ctrl_box.append(&search_entry);
    ctrl_box.append(&category_dropdown);
    toolbar_row.add_suffix(&ctrl_box);
    filter_group.add(&toolbar_row);
    list_page.add(&filter_group);

    // Sticky Bottom Batch Reclaim Bar (revealed when 1+ items checked)
    let selected_paths: Rc<RefCell<BTreeMap<PathBuf, u64>>> =
        Rc::new(RefCell::new(BTreeMap::new()));

    let batch_bar = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
    batch_bar.set_margin_top(8);
    batch_bar.set_margin_bottom(10);
    batch_bar.set_margin_start(16);
    batch_bar.set_margin_end(16);
    batch_bar.set_visible(false);

    let batch_lbl = gtk4::Label::new(Some("0 selected"));
    batch_lbl.add_css_class("heading");
    batch_lbl.add_css_class("numeric");
    batch_lbl.set_hexpand(true);
    batch_lbl.set_xalign(0.0);

    let batch_btn = gtk4::Button::with_label("Quarantine Selected");
    batch_btn.add_css_class("suggested-action");
    if let Some(ref cb) = callbacks {
        let on_batch = cb.on_quarantine_batch.clone();
        let sel_ref = selected_paths.clone();
        batch_btn.connect_clicked(move |_| {
            let paths: Vec<PathBuf> = sel_ref.borrow().keys().cloned().collect();
            if !paths.is_empty() {
                on_batch(paths);
            }
        });
    }

    batch_bar.append(&batch_lbl);
    batch_bar.append(&batch_btn);

    let refresh_batch_bar = {
        let sel = selected_paths.clone();
        let bar = batch_bar.clone();
        let lbl = batch_lbl.clone();
        let btn = batch_btn.clone();
        Rc::new(move || {
            let map = sel.borrow();
            let count = map.len();
            let bytes: u64 = map.values().sum();
            bar.set_visible(count > 0);
            lbl.set_text(&format!(
                "{} selected · {}",
                count,
                format_bytes_tabular(bytes)
            ));
            btn.set_label(&format!("Quarantine Selected ({})", count));
        })
    };

    // 2. Grouped Artifact ExpanderRows with Multi-Select Checkboxes
    let list_group = adw::PreferencesGroup::new();

    struct GroupFilterRow {
        row: adw::ExpanderRow,
        search_text: String,
        target_kind: TargetKind,
        category: ResourceCategory,
        tier: ProtectionTier,
        is_quarantinable: bool,
        size_bytes: u64,
    }

    let mut filter_rows = Vec::new();

    for group in groups.iter().take(250) {
        let expander = adw::ExpanderRow::new();
        expander.set_title(&escape_markup(&format_path_middle(&group.root_path, 52)));
        expander.set_subtitle(&escape_markup(&format!(
            "{} · {} files",
            group.target_name, group.entry_count
        )));

        let sz_bytes = group.total_allocated_bytes.max(group.total_apparent_bytes);

        if group.is_quarantinable && callbacks.is_some() {
            let check = gtk4::CheckButton::new();
            check.set_valign(gtk4::Align::Center);
            let sel_ref = selected_paths.clone();
            let p_clone = group.root_path.clone();
            let refresh_cb = refresh_batch_bar.clone();
            check.connect_toggled(move |btn| {
                if btn.is_active() {
                    sel_ref.borrow_mut().insert(p_clone.clone(), sz_bytes);
                } else {
                    sel_ref.borrow_mut().remove(&p_clone);
                }
                refresh_cb();
            });
            expander.add_prefix(&check);
        }

        let size_lbl = gtk4::Label::new(Some(&format_bytes_tabular(sz_bytes)));
        size_lbl.add_css_class("numeric");

        let badge_info = badge_for_protection_tier(group.protection_tier);
        let badge = gtk4::Label::new(Some(badge_info.label));
        badge.add_css_class("tag");
        badge.add_css_class(badge_info.css_class);

        let action_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        action_box.set_valign(gtk4::Align::Center);
        action_box.append(&size_lbl);
        action_box.append(&badge);

        if group.is_quarantinable {
            if let Some(ref cb) = callbacks {
                let q_btn = gtk4::Button::with_label("Quarantine");
                let on_q = cb.on_quarantine.clone();
                let target_path = group.root_path.clone();
                q_btn.connect_clicked(move |_| on_q(target_path.clone()));
                action_box.append(&q_btn);
            }
        }
        expander.add_action(&action_box);

        let path_detail = adw::ActionRow::new();
        path_detail.set_title("Path");
        path_detail.set_subtitle(&escape_markup(&group.root_path.display().to_string()));
        expander.add_row(&path_detail);

        let cat_label = match group.category {
            ResourceCategory::PackageCache => "Package Cache",
            ResourceCategory::BuildArtifact => "Build Folder",
            ResourceCategory::AgentScratchpad => "Agent Temporary Data",
            ResourceCategory::DiagnosticLog => "Log File",
            _ => "Workspace Artifact",
        };
        let cat_detail = adw::ActionRow::new();
        cat_detail.set_title("Type");
        cat_detail.set_subtitle(cat_label);
        expander.add_row(&cat_detail);

        let search_text = format!(
            "{} {} {} {}",
            group.root_path.display(),
            group.target_name,
            group.rule_id,
            group.evidence_summary
        )
        .to_lowercase();

        filter_rows.push(GroupFilterRow {
            row: expander.clone(),
            search_text,
            target_kind: group.target_kind,
            category: group.category,
            tier: group.protection_tier,
            is_quarantinable: group.is_quarantinable,
            size_bytes: sz_bytes,
        });

        list_group.add(&expander);
    }

    list_page.add(&list_group);

    let rows_rc = Rc::new(RefCell::new(filter_rows));
    let active_query = Rc::new(RefCell::new(String::new()));
    let default_cat = if reclaimable_count > 0 { 4u32 } else { 0u32 };
    category_dropdown.set_selected(default_cat);
    let active_cat_idx = Rc::new(RefCell::new(default_cat));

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
                    5 => item.size_bytes >= 50 * 1024 * 1024,
                    6 => item.size_bytes == 0,
                    7 => item.tier == ProtectionTier::StrictlyProtected,
                    _ => true,
                };
                item.row.set_visible(matches_query && matches_cat);
            }
        }
    };

    // Apply initial filter (defaults to Reclaimable Only when cleanable items exist)
    update_visibility();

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

    // Add List & Treemap to mode stack
    let map_widget = build_treemap_widget(groups);
    mode_stack
        .add_titled(&list_page, Some("list"), "List")
        .set_icon_name(Some("view-list-symbolic"));
    mode_stack
        .add_titled(&map_widget, Some("map"), "Map")
        .set_icon_name(Some("view-grid-symbolic"));

    let switcher = adw::ViewSwitcher::builder()
        .stack(&mode_stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .halign(gtk4::Align::Center)
        .margin_top(8)
        .margin_bottom(4)
        .build();

    outer.append(&switcher);
    outer.append(&mode_stack);
    outer.append(&batch_bar);
    outer.upcast()
}
