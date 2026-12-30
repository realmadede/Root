#[cfg(feature = "gtk")]
use gtk4::prelude::*;
#[cfg(feature = "gtk")]
use libadwaita as adw;
#[cfg(feature = "gtk")]
use libadwaita::prelude::*;
#[cfg(feature = "gtk")]
use std::rc::Rc;

use crate::model::presentation::{escape_markup, format_bytes_tabular, format_path_middle};
use crate::vault::VaultEntry;

#[cfg(feature = "gtk")]
pub struct VaultCallbacks {
    pub on_undo: Rc<dyn Fn(String)>,
    pub on_purge: Rc<dyn Fn(String)>,
    pub on_purge_older_30d: Rc<dyn Fn()>,
    pub on_empty_vault: Rc<dyn Fn()>,
}

#[cfg(feature = "gtk")]
pub fn build_vault_view(entries: &[VaultEntry], callbacks: Option<VaultCallbacks>) -> gtk4::Widget {
    let page = adw::PreferencesPage::new();

    let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();

    // 1. Vault Summary & Bulk Actions
    let summary_group = adw::PreferencesGroup::new();
    summary_group.set_title("Quarantine Vault");
    summary_group.set_description(Some(
        "Items quarantined by Guardian reside in ~/.local/state/root/quarantine (0700) until restored via Undo or permanently purged",
    ));

    let stats_row = adw::ActionRow::new();
    stats_row.set_title("Staged Items");
    stats_row.set_subtitle(&format!(
        "{} verified item(s) | Total staged: {}",
        entries.len(),
        format_bytes_tabular(total_bytes)
    ));

    if let Some(ref cb) = callbacks {
        let btn_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        btn_box.set_valign(gtk4::Align::Center);

        let purge_30_btn = gtk4::Button::with_label("Purge > 30d");
        purge_30_btn.set_sensitive(!entries.is_empty());
        let on_30 = cb.on_purge_older_30d.clone();
        purge_30_btn.connect_clicked(move |_| on_30());

        let empty_btn = gtk4::Button::with_label("Empty Vault");
        empty_btn.add_css_class("destructive-action");
        empty_btn.set_sensitive(!entries.is_empty());
        let on_empty = cb.on_empty_vault.clone();
        empty_btn.connect_clicked(move |_| on_empty());

        btn_box.append(&purge_30_btn);
        btn_box.append(&empty_btn);
        stats_row.add_suffix(&btn_box);
    }

    summary_group.add(&stats_row);
    page.add(&summary_group);

    // 2. Quarantined Transactions List
    if entries.is_empty() {
        let status = adw::StatusPage::builder()
            .icon_name("user-trash-symbolic")
            .title("Quarantine Vault Is Empty")
            .description(
                "Quarantined scratchpads, package caches, and build trees appear here for safe Undo or permanent Purge.",
            )
            .vexpand(true)
            .build();
        let wrapper = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        wrapper.set_vexpand(true);
        wrapper.append(&status);
        return wrapper.upcast();
    }

    let list_group = adw::PreferencesGroup::new();
    list_group.set_title("Quarantined Transactions");

    for entry in entries.iter().take(100) {
        let row = adw::ActionRow::new();
        row.set_title(&escape_markup(&format_path_middle(
            &entry.original_path,
            55,
        )));
        row.set_subtitle(&escape_markup(&format!(
            "TX: {} | Size: {}",
            entry.transaction_id,
            format_bytes_tabular(entry.size_bytes)
        )));

        if let Some(ref cb) = callbacks {
            let btn_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
            btn_box.set_valign(gtk4::Align::Center);

            let undo_btn = gtk4::Button::with_label("Undo");
            undo_btn.add_css_class("suggested-action");
            let on_u = cb.on_undo.clone();
            let tx_u = entry.transaction_id.clone();
            undo_btn.connect_clicked(move |_| on_u(tx_u.clone()));

            let purge_btn = gtk4::Button::with_label("Purge");
            let on_p = cb.on_purge.clone();
            let tx_p = entry.transaction_id.clone();
            purge_btn.connect_clicked(move |_| on_p(tx_p.clone()));

            btn_box.append(&undo_btn);
            btn_box.append(&purge_btn);
            row.add_suffix(&btn_box);
        }

        list_group.add(&row);
    }

    page.add(&list_group);
    page.upcast()
}
