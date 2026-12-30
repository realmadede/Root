#[cfg(feature = "gtk")]
use std::cell::{Cell, RefCell};
#[cfg(feature = "gtk")]
use std::rc::Rc;
#[cfg(feature = "gtk")]
use std::time::Duration;

#[cfg(feature = "gtk")]
use gtk4::gio;
#[cfg(feature = "gtk")]
use gtk4::gio::prelude::*;
#[cfg(feature = "gtk")]
use gtk4::glib;
#[cfg(feature = "gtk")]
use gtk4::prelude::*;
#[cfg(feature = "gtk")]
use libadwaita as adw;
#[cfg(feature = "gtk")]
use libadwaita::prelude::*;

#[cfg(feature = "gtk")]
use crate::app::RootAppController;
#[cfg(feature = "gtk")]
use crate::gtk::views::*;
#[cfg(feature = "gtk")]
use crate::model::navigation::NavigationItem;
#[cfg(feature = "gtk")]
use crate::model::state::ScanExecutionState;

/// Embedded full-color Root SVG brand logo (split macOS Disk + Rust Gear).
#[cfg(feature = "gtk")]
const ROOT_LOGO_SVG: &[u8] = include_bytes!("../../../../data/icons/io.github.realmadede.Root.svg");

/// Renders the embedded SVG logo into a crisp GTK texture at the requested pixel size.
#[cfg(feature = "gtk")]
fn load_brand_logo_texture(pixel_size: i32) -> Option<gtk4::gdk::Texture> {
    let loader = gtk4::gdk_pixbuf::PixbufLoader::new();
    loader.set_size(pixel_size, pixel_size);
    loader.write(ROOT_LOGO_SVG).ok()?;
    loader.close().ok()?;
    let pixbuf = loader.pixbuf()?;
    Some(gtk4::gdk::Texture::for_pixbuf(&pixbuf))
}

/// Formats a GTK accelerator string like `"<Control>1"` as `"Ctrl+1"` for tooltips.
#[cfg(feature = "gtk")]
fn human_shortcut(accel: &str) -> String {
    accel.replace("<Control>", "Ctrl+")
}

/// Helper constructing a clean navigation sidebar row with icon, title, and shortcut tooltip.
#[cfg(feature = "gtk")]
fn build_nav_row(item: NavigationItem) -> gtk4::ListBoxRow {
    let row = gtk4::ListBoxRow::new();
    row.set_widget_name(item.page_id());
    row.set_tooltip_text(Some(&format!(
        "{} ({})",
        item.title(),
        human_shortcut(item.accelerator())
    )));

    let h_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
    h_box.set_margin_top(7);
    h_box.set_margin_bottom(7);
    h_box.set_margin_start(12);
    h_box.set_margin_end(12);

    let icon = gtk4::Image::from_icon_name(item.icon_name());
    icon.set_pixel_size(16);

    let label = gtk4::Label::new(Some(item.title()));
    label.set_xalign(0.0);
    label.set_hexpand(true);

    h_box.append(&icon);
    h_box.append(&label);

    row.set_child(Some(&h_box));
    row
}

/// Presents a modal libadwaita confirmation dialog with explicit Cancel / Confirm buttons.
#[cfg(feature = "gtk")]
fn present_confirm_dialog(
    parent: &adw::ApplicationWindow,
    title: &str,
    body: &str,
    confirm_label: &str,
    destructive: bool,
    on_confirm: Box<dyn Fn()>,
) {
    let dialog = adw::Window::builder()
        .transient_for(parent)
        .modal(true)
        .resizable(false)
        .default_width(430)
        .title(title)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
    vbox.set_margin_top(20);
    vbox.set_margin_bottom(20);
    vbox.set_margin_start(20);
    vbox.set_margin_end(20);

    let title_lbl = gtk4::Label::new(Some(title));
    title_lbl.add_css_class("title-2");
    title_lbl.set_xalign(0.0);

    let body_lbl = gtk4::Label::new(Some(body));
    body_lbl.set_wrap(true);
    body_lbl.set_xalign(0.0);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);

    let cancel_btn = gtk4::Button::with_label("Cancel");
    let confirm_btn = gtk4::Button::with_label(confirm_label);
    confirm_btn.add_css_class(if destructive {
        "destructive-action"
    } else {
        "suggested-action"
    });

    {
        let dlg = dialog.clone();
        cancel_btn.connect_clicked(move |_| dlg.close());
    }
    {
        let dlg = dialog.clone();
        confirm_btn.connect_clicked(move |_| {
            dlg.close();
            on_confirm();
        });
    }

    btn_row.append(&cancel_btn);
    btn_row.append(&confirm_btn);

    vbox.append(&title_lbl);
    vbox.append(&body_lbl);
    vbox.append(&btn_row);

    dialog.set_content(Some(&vbox));
    dialog.present();
}

/// Opens a native folder chooser and triggers a background inspection on the selected directory.
#[cfg(feature = "gtk")]
fn open_folder_scan_dialog(
    window: &adw::ApplicationWindow,
    controller: &Rc<RefCell<RootAppController>>,
    toast_overlay: &adw::ToastOverlay,
) {
    let chooser = gtk4::FileChooserNative::new(
        Some("Select Workspace Directory to Audit"),
        Some(window),
        gtk4::FileChooserAction::SelectFolder,
        Some("Audit"),
        Some("Cancel"),
    );
    let ctrl_inner = controller.clone();
    let toast_inner = toast_overlay.clone();
    chooser.connect_response(move |dialog, response| {
        if response == gtk4::ResponseType::Accept {
            if let Some(file) = dialog.file() {
                if let Some(path) = file.path() {
                    ctrl_inner.borrow_mut().start_scan(path.clone());
                    let msg = format!("Audit started for {}", path.display());
                    toast_inner.add_toast(adw::Toast::new(&msg));
                }
            }
        }
    });
    chooser.show();
}

/// Rebuilds Tab 1: Overview Command Center.
#[cfg(feature = "gtk")]
fn populate_overview_container(
    container: &gtk4::Box,
    controller: &Rc<RefCell<RootAppController>>,
    toast_overlay: &adw::ToastOverlay,
    window: &adw::ApplicationWindow,
    on_open_audit: Rc<dyn Fn()>,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

    let (overview_vm, groups) = {
        let ctrl = controller.borrow();
        (
            ctrl.overview_vm.clone(),
            ctrl.resources_vm.artifact_groups().to_vec(),
        )
    };

    let ctrl_audit = controller.clone();
    let toast_audit = toast_overlay.clone();

    let ctrl_folder = controller.clone();
    let toast_folder = toast_overlay.clone();
    let win_folder = window.clone();

    let callbacks = OverviewCallbacks {
        on_audit_defaults: Rc::new(move || {
            let res = ctrl_audit.borrow_mut().start_default_audit();
            let msg = match res {
                Ok(_) => "Auditing AI agents and developer package caches...".to_string(),
                Err(e) => e,
            };
            toast_audit.add_toast(adw::Toast::new(&msg));
        }),
        on_scan_folder: Rc::new(move || {
            open_folder_scan_dialog(&win_folder, &ctrl_folder, &toast_folder);
        }),
        on_open_audit,
    };

    container.append(&build_overview_view_interactive(
        &overview_vm,
        &groups,
        Some(callbacks),
    ));
}

/// Rebuilds Tab 2: Audit & Cleanup (Grouped Artifact Explorer).
#[cfg(feature = "gtk")]
fn populate_resources_container(
    container: &gtk4::Box,
    vault_container: &gtk4::Box,
    controller: &Rc<RefCell<RootAppController>>,
    toast_overlay: &adw::ToastOverlay,
    window: &adw::ApplicationWindow,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

    let vm_snapshot = controller.borrow().resources_vm.clone();

    let ctrl_q = controller.clone();
    let res_q = container.clone();
    let vault_q = vault_container.clone();
    let toast_q = toast_overlay.clone();
    let win_q = window.clone();

    let ctrl_b = controller.clone();
    let res_b = container.clone();
    let vault_b = vault_container.clone();
    let toast_b = toast_overlay.clone();
    let win_b = window.clone();

    let callbacks = ResourcesCallbacks {
        on_quarantine: Rc::new(move |target_path| {
            let ctrl_inner = ctrl_q.clone();
            let res_inner = res_q.clone();
            let vault_inner = vault_q.clone();
            let toast_inner = toast_q.clone();
            let win_inner = win_q.clone();
            let active_warn =
                root_guardian::MaintenanceService::owning_process_warning(&target_path)
                    .map(|w| format!("\n\nWarning: {}", w))
                    .unwrap_or_default();
            let body = format!(
                "Atomically move '{}' into the local quarantine vault? You can restore it anytime from Quarantine Vault via Undo.{}",
                target_path.display(),
                active_warn
            );
            present_confirm_dialog(
                &win_q,
                "Quarantine Artifact?",
                &body,
                "Quarantine",
                false,
                Box::new(move || {
                    let msg = match crate::vault::quarantine_file(&target_path) {
                        Ok(tx_id) => {
                            ctrl_inner
                                .borrow_mut()
                                .resources_vm
                                .remove_artifact_group(&target_path);
                            format!("Quarantined successfully (TX: {})", tx_id)
                        }
                        Err(err) => format!("Quarantine blocked: {}", err),
                    };
                    populate_resources_container(
                        &res_inner,
                        &vault_inner,
                        &ctrl_inner,
                        &toast_inner,
                        &win_inner,
                    );
                    populate_vault_container(&vault_inner, &toast_inner, &win_inner);
                    toast_inner.add_toast(adw::Toast::new(&msg));
                }),
            );
        }),
        on_quarantine_batch: Rc::new(move |paths| {
            let ctrl_inner = ctrl_b.clone();
            let res_inner = res_b.clone();
            let vault_inner = vault_b.clone();
            let toast_inner = toast_b.clone();
            let win_inner = win_b.clone();
            let count = paths.len();
            let body = format!(
                "Atomically move {} selected item(s) into the local quarantine vault? Every item can be restored via Undo.",
                count
            );
            present_confirm_dialog(
                &win_b,
                "Quarantine Selected Artifacts?",
                &body,
                "Quarantine Selected",
                false,
                Box::new(move || {
                    let mut ok = 0usize;
                    let mut blocked = 0usize;
                    for p in &paths {
                        match crate::vault::quarantine_file(p) {
                            Ok(_) => {
                                ctrl_inner
                                    .borrow_mut()
                                    .resources_vm
                                    .remove_artifact_group(p);
                                ok += 1;
                            }
                            Err(_) => blocked += 1,
                        }
                    }
                    populate_resources_container(
                        &res_inner,
                        &vault_inner,
                        &ctrl_inner,
                        &toast_inner,
                        &win_inner,
                    );
                    populate_vault_container(&vault_inner, &toast_inner, &win_inner);
                    let msg = if blocked == 0 {
                        format!("Quarantined {} item(s)", ok)
                    } else {
                        format!(
                            "Quarantined {} item(s) ({} blocked by Guardian)",
                            ok, blocked
                        )
                    };
                    toast_inner.add_toast(adw::Toast::new(&msg));
                }),
            );
        }),
        on_undo: Rc::new(|_| {}),
        on_purge: Rc::new(|_| {}),
    };

    container.append(&build_resources_view_interactive(
        &vm_snapshot,
        &[],
        Some(callbacks),
    ));
}

/// Rebuilds Tab 3: Dedicated Quarantine Vault.
#[cfg(feature = "gtk")]
fn populate_vault_container(
    container: &gtk4::Box,
    toast_overlay: &adw::ToastOverlay,
    window: &adw::ApplicationWindow,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

    let entries = crate::vault::list_verified_vault_entries();

    let box_u = container.clone();
    let toast_u = toast_overlay.clone();
    let win_u = window.clone();

    let box_p = container.clone();
    let toast_p = toast_overlay.clone();
    let win_p = window.clone();

    let box_30 = container.clone();
    let toast_30 = toast_overlay.clone();
    let win_30 = window.clone();

    let box_empty = container.clone();
    let toast_empty = toast_overlay.clone();
    let win_empty = window.clone();

    let callbacks = VaultCallbacks {
        on_undo: Rc::new(move |tx_id| {
            let msg = match crate::vault::undo_transaction(&tx_id) {
                Ok(restored) => format!("Restored '{}'", restored.display()),
                Err(err) => format!("Undo failed: {}", err),
            };
            populate_vault_container(&box_u, &toast_u, &win_u);
            toast_u.add_toast(adw::Toast::new(&msg));
        }),
        on_purge: Rc::new(move |tx_id| {
            let box_i = box_p.clone();
            let toast_i = toast_p.clone();
            let win_i = win_p.clone();
            let body = format!(
                "Permanently delete transaction '{}' from the quarantine vault? This action cannot be undone.",
                tx_id
            );
            present_confirm_dialog(
                &win_p,
                "Permanently Purge Item?",
                &body,
                "Purge",
                true,
                Box::new(move || {
                    let msg = match crate::vault::purge_transaction(&tx_id) {
                        Ok(()) => format!("Purged '{}' from vault", tx_id),
                        Err(err) => format!("Purge failed: {}", err),
                    };
                    populate_vault_container(&box_i, &toast_i, &win_i);
                    toast_i.add_toast(adw::Toast::new(&msg));
                }),
            );
        }),
        on_purge_older_30d: Rc::new(move || {
            let box_i = box_30.clone();
            let toast_i = toast_30.clone();
            let win_i = win_30.clone();
            present_confirm_dialog(
                &win_30,
                "Purge Items Older Than 30 Days?",
                "Permanently remove all verified items quarantined more than 30 days ago? This cannot be undone.",
                "Purge > 30d",
                true,
                Box::new(move || {
                    let msg = match crate::vault::purge_bulk(false, Some(30)) {
                        Ok(list) => format!("Purged {} aged item(s) from vault", list.len()),
                        Err(err) => format!("Purge failed: {}", err),
                    };
                    populate_vault_container(&box_i, &toast_i, &win_i);
                    toast_i.add_toast(adw::Toast::new(&msg));
                }),
            );
        }),
        on_empty_vault: Rc::new(move || {
            let box_i = box_empty.clone();
            let toast_i = toast_empty.clone();
            let win_i = win_empty.clone();
            present_confirm_dialog(
                &win_empty,
                "Empty Quarantine Vault?",
                "Permanently delete all verified items currently staged in ~/.local/state/root/quarantine? This cannot be undone.",
                "Empty Vault",
                true,
                Box::new(move || {
                    let msg = match crate::vault::purge_bulk(true, None) {
                        Ok(list) => format!("Emptied {} item(s) from quarantine vault", list.len()),
                        Err(err) => format!("Empty vault failed: {}", err),
                    };
                    populate_vault_container(&box_i, &toast_i, &win_i);
                    toast_i.add_toast(adw::Toast::new(&msg));
                }),
            );
        }),
    };

    container.append(&build_vault_view(&entries, Some(callbacks)));
}

/// Rebuilds the Processes sub-view (with PSS/USS and pidfd Stop Orphan).
#[cfg(feature = "gtk")]
fn populate_processes_container(
    container: &gtk4::Box,
    controller: &Rc<RefCell<RootAppController>>,
    toast_overlay: &adw::ToastOverlay,
    window: &adw::ApplicationWindow,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

    let vm_snapshot = controller.borrow().processes_vm.clone();

    let ctrl_stop = controller.clone();
    let box_stop = container.clone();
    let toast_stop = toast_overlay.clone();
    let win_stop = window.clone();

    let ctrl_user = controller.clone();
    let box_user = container.clone();
    let toast_user = toast_overlay.clone();
    let win_user = window.clone();

    let ctrl_all = controller.clone();
    let box_all = container.clone();
    let toast_all = toast_overlay.clone();
    let win_all = window.clone();

    let callbacks = ProcessesCallbacks {
        on_stop_orphan: Rc::new(move |pid, name, uid, start_ticks| {
            let ctrl_i = ctrl_stop.clone();
            let box_i = box_stop.clone();
            let toast_i = toast_stop.clone();
            let win_i = win_stop.clone();
            let body = format!(
                "Send graceful SIGTERM via Linux pidfd to abandoned orphan PID {} ('{}')?",
                pid, name
            );
            present_confirm_dialog(
                &win_stop,
                "Stop Orphaned Process?",
                &body,
                "Stop",
                true,
                Box::new(move || {
                    #[cfg(target_os = "linux")]
                    let msg = {
                        let proc_provider = root_platform::LinuxProcess::new();
                        match proc_provider.terminate_orphaned_gracefully(pid, uid, start_ticks) {
                            Ok(()) => format!("Stopped PID {} ({})", pid, name),
                            Err(e) => format!("Stop refused: {}", e),
                        }
                    };
                    #[cfg(not(target_os = "linux"))]
                    let msg = {
                        let _ = (pid, name, uid, start_ticks);
                        "pidfd termination is supported only on Linux".to_string()
                    };

                    ctrl_i.borrow_mut().refresh_all();
                    populate_processes_container(&box_i, &ctrl_i, &toast_i, &win_i);
                    toast_i.add_toast(adw::Toast::new(&msg));
                }),
            );
        }),
        on_stop_process: Rc::new(move |pid, name, uid, start_ticks, uss_bytes| {
            let ctrl_i = ctrl_user.clone();
            let box_i = box_user.clone();
            let toast_i = toast_user.clone();
            let win_i = win_user.clone();
            let body = format!(
                "Send graceful SIGTERM to '{}' (PID {})? Stopping this process frees ~{} of RAM.",
                name,
                pid,
                crate::model::presentation::format_bytes_tabular(uss_bytes)
            );
            present_confirm_dialog(
                &win_user,
                "Stop Process?",
                &body,
                "Stop",
                true,
                Box::new(move || {
                    #[cfg(target_os = "linux")]
                    let msg = {
                        let proc_provider = root_platform::LinuxProcess::new();
                        match proc_provider.stop_user_process_gracefully(pid, uid, start_ticks) {
                            Ok(()) => format!("Stopped PID {} ({})", pid, name),
                            Err(e) => format!("Stop refused: {}", e),
                        }
                    };
                    #[cfg(not(target_os = "linux"))]
                    let msg = {
                        let _ = (pid, name, uid, start_ticks, uss_bytes);
                        "pidfd termination is supported only on Linux".to_string()
                    };

                    ctrl_i.borrow_mut().refresh_all();
                    populate_processes_container(&box_i, &ctrl_i, &toast_i, &win_i);
                    toast_i.add_toast(adw::Toast::new(&msg));
                }),
            );
        }),
        on_stop_all_orphans: Rc::new(move |orphans| {
            let ctrl_i = ctrl_all.clone();
            let box_i = box_all.clone();
            let toast_i = toast_all.clone();
            let win_i = win_all.clone();
            let total_ram: u64 = orphans.iter().map(|o| o.4).sum();
            let body = format!(
                "Send graceful SIGTERM to {} abandoned orphan process(es)? Guaranteed to free ~{} of RAM.",
                orphans.len(),
                crate::model::presentation::format_bytes_tabular(total_ram)
            );
            present_confirm_dialog(
                &win_all,
                "Stop All Orphaned Processes?",
                &body,
                "Stop All",
                true,
                Box::new(move || {
                    #[cfg(target_os = "linux")]
                    let msg = {
                        let proc_provider = root_platform::LinuxProcess::new();
                        let mut stopped = 0usize;
                        let mut refused = 0usize;
                        for (pid, _name, uid, start_ticks, _uss) in &orphans {
                            match proc_provider.terminate_orphaned_gracefully(
                                *pid,
                                *uid,
                                *start_ticks,
                            ) {
                                Ok(()) => stopped += 1,
                                Err(_) => refused += 1,
                            }
                        }
                        if refused == 0 {
                            format!("Stopped {} orphan process(es)", stopped)
                        } else {
                            format!("Stopped {} orphan(s) ({} skipped)", stopped, refused)
                        }
                    };
                    #[cfg(not(target_os = "linux"))]
                    let msg = {
                        let _ = orphans;
                        "pidfd termination is supported only on Linux".to_string()
                    };

                    ctrl_i.borrow_mut().refresh_all();
                    populate_processes_container(&box_i, &ctrl_i, &toast_i, &win_i);
                    toast_i.add_toast(adw::Toast::new(&msg));
                }),
            );
        }),
    };

    container.append(&build_processes_view_interactive(
        &vm_snapshot,
        Some(callbacks),
    ));
}

/// Rebuilds the Live Activity (Mode C) sub-view.
#[cfg(feature = "gtk")]
fn populate_activity_container(
    container: &gtk4::Box,
    controller: &Rc<RefCell<RootAppController>>,
    toast_overlay: &adw::ToastOverlay,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

    let vm_snapshot = controller.borrow().activity_vm.clone();

    let ctrl_toggle = controller.clone();
    let box_toggle = container.clone();
    let toast_toggle = toast_overlay.clone();

    let ctrl_clear = controller.clone();
    let box_clear = container.clone();
    let toast_clear = toast_overlay.clone();

    let callbacks = ActivityCallbacks {
        on_toggle_monitoring: Box::new(move |enable| {
            let msg = {
                let mut ctrl = ctrl_toggle.borrow_mut();
                if enable {
                    match ctrl.start_live_monitoring() {
                        Ok(()) => "Live monitoring started".to_string(),
                        Err(err) => format!("Cannot start monitoring: {}", err),
                    }
                } else {
                    ctrl.stop_live_monitoring();
                    "Live monitoring stopped".to_string()
                }
            };
            populate_activity_container(&box_toggle, &ctrl_toggle, &toast_toggle);
            toast_toggle.add_toast(adw::Toast::new(&msg));
        }),
        on_clear_events: Box::new(move || {
            ctrl_clear.borrow_mut().activity_vm.clear_events();
            populate_activity_container(&box_clear, &ctrl_clear, &toast_clear);
            toast_clear.add_toast(adw::Toast::new("Activity event buffer cleared"));
        }),
    };

    container.append(&build_activity_view_interactive(
        &vm_snapshot,
        Some(callbacks),
    ));
}

/// Rebuilds the Mode B Schedule sub-view inside Settings & Schedule.
#[cfg(feature = "gtk")]
fn populate_schedule_container(
    container: &gtk4::Box,
    controller: &Rc<RefCell<RootAppController>>,
    toast_overlay: &adw::ToastOverlay,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

    let vm_snapshot = controller.borrow().schedule_vm.clone();

    let ctrl_toggle = controller.clone();
    let box_toggle = container.clone();
    let toast_toggle = toast_overlay.clone();

    let ctrl_interval = controller.clone();
    let box_interval = container.clone();
    let toast_interval = toast_overlay.clone();

    let callbacks = ScheduleCallbacks {
        on_toggle_schedule: Box::new(move |enable| {
            let msg = {
                let mut ctrl = ctrl_toggle.borrow_mut();
                if enable {
                    let interval = ctrl.schedule_vm.interval.clone();
                    let profile = ctrl.schedule_vm.profile;
                    let mut targets = ctrl.schedule_vm.targets.clone();
                    if targets.is_empty() {
                        if let Some(home) = std::env::var_os("HOME") {
                            targets.push(std::path::PathBuf::from(home));
                        }
                    }
                    let notify = ctrl.schedule_vm.notifications_enabled;
                    let ac_only = ctrl.schedule_vm.ac_power_only;
                    match ctrl
                        .schedule_vm
                        .apply_enable(interval, profile, targets, notify, ac_only)
                    {
                        Ok(_) => "Scheduled inspection enabled (systemd user timer)".to_string(),
                        Err(err) => format!("Cannot enable schedule: {}", err),
                    }
                } else {
                    match ctrl.schedule_vm.apply_disable() {
                        Ok(()) => "Scheduled inspection disabled".to_string(),
                        Err(err) => format!("Disable warning: {}", err),
                    }
                }
            };
            populate_schedule_container(&box_toggle, &ctrl_toggle, &toast_toggle);
            toast_toggle.add_toast(adw::Toast::new(&msg));
        }),
        on_interval_changed: Box::new(move |next_interval| {
            let changed = {
                let mut ctrl = ctrl_interval.borrow_mut();
                if ctrl.schedule_vm.interval != next_interval {
                    ctrl.schedule_vm.interval = next_interval.clone();
                    true
                } else {
                    false
                }
            };
            if changed {
                populate_schedule_container(&box_interval, &ctrl_interval, &toast_interval);
                let msg = format!("Schedule interval set to {:?}", next_interval);
                toast_interval.add_toast(adw::Toast::new(&msg));
            }
        }),
    };

    container.append(&build_schedule_view_interactive(
        &vm_snapshot,
        Some(callbacks),
    ));
}

/// Rebuilds the Preferences sub-view inside Settings & Schedule.
#[cfg(feature = "gtk")]
fn populate_settings_container(
    container: &gtk4::Box,
    controller: &Rc<RefCell<RootAppController>>,
    toast_overlay: &adw::ToastOverlay,
    window: &adw::ApplicationWindow,
) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }

    let vm_snapshot = controller.borrow().settings_vm.clone();
    let ctrl_theme = controller.clone();
    let box_theme = container.clone();
    let toast_theme = toast_overlay.clone();
    let win_theme = window.clone();

    let ctrl_budget = controller.clone();
    let box_budget = container.clone();
    let toast_budget = toast_overlay.clone();
    let win_budget = window.clone();

    let ctrl_add_folder = controller.clone();
    let box_add_folder = container.clone();
    let toast_add_folder = toast_overlay.clone();
    let win_add_folder = window.clone();

    let ctrl_rm_folder = controller.clone();
    let box_rm_folder = container.clone();
    let toast_rm_folder = toast_overlay.clone();
    let win_rm_folder = window.clone();

    let win_about = window.clone();
    let vm_about = vm_snapshot.clone();

    let callbacks = SettingsCallbacks {
        on_theme_changed: Rc::new(move |theme| {
            let save_res = {
                let mut ctrl = ctrl_theme.borrow_mut();
                ctrl.settings_vm.set_theme(theme);
                ctrl.settings_vm.save_to_disk()
            };
            populate_settings_container(&box_theme, &ctrl_theme, &toast_theme, &win_theme);
            let msg = match save_res {
                Ok(()) => "Appearance preference saved".to_string(),
                Err(e) => format!("Theme applied (save warning: {})", e),
            };
            toast_theme.add_toast(adw::Toast::new(&msg));
        }),
        on_budget_changed: Rc::new(move |depth, entries, timeout| {
            let save_res = {
                let mut ctrl = ctrl_budget.borrow_mut();
                match ctrl
                    .settings_vm
                    .set_inspection_budgets(depth, entries, timeout)
                {
                    Ok(()) => ctrl.settings_vm.save_to_disk(),
                    Err(e) => Err(e.to_string()),
                }
            };
            populate_settings_container(&box_budget, &ctrl_budget, &toast_budget, &win_budget);
            let msg = match save_res {
                Ok(()) => format!(
                    "Scan profile saved (depth {}, max {} entries, {}s)",
                    depth, entries, timeout
                ),
                Err(e) => format!("Cannot save scan profile: {}", e),
            };
            toast_budget.add_toast(adw::Toast::new(&msg));
        }),
        on_add_custom_folder: Rc::new(move || {
            let chooser = gtk4::FileChooserNative::new(
                Some("Add Custom Folder to Quick Scan"),
                Some(&win_add_folder),
                gtk4::FileChooserAction::SelectFolder,
                Some("Add"),
                Some("Cancel"),
            );
            let ctrl_i = ctrl_add_folder.clone();
            let box_i = box_add_folder.clone();
            let toast_i = toast_add_folder.clone();
            let win_i = win_add_folder.clone();
            chooser.connect_response(move |dialog, response| {
                if response == gtk4::ResponseType::Accept {
                    if let Some(file) = dialog.file() {
                        if let Some(path) = file.path() {
                            let added = {
                                let mut ctrl = ctrl_i.borrow_mut();
                                let ok = ctrl.settings_vm.add_custom_folder(path.clone());
                                let _ = ctrl.settings_vm.save_to_disk();
                                ok
                            };
                            populate_settings_container(&box_i, &ctrl_i, &toast_i, &win_i);
                            let msg = if added {
                                format!("Added '{}' to Quick Scan", path.display())
                            } else {
                                "Folder is already in Quick Scan".to_string()
                            };
                            toast_i.add_toast(adw::Toast::new(&msg));
                        }
                    }
                }
            });
            chooser.show();
        }),
        on_remove_custom_folder: Rc::new(move |path| {
            {
                let mut ctrl = ctrl_rm_folder.borrow_mut();
                ctrl.settings_vm.remove_custom_folder(&path);
                let _ = ctrl.settings_vm.save_to_disk();
            }
            populate_settings_container(
                &box_rm_folder,
                &ctrl_rm_folder,
                &toast_rm_folder,
                &win_rm_folder,
            );
            toast_rm_folder.add_toast(adw::Toast::new("Removed custom scan folder"));
        }),
        on_show_about: Rc::new(move || {
            let mut builder = gtk4::AboutDialog::builder()
                .transient_for(&win_about)
                .modal(true)
                .program_name(vm_about.app_name)
                .version(vm_about.app_version)
                .website(vm_about.repository_url)
                .website_label("GitHub Repository")
                .license_type(gtk4::License::MitX11)
                .comments(
                    "Clean AI agent caches, build folders, and orphaned dev servers on Linux.",
                );
            if let Some(tex) = load_brand_logo_texture(128) {
                builder = builder.logo(&tex);
            } else {
                builder = builder.logo_icon_name("io.github.realmadede.Root");
            }
            builder.build().present();
        }),
    };

    container.append(&build_settings_view_interactive(
        &vm_snapshot,
        Some(callbacks),
    ));
}

#[cfg(feature = "gtk")]
pub fn build_and_present_window(app: &adw::Application) {
    let controller = Rc::new(RefCell::new(RootAppController::new()));

    // Apply persisted appearance preference on startup
    {
        let theme = controller.borrow().settings_vm.theme;
        let scheme = match theme {
            crate::model::state::ThemePreference::SystemDefault => adw::ColorScheme::Default,
            crate::model::state::ThemePreference::ForceLight => adw::ColorScheme::ForceLight,
            crate::model::state::ThemePreference::ForceDark => adw::ColorScheme::ForceDark,
        };
        adw::StyleManager::default().set_color_scheme(scheme);
    }

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Root")
        .default_width(1100)
        .default_height(760)
        .build();

    let toast_overlay = adw::ToastOverlay::new();

    // Main horizontal layout: Left vertical sidebar + Right content area
    let root_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    root_box.set_hexpand(true);
    root_box.set_vexpand(true);

    // ==========================================
    // 1. Vertical Navigation Sidebar (5 Tabs)
    // ==========================================
    let sidebar_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    sidebar_box.set_size_request(248, -1);
    sidebar_box.set_hexpand(false);
    sidebar_box.set_vexpand(true);
    sidebar_box.add_css_class("sidebar");
    sidebar_box.add_css_class("sidebar-pane");

    let sidebar_header = adw::HeaderBar::new();
    sidebar_header.set_show_start_title_buttons(true);
    sidebar_header.set_show_end_title_buttons(false);
    sidebar_header.add_css_class("flat");

    let branding_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let app_icon = if let Some(tex) = load_brand_logo_texture(44) {
        let img = gtk4::Image::from_paintable(Some(&tex));
        img.set_pixel_size(22);
        img
    } else {
        let img = gtk4::Image::from_icon_name("io.github.realmadede.Root");
        img.set_pixel_size(22);
        img
    };
    let app_title = gtk4::Label::new(Some("Root"));
    app_title.add_css_class("title");
    app_title.add_css_class("heading");
    branding_box.append(&app_icon);
    branding_box.append(&app_title);
    sidebar_header.set_title_widget(Some(&branding_box));
    sidebar_box.append(&sidebar_header);

    // Top 4 primary tabs
    let top_list = gtk4::ListBox::new();
    top_list.add_css_class("navigation-sidebar");
    top_list.set_selection_mode(gtk4::SelectionMode::Single);

    let primary_items = [
        NavigationItem::Overview,
        NavigationItem::Resources,
        NavigationItem::Vault,
        NavigationItem::Processes,
    ];

    let mut top_rows = Vec::new();
    for &item in &primary_items {
        let row = build_nav_row(item);
        top_list.append(&row);
        top_rows.push(row);
    }
    sidebar_box.append(&top_list);

    let spacer = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    spacer.set_vexpand(true);
    sidebar_box.append(&spacer);

    let sep = gtk4::Separator::new(gtk4::Orientation::Horizontal);
    sep.set_margin_start(12);
    sep.set_margin_end(12);
    sidebar_box.append(&sep);

    // Bottom pinned tab (Settings & Schedule)
    let bottom_list = gtk4::ListBox::new();
    bottom_list.add_css_class("navigation-sidebar");
    bottom_list.set_selection_mode(gtk4::SelectionMode::Single);
    bottom_list.set_margin_bottom(8);
    let settings_row = build_nav_row(NavigationItem::Settings);
    bottom_list.append(&settings_row);
    sidebar_box.append(&bottom_list);

    root_box.append(&sidebar_box);

    let divider = gtk4::Separator::new(gtk4::Orientation::Vertical);
    root_box.append(&divider);

    // ==========================================
    // 2. Main Content Area (Right Pane)
    // ==========================================
    let content_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    content_box.set_hexpand(true);
    content_box.set_vexpand(true);

    let content_header = adw::HeaderBar::new();
    content_header.set_show_start_title_buttons(false);
    content_header.set_show_end_title_buttons(true);
    content_header.add_css_class("flat");

    let title_widget = adw::WindowTitle::new(NavigationItem::Overview.title(), "");
    content_header.set_title_widget(Some(&title_widget));

    let refresh_btn = gtk4::Button::from_icon_name("view-refresh-symbolic");
    refresh_btn.set_tooltip_text(Some("Refresh telemetry and process table (Ctrl+R / F5)"));
    content_header.pack_start(&refresh_btn);

    let scan_btn = gtk4::Button::from_icon_name("folder-open-symbolic");
    scan_btn.set_tooltip_text(Some("Scan Folder..."));
    content_header.pack_end(&scan_btn);

    content_box.append(&content_header);

    // Live Scan Progress Banner (hidden when idle)
    let progress_banner = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
    progress_banner.set_margin_top(6);
    progress_banner.set_margin_bottom(6);
    progress_banner.set_margin_start(16);
    progress_banner.set_margin_end(16);
    progress_banner.set_visible(false);

    let scan_bar = gtk4::ProgressBar::new();
    scan_bar.set_hexpand(true);
    scan_bar.set_valign(gtk4::Align::Center);

    let scan_lbl = gtk4::Label::new(Some("Scanning..."));
    scan_lbl.add_css_class("dim-label");
    scan_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::Middle);
    scan_lbl.set_max_width_chars(44);

    let cancel_scan_btn = gtk4::Button::with_label("Cancel");
    {
        let ctrl_c = controller.clone();
        cancel_scan_btn.connect_clicked(move |_| {
            ctrl_c.borrow_mut().cancel_scan();
        });
    }

    progress_banner.append(&scan_lbl);
    progress_banner.append(&scan_bar);
    progress_banner.append(&cancel_scan_btn);
    content_box.append(&progress_banner);

    // Central ViewStack hosting the 5 streamlined views
    let view_stack = adw::ViewStack::new();
    view_stack.set_hexpand(true);
    view_stack.set_vexpand(true);

    let overview_container = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    overview_container.set_vexpand(true);
    overview_container.set_hexpand(true);

    let resources_container = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    resources_container.set_vexpand(true);
    resources_container.set_hexpand(true);

    let vault_container = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    vault_container.set_vexpand(true);
    vault_container.set_hexpand(true);

    // Tab 4: Processes & Live (segmented ViewSwitcher between Processes and Live Activity)
    let runtime_page = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    runtime_page.set_vexpand(true);
    runtime_page.set_hexpand(true);
    let runtime_stack = adw::ViewStack::new();
    runtime_stack.set_vexpand(true);
    let processes_container = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    processes_container.set_vexpand(true);
    let activity_container = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    activity_container.set_vexpand(true);
    runtime_stack
        .add_titled(&processes_container, Some("proc_sub"), "Processes")
        .set_icon_name(Some("application-x-executable-symbolic"));
    runtime_stack
        .add_titled(&activity_container, Some("live_sub"), "Live Activity")
        .set_icon_name(Some("utilities-system-monitor-symbolic"));
    let runtime_switcher = adw::ViewSwitcher::builder()
        .stack(&runtime_stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .halign(gtk4::Align::Center)
        .margin_top(8)
        .margin_bottom(4)
        .build();
    runtime_page.append(&runtime_switcher);
    runtime_page.append(&runtime_stack);

    // Tab 5: Settings & Schedule (segmented ViewSwitcher between Preferences and Mode B Timers)
    let settings_page = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    settings_page.set_vexpand(true);
    settings_page.set_hexpand(true);
    let settings_stack = adw::ViewStack::new();
    settings_stack.set_vexpand(true);
    let prefs_container = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    prefs_container.set_vexpand(true);
    let schedule_container = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    schedule_container.set_vexpand(true);
    settings_stack
        .add_titled(&prefs_container, Some("prefs_sub"), "Preferences")
        .set_icon_name(Some("emblem-system-symbolic"));
    settings_stack
        .add_titled(&schedule_container, Some("sched_sub"), "Schedule")
        .set_icon_name(Some("alarm-symbolic"));
    let settings_switcher = adw::ViewSwitcher::builder()
        .stack(&settings_stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .halign(gtk4::Align::Center)
        .margin_top(8)
        .margin_bottom(4)
        .build();
    settings_page.append(&settings_switcher);
    settings_page.append(&settings_stack);

    view_stack.add_named(
        &overview_container,
        Some(NavigationItem::Overview.page_id()),
    );
    view_stack.add_named(
        &resources_container,
        Some(NavigationItem::Resources.page_id()),
    );
    view_stack.add_named(&vault_container, Some(NavigationItem::Vault.page_id()));
    view_stack.add_named(&runtime_page, Some(NavigationItem::Processes.page_id()));
    view_stack.add_named(&settings_page, Some(NavigationItem::Settings.page_id()));

    content_box.append(&view_stack);
    root_box.append(&content_box);

    toast_overlay.set_child(Some(&root_box));
    window.set_content(Some(&toast_overlay));

    // ==========================================
    // 3. Coordinated Navigation Logic
    // ==========================================
    let is_syncing = Rc::new(Cell::new(false));
    let top_rows_rc = Rc::new(top_rows);

    let switch_page: Rc<dyn Fn(NavigationItem)> = {
        let ctrl_rc = controller.clone();
        let stack_rc = view_stack.clone();
        let title_rc = title_widget.clone();
        let top_list_rc = top_list.clone();
        let bottom_list_rc = bottom_list.clone();
        let top_rows_ref = top_rows_rc.clone();
        let settings_row_ref = settings_row.clone();
        let sync_flag = is_syncing.clone();

        Rc::new(move |item: NavigationItem| {
            if sync_flag.get() {
                return;
            }
            sync_flag.set(true);

            ctrl_rc.borrow_mut().navigate_to(item);
            stack_rc.set_visible_child_name(item.page_id());
            title_rc.set_title(item.title());
            title_rc.set_subtitle("");

            if item == NavigationItem::Settings {
                top_list_rc.unselect_all();
                bottom_list_rc.select_row(Some(&settings_row_ref));
            } else {
                bottom_list_rc.unselect_all();
                if let Some(idx) = primary_items.iter().position(|&x| x == item) {
                    if let Some(row) = top_rows_ref.get(idx) {
                        top_list_rc.select_row(Some(row));
                    }
                }
            }

            sync_flag.set(false);
        })
    };

    let open_audit_tab: Rc<dyn Fn()> = {
        let sp = switch_page.clone();
        Rc::new(move || sp(NavigationItem::Resources))
    };

    // Populate all 5 views
    populate_overview_container(
        &overview_container,
        &controller,
        &toast_overlay,
        &window,
        open_audit_tab.clone(),
    );
    populate_resources_container(
        &resources_container,
        &vault_container,
        &controller,
        &toast_overlay,
        &window,
    );
    populate_vault_container(&vault_container, &toast_overlay, &window);
    populate_processes_container(&processes_container, &controller, &toast_overlay, &window);
    populate_activity_container(&activity_container, &controller, &toast_overlay);
    populate_settings_container(&prefs_container, &controller, &toast_overlay, &window);
    populate_schedule_container(&schedule_container, &controller, &toast_overlay);

    {
        let switcher = switch_page.clone();
        let sync_flag = is_syncing.clone();
        top_list.connect_row_selected(move |_, opt_row| {
            if sync_flag.get() {
                return;
            }
            if let Some(row) = opt_row {
                if let Some(item) = NavigationItem::from_page_id(&row.widget_name()) {
                    switcher(item);
                }
            }
        });
    }

    {
        let switcher = switch_page.clone();
        let sync_flag = is_syncing.clone();
        bottom_list.connect_row_selected(move |_, opt_row| {
            if sync_flag.get() {
                return;
            }
            if opt_row.is_some() {
                switcher(NavigationItem::Settings);
            }
        });
    }

    // Keyboard shortcuts (Ctrl+1 .. Ctrl+5, Ctrl+R, Ctrl+Q)
    {
        for item in NavigationItem::ALL {
            let action_name = item.page_id();
            if app.lookup_action(action_name).is_none() {
                let switcher = switch_page.clone();
                let action = gio::SimpleAction::new(action_name, None);
                action.connect_activate(move |_, _| {
                    switcher(item);
                });
                app.add_action(&action);
            }
        }

        if app.lookup_action("refresh").is_none() {
            let refresh_action = gio::SimpleAction::new("refresh", None);
            let r_btn = refresh_btn.clone();
            refresh_action.connect_activate(move |_, _| {
                r_btn.emit_clicked();
            });
            app.add_action(&refresh_action);
        }

        if app.lookup_action("quit").is_none() {
            let quit_action = gio::SimpleAction::new("quit", None);
            let win = window.clone();
            quit_action.connect_activate(move |_, _| {
                win.close();
            });
            app.add_action(&quit_action);
        }
    }

    // Refresh button
    {
        let ctrl_c = controller.clone();
        let ov_box = overview_container.clone();
        let proc_box = processes_container.clone();
        let vault_box = vault_container.clone();
        let sched_box = schedule_container.clone();
        let toast_c = toast_overlay.clone();
        let win_c = window.clone();
        let open_audit_r = open_audit_tab.clone();

        refresh_btn.connect_clicked(move |_| {
            ctrl_c.borrow_mut().refresh_all();
            populate_overview_container(&ov_box, &ctrl_c, &toast_c, &win_c, open_audit_r.clone());
            populate_processes_container(&proc_box, &ctrl_c, &toast_c, &win_c);
            populate_vault_container(&vault_box, &toast_c, &win_c);
            populate_schedule_container(&sched_box, &ctrl_c, &toast_c);
            toast_c.add_toast(adw::Toast::new("System telemetry refreshed"));
        });
    }

    // Top-right Scan Folder button
    {
        let ctrl_c = controller.clone();
        let toast_c = toast_overlay.clone();
        let win_c = window.clone();
        scan_btn.connect_clicked(move |_| {
            open_folder_scan_dialog(&win_c, &ctrl_c, &toast_c);
        });
    }

    // Periodic worker poll timer (scan progress, completion, and live Mode C activity)
    {
        let ctrl_c = controller.clone();
        let res_box = resources_container;
        let vault_box = vault_container;
        let ov_box = overview_container;
        let act_box = activity_container;
        let toast_c = toast_overlay.clone();
        let win_c = window.clone();
        let banner_c = progress_banner;
        let bar_c = scan_bar;
        let lbl_c = scan_lbl;
        let open_audit_t = open_audit_tab;

        glib::timeout_add_local(Duration::from_millis(200), move || {
            let (
                scanning_info,
                scan_completed,
                scan_failed,
                scan_cancelled,
                activity_needs_refresh,
            ) = {
                let mut ctrl = ctrl_c.borrow_mut();
                let prev_state = ctrl.state.scan_state.clone();
                ctrl.poll_worker_messages();

                let scanning = match &ctrl.state.scan_state {
                    ScanExecutionState::Scanning {
                        entries_examined,
                        current_path,
                        ..
                    } => Some((*entries_examined, current_path.clone())),
                    _ => None,
                };

                let completed = if let (
                    ScanExecutionState::Scanning { .. },
                    ScanExecutionState::Completed { total_items, .. },
                ) = (&prev_state, &ctrl.state.scan_state)
                {
                    Some(*total_items)
                } else {
                    None
                };

                let failed = if let (
                    ScanExecutionState::Scanning { .. },
                    ScanExecutionState::Failed { error, .. },
                ) = (&prev_state, &ctrl.state.scan_state)
                {
                    Some(error.clone())
                } else {
                    None
                };

                let cancelled = matches!(
                    (&prev_state, &ctrl.state.scan_state),
                    (
                        ScanExecutionState::Scanning { .. },
                        ScanExecutionState::Cancelled { .. }
                    )
                );

                let dirty = ctrl.activity_dirty;
                ctrl.activity_dirty = false;
                (scanning, completed, failed, cancelled, dirty)
            };

            if let Some((count, path)) = scanning_info {
                banner_c.set_visible(true);
                bar_c.pulse();
                lbl_c.set_text(&format!("Auditing ({} entries): {}", count, path));
            } else {
                banner_c.set_visible(false);
            }

            if let Some(items_count) = scan_completed {
                populate_overview_container(
                    &ov_box,
                    &ctrl_c,
                    &toast_c,
                    &win_c,
                    open_audit_t.clone(),
                );
                populate_resources_container(&res_box, &vault_box, &ctrl_c, &toast_c, &win_c);
                populate_vault_container(&vault_box, &toast_c, &win_c);
                let groups_count = ctrl_c.borrow().resources_vm.artifact_groups().len();
                toast_c.add_toast(adw::Toast::new(&format!(
                    "Audit completed: {} artifact groups ({} raw entries)",
                    groups_count, items_count
                )));
            }

            if let Some(error) = scan_failed {
                toast_c.add_toast(adw::Toast::new(&format!("Audit failed: {}", error)));
            }

            if scan_cancelled {
                toast_c.add_toast(adw::Toast::new("Audit cancelled"));
            }

            if activity_needs_refresh {
                populate_activity_container(&act_box, &ctrl_c, &toast_c);
            }

            glib::ControlFlow::Continue
        });
    }

    // Clean shutdown on window close
    {
        let ctrl_c = controller;
        window.connect_close_request(move |_| {
            ctrl_c.borrow_mut().shutdown();
            glib::Propagation::Proceed
        });
    }

    switch_page(NavigationItem::Overview);
    window.present();
}
