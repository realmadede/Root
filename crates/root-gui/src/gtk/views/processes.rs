#[cfg(feature = "gtk")]
use gtk4::prelude::*;
#[cfg(feature = "gtk")]
use libadwaita as adw;
#[cfg(feature = "gtk")]
use libadwaita::prelude::*;
#[cfg(feature = "gtk")]
use std::cell::RefCell;
#[cfg(feature = "gtk")]
use std::rc::Rc;

use crate::model::presentation::{escape_markup, format_bytes_tabular};
use crate::view_model::ProcessesViewModel;

#[cfg(feature = "gtk")]
pub type OrphanTarget = (u32, String, u32, u64, u64);

#[cfg(feature = "gtk")]
pub struct ProcessesCallbacks {
    pub on_stop_orphan: Rc<dyn Fn(u32, String, u32, u64)>,
    pub on_stop_process: Rc<dyn Fn(u32, String, u32, u64, u64)>,
    pub on_stop_all_orphans: Rc<dyn Fn(Vec<OrphanTarget>)>,
}

#[cfg(feature = "gtk")]
fn is_stoppable_process(name: &str, pid: u32) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        !root_platform::linux::process::LinuxProcess::is_critical_session_process(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        false
    }
}

#[cfg(feature = "gtk")]
pub fn build_processes_view(vm: &ProcessesViewModel) -> gtk4::Widget {
    build_processes_view_interactive(vm, None)
}

#[cfg(feature = "gtk")]
pub fn build_processes_view_interactive(
    vm: &ProcessesViewModel,
    callbacks: Option<ProcessesCallbacks>,
) -> gtk4::Widget {
    let page = adw::PreferencesPage::new();

    let visible = vm.visible_processes();
    let orphans: Vec<OrphanTarget> = visible
        .iter()
        .filter(|p| p.is_abandoned)
        .map(|p| {
            (
                p.pid,
                p.name.clone(),
                p.uid,
                p.start_time_ticks,
                p.uss_bytes.unwrap_or(p.rss_bytes),
            )
        })
        .collect();
    let orphan_reclaim_bytes: u64 = orphans.iter().map(|o| o.4).sum();

    // 1. Compact Search, Filter & Free-RAM Toolbar
    let filter_group = adw::PreferencesGroup::new();
    filter_group.set_title("Running Processes");
    let desc = if orphans.is_empty() {
        format!(
            "{} processes · RSS {}",
            visible.len(),
            format_bytes_tabular(vm.total_filtered_rss_bytes())
        )
    } else {
        format!(
            "{} processes · RSS {} · {} orphan(s) holding {} RAM",
            visible.len(),
            format_bytes_tabular(vm.total_filtered_rss_bytes()),
            orphans.len(),
            format_bytes_tabular(orphan_reclaim_bytes)
        )
    };
    filter_group.set_description(Some(&desc));

    let toolbar_row = adw::ActionRow::new();
    toolbar_row.set_title("Filter");

    let ctrl_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    ctrl_box.set_valign(gtk4::Align::Center);

    let search_entry = gtk4::SearchEntry::new();
    search_entry.set_placeholder_text(Some("Search PID, name, or tool..."));
    search_entry.set_width_chars(22);

    let filter_dropdown = gtk4::DropDown::from_strings(&[
        "All Processes",
        "AI Agents & Dev Tools",
        "Abandoned Orphans",
    ]);

    ctrl_box.append(&search_entry);
    ctrl_box.append(&filter_dropdown);

    if !orphans.is_empty() {
        if let Some(ref cb) = callbacks {
            let stop_all_btn = gtk4::Button::with_label(&format!(
                "Free {} ({})",
                format_bytes_tabular(orphan_reclaim_bytes),
                orphans.len()
            ));
            stop_all_btn.add_css_class("suggested-action");
            let on_all = cb.on_stop_all_orphans.clone();
            let list = orphans.clone();
            stop_all_btn.connect_clicked(move |_| on_all(list.clone()));
            ctrl_box.append(&stop_all_btn);
        }
    }

    toolbar_row.add_suffix(&ctrl_box);
    filter_group.add(&toolbar_row);
    page.add(&filter_group);

    // 2. Process List
    let list_group = adw::PreferencesGroup::new();

    if visible.is_empty() {
        let status = adw::StatusPage::builder()
            .icon_name("application-x-executable-symbolic")
            .title("No Processes Found")
            .description("No running processes match the current user filter.")
            .vexpand(true)
            .build();
        let wrapper = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        wrapper.set_vexpand(true);
        wrapper.append(&status);
        return wrapper.upcast();
    }

    struct ProcRowItem {
        row: adw::ActionRow,
        search_text: String,
        is_attributed: bool,
        is_abandoned: bool,
    }

    let mut proc_rows = Vec::new();

    for proc in visible.iter().take(200) {
        let row = adw::ActionRow::new();
        row.set_title(&escape_markup(&proc.name));
        let sub = match proc.attributed_tool.as_deref() {
            Some(tool) => format!("PID {} · {} · PSS {}", proc.pid, tool, proc.pss_display()),
            None => format!("PID {} · PSS {}", proc.pid, proc.pss_display()),
        };
        row.set_subtitle(&escape_markup(&sub));

        let rss_label = gtk4::Label::new(Some(&proc.rss_display()));
        rss_label.add_css_class("numeric");
        row.add_suffix(&rss_label);

        if proc.is_abandoned {
            let orphan_badge = gtk4::Label::new(Some("ORPHAN"));
            orphan_badge.add_css_class("tag");
            orphan_badge.add_css_class("warning");
            row.add_suffix(&orphan_badge);

            if let Some(ref cb) = callbacks {
                let stop_btn = gtk4::Button::with_label("Stop");
                stop_btn.set_valign(gtk4::Align::Center);
                let on_stop = cb.on_stop_orphan.clone();
                let pid = proc.pid;
                let name = proc.name.clone();
                let uid = proc.uid;
                let start_ticks = proc.start_time_ticks;
                stop_btn.connect_clicked(move |_| {
                    on_stop(pid, name.clone(), uid, start_ticks);
                });
                row.add_suffix(&stop_btn);
            }
        } else if is_stoppable_process(&proc.name, proc.pid) {
            if let Some(ref cb) = callbacks {
                let stop_btn = gtk4::Button::with_label("Stop");
                stop_btn.add_css_class("flat");
                stop_btn.set_valign(gtk4::Align::Center);
                let on_stop = cb.on_stop_process.clone();
                let pid = proc.pid;
                let name = proc.name.clone();
                let uid = proc.uid;
                let start_ticks = proc.start_time_ticks;
                let uss = proc.uss_bytes.unwrap_or(proc.rss_bytes);
                stop_btn.connect_clicked(move |_| {
                    on_stop(pid, name.clone(), uid, start_ticks, uss);
                });
                row.add_suffix(&stop_btn);
            }
        }

        let search_text = format!(
            "{} {} {}",
            proc.pid,
            proc.name,
            proc.attributed_tool.as_deref().unwrap_or("")
        )
        .to_lowercase();
        proc_rows.push(ProcRowItem {
            row: row.clone(),
            search_text,
            is_attributed: proc.attributed_tool.is_some(),
            is_abandoned: proc.is_abandoned,
        });

        list_group.add(&row);
    }

    page.add(&list_group);

    let rows_rc = Rc::new(RefCell::new(proc_rows));
    let active_query = Rc::new(RefCell::new(String::new()));
    let active_filter = Rc::new(RefCell::new(0u32));

    let update_visibility = {
        let rows = rows_rc.clone();
        let query_rc = active_query.clone();
        let filter_rc = active_filter.clone();
        move || {
            let query = query_rc.borrow().to_lowercase();
            let mode = *filter_rc.borrow();
            for item in rows.borrow().iter() {
                let matches_q = query.is_empty() || item.search_text.contains(&query);
                let matches_m = match mode {
                    0 => true,
                    1 => item.is_attributed,
                    2 => item.is_abandoned,
                    _ => true,
                };
                item.row.set_visible(matches_q && matches_m);
            }
        }
    };

    {
        let q = active_query.clone();
        let upd = update_visibility.clone();
        search_entry.connect_search_changed(move |e| {
            *q.borrow_mut() = e.text().to_string();
            upd();
        });
    }

    {
        let f = active_filter.clone();
        let upd = update_visibility;
        filter_dropdown.connect_selected_notify(move |dd| {
            *f.borrow_mut() = dd.selected();
            upd();
        });
    }

    page.upcast()
}
