#[cfg(feature = "gtk")]
use gtk4::prelude::*;
#[cfg(feature = "gtk")]
use libadwaita as adw;
#[cfg(feature = "gtk")]
use libadwaita::prelude::*;

use crate::model::presentation::{escape_markup, format_bytes_tabular};
use crate::view_model::ProcessesViewModel;
#[cfg(feature = "gtk")]
use std::rc::Rc;

#[cfg(feature = "gtk")]
pub struct ProcessesCallbacks {
    pub on_stop_orphan: Rc<dyn Fn(u32, String, u32, u64)>,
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

    let header_group = adw::PreferencesGroup::new();
    header_group.set_title("Process Inspection");
    header_group.set_description(Some(
        "Unprivileged survey of workstation processes via /proc with toolchain attribution",
    ));

    let summary_row = adw::ActionRow::new();
    summary_row.set_title("Process Memory Consumption");
    let sub = format!(
        "{} processes listed | Combined RSS: {}",
        vm.visible_processes().len(),
        format_bytes_tabular(vm.total_filtered_rss_bytes())
    );
    summary_row.set_subtitle(&sub);
    let count_label = gtk4::Label::new(Some(&format!("{}", vm.visible_processes().len())));
    count_label.add_css_class("numeric");
    summary_row.add_suffix(&count_label);
    header_group.add(&summary_row);

    let priv_row = adw::ActionRow::new();
    priv_row.set_title(&escape_markup("Privacy & pidfd Safety"));
    priv_row.set_subtitle("Command-line arguments and environment variables are hidden. Only corroborated abandoned dev/agent orphans can receive graceful SIGTERM via pidfd.");
    let priv_badge = gtk4::Label::new(Some("PIDFD"));
    priv_badge.add_css_class("tag");
    priv_row.add_suffix(&priv_badge);
    header_group.add(&priv_row);

    page.add(&header_group);

    let list_group = adw::PreferencesGroup::new();
    list_group.set_title("Running Processes");

    if vm.visible_processes().is_empty() {
        let empty_row = adw::ActionRow::new();
        empty_row.set_title("No Processes Found");
        empty_row
            .set_subtitle("No running processes match the current user filter or search criteria.");
        list_group.add(&empty_row);
    } else {
        for proc in vm.visible_processes().iter().take(200) {
            let row = adw::ActionRow::new();
            row.set_title(&escape_markup(&format!("PID {} — {}", proc.pid, proc.name)));
            let attr_display = proc
                .attributed_tool
                .as_deref()
                .unwrap_or("Unattributed System Process");
            let sub = format!(
                "State: {} | UID: {} | PSS: {} | USS: {} | {}",
                proc.state_display(),
                proc.uid,
                proc.pss_display(),
                proc.uss_display(),
                attr_display
            );
            row.set_subtitle(&escape_markup(&sub));

            let rss_label = gtk4::Label::new(Some(&proc.rss_display()));
            rss_label.add_css_class("numeric");
            row.add_suffix(&rss_label);

            if proc.is_abandoned {
                let orphan_badge = gtk4::Label::new(Some("ABANDONED"));
                orphan_badge.add_css_class("tag");
                orphan_badge.add_css_class("warning");
                row.add_suffix(&orphan_badge);

                if let Some(ref cb) = callbacks {
                    let stop_btn = gtk4::Button::with_label("Stop Orphan");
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
            }

            list_group.add(&row);
        }
    }

    page.add(&list_group);

    page.upcast()
}
