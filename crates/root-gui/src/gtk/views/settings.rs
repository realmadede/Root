#[cfg(feature = "gtk")]
use gtk4::prelude::*;
#[cfg(feature = "gtk")]
use libadwaita as adw;
#[cfg(feature = "gtk")]
use libadwaita::prelude::*;

#[cfg(feature = "gtk")]
use crate::model::presentation::{escape_markup, format_path_middle};
#[cfg(feature = "gtk")]
use crate::model::state::ThemePreference;
use crate::view_model::SettingsViewModel;
#[cfg(feature = "gtk")]
use std::path::PathBuf;
#[cfg(feature = "gtk")]
use std::rc::Rc;

#[cfg(feature = "gtk")]
pub struct SettingsCallbacks {
    pub on_theme_changed: Rc<dyn Fn(ThemePreference)>,
    pub on_budget_changed: Rc<dyn Fn(usize, usize, u64)>,
    pub on_add_custom_folder: Rc<dyn Fn()>,
    pub on_remove_custom_folder: Rc<dyn Fn(PathBuf)>,
    pub on_show_about: Rc<dyn Fn()>,
}

#[cfg(feature = "gtk")]
pub fn build_settings_view(vm: &SettingsViewModel) -> gtk4::Widget {
    build_settings_view_interactive(vm, None)
}

#[cfg(feature = "gtk")]
pub fn build_settings_view_interactive(
    vm: &SettingsViewModel,
    callbacks: Option<SettingsCallbacks>,
) -> gtk4::Widget {
    let page = adw::PreferencesPage::new();

    // 1. Appearance
    let app_group = adw::PreferencesGroup::new();
    app_group.set_title("Appearance");

    let theme_row = adw::ActionRow::new();
    theme_row.set_title("Color Scheme");

    let theme_btn_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    theme_btn_box.set_valign(gtk4::Align::Center);

    for (label, pref, scheme) in [
        (
            "System",
            ThemePreference::SystemDefault,
            adw::ColorScheme::Default,
        ),
        (
            "Light",
            ThemePreference::ForceLight,
            adw::ColorScheme::ForceLight,
        ),
        (
            "Dark",
            ThemePreference::ForceDark,
            adw::ColorScheme::ForceDark,
        ),
    ] {
        let btn = gtk4::Button::with_label(label);
        if vm.theme == pref {
            btn.add_css_class("suggested-action");
        }
        let cb = callbacks.as_ref().map(|c| c.on_theme_changed.clone());
        btn.connect_clicked(move |_| {
            adw::StyleManager::default().set_color_scheme(scheme);
            if let Some(ref f) = cb {
                f(pref);
            }
        });
        theme_btn_box.append(&btn);
    }

    theme_row.add_suffix(&theme_btn_box);
    app_group.add(&theme_row);
    page.add(&app_group);

    // 2. Scan Profile (Real Editable Budgets Persisted to ~/.config/root/settings.json)
    let scan_group = adw::PreferencesGroup::new();
    scan_group.set_title("Scan Profile");

    let profile_row = adw::ActionRow::new();
    profile_row.set_title("Depth &amp; Budget");

    let profile_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    profile_box.set_valign(gtk4::Align::Center);

    let active_profile = if vm.max_entries_limit <= 25_000 {
        0
    } else if vm.max_entries_limit >= 200_000 {
        2
    } else {
        1
    };

    for (idx, label, depth, entries, timeout) in [
        (0, "Fast", 12usize, 25_000usize, 30u64),
        (1, "Standard", 16usize, 50_000usize, 60u64),
        (2, "Deep", 64usize, 250_000usize, 180u64),
    ] {
        let btn = gtk4::Button::with_label(label);
        if active_profile == idx {
            btn.add_css_class("suggested-action");
        }
        let cb = callbacks.as_ref().map(|c| c.on_budget_changed.clone());
        btn.connect_clicked(move |_| {
            if let Some(ref f) = cb {
                f(depth, entries, timeout);
            }
        });
        profile_box.append(&btn);
    }

    profile_row.add_suffix(&profile_box);
    scan_group.add(&profile_row);
    page.add(&scan_group);

    // 3. Custom Scan Folders (included in Quick Scan)
    let custom_group = adw::PreferencesGroup::new();
    custom_group.set_title("Custom Scan Folders");

    let add_row = adw::ActionRow::new();
    add_row.set_title("Quick Scan Folders");
    if let Some(ref cb) = callbacks {
        let add_btn = gtk4::Button::with_label("Add Folder...");
        add_btn.set_valign(gtk4::Align::Center);
        let on_add = cb.on_add_custom_folder.clone();
        add_btn.connect_clicked(move |_| on_add());
        add_row.add_suffix(&add_btn);
    }
    custom_group.add(&add_row);

    for folder in &vm.custom_scan_folders {
        let f_row = adw::ActionRow::new();
        f_row.set_title(&escape_markup(&format_path_middle(folder, 54)));
        if let Some(ref cb) = callbacks {
            let rm_btn = gtk4::Button::with_label("Remove");
            rm_btn.set_valign(gtk4::Align::Center);
            let on_rm = cb.on_remove_custom_folder.clone();
            let path_c = folder.clone();
            rm_btn.connect_clicked(move |_| on_rm(path_c.clone()));
            f_row.add_suffix(&rm_btn);
        }
        custom_group.add(&f_row);
    }
    page.add(&custom_group);

    // 4. About Root (Single Activatable Row -> Native AboutDialog)
    let about_group = adw::PreferencesGroup::new();
    let about_row = adw::ActionRow::new();
    about_row.set_title("About Root");
    about_row.set_subtitle(&format!(
        "v{} · {} · {}",
        vm.app_version, vm.target_platform, vm.license
    ));
    about_row.set_activatable(true);
    let chevron = gtk4::Image::from_icon_name("go-next-symbolic");
    chevron.add_css_class("dim-label");
    about_row.add_suffix(&chevron);

    if let Some(ref cb) = callbacks {
        let on_about = cb.on_show_about.clone();
        about_row.connect_activated(move |_| on_about());
    }

    about_group.add(&about_row);
    page.add(&about_group);

    page.upcast()
}
