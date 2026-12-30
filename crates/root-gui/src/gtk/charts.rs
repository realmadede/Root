//! Native GTK4 + Cairo vector charts (donut ring gauges, macOS-style stacked
//! storage bar, KPI metric cards, and squarified treemap) with zero external
//! charting dependencies.

#[cfg(feature = "gtk")]
use gtk4::prelude::*;
#[cfg(feature = "gtk")]
use root_core::discovery::{ArtifactGroup, TargetKind};
#[cfg(feature = "gtk")]
use root_core::model::ResourceCategory;
#[cfg(feature = "gtk")]
use root_core::treemap::squarify;
#[cfg(feature = "gtk")]
use std::f64::consts::PI;

#[cfg(feature = "gtk")]
use crate::model::presentation::format_bytes_tabular;

/// Builds a crisp `.card`-styled KPI metric tile (title, bold tabular value, caption).
#[cfg(feature = "gtk")]
pub fn build_kpi_card(
    title: &str,
    value: &str,
    caption: &str,
    value_css: Option<&str>,
) -> gtk4::Box {
    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    card.add_css_class("card");
    card.set_hexpand(true);
    card.set_margin_top(2);
    card.set_margin_bottom(2);

    let inner = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    inner.set_margin_top(14);
    inner.set_margin_bottom(14);
    inner.set_margin_start(16);
    inner.set_margin_end(16);

    let title_lbl = gtk4::Label::new(Some(title));
    title_lbl.add_css_class("dim-label");
    title_lbl.add_css_class("caption");
    title_lbl.set_xalign(0.0);

    let val_lbl = gtk4::Label::new(Some(value));
    val_lbl.add_css_class("title-1");
    val_lbl.add_css_class("numeric");
    if let Some(css) = value_css {
        val_lbl.add_css_class(css);
    }
    val_lbl.set_xalign(0.0);

    let cap_lbl = gtk4::Label::new(Some(caption));
    cap_lbl.add_css_class("dim-label");
    cap_lbl.add_css_class("caption");
    cap_lbl.set_xalign(0.0);
    cap_lbl.set_ellipsize(gtk4::pango::EllipsizeMode::End);

    inner.append(&title_lbl);
    inner.append(&val_lbl);
    inner.append(&cap_lbl);
    card.append(&inner);
    card
}

/// Builds a circular Cairo donut ring gauge with centered percentage and captions underneath.
#[cfg(feature = "gtk")]
pub fn build_ring_gauge(percent: f64, label: &str, caption: &str) -> gtk4::Box {
    let clamped = percent.clamp(0.0, 100.0);
    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    vbox.set_hexpand(true);
    vbox.set_halign(gtk4::Align::Center);

    let area = gtk4::DrawingArea::new();
    area.set_content_width(92);
    area.set_content_height(92);
    area.set_halign(gtk4::Align::Center);

    area.set_draw_func(move |_, cr, width, height| {
        let w = width as f64;
        let h = height as f64;
        let cx = w / 2.0;
        let cy = h / 2.0;
        let radius = (w.min(h) / 2.0) - 8.0;
        let line_w = 8.0;

        // Track ring
        cr.set_line_width(line_w);
        cr.set_source_rgba(0.55, 0.57, 0.62, 0.22);
        cr.arc(cx, cy, radius, 0.0, 2.0 * PI);
        let _ = cr.stroke();

        // Active value arc (starts at 12 o'clock)
        let (r, g, b) = if clamped >= 85.0 {
            (0.91, 0.34, 0.32) // coral red
        } else if clamped >= 70.0 {
            (0.88, 0.60, 0.18) // amber
        } else {
            (0.18, 0.72, 0.49) // emerald
        };
        let start_angle = -PI / 2.0;
        let sweep = (clamped / 100.0) * 2.0 * PI;
        if sweep > 0.01 {
            cr.set_line_cap(gtk4::cairo::LineCap::Round);
            cr.set_source_rgb(r, g, b);
            cr.arc(cx, cy, radius, start_angle, start_angle + sweep);
            let _ = cr.stroke();
        }

        // Centered tabular percentage text
        let text = format!("{:.0}%", clamped);
        cr.select_font_face(
            "Sans",
            gtk4::cairo::FontSlant::Normal,
            gtk4::cairo::FontWeight::Bold,
        );
        cr.set_font_size(15.0);
        if let Ok(ext) = cr.text_extents(&text) {
            cr.set_source_rgba(0.92, 0.93, 0.96, 0.92);
            cr.move_to(
                cx - ext.width() / 2.0 - ext.x_bearing(),
                cy - ext.height() / 2.0 - ext.y_bearing(),
            );
            let _ = cr.show_text(&text);
        }
    });

    let title_lbl = gtk4::Label::new(Some(label));
    title_lbl.add_css_class("heading");
    let cap_lbl = gtk4::Label::new(Some(caption));
    cap_lbl.add_css_class("dim-label");
    cap_lbl.add_css_class("caption");
    cap_lbl.add_css_class("numeric");

    vbox.append(&area);
    vbox.append(&title_lbl);
    vbox.append(&cap_lbl);
    vbox
}

/// Segment descriptor for the macOS-style stacked storage breakdown bar.
#[cfg(feature = "gtk")]
#[derive(Clone)]
pub struct StorageSegment {
    pub label: String,
    pub bytes: u64,
    pub rgb: (f64, f64, f64),
}

/// Builds a macOS-style rounded multi-segment storage breakdown bar with a legend.
#[cfg(feature = "gtk")]
pub fn build_stacked_storage_bar(segments: Vec<StorageSegment>, total_bytes: u64) -> gtk4::Box {
    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    vbox.set_hexpand(true);

    let bar_segments = segments.clone();
    let area = gtk4::DrawingArea::new();
    area.set_content_height(16);
    area.set_hexpand(true);

    area.set_draw_func(move |_, cr, width, height| {
        let w = width as f64;
        let h = height as f64;
        let radius = (h / 2.0).min(8.0);

        // Clip to rounded pill rectangle
        rounded_rect(cr, 0.0, 0.0, w, h, radius);
        cr.clip();

        // Subtle track background
        cr.set_source_rgba(0.55, 0.57, 0.62, 0.18);
        cr.rectangle(0.0, 0.0, w, h);
        let _ = cr.fill();

        if total_bytes == 0 {
            return;
        }

        let mut x = 0.0;
        for seg in &bar_segments {
            if seg.bytes == 0 {
                continue;
            }
            let frac = (seg.bytes as f64 / total_bytes as f64).clamp(0.0, 1.0);
            let seg_w = (frac * w).max(3.0).min((w - x).max(0.0));
            if seg_w <= 0.0 {
                continue;
            }
            cr.set_source_rgb(seg.rgb.0, seg.rgb.1, seg.rgb.2);
            cr.rectangle(x, 0.0, seg_w, h);
            let _ = cr.fill();
            x += seg_w + 1.5;
        }
    });

    // Compact legend row
    let legend = gtk4::FlowBox::new();
    legend.set_selection_mode(gtk4::SelectionMode::None);
    legend.set_max_children_per_line(6);
    legend.set_column_spacing(14);
    legend.set_row_spacing(6);

    for seg in &segments {
        let item = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        let dot = gtk4::DrawingArea::new();
        dot.set_content_width(10);
        dot.set_content_height(10);
        dot.set_valign(gtk4::Align::Center);
        let rgb = seg.rgb;
        dot.set_draw_func(move |_, cr, _, _| {
            cr.set_source_rgb(rgb.0, rgb.1, rgb.2);
            cr.arc(5.0, 5.0, 4.5, 0.0, 2.0 * PI);
            let _ = cr.fill();
        });

        let lbl = gtk4::Label::new(Some(&format!(
            "{} · {}",
            seg.label,
            format_bytes_tabular(seg.bytes)
        )));
        lbl.add_css_class("caption");
        lbl.add_css_class("numeric");
        lbl.add_css_class("dim-label");

        item.append(&dot);
        item.append(&lbl);
        legend.insert(&item, -1);
    }

    vbox.append(&area);
    vbox.append(&legend);
    vbox
}

/// Builds a native GTK4/Cairo squarified treemap of discovered `ArtifactGroup` items.
#[cfg(feature = "gtk")]
pub fn build_treemap_widget(groups: &[ArtifactGroup]) -> gtk4::Widget {
    #[derive(Clone)]
    struct CellMeta {
        label: String,
        size_label: String,
        rgb: (f64, f64, f64),
    }

    let items: Vec<(f64, CellMeta)> = groups
        .iter()
        .take(40)
        .filter_map(|g| {
            let sz = g.total_allocated_bytes.max(g.total_apparent_bytes);
            if sz == 0 {
                return None;
            }
            let name = g
                .root_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&g.target_name)
                .to_string();
            let rgb = if g.target_kind == TargetKind::Agent {
                (0.85, 0.40, 0.28) // coral
            } else if g.category == ResourceCategory::PackageCache {
                (0.18, 0.68, 0.48) // emerald
            } else if g.category == ResourceCategory::BuildArtifact {
                (0.26, 0.54, 0.88) // blue
            } else {
                (0.55, 0.42, 0.82) // violet
            };
            Some((
                sz as f64,
                CellMeta {
                    label: name,
                    size_label: format_bytes_tabular(sz),
                    rgb,
                },
            ))
        })
        .collect();

    let card = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    card.add_css_class("card");
    card.set_margin_top(8);
    card.set_margin_bottom(12);
    card.set_margin_start(16);
    card.set_margin_end(16);
    card.set_vexpand(true);

    let area = gtk4::DrawingArea::new();
    area.set_content_height(380);
    area.set_hexpand(true);
    area.set_vexpand(true);
    area.set_margin_top(12);
    area.set_margin_bottom(12);
    area.set_margin_start(12);
    area.set_margin_end(12);

    area.set_draw_func(move |_, cr, width, height| {
        let w = width as f64;
        let h = height as f64;
        let rects = squarify(items.clone(), 0.0, 0.0, w, h);

        for r in &rects {
            let pad = 2.0;
            let rx = r.x + pad;
            let ry = r.y + pad;
            let rw = (r.w - pad * 2.0).max(0.0);
            let rh = (r.h - pad * 2.0).max(0.0);
            if rw < 3.0 || rh < 3.0 {
                continue;
            }

            let _ = cr.save();
            rounded_rect(cr, rx, ry, rw, rh, 6.0);
            cr.set_source_rgba(r.item.rgb.0, r.item.rgb.1, r.item.rgb.2, 0.86);
            let _ = cr.fill_preserve();
            cr.clip();

            if rw >= 68.0 && rh >= 34.0 {
                cr.select_font_face(
                    "Sans",
                    gtk4::cairo::FontSlant::Normal,
                    gtk4::cairo::FontWeight::Bold,
                );
                cr.set_font_size(12.0);
                cr.set_source_rgba(1.0, 1.0, 1.0, 0.96);
                cr.move_to(rx + 8.0, ry + 18.0);
                let _ = cr.show_text(&r.item.label);

                if rh >= 48.0 {
                    cr.select_font_face(
                        "Sans",
                        gtk4::cairo::FontSlant::Normal,
                        gtk4::cairo::FontWeight::Normal,
                    );
                    cr.set_font_size(11.0);
                    cr.set_source_rgba(1.0, 1.0, 1.0, 0.78);
                    cr.move_to(rx + 8.0, ry + 34.0);
                    let _ = cr.show_text(&r.item.size_label);
                }
            }
            let _ = cr.restore();
        }
    });

    card.append(&area);
    card.upcast()
}

#[cfg(feature = "gtk")]
fn rounded_rect(cr: &gtk4::cairo::Context, x: f64, y: f64, w: f64, h: f64, r: f64) {
    let r = r.min(w / 2.0).min(h / 2.0);
    cr.new_sub_path();
    cr.arc(x + w - r, y + r, r, -PI / 2.0, 0.0);
    cr.arc(x + w - r, y + h - r, r, 0.0, PI / 2.0);
    cr.arc(x + r, y + h - r, r, PI / 2.0, PI);
    cr.arc(x + r, y + r, r, PI, 3.0 * PI / 2.0);
    cr.close_path();
}
