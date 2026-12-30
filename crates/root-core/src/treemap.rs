//! Pure-Rust squarified treemap layout (Bruls, Huizing & van Wijk, 2000).
//!
//! Computes proportional, low-aspect-ratio rectangles inside a bounding box
//! with zero external dependencies so it can be rendered directly via GTK4/Cairo
//! and unit-tested headlessly.

/// A laid-out rectangle in logical pixel coordinates.
#[derive(Debug, Clone, PartialEq)]
pub struct TreemapRect<T> {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub value: f64,
    pub item: T,
}

/// Computes the worst aspect ratio (>= 1.0; closer to 1.0 is squarer)
/// when laying out `areas` as a single strip along a side of length `side`.
fn worst_aspect_ratio(areas: &[f64], side: f64) -> f64 {
    if areas.is_empty() || side <= 0.0 {
        return f64::INFINITY;
    }
    let mut sum = 0.0_f64;
    let mut max_a = 0.0_f64;
    let mut min_a = f64::INFINITY;
    for &a in areas {
        sum += a;
        if a > max_a {
            max_a = a;
        }
        if a < min_a {
            min_a = a;
        }
    }
    if sum <= 0.0 || min_a <= 0.0 {
        return f64::INFINITY;
    }
    let s2 = side * side;
    let sum2 = sum * sum;
    ((s2 * max_a) / sum2).max(sum2 / (s2 * min_a))
}

/// Lays out `(value, item)` pairs inside `(x, y, w, h)` using the squarified
/// treemap algorithm, sorted descending by value. Non-positive or non-finite
/// values are skipped.
pub fn squarify<T>(
    items: Vec<(f64, T)>,
    mut x: f64,
    mut y: f64,
    mut w: f64,
    mut h: f64,
) -> Vec<TreemapRect<T>> {
    if w <= 0.0 || h <= 0.0 {
        return Vec::new();
    }

    let mut sorted: Vec<(f64, T)> = items
        .into_iter()
        .filter(|(v, _)| v.is_finite() && *v > 0.0)
        .collect();
    if sorted.is_empty() {
        return Vec::new();
    }
    sorted.sort_by(|a, b| b.0.total_cmp(&a.0));

    let total: f64 = sorted.iter().map(|(v, _)| *v).sum();
    if total <= 0.0 {
        return Vec::new();
    }

    let scale = (w * h) / total;
    let areas: Vec<f64> = sorted.iter().map(|(v, _)| *v * scale).collect();
    let mut slots: Vec<Option<(f64, T)>> = sorted.into_iter().map(Some).collect();

    let mut out = Vec::with_capacity(areas.len());
    let mut start = 0usize;

    while start < areas.len() && w > 0.0 && h > 0.0 {
        let side = w.min(h);
        let mut end = start + 1;
        while end < areas.len()
            && worst_aspect_ratio(&areas[start..=end], side)
                <= worst_aspect_ratio(&areas[start..end], side)
        {
            end += 1;
        }

        let row_sum: f64 = areas[start..end].iter().sum();
        let is_last = end >= areas.len();

        if w >= h {
            let col_w = if is_last { w } else { (row_sum / h).min(w) };
            let mut cy = y;
            for i in start..end {
                let ch = if i + 1 == end {
                    (y + h - cy).max(0.0)
                } else if col_w > 0.0 {
                    (areas[i] / col_w).max(0.0)
                } else {
                    0.0
                };
                if let Some((val, item)) = slots[i].take() {
                    out.push(TreemapRect {
                        x,
                        y: cy,
                        w: col_w,
                        h: ch,
                        value: val,
                        item,
                    });
                }
                cy += ch;
            }
            x += col_w;
            w = (w - col_w).max(0.0);
        } else {
            let row_h = if is_last { h } else { (row_sum / w).min(h) };
            let mut cx = x;
            for i in start..end {
                let cw = if i + 1 == end {
                    (x + w - cx).max(0.0)
                } else if row_h > 0.0 {
                    (areas[i] / row_h).max(0.0)
                } else {
                    0.0
                };
                if let Some((val, item)) = slots[i].take() {
                    out.push(TreemapRect {
                        x: cx,
                        y,
                        w: cw,
                        h: row_h,
                        value: val,
                        item,
                    });
                }
                cx += cw;
            }
            y += row_h;
            h = (h - row_h).max(0.0);
        }

        start = end;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn squarify_preserves_total_area_and_bounds() {
        let items = vec![
            (60.0, "a"),
            (25.0, "b"),
            (10.0, "c"),
            (5.0, "d"),
            (0.0, "zero"),
            (-1.0, "neg"),
        ];
        let rects = squarify(items, 0.0, 0.0, 400.0, 200.0);
        assert_eq!(rects.len(), 4);
        assert_eq!(rects[0].item, "a");
        let total_area: f64 = rects.iter().map(|r| r.w * r.h).sum();
        assert!((total_area - 80_000.0).abs() < 1e-3);
        for r in &rects {
            assert!(r.x >= -1e-6 && r.y >= -1e-6);
            assert!(r.x + r.w <= 400.0 + 1e-6);
            assert!(r.y + r.h <= 200.0 + 1e-6);
        }
    }
}
