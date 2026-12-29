//! Colors and fonts. Both follow Windows.

use std::f32::consts::TAU;
use std::sync::Arc;

use eframe::egui::{
    self, Color32, ColorImage, FontData, FontDefinitions, FontFamily, FontId, Id, Mesh, Painter, Rect, Stroke, TextureHandle,
    TextureOptions, Theme, epaint::RectShape, pos2, vec2,
};

use crate::feed::Level;
use crate::tray;

const RAMP: &str = "ramp";

pub struct Palette {
    pub background: Color32,
    pub raised: Color32,
    pub hover: Color32,
    pub line: Color32,
    pub text: Color32,
    pub faint: Color32,
    calm: Color32,
    medium: Color32,
    high: Color32,
}

const DARK: Palette = Palette {
    background: Color32::from_rgb(32, 32, 32),
    raised: Color32::from_rgb(43, 43, 43),
    hover: Color32::from_rgb(52, 52, 52),
    line: Color32::from_rgb(64, 64, 64),
    text: Color32::from_rgb(243, 243, 243),
    faint: Color32::from_rgb(182, 182, 182),
    calm: Color32::from_rgb(82, 190, 110),
    medium: Color32::from_rgb(250, 196, 60),
    high: Color32::from_rgb(255, 122, 112),
};

const LIGHT: Palette = Palette {
    background: Color32::from_rgb(243, 243, 243),
    raised: Color32::from_rgb(255, 255, 255),
    hover: Color32::from_rgb(230, 230, 230),
    line: Color32::from_rgb(214, 214, 214),
    text: Color32::from_rgb(27, 27, 27),
    faint: Color32::from_rgb(86, 86, 86),
    calm: Color32::from_rgb(16, 108, 45),
    medium: Color32::from_rgb(138, 84, 0),
    high: Color32::from_rgb(170, 20, 20),
};

impl Palette {
    pub fn of(context: &egui::Context) -> &'static Palette {
        if context.theme() == Theme::Dark { &DARK } else { &LIGHT }
    }

    /// Readable as text on every background of the panel.
    pub fn level(&self, level: Level) -> Color32 {
        match level {
            Level::Unknown => self.faint,
            Level::Calm => self.calm,
            Level::Medium => self.medium,
            Level::High => self.high,
        }
    }

    /// The strongest background behind text.
    #[cfg(test)]
    fn tinted(&self, light: Color32) -> Color32 {
        self.background.lerp_to_gamma(light, TINT_MARKED)
    }
}

/// How much color the background of a suspicious row gets, and how much under the
/// cursor. More would make the text on it hard to read.
pub const TINT: f32 = 0.14;
pub const TINT_MARKED: f32 = 0.22;

/// Two colors that flow into each other: the one of the level and a neighbour.
pub fn pair(level: Level) -> [Color32; 2] {
    let second = match level {
        Level::Unknown => Color32::from_rgb(96, 112, 140),
        Level::Calm => Color32::from_rgb(40, 140, 220),
        Level::Medium => Color32::from_rgb(240, 110, 60),
        Level::High => Color32::from_rgb(190, 60, 170),
    };
    [light_color(level), second]
}

/// A row background that fades to the right.
pub fn fading_row(ui: &egui::Ui, area: Rect, color: Color32, strength: f32) {
    let Some(ramp) = ui.data(|d| d.get_temp::<TextureHandle>(Id::new(RAMP))) else { return };
    let whole = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
    ui.painter().add(RectShape::filled(area, 5.0, color.gamma_multiply(strength)).with_texture(ramp.id(), whole));
}

/// Two soft lights behind the header, which drift with `phase` (0 to 1).
pub fn glow(painter: &Painter, area: Rect, background: Color32, colors: [Color32; 2], phase: f32) {
    let turn = (phase * TAU).sin();
    let light = |x: f32, center: f32| (-((x - center) / 0.45).powi(2)).exp();
    grid(painter, area, [20, 10], |x, y| {
        let fall = TINT_MARKED * (1.0 - y).powi(2);
        let (first, second) = (light(x, 0.15 + 0.15 * turn), light(x, 0.9 - 0.2 * turn));
        let part = second / (first + second);
        background.lerp_to_gamma(colors[0].lerp_to_gamma(colors[1], part), fall * first.max(second))
    });
}

/// The colors of the strip; they run along it with `phase` (0 to 1).
pub fn flow(painter: &Painter, area: Rect, colors: [Color32; 2], phase: f32) {
    grid(painter, area, [1, 24], |_, y| {
        let part = 0.5 - 0.5 * ((y - phase) * TAU).cos();
        colors[0].lerp_to_gamma(colors[1], part)
    });
}

/// Fills the area with colors that change smoothly between the points of a grid.
fn grid(painter: &Painter, area: Rect, cells: [u32; 2], color: impl Fn(f32, f32) -> Color32) {
    let mut mesh = Mesh::default();
    let [columns, rows] = cells;
    for row in 0..=rows {
        for column in 0..=columns {
            let (x, y) = (column as f32 / columns as f32, row as f32 / rows as f32);
            mesh.colored_vertex(area.min + area.size() * vec2(x, y), color(x, y));
            if row < rows && column < columns {
                let corner = row * (columns + 1) + column;
                let below = corner + columns + 1;
                mesh.add_triangle(corner, corner + 1, below);
                mesh.add_triangle(corner + 1, below, below + 1);
            }
        }
    }
    painter.add(mesh);
}

/// The same colors as the icon near the clock.
pub fn light_color(level: Level) -> Color32 {
    let [r, g, b] = tray::color(level);
    Color32::from_rgb(r, g, b)
}

pub fn regular(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}

pub fn icon(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("icons".into()))
}

/// Takes the fonts from Windows. Returns whether there are icons.
pub fn set_up(context: &egui::Context) -> bool {
    let folder = std::env::var("WINDIR").unwrap_or("C:\\Windows".into()) + "\\Fonts\\";
    let mut fonts = FontDefinitions::default();
    let built_in = fonts.families[&FontFamily::Proportional].clone();
    let mut load = |names: &[&str]| {
        let (name, data) = names.iter().find_map(|n| Some((n.to_string(), std::fs::read(folder.clone() + n).ok()?)))?;
        fonts.font_data.insert(name.clone(), Arc::new(FontData::from_owned(data)));
        Some(name)
    };
    let regular = load(&["segoeui.ttf"]);
    let strong = load(&["seguisb.ttf", "segoeuib.ttf"]);
    let icons = load(&["SegoeIcons.ttf", "segmdl2.ttf"]);
    let has_icons = icons.is_some();
    for (family, font) in [
        (FontFamily::Proportional, regular),
        (FontFamily::Name("strong".into()), strong),
        (FontFamily::Name("icons".into()), icons),
    ] {
        fonts.families.insert(family, font.into_iter().chain(built_in.iter().cloned()).collect());
    }
    context.set_fonts(fonts);

    let mut ramp = ColorImage::new([64, 1], Color32::WHITE);
    for (i, pixel) in ramp.pixels.iter_mut().enumerate() {
        *pixel = Color32::WHITE.gamma_multiply(1.0 - 0.8 * i as f32 / 63.0);
    }
    let ramp = context.load_texture(RAMP, ramp, TextureOptions::LINEAR);
    context.data_mut(|d| d.insert_temp(Id::new(RAMP), ramp));

    for (theme, palette) in [(Theme::Dark, &DARK), (Theme::Light, &LIGHT)] {
        context.style_mut_of(theme, |style| {
            style.interaction.selectable_labels = false;
            style.spacing.button_padding = egui::vec2(10.0, 5.0);
            let visuals = &mut style.visuals;
            visuals.panel_fill = palette.background;
            visuals.override_text_color = Some(palette.text);
            visuals.widgets.inactive.weak_bg_fill = palette.hover;
            visuals.widgets.hovered.weak_bg_fill = palette.line;
            visuals.widgets.active.weak_bg_fill = palette.line;
            visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, palette.line);
            visuals.selection.bg_fill = palette.line;
            visuals.selection.stroke = Stroke::new(1.0_f32, palette.text);
        });
    }
    has_icons
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brightness(color: Color32) -> f32 {
        let part = |c: u8| {
            let c = c as f32 / 255.0;
            if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * part(color.r()) + 0.7152 * part(color.g()) + 0.0722 * part(color.b())
    }

    #[test]
    fn text_is_readable_in_both_themes() {
        for palette in [&DARK, &LIGHT] {
            let check = |text: Color32, back: Color32| {
                let (a, b) = (brightness(text), brightness(back));
                let contrast = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(contrast >= 4.5, "{text:?} on {back:?}: {contrast}");
            };
            for back in [palette.background, palette.raised, palette.hover] {
                check(palette.text, back);
                for level in [Level::Unknown, Level::Calm, Level::Medium, Level::High] {
                    check(palette.level(level), back);
                }
            }
            for level in [Level::Unknown, Level::Calm, Level::Medium, Level::High] {
                let [first, second] = pair(level);
                for light in [first, second, first.lerp_to_gamma(second, 0.5)] {
                    let back = palette.tinted(light);
                    check(palette.text, back);
                    check(palette.faint, back);
                    if !matches!(level, Level::Unknown | Level::Calm) {
                        check(palette.level(level), back);
                    }
                }
            }
        }
    }
}
