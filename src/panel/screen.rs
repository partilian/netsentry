//! Places the window at the right edge of the screen.

use std::time::{Duration, Instant};

use windows::Win32::Foundation::{BOOL, HWND, POINT, RECT};
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;

/// Sizes in points; Windows scales them on dense screens.
/// The strip is thin so that it does not cover scroll bars, and grows under the cursor.
const STRIP: (f32, f32) = (6.0, 132.0);
const STRIP_HOVERED: f32 = 28.0;
pub const PANEL_WIDTH: f32 = 340.0;
const FAR_AWAY: i32 = -30000;
const SLIDE: Duration = Duration::from_millis(260);
const GROW: Duration = Duration::from_millis(140);
/// How long the cursor may be outside before the panel hides.
const LEAVE: Duration = Duration::from_millis(500);

pub struct Placement {
    pub open: bool,
    pub pinned: bool,
    /// Stays while Windows asks the user something.
    held: bool,
    /// How far the panel is out and the strip is grown, from 0 to 1.
    out: f32,
    grown: f32,
    updated: Instant,
    /// Follows the "animation effects" setting of Windows.
    pub animated: bool,
    /// A full screen program has pushed the strip away.
    pub away: bool,
    /// The panel opens from the tray too, where the cursor is outside at first.
    entered: bool,
    left: Option<Instant>,
    placed: Option<RECT>,
    /// The cursor is on the strip.
    pub hovered: bool,
}

impl Placement {
    pub fn new() -> Self {
        Placement {
            open: false,
            pinned: false,
            held: false,
            out: 0.0,
            grown: 0.0,
            updated: Instant::now(),
            animated: true,
            away: false,
            entered: false,
            left: None,
            placed: None,
            hovered: false,
        }
    }

    pub fn set_open(&mut self, open: bool) {
        if self.open != open {
            self.open = open;
            self.entered = false;
            self.left = None;
        }
    }

    pub fn hold(&mut self, held: bool) {
        if self.held && !held {
            // The cursor went elsewhere to answer, so it may take its time to come back.
            self.entered = false;
        }
        self.held = held;
    }

    /// How far the panel is out, from 0 to 1.
    pub fn progress(&self) -> f32 {
        ease(self.out)
    }

    /// How far the strip is grown, from 0 to 1.
    pub fn growth(&self) -> f32 {
        ease(self.grown)
    }

    pub fn is_moving(&self) -> bool {
        self.out != target(self.open) || self.grown != target(self.hovered)
    }

    /// The strip shows only when the panel is completely in.
    pub fn shows_strip(&self) -> bool {
        !self.open && self.out == 0.0
    }

    fn advance(&mut self) {
        // After a rest the first step must be a small one, or the start would be skipped.
        let time = self.updated.elapsed().min(Duration::from_millis(33));
        self.updated = Instant::now();
        let step = |length: Duration| if self.animated { time.as_secs_f32() / length.as_secs_f32() } else { 1.0 };
        let (slide, grow) = (step(SLIDE), step(GROW));
        self.out = toward(self.out, target(self.open), slide);
        // The panel slides out of the grown strip and back into the thin one.
        let grown = if self.open && self.out < 1.0 { self.grown } else { target(self.hovered) };
        self.grown = toward(self.grown, grown, grow);
    }

    /// Moves the window if needed and hides the panel when the cursor has left it.
    /// Returns the size of the window in pixels.
    pub fn update(&mut self, window: HWND, scale: f32) -> Option<(i32, i32)> {
        let inside = self.placed.is_some_and(|r| cursor().is_some_and(|c| contains(r, c)));
        self.hovered = inside && self.shows_strip();
        if self.open {
            if self.should_hide(inside, Instant::now()) {
                self.set_open(false);
            }
        }
        self.animated = animations_enabled();
        self.advance();
        let area = work_area()?;
        let strip = STRIP.0 + (STRIP_HOVERED - STRIP.0) * self.growth();
        let mut wanted = place(area, scale, strip, self.progress(), self.shows_strip());
        self.away = self.shows_strip() && !self.hovered && is_full_screen();
        if self.away {
            // Out of sight rather than hidden: a hidden window would stop updating.
            (wanted.top, wanted.bottom) = (wanted.top + FAR_AWAY, wanted.bottom + FAR_AWAY);
        }
        if self.placed != Some(wanted) {
            // SAFETY: the window belongs to this thread.
            let moved = unsafe {
                SetWindowPos(
                    window,
                    HWND_TOPMOST,
                    wanted.left,
                    wanted.top,
                    wanted.right - wanted.left,
                    wanted.bottom - wanted.top,
                    SWP_NOACTIVATE,
                )
            };
            if moved.is_ok() {
                self.placed = Some(wanted);
            }
        }
        self.placed.map(|r| (r.right - r.left, r.bottom - r.top))
    }

    fn should_hide(&mut self, inside: bool, now: Instant) -> bool {
        if inside || self.held {
            self.entered |= inside;
            self.left = None;
            return false;
        }
        let left = *self.left.get_or_insert(now);
        self.entered && !self.pinned && now.duration_since(left) >= LEAVE
    }
}

fn target(on: bool) -> f32 {
    if on { 1.0 } else { 0.0 }
}

fn toward(value: f32, target: f32, step: f32) -> f32 {
    value + (target - value).clamp(-step, step)
}

/// Quick at first, then slower.
fn ease(part: f32) -> f32 {
    1.0 - (1.0 - part).powi(3)
}

/// `strip` is the width the panel slides out from.
fn place(area: RECT, scale: f32, strip: f32, progress: f32, only_strip: bool) -> RECT {
    let pixels = |points: f32| (points * scale).round() as i32;
    let left = area.right - pixels(strip + (PANEL_WIDTH - strip) * progress);
    if !only_strip {
        return RECT { left, ..area };
    }
    let height = pixels(STRIP.1).min(area.bottom - area.top);
    let top = area.top + (area.bottom - area.top - height) / 2;
    RECT { left, top, right: area.right, bottom: top + height }
}

fn animations_enabled() -> bool {
    let mut enabled = BOOL(1);
    let flags = SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS::default();
    // SAFETY: Windows writes one BOOL.
    let result = unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, Some((&raw mut enabled).cast()), flags) };
    result.is_err() || enabled.as_bool()
}

/// A film, a game or a presentation fills the screen.
fn is_full_screen() -> bool {
    // SAFETY: only asks Windows.
    let state = unsafe { SHQueryUserNotificationState() };
    state.is_ok_and(|s| [QUNS_BUSY, QUNS_RUNNING_D3D_FULL_SCREEN, QUNS_PRESENTATION_MODE].contains(&s))
}

fn contains(area: RECT, point: POINT) -> bool {
    (area.left..area.right).contains(&point.x) && (area.top..area.bottom).contains(&point.y)
}

fn cursor() -> Option<POINT> {
    let mut point = POINT::default();
    // SAFETY: Windows writes one POINT.
    unsafe { GetCursorPos(&mut point) }.ok().map(|()| point)
}

/// The main screen without the taskbar.
fn work_area() -> Option<RECT> {
    let mut area = RECT::default();
    // SAFETY: Windows writes one RECT.
    let result = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some((&raw mut area).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS::default(),
        )
    };
    result.ok().map(|()| area)
}

#[cfg(test)]
mod tests {
    use super::*;

    const AREA: RECT = RECT { left: 0, top: 0, right: 1920, bottom: 1040 };

    #[test]
    fn strip_and_panel_touch_the_right_edge() {
        assert_eq!(place(AREA, 1.0, 6.0, 0.0, true), RECT { left: 1914, top: 454, right: 1920, bottom: 586 });
        assert_eq!(place(AREA, 1.5, 6.0, 1.0, false), RECT { left: 1410, top: 0, right: 1920, bottom: 1040 });
    }

    #[test]
    fn slide_turns_back_from_where_it_is() {
        let mut placement = Placement::new();
        placement.set_open(true);
        placement.out = 0.5;
        placement.set_open(false);
        assert_eq!(placement.out, 0.5);
        assert!(placement.is_moving() && !placement.shows_strip());
        placement.animated = false;
        placement.advance();
        assert!(placement.shows_strip() && !placement.is_moving());
    }

    #[test]
    fn hides_only_after_the_cursor_was_inside_and_left() {
        let mut placement = Placement::new();
        placement.set_open(true);
        let now = Instant::now();
        assert!(!placement.should_hide(false, now));
        assert!(!placement.should_hide(false, now + LEAVE * 4));
        assert!(!placement.should_hide(true, now));
        assert!(!placement.should_hide(false, now));
        assert!(placement.should_hide(false, now + LEAVE));
        placement.pinned = true;
        assert!(!placement.should_hide(false, now + LEAVE));
    }
}
