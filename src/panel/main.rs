//! The panel at the right edge of the screen. It runs without special rights and shows
//! what the service reports. To block a program it asks Windows for more.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod action;
mod alert;
mod feed;
mod look;
mod past;
mod screen;
mod text;
mod tray;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Align2, Color32, Layout, Rect, RichText, Sense, Stroke, Ui, UiBuilder, pos2, vec2};
use netsentry::blocking::is_vital;
use netsentry::country;
use netsentry::message::{ConnectionInfo, Message, PIPE};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::Foundation::HWND;

use action::{Action, Change, Outcome};
use alert::Alerts;
use feed::{Feed, Group, GroupKey, Key, Level, Order, State};
use past::Past;
use look::{Palette, icon, light_color, regular, strong};
use screen::{PANEL_WIDTH, Placement};
use tray::{Event, Tray};

const PROGRAM_HEIGHT: f32 = 46.0;
const CONNECTION_HEIGHT: f32 = 30.0;
/// How long the service may take to notice a change.
const CATCH_UP: Duration = Duration::from_secs(4);
/// How long the panel tells that something went wrong.
const NOTICE: Duration = Duration::from_secs(10);
/// How often the fastest programs move up while the cursor is elsewhere.
const SETTLE: Duration = Duration::from_secs(5);
/// Seconds that hovering, opening a program and showing details take.
const ANIMATION: f32 = 0.18;
/// Time between two pictures while only the colors move: they are slow, and slower
/// still when all is calm. Quick animations ask for pictures by themselves.
const QUICK_FRAME: Duration = Duration::from_millis(16);
const CALM_FRAME: Duration = Duration::from_millis(100);
const RISK_FRAME: Duration = Duration::from_millis(50);

fn main() -> eframe::Result {
    // Another pipe is for trying the panel with made-up data, a theme for looking at it.
    let (mut pipe, mut theme, mut history) = (PIPE.to_string(), egui::ThemePreference::System, None);
    let mut arguments = std::env::args().skip(1);
    while let Some(name) = arguments.next() {
        match (name.as_str(), arguments.next().as_deref()) {
            ("--pipe", Some(value)) => pipe = value.into(),
            ("--history", Some(value)) => history = Some(value.into()),
            ("--theme", Some("dark")) => theme = egui::ThemePreference::Dark,
            ("--theme", Some("light")) => theme = egui::ThemePreference::Light,
            _ => {}
        }
    }
    if pipe == PIPE && !tray::is_first() {
        return Ok(());
    }
    let viewport = egui::ViewportBuilder::default()
        .with_title("NetSentry")
        .with_decorations(false)
        .with_resizable(false)
        .with_taskbar(false)
        .with_active(false)
        .with_always_on_top()
        .with_min_inner_size([1.0, 1.0])
        .with_inner_size([6.0, 132.0]);
    // Some drivers keep the processor busy while they wait for the screen, up to 40 ms for
    // a picture. `raw_input_hook` limits the pictures instead.
    let options = eframe::NativeOptions { viewport, vsync: false, ..Default::default() };
    let create = move |context: &eframe::CreationContext| {
        context.egui_ctx.set_theme(theme);
        Ok(Box::new(Panel::new(&context.egui_ctx, pipe, history)) as Box<dyn eframe::App>)
    };
    eframe::run_native("NetSentry", options, Box::new(create))
}

struct Panel {
    feed: Feed,
    placement: Placement,
    window: Option<HWND>,
    /// When the last picture was begun.
    pictured: Instant,
    tray: Option<Tray>,
    events: mpsc::Receiver<Event>,
    level: Level,
    order: Order,
    /// The programs to show and the message they come from.
    arranged: Option<(Arc<Message>, Arc<[Group]>)>,
    settled: Option<Instant>,
    frozen: bool,
    /// Programs the user has opened or closed; the others follow `is_open`.
    toggled: HashMap<GroupKey, bool>,
    selected: Option<Key>,
    /// What the details show. It stays while they slide away.
    shown: Option<ConnectionInfo>,
    details_height: f32,
    action: Option<Action>,
    /// The history, while it is on the screen, and another folder for trying it
    past: Option<Past>,
    history: Option<PathBuf>,
    alerts: Alerts,
    /// The last message that was searched for new risks
    checked: Option<Arc<Message>>,
    /// The program of the last notification
    alerted: Option<GroupKey>,
    notice: Option<(&'static str, Instant)>,
    /// Where programs were in the last picture, and how far they still have to glide.
    tops: HashMap<GroupKey, f32>,
    glides: HashMap<GroupKey, f32>,
    ranks: Vec<GroupKey>,
    /// Moves the colors, from 0 to 1 and around.
    phase: f32,
    colors: [Color32; 2],
    icons: bool,
}

impl Panel {
    fn new(context: &egui::Context, pipe: String, history: Option<PathBuf>) -> Self {
        let icons = look::set_up(context);
        let repaint = context.clone();
        let feed = Feed::start(pipe.clone(), move || repaint.request_repaint());
        let (sender, events) = mpsc::channel();
        let repaint = context.clone();
        let tray = Tray::start(pipe == PIPE, move |event| {
            let _ = sender.send(event);
            repaint.request_repaint();
        });
        Panel {
            feed,
            placement: Placement::new(),
            window: None,
            pictured: Instant::now(),
            tray,
            events,
            level: Level::Unknown,
            order: Order::default(),
            arranged: None,
            settled: None,
            frozen: false,
            toggled: HashMap::new(),
            selected: None,
            shown: None,
            details_height: 0.0,
            action: None,
            past: None,
            history,
            alerts: Alerts::default(),
            checked: None,
            alerted: None,
            notice: None,
            tops: HashMap::new(),
            glides: HashMap::new(),
            ranks: Vec::new(),
            phase: 0.0,
            colors: look::pair(Level::Unknown),
            icons,
        }
    }

    /// Moves the colors on and lets a new level flow in.
    fn advance_colors(&mut self, context: &egui::Context) {
        let animated = self.placement.animated;
        // Exactly zero would divide by zero.
        let time = if animated { ANIMATION } else { 0.0001 };
        context.all_styles_mut(|style| style.animation_time = time);
        let turn = if is_risky(self.level) { 4.0 } else { 12.0 };
        if animated {
            self.phase = (self.phase + context.input(|i| i.stable_dt).min(0.1) / turn).fract();
        }
        let slowly = if animated { 0.7 } else { 0.0001 };
        for (i, wanted) in look::pair(self.level).into_iter().enumerate() {
            let mut part = 0;
            let [r, g, b, _] = wanted.to_array().map(|value| {
                part += 1;
                context.animate_value_with_time(egui::Id::new(("color", i, part)), value as f32, slowly) as u8
            });
            self.colors[i] = Color32::from_rgb(r, g, b);
        }
    }

    fn strip(&mut self, ui: &mut Ui) {
        let area = ui.max_rect();
        let response = ui.interact(area, ui.id().with("strip"), Sense::click());
        let palette = Palette::of(ui.ctx());
        let painter = ui.painter();
        let growth = self.placement.growth();
        painter.rect_filled(area, 0.0, palette.raised);
        let light = Rect::from_min_size(area.min, vec2(6.0 - 2.0 * growth, area.height()));
        look::flow(painter, light, self.colors, self.phase);
        if growth > 0.0 {
            let color = palette.text.gamma_multiply(growth);
            let middle = area.center() + vec2(2.0, 0.0);
            // Reads from the bottom up.
            let label = painter.layout_no_wrap("Expand".into(), regular(13.0), color);
            let corner = middle + vec2(-label.size().y / 2.0, label.size().x / 2.0);
            let label = egui::epaint::TextShape::new(corner, label, color);
            painter.add(label.with_angle(-std::f32::consts::FRAC_PI_2));
        }
        if response.clicked() {
            self.placement.set_open(true);
        }
    }

    fn header(&mut self, ui: &mut Ui) {
        let palette = Palette::of(ui.ctx());
        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(vec2(12.0, 28.0), Sense::hover());
            if is_risky(self.level) {
                // A ring that spreads and fades away, twice in a turn of the colors.
                let part = (self.phase * 2.0).fract();
                let color = self.colors[0].gamma_multiply(0.6 * (1.0 - part));
                ui.painter().circle_stroke(dot.center(), 5.0 + 6.0 * part, Stroke::new(1.5_f32, color));
            }
            ui.painter().circle_filled(dot.center(), 5.0, self.colors[0]);
            let (title, color) = match self.level {
                Level::Unknown => ("No data", palette.text),
                Level::Calm => ("All calm", palette.text),
                Level::Medium => ("Something suspicious", palette.level(Level::Medium)),
                Level::High => ("Looks like a miner", palette.level(Level::High)),
            };
            ui.label(RichText::new(title).font(strong(17.0)).color(color));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if self.tool(ui, "\u{E76C}", "Hide", false).on_hover_text("Hide").clicked() {
                    self.placement.set_open(false);
                }
                let pinned = self.placement.pinned;
                let (sign, hint) = if pinned {
                    ("\u{E77A}", "Unpin: the panel will hide by itself")
                } else {
                    ("\u{E718}", "Pin: stay when the cursor leaves")
                };
                if self.tool(ui, sign, "Pin", pinned).on_hover_text(hint).clicked() {
                    self.placement.pinned = !pinned;
                }
                let past = self.past.is_some();
                let hint = if past { "Back to the present" } else { "History of the last days" };
                if self.tool(ui, "\u{E81C}", "Past", past).on_hover_text(hint).clicked() {
                    self.past = (!past).then(|| Past::new(ui.ctx(), self.history.clone()));
                }
            });
        });
    }

    fn change(&mut self, context: &egui::Context, path: &str, change: Change) {
        self.notice = None;
        let repaint = context.clone();
        self.action = Some(Action::start(path.into(), change, move || repaint.request_repaint()));
    }

    fn finish_action(&mut self, state: &State) {
        if let Some(action) = &mut self.action {
            match action.outcome() {
                None => {}
                // The service tells about the change a moment later.
                Some(Outcome::Done) => {
                    let known = matches!(state, State::Live(message, _) if feed::is_known(message, &action.path, action.change));
                    if known || action.done_for() > CATCH_UP {
                        self.action = None;
                    }
                }
                Some(outcome) => {
                    self.action = None;
                    if let Outcome::Failed(why) = outcome {
                        self.notice = Some((why, Instant::now()));
                    }
                }
            }
        }
        self.placement.hold(self.action.is_some());
        self.notice.take_if(|(_, since)| since.elapsed() > NOTICE);
    }

    /// A button that changes how a program is treated. One change at a time.
    fn change_button(&mut self, ui: &mut Ui, path: &str, change: Change) {
        let waiting = self.action.as_ref().is_some_and(|a| a.path == path && a.change == change);
        let button = egui::Button::new(if waiting { "Waiting…" } else { change.word() });
        if ui.add_enabled(self.action.is_none(), button).on_hover_text(change.hint()).clicked() {
            self.change(ui.ctx(), path, change);
        }
    }

    /// Blocked and trusted programs may have no connections, so they get lists of their own.
    fn paths(&mut self, ui: &mut Ui, title: &str, paths: &[String], undo: Change) {
        if paths.is_empty() {
            return;
        }
        let palette = Palette::of(ui.ctx());
        ui.add_space(12.0);
        ui.label(RichText::new(text::count(paths.len(), title)).font(regular(12.0)).color(palette.faint));
        for path in paths {
            let (area, response) = ui.allocate_exact_size(vec2(ui.available_width(), PROGRAM_HEIGHT), Sense::hover());
            if !ui.is_rect_visible(area) {
                continue;
            }
            response.on_hover_text(path);
            let side = Rect::from_min_max(pos2(area.right() - 110.0, area.top()), area.max - vec2(8.0, 0.0));
            let builder = UiBuilder::new().id_salt((title, path)).max_rect(side).layout(Layout::right_to_left(Align::Center));
            let button = ui.scope_builder(builder, |ui| self.change_button(ui, path, undo)).response.rect;
            let (folder, name) = path.rsplit_once('\\').unwrap_or(("", path));
            let (left, right) = (area.left() + 24.0, button.left() - 8.0);
            cut_text(ui, pos2(left, area.top() + 15.0), name.into(), strong(14.0), palette.text, right);
            cut_text(ui, pos2(left, area.top() + 32.0), folder.into(), regular(12.0), palette.faint, right);
        }
    }

    /// Tells the user about new risks, once for each message of the service.
    fn alert(&mut self, state: &State) {
        let State::Live(message, _) = state else { return };
        if self.checked.as_ref().is_some_and(|checked| Arc::ptr_eq(checked, message)) {
            return;
        }
        self.checked = Some(message.clone());
        if let Some(alert) = self.alerts.check(message, Instant::now()) {
            if let Some(tray) = &self.tray {
                tray.notify(alert.level, alert.title, alert.text);
            }
            self.alerted = Some(alert.program);
        }
    }

    /// Shows the program that the last notification was about.
    fn open_alerted(&mut self, state: &State) {
        self.placement.set_open(true);
        self.past = None;
        let (Some(program), State::Live(message, _)) = (&self.alerted, state) else { return };
        let risky = message.connections.iter().filter(|c| c.program == program.0 && c.path == program.1);
        if let Some(worst) = risky.max_by_key(|c| feed::risk(c) as u8) {
            self.selected = Some(feed::key(worst));
            self.toggled.insert(program.clone(), true);
        }
    }

    /// A button with an icon, or with a word where Windows has no icons.
    fn tool(&self, ui: &mut Ui, sign: &str, word: &str, on: bool) -> egui::Response {
        let text = if self.icons { RichText::new(sign).font(icon(14.0)) } else { RichText::new(word) };
        ui.scope(|ui| {
            ui.visuals_mut().widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
            ui.spacing_mut().button_padding.x = 6.0;
            ui.add(egui::Button::new(text).selected(on).min_size(vec2(30.0, 28.0)))
        })
        .inner
    }

    fn summary(&self, ui: &mut Ui, message: &Message, groups: &[Group]) {
        let palette = Palette::of(ui.ctx());
        let sent = message.programs.iter().map(|p| p.sent_per_second).sum();
        let received = message.programs.iter().map(|p| p.received_per_second).sum();
        ui.columns(2, |columns| {
            for (ui, (name, value)) in columns.iter_mut().zip([("Download", received), ("Upload", sent)]) {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new(name).font(regular(12.0)).color(palette.faint));
                ui.label(RichText::new(text::speed(value)).font(strong(18.0)));
            }
        });
        if message.traffic_error.is_some() {
            ui.label(RichText::new("The service cannot measure traffic").color(palette.level(Level::Medium)));
        }
        ui.add_space(4.0);
        let connections = groups.iter().map(|g| g.rows.len()).sum();
        let programs = text::count(groups.len(), "program");
        let connections = text::count(connections, "connection");
        ui.label(RichText::new(format!("{programs}, {connections}")).font(regular(12.0)).color(palette.faint));
    }

    fn list(&mut self, ui: &mut Ui, message: &Message, groups: &[Group]) {
        ui.spacing_mut().item_spacing.y = 2.0;
        let reordered = !groups.iter().map(|g| &g.key).eq(&self.ranks);
        if reordered {
            self.ranks = groups.iter().map(|g| g.key.clone()).collect();
        }
        let fade = if self.placement.animated { (-14.0 * ui.input(|i| i.stable_dt).min(0.05)).exp() } else { 0.0 };
        let old_tops = std::mem::take(&mut self.tops);
        let mut old_glides = std::mem::take(&mut self.glides);
        let scroll = egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            let start = ui.cursor().top();
            for group in groups {
                let top = ui.cursor().top() - start;
                let mut glide = old_glides.remove(&group.key).unwrap_or(0.0) * fade;
                if let Some(old) = old_tops.get(&group.key).filter(|_| reordered) {
                    glide += old - top;
                }
                self.tops.insert(group.key.clone(), top);
                if glide.abs() > 0.5 {
                    self.glides.insert(group.key.clone(), glide);
                    ui.ctx().request_repaint();
                } else {
                    glide = 0.0;
                }
                let place = ui.available_rect_before_wrap().translate(vec2(0.0, glide));
                let mut shifted = ui.new_child(UiBuilder::new().id_salt(&group.key).max_rect(place));
                self.program(&mut shifted, message, group);
                ui.allocate_space(shifted.min_rect().size());
            }
            self.paths(ui, "blocked program", message.blocked.as_deref().unwrap_or_default(), Change::Unblock);
            self.paths(ui, "trusted program", message.trusted.as_deref().unwrap_or_default(), Change::Untrust);
            ui.add_space(8.0);
        });
        self.frozen = ui.rect_contains_pointer(scroll.inner_rect);
    }

    fn program(&mut self, ui: &mut Ui, message: &Message, group: &Group) {
        let single = group.rows.len() == 1;
        let open = !single && self.toggled.get(&group.key).copied().unwrap_or(is_open(group));
        let id = egui::Id::new(("program", &group.key));
        let mark = match &group.key.1 {
            Some(path) if feed::is_blocked(message, path) => Some("blocked"),
            Some(path) if feed::is_trusted(message, path) => Some("trusted"),
            _ => None,
        };
        let part = ui.ctx().animate_bool_responsive(id, open);
        let chosen = single && self.selected.as_ref() == Some(&feed::key(&group.rows[0]));
        if program_row(ui, id.with("row"), group, mark, part, chosen).clicked() {
            if single {
                self.selected = (!chosen).then(|| feed::key(&group.rows[0]));
            } else {
                self.toggled.insert(group.key.clone(), !open);
            }
        }
        if part == 0.0 || single {
            return;
        }
        // The rows come out from under the program.
        let spacing = ui.spacing().item_spacing.y;
        let whole = group.rows.len() as f32 * (CONNECTION_HEIGHT + spacing) + 4.0;
        let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), whole * part - spacing), Sense::hover());
        let rows = Rect::from_min_size(pos2(area.left(), area.bottom() + spacing - whole), vec2(area.width(), whole));
        let mut inside = ui.new_child(UiBuilder::new().max_rect(rows));
        inside.shrink_clip_rect(area);
        inside.multiply_opacity(part);
        for connection in &group.rows {
            let key = feed::key(connection);
            let chosen = self.selected.as_ref() == Some(&key);
            if connection_row(&mut inside, egui::Id::new(&key), connection, chosen).clicked() {
                self.selected = (!chosen).then_some(key);
            }
        }
    }

    /// The details slide in from below and out again.
    fn details_panel(&mut self, ui: &mut Ui, message: &Message, selected: Option<&ConnectionInfo>) {
        if selected.is_some() {
            self.shown = selected.cloned();
        }
        let part = ui.ctx().animate_bool_responsive(egui::Id::new("details shown"), selected.is_some());
        if part == 0.0 {
            self.shown = None;
        }
        let Some(connection) = self.shown.clone() else { return };
        let palette = Palette::of(ui.ctx());
        let height = (self.details_height * part).max(1.0);
        let panel = egui::TopBottomPanel::bottom("details").exact_height(height).show_separator_line(false);
        panel.frame(egui::Frame::new().fill(palette.raised)).show_inside(ui, |ui| {
            let area = ui.max_rect();
            ui.painter().hline(area.x_range(), area.top() + 0.5, Stroke::new(1.0_f32, palette.line));
            let whole = Rect::from_min_size(area.min + vec2(14.0, 0.0), vec2(area.width() - 28.0, 2000.0));
            let mut inside = ui.new_child(UiBuilder::new().max_rect(whole));
            inside.shrink_clip_rect(area);
            self.details(&mut inside, message, &connection);
            let height = inside.min_rect().height();
            if (height - self.details_height).abs() > 0.5 {
                self.details_height = height;
                ui.ctx().request_repaint();
            }
        });
    }

    fn details(&mut self, ui: &mut Ui, message: &Message, c: &ConnectionInfo) {
        let palette = Palette::of(ui.ctx());
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.tool(ui, "\u{E711}", "Close", false).on_hover_text("Close").clicked() {
                    self.selected = None;
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add(egui::Label::new(RichText::new(&c.program).font(strong(15.0))).truncate());
                });
            });
        });
        let trusted = c.path.as_deref().is_some_and(|path| feed::is_trusted(message, path));
        if let Some(reason) = &c.reason {
            if trusted {
                ui.label(RichText::new(format!("{}, but you trust this program", text::reason(reason))).color(palette.faint));
            } else {
                ui.label(RichText::new(text::reason(reason)).color(palette.level(feed::risk(c))));
            }
        }
        let direction = if c.direction == "in" { "incoming" } else { "outgoing" };
        egui::Grid::new("details").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
            for (name, value) in [
                ("Address", address(c)),
                ("Country", place(&c.remote_ip)),
                ("Direction", format!("{direction}, {}", c.protocol)),
                ("State", text::state(&c.state).to_string()),
                ("Local port", c.local.rsplit(':').next().unwrap_or_default().to_string()),
                ("PID", c.pid.to_string()),
                ("File", c.path.clone().unwrap_or("unknown".into())),
            ] {
                ui.label(RichText::new(name).color(palette.faint));
                ui.add(egui::Label::new(value).wrap());
                ui.end_row();
            }
        });
        ui.add_space(4.0);
        // Why there is no button to block the program
        let mut missing = None;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Copy address").clicked() {
                ui.ctx().copy_text(c.remote_ip.clone());
            }
            match &c.path {
                _ if message.blocked.is_none() => missing = Some("Update the service to block programs"),
                None => missing = Some("It cannot be blocked: Windows does not tell its file"),
                Some(path) if is_vital(path) => missing = Some("It cannot be blocked: Windows needs it"),
                Some(path) if feed::is_blocked(message, path) => self.change_button(ui, path, Change::Unblock),
                Some(path) => self.change_button(ui, path, Change::Block),
            }
            if let (Some(path), Some(_)) = (&c.path, &message.trusted) {
                if trusted {
                    self.change_button(ui, path, Change::Untrust);
                } else if c.reason.is_some() {
                    self.change_button(ui, path, Change::Trust);
                }
            }
        });
        if let Some(why) = missing {
            ui.label(RichText::new(why).font(regular(12.0)).color(palette.faint));
        }
        ui.add_space(12.0);
    }

    fn content(&mut self, ui: &mut Ui, state: &State) {
        let palette = Palette::of(ui.ctx());
        let frame = egui::Frame::new().inner_margin(egui::Margin { left: 14, right: 10, top: 10, bottom: 0 });
        if self.past.is_some() {
            egui::CentralPanel::default().frame(frame).show_inside(ui, |ui| {
                self.header(ui);
                ui.add_space(6.0);
                // The button in the header may have closed it just now.
                if let Some(past) = &mut self.past {
                    let message = if let State::Live(message, _) = state { Some(message.as_ref()) } else { None };
                    past.show(ui, message);
                }
            });
            return;
        }
        let State::Live(message, _) = state else {
            let State::Problem(problem) = state else { return };
            egui::CentralPanel::default().frame(frame).show_inside(ui, |ui| {
                self.header(ui);
                ui.add_space(12.0);
                ui.label(RichText::new(*problem).size(15.0));
                ui.label(RichText::new("The panel connects by itself once the service runs.").color(palette.faint));
            });
            return;
        };
        let settle = !self.frozen && self.settled.is_none_or(|t| t.elapsed() >= SETTLE);
        if settle {
            self.settled = Some(Instant::now());
        }
        // Pictures are far more frequent than news.
        if settle || !self.arranged.as_ref().is_some_and(|(of, _)| Arc::ptr_eq(of, message)) {
            let groups = feed::arrange(message, &mut self.order, settle);
            self.arranged = Some((message.clone(), groups.into()));
        }
        let Some((_, groups)) = self.arranged.clone() else { return };
        let mut rows = groups.iter().flat_map(|g| &g.rows);
        self.details_panel(ui, message, rows.find(|c| self.selected.as_ref() == Some(&feed::key(c))));
        egui::CentralPanel::default().frame(frame).show_inside(ui, |ui| {
            self.header(ui);
            ui.add_space(6.0);
            self.summary(ui, message, &groups);
            ui.add_space(4.0);
            if let Some((notice, _)) = self.notice {
                ui.add(egui::Label::new(RichText::new(notice).color(palette.level(Level::High))).wrap());
                ui.add_space(4.0);
            }
            self.list(ui, message, &groups);
        });
    }
}

impl eframe::App for Panel {
    /// Runs before each picture: waits if the last one was just now, and moves the window,
    /// so that it has the size of the picture.
    fn raw_input_hook(&mut self, context: &egui::Context, input: &mut egui::RawInput) {
        std::thread::sleep(QUICK_FRAME.saturating_sub(self.pictured.elapsed()));
        self.pictured = Instant::now();
        let Some(window) = self.window else { return };
        let scale = context.pixels_per_point();
        if let Some((width, height)) = self.placement.update(window, scale) {
            input.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(width as f32, height as f32) / scale));
        }
    }

    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    fn update(&mut self, context: &egui::Context, frame: &mut eframe::Frame) {
        let state = self.feed.get();
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Toggle => self.placement.set_open(!self.placement.open),
                Event::Open => self.placement.set_open(true),
                Event::OpenAlert => self.open_alerted(&state),
                Event::Quit => context.send_viewport_cmd(egui::ViewportCommand::Close),
            }
        }
        self.finish_action(&state);
        self.alert(&state);
        let level = feed::level(&state);
        if level != self.level {
            self.level = level;
            if let Some(tray) = &self.tray {
                tray.set_level(level);
            }
        }
        if let Ok(handle) = frame.window_handle()
            && let RawWindowHandle::Win32(handle) = handle.as_raw()
        {
            self.window = Some(HWND(handle.hwnd.get() as _));
        }
        self.advance_colors(context);
        if self.placement.shows_strip() {
            egui::CentralPanel::default().frame(egui::Frame::new()).show(context, |ui| self.strip(ui));
        } else {
            let frame = egui::Frame::new().fill(Palette::of(context).background);
            egui::CentralPanel::default().frame(frame).show(context, |ui| {
                // Full width even while the window is still sliding out, so that nothing jumps.
                let area = Rect::from_min_size(pos2(0.0, 0.0), vec2(PANEL_WIDTH, ui.max_rect().height()));
                let palette = Palette::of(context);
                let header = Rect::from_min_size(area.min, vec2(PANEL_WIDTH, 170.0));
                look::glow(ui.painter(), header, palette.background, self.colors, self.phase);
                let mut content = ui.new_child(UiBuilder::new().max_rect(area));
                content.multiply_opacity(self.placement.progress());
                self.content(&mut content, &state);
                let edge = ui.max_rect().left() + 0.5;
                ui.painter().vline(edge, ui.max_rect().y_range(), Stroke::new(1.0_f32, palette.line));
            });
        }
        // New data and clicks repaint by themselves. The rest is for sliding and hiding.
        if self.placement.is_moving() || self.window.is_none() {
            context.request_repaint();
            return;
        }
        let resting = self.placement.shows_strip() && !self.placement.hovered;
        context.request_repaint_after(if resting && (self.placement.away || !is_risky(self.level)) {
            Duration::from_secs(2)
        } else if resting || !self.placement.animated || !is_risky(self.level) {
            CALM_FRAME
        } else {
            RISK_FRAME
        });
    }

    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) {
        if let Some(tray) = &self.tray {
            tray.remove();
        }
    }
}

fn address(c: &ConnectionInfo) -> String {
    if c.remote_ip.contains(':') {
        format!("[{}]:{}", c.remote_ip, c.remote_port)
    } else {
        format!("{}:{}", c.remote_ip, c.remote_port)
    }
}

fn is_risky(level: Level) -> bool {
    matches!(level, Level::Medium | Level::High)
}

/// Whether to show the connections of a program that the user has not touched.
fn is_open(group: &Group) -> bool {
    is_risky(group.level)
}

/// Space for a row with its background, or nothing if it is scrolled out of sight.
/// The `id` belongs to what the row shows, so that hovering does not jump to another.
fn row(ui: &mut Ui, id: egui::Id, height: f32, level: Level, chosen: bool) -> (egui::Response, Option<Rect>) {
    let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let response = ui.interact(area, id, Sense::click());
    if !ui.is_rect_visible(area) {
        return (response, None);
    }
    let palette = Palette::of(ui.ctx());
    let marked = ui.ctx().animate_bool_responsive(id.with("marked"), response.hovered() || chosen);
    if is_risky(level) {
        let strength = egui::lerp(look::TINT..=look::TINT_MARKED, marked);
        look::fading_row(ui, area, light_color(level), strength);
    } else if marked > 0.0 {
        ui.painter().rect_filled(area, 5.0, palette.hover.gamma_multiply(marked));
    }
    if chosen {
        let line = Stroke::new(1.0_f32, palette.faint.gamma_multiply(marked));
        ui.painter().rect_stroke(area, 5.0, line, egui::StrokeKind::Inside);
    }
    (response, Some(area))
}

/// Text on one line that ends with an ellipsis when it does not fit.
fn cut_text(ui: &Ui, at: egui::Pos2, text: String, font: egui::FontId, color: Color32, right: f32) {
    let mut job = egui::text::LayoutJob::simple_singleline(text, font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width((right - at.x).max(0.0));
    let line = ui.painter().layout_job(job);
    ui.painter().galley(at - vec2(0.0, line.size().y / 2.0), line, color);
}

/// An address and its country, which gives way first when there is little room.
fn address_text(ui: &Ui, at: egui::Pos2, address: String, country: Option<&str>, right: f32) {
    let palette = Palette::of(ui.ctx());
    let width = ui.painter().layout_no_wrap(address.clone(), regular(13.0), palette.text).size().x;
    cut_text(ui, at, address, regular(13.0), palette.text, right);
    let left = at.x + width + 8.0;
    if let Some(country) = country
        && right - left > 24.0
    {
        cut_text(ui, pos2(left, at.y), country.to_string(), regular(12.0), palette.faint, right);
    }
}

/// Where an address is, for the details.
fn place(ip: &str) -> String {
    match text::country(ip) {
        Some(name) => name.into(),
        None if ip.parse().is_ok_and(country::is_local) => "none, it is in the local network".into(),
        None => "unknown".into(),
    }
}

/// Points to the right, and down when `open` has gone from 0 to 1.
fn arrow_tip(ui: &Ui, at: egui::Pos2, open: f32) {
    let turn = egui::emath::Rot2::from_angle(open * std::f32::consts::FRAC_PI_2);
    let tip = [vec2(-1.75, -3.5), vec2(1.75, 0.0), vec2(-1.75, 3.5)].map(|v| at + turn * v);
    ui.painter().line(tip.to_vec(), Stroke::new(1.2_f32, Palette::of(ui.ctx()).faint));
}

/// `open` goes from 0 to 1 while the program opens.
fn program_row(ui: &mut Ui, id: egui::Id, group: &Group, mark: Option<&str>, open: f32, chosen: bool) -> egui::Response {
    let (response, area) = row(ui, id, PROGRAM_HEIGHT, group.level, chosen);
    let Some(area) = area else { return response };
    let palette = Palette::of(ui.ctx());
    let painter = ui.painter();
    let (first, second) = (area.top() + 15.0, area.top() + 32.0);
    let (left, right) = (area.left() + 24.0, area.right() - 8.0);
    if group.rows.len() > 1 {
        arrow_tip(ui, pos2(area.left() + 12.0, first + 1.0), open);
    }
    let speed_color = if group.speed > 0 { palette.text } else { palette.faint };
    let at = pos2(right, first);
    let speed = painter.text(at, Align2::RIGHT_CENTER, text::speed(group.speed), regular(13.0), speed_color);
    cut_text(ui, pos2(left, first), group.key.0.clone(), strong(14.0), palette.text, speed.left() - 8.0);

    let mut end = right;
    if let Some(mark) = mark {
        end = painter.text(pos2(right, second), Align2::RIGHT_CENTER, mark, strong(12.0), palette.faint).left() - 8.0;
    } else if is_risky(group.level) {
        let word = if group.level == Level::High { "high risk" } else { "medium risk" };
        let color = palette.level(group.level);
        end = painter.text(pos2(right, second), Align2::RIGHT_CENTER, word, strong(12.0), color).left() - 8.0;
    }
    let mut about = match group.rows.as_slice() {
        [only] => {
            let country = text::country(&only.remote_ip).map_or(String::new(), |name| format!(", {name}"));
            format!("{} {}{country}", arrow(only), address(only))
        }
        rows => text::count(rows.len(), "connection"),
    };
    if let Some(folder) = &group.folder {
        about = format!("{about}, folder {folder}");
    }
    cut_text(ui, pos2(left, second), about, regular(12.0), palette.faint, end);
    response
}

fn connection_row(ui: &mut Ui, id: egui::Id, c: &ConnectionInfo, chosen: bool) -> egui::Response {
    let (response, area) = row(ui, id, CONNECTION_HEIGHT, feed::risk(c), chosen);
    let Some(area) = area else { return response };
    let palette = Palette::of(ui.ctx());
    let middle = area.center().y;
    let total = c.sent_per_second + c.received_per_second;
    let mut end = area.right() - 8.0;
    // Most connections are silent, and a column of zeros says nothing.
    if total > 0 {
        let at = pos2(end, middle);
        end = ui.painter().text(at, Align2::RIGHT_CENTER, text::speed(total), regular(12.0), palette.text).left() - 8.0;
    }
    let line = format!("{} {}", arrow(c), address(c));
    address_text(ui, pos2(area.left() + 24.0, middle), line, text::country(&c.remote_ip), end);
    response
}

/// Who opened the connection: ← came to us, → went out.
fn arrow(c: &ConnectionInfo) -> &'static str {
    if c.direction == "in" { "←" } else { "→" }
}
