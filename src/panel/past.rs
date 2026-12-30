//! The history: which programs talked to whom during the last days.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, RichText, Ui, pos2};
use netsentry::history::{self, Contact, DAYS, Program, Totals};
use netsentry::message::Message;

use crate::feed::{self, GroupKey, Level};
use crate::look::{Palette, regular, strong};
use crate::{CONNECTION_HEIGHT, PROGRAM_HEIGHT, cut_text, row, text};

/// The service writes every five minutes, so looking more often shows nothing new.
const RELOAD: Duration = Duration::from_secs(60);
/// More addresses than this are for the command.
const MOST: usize = 50;

enum Answer {
    Off,
    Failed,
    Programs(Vec<Program>),
}

pub struct Past {
    folder: Option<PathBuf>,
    days: u64,
    answer: Option<Answer>,
    loading: Option<mpsc::Receiver<Answer>>,
    asked: Instant,
    open: HashSet<GroupKey>,
}

impl Past {
    /// `folder` is for trying it with made-up data.
    pub fn new(context: &egui::Context, folder: Option<PathBuf>) -> Past {
        let folder = folder.or_else(history::folder);
        let mut past = Past { folder, days: 1, answer: None, loading: None, asked: Instant::now(), open: HashSet::new() };
        past.load(context);
        past
    }

    /// Reads in the background: a week can be many megabytes.
    fn load(&mut self, context: &egui::Context) {
        let (sender, receiver) = mpsc::channel();
        let (folder, days, repaint) = (self.folder.clone(), self.days, context.clone());
        std::thread::spawn(move || {
            let answer = match folder {
                Some(folder) if folder.join(history::OFF).exists() => Answer::Off,
                Some(folder) => history::load(&folder, days).map_or(Answer::Failed, Answer::Programs),
                None => Answer::Failed,
            };
            let _ = sender.send(answer);
            repaint.request_repaint();
        });
        self.loading = Some(receiver);
        self.asked = Instant::now();
    }

    pub fn show(&mut self, ui: &mut Ui, message: Option<&Message>) {
        if let Some(Ok(answer)) = self.loading.as_ref().map(mpsc::Receiver::try_recv) {
            self.answer = Some(answer);
            self.loading = None;
        }
        if self.loading.is_none() && self.asked.elapsed() > RELOAD {
            self.load(ui.ctx());
        }
        let palette = Palette::of(ui.ctx());
        let mut days = self.days;
        ui.horizontal(|ui| {
            ui.label(RichText::new("History").font(strong(15.0)));
            ui.add_space(6.0);
            ui.selectable_value(&mut days, 1, "24 hours");
            ui.selectable_value(&mut days, DAYS, format!("{DAYS} days"));
        });
        if days != self.days {
            self.days = days;
            self.answer = None;
            self.load(ui.ctx());
        }
        ui.add_space(4.0);
        let note = |ui: &mut Ui, words: &str| {
            ui.add(egui::Label::new(RichText::new(words).color(palette.faint)).wrap());
        };
        let programs = match &self.answer {
            None => return note(ui, "Reading…"),
            Some(Answer::Off) => return note(ui, "The history is off. \"netsentry history on\" starts it."),
            Some(Answer::Failed) => return note(ui, "The history cannot be read"),
            Some(Answer::Programs(list)) if list.is_empty() => {
                return note(ui, "Nothing is recorded yet. The service writes every five minutes.");
            }
            Some(Answer::Programs(list)) => list,
        };
        let addresses = programs.iter().map(|p| p.contacts.len()).sum();
        let about = format!("{}, {}", text::count(programs.len(), "program"), text::addresses(addresses));
        ui.label(RichText::new(about).font(regular(12.0)).color(palette.faint));
        ui.add_space(4.0);
        ui.spacing_mut().item_spacing.y = 2.0;
        let mut clicked = None;
        egui::ScrollArea::vertical().id_salt(("history", self.days)).auto_shrink(false).show(ui, |ui| {
            for program in programs {
                let key: GroupKey = (program.name.clone(), program.path.clone());
                let trusted = message.is_some_and(|m| program.path.as_deref().is_some_and(|p| feed::is_trusted(m, p)));
                let open = self.open.contains(&key);
                if program_row(ui, program, trusted, open).clicked() {
                    clicked = Some(key);
                }
                if open {
                    for contact in program.contacts.iter().take(MOST) {
                        contact_row(ui, program, contact, trusted);
                    }
                    if let Some(more) = program.contacts.len().checked_sub(MOST + 1) {
                        let words = format!("{} more: netsentry history --program {}", more + 1, program.name);
                        ui.label(RichText::new(words).font(regular(12.0)).color(palette.faint));
                    }
                    ui.add_space(4.0);
                }
            }
            ui.add_space(8.0);
        });
        if let Some(key) = clicked
            && !self.open.remove(&key)
        {
            self.open.insert(key);
        }
    }
}

fn level(totals: &Totals, trusted: bool) -> Level {
    match totals.risk.as_deref() {
        _ if trusted => Level::Calm,
        Some("high") => Level::High,
        Some(_) => Level::Medium,
        None => Level::Calm,
    }
}

fn program_row(ui: &mut Ui, program: &Program, trusted: bool, open: bool) -> egui::Response {
    let level = level(&program.totals, trusted);
    let id = egui::Id::new(("history", &program.name, &program.path));
    let (response, area) = row(ui, id, PROGRAM_HEIGHT, level, false);
    let Some(area) = area else { return response };
    let palette = Palette::of(ui.ctx());
    let (first, second) = (area.top() + 15.0, area.top() + 32.0);
    let (left, right) = (area.left() + 24.0, area.right() - 8.0);
    let part = ui.ctx().animate_bool_responsive(id.with("open"), open);
    crate::arrow_tip(ui, pos2(area.left() + 12.0, first + 1.0), part);
    let painter = ui.painter();
    let size = text::size(program.totals.bytes());
    let end = painter.text(pos2(right, first), Align2::RIGHT_CENTER, size, regular(13.0), palette.text).left() - 8.0;
    cut_text(ui, pos2(left, first), program.name.clone(), strong(14.0), palette.text, end);
    let mark = match level {
        Level::High => Some(("high risk", palette.level(level))),
        Level::Medium => Some(("medium risk", palette.level(level))),
        _ if trusted => Some(("trusted", palette.faint)),
        _ => None,
    };
    let end = mark.map_or(right, |(word, color)| {
        ui.painter().text(pos2(right, second), Align2::RIGHT_CENTER, word, strong(12.0), color).left() - 8.0
    });
    let about = format!("{}, last {}", text::addresses(program.contacts.len()), history::when(program.totals.last));
    cut_text(ui, pos2(left, second), about, regular(12.0), palette.faint, end);
    match &program.path {
        Some(path) => response.on_hover_text(path),
        None => response,
    }
}

fn contact_row(ui: &mut Ui, program: &Program, contact: &Contact, trusted: bool) {
    let totals = &contact.totals;
    let id = egui::Id::new((&program.name, &program.path, &contact.protocol, &contact.direction, &contact.remote_ip, contact.port));
    let (response, area) = row(ui, id, CONNECTION_HEIGHT, level(totals, trusted), false);
    let Some(area) = area else { return };
    let palette = Palette::of(ui.ctx());
    let middle = area.center().y;
    let size = text::size(totals.bytes());
    let at = pos2(area.right() - 8.0, middle);
    let end = ui.painter().text(at, Align2::RIGHT_CENTER, size, regular(12.0), palette.text).left() - 8.0;
    let ip = if contact.remote_ip.contains(':') { format!("[{}]", contact.remote_ip) } else { contact.remote_ip.clone() };
    let line = if contact.direction == "in" { format!("← {ip}, our port {}", contact.port) } else { format!("→ {ip}:{}", contact.port) };
    crate::address_text(ui, pos2(area.left() + 24.0, middle), line, text::country(&contact.remote_ip), end);
    let mut about = format!(
        "{}, from {} to {}\nSent {}, received {}",
        contact.protocol,
        history::when(totals.first),
        history::when(totals.last),
        text::size(totals.sent),
        text::size(totals.received)
    );
    if let Some(reason) = &totals.reason {
        about = format!("{}\n{about}", text::reason(reason));
    }
    response.on_hover_text(about);
}
