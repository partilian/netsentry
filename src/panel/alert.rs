//! Decides when to tell the user about a suspicious program.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use netsentry::message::Message;

use crate::feed::{self, GroupKey, Level};
use crate::text;

/// A program that has been calm for this long is news again.
const FORGET: Duration = Duration::from_secs(60 * 60);

pub struct Alert {
    pub level: Level,
    /// The worst of the programs that it is about
    pub program: GroupKey,
    pub title: String,
    pub text: String,
}

/// Remembers what the user has been told already.
#[derive(Default)]
pub struct Alerts {
    told: HashMap<GroupKey, (Level, Instant)>,
}

impl Alerts {
    /// Tells once about each program, and again if it gets worse.
    pub fn check(&mut self, message: &Message, now: Instant) -> Option<Alert> {
        self.told.retain(|_, (_, seen)| now.duration_since(*seen) < FORGET);
        let mut worst: HashMap<GroupKey, (Level, String)> = HashMap::new();
        for c in &message.connections {
            let level = feed::risk(c);
            let blocked = c.path.as_deref().is_some_and(|path| feed::is_blocked(message, path));
            if level == Level::Calm || blocked {
                continue;
            }
            let reason = c.reason.as_deref().map(text::reason).unwrap_or_default();
            let entry = worst.entry((c.program.clone(), c.path.clone())).or_insert((level, reason.clone()));
            if level as u8 > entry.0 as u8 {
                *entry = (level, reason);
            }
        }
        let mut news = Vec::new();
        for (program, (level, reason)) in worst {
            let told = self.told.get(&program).map(|(told, _)| *told);
            if told.is_none_or(|told| level as u8 > told as u8) {
                news.push((level, program.clone(), reason));
            }
            let highest = told.filter(|told| *told as u8 > level as u8).unwrap_or(level);
            self.told.insert(program, (highest, now));
        }
        news.sort_by(|a, b| (b.0 as u8).cmp(&(a.0 as u8)).then_with(|| a.1.cmp(&b.1)));
        let others = news.len().checked_sub(1)?;
        let (level, program, reason) = news.swap_remove(0);
        let what = if level == Level::High { "Looks like a miner" } else { "Something suspicious" };
        let mut text = format!("{reason}.");
        if others > 0 {
            text += &format!(" And {}.", text::count(others, "more program"));
        }
        Some(Alert { level, title: format!("{what}: {}", program.0), program, text })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsentry::message::{ConnectionInfo, VERSION};

    fn message(list: &[(&str, Option<&str>)]) -> Message {
        let connections = (list.iter())
            .map(|(program, risk)| ConnectionInfo {
                protocol: "TCP".into(),
                direction: "out".into(),
                local: "10.0.0.5:5000".into(),
                remote_ip: "192.0.2.1".into(),
                remote_port: 3333,
                state: "established".into(),
                pid: 8,
                program: program.to_string(),
                path: Some(format!(r"C:\{program}")),
                sent_per_second: 0,
                received_per_second: 0,
                risk: risk.map(Into::into),
                reason: risk.map(|r| format!("reason for {r}")),
            })
            .collect();
        Message {
            version: VERSION,
            time_ms: 0,
            traffic_error: None,
            connections,
            programs: vec![],
            ports: vec![],
            blocked: None,
            trusted: None,
        }
    }

    #[test]
    fn tells_once_and_again_when_it_gets_worse() {
        let (mut alerts, now) = (Alerts::default(), Instant::now());
        assert!(alerts.check(&message(&[("a.exe", None)]), now).is_none());
        let medium = message(&[("a.exe", None), ("a.exe", Some("medium"))]);
        let alert = alerts.check(&medium, now).unwrap();
        assert_eq!((alert.title.as_str(), alert.text.as_str()), ("Something suspicious: a.exe", "Reason for medium."));
        assert!(alerts.check(&medium, now).is_none());
        let high = message(&[("a.exe", Some("medium")), ("a.exe", Some("high"))]);
        assert_eq!(alerts.check(&high, now).unwrap().title, "Looks like a miner: a.exe");
        assert!(alerts.check(&medium, now).is_none());
        assert!(alerts.check(&high, now).is_none());
    }

    #[test]
    fn a_program_is_news_again_after_a_calm_hour() {
        let (mut alerts, now) = (Alerts::default(), Instant::now());
        let risky = message(&[("a.exe", Some("high"))]);
        assert!(alerts.check(&risky, now).is_some());
        assert!(alerts.check(&risky, now + FORGET / 2).is_none());
        assert!(alerts.check(&risky, now + FORGET).is_none());
        assert!(alerts.check(&risky, now + FORGET * 2).is_some());
    }

    #[test]
    fn several_programs_share_one_notification() {
        let mut alerts = Alerts::default();
        let list = [("b.exe", Some("medium")), ("a.exe", Some("medium")), ("z.exe", Some("high"))];
        let alert = alerts.check(&message(&list), Instant::now()).unwrap();
        assert_eq!((alert.level, alert.program.0.as_str()), (Level::High, "z.exe"));
        assert_eq!(alert.text, "Reason for high. And 2 more programs.");
    }

    #[test]
    fn blocked_programs_are_no_news() {
        let mut message = message(&[("a.exe", Some("high"))]);
        message.blocked = Some(vec![r"c:\A.EXE".into()]);
        assert!(Alerts::default().check(&message, Instant::now()).is_none());
    }
}
