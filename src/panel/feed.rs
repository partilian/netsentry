//! Keeps the latest state of the service at hand.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::hash::Hash;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use netsentry::blocking::same_path;
use netsentry::message::{ConnectionInfo, Message, VERSION, connect};

use crate::action::Change;

const RECONNECT: Duration = Duration::from_secs(2);
/// The service reports every second, so a longer silence means trouble.
const SILENCE: Duration = Duration::from_secs(6);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// No data
    Unknown,
    Calm,
    Medium,
    High,
}

#[derive(Clone)]
pub enum State {
    Problem(&'static str),
    Live(Arc<Message>, Instant),
}

#[derive(Clone)]
pub struct Feed(Arc<Mutex<State>>);

impl Feed {
    /// Reads in the background and calls `changed` after every update.
    pub fn start(pipe: String, changed: impl Fn() + Send + 'static) -> Feed {
        let feed = Feed(Arc::new(Mutex::new(State::Problem("Connecting to the service…"))));
        let writer = feed.clone();
        std::thread::spawn(move || {
            loop {
                writer.set(State::Problem(read(&pipe, |message| {
                    writer.set(State::Live(Arc::new(message), Instant::now()));
                    changed();
                })));
                changed();
                std::thread::sleep(RECONNECT);
            }
        });
        feed
    }

    fn set(&self, state: State) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = state;
    }

    pub fn get(&self) -> State {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match state {
            State::Live(_, time) if time.elapsed() > SILENCE => State::Problem("The service does not respond"),
            other => other,
        }
    }
}

/// Reads until something goes wrong and says what.
fn read(pipe: &str, mut on_message: impl FnMut(Message)) -> &'static str {
    let file = match connect(pipe) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return "The NetSentry service is not running",
        Err(_) => return "Cannot connect to the service",
    };
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else { break };
        match serde_json::from_str::<Message>(&line) {
            Ok(mut message) if message.version == VERSION => {
                respect_trust(&mut message);
                on_message(message);
            }
            _ => return "The panel and the service have different versions: update the service",
        }
    }
    "The NetSentry service has stopped"
}

pub fn level(state: &State) -> Level {
    let State::Live(message, _) = state else { return Level::Unknown };
    message.connections.iter().map(risk).max_by_key(|l| *l as u8).unwrap_or(Level::Calm)
}

pub fn risk(connection: &ConnectionInfo) -> Level {
    match connection.risk.as_deref() {
        Some("high") => Level::High,
        Some(_) => Level::Medium,
        None => Level::Calm,
    }
}

pub fn is_blocked(message: &Message, path: &str) -> bool {
    message.blocked.iter().flatten().any(|p| same_path(p, path))
}

pub fn is_trusted(message: &Message, path: &str) -> bool {
    message.trusted.iter().flatten().any(|p| same_path(p, path))
}

/// Whether the service has noticed a change.
pub fn is_known(message: &Message, path: &str, change: Change) -> bool {
    match change {
        Change::Block => is_blocked(message, path),
        Change::Unblock => !is_blocked(message, path),
        Change::Trust => is_trusted(message, path),
        Change::Untrust => !is_trusted(message, path),
    }
}

/// Connections of trusted programs are no risk. The reason stays, for the details.
fn respect_trust(message: &mut Message) {
    let trusted = message.trusted.take();
    for c in &mut message.connections {
        if let (Some(list), Some(path)) = (&trusted, &c.path)
            && list.iter().any(|p| same_path(p, path))
        {
            c.risk = None;
        }
    }
    message.trusted = trusted;
}

/// Identifies a connection from one state to the next.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key(u32, String, String, String, u16);

pub fn key(c: &ConnectionInfo) -> Key {
    Key(c.pid, c.protocol.clone(), c.local.clone(), c.remote_ip.clone(), c.remote_port)
}

/// A program: its name and file. Two programs may share a name but not a file.
pub type GroupKey = (String, Option<String>);

/// The connections of one program.
pub struct Group {
    pub key: GroupKey,
    pub level: Level,
    /// Bytes per second, both ways
    pub speed: u64,
    pub rows: Vec<ConnectionInfo>,
    /// Tells apart programs with the same name.
    pub folder: Option<String>,
}

/// Remembers the places of programs and connections from one state to the next.
#[derive(Default)]
pub struct Order {
    groups: Vec<GroupKey>,
    rows: Vec<Key>,
}

fn places<K: Clone + Eq + Hash>(order: &[K]) -> HashMap<K, usize> {
    order.iter().enumerate().map(|(i, k)| (k.clone(), i)).collect()
}

/// Connections to show, by program. With `settle` the fastest programs go first.
/// Otherwise everything keeps its place, so that nothing slips away from under the
/// cursor; suspicious ones still move to the top.
pub fn arrange(message: &Message, order: &mut Order, settle: bool) -> Vec<Group> {
    if settle {
        *order = Order::default();
    }
    let mut rows: Vec<_> = (message.connections.iter())
        .filter(|c| c.risk.is_some() || matches!(c.state.as_str(), "established" | "active" | "syn-sent"))
        .cloned()
        .collect();
    let old = places(&order.rows);
    rows.sort_by_cached_key(|c| (Reverse(risk(c) as u8), old.get(&key(c)).copied().unwrap_or(usize::MAX)));
    order.rows = rows.iter().map(key).collect();

    let mut groups: Vec<Group> = Vec::new();
    let mut found = HashMap::new();
    for row in rows {
        let key = (row.program.clone(), row.path.clone());
        let index = *found.entry(key.clone()).or_insert(groups.len());
        if index == groups.len() {
            // The first row is the most suspicious one.
            groups.push(Group { key, level: risk(&row), speed: 0, rows: Vec::new(), folder: None });
        }
        groups[index].speed += row.sent_per_second + row.received_per_second;
        groups[index].rows.push(row);
    }
    let old = places(&order.groups);
    groups.sort_by_cached_key(|g| {
        let place = old.get(&g.key).copied().unwrap_or(usize::MAX);
        (Reverse(g.level as u8), place, Reverse(g.speed), g.key.0.to_lowercase())
    });
    order.groups = groups.iter().map(|g| g.key.clone()).collect();

    let mut names: HashMap<String, usize> = HashMap::new();
    for group in &groups {
        *names.entry(group.key.0.clone()).or_default() += 1;
    }
    for group in &mut groups {
        if names[&group.key.0] > 1 {
            let folder = group.key.1.as_deref().and_then(|p| Path::new(p).parent()?.file_name());
            group.folder = folder.map(|f| f.to_string_lossy().into_owned());
        }
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(ip: &str, state: &str, risk: Option<&str>) -> ConnectionInfo {
        ConnectionInfo {
            protocol: "TCP".into(),
            direction: "out".into(),
            local: "10.0.0.5:5000".into(),
            remote_ip: ip.into(),
            remote_port: 443,
            state: state.into(),
            pid: 8,
            program: "a.exe".into(),
            path: None,
            sent_per_second: 0,
            received_per_second: 0,
            risk: risk.map(Into::into),
            reason: None,
        }
    }

    fn message(connections: Vec<ConnectionInfo>) -> Message {
        Message { version: VERSION, time_ms: 0, traffic_error: None, connections, programs: vec![], ports: vec![], blocked: None, trusted: None }
    }

    fn ips(groups: &[Group]) -> Vec<&str> {
        groups.iter().flat_map(|g| &g.rows).map(|c| c.remote_ip.as_str()).collect()
    }

    #[test]
    fn rows_keep_their_places_until_settled() {
        let open = |ip| connection(ip, "established", None);
        let mut order = Order::default();
        arrange(&message(vec![open("1"), open("2"), open("3")]), &mut order, true);
        let next = message(vec![connection("4", "established", Some("high")), open("3"), open("5"), open("1")]);
        assert_eq!(ips(&arrange(&next, &mut order, false)), ["4", "1", "3", "5"]);
        assert_eq!(ips(&arrange(&next, &mut order, true)), ["4", "3", "5", "1"]);
    }

    #[test]
    fn programs_are_grouped_by_file() {
        let of = |path: &str, ip, speed| ConnectionInfo {
            path: Some(path.into()),
            sent_per_second: speed,
            ..connection(ip, "active", None)
        };
        let list = |fast| message(vec![of("C:\\one\\a.exe", "1", 1), of("C:\\two\\a.exe", "2", fast), of("C:\\one\\a.exe", "3", 1)]);
        let mut order = Order::default();
        let groups = arrange(&list(0), &mut order, true);
        assert_eq!(ips(&groups), ["1", "3", "2"]);
        assert_eq!((groups[0].speed, groups[0].folder.as_deref(), groups[1].folder.as_deref()), (2, Some("one"), Some("two")));
        // A program that got faster waits for the next settling.
        assert_eq!(ips(&arrange(&list(9), &mut order, false)), ["1", "3", "2"]);
        assert_eq!(ips(&arrange(&list(9), &mut order, true)), ["2", "1", "3"]);
    }

    #[test]
    fn closing_connections_are_hidden_unless_suspicious() {
        let list =
            vec![connection("1", "time-wait", Some("medium")), connection("2", "time-wait", None), connection("3", "active", None)];
        assert_eq!(ips(&arrange(&message(list), &mut Order::default(), true)), ["1", "3"]);
    }

    #[test]
    fn blocked_programs_are_known_by_file() {
        let mut message = message(vec![]);
        assert!(!is_blocked(&message, "C:\\a.exe"));
        message.blocked = Some(vec!["C:\\A.exe".into()]);
        assert!(is_blocked(&message, "C:\\a.exe"));
        assert!(!is_blocked(&message, "C:\\b.exe"));
    }

    #[test]
    fn trusted_programs_are_no_risk() {
        let of = |path: &str| ConnectionInfo { path: Some(path.into()), reason: Some("why".into()), ..connection("1", "active", Some("high")) };
        let mut message = message(vec![of("C:\\a.exe"), of("C:\\b.exe"), connection("2", "active", Some("medium"))]);
        message.trusted = Some(vec!["c:\\A.exe".into()]);
        respect_trust(&mut message);
        let risks: Vec<_> = message.connections.iter().map(risk).collect();
        assert_eq!(risks, [Level::Calm, Level::High, Level::Medium]);
        assert_eq!(message.connections[0].reason.as_deref(), Some("why"));
        assert!(is_trusted(&message, "C:\\a.exe") && !is_trusted(&message, "C:\\b.exe"));
    }

    #[test]
    fn level_is_the_worst_risk() {
        let live = |list| State::Live(Arc::new(message(list)), Instant::now());
        assert_eq!(level(&State::Problem("")), Level::Unknown);
        assert_eq!(level(&live(vec![connection("1", "active", None)])), Level::Calm);
        let list = vec![connection("1", "active", Some("medium")), connection("2", "active", Some("high"))];
        assert_eq!(level(&live(list)), Level::High);
    }
}
