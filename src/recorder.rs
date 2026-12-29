//! Writes the history of the service, see `netsentry::history`.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use netsentry::history::{DAYS, Entry, OFF, file_name, files};

use crate::net::{self, Direction, Protocol};
use crate::pools::Pools;
use crate::process::Program;
use crate::risk;
use crate::security;
use crate::traffic::{Bytes, Flow};

/// A longer interval makes smaller files, a shorter one loses less in a power failure.
const INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Some programs, such as file sharing, talk to thousands of addresses. One day may not
/// fill the disk.
const LARGEST_DAY: u64 = 64 * 1024 * 1024;

#[derive(PartialEq, Eq, Hash)]
struct Key {
    program: Program,
    direction: Direction,
    protocol: Protocol,
    remote: std::net::IpAddr,
    port: u16,
}

struct Seen {
    first: u64,
    last: u64,
    bytes: Bytes,
}

pub struct Recorder {
    folder: PathBuf,
    seen: HashMap<Key, Seen>,
    next: Instant,
    /// The day whose file is full
    full: Option<String>,
}

impl Recorder {
    pub fn new(folder: PathBuf) -> Recorder {
        Recorder { folder, seen: HashMap::new(), next: Instant::now() + INTERVAL, full: None }
    }

    pub fn add(&mut self, flow: &Flow, direction: Direction, program: &Program, bytes: Bytes, time: u64) {
        // The other side of an incoming connection has a new port each time, ours says more.
        let port = if direction == Direction::In { flow.local_port } else { flow.remote.port() };
        let key = Key { program: program.clone(), direction, protocol: flow.protocol, remote: flow.remote.ip(), port };
        let seen = self.seen.entry(key).or_insert(Seen { first: time, last: time, bytes: Bytes::default() });
        seen.last = time;
        seen.bytes.add(bytes);
    }

    pub fn is_due(&self) -> bool {
        Instant::now() >= self.next
    }

    /// Writes what has gathered and deletes days that are too old. Returns a warning when
    /// the file of the day has just become full.
    pub fn write(&mut self, pools: &Pools, time: u64) -> Result<Option<&'static str>> {
        self.next = Instant::now() + INTERVAL;
        let seen = std::mem::take(&mut self.seen);
        security::create_folder(&self.folder).context("cannot create the folder of the history")?;
        let oldest = file_name(time.saturating_sub(DAYS * 24 * 60 * 60));
        for file in files(&self.folder)? {
            if file.file_name().is_some_and(|name| *name.to_string_lossy() < *oldest) {
                std::fs::remove_file(&file).with_context(|| format!("cannot delete {}", file.display()))?;
            }
        }
        if self.folder.join(OFF).exists() {
            return Ok(None);
        }
        let mut text = String::new();
        for (key, seen) in seen {
            // Devices on a local network announce themselves to everybody all the time.
            if key.protocol == Protocol::Udp && seen.bytes.sent == 0 && !net::is_public(key.remote) {
                continue;
            }
            let finding = risk::assess((key.remote, key.port).into(), key.direction, pools);
            text += &serde_json::to_string(&Entry {
                first: seen.first,
                last: seen.last,
                program: key.program.name,
                path: key.program.path,
                protocol: key.protocol.name().into(),
                direction: key.direction.name().into(),
                remote_ip: key.remote.to_string(),
                port: key.port,
                sent: seen.bytes.sent,
                received: seen.bytes.received,
                risk: finding.as_ref().map(|f| f.risk.name().to_lowercase()),
                reason: finding.map(|f| f.reason),
            })?;
            text.push('\n');
        }
        if text.is_empty() {
            return Ok(None);
        }
        let name = file_name(time);
        let path = self.folder.join(&name);
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size + text.len() as u64 > LARGEST_DAY {
            let news = self.full.as_ref() != Some(&name);
            self.full = Some(name);
            return Ok(news.then_some("the history of today is full, the rest of the day is not recorded"));
        }
        let mut file = OpenOptions::new().append(true).create(true).open(&path)?;
        file.write_all(text.as_bytes()).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsentry::history::read;

    #[test]
    fn traffic_is_written_and_old_days_go() {
        let folder = std::env::temp_dir().join(format!("netsentry-recorder-{}", std::process::id()));
        // Made here with ordinary rights: in its own folder only administrators can write.
        std::fs::create_dir_all(&folder).unwrap();
        let time = 1_798_502_400;
        let day = 24 * 60 * 60;
        let mut recorder = Recorder::new(folder.clone());
        let program = Program { name: "a.exe".into(), path: Some(r"C:\a.exe".into()) };
        let flow = |local_port, remote: &str, protocol| Flow { pid: 8, protocol, local_port, remote: remote.parse().unwrap() };
        let bytes = |sent, received| Bytes { sent, received };
        // Two connections to the same server are one line.
        recorder.add(&flow(5000, "1.1.1.1:3333", Protocol::Tcp), Direction::Out, &program, bytes(1, 2), time);
        recorder.add(&flow(5001, "1.1.1.1:3333", Protocol::Tcp), Direction::Out, &program, bytes(10, 20), time + 60);
        recorder.add(&flow(22, "8.8.8.8:50000", Protocol::Tcp), Direction::In, &program, bytes(5, 5), time);
        recorder.add(&flow(5353, "10.0.0.9:5353", Protocol::Udp), Direction::Out, &program, bytes(0, 99), time);
        assert!(!recorder.is_due());
        recorder.write(&Pools::default(), time + 60).unwrap();

        for (age, name) in [(8, "too old"), (7, "kept")] {
            std::fs::write(folder.join(file_name(time - age * day)), name).unwrap();
        }
        recorder.write(&Pools::default(), time + 90).unwrap();
        assert!(!folder.join(file_name(time - 8 * day)).exists());
        assert!(folder.join(file_name(time - 7 * day)).exists());

        let list = || {
            let mut list = Vec::new();
            read(&folder, time - 100, |e| list.push(e)).unwrap();
            list.sort_by_key(|e| e.port);
            list
        };
        let found = list();
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].direction.as_str(), found[0].port), ("in", 22));
        assert_eq!((found[1].first, found[1].last, found[1].sent, found[1].received), (time, time + 60, 11, 22));
        assert_eq!(found[1].risk.as_deref(), Some("medium"));

        std::fs::write(folder.join(OFF), "").unwrap();
        recorder.add(&flow(5000, "9.9.9.9:443", Protocol::Tcp), Direction::Out, &program, bytes(1, 1), time);
        recorder.write(&Pools::default(), time + 99).unwrap();
        assert_eq!(list().len(), 2, "off means off");
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
