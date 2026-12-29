//! Which program talked to whom during the last days.
//!
//! The service writes one file per day, with one JSON object per line. A line says what
//! went between a program and an address during a few minutes, so adding up the lines
//! gives the whole. Days are deleted as files, which needs no database.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

use crate::blocking::installed_program;

/// How long the service remembers.
pub const DAYS: u64 = 7;
const DAY: u64 = 24 * 60 * 60;
/// If this file is there, the service records nothing.
pub const OFF: &str = "off";
const ENDING: &str = ".jsonl";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// First and last time with traffic, in seconds since 1970, UTC
    pub first: u64,
    pub last: u64,
    pub program: String,
    pub path: Option<String>,
    pub protocol: String,
    /// "out", or "in" if the other side has opened the connection
    pub direction: String,
    pub remote_ip: String,
    /// The port of the other side, or ours if the connection came in
    pub port: u16,
    pub sent: u64,
    pub received: u64,
    pub risk: Option<String>,
    pub reason: Option<String>,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Next to the service, where only administrators can write.
pub fn folder() -> Option<PathBuf> {
    Some(installed_program()?.with_file_name("history"))
}

/// The file for the day that a time belongs to, in UTC. Names sort like days.
pub fn file_name(time: u64) -> String {
    // Counts in years that begin in March, so that the leap day comes last.
    let days = time / DAY + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}{ENDING}")
}

/// The files with history, oldest first.
pub fn files(folder: &Path) -> io::Result<Vec<PathBuf>> {
    let list = match std::fs::read_dir(folder) {
        Ok(list) => list,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files: Vec<_> = (list.filter_map(|entry| Some(entry.ok()?.path())))
        .filter(|path| path.file_name().is_some_and(|name| name.to_string_lossy().ends_with(ENDING)))
        .collect();
    files.sort();
    Ok(files)
}

/// Calls `each` for all lines that are not older than `since`.
pub fn read(folder: &Path, since: u64, mut each: impl FnMut(Entry)) -> io::Result<()> {
    let oldest = file_name(since);
    for path in files(folder)? {
        if path.file_name().is_some_and(|name| *name.to_string_lossy() < *oldest) {
            continue;
        }
        let file = match File::open(&path) {
            Ok(file) => file,
            // The service has just deleted an old day.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for line in BufReader::new(file).split(b'\n') {
            // The last line may be cut off after a power failure.
            if let Ok(entry) = serde_json::from_slice::<Entry>(&line?)
                && entry.last >= since
            {
                each(entry);
            }
        }
    }
    Ok(())
}

/// What went between a program and one address.
#[derive(Clone, Debug, PartialEq)]
pub struct Contact {
    pub protocol: String,
    pub direction: String,
    pub remote_ip: String,
    pub port: u16,
    pub totals: Totals,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Totals {
    pub first: u64,
    pub last: u64,
    pub sent: u64,
    pub received: u64,
    pub risk: Option<String>,
    pub reason: Option<String>,
}

impl Totals {
    fn new(e: &Entry) -> Totals {
        Totals { first: e.first, last: e.last, sent: 0, received: 0, risk: None, reason: None }
    }

    fn add(&mut self, e: &Entry) {
        self.first = self.first.min(e.first);
        self.last = self.last.max(e.last);
        self.sent += e.sent;
        self.received += e.received;
        if severity(&e.risk) > severity(&self.risk) {
            (self.risk, self.reason) = (e.risk.clone(), e.reason.clone());
        }
    }

    pub fn bytes(&self) -> u64 {
        self.sent + self.received
    }

    /// The most suspicious first, then the busiest.
    fn rank(&self) -> impl Ord + use<> {
        std::cmp::Reverse((severity(&self.risk), self.bytes(), self.last))
    }
}

/// "high" is worse than "medium", and both are worse than nothing.
fn severity(risk: &Option<String>) -> u8 {
    match risk.as_deref() {
        Some("high") => 2,
        Some(_) => 1,
        None => 0,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Program {
    pub name: String,
    pub path: Option<String>,
    pub totals: Totals,
    pub contacts: Vec<Contact>,
}

type ContactKey = (String, String, String, u16);

/// Adds up lines by program and address.
#[derive(Default)]
pub struct Summary {
    programs: HashMap<(String, Option<String>), (Totals, HashMap<ContactKey, Totals>)>,
}

impl Summary {
    pub fn add(&mut self, e: Entry) {
        let key = (e.program.clone(), e.path.clone());
        let (totals, contacts) = self.programs.entry(key).or_insert_with(|| (Totals::new(&e), HashMap::new()));
        totals.add(&e);
        let key = (e.protocol.clone(), e.direction.clone(), e.remote_ip.clone(), e.port);
        contacts.entry(key).or_insert_with(|| Totals::new(&e)).add(&e);
    }

    pub fn finish(self) -> Vec<Program> {
        let mut programs: Vec<Program> = (self.programs.into_iter())
            .map(|((name, path), (totals, contacts))| {
                let mut contacts: Vec<Contact> = (contacts.into_iter())
                    .map(|((protocol, direction, remote_ip, port), totals)| Contact { protocol, direction, remote_ip, port, totals })
                    .collect();
                contacts.sort_by_cached_key(|c| (c.totals.rank(), c.remote_ip.clone(), c.port));
                Program { name, path, totals, contacts }
            })
            .collect();
        programs.sort_by_cached_key(|p| (p.totals.rank(), p.name.clone(), p.path.clone()));
        programs
    }
}

/// The programs of the last `days` days.
pub fn load(folder: &Path, days: u64) -> io::Result<Vec<Program>> {
    let mut summary = Summary::default();
    read(folder, now().saturating_sub(days * DAY), |entry| summary.add(entry))?;
    Ok(summary.finish())
}

/// "14:05" today, "28 Dec 14:05" before that, in the time zone of the computer.
pub fn when(time: u64) -> String {
    const MONTHS: [&str; 12] =
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (Some(then), Some(today)) = (local(time), local(now())) else { return "?".into() };
    let clock = format!("{:02}:{:02}", then.wHour, then.wMinute);
    if (then.wYear, then.wMonth, then.wDay) == (today.wYear, today.wMonth, today.wDay) {
        clock
    } else {
        format!("{} {} {clock}", then.wDay, MONTHS[(then.wMonth as usize).clamp(1, 12) - 1])
    }
}

fn local(time: u64) -> Option<SYSTEMTIME> {
    // Windows counts tenths of microseconds since 1601.
    let ticks = (time + 11_644_473_600) * 10_000_000;
    let file_time = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let (mut utc, mut local) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    // SAFETY: Windows reads one structure and writes the other.
    unsafe {
        FileTimeToSystemTime(&file_time, &mut utc).ok()?;
        SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).ok()?;
    }
    Some(local)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(program: &str, ip: &str, last: u64, bytes: u64, risk: Option<&str>) -> Entry {
        Entry {
            first: last - 10,
            last,
            program: program.into(),
            path: None,
            protocol: "TCP".into(),
            direction: "out".into(),
            remote_ip: ip.into(),
            port: 443,
            sent: bytes,
            received: 1,
            risk: risk.map(Into::into),
            reason: risk.map(|r| format!("why {r}")),
        }
    }

    #[test]
    fn days_have_names() {
        assert_eq!(file_name(0), "1970-01-01.jsonl");
        assert_eq!(file_name(951_782_400), "2000-02-29.jsonl");
        assert_eq!(file_name(1_798_502_399), "2026-12-28.jsonl");
        assert_eq!(file_name(1_798_502_400), "2026-12-29.jsonl");
        assert_eq!(file_name(1_798_761_600), "2027-01-01.jsonl");
    }

    #[test]
    fn lines_add_up() {
        let mut summary = Summary::default();
        for e in [
            entry("big.exe", "1", 100, 900, None),
            entry("bad.exe", "2", 100, 5, None),
            entry("bad.exe", "3", 150, 5, Some("medium")),
            entry("bad.exe", "3", 200, 5, Some("high")),
            entry("bad.exe", "3", 300, 5, Some("medium")),
        ] {
            summary.add(e);
        }
        let programs = summary.finish();
        assert_eq!(programs.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["bad.exe", "big.exe"]);
        let bad = &programs[0];
        assert_eq!((bad.totals.first, bad.totals.last, bad.totals.sent, bad.totals.received), (90, 300, 20, 4));
        assert_eq!(bad.totals.reason.as_deref(), Some("why high"));
        assert_eq!(bad.contacts.iter().map(|c| c.remote_ip.as_str()).collect::<Vec<_>>(), ["3", "2"]);
        assert_eq!(bad.contacts[0].totals.bytes(), 18);
    }

    #[test]
    fn old_and_broken_lines_are_left_out() {
        let folder = std::env::temp_dir().join(format!("netsentry-history-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let time = 1_798_502_400;
        let line = |last| serde_json::to_string(&entry("a.exe", "1", last, 1, None)).unwrap();
        std::fs::write(folder.join(file_name(time - 9 * DAY)), "not even read").unwrap();
        std::fs::write(folder.join(file_name(time - 1)), format!("{}\n{}\n", line(time - 90), line(time - 5))).unwrap();
        std::fs::write(folder.join(file_name(time)), format!("{}\n{{\"first\":1,", line(time + 20))).unwrap();
        std::fs::write(folder.join("notes.txt"), "x").unwrap();
        let mut found = Vec::new();
        read(&folder, time - 60, |e| found.push(e.last + 60 - time)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(found, [55, 80]);
        std::fs::remove_dir_all(&folder).unwrap();
        read(&folder, 0, |_| panic!("nothing is left")).unwrap();
    }

    #[test]
    fn times_read_well() {
        assert_eq!(when(now()).len(), 5);
        assert!(when(now() - 3 * DAY).len() >= 11);
    }
}
