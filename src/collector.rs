//! Collects continuously and describes the current state for the panel.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use netsentry::history;
use netsentry::message::{ConnectionInfo, Message, PortInfo, ProgramInfo, VERSION};

use crate::firewall::BlockedList;
use crate::net::{self, Direction, Protocol};
use crate::pools::Pools;
use crate::process::{Processes, Program};
use crate::recorder::Recorder;
use crate::risk;
use crate::trust;
use crate::traffic::{Bytes, Flow, Session};

/// UDP has no connections, so a flow counts as one until it is silent for this long.
const UDP_SILENCE: Duration = Duration::from_secs(30);
/// Silent connections are asked about again after this long.
const DIRECTION_MEMORY: Duration = Duration::from_secs(60 * 60);
const DNS_INTERVAL: Duration = Duration::from_secs(10);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

struct UdpFlow {
    program: Program,
    seen: Instant,
    /// Whether this computer has sent anything, or only received
    sent: bool,
}

pub struct Collector {
    session_name: &'static str,
    session: Option<Session>,
    session_error: Option<String>,
    next_try: Instant,
    pools: Pools,
    next_dns: Instant,
    dns_warned: bool,
    processes: Processes,
    totals: HashMap<Program, Bytes>,
    udp: HashMap<Flow, UdpFlow>,
    recorder: Option<Recorder>,
    recorder_error: bool,
    /// Who has opened each TCP connection, for the history
    directions: HashMap<Flow, (Direction, Instant)>,
    blocked: BlockedList,
    blocked_error: bool,
    last: Instant,
    log: fn(&str),
}

impl Collector {
    pub fn new(session_name: &'static str, history: Option<PathBuf>, log: fn(&str)) -> Self {
        let now = Instant::now();
        Collector {
            session_name,
            session: None,
            session_error: None,
            next_try: now,
            pools: Pools::default(),
            next_dns: now,
            dns_warned: false,
            processes: Processes::default(),
            totals: HashMap::new(),
            udp: HashMap::new(),
            recorder: history.map(Recorder::new),
            recorder_error: false,
            directions: HashMap::new(),
            blocked: BlockedList::default(),
            blocked_error: false,
            last: now,
            log,
        }
    }

    /// Does one round. Counting goes on without readers, but describing the state is
    /// only worth the work when somebody reads it.
    pub fn round(&mut self, describe: bool) -> Result<Option<Message>> {
        let local = net::local_addresses()?;
        self.keep_session(&local);
        let mut flows = self.session.as_ref().map(Session::take).unwrap_or_default();
        let now = Instant::now();
        let elapsed = now.duration_since(self.last);
        self.last = now;
        if let Some(session) = &self.session {
            session.refresh(local.clone());
            for answer in session.take_answers() {
                self.pools.add_answer(&answer.name, &answer.addresses);
            }
        }
        flows.retain(|(flow, ..)| !local.contains(&flow.remote.ip()));
        for (flow, program, bytes) in &flows {
            self.totals.entry(program.clone()).or_default().add(*bytes);
            if flow.protocol == Protocol::Udp {
                let new = || UdpFlow { program: program.clone(), seen: now, sent: false };
                let udp = self.udp.entry(*flow).or_insert_with(new);
                udp.seen = now;
                udp.sent |= bytes.sent > 0;
            }
        }
        self.udp.retain(|_, udp| now.duration_since(udp.seen) < UDP_SILENCE);
        self.record(&flows, now);
        self.read_dns_cache(now);
        if !describe {
            return Ok(None);
        }
        self.processes.refresh();
        self.describe(&flows, &local, elapsed).map(Some)
    }

    fn record(&mut self, flows: &[(Flow, Program, Bytes)], now: Instant) {
        let Some(recorder) = &mut self.recorder else { return };
        let is_new = |flow: &Flow| flow.protocol == Protocol::Tcp && !self.directions.contains_key(flow);
        if flows.iter().any(|(flow, ..)| is_new(flow)) {
            // A connection on a port that this computer listens on has come in.
            let ports = net::snapshot().map(|s| s.ports).unwrap_or_default();
            let listening: HashSet<u16> =
                ports.iter().filter(|p| p.protocol == Protocol::Tcp).map(|p| p.local.port()).collect();
            for (flow, ..) in flows.iter().filter(|(flow, ..)| flow.protocol == Protocol::Tcp) {
                let direction = if listening.contains(&flow.local_port) { Direction::In } else { Direction::Out };
                self.directions.entry(*flow).or_insert((direction, now));
            }
        }
        let time = history::now();
        for (flow, program, bytes) in flows {
            let direction = match self.directions.get_mut(flow) {
                Some((direction, seen)) => {
                    *seen = now;
                    *direction
                }
                None => Direction::Out,
            };
            recorder.add(flow, direction, program, *bytes, time);
        }
        if recorder.is_due() {
            self.directions.retain(|_, (_, seen)| now.duration_since(*seen) < DIRECTION_MEMORY);
            self.write_history();
        }
    }

    fn write_history(&mut self) {
        let Some(recorder) = &mut self.recorder else { return };
        let result = recorder.write(&self.pools, history::now());
        match &result {
            Ok(Some(warning)) => (self.log)(warning),
            Err(error) if !self.recorder_error => (self.log)(&format!("no history: {error:#}")),
            _ => {}
        }
        self.recorder_error = result.is_err();
    }

    /// Starts the trace session, also again if something outside has stopped it.
    fn keep_session(&mut self, local: &HashSet<IpAddr>) {
        if self.session.as_ref().is_some_and(|s| !s.is_running()) {
            (self.log)("the trace session was stopped from outside, starting it again");
            self.session = None;
            self.next_try = Instant::now();
        }
        if self.session.is_some() || Instant::now() < self.next_try {
            return;
        }
        match Session::start(self.session_name, local.clone()) {
            Ok(session) => {
                self.session = Some(session);
                self.session_error = None;
            }
            Err(error) => {
                let error = error.to_string();
                if self.session_error.as_ref() != Some(&error) {
                    (self.log)(&error);
                }
                self.session_error = Some(error);
                self.next_try = Instant::now() + RETRY_INTERVAL;
            }
        }
    }

    /// Pool addresses stay known after the cache forgets them, so a miner that connected
    /// while NetSentry was running is recognized for as long as it runs.
    fn read_dns_cache(&mut self, now: Instant) {
        if now < self.next_dns {
            return;
        }
        self.next_dns = now + DNS_INTERVAL;
        if let Err(error) = self.pools.add_from_dns_cache()
            && !self.dns_warned
        {
            self.dns_warned = true;
            (self.log)(&format!("only the main names of pools are looked for in the DNS cache: {error}"));
        }
    }

    fn describe(
        &mut self,
        flows: &[(Flow, Program, Bytes)],
        local: &HashSet<IpAddr>,
        elapsed: Duration,
    ) -> Result<Message> {
        let seconds = elapsed.as_secs_f64().max(0.001);
        let rate = |bytes: u64| (bytes as f64 / seconds) as u64;
        let mut by_flow: HashMap<Flow, Bytes> = HashMap::new();
        let mut by_program: HashMap<&Program, Bytes> = HashMap::new();
        for (flow, program, bytes) in flows {
            by_flow.entry(*flow).or_default().add(*bytes);
            by_program.entry(program).or_default().add(*bytes);
        }

        let snapshot = net::snapshot()?;
        let mut connections = Vec::new();
        let mut add = |flow: Flow, local: String, direction: Direction, state: &str, program: Program| {
            let bytes = by_flow.get(&flow).copied().unwrap_or_default();
            let (risk, reason) = match risk::assess(flow.remote, direction, &self.pools) {
                Some(finding) => (Some(finding.risk.name().to_lowercase()), Some(finding.reason)),
                None => (None, None),
            };
            connections.push(ConnectionInfo {
                protocol: flow.protocol.name().into(),
                direction: direction.name().into(),
                local,
                remote_ip: flow.remote.ip().to_string(),
                remote_port: flow.remote.port(),
                state: state.into(),
                pid: flow.pid,
                program: program.name,
                path: program.path,
                sent_per_second: rate(bytes.sent),
                received_per_second: rate(bytes.received),
                risk,
                reason,
            });
        };
        for c in snapshot.connections.iter().filter(|c| !local.contains(&c.remote.ip())) {
            let flow = Flow { pid: c.pid, protocol: Protocol::Tcp, local_port: c.local.port(), remote: c.remote };
            add(flow, c.local.to_string(), c.direction, c.state, self.processes.get(c.pid));
        }
        for (flow, udp) in &self.udp {
            // Devices on a local network announce themselves to everybody all the time.
            if !udp.sent && !net::is_public(flow.remote.ip()) {
                continue;
            }
            let direction = if udp.sent { Direction::Out } else { Direction::In };
            add(*flow, format!("*:{}", flow.local_port), direction, "active", udp.program.clone());
        }
        connections.sort_by(|a, b| {
            // Suspicious ones first, those that are closing last.
            let open = |c: &ConnectionInfo| matches!(c.state.as_str(), "established" | "active" | "syn-sent");
            let key = |c: &ConnectionInfo| (c.risk.is_none(), c.risk.as_deref() != Some("high"), !open(c));
            let traffic = |c: &ConnectionInfo| c.sent_per_second + c.received_per_second;
            (key(a).cmp(&key(b)))
                .then_with(|| traffic(b).cmp(&traffic(a)))
                .then_with(|| (&a.program, a.pid, &a.local, &a.remote_ip).cmp(&(&b.program, b.pid, &b.local, &b.remote_ip)))
        });

        let mut programs: Vec<_> = (self.totals.iter())
            .map(|(program, total)| {
                let now = by_program.get(program).copied().unwrap_or_default();
                ProgramInfo {
                    program: program.name.clone(),
                    path: program.path.clone(),
                    sent: total.sent,
                    received: total.received,
                    sent_per_second: rate(now.sent),
                    received_per_second: rate(now.received),
                }
            })
            .collect();
        programs.sort_by_cached_key(|p| (std::cmp::Reverse(p.sent + p.received), p.program.clone(), p.path.clone()));

        let ports = (snapshot.ports.iter())
            .map(|port| {
                let program = self.processes.get(port.pid);
                PortInfo {
                    protocol: port.protocol.name().into(),
                    local: port.local.to_string(),
                    reachable: port.reachable(),
                    pid: port.pid,
                    program: program.name,
                    path: program.path,
                }
            })
            .collect();
        let blocked = self.blocked.get();
        if let Err(error) = &blocked
            && !self.blocked_error
        {
            (self.log)(&format!("the blocked programs are unknown: {error:#}"));
        }
        self.blocked_error = blocked.is_err();
        Ok(Message {
            version: VERSION,
            time_ms: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
            traffic_error: self.session_error.clone(),
            connections,
            programs,
            ports,
            blocked: blocked.ok(),
            trusted: trust::trusted().ok(),
        })
    }

    pub fn stop(mut self) {
        self.write_history();
        if let Some(session) = self.session {
            let _ = session.stop();
        }
    }
}

/// Programs in the message, counted by path or name.
pub fn program_count(message: &Message) -> usize {
    let programs: BTreeSet<_> = message.connections.iter().map(|c| c.path.as_ref().unwrap_or(&c.program)).collect();
    programs.len()
}
