//! Counts bytes per process with the kernel's own network events (ETW).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use ferrisetw::native::EvntraceNativeError;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::trace::{TraceError, TraceTrait, UserTrace, stop_trace_by_name};
use ferrisetw::{EventRecord, SchemaLocator};
use windows::Win32::Foundation::BOOL;
use windows::Win32::System::Console::SetConsoleCtrlHandler;

use crate::net::{Direction, Protocol};
use crate::process::{Processes, Program};

/// Microsoft-Windows-Kernel-Network
const NETWORK: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
/// Microsoft-Windows-DNS-Client
const DNS: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
/// "DNS query is completed", also when the answer comes from the cache
const DNS_COMPLETED: u16 = 3008;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    pub sent: u64,
    pub received: u64,
}

impl Bytes {
    pub fn total(self) -> u64 {
        self.sent + self.received
    }

    pub fn add(&mut self, other: Bytes) {
        self.sent += other.sent;
        self.received += other.received;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub pid: u32,
    pub protocol: Protocol,
    pub local_port: u16,
    pub remote: SocketAddr,
}

pub struct Traffic {
    pub flows: Vec<(Flow, Program, Bytes)>,
    pub answers: Vec<Answer>,
    pub elapsed: Duration,
}

/// A name that some program looked up, and the addresses it got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

#[derive(Default)]
struct Counter {
    flows: HashMap<Flow, (Program, Bytes)>,
    answers: Vec<Answer>,
    processes: Processes,
    local: HashSet<IpAddr>,
    unreadable: u64,
}

/// What an event id of the provider means. Other events (connects, retransmits,
/// copies inside the stack) would count the same bytes twice.
fn kind_of(event: u16) -> Option<(Protocol, Direction)> {
    Some(match event {
        10 | 26 => (Protocol::Tcp, Direction::Out),
        11 | 27 => (Protocol::Tcp, Direction::In),
        42 | 58 => (Protocol::Udp, Direction::Out),
        43 | 59 => (Protocol::Udp, Direction::In),
        _ => return None,
    })
}

/// Splits the two ends of an event into the local port and the remote end. Which field
/// holds which differs between events, so the computer's own addresses decide.
fn orient(source: SocketAddr, destination: SocketAddr, local: &HashSet<IpAddr>) -> (u16, SocketAddr) {
    let ours = |end: SocketAddr| local.contains(&end.ip()) || end.ip().is_unspecified();
    let group = destination.ip().is_multicast() || destination.ip() == IpAddr::from([255, 255, 255, 255]);
    if !ours(source) && (ours(destination) || group) {
        (destination.port(), source)
    } else {
        (source.port(), destination)
    }
}

fn read_event(record: &EventRecord, schemas: &SchemaLocator, local: &HashSet<IpAddr>) -> Option<(Flow, u32)> {
    let (protocol, _) = kind_of(record.event_id())?;
    let schema = schemas.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let end = |address: &str, port: &str| {
        let ip: IpAddr = parser.try_parse(address).ok()?;
        let port: u16 = parser.try_parse(port).ok()?;
        Some(SocketAddr::new(ip.to_canonical(), u16::from_be(port)))
    };
    let (local_port, remote) = orient(end("saddr", "sport")?, end("daddr", "dport")?, local);
    let pid = parser.try_parse("PID").ok()?;
    Some((Flow { pid, protocol, local_port, remote }, parser.try_parse("size").ok()?))
}

type Handler = Box<dyn Fn() + Send + Sync>;
static ON_INTERRUPT: OnceLock<Handler> = OnceLock::new();

unsafe extern "system" fn on_console_event(_: u32) -> BOOL {
    if let Some(handler) = ON_INTERRUPT.get() {
        handler();
    }
    true.into()
}

/// Calls the handler on Ctrl+C, so that the trace session is not left behind.
pub fn on_interrupt(handler: impl Fn() + Send + Sync + 'static) -> Result<()> {
    if ON_INTERRUPT.set(Box::new(handler)).is_err() {
        bail!("there is an interrupt handler already");
    }
    // SAFETY: Windows calls the function on a thread of its own, and it only uses a static.
    unsafe { SetConsoleCtrlHandler(Some(on_console_event), true)? };
    Ok(())
}

/// A running trace session. Windows allows a session name once, so each user of this
/// type needs a name of its own.
pub struct Session {
    counter: Arc<Mutex<Counter>>,
    trace: UserTrace,
    worker: JoinHandle<()>,
}

impl Session {
    pub fn start(name: &str, local: HashSet<IpAddr>) -> Result<Session> {
        let counter = Arc::new(Mutex::new(Counter { local, ..Counter::default() }));
        let start = || {
            let (flows, answers) = (Arc::clone(&counter), Arc::clone(&counter));
            let on_event = move |record: &EventRecord, schemas: &SchemaLocator| count(&flows, record, schemas);
            let network = Provider::by_guid(NETWORK).add_callback(on_event).build();
            let on_answer = move |record: &EventRecord, schemas: &SchemaLocator| {
                if let Some(answer) = read_answer(record, schemas)
                    && let Ok(mut counter) = answers.lock()
                {
                    counter.answers.push(answer);
                }
            };
            let dns = Provider::by_guid(DNS).add_callback(on_answer).build();
            UserTrace::new().named(name.into()).enable(network).enable(dns).start()
        };
        let (trace, handle) = match start() {
            // A session outlives its program when that is killed. Remove it and start over.
            Err(TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)) => {
                stop_trace_by_name(name).map_err(explain)?;
                start()
            }
            other => other,
        }
        .map_err(explain)?;
        let worker = std::thread::spawn(move || {
            let _ = UserTrace::process_from_handle(handle);
        });
        Ok(Session { counter, trace, worker })
    }

    /// False when something outside has stopped the session.
    pub fn is_running(&self) -> bool {
        !self.worker.is_finished()
    }

    /// Takes what was counted since the last call.
    pub fn take(&self) -> Vec<(Flow, Program, Bytes)> {
        take(&self.counter)
    }

    /// Takes the DNS answers since the last call.
    pub fn take_answers(&self) -> Vec<Answer> {
        self.counter.lock().map(|mut c| std::mem::take(&mut c.answers)).unwrap_or_default()
    }

    /// Updates what changes over time: the computer's addresses and its processes.
    pub fn refresh(&self, local: HashSet<IpAddr>) {
        if let Ok(mut counter) = self.counter.lock() {
            counter.local = local;
            counter.processes.refresh();
        }
    }

    pub fn stop(self) -> Result<(Vec<(Flow, Program, Bytes)>, Vec<Answer>)> {
        self.trace.stop().map_err(explain)?;
        // The worker returns after it has delivered the events that are still buffered.
        let _ = self.worker.join();
        let (unreadable, answers) =
            self.counter.lock().map(|mut c| (c.unreadable, std::mem::take(&mut c.answers))).unwrap_or_default();
        if unreadable > 0 {
            eprintln!("warning: {unreadable} network events could not be read, the totals are too low");
        }
        Ok((take(&self.counter), answers))
    }
}

fn take(counter: &Mutex<Counter>) -> Vec<(Flow, Program, Bytes)> {
    let Ok(mut counter) = counter.lock() else { return Vec::new() };
    counter.flows.drain().map(|(flow, (program, bytes))| (flow, program, bytes)).collect()
}

fn read_answer(record: &EventRecord, schemas: &SchemaLocator) -> Option<Answer> {
    if record.event_id() != DNS_COMPLETED {
        return None;
    }
    let schema = schemas.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let results: String = parser.try_parse("QueryResults").ok()?;
    let addresses = parse_addresses(&results);
    (!addresses.is_empty()).then_some(Answer { name: parser.try_parse("QueryName").ok()?, addresses })
}

/// Results look like "type:  5 other.name;::ffff:192.0.2.1;2001:db8::1;".
fn parse_addresses(results: &str) -> Vec<IpAddr> {
    results.split(';').filter_map(|r| r.trim().parse::<IpAddr>().ok()).map(|ip| ip.to_canonical()).collect()
}

fn count(counter: &Mutex<Counter>, record: &EventRecord, schemas: &SchemaLocator) {
    let Some((_, direction)) = kind_of(record.event_id()) else { return };
    let Ok(mut counter) = counter.lock() else { return };
    let counter = &mut *counter;
    let Some((flow, size)) = read_event(record, schemas, &counter.local) else {
        counter.unreadable += 1;
        return;
    };
    // Look the program up now: a short-lived process may be gone a moment later.
    let entry = counter.flows.entry(flow);
    let (_, bytes) = entry.or_insert_with(|| (counter.processes.get(flow.pid), Bytes::default()));
    match direction {
        Direction::Out => bytes.sent += size as u64,
        Direction::In => bytes.received += size as u64,
    }
}

pub fn measure(duration: Duration, local: HashSet<IpAddr>) -> Result<Traffic> {
    let session = Session::start("NetSentry", local)?;
    let interrupted = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&interrupted);
    on_interrupt(move || flag.store(true, Ordering::Relaxed))?;
    let began = Instant::now();
    while began.elapsed() < duration && !interrupted.load(Ordering::Relaxed) {
        if !session.is_running() {
            bail!("the measurement was stopped from outside, perhaps by another netsentry");
        }
        std::thread::sleep(Duration::from_millis(50).min(duration.saturating_sub(began.elapsed())));
    }
    let elapsed = began.elapsed();
    let (flows, answers) = session.stop()?;
    Ok(Traffic { flows, answers, elapsed })
}

fn explain(error: TraceError) -> anyhow::Error {
    if let TraceError::EtwNativeError(EvntraceNativeError::IoError(io)) = &error {
        // The library passes an HRESULT where a plain error code is expected.
        let code = io.raw_os_error().unwrap_or_default() & 0xffff;
        if code == 5 {
            return anyhow!("measuring traffic needs administrator rights: run it in a terminal opened as administrator");
        }
        return anyhow!("cannot trace network events: {}", std::io::Error::from_raw_os_error(code));
    }
    anyhow!("cannot trace network events: {error:?}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn finds_the_remote_end_either_way() {
        let local = HashSet::from([at("10.0.0.5:0").ip()]);
        let (us, them) = (at("10.0.0.5:5000"), at("1.1.1.1:443"));
        assert_eq!(orient(us, them, &local), (5000, them));
        assert_eq!(orient(them, us, &local), (5000, them));
    }

    #[test]
    fn received_multicast_comes_from_the_sender() {
        let local = HashSet::from([at("10.0.0.5:0").ip()]);
        let (sender, group) = (at("10.0.0.9:5353"), at("224.0.0.251:5353"));
        assert_eq!(orient(sender, group, &local), (5353, sender));
        assert_eq!(orient(at("10.0.0.5:5353"), group, &local), (5353, group));
    }

    #[test]
    fn reads_addresses_from_dns_results() {
        let ips = parse_addresses("type:  5 pool.example.net;::ffff:192.0.2.1;2001:db8::1;");
        assert_eq!(ips, [at("192.0.2.1:0").ip(), at("[2001:db8::1]:0").ip()]);
        assert!(parse_addresses("").is_empty());
    }

    /// Needs administrator rights: cargo test -- --ignored
    #[test]
    #[ignore]
    fn counts_known_transfers() {
        const TCP: usize = 300_000;
        const UDP: usize = 1000;
        let ends = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(1));
            let _ = std::net::ToSocketAddrs::to_socket_addrs("example.com:80").unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let server = listener.local_addr().unwrap();
            let sender = std::thread::spawn(move || {
                TcpStream::connect(server).unwrap().write_all(&vec![7; TCP]).unwrap();
            });
            let mut data = Vec::new();
            listener.accept().unwrap().0.read_to_end(&mut data).unwrap();
            sender.join().unwrap();
            assert_eq!(data.len(), TCP);
            let (a, b) = (UdpSocket::bind("[::1]:0").unwrap(), UdpSocket::bind("[::1]:0").unwrap());
            a.send_to(&[7; UDP], b.local_addr().unwrap()).unwrap();
            b.recv(&mut [0; UDP]).unwrap();
            (server, b.local_addr().unwrap())
        });
        let traffic = measure(Duration::from_secs(4), crate::net::local_addresses().unwrap()).unwrap();
        let (tcp, udp) = ends.join().unwrap();
        assert!(traffic.answers.iter().any(|a| a.name == "example.com"), "{:?}", traffic.answers);
        let sum = |protocol, port: u16| {
            let mut sum = Bytes::default();
            for (flow, _, bytes) in &traffic.flows {
                let touches = flow.local_port == port || flow.remote.port() == port;
                if flow.pid == std::process::id() && flow.protocol == protocol && touches {
                    sum.add(*bytes);
                }
            }
            sum
        };
        assert_eq!(sum(Protocol::Tcp, tcp.port()), Bytes { sent: TCP as u64, received: TCP as u64 });
        assert_eq!(sum(Protocol::Udp, udp.port()), Bytes { sent: UDP as u64, received: UDP as u64 });
    }
}
