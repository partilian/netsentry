//! Counts bytes per process with the kernel's own network events (ETW).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

const SESSION: &str = "NetSentry";
/// Microsoft-Windows-Kernel-Network
const PROVIDER: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";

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
    pub flows: HashMap<Flow, Bytes>,
    pub programs: HashMap<u32, Program>,
    pub elapsed: Duration,
}

#[derive(Default)]
struct Counter {
    flows: HashMap<Flow, Bytes>,
    programs: HashMap<u32, Program>,
    processes: Processes,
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

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn on_console_event(_: u32) -> BOOL {
    INTERRUPTED.store(true, Ordering::Relaxed);
    true.into()
}

pub fn measure(duration: Duration, local: HashSet<IpAddr>) -> Result<Traffic> {
    let counter = Arc::new(Mutex::new(Counter::default()));
    let start = || {
        let counter = Arc::clone(&counter);
        let local = local.clone();
        let provider = Provider::by_guid(PROVIDER)
            .add_callback(move |record: &EventRecord, schemas: &SchemaLocator| {
                let Some((_, direction)) = kind_of(record.event_id()) else { return };
                let Ok(mut counter) = counter.lock() else { return };
                let Some((flow, size)) = read_event(record, schemas, &local) else {
                    counter.unreadable += 1;
                    return;
                };
                let counter = &mut *counter;
                // Look the program up now: a short-lived process may be gone by the end.
                counter.programs.entry(flow.pid).or_insert_with(|| counter.processes.get(flow.pid));
                let bytes = counter.flows.entry(flow).or_default();
                match direction {
                    Direction::Out => bytes.sent += size as u64,
                    Direction::In => bytes.received += size as u64,
                }
            })
            .build();
        UserTrace::new().named(SESSION.into()).enable(provider).start()
    };
    let (trace, handle) = match start() {
        // A session outlives its program when that is killed. Remove it and start over.
        Err(TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)) => {
            stop_trace_by_name(SESSION).map_err(explain)?;
            start()
        }
        other => other,
    }
    .map_err(explain)?;

    // Ctrl+C ends the measurement early instead of leaving the session behind.
    // SAFETY: the handler only sets an atomic flag.
    unsafe { SetConsoleCtrlHandler(Some(on_console_event), true)? };
    let began = Instant::now();
    let worker = std::thread::spawn(move || UserTrace::process_from_handle(handle));
    while began.elapsed() < duration && !INTERRUPTED.load(Ordering::Relaxed) {
        if worker.is_finished() {
            bail!("the measurement was stopped from outside, perhaps by another netsentry");
        }
        std::thread::sleep(Duration::from_millis(50).min(duration.saturating_sub(began.elapsed())));
    }
    let elapsed = began.elapsed();
    trace.stop().map_err(explain)?;
    // The worker returns after it has delivered the events that are still buffered.
    let _ = worker.join();

    let mut counter = counter.lock().map_err(|_| anyhow!("the event handler failed"))?;
    if counter.unreadable > 0 {
        eprintln!("warning: {} network events could not be read, the totals are too low", counter.unreadable);
    }
    Ok(Traffic {
        flows: std::mem::take(&mut counter.flows),
        programs: std::mem::take(&mut counter.programs),
        elapsed,
    })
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

    /// Needs administrator rights: cargo test -- --ignored
    #[test]
    #[ignore]
    fn counts_known_transfers() {
        const TCP: usize = 300_000;
        const UDP: usize = 1000;
        let ends = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(1));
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
        let sum = |protocol, port: u16| {
            let mut sum = Bytes::default();
            for (flow, bytes) in &traffic.flows {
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
