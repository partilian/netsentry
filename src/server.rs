//! Sends the collected state to local readers through a named pipe.

use std::ffi::c_void;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use tokio::io::AsyncWriteExt;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{Semaphore, oneshot, watch};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::core::w;

use crate::collector::Collector;

pub const PIPE: &str = r"\\.\pipe\netsentry";
const INTERVAL: Duration = Duration::from_secs(1);
const READERS: usize = 16;
/// A reader that takes no data for this long is disconnected.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Settings {
    pub pipe: String,
    /// Name of the trace session. The service and a terminal must not share one.
    pub session: &'static str,
    pub log: fn(&str),
}

/// Collects and serves readers until `stop` changes.
pub fn run(settings: Settings, mut stop: watch::Receiver<bool>, ready: impl FnOnce()) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let stopping = Arc::new(AtomicBool::new(false));
    let (messages, _) = watch::channel(Arc::<str>::from(""));
    let (failed, mut failure) = oneshot::channel();
    let result;
    let collector;
    {
        let _guard = runtime.enter();
        // Taking the name first makes sure that nobody else answers in our place.
        let mut listener = listen(&settings.pipe, true)
            .with_context(|| format!("cannot create {}; is another netsentry running?", settings.pipe))?;
        let (sender, flag) = (messages.clone(), Arc::clone(&stopping));
        let (session, log) = (settings.session, settings.log);
        collector = std::thread::spawn(move || {
            let _ = failed.send(collect(session, log, sender, flag));
        });
        ready();
        result = runtime.block_on(async {
            let readers = Arc::new(Semaphore::new(READERS));
            loop {
                tokio::select! {
                    _ = stop.changed() => return Ok(()),
                    end = &mut failure => return end.unwrap_or_else(|_| Err(anyhow!("the collector crashed"))),
                    connected = listener.connect() => {
                        // The next instance exists before this one is handed over, so the name stays ours.
                        let reader = std::mem::replace(&mut listener, listen(&settings.pipe, false)?);
                        // Too many readers: dropping the pipe disconnects this one.
                        if let (Ok(()), Ok(place)) = (connected, Arc::clone(&readers).try_acquire_owned()) {
                            let updates = messages.subscribe();
                            tokio::spawn(async move {
                                send_updates(reader, updates).await;
                                drop(place);
                            });
                        }
                    }
                }
            }
        });
    }
    stopping.store(true, Ordering::Relaxed);
    let _ = collector.join();
    result
}

fn collect(session: &'static str, log: fn(&str), out: watch::Sender<Arc<str>>, stop: Arc<AtomicBool>) -> Result<()> {
    let mut collector = Collector::new(session, log);
    let mut next = Instant::now();
    let mut failures = 0;
    while !stop.load(Ordering::Relaxed) {
        match collector.round(out.receiver_count() > 0) {
            Ok(message) => {
                failures = 0;
                if let Some(message) = message {
                    let _ = out.send(format!("{}\n", serde_json::to_string(&message)?).into());
                }
            }
            // One failed round can happen, for example while the computer wakes up.
            Err(error) => {
                failures += 1;
                log(&format!("cannot collect: {error:#}"));
                if failures == 10 {
                    return Err(error);
                }
            }
        }
        // After a sleep of the computer, go on from now instead of catching up.
        next = (next + INTERVAL).max(Instant::now());
        while !stop.load(Ordering::Relaxed) && Instant::now() < next {
            std::thread::sleep(next.saturating_duration_since(Instant::now()).min(Duration::from_millis(200)));
        }
    }
    collector.stop();
    Ok(())
}

/// Every reader gets the latest state; one that is slow misses states instead of
/// holding up the others.
async fn send_updates(mut reader: NamedPipeServer, mut updates: watch::Receiver<Arc<str>>) {
    while updates.changed().await.is_ok() {
        let message = updates.borrow_and_update().clone();
        match tokio::time::timeout(WRITE_TIMEOUT, reader.write_all(message.as_bytes())).await {
            Ok(Ok(())) => {}
            _ => return,
        }
    }
}

/// Creates one instance of the pipe. Readers can only read, and only from this computer.
fn listen(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // Full access for the system, administrators and the owner; people who are logged
    // on may read. Nobody else gets in, other services and the network included.
    // SAFETY: the descriptor outlives the call that uses it and is freed once.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GR;;;IU)"),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )?;
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let pipe = ServerOptions::new()
            .access_inbound(false)
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .out_buffer_size(256 * 1024)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>());
        LocalFree(HLOCAL(descriptor.0));
        pipe
    }
}

pub fn serve_in_terminal() -> Result<()> {
    let (_keep, stop) = watch::channel(false);
    crate::traffic::on_interrupt(move || {
        let _ = _keep.send(true);
    })?;
    let settings =
        Settings { pipe: PIPE.into(), session: "NetSentry terminal", log: |text| eprintln!("warning: {text}") };
    run(settings, stop, || eprintln!("Collecting. Run \"netsentry watch\" in another terminal; Ctrl+C stops."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::connect;
    use crate::collector::{Message, VERSION};
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};

    fn start(name: &str) -> (String, watch::Sender<bool>, std::thread::JoinHandle<Result<()>>) {
        let pipe = format!(r"\\.\pipe\netsentry-test-{}-{name}", std::process::id());
        let (stop, stopped) = watch::channel(false);
        let settings = Settings { pipe: pipe.clone(), session: "NetSentry test", log: |_| {} };
        let (ready, is_ready) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || run(settings, stopped, move || ready.send(()).unwrap()));
        is_ready.recv().unwrap();
        (pipe, stop, server)
    }

    #[test]
    fn several_readers_get_the_state() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let own = listener.local_addr().unwrap().to_string();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (pipe, stop, server) = start("readers");
        // This one never reads and must not hold up the others.
        let _idle = connect(&pipe).unwrap();
        for _ in 0..2 {
            let mut lines = BufReader::new(connect(&pipe).unwrap()).lines();
            for _ in 0..2 {
                let message: Message = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
                assert_eq!(message.version, VERSION);
                let port = message.ports.iter().find(|p| p.local == own).unwrap();
                assert_eq!((port.pid, port.reachable), (std::process::id(), false));
                assert!(message.connections.iter().all(|c| !c.remote_ip.starts_with("127.")));
            }
        }
        stop.send(true).unwrap();
        server.join().unwrap().unwrap();
        assert!(connect(&pipe).is_err());
    }

    #[test]
    fn readers_cannot_write_and_the_name_is_taken() {
        let (pipe, stop, server) = start("access");
        assert!(std::fs::OpenOptions::new().write(true).open(&pipe).is_err());
        assert!(connect(&pipe).unwrap().write_all(b"x").is_err());
        let (_stop, stopped) = watch::channel(false);
        let settings = Settings { pipe, session: "NetSentry test", log: |_| {} };
        assert!(run(settings, stopped, || {}).is_err());
        stop.send(true).unwrap();
        server.join().unwrap().unwrap();
    }
}
