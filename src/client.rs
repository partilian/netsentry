//! Reads the pipe of the service, as the panel will.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::time::Duration;

use anyhow::{Result, bail};
use windows::Win32::Foundation::ERROR_PIPE_BUSY;

use crate::collector::{Message, VERSION, program_count};
use crate::{Table, server, size};

pub fn connect(pipe: &str) -> io::Result<File> {
    /// The server may see who we are but not act in our name.
    const SECURITY_IDENTIFICATION: u32 = 0x10000;
    let mut attempts = 0;
    loop {
        match OpenOptions::new().read(true).security_qos_flags(SECURITY_IDENTIFICATION).open(pipe) {
            // Between two readers there is a moment without a free instance.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) && attempts < 20 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            other => return other,
        }
    }
}

pub fn watch(json: bool, count: Option<u64>) -> Result<()> {
    let pipe = match connect(server::PIPE) {
        Ok(pipe) => pipe,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            bail!("the service is not running; install it with \"netsentry service install\"")
        }
        Err(e) => bail!("cannot connect to the service: {e}"),
    };
    let mut out = io::stdout().lock();
    let clear = if out.is_terminal() { "\x1b[H\x1b[2J" } else { "" };
    let mut lines = BufReader::new(pipe).lines();
    let mut left = count.unwrap_or(u64::MAX);
    while left > 0 {
        let Some(Ok(line)) = lines.next() else { bail!("the service has stopped") };
        left -= 1;
        let text = if json { line + "\n" } else { format!("{clear}{}", render(&serde_json::from_str(&line)?)) };
        // The reader of our output may have closed it.
        if out.write_all(text.as_bytes()).and_then(|()| out.flush()).is_err() {
            break;
        }
    }
    Ok(())
}

fn render(message: &Message) -> String {
    let mut text = format!(
        "{} connections of {} programs, {} open ports\n",
        message.connections.len(),
        program_count(message),
        message.ports.len()
    );
    if message.version != VERSION {
        text += "warning: the service has another version, update it with \"netsentry service install\"\n";
    }
    if let Some(error) = &message.traffic_error {
        text += &format!("no traffic numbers: {error}\n");
    }
    let mut table = Table::new(&["RISK", "PROGRAM", "PROTO", "DIR", "REMOTE", "SENT/S", "RECEIVED/S", "REASON"]);
    for c in message.connections.iter().take(20) {
        table.row([
            c.risk.clone().unwrap_or("-".into()),
            c.program.clone(),
            c.protocol.clone(),
            c.direction.clone(),
            if c.remote_ip.contains(':') {
                format!("[{}]:{}", c.remote_ip, c.remote_port)
            } else {
                format!("{}:{}", c.remote_ip, c.remote_port)
            },
            size(c.sent_per_second),
            size(c.received_per_second),
            c.reason.clone().unwrap_or("-".into()),
        ]);
    }
    text + "\n" + &table.lines().join("\n") + "\n\n"
}
