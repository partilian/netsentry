//! What the service sends through its pipe, and how to connect to it.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::ERROR_PIPE_BUSY;

pub const PIPE: &str = r"\\.\pipe\netsentry";
/// Increases when a change breaks existing readers. New fields do not.
pub const VERSION: u32 = 1;
/// The whole state at one moment. The pipe carries one of these per line.
#[derive(Debug, Serialize, Deserialize)]
pub struct Message {
    pub version: u32,
    /// Milliseconds since 1970, UTC
    pub time_ms: u64,
    /// Why there are no traffic numbers, if so
    pub traffic_error: Option<String>,
    pub connections: Vec<ConnectionInfo>,
    pub programs: Vec<ProgramInfo>,
    pub ports: Vec<PortInfo>,
    /// Files of the programs that NetSentry has blocked. Missing if they are unknown, or
    /// if the service is older than 0.2.
    #[serde(default)]
    pub blocked: Option<Vec<String>>,
    /// Files of the programs whose risky connections the user knows about. Missing if they
    /// are unknown, or if the service is older than 0.3.
    #[serde(default)]
    pub trusted: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub direction: String,
    pub local: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub program: String,
    pub path: Option<String>,
    pub sent_per_second: u64,
    pub received_per_second: u64,
    /// "medium" or "high"; nothing for ordinary connections
    pub risk: Option<String>,
    pub reason: Option<String>,
}

/// Traffic of a program since the collection started.
#[derive(Debug, Serialize, Deserialize)]
pub struct ProgramInfo {
    pub program: String,
    pub path: Option<String>,
    pub sent: u64,
    pub received: u64,
    pub sent_per_second: u64,
    pub received_per_second: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PortInfo {
    pub protocol: String,
    pub local: String,
    pub reachable: bool,
    pub pid: u32,
    pub program: String,
    pub path: Option<String>,
}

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
