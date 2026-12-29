//! Names and paths of processes.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, FILETIME};
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Threading::*;
use windows::core::PWSTR;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Program {
    pub name: String,
    /// Missing when Windows does not let us open the process.
    pub path: Option<String>,
}

/// Network events arrive up to a second late, so a program must be known a little
/// longer than it runs. Otherwise its last bytes would belong to nobody.
const REMEMBER: Duration = Duration::from_secs(10);

/// Looks processes up once and remembers them, also after they exit.
#[derive(Default)]
pub struct Processes {
    known: HashMap<u32, Known>,
}

struct Known {
    program: Program,
    /// Tells a process from a later one with the same id. Missing if it does not open.
    created: Option<u64>,
    gone_since: Option<Instant>,
}

impl Processes {
    pub fn get(&mut self, pid: u32) -> Program {
        let look_up = || Known { program: look_up(pid), created: creation_time(pid), gone_since: None };
        self.known.entry(pid).or_insert_with(look_up).program.clone()
    }

    /// Forgets processes that have exited, because Windows gives their ids to new ones.
    pub fn refresh(&mut self) {
        self.refresh_at(Instant::now());
    }

    fn refresh_at(&mut self, now: Instant) {
        let mut names = None;
        self.known.retain(|&pid, known| match known.created {
            Some(created) => match creation_time(pid) {
                Some(current) => current == created,
                None => now.duration_since(*known.gone_since.get_or_insert(now)) < REMEMBER,
            },
            None if pid <= 4 => true,
            None => names.get_or_insert_with(process_names).get(&pid) == Some(&known.program.name),
        });
    }
}

fn creation_time(pid: u32) -> Option<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: the handle is closed once.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let result = GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user);
        let _ = CloseHandle(process);
        result.ok()?;
    }
    Some((created.dwHighDateTime as u64) << 32 | created.dwLowDateTime as u64)
}

fn look_up(pid: u32) -> Program {
    let named = |name: &str| Program { name: name.into(), path: None };
    match pid {
        // Connections that are closing no longer belong to a process.
        0 => return named("-"),
        4 => return named("System"),
        _ => {}
    }
    if let Some(path) = image_path(pid) {
        let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
        return Program { name, path: Some(path) };
    }
    // Protected processes do not open without administrator rights, but the list has their names.
    match process_names().remove(&pid) {
        Some(name) => named(&name),
        None => named("(exited)"),
    }
}

fn image_path(pid: u32) -> Option<String> {
    let mut buffer = vec![0u16; 32768];
    let mut length = buffer.len() as u32;
    // SAFETY: the handle is closed once, and `length` tells Windows the size of the buffer.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let result =
            QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut length);
        let _ = CloseHandle(process);
        result.ok()?;
    }
    Some(String::from_utf16_lossy(&buffer[..length as usize]))
}

fn process_names() -> HashMap<u32, String> {
    let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    let mut names = HashMap::new();
    // SAFETY: dwSize is set as required, and the handle is closed once.
    unsafe {
        let Ok(list) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return names };
        let mut more = Process32FirstW(list, &mut entry).is_ok();
        while more {
            let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            names.insert(entry.th32ProcessID, String::from_utf16_lossy(&entry.szExeFile[..end]));
            more = Process32NextW(list, &mut entry).is_ok();
        }
        let _ = CloseHandle(list);
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_own_path() {
        let program = Processes::default().get(std::process::id());
        let expected = std::env::current_exe().unwrap();
        assert_eq!(program.path.as_deref().map(str::to_lowercase), Some(expected.to_str().unwrap().to_lowercase()));
        assert!(program.name.starts_with("netsentry"));
    }

    #[test]
    fn list_has_own_name() {
        assert!(process_names()[&std::process::id()].starts_with("netsentry"));
    }

    #[test]
    fn survives_unknown_process() {
        // Process ids are multiples of four, so this one cannot exist.
        assert_eq!(Processes::default().get(4_000_000_001).name, "(exited)");
    }

    #[test]
    fn forgets_only_exited_processes() {
        let mut child = std::process::Command::new("ping").args(["-n", "30", "127.0.0.1"]).spawn().unwrap();
        let (own, pid) = (std::process::id(), child.id());
        let mut processes = Processes::default();
        assert_eq!(processes.get(pid).name.to_lowercase(), "ping.exe");
        processes.get(own);
        processes.refresh();
        assert!(processes.known.contains_key(&pid));
        child.kill().unwrap();
        child.wait().unwrap();
        drop(child);
        // The id stays taken until the last handle is closed, and an antivirus may hold one for a while.
        while creation_time(pid).is_some() {
            std::thread::sleep(Duration::from_millis(100));
        }
        let now = Instant::now();
        processes.refresh_at(now);
        assert_eq!(processes.get(pid).name.to_lowercase(), "ping.exe");
        processes.refresh_at(now + REMEMBER);
        assert!(!processes.known.contains_key(&pid));
        assert!(processes.known.contains_key(&own));
    }
}
