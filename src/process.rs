//! Names and paths of processes.

use std::collections::HashMap;

use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Threading::*;
use windows::core::PWSTR;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Program {
    pub name: String,
    /// Missing when Windows does not let us open the process.
    pub path: Option<String>,
}

/// Looks processes up once and remembers them, also after they exit.
#[derive(Default)]
pub struct Processes {
    known: HashMap<u32, Program>,
}

impl Processes {
    pub fn get(&mut self, pid: u32) -> Program {
        self.known.entry(pid).or_insert_with(|| look_up(pid)).clone()
    }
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
    match name_from_list(pid) {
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

fn name_from_list(pid: u32) -> Option<String> {
    let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    let mut found = None;
    // SAFETY: dwSize is set as required, and the handle is closed once.
    unsafe {
        let list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut more = Process32FirstW(list, &mut entry).is_ok();
        while more {
            if entry.th32ProcessID == pid {
                let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                found = Some(String::from_utf16_lossy(&entry.szExeFile[..end]));
                break;
            }
            more = Process32NextW(list, &mut entry).is_ok();
        }
        let _ = CloseHandle(list);
    }
    found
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
        assert!(name_from_list(std::process::id()).unwrap().starts_with("netsentry"));
    }

    #[test]
    fn survives_unknown_process() {
        // Process ids are multiples of four, so this one cannot exist.
        assert_eq!(Processes::default().get(4_000_000_001).name, "(exited)");
    }
}
