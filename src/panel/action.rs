//! Asks Windows to run a command of `netsentry` as administrator.
//!
//! The panel has no special rights and the service takes no orders, so that no other
//! program can use it to change the firewall or to be trusted. Windows asks the user each time instead.

use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use netsentry::blocking::{EXIT_FIREWALL_OFF, installed_program};
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{HSTRING, PCWSTR, w};

/// The longest time a change may take, in milliseconds.
const PATIENCE: u32 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Block,
    Unblock,
    Trust,
    Untrust,
}

impl Change {
    fn command(self) -> &'static str {
        match self {
            Change::Block => "block",
            Change::Unblock => "unblock",
            Change::Trust => "trust",
            Change::Untrust => "untrust",
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Change::Block => "Block program",
            Change::Unblock => "Unblock",
            Change::Trust => "Trust",
            Change::Untrust => "Stop trusting",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Change::Block => "Stops all connections of this program with the Windows Firewall",
            Change::Unblock => "Lets the program use the network again",
            Change::Trust => "No alarm for this program any more, whatever it connects to",
            Change::Untrust => "Risky connections of this program cause an alarm again",
        }
    }

    fn failure(self) -> &'static str {
        match self {
            Change::Block => "The program could not be blocked",
            Change::Unblock => "The program could not be unblocked",
            Change::Trust | Change::Untrust => "The list of trusted programs could not be changed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// The user has said no to Windows.
    Declined,
    Failed(&'static str),
}

/// A change that waits for the user or for Windows.
pub struct Action {
    pub path: String,
    pub change: Change,
    receiver: mpsc::Receiver<Outcome>,
    outcome: Option<(Outcome, Instant)>,
}

impl Action {
    pub fn start(path: String, change: Change, finished: impl FnOnce() + Send + 'static) -> Action {
        let (sender, receiver) = mpsc::channel();
        let file = path.clone();
        std::thread::spawn(move || {
            let _ = sender.send(run(&file, change));
            finished();
        });
        Action { path, change, receiver, outcome: None }
    }

    pub fn outcome(&mut self) -> Option<Outcome> {
        if self.outcome.is_none() {
            let outcome = match self.receiver.try_recv() {
                Ok(outcome) => outcome,
                Err(mpsc::TryRecvError::Empty) => return None,
                Err(mpsc::TryRecvError::Disconnected) => Outcome::Failed("Something went wrong"),
            };
            self.outcome = Some((outcome, Instant::now()));
        }
        self.outcome.map(|(outcome, _)| outcome)
    }

    /// How long ago it ended
    pub fn done_for(&self) -> Duration {
        self.outcome.map_or(Duration::ZERO, |(_, since)| since.elapsed())
    }
}

fn run(path: &str, change: Change) -> Outcome {
    // Only administrators can replace this file, unlike the one next to the panel.
    let Some(program) = installed_program().filter(|p| p.is_file()) else {
        return Outcome::Failed("The NetSentry service is not installed");
    };
    let Some(arguments) = arguments(path, change) else { return Outcome::Failed("This path cannot be used") };
    match run_as_administrator(&program, &arguments) {
        Ok(0) => Outcome::Done,
        Ok(code) if code == EXIT_FIREWALL_OFF as u32 => {
            Outcome::Failed("The Windows Firewall is off, so it cannot block anything")
        }
        Ok(_) => Outcome::Failed(change.failure()),
        Err(error) if error.code() == ERROR_CANCELLED.to_hresult() => Outcome::Declined,
        Err(_) => Outcome::Failed("Windows did not start NetSentry as administrator"),
    }
}

fn arguments(path: &str, change: Change) -> Option<String> {
    // Windows allows no quotes in file names. An absolute path cannot look like an option.
    let usable = Path::new(path).is_absolute() && !path.contains('"') && !path.ends_with('\\');
    usable.then(|| format!("{} \"{path}\"", change.command()))
}

fn run_as_administrator(program: &Path, arguments: &str) -> windows::core::Result<u32> {
    let (program, arguments) = (HSTRING::from(program.as_os_str()), HSTRING::from(arguments));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(program.as_ptr()),
        lpParameters: PCWSTR(arguments.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: the texts live until the call returns, and the handle is closed once.
    unsafe {
        ShellExecuteExW(&mut info)?;
        let mut code = u32::MAX;
        if WaitForSingleObject(info.hProcess, PATIENCE) == WAIT_OBJECT_0 {
            let _ = GetExitCodeProcess(info.hProcess, &mut code);
        }
        let _ = CloseHandle(info.hProcess);
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_paths_are_passed_on() {
        assert_eq!(arguments(r"C:\a b\c.exe", Change::Block).as_deref(), Some(r#"block "C:\a b\c.exe""#));
        assert_eq!(arguments(r"C:\c.exe", Change::Untrust).as_deref(), Some(r#"untrust "C:\c.exe""#));
        for bad in ["--help", "c.exe", r#"C:\a" --x "b.exe"#, r"C:\a\"] {
            assert_eq!(arguments(bad, Change::Block), None, "{bad}");
        }
    }
}
