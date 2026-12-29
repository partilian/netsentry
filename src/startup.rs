//! Starts the panel when the user logs on.
//!
//! Windows runs what is listed under the `Run` key of the user. Its Settings and the Task
//! Manager can turn an entry off without removing it, and note that in another key.

use std::path::Path;

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::*;
use windows::core::{HSTRING, Result};

const VALUE: &str = "NetSentry";
const CHOICE: &str = "StartWithWindows";
/// Windows ignores longer entries.
const LONGEST: usize = 260;

pub struct Startup {
    run: HSTRING,
    /// Where Windows notes entries that are turned off
    approved: HSTRING,
    /// Our own key, which remembers what the user has chosen
    own: HSTRING,
}

impl Startup {
    pub fn of_user() -> Startup {
        let base = r"Software\Microsoft\Windows\CurrentVersion";
        Startup {
            run: format!(r"{base}\Run").into(),
            approved: format!(r"{base}\Explorer\StartupApproved\Run").into(),
            own: r"Software\NetSentry".into(),
        }
    }

    /// Turns it on when the panel runs for the first time, and says so. Later it only keeps
    /// the entry pointed at the panel in use, because a new version has another folder.
    pub fn begin(&self, program: &Path) -> Result<bool> {
        if read(&self.own, CHOICE)?.is_none() {
            self.turn(true, program)?;
            return Ok(true);
        }
        let wanted = command(program)?;
        if read(&self.run, VALUE)?.is_some_and(|old| old != wanted) {
            write(&self.run, VALUE, REG_SZ, &wanted)?;
        }
        Ok(false)
    }

    pub fn is_on(&self) -> bool {
        // An odd first byte means that the user has turned it off in Windows.
        let off = read(&self.approved, VALUE).ok().flatten().is_some_and(|note| note.first().is_some_and(|b| b % 2 == 1));
        !off && matches!(read(&self.run, VALUE), Ok(Some(_)))
    }

    pub fn turn(&self, on: bool, program: &Path) -> Result<()> {
        if on {
            write(&self.run, VALUE, REG_SZ, &command(program)?)?;
            delete(&self.approved, VALUE)?;
        } else {
            delete(&self.run, VALUE)?;
        }
        write(&self.own, CHOICE, REG_DWORD, &(on as u32).to_ne_bytes())
    }

    /// Leaves nothing behind.
    pub fn remove(&self) -> Result<()> {
        delete(&self.run, VALUE)?;
        delete(&self.approved, VALUE)?;
        // SAFETY: the name lives until the call returns.
        found(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &self.own) }).map(|_| ())
    }
}

/// The path in quotes, as the registry keeps it: UTF-16 with a zero at the end.
fn command(program: &Path) -> Result<Vec<u8>> {
    let text: Vec<u16> = format!("\"{}\"", program.display()).encode_utf16().chain([0]).collect();
    if text.len() > LONGEST {
        return Err(windows::Win32::Foundation::ERROR_FILENAME_EXCED_RANGE.into());
    }
    Ok(text.into_iter().flat_map(u16::to_ne_bytes).collect())
}

/// Something that is not there is no error.
fn found(result: WIN32_ERROR) -> Result<bool> {
    match result {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        other => Err(other.into()),
    }
}

fn read(key: &HSTRING, name: &str) -> Result<Option<Vec<u8>>> {
    let name = HSTRING::from(name);
    let mut data = vec![0u8; 4096];
    let mut length = data.len() as u32;
    // SAFETY: `length` tells Windows the size of the buffer.
    let result = unsafe {
        let buffer = Some(data.as_mut_ptr().cast());
        RegGetValueW(HKEY_CURRENT_USER, key, &name, RRF_RT_ANY, None, buffer, Some(&mut length))
    };
    data.truncate(length as usize);
    Ok(found(result)?.then_some(data))
}

fn write(key: &HSTRING, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> Result<()> {
    let name = HSTRING::from(name);
    // SAFETY: the data lives until the call returns and has the length we pass.
    unsafe {
        let bytes = Some(data.as_ptr().cast());
        RegSetKeyValueW(HKEY_CURRENT_USER, key, &name, kind.0, bytes, data.len() as u32).ok()
    }
}

fn delete(key: &HSTRING, name: &str) -> Result<()> {
    let name = HSTRING::from(name);
    // SAFETY: the names live until the call returns.
    found(unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key, &name) }).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_user_and_the_panel() {
        let base = format!(r"Software\NetSentryTest-{}", std::process::id());
        let key = |name: &str| HSTRING::from(format!(r"{base}\{name}"));
        let startup = Startup { run: key("Run"), approved: key("Approved"), own: key("Own") };
        let (old, new) = (Path::new(r"C:\old folder\panel.exe"), Path::new(r"C:\new\panel.exe"));
        let entry = || read(&startup.run, VALUE).unwrap();

        assert!(!startup.is_on());
        assert!(startup.begin(old).unwrap(), "the first start turns it on");
        assert!(startup.is_on());
        assert_eq!(entry(), Some(command(old).unwrap()));
        assert!(!startup.begin(new).unwrap());
        assert_eq!(entry(), Some(command(new).unwrap()), "a new version takes over");

        startup.turn(false, new).unwrap();
        assert!(!startup.is_on());
        assert!(!startup.begin(new).unwrap());
        assert!(!startup.is_on(), "off stays off");

        startup.turn(true, new).unwrap();
        write(&startup.approved, VALUE, REG_BINARY, &[3, 0, 0, 0]).unwrap();
        assert!(!startup.is_on(), "turned off in Windows");
        startup.begin(old).unwrap();
        assert!(!startup.is_on());
        startup.turn(true, new).unwrap();
        assert!(startup.is_on());

        startup.remove().unwrap();
        startup.remove().unwrap();
        assert!(!startup.is_on() && read(&startup.own, CHOICE).unwrap().is_none());
        found(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(&base)) }).unwrap();
        assert!(command(Path::new(&"x".repeat(300))).is_err());
    }
}
