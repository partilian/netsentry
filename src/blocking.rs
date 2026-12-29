//! What the panel needs to know about blocking programs.

use std::path::{Path, PathBuf};

/// `netsentry block` exits with this when the Windows Firewall is off.
pub const EXIT_FIREWALL_OFF: u8 = 4;

/// Without these Windows loses its network or does not work at all.
const VITAL: [&str; 9] = [
    "svchost.exe",
    "lsass.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "csrss.exe",
    "smss.exe",
    "dwm.exe",
    "explorer.exe",
];

/// Whether this is a part of Windows that must not be blocked. A program elsewhere that
/// only has the name of such a part may be blocked.
pub fn is_vital(path: &str) -> bool {
    let windows = std::env::var("SystemRoot").unwrap_or(r"C:\Windows".into()).to_lowercase();
    let path = path.to_lowercase();
    let inside = path.strip_prefix(&windows).is_some_and(|rest| rest.starts_with('\\'));
    inside && VITAL.contains(&path.rsplit('\\').next().unwrap_or_default())
}

/// Windows does not tell capital letters in file names from small ones.
pub fn same_path(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Where the service is installed. Only administrators can write there.
pub fn installed_program() -> Option<PathBuf> {
    let base = std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles"))?;
    Some(Path::new(&base).join("NetSentry").join("netsentry.exe"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_parts_of_windows_are_vital() {
        let windows = std::env::var("SystemRoot").unwrap();
        assert!(is_vital(&format!(r"{windows}\System32\SVCHOST.exe")));
        assert!(is_vital(&format!(r"{}\explorer.exe", windows.to_uppercase())));
        assert!(!is_vital(&format!(r"{windows}\System32\curl.exe")));
        assert!(!is_vital(&format!(r"{windows}Fake\svchost.exe")));
        assert!(!is_vital(r"C:\Temp\svchost.exe"));
    }
}
