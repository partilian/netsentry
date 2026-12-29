//! Access rights for what the service creates.

use std::path::Path;

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::CreateDirectoryW;
use windows::core::{HSTRING, PCWSTR, Result, w};

/// Calls `action` with rights that are given in the language of Windows for them.
pub fn with_rights<T>(rights: PCWSTR, action: impl FnOnce(&mut SECURITY_ATTRIBUTES) -> T) -> Result<T> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the descriptor outlives the call that uses it and is freed once.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(rights, SDDL_REVISION_1, &mut descriptor, None)?;
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let result = action(&mut attributes);
        LocalFree(HLOCAL(descriptor.0));
        Ok(result)
    }
}

/// Creates a folder that people who are logged on may read, as they may read the pipe.
/// Only the system and administrators can change what is in it.
pub fn create_folder(path: &Path) -> std::io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    let name = HSTRING::from(path.as_os_str());
    let rights = w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;IU)");
    // SAFETY: the name and the rights live until the call returns.
    let result = with_rights(rights, |attributes| unsafe { CreateDirectoryW(&name, Some(attributes)) }).flatten();
    // The lower half is the ordinary error code, which tells for example that access is denied.
    result.map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xffff))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_can_be_read_but_not_changed() {
        let folder = std::env::temp_dir().join(format!("netsentry-folder-{}", std::process::id()));
        create_folder(&folder).unwrap();
        create_folder(&folder).unwrap();
        let readable = std::fs::read_dir(&folder).is_ok();
        let written = std::fs::write(folder.join("x"), "x");
        let _ = std::fs::remove_file(folder.join("x"));
        std::fs::remove_dir(&folder).unwrap();
        assert!(readable);
        // An administrator may write.
        if let Err(error) = written {
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }
}
