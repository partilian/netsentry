//! The list of programs whose connections cause no alarm.
//!
//! It is a file next to the service, one path per line. Only administrators can write
//! there, so a program cannot put itself on the list unnoticed.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use netsentry::blocking::{installed_program, same_path};

use crate::firewall::full_path;

pub const FILE: &str = "trusted.txt";

fn file() -> Result<PathBuf> {
    Ok(installed_program().context("the Program Files folder is unknown")?.with_file_name(FILE))
}

pub fn trusted() -> Result<Vec<String>> {
    read(&file()?)
}

/// Returns the full path of the program.
pub fn trust(program: &Path) -> Result<String> {
    let path = full_path(program)?;
    change(&file()?, |list| {
        if !list.iter().any(|p| same_path(p, &path)) {
            list.push(path.clone());
        }
    })?;
    Ok(path)
}

/// Says whether the program was trusted. Its file may be gone by now.
pub fn untrust(program: &Path) -> Result<bool> {
    let path = full_path(program).unwrap_or_else(|_| program.to_string_lossy().into_owned());
    let mut found = false;
    change(&file()?, |list| {
        found = list.iter().any(|p| same_path(p, &path));
        list.retain(|p| !same_path(p, &path));
    })?;
    Ok(found)
}

fn read(file: &Path) -> Result<Vec<String>> {
    match std::fs::read_to_string(file) {
        Ok(text) => Ok(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(Into::into).collect()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", file.display())),
    }
}

fn change(file: &Path, edit: impl FnOnce(&mut Vec<String>)) -> Result<()> {
    if !file.parent().is_some_and(Path::is_dir) {
        bail!("the service is not installed; install it with \"netsentry service install\"");
    }
    let old = read(file)?;
    let mut list = old.clone();
    edit(&mut list);
    if list == old {
        return Ok(());
    }
    list.sort_by_key(|p| p.to_lowercase());
    // The service reads the file every second, so it must never see half of it.
    let new = file.with_extension("new");
    let text: String = list.iter().map(|p| format!("{p}\n")).collect();
    std::fs::write(&new, text).and_then(|()| std::fs::rename(&new, file)).map_err(|e| match e.kind() {
        ErrorKind::PermissionDenied => {
            anyhow!("this needs administrator rights: run it in a terminal opened as administrator")
        }
        _ => anyhow!("cannot write {}: {e}", file.display()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_kept_in_a_file() {
        let folder = std::env::temp_dir().join(format!("netsentry-trust-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join(FILE);
        assert_eq!(read(&file).unwrap(), Vec::<String>::new());
        change(&file, |list| list.extend([r"C:\b é.exe".to_string(), r"C:\A.exe".to_string()])).unwrap();
        assert_eq!(read(&file).unwrap(), [r"C:\A.exe", r"C:\b é.exe"]);
        change(&file, |list| list.retain(|p| !same_path(p, r"c:\a.EXE"))).unwrap();
        assert_eq!(read(&file).unwrap(), [r"C:\b é.exe"]);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(change(&file, |_| {}).unwrap_err().to_string().contains("not installed"));
    }
}
