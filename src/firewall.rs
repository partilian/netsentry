//! Blocks programs with rules of the Windows Firewall.
//!
//! Our rules carry a group name, so that rules of others are never touched. Changing them
//! goes through the firewall itself and needs administrator rights. Reading them that way
//! is slow, so the list of blocked programs comes from the registry, where Windows keeps
//! the rules in the format that MS-GPFAS describes.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use netsentry::blocking::{is_vital, same_path};
use windows::Win32::Foundation::{E_ACCESSDENIED, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::*;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx};
use windows::Win32::System::Registry::*;
use windows::core::{BSTR, PWSTR, w};

use crate::net;
use crate::process::Processes;

const GROUP: &str = "NetSentry";

#[derive(Clone, Debug, PartialEq)]
struct Rule {
    name: String,
    path: String,
    outgoing: bool,
    active: bool,
}

/// What came of a wish to block a program.
#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// With the full path of the program
    Blocked(String),
    FirewallOff,
}

pub fn block(path: &Path) -> Result<Outcome> {
    let path = full_path(path)?;
    if is_vital(&path) {
        bail!("{path} is a part of Windows that the network or the desktop needs");
    }
    let policy = policy()?;
    if !is_effective(&policy)? {
        return Ok(Outcome::FirewallOff);
    }
    // Blocking twice must not leave rules twice.
    remove(&policy, |rule| same_path(&rule.path, &path))?;
    for outgoing in [true, false] {
        if let Err(error) = add(&policy, &path, outgoing) {
            let _ = remove(&policy, |rule| same_path(&rule.path, &path));
            return Err(error);
        }
    }
    close_connections(&path);
    Ok(Outcome::Blocked(path))
}

/// Says whether the program was blocked. Its file may be gone by now.
pub fn unblock(path: &Path) -> Result<bool> {
    let path = full_path(path).unwrap_or_else(|_| path.to_string_lossy().into_owned());
    Ok(remove(&policy()?, |rule| same_path(&rule.path, &path))? > 0)
}

pub fn unblock_all() -> Result<usize> {
    if rules()?.is_empty() { Ok(0) } else { remove(&policy()?, |_| true) }
}

/// Programs that our rules block.
pub fn blocked() -> Result<Vec<String>> {
    let mut paths: Vec<_> = rules()?.into_iter().filter(|r| r.outgoing && r.active).map(|r| r.path).collect();
    paths.sort_by_key(|p| p.to_lowercase());
    paths.dedup_by(|a, b| same_path(a, b));
    Ok(paths)
}

/// Keeps the list of blocked programs and reads it again only after a change.
#[derive(Default)]
pub struct BlockedList {
    changed: Option<u64>,
    paths: Vec<String>,
}

impl BlockedList {
    pub fn get(&mut self) -> Result<Vec<String>> {
        let changed = Key::open()?.changed()?;
        if self.changed != Some(changed) {
            self.paths = blocked()?;
            self.changed = Some(changed);
        }
        Ok(self.paths.clone())
    }
}

/// The path that Windows reports for a running program: without links and short names.
pub fn full_path(path: &Path) -> Result<String> {
    let full = path.canonicalize().with_context(|| format!("cannot find {}", path.display()))?;
    if !full.is_file() {
        bail!("{} is not a program", path.display());
    }
    let full = full.to_str().context("the path has characters that are not Unicode")?;
    Ok(match full.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => full.strip_prefix(r"\\?\").unwrap_or(full).to_string(),
    })
}

fn policy() -> Result<INetFwPolicy2> {
    // SAFETY: plain COM calls. Initializing again on the same thread does no harm.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).map_err(explain)
    }
}

/// Whether the firewall is on in all networks that are connected now.
fn is_effective(policy: &INetFwPolicy2) -> Result<bool> {
    // SAFETY: plain COM calls.
    unsafe {
        let current = policy.CurrentProfileTypes().map_err(explain)?;
        for profile in [NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC] {
            if current & profile.0 != 0 && !policy.get_FirewallEnabled(profile).map_err(explain)?.as_bool() {
                return Ok(false);
            }
        }
        if policy.LocalPolicyModifyState().map_err(explain)? == NET_FW_MODIFY_STATE_GP_OVERRIDE {
            bail!("the policy of your organization does not let rules of this computer work");
        }
    }
    Ok(true)
}

fn add(policy: &INetFwPolicy2, path: &str, outgoing: bool) -> Result<()> {
    let (word, direction) = if outgoing { ("out", NET_FW_RULE_DIR_OUT) } else { ("in", NET_FW_RULE_DIR_IN) };
    // SAFETY: plain COM calls.
    unsafe {
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).map_err(explain)?;
        let fill = || -> windows::core::Result<()> {
            rule.SetName(&BSTR::from(format!("NetSentry block {word}: {path}")))?;
            rule.SetDescription(&BSTR::from("Made by NetSentry. To undo it, use NetSentry or delete both rules."))?;
            rule.SetApplicationName(&BSTR::from(path))?;
            rule.SetGrouping(&BSTR::from(GROUP))?;
            rule.SetDirection(direction)?;
            rule.SetAction(NET_FW_ACTION_BLOCK)?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetEnabled(VARIANT_TRUE)?;
            policy.Rules()?.Add(&rule)
        };
        fill().map_err(explain)
    }
}

/// Removes those of our rules that `which` picks, and returns how many.
fn remove(policy: &INetFwPolicy2, which: impl Fn(&Rule) -> bool) -> Result<usize> {
    let mut count = 0;
    for rule in rules()?.iter().filter(|r| which(r)) {
        // SAFETY: plain COM calls. The names are ours and contain the path.
        unsafe { policy.Rules().and_then(|all| all.Remove(&BSTR::from(rule.name.as_str()))) }.map_err(explain)?;
        count += 1;
    }
    Ok(count)
}

/// The firewall silences open connections. Closing them lets the program notice at once.
/// Windows can do that for IPv4 only.
fn close_connections(path: &str) {
    let mut processes = Processes::default();
    for connection in net::snapshot().map(|s| s.connections).unwrap_or_default() {
        if processes.get(connection.pid).path.is_some_and(|p| same_path(&p, path)) {
            net::close(&connection);
        }
    }
}

fn explain(error: windows::core::Error) -> anyhow::Error {
    if error.code() == E_ACCESSDENIED {
        anyhow!("this needs administrator rights: run it in a terminal opened as administrator")
    } else {
        anyhow!("the Windows Firewall refused: {error}")
    }
}

/// The registry key with the rules, closed at the end.
struct Key(HKEY);

impl Key {
    fn open() -> Result<Key> {
        let path = w!(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
        let mut key = HKEY::default();
        // SAFETY: Windows writes the handle.
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &mut key) }
            .ok()
            .context("cannot read the rules of the Windows Firewall")?;
        Ok(Key(key))
    }

    /// The time of the last change, and the sizes of the longest name and value.
    fn info(&self) -> Result<(u64, u32, u32)> {
        let (mut name, mut value, mut time) = (0, 0, FILETIME::default());
        // SAFETY: Windows writes the numbers we ask for.
        unsafe {
            RegQueryInfoKeyW(
                self.0,
                PWSTR::null(),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(&mut name),
                Some(&mut value),
                None,
                Some(&mut time),
            )
        }
        .ok()?;
        Ok(((time.dwHighDateTime as u64) << 32 | time.dwLowDateTime as u64, name, value))
    }

    fn changed(&self) -> Result<u64> {
        Ok(self.info()?.0)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and is closed once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

/// Our own rules.
fn rules() -> Result<Vec<Rule>> {
    let key = Key::open()?;
    let (_, longest_name, longest_value) = key.info()?;
    // Some space for rules that somebody adds just now.
    let mut name = vec![0u16; longest_name as usize + 256];
    let mut value = vec![0u16; longest_value as usize / 2 + 4096];
    let mut rules = Vec::new();
    for index in 0.. {
        let (mut name_length, mut bytes) = (name.len() as u32, value.len() as u32 * 2);
        // SAFETY: the lengths tell Windows the sizes of the buffers.
        let result = unsafe {
            let data = Some(value.as_mut_ptr().cast());
            RegEnumValueW(key.0, index, PWSTR(name.as_mut_ptr()), &mut name_length, None, None, data, Some(&mut bytes))
        };
        if result == ERROR_NO_MORE_ITEMS {
            break;
        }
        if result != ERROR_SUCCESS {
            result.ok().context("cannot read a rule of the Windows Firewall")?;
        }
        rules.extend(parse(&String::from_utf16_lossy(&value[..bytes as usize / 2])));
    }
    Ok(rules)
}

/// Reads "v2.32|Action=Block|Active=TRUE|Dir=Out|App=C:\a.exe|Name=...|EmbedCtxt=NetSentry|".
fn parse(text: &str) -> Option<Rule> {
    let field = |name: &str| text.split('|').find_map(|part| part.strip_prefix(name)?.strip_prefix('='));
    if field("EmbedCtxt") != Some(GROUP) || field("Action") != Some("Block") {
        return None;
    }
    Some(Rule {
        name: field("Name")?.into(),
        path: field("App")?.into(),
        outgoing: field("Dir") == Some("Out"),
        active: field("Active") == Some("TRUE"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    #[test]
    fn reads_only_our_rules() {
        let ours = r"v2.32|Action=Block|Active=TRUE|Dir=Out|App=C:\a b.exe|Name=NetSentry block out: C:\a b.exe|EmbedCtxt=NetSentry|";
        let name = r"NetSentry block out: C:\a b.exe".to_string();
        assert_eq!(parse(ours), Some(Rule { name, path: r"C:\a b.exe".into(), outgoing: true, active: true }));
        assert!(!parse(&ours.replace("TRUE", "FALSE")).unwrap().active);
        assert_eq!(parse(&ours.replace("=NetSentry|", "=Other|")), None);
        assert_eq!(parse(&ours.replace("Block", "Allow")), None);
        assert_eq!(parse(r"v2.10|Action=Block|Active=TRUE|Dir=In|App=C:\vlc.exe|Name=VLC|"), None);
    }

    #[test]
    fn list_of_this_computer_can_be_read() {
        let mut list = BlockedList::default();
        assert_eq!(list.get().unwrap(), blocked().unwrap());
        assert_eq!(list.get().unwrap(), blocked().unwrap());
    }

    #[test]
    fn refuses_what_cannot_be_blocked() {
        let windows = std::env::var("SystemRoot").unwrap();
        let error = |path: &str| block(Path::new(path)).unwrap_err().to_string();
        assert!(error(&format!(r"{windows}\System32\svchost.exe")).contains("part of Windows"));
        assert!(error(&windows).contains("not a program"));
        assert!(error(r"C:\no such file.exe").contains("cannot find"));
    }

    /// Needs administrator rights and the internet.
    #[test]
    #[ignore]
    fn blocks_a_program_and_undoes_it() {
        let folder = std::env::temp_dir().join(format!("netsentry-test-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let curl = folder.join("blocked curl.exe");
        std::fs::copy(Path::new(&std::env::var("SystemRoot").unwrap()).join(r"System32\curl.exe"), &curl).unwrap();
        /// Whatever happens, no rule and no file stays behind.
        struct Clean<'a>(&'a Path, Option<std::process::Child>);
        impl Drop for Clean<'_> {
            fn drop(&mut self) {
                if let Some(open) = &mut self.1 {
                    let _ = open.kill();
                    let _ = open.wait();
                }
                let _ = unblock(self.0);
                let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
            }
        }
        let mut clean = Clean(&curl, None);
        let connects = || {
            let mut command = Command::new(&curl);
            command.args(["-s", "-o", "NUL", "--connect-timeout", "8", "https://github.com"]);
            command.status().unwrap().success()
        };
        assert!(connects(), "no internet");

        // A download that would take minutes
        let open = Command::new(&curl)
            .args(["-s", "-o", "NUL", "--limit-rate", "100k", "https://speed.cloudflare.com/__down?bytes=50000000"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let open = clean.1.insert(open);
        std::thread::sleep(Duration::from_secs(3));
        assert!(open.try_wait().unwrap().is_none(), "the download ended too early");

        let Outcome::Blocked(path) = block(&curl).unwrap() else { panic!("the firewall is off") };
        let blocked_now = || blocked().unwrap().iter().any(|p| same_path(p, &path));
        assert!(blocked_now());
        block(&curl).unwrap();
        assert_eq!(rules().unwrap().iter().filter(|r| same_path(&r.path, &path)).count(), 2);
        assert!(!connects(), "a new connection got through");
        std::thread::sleep(Duration::from_secs(2));
        let ended = open.try_wait().unwrap().is_some();
        println!("the open connection was closed: {ended}");

        assert!(unblock(&curl).unwrap());
        assert!(!unblock(&curl).unwrap());
        assert!(!blocked_now());
        assert!(connects(), "still blocked");
        assert!(ended, "the open connection stayed");
    }
}
