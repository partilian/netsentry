//! Known mining pools and the addresses they are behind.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::Path;

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::NetworkManagement::Dns::*;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows::core::{PCWSTR, PWSTR, s, w};

/// Domains of public pools. Every name under them counts too.
const DOMAINS: &[&str] = &[
    "2miners.com",
    "antpool.com",
    "braiins.com",
    "c3pool.com",
    "c3pool.org",
    "ckpool.org",
    "dwarfpool.com",
    "ethermine.org",
    "f2pool.com",
    "flypool.org",
    "hashvault.pro",
    "herominers.com",
    "kryptex.network",
    "miningocean.org",
    "miningpoolhub.com",
    "minexmr.com",
    "minergate.com",
    "monerohash.com",
    "moneroocean.stream",
    "nanopool.org",
    "nicehash.com",
    "poolin.com",
    "prohashing.com",
    "slushpool.com",
    "supportxmr.com",
    "unmineable.com",
    "viabtc.com",
    "viabtc.io",
    "woolypooly.com",
    "xmrpool.eu",
    "zergpool.com",
    "zpool.ca",
];

/// Servers that miners connect to, looked up only with --resolve-pools.
const SERVERS: &[&str] = &[
    "eth.2miners.com",
    "gulf.moneroocean.stream",
    "pool.hashvault.pro",
    "pool.supportxmr.com",
    "stratum.braiins.com",
    "xmr-asia1.nanopool.org",
    "xmr-eu1.nanopool.org",
    "xmr-us-east1.nanopool.org",
    "xmr.2miners.com",
];

pub const PORTS: &[u16] = &[3333, 4444, 5555, 14444];

pub struct Pools {
    domains: BTreeSet<String>,
    servers: BTreeSet<String>,
    addresses: HashMap<IpAddr, String>,
    pub ports: BTreeSet<u16>,
}

impl Default for Pools {
    fn default() -> Self {
        Pools {
            domains: DOMAINS.iter().map(|d| d.to_string()).collect(),
            servers: SERVERS.iter().map(|d| d.to_string()).collect(),
            addresses: HashMap::new(),
            ports: PORTS.iter().copied().collect(),
        }
    }
}

impl Pools {
    pub fn load(&mut self, path: &Path) -> Result<()> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        self.add_list(&text).with_context(|| format!("in {}", path.display()))
    }

    /// One domain or IP address per line; `#` starts a comment.
    fn add_list(&mut self, text: &str) -> Result<()> {
        for (number, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let entry = line.split('#').next().unwrap_or_default().trim().trim_end_matches('.').to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if let Ok(ip) = entry.parse::<IpAddr>() {
                self.addresses.insert(ip.to_canonical(), entry);
                continue;
            }
            let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
            if !entry.contains('.') || entry.starts_with('.') || !entry.chars().all(valid) {
                bail!("line {}: \"{entry}\" is neither a domain nor an IP address", number + 1);
            }
            self.servers.insert(entry.clone());
            self.domains.insert(entry);
        }
        Ok(())
    }

    /// The pool domain that a host name belongs to.
    fn domain_of(&self, host: &str) -> Option<&str> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = host.as_str();
        loop {
            if let Some(domain) = self.domains.get(rest) {
                return Some(domain);
            }
            rest = rest.split_once('.')?.1;
        }
    }

    pub fn name_of(&self, ip: IpAddr) -> Option<&str> {
        self.addresses.get(&ip.to_canonical()).map(String::as_str)
    }

    /// Adds the addresses of pools that this computer looked up recently. Reads the
    /// Windows DNS cache only, nothing is sent to the network. An error means that only
    /// the names on the list were checked, not every name under their domains.
    pub fn add_from_dns_cache(&mut self) -> Result<()> {
        let mut names: BTreeSet<String> = self.domains.union(&self.servers).cloned().collect();
        let listed = cached_names();
        if let Ok(cached) = &listed {
            names.extend(cached.iter().filter(|name| self.domain_of(name).is_some()).cloned());
        }
        for name in names {
            for ip in cached_addresses(&name) {
                // Blocked names often resolve to 0.0.0.0 or to a local address.
                if crate::net::is_public(ip) {
                    self.addresses.insert(ip, name.clone());
                }
            }
        }
        listed.map(|_| ())
    }

    /// Remembers the addresses if the name belongs to a pool.
    pub fn add_answer(&mut self, name: &str, addresses: &[IpAddr]) {
        if self.domain_of(name).is_some() {
            for ip in addresses.iter().filter(|ip| crate::net::is_public(**ip)) {
                self.addresses.insert(*ip, name.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }

    /// Asks DNS for the addresses of known pool servers. Returns how many names resolved.
    pub fn resolve(&mut self) -> usize {
        let lookups: Vec<_> = (self.servers.iter().cloned())
            .map(|host| {
                std::thread::spawn(move || {
                    let found: Vec<IpAddr> = (host.as_str(), 0)
                        .to_socket_addrs()
                        .map(|list| list.map(|a| a.ip().to_canonical()).collect())
                        .unwrap_or_default();
                    (host, found)
                })
            })
            .collect();
        let mut resolved = 0;
        for (host, found) in lookups.into_iter().filter_map(|t| t.join().ok()) {
            let found: Vec<_> = found.into_iter().filter(|ip| crate::net::is_public(*ip)).collect();
            resolved += usize::from(!found.is_empty());
            for ip in found {
                self.addresses.insert(ip, host.clone());
            }
        }
        resolved
    }
}

#[repr(C)]
struct CacheEntry {
    next: *mut CacheEntry,
    name: PWSTR,
    kind: u16,
    data_length: u16,
    flags: u32,
}

/// Names in the DNS cache of Windows. The function behind this is not documented by
/// Microsoft, so it is looked up at run time and its absence is an ordinary error.
fn cached_names() -> Result<BTreeSet<String>> {
    type GetTable = unsafe extern "system" fn(*mut *mut CacheEntry) -> i32;
    let mut names = BTreeSet::new();
    // SAFETY: the signature and the entry layout match dnsapi.dll. Each entry and its
    // name are read before they are freed, and each is freed once.
    unsafe {
        let library = LoadLibraryExW(w!("dnsapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)?;
        let Some(function) = GetProcAddress(library, s!("DnsGetCacheDataTable")) else {
            bail!("this version of Windows does not show its DNS cache");
        };
        let get_table: GetTable = std::mem::transmute(function);
        let mut entry: *mut CacheEntry = std::ptr::null_mut();
        if get_table(&mut entry) == 0 {
            // Recent versions of Windows refuse, even to the system account.
            bail!("Windows did not list all names in it");
        }
        while !entry.is_null() {
            let next = (*entry).next;
            if !(*entry).name.is_null() {
                names.insert((*entry).name.to_string().unwrap_or_default());
                DnsFree(Some((*entry).name.0.cast()), DnsFreeFlat);
            }
            DnsFree(Some(entry.cast()), DnsFreeFlat);
            entry = next;
        }
    }
    Ok(names)
}

fn cached_addresses(host: &str) -> Vec<IpAddr> {
    let wide: Vec<u16> = host.encode_utf16().chain([0]).collect();
    let mut result = Vec::new();
    let cache_only = DNS_QUERY_NO_WIRE_QUERY;
    // Windows keeps the answers for getaddrinfo, which most programs use, apart from plain
    // ones. Only a query with the same options finds them; IPv4 comes as mapped addresses.
    let as_programs_ask = cache_only | DNS_QUERY_DUAL_ADDR | DNS_QUERY_ADDRCONFIG;
    for (kind, options) in
        [(DNS_TYPE_A, cache_only), (DNS_TYPE_AAAA, cache_only), (DNS_TYPE_AAAA, as_programs_ask)]
    {
        let mut records: *mut DNS_RECORDA = std::ptr::null_mut();
        // SAFETY: the name ends with zero, and the record list is freed after the last use.
        unsafe {
            let status = DnsQuery_W(PCWSTR(wide.as_ptr()), kind, options, None, &mut records, None);
            if status == ERROR_SUCCESS {
                let mut record = records;
                while !record.is_null() {
                    let data = &(*record).Data;
                    if (*record).wType == DNS_TYPE_A.0 {
                        result.push(Ipv4Addr::from(data.A.IpAddress.to_ne_bytes()).into());
                    } else if (*record).wType == DNS_TYPE_AAAA.0 {
                        result.push(Ipv6Addr::from(data.AAAA.Ip6Address.IP6Byte).to_canonical());
                    }
                    record = (*record).pNext;
                }
            }
            if !records.is_null() {
                DnsFree(Some(records.cast()), DnsFreeRecordList);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_whole_labels_only() {
        let pools = Pools::default();
        assert_eq!(pools.domain_of("XMR-eu1.NanoPool.org."), Some("nanopool.org"));
        assert_eq!(pools.domain_of("nanopool.org"), Some("nanopool.org"));
        assert_eq!(pools.domain_of("notnanopool.org"), None);
        assert_eq!(pools.domain_of("nanopool.org.example.com"), None);
    }

    #[test]
    fn reads_own_list() {
        let mut pools = Pools::default();
        pools.add_list("\u{feff}# mine\nPool.Example.net  # test\n\n203.0.113.7\n").unwrap();
        assert_eq!(pools.domain_of("eu.pool.example.net"), Some("pool.example.net"));
        assert_eq!(pools.name_of("203.0.113.7".parse().unwrap()), Some("203.0.113.7"));
    }

    #[test]
    fn remembers_answers_for_pools_only() {
        let mut pools = Pools::default();
        let ip: IpAddr = "8.8.4.4".parse().unwrap();
        pools.add_answer("www.example.com", &[ip]);
        assert_eq!(pools.name_of(ip), None);
        pools.add_answer("Rx.Unmineable.com", &[ip, "0.0.0.0".parse().unwrap()]);
        assert_eq!(pools.name_of(ip), Some("rx.unmineable.com"));
        assert_eq!(pools.name_of("0.0.0.0".parse().unwrap()), None);
    }

    #[test]
    fn rejects_bad_lines() {
        for text in ["localhost", "https://pool.example.net", "pool.example.net:3333", ".com"] {
            assert!(Pools::default().add_list(text).is_err(), "{text}");
        }
    }
}
