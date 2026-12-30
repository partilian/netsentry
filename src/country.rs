//! The country of an address, from a database inside the program. Nothing is asked over
//! the network. `tools/countries.py` builds the database.

use std::net::IpAddr;

static DATA: &[u8] = include_bytes!("../data/countries.bin");
/// "DE Germany" on every line
static NAMES: &str = include_str!("../data/country-names.txt");

/// The two letters of a country, such as "DE".
pub fn code(ip: IpAddr) -> Option<&'static str> {
    let ip = ip.to_canonical();
    if is_local(ip) {
        return None;
    }
    let [countries, v4, v6] = [number(0, 2), number(2, 4), number(6, 4)].map(|n| n as usize);
    let v4_starts = 10 + countries * 2;
    let v6_starts = v4_starts + v4 * 5;
    let country = match ip {
        IpAddr::V4(ip) => find(v4_starts, v4, 4, u32::from(ip).into()),
        IpAddr::V6(ip) => find(v6_starts, v6, 8, (u128::from(ip) >> 64) as u64),
    };
    let at = 10 + usize::from(country) * 2;
    (country > 0).then(|| str::from_utf8(&DATA[at..at + 2]).ok()).flatten()
}

/// The country in words, or its two letters if the name is missing.
pub fn name(ip: IpAddr) -> Option<&'static str> {
    let code = code(ip)?;
    let line = NAMES.lines().find(|line| line.starts_with(code));
    Some(line.and_then(|line| line.get(3..)).unwrap_or(code))
}

/// Whether the address belongs to this computer or the network around it.
pub fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            // 100.64.0.0/10 is the inside of a provider's network.
            let shared = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast()
                || ip.is_unspecified() || shared
        }
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_unique_local() || ip.is_unicast_link_local()
        }
    }
}

fn number(at: usize, size: usize) -> u64 {
    DATA[at..at + size].iter().rev().fold(0, |sum, byte| sum << 8 | u64::from(*byte))
}

/// The country of the last range that starts at `address` or before it. The first range
/// starts at 0, so there always is one.
fn find(starts: usize, count: usize, size: usize, address: u64) -> u8 {
    let (mut low, mut high) = (0, count);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if number(starts + middle * size, size) <= address { low = middle } else { high = middle }
    }
    DATA[starts + count * size + low]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(ip: &str) -> Option<&'static str> {
        code(ip.parse().unwrap())
    }

    #[test]
    fn addresses_have_countries() {
        // Networks of national registries and universities, which hardly ever move
        assert_eq!(of("193.0.6.139"), Some("NL"));
        assert_eq!(of("130.149.7.201"), Some("DE"));
        assert_eq!(of("133.11.0.1"), Some("JP"));
        assert_eq!(of("::ffff:133.11.0.1"), Some("JP"));
        assert_eq!(of("2001:67c:2e8:22::c100:68b"), Some("NL"));
        assert_eq!(name("133.11.0.1".parse().unwrap()), Some("Japan"));
    }

    #[test]
    fn local_and_reserved_addresses_have_none() {
        for ip in ["10.1.2.3", "192.168.0.1", "172.31.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.251", "::1",
            "fe80::1", "fd00::1", "ff02::fb", "::ffff:10.0.0.1"] {
            assert!(is_local(ip.parse().unwrap()), "{ip}");
            assert_eq!(of(ip), None, "{ip}");
        }
        for ip in ["0.0.0.0", "255.255.255.255", "240.0.0.1", "203.0.113.5", "2001:db8::1", "ffff::"] {
            assert_eq!(of(ip), None, "{ip}");
        }
        assert!(!is_local("100.128.0.1".parse().unwrap()) && !is_local("172.32.0.1".parse().unwrap()));
    }

    #[test]
    fn the_database_is_whole() {
        let [countries, v4, v6] = [number(0, 2), number(2, 4), number(6, 4)].map(|n| n as usize);
        assert_eq!(DATA.len(), 10 + countries * 2 + v4 * 5 + v6 * 9);
        for (starts, count, size) in [(10 + countries * 2, v4, 4), (10 + countries * 2 + v4 * 5, v6, 8)] {
            assert_eq!(number(starts, size), 0);
            assert!((1..count).all(|i| number(starts + (i - 1) * size, size) < number(starts + i * size, size)));
            assert!(DATA[starts + count * size..][..count].iter().all(|c| usize::from(*c) < countries));
        }
        for i in 1..countries {
            let code = str::from_utf8(&DATA[10 + i * 2..12 + i * 2]).unwrap();
            assert!(NAMES.lines().any(|line| line.starts_with(&format!("{code} "))), "{code} has no name");
        }
    }
}
