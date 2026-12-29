//! Decides which connections deserve attention.

use std::net::SocketAddr;

use crate::net::{Direction, is_public};
use crate::pools::Pools;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Medium,
    High,
}

impl Risk {
    pub fn name(self) -> &'static str {
        match self {
            Risk::Medium => "medium",
            Risk::High => "HIGH",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub risk: Risk,
    pub reason: String,
}

pub fn assess(remote: SocketAddr, direction: Direction, pools: &Pools) -> Option<Finding> {
    if let Some(pool) = pools.name_of(remote.ip()) {
        // On web ports it can be a visit to the pool's site, or another site at the same address.
        return Some(if matches!(remote.port(), 80 | 443) {
            Finding { risk: Risk::Medium, reason: format!("address of mining pool {pool}, but on a web port") }
        } else {
            Finding { risk: Risk::High, reason: format!("address of mining pool {pool}") }
        });
    }
    // Ordinary programs use these ports as well, so the port alone is not proof.
    if direction == Direction::Out && is_public(remote.ip()) && pools.ports.contains(&remote.port()) {
        return Some(Finding {
            risk: Risk::Medium,
            reason: format!("port {} is common for mining pools", remote.port()),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn risk(remote: &str, direction: Direction) -> Option<Risk> {
        let dir = std::env::temp_dir().join(format!("netsentry-{}-{}", std::process::id(), remote.replace(':', "-")));
        std::fs::write(&dir, "203.0.113.7").unwrap();
        let mut pools = Pools::default();
        pools.load(&dir).unwrap();
        std::fs::remove_file(&dir).unwrap();
        assess(remote.parse().unwrap(), direction, &pools).map(|f| f.risk)
    }

    #[test]
    fn pool_address_is_high_except_on_web_ports() {
        assert_eq!(risk("203.0.113.7:10128", Direction::Out), Some(Risk::High));
        assert_eq!(risk("203.0.113.7:443", Direction::Out), Some(Risk::Medium));
    }

    #[test]
    fn port_alone_is_medium_and_only_outgoing_to_the_internet() {
        assert_eq!(risk("1.1.1.1:3333", Direction::Out), Some(Risk::Medium));
        assert_eq!(risk("1.1.1.1:4444", Direction::In), None);
        assert_eq!(risk("192.168.1.5:5555", Direction::Out), None);
        assert_eq!(risk("1.1.1.1:443", Direction::Out), None);
    }
}
