# NetSentry

NetSentry shows which program is behind every network connection of a Windows
computer and points out connections to mining pools.

This is the first step: a console collector. It only reads and never blocks
anything. The background service, the side panel, alerts, history and blocking
are not written yet.

## Commands

| Command | Shows | Administrator |
| --- | --- | --- |
| `netsentry connections` | TCP connections: program, PID, direction, addresses, state, path | no |
| `netsentry ports` | Open TCP and UDP ports, and whether they listen beyond this computer | no |
| `netsentry traffic --seconds 10` | Bytes sent and received per program, TCP and UDP | yes |
| `netsentry check` | Only connections to mining pools or mining ports | no |

`connections` and `traffic` leave out traffic within the computer; `--all`
includes it. Without administrator rights some system processes have a name but
no path.

`check` exits with 0 when it finds nothing, 3 when it finds something and 1 on
an error, so scripts can use it.

## How pools are recognized

| Sign | Risk |
| --- | --- |
| The address belongs to a known pool | high |
| The same, but on port 80 or 443: may be a visit to its site | medium |
| Outgoing connection to the internet on port 3333, 4444, 5555 or 14444 | medium |

A connection has an address but no name. NetSentry therefore looks for pool
names in the DNS cache of Windows, which sends nothing to the network. Recent
versions of Windows list the whole cache to administrators only. Without these
rights NetSentry prints a warning and asks the cache about the main pool names.

The cache forgets names after a while, so a miner that has been connected for
hours may be missed. These options help:

- `--resolve-pools` asks DNS for the addresses of known pools. Your DNS server
  sees those names, and a company network may raise an alarm about them.
- `--pools FILE` adds your own domains and IP addresses, one per line. `#`
  starts a comment.
- `--mining-ports 3333,7777` replaces the list of ports.

## Limits

- The built-in pool list is short. A private pool or a proxy on an unusual port
  is not recognized.
- Windows does not record who opened a connection. One on a port that this
  computer listens on counts as incoming.
- Connections that open and close between two runs are not seen, except by
  `traffic` while it measures.
- Windows does not list remote addresses for UDP. Only `traffic` sees them.
- `ports` does not look at the firewall, which may block a port shown as
  reachable from the network.

## Build

Install Rust and run:

```
cargo build --release
```

The program is `target\release\netsentry.exe`. The versions of `windows` and
`ferrisetw` are held back so that the GNU toolchain works without MinGW.

```
cargo test
cargo test -- --ignored
```

The second command checks the traffic counter against transfers of a known size
and needs a terminal opened as administrator.
