# NetSentry

NetSentry shows which program is behind every network connection of a Windows
computer and points out connections to mining pools.

There are console commands, a background service that collects all the time, and
a panel at the edge of the screen that notifies you of suspicious connections.
You can block a program with the Windows Firewall and undo it; NetSentry never
blocks anything by itself. The service remembers for 7 days who talked to whom.
Every address on the internet comes with its country, without asking anybody online.

**[partilian.github.io/netsentry](https://partilian.github.io/netsentry/)** has a demo that
you can alarm, and the [user guide](https://partilian.github.io/netsentry/guide.html).

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/panel-dark.png"><img src="docs/panel-light.png" alt="The panel: a list of programs with a suspicious one on top, and the details of its connection" width="704"></picture>

The programs and addresses in the picture are invented.

This is an early version for Windows 11.

## Start

1. Download the zip file from the
   [release page](https://github.com/partilian/netsentry/releases/latest) and
   unpack it.
2. Open a terminal as administrator in that folder and run
   `.\netsentry.exe service install`.
3. Start `netsentry-panel.exe`.

The programs are not signed, so Windows may warn about an unknown publisher. The
release page shows the SHA-256 of the file; compare it with
`Get-FileHash <file>`. You can also [build](#build) the programs yourself.

## Commands

| Command | Shows | Administrator |
| --- | --- | --- |
| `netsentry connections` | TCP connections: program, PID, direction, addresses, state, path | no |
| `netsentry ports` | Open TCP and UDP ports, and whether they listen beyond this computer | no |
| `netsentry traffic --seconds 10` | Bytes sent and received per program, TCP and UDP | yes |
| `netsentry check` | Only connections to mining pools or mining ports | no |
| `netsentry block FILE` | Blocks all connections of a program | yes |
| `netsentry unblock FILE` | Undoes it | yes |
| `netsentry blocked` | The programs that NetSentry has blocked | no |
| `netsentry trust FILE` | Causes no alarm for a program any more | yes |
| `netsentry untrust FILE` | Undoes it | yes |
| `netsentry trusted` | The trusted programs | no |
| `netsentry history` | Which programs talked to whom during the last 7 days | no |
| `netsentry history --program NAME` | The addresses of a program | no |
| `netsentry history clear`, `off`, `on` | Deletes the history, stops it or starts it again | yes |
| `netsentry service install` | Installs or updates the service and starts it | yes |
| `netsentry service status` | Whether the service is running | no |
| `netsentry service uninstall` | Removes the service and its files | yes |
| `netsentry watch` | What the service reports, once a second | no |
| `netsentry serve` | The same as the service, but in a terminal | for traffic |

`connections` and `traffic` leave out traffic within the computer; `--all`
includes it. Without administrator rights some system processes have a name but
no path.

`check` exits with 0 when it finds nothing, 3 when it finds something and 1 on
an error, so scripts can use it. It leaves out trusted programs and says so.

## How pools are recognized

| Sign | Risk |
| --- | --- |
| The address belongs to a known pool | high |
| The same, but on port 80 or 443: may be a visit to its site | medium |
| Outgoing connection to the internet on port 3333, 4444, 5555 or 14444 | medium |

A connection has an address but no name. NetSentry therefore looks for pool
names in the DNS cache of Windows, which sends nothing to the network. Recent
versions of Windows do not list the whole cache. NetSentry then prints a warning
and asks the cache about the main pool names only.

The service and `traffic` do better: they also see every name that programs look
up through Windows while they run, so they recognize any server of a known pool.

The cache forgets names after a while, so a miner that has been connected for
hours may be missed. These options help:

- `--resolve-pools` asks DNS for the addresses of known pools. Your DNS server
  sees those names, and a company network may raise an alarm about them.
- `--pools FILE` adds your own domains and IP addresses, one per line. `#`
  starts a comment.
- `--mining-ports 3333,7777` replaces the list of ports.

## Notifications

While the panel runs, Windows shows a notification when a program makes a
suspicious connection. A click on it opens the panel with that connection.

- Each program is announced once, and again if its risk grows from medium to high
  or after it has been calm for an hour. Several at once share a notification.
- Blocked and trusted programs are not announced.
- "Do not disturb" in Windows holds notifications back. To turn them off, use
  **Settings > System > Notifications**.

### Trusted programs

If you know why a program connects to such an address, click the connection and then
**Trust**. The program stays in the list, but it no longer causes a notification or
changes the color. Trusted programs are listed at the end of the panel with a button
to undo it.

- Trust covers all connections of one file, also later ones to known mining pools.
- The list is `trusted.txt` in the folder of the service. Windows asks for
  administrator rights to change it, so a program cannot quietly trust itself.
- `netsentry service uninstall` deletes the list.

## Blocking

`netsentry block FILE` adds two rules to the Windows Firewall, one for each
direction, and closes the open IPv4 connections of the program. In the panel,
click a connection and then **Block program**; blocked programs are listed at the
end with a button to undo it. Windows asks for administrator rights each time.

- The rules belong to one file. If an update moves the program to another folder,
  block it again.
- The rules work without NetSentry too. `netsentry service uninstall` removes them.
- Parts of Windows that the network needs, such as `svchost.exe`, cannot be blocked.
- If the Windows Firewall is off, `block` changes nothing and exits with 4.
  NetSentry does not notice when another firewall has taken its place.
- NetSentry never touches rules that it has not made.

## History

The service adds up what goes between each program and each address, and writes it
every five minutes to a file per day in `Program Files\NetSentry\history`. Each line
is a JSON object:

| Field | Meaning |
| --- | --- |
| `first`, `last` | Seconds since 1970, UTC |
| `program`, `path`, `protocol` | Who and how |
| `direction` | `out`, or `in` if the other side has opened the connection |
| `remote_ip`, `port` | The other side. For `in`, the port is the one of this computer |
| `sent`, `received` | Bytes |
| `risk`, `reason` | As in the pipe, or `null` |

- Days older than 7 are deleted. A day takes up to 64 MB, then the rest of it is not
  recorded.
- **People who are logged on to the computer may read it, for all its users,** as they
  may read the pipe. `netsentry history off` deletes it and records nothing any more.
- The history needs traffic numbers, so connections without any traffic are missing.
- A power failure loses the last five minutes.
- `netsentry service uninstall` deletes it.

## Countries

The panel, `connections`, `watch` and `history --program` show the country of an
address. It comes from a database inside the program, so NetSentry sends no address
to anybody.

- The country is where the server seems to be. Large services answer from many
  countries under one address, so take it as a hint. It never changes the risk.
- Local addresses have no country, and some others are unknown.
- The data is as old as the release. A new release brings new data.

The database is `server-country` of
[ip-location-db](https://github.com/sapics/ip-location-db), in the public domain
(PDDL). `tools/countries.py` turns it into `data/countries.bin`.

## The service

`netsentry service install` copies the program to `Program Files\NetSentry` and
starts it from there, now and with every start of Windows. The service has full
rights, so its file must be where ordinary programs cannot replace it. After a
new build, run the command again to update it.

Problems are written to `service.log` in the same folder. The log starts anew
with each start of the service. If the service fails, Windows starts it again.

The service remembers the addresses of pools that programs have looked up, so a
miner that connects while the service runs stays recognized. Other names are
dropped at once.

### The pipe

Readers such as the panel open `\\.\pipe\netsentry` for reading. Each line is a
JSON object with the whole current state, sent once a second:

| Field | Meaning |
| --- | --- |
| `version` | 1. It grows when a change breaks readers; new fields do not |
| `time_ms` | Milliseconds since 1970, UTC |
| `traffic_error` | Why there are no traffic numbers, or `null` |
| `connections` | Protocol, direction, addresses, state, PID, program, path, bytes per second, `risk` and `reason` |
| `programs` | Bytes per program since the service started, and per second |
| `ports` | Open ports, their programs and whether they are `reachable` |
| `blocked` | Files of the programs that NetSentry has blocked, or `null` if unknown |
| `trusted` | Files of the trusted programs, or `null` if unknown. Their connections keep `risk` |

`risk` is `"medium"`, `"high"` or `null`. A UDP flow is listed until it is
silent for 30 seconds. UDP that only comes in from the local network, such as
announcements of devices, is not listed but counts in the totals. Traffic within
the computer is left out.

People who are logged on to the computer may read the pipe, so they see the
connections of all its users. Nobody can write to it or open it over the
network, and the service takes no orders. Up to 16 readers can connect; a slow one misses states and does not
hold up the others.

## The panel

Start `netsentry-panel.exe`. It needs the service, and administrator rights only
to block or trust a program.

- A thin strip stays at the right edge of the main screen. It is green when all is
  calm, yellow for medium risk, red for high risk and grey without data. The icon
  near the clock has the same color. The strip grows under the cursor and goes away
  while a film, a game or a presentation fills the screen.
- A click on the strip or on the icon opens the panel: current speeds and the
  programs that have connections. A click on a program shows its connections;
  suspicious programs come first and are open already.
- An arrow to the right marks an outgoing connection, one to the left an incoming.
- The fastest programs move up every five seconds, but while the cursor is over
  the list everything keeps its place.
- A click on a connection shows the reason, the state, the PID and the file.
- The clock at the top shows the history of the last 24 hours or 7 days.
- The panel hides when the cursor leaves it, unless it is pinned.
- Colors follow the light or dark theme of Windows. Motion stops when animation
  effects are turned off in its accessibility settings.
- To quit, click the icon with the right button.

The first start of the panel also makes it start with Windows, so that notifications
always come, and says so. To change that, click the icon with the right button and
choose **Start with Windows**, or use the startup apps in the Settings of Windows. A
new version takes over when you start it once. `netsentry service uninstall` ends it
for the user who runs it.

## Limits

- The built-in pool list is short. A private pool or a proxy on an unusual port
  is not recognized.
- Windows does not record who opened a connection. One on a port that this
  computer listens on counts as incoming.
- TCP connections that open and close between two looks are not listed. Their
  bytes still count in `traffic` and in the totals of the service.
- Windows does not list remote addresses for UDP. Only `traffic` sees them.
- `ports` does not look at the firewall, which may block a port shown as
  reachable from the network.
- Windows reports traffic up to a second late. The bytes of a program that ran
  for less than that may be counted under `(exited)`.
- Programs that look names up on their own, for example over HTTPS, hide them
  from NetSentry.

## Build

Install Rust and run:

```
cargo build --release
```

The programs are `netsentry.exe` and `netsentry-panel.exe` in `target\release`.
Some libraries are held back so that the GNU toolchain works without MinGW, so
keep `Cargo.lock` and do not run `cargo update`.

A plain build contains the folder names of your computer, and with them your
Windows user name. To build a program for others, use the script, which leaves
them out and checks the result:

```
powershell -ExecutionPolicy Bypass -File build-release.ps1
```

`package.ps1` does the same and packs the programs with all licenses into a zip
file in `target\package`.

```
cargo test
cargo test -- --ignored
```

The second command checks the traffic counter against transfers of a known size,
and blocks and unblocks a copy of curl. It needs a terminal opened as
administrator and the internet.

## License

Copyright (C) 2026 partilian. NetSentry is free software under the
[GNU General Public License](LICENSE), version 2 or, at your option, any later
version. It comes without any warranty.
