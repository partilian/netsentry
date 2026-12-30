# NetSentry user guide

NetSentry shows which program is behind every network connection of a Windows
computer, and tells you when one of them looks like a miner.

This guide installs it, raises an alarm on purpose, and shows what to do about a
suspicious program. The screens have the wording of the program; the programs and
addresses on them are invented.

- [How it works](#how-it-works)
- [Install](#install)
- [Look around](#look-around)
- [Raise a harmless alarm](#raise-a-harmless-alarm)
- [Notifications](#notifications)
- [Find out about a program](#find-out-about-a-program)
- [Block a program](#block-a-program)
- [Trust a program](#trust-a-program)
- [Look back](#look-back)
- [Start with Windows](#start-with-windows)
- [Use it in scripts](#use-it-in-scripts)
- [Build it from Git](#build-it-from-git)
- [Update and remove](#update-and-remove)
- [Troubleshooting](#troubleshooting)
- [What it cannot see](#what-it-cannot-see)
- [Command reference](#command-reference)

## How it works

```
            browser.exe    mail.exe    updater-helper.exe
                     \        |        /
            Windows: connections, names, traffic
                              |
            netsentry.exe, the service: programs and risks
                              |
            netsentry-panel.exe: at the edge of the screen
```

There are two programs. `netsentry.exe` is the service, which runs in the
background with full rights, and also the commands for the terminal.
`netsentry-panel.exe` is what you see. It has no special rights and only reads what
the service reports.

NetSentry gives a connection one of two risks, or none:

| Risk | Sign |
|---|---|
| high | The address belongs to a known mining pool |
| medium | The same, but on port 80 or 443: it may be a visit to the site of the pool |
| medium | An outgoing connection to port 3333, 4444, 5555 or 14444, which pools like to use |

A connection has an address but no name. The service therefore watches the names
that programs look up through Windows, and remembers which addresses belong to pools.

Nothing leaves your computer: the service and the panel send nothing to the network.

## Install

You need Windows 11, 64-bit, and an administrator account.

**1. Download and unpack.** Take the zip file from the
[release page](https://github.com/partilian/netsentry/releases/latest), or use
PowerShell:

```
Invoke-WebRequest https://github.com/partilian/netsentry/releases/download/v0.6.0/netsentry-0.6.0-x86_64-windows.zip -OutFile netsentry.zip
Get-FileHash netsentry.zip
Expand-Archive netsentry.zip .
cd netsentry-0.6.0-x86_64-windows
```

Compare the hash with the SHA-256 on the release page. The programs are not signed, so
Windows may warn about an unknown publisher.

Put the folder in a place where it can stay. Windows will start the panel from there.

**2. Install the service.** Open a terminal as administrator in that folder. From an
ordinary PowerShell window in the folder, this opens one:

```
Start-Process powershell -Verb RunAs -ArgumentList '-NoExit', '-Command', "cd '$PWD'"
```

Then, in the new window:

```
.\netsentry.exe service install
```

![Installing the service and asking for its state](images/install.svg)

This copies the program to `Program Files\NetSentry`, where ordinary programs cannot
replace it, and starts it now and with every start of Windows.

**3. Start the panel.**

```
.\netsentry-panel.exe
```

## Look around

A thin strip appears at the right edge of the main screen, and an icon near the clock.
Both have the color of the worst risk:

| Color | Meaning |
|---|---|
| Green | All calm |
| Yellow | Medium risk |
| Red | High risk |
| Grey | No data: the service is not running |

Click the strip or the icon to open the panel.

![The panel with two suspicious programs on top](images/panel-programs.png)

- Every program is there once, with the number of its connections and its speed.
  Suspicious ones come first and are open already.
- An arrow to the right marks an outgoing connection, one to the left an incoming.
- An address on the internet has its country next to it.
- The fastest programs move up every five seconds, but while the cursor is over the
  list everything keeps its place.
- The panel hides when the cursor leaves it. The pin at the top keeps it open.
- The strip goes away while a film, a game or a presentation fills the screen.

To quit, click the icon with the right button and choose **Quit**.

## Raise a harmless alarm

You can see a finding without a miner. This command treats port 443, which every
website uses, as a mining port. It only looks, and it changes nothing:

```
.\netsentry.exe check --mining-ports 443
```

It lists your browser and everything else that is connected to a web server, with the
reason. Without the option, `check` shows the real findings only:

![Two suspicious connections, and the exit code 3](images/check.svg)

The panel and the notifications are not affected by options of commands.

## Notifications

While the panel runs, Windows shows a notification when a program makes a suspicious
connection. It names the program and the reason. A click on it opens the panel with
that connection.

- Each program is announced once. You hear about it again if its risk grows from medium
  to high, or after it has been calm for an hour.
- Several programs at once share a notification.
- Programs that you have blocked or trust are not announced.
- "Do not disturb" in Windows holds notifications back.

To turn them off, use **Settings > System > Notifications** in Windows.

## Find out about a program

Click a connection to see its details.

![Details of a connection to a mining pool](images/panel-details.png)

Medium risk is a hint, not a verdict: ordinary programs use these ports too. Ask
yourself:

- **Do you know the program?** Look at the folder under **File**. A program with the
  name of a part of Windows, but in another folder, is a bad sign.
- **Did you start it?** A miner often starts by itself and stays when you close
  everything else.
- **Is the processor busy?** Mining needs a lot of computing. Find the **PID** in the
  Task Manager.

- **Does the country make sense?** It is a hint only: large services answer from many
  countries, and a miner can use a server anywhere.

If you do not trust it, block it first and look for an answer then. NetSentry does not
remove programs; use your antivirus for that.

The command `connections` shows the same with every path:

![All connections with their programs](images/connections.svg)

## Block a program

In the panel, click a connection of the program and then **Block program**. Windows asks
for administrator rights each time, because the service itself takes no orders.

NetSentry adds two rules to the Windows Firewall, one for each direction. Everything the
program sends and receives is stopped, and its open IPv4 connections close at once.

Blocked and trusted programs are listed at the end of the panel, each with a button to
undo it:

![Blocked and trusted programs with their buttons](images/panel-lists.png)

In a terminal opened as administrator:

![Blocking a program, listing it, and undoing it](images/block.svg)

Good to know:

- The rules belong to one file. If an update moves the program to another folder, block it
  again.
- They work without NetSentry too. Removing the service removes them.
- The Windows Firewall must be on. If another firewall has taken its place, blocking may
  have no effect, and NetSentry does not notice.
- NetSentry never touches rules that it has not made.

Windows needs some of its own programs for the network. They cannot be blocked:

![svchost.exe is refused](images/refused.svg)

## Trust a program

If you know why a program connects to such an address, click the connection and then
**Trust**. The program stays in the list, but it no longer causes a notification or
changes the color.

![Trusting a program; check leaves it out](images/trust.svg)

**Trust covers everything that this file connects to, also known mining pools later on.**
Trust only what you know.

The list is the file `trusted.txt` in `Program Files\NetSentry`. Only administrators can
change it, so a program cannot quietly trust itself.

## Look back

The service remembers for 7 days which programs talked to whom. Click the clock at the top
of the panel, and choose 24 hours or 7 days.

![The history: programs with their addresses and bytes](images/panel-history.png)

- Suspicious programs come first, then those with the most bytes.
- Click a program to see its addresses. Keep the cursor on an address to see when it was
  used, and how much was sent and received.
- The service writes every five minutes, so the last minutes are missing.
- Click the clock again to return to the present.

The command does the same, and with `--program` it shows the addresses:

![The history in a terminal](images/history.svg)

**Everybody who is logged on to this computer can read the history, for all its users.** To
delete it, or to stop it for good, run one of these as administrator:

```
.\netsentry.exe history clear
.\netsentry.exe history off
```

`history on` starts it again.

## Start with Windows

The service starts with Windows. So does the panel, after you have started it once: a
notification tells you about that.

To turn it off or on, click the icon near the clock with the right button and choose
**Start with Windows**. The startup apps in the Settings of Windows work too. Once off, it
stays off.

## Use it in scripts

`check` tells the result by its exit code:

| Code | Meaning |
|---|---|
| 0 | Nothing suspicious |
| 1 | An error |
| 3 | At least one suspicious connection |

```
.\netsentry.exe check
if ($LASTEXITCODE -eq 3) { Write-Warning "Something talks to a mining pool" }
```

`watch --json` prints what the service reports, one JSON object per line, once a second.
This shows the five fastest programs:

```
$state = .\netsentry.exe watch --json --count 1 | ConvertFrom-Json
$state.programs | Sort-Object received_per_second -Descending | Select-Object -First 5 program, received_per_second
```

The fields are described in the
[README](https://github.com/partilian/netsentry#the-pipe). Your own program can read the
same lines from the pipe `\\.\pipe\netsentry`.

## Build it from Git

You need [Git](https://git-scm.com/downloads/win) and [Rust](https://rustup.rs). The GNU
toolchain of Rust is enough, without Visual Studio:

```
rustup toolchain install stable-x86_64-pc-windows-gnu
git clone --branch v0.6.0 https://github.com/partilian/netsentry
cd netsentry
cargo +stable-x86_64-pc-windows-gnu build --release --locked
```

The programs are in `target\release`. Leave out `--branch v0.6.0` to get the newest state
instead of the release. Do not run `cargo update`: some libraries are held back so that
they build without more tools.

A plain build contains folder names of your computer, and with them your Windows user
name. To give the programs to others, use the script that makes the releases. It leaves
the names out, checks the result, and packs everything into `target\package`:

```
$env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
powershell -ExecutionPolicy Bypass -File package.ps1
```

## Update and remove

To update:

1. Quit the panel: click its icon with the right button and choose **Quit**.
2. Download and unpack the new version.
3. Run `.\netsentry.exe service install` from the new folder as administrator. It replaces
   the old service and keeps your blocked and trusted programs and the history.
4. Start the new panel. From then on, Windows starts this one.

To remove everything, quit the panel and run this as administrator:

```
.\netsentry.exe service uninstall
```

It stops the service, unblocks what NetSentry has blocked, and deletes its files, the
history, the list of trusted programs and the start of the panel with Windows. Then delete the unpacked
folder.

## Troubleshooting

### The strip is grey

The panel gets no data. Open it to read the reason. If the service is not running or has
another version, run `.\netsentry.exe service install` as administrator.

### "This needs administrator rights"

The terminal was opened without them. [Install](#install) shows how to open one with them.

### The service does not start

The reason is in `C:\Program Files\NetSentry\service.log`.

### No notification comes

- The panel must be running.
- "Do not disturb" may be on.
- The panel may be turned off in **Settings > System > Notifications**.
- Each program is announced only once, see [Notifications](#notifications).

### A button says "Waiting"

Windows is asking for permission. Its window may be behind another one, or flash in the
taskbar.

### There is no button to block

The details say why. Either Windows needs the program, or it does not tell which file the
program is, as for protected processes.

### "Only the main names of pools were looked for in the DNS cache"

Recent versions of Windows do not list the whole cache. The commands then look for the main
names of pools only. The service does better, because it sees names as programs look them
up.

## What it cannot see

- The built-in list of pools is short. A private pool or a proxy on an unusual port is not
  recognized. `--pools FILE` adds your own addresses to a command, but not to the service.
- Programs that look names up on their own, for example over HTTPS, hide them from
  NetSentry.
- Connections that open and close within a second may not be listed. Their bytes still
  count.
- Traffic within the computer is left out.
- The country of an address can be wrong or unknown. It comes from a database inside the
  program, which is as old as the release. No address is sent to anybody to find it.
- Everybody who is logged on to the computer can read what the service reports and
  remembers, for all its users. It cannot be opened over the network.

## Command reference

| Command | What it does | Administrator |
|---|---|---|
| `netsentry connections` | Lists TCP connections with their programs | no |
| `netsentry ports` | Lists open ports, and whether they listen beyond this computer | no |
| `netsentry check` | Lists suspicious connections only | no |
| `netsentry traffic` | Measures bytes per program, for 10 seconds by default | yes |
| `netsentry watch` | Shows what the service reports, once a second | no |
| `netsentry block FILE` | Blocks a program | yes |
| `netsentry unblock FILE` | Undoes it | yes |
| `netsentry blocked` | Lists blocked programs | no |
| `netsentry trust FILE` | Causes no alarm for a program any more | yes |
| `netsentry untrust FILE` | Undoes it | yes |
| `netsentry trusted` | Lists trusted programs | no |
| `netsentry history` | Shows which programs talked to whom during the last days | no |
| `netsentry history clear` | Deletes the history | yes |
| `netsentry history off`, `on` | Deletes it and records nothing any more; records again | yes |
| `netsentry service install` | Installs or updates the service | yes |
| `netsentry service status` | Says whether the service runs | no |
| `netsentry service uninstall` | Removes the service and everything it made | yes |

`netsentry COMMAND --help` lists the options. These are useful:

| Option | For | Meaning |
|---|---|---|
| `--all` | `connections`, `traffic` | Includes traffic within this computer |
| `--seconds 60` | `traffic` | Measures longer |
| `--pools FILE` | `connections`, `check`, `traffic` | Adds your own domains and addresses, one per line |
| `--mining-ports 3333,7777` | the same | Replaces the list of ports |
| `--resolve-pools` | the same | Asks DNS for known pools. **Your DNS server sees those names**, and a company network may raise an alarm |
| `--days 2`, `--program NAME` | `history` | Shows fewer days; shows the addresses of a program |
| `--json` | `watch`, `history` | Prints raw data, one JSON object per line |
| `--count 1` | `watch` | Stops after so many messages |

![Open ports](images/ports.svg)

![Traffic by program](images/traffic.svg)
