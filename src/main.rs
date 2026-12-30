mod client;
mod collector;
mod firewall;
mod net;
mod pools;
mod process;
mod recorder;
mod risk;
mod security;
mod server;
mod service;
mod traffic;
mod trust;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use netsentry::blocking::{EXIT_FIREWALL_OFF, same_path};
use netsentry::{country, history};

use firewall::Outcome;
use net::{Connection, Direction, Protocol};
use pools::Pools;
use process::{Processes, Program};
use risk::{Finding};
use traffic::Bytes;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List TCP connections with the program behind each
    Connections {
        /// Include connections within this computer
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        pools: PoolArgs,
    },
    /// List open ports and whether other computers can reach them
    Ports,
    /// Measure traffic per program (needs administrator rights)
    Traffic {
        /// How long to measure, in seconds; Ctrl+C ends it early
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=86400))]
        seconds: u64,
        /// Include traffic within this computer
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        pools: PoolArgs,
    },
    /// Look for connections to mining pools; exits with 3 if there are any
    Check {
        #[command(flatten)]
        pools: PoolArgs,
    },
    /// Block all connections of a program with the Windows Firewall (needs administrator rights)
    Block {
        /// The file of the program
        program: PathBuf,
    },
    /// Undo the blocking of a program (needs administrator rights)
    Unblock {
        /// The file of the program, as "netsentry blocked" shows it
        program: PathBuf,
    },
    /// List the programs that NetSentry has blocked
    Blocked,
    /// Cause no alarm for risky connections of a program (needs administrator rights)
    Trust {
        /// The file of the program
        program: PathBuf,
    },
    /// Take a program off the list of trusted ones (needs administrator rights)
    Untrust {
        /// The file of the program, as "netsentry trusted" shows it
        program: PathBuf,
    },
    /// List the trusted programs
    Trusted,
    /// Show which programs talked to whom during the last 7 days
    #[command(args_conflicts_with_subcommands = true)]
    History {
        #[command(subcommand)]
        action: Option<HistoryAction>,
        /// Only the last days
        #[arg(long, default_value_t = history::DAYS, value_parser = clap::value_parser!(u64).range(1..=history::DAYS))]
        days: u64,
        /// Show the addresses of programs with this in their name
        #[arg(long, value_name = "NAME")]
        program: Option<String>,
        /// Print the records of the service, one JSON object per line
        #[arg(long)]
        json: bool,
    },
    /// Install, remove or check the background service
    #[command(subcommand)]
    Service(ServiceCommand),
    /// Collect in this terminal instead of the service, until Ctrl+C
    Serve,
    /// Show what the service reports, once a second
    Watch {
        /// Print the raw messages, one JSON object per line
        #[arg(long)]
        json: bool,
        /// Stop after this many messages
        #[arg(long)]
        count: Option<u64>,
    },
    /// Windows starts the service with this command
    #[command(hide = true)]
    RunService,
}

#[derive(Subcommand)]
enum HistoryAction {
    /// Delete the history (needs administrator rights)
    Clear,
    /// Delete the history and record nothing any more (needs administrator rights)
    Off,
    /// Record again (needs administrator rights)
    On,
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// Copy the program to Program Files and start it as a service, or update it there
    Install,
    /// Stop the service and remove it with its files
    Uninstall,
    /// Show whether the service is running
    Status,
}

#[derive(Args)]
struct PoolArgs {
    /// File with more pool domains or IP addresses, one per line
    #[arg(long, value_name = "FILE")]
    pools: Option<PathBuf>,
    /// Ports to treat as mining ports instead of the built-in ones
    #[arg(long, value_name = "PORTS", value_delimiter = ',')]
    mining_ports: Option<Vec<u16>>,
    /// Ask DNS for the addresses of known pools (sends their names to your DNS server, can take 10 s or more)
    #[arg(long)]
    resolve_pools: bool,
}

impl PoolArgs {
    fn load(&self) -> Result<Pools> {
        let mut pools = Pools::default();
        if let Some(path) = &self.pools {
            pools.load(path)?;
        }
        if let Some(ports) = &self.mining_ports {
            pools.ports = ports.iter().copied().collect();
        }
        if self.resolve_pools && pools.resolve() == 0 {
            eprintln!("warning: no pool name resolved, DNS may be blocking them");
        }
        if let Err(error) = pools.add_from_dns_cache() {
            eprintln!("warning: only the main names of pools were looked for in the DNS cache: {error}");
        }
        Ok(pools)
    }
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Connections { all, pools } => connections(all, &pools),
        Command::Ports => ports(),
        Command::Traffic { seconds, all, pools } => measure(Duration::from_secs(seconds), all, &pools),
        Command::Check { pools } => check(&pools),
        Command::Block { program } => block(&program),
        Command::Unblock { program } => done(unblock(&program)),
        Command::Blocked => done(list(firewall::blocked(), "NetSentry has not blocked any program.")),
        Command::Trust { program } => done(trust(&program)),
        Command::Untrust { program } => done(untrust(&program)),
        Command::Trusted => done(list(trust::trusted(), "No program is trusted.")),
        Command::History { action: None, days, program, json } => done(show_history(days, program.as_deref(), json)),
        Command::History { action: Some(action), .. } => done(change_history(action)),
        Command::Service(ServiceCommand::Install) => done(service::install()),
        Command::Service(ServiceCommand::Uninstall) => done(service::uninstall()),
        Command::Service(ServiceCommand::Status) => done(service::status()),
        Command::Serve => done(server::serve_in_terminal()),
        Command::Watch { json, count } => done(client::watch(json, count)),
        Command::RunService => done(service::run()),
    };
    result.unwrap_or_else(|error| {
        eprintln!("error: {error:#}");
        ExitCode::FAILURE
    })
}

fn done(result: Result<()>) -> Result<ExitCode> {
    result.map(|()| ExitCode::SUCCESS)
}

fn block(program: &Path) -> Result<ExitCode> {
    match firewall::block(program)? {
        Outcome::Blocked(path) => {
            println!("Blocked: {path}");
            Ok(ExitCode::SUCCESS)
        }
        Outcome::FirewallOff => {
            eprintln!("error: the Windows Firewall is off, so it cannot block anything");
            Ok(ExitCode::from(EXIT_FIREWALL_OFF))
        }
    }
}

fn unblock(program: &Path) -> Result<()> {
    let was = firewall::unblock(program)?;
    println!("{}: {}", if was { "No longer blocked" } else { "Was not blocked by NetSentry" }, program.display());
    Ok(())
}

fn trust(program: &Path) -> Result<()> {
    println!("Trusted: {}", trust::trust(program)?);
    Ok(())
}

fn untrust(program: &Path) -> Result<()> {
    let was = trust::untrust(program)?;
    println!("{}: {}", if was { "No longer trusted" } else { "Was not trusted" }, program.display());
    Ok(())
}

fn list(programs: Result<Vec<String>>, nothing: &str) -> Result<()> {
    let list = programs?;
    if list.is_empty() {
        println!("{nothing}");
    }
    for path in list {
        println!("{path}");
    }
    Ok(())
}

fn change_history(action: HistoryAction) -> Result<()> {
    match action {
        HistoryAction::Clear => service::clear_history().map(|()| println!("The history is deleted.")),
        HistoryAction::Off => {
            service::turn_history(false).map(|()| println!("The history is deleted, and nothing is recorded any more."))
        }
        HistoryAction::On => service::turn_history(true).map(|()| println!("The service records the history.")),
    }
}

fn show_history(days: u64, program: Option<&str>, json: bool) -> Result<()> {
    let folder = history::folder().context("the Program Files folder is unknown")?;
    let wanted = |name: &str| program.is_none_or(|p| name.to_lowercase().contains(&p.to_lowercase()));
    if json {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let since = history::now().saturating_sub(days * 24 * 60 * 60);
        // The reader may have closed the pipe, as `more` does.
        history::read(&folder, since, |entry| {
            if wanted(&entry.program) {
                let _ = serde_json::to_string(&entry).map(|line| writeln!(out, "{line}"));
            }
        })?;
        return Ok(());
    }
    if folder.join(history::OFF).exists() {
        println!("The history is off. \"netsentry history on\" starts it.");
        return Ok(());
    }
    let mut programs = history::load(&folder, days)?;
    programs.retain(|p| wanted(&p.name));
    if programs.is_empty() {
        println!("Nothing is recorded. The service writes every five minutes.");
        return Ok(());
    }
    let risk = |totals: &history::Totals| totals.risk.clone().unwrap_or("-".into());
    if program.is_none() {
        let mut table = Table::new(&["RISK", "PROGRAM", "ADDRESSES", "LAST", "SENT", "RECEIVED", "PATH"]);
        for p in programs {
            table.row([
                risk(&p.totals),
                p.name,
                p.contacts.len().to_string(),
                history::when(p.totals.last),
                size(p.totals.sent),
                size(p.totals.received),
                p.path.unwrap_or("-".into()),
            ]);
        }
        table.print();
        return Ok(());
    }
    for p in programs {
        println!("{}\n", p.path.unwrap_or(p.name));
        let mut table = Table::new(&["RISK", "PROTO", "DIR", "ADDRESS", "PORT", "COUNTRY", "FIRST", "LAST", "SENT", "RECEIVED"]);
        for c in p.contacts {
            table.row([
                risk(&c.totals),
                c.protocol,
                c.direction,
                c.remote_ip.clone(),
                c.port.to_string(),
                country_of(&c.remote_ip),
                history::when(c.totals.first),
                history::when(c.totals.last),
                size(c.totals.sent),
                size(c.totals.received),
            ]);
        }
        table.print();
        println!();
    }
    Ok(())
}

/// Two letters, or a dash for addresses without a country.
fn country_of(ip: &str) -> String {
    ip.parse().ok().and_then(country::code).unwrap_or("-").into()
}

/// Connections with their programs. Taken before any DNS work, which can take long
/// enough for connections and processes to disappear.
fn current_connections() -> Result<Vec<(Connection, Program)>> {
    let mut processes = Processes::default();
    Ok(net::snapshot()?.connections.into_iter().map(|c| {
        let program = processes.get(c.pid);
        (c, program)
    }).collect())
}

fn connections(all: bool, pools: &PoolArgs) -> Result<ExitCode> {
    let mut list = current_connections()?;
    list.retain(|(c, _)| all || !c.remote.ip().is_loopback());
    let pools = pools.load()?;
    let mut rows: Vec<(Connection, Program, Option<Finding>)> = (list.into_iter())
        .map(|(c, program)| {
            let finding = risk::assess(c.remote, c.direction, &pools);
            (c, program, finding)
        })
        .collect();
    // Suspicious ones first, then by program.
    rows.sort_by_cached_key(|(c, program, finding)| {
        let risk = std::cmp::Reverse(finding.as_ref().map(|f| f.risk));
        (risk, program.name.to_lowercase(), c.pid, c.remote)
    });
    let mut table = Table::new(&["RISK", "PROGRAM", "PID", "DIR", "LOCAL", "REMOTE", "COUNTRY", "STATE", "PATH"]);
    for (c, program, finding) in rows {
        table.row([
            finding.map_or("-", |f| f.risk.name()).into(),
            program.name,
            c.pid.to_string(),
            c.direction.name().into(),
            c.local.to_string(),
            c.remote.to_string(),
            country::code(c.remote.ip()).unwrap_or("-").into(),
            c.state.into(),
            program.path.unwrap_or("-".into()),
        ]);
    }
    table.print();
    Ok(ExitCode::SUCCESS)
}

fn ports() -> Result<ExitCode> {
    let list = net::snapshot()?.ports;
    let mut processes = Processes::default();
    let mut table = Table::new(&["REACHABLE FROM", "PROTO", "LOCAL", "PROGRAM", "PID", "PATH"]);
    for port in list {
        let program = processes.get(port.pid);
        table.row([
            if port.reachable() { "network" } else { "this computer" }.into(),
            port.protocol.name().into(),
            port.local.to_string(),
            program.name,
            port.pid.to_string(),
            program.path.unwrap_or("-".into()),
        ]);
    }
    table.print();
    Ok(ExitCode::SUCCESS)
}

fn measure(duration: Duration, all: bool, pools: &PoolArgs) -> Result<ExitCode> {
    let mut pools = pools.load()?;
    let local = net::local_addresses()?;
    let mut traffic = traffic::measure(duration, local.clone())?;
    traffic.flows.retain(|(flow, ..)| all || !local.contains(&flow.remote.ip()));
    // Names looked up during the measurement are in the cache now.
    for answer in &traffic.answers {
        pools.add_answer(&answer.name, &answer.addresses);
    }
    // A failure has been reported already.
    let _ = pools.add_from_dns_cache();

    let mut programs: HashMap<Program, (BTreeSet<u32>, Bytes)> = HashMap::new();
    for (flow, program, bytes) in &traffic.flows {
        let (pids, sum) = programs.entry(program.clone()).or_default();
        pids.insert(flow.pid);
        sum.add(*bytes);
    }
    let mut programs: Vec<_> = programs.into_iter().collect();
    programs.sort_by(|a, b| b.1.1.total().cmp(&a.1.1.total()).then_with(|| a.0.cmp(&b.0)));

    let seconds = traffic.elapsed.as_secs_f64().max(0.001);
    let rate = |bytes: u64| format!("{}/s", size((bytes as f64 / seconds) as u64));
    let mut table = Table::new(&["PROGRAM", "PROCESSES", "SENT", "RECEIVED", "SENT/S", "RECEIVED/S", "PATH"]);
    for (program, (pids, bytes)) in programs {
        table.row([
            program.name,
            pids.len().to_string(),
            size(bytes.sent),
            size(bytes.received),
            rate(bytes.sent),
            rate(bytes.received),
            program.path.unwrap_or("-".into()),
        ]);
    }
    println!("Traffic over {seconds:.1} s:\n");
    table.print();

    let listening: HashSet<(Protocol, u16)> =
        net::snapshot()?.ports.iter().map(|p| (p.protocol, p.local.port())).collect();
    let mut findings = Vec::new();
    for (flow, program, _) in &traffic.flows {
        // Every UDP socket looks like an open port, so UDP counts as outgoing.
        let incoming = flow.protocol == Protocol::Tcp && listening.contains(&(flow.protocol, flow.local_port));
        let direction = if incoming { Direction::In } else { Direction::Out };
        if let Some(finding) = risk::assess(flow.remote, direction, &pools) {
            findings.push((finding, flow.protocol, flow.remote.to_string(), flow.pid, program.clone()));
        }
    }
    if !findings.is_empty() {
        println!("\nSuspicious traffic:\n");
        print_findings(findings);
    }
    Ok(ExitCode::SUCCESS)
}

fn check(pools: &PoolArgs) -> Result<ExitCode> {
    let list = current_connections()?;
    let pools = pools.load()?;
    let trusted = trust::trusted()?;
    let mut left_out = 0;
    let findings: Vec<_> = (list.iter())
        .filter_map(|(c, program)| {
            let finding = risk::assess(c.remote, c.direction, &pools)?;
            if program.path.as_ref().is_some_and(|path| trusted.iter().any(|t| same_path(t, path))) {
                left_out += 1;
                return None;
            }
            Some((finding, Protocol::Tcp, c.remote.to_string(), c.pid, program.clone()))
        })
        .collect();
    if left_out > 0 {
        println!("Risky connections of trusted programs, not listed: {left_out}");
    }
    if findings.is_empty() {
        println!("No connections to known mining pools or mining ports among {} TCP connections.", list.len());
        return Ok(ExitCode::SUCCESS);
    }
    print_findings(findings);
    Ok(ExitCode::from(3))
}

fn print_findings(mut findings: Vec<(Finding, Protocol, String, u32, Program)>) {
    findings.sort_by(|a, b| b.0.risk.cmp(&a.0.risk).then_with(|| (&a.4, a.3, &a.2).cmp(&(&b.4, b.3, &b.2))));
    findings.dedup_by(|a, b| (a.1, &a.2, a.3) == (b.1, &b.2, b.3));
    let mut table = Table::new(&["RISK", "PROGRAM", "PID", "PROTO", "REMOTE", "REASON", "PATH"]);
    for (finding, protocol, remote, pid, program) in findings {
        table.row([
            finding.risk.name().into(),
            program.name,
            pid.to_string(),
            protocol.name().into(),
            remote,
            finding.reason,
            program.path.unwrap_or("-".into()),
        ]);
    }
    table.print();
}

fn size(bytes: u64) -> String {
    let mut value = bytes as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        // 1023.95 would print as 1024.0, so it moves on to the next unit.
        if value < 1023.95 {
            return if unit == "B" { format!("{bytes} B") } else { format!("{value:.1} {unit}") };
        }
        value /= 1024.0;
    }
    format!("{value:.1} TB")
}

struct Table<const N: usize> {
    rows: Vec<[String; N]>,
}

impl<const N: usize> Table<N> {
    fn new(header: &[&str; N]) -> Self {
        Table { rows: vec![header.map(String::from)] }
    }

    fn row(&mut self, row: [String; N]) {
        self.rows.push(row);
    }

    fn print(&self) {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        for line in self.lines() {
            // The reader may have closed the pipe, as `more` does.
            if writeln!(out, "{line}").is_err() {
                return;
            }
        }
    }

    fn lines(&self) -> Vec<String> {
        let widths: [usize; N] =
            std::array::from_fn(|i| self.rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0));
        (self.rows.iter())
            .map(|row| {
                let cells: Vec<_> = row.iter().zip(widths).map(|(cell, width)| format!("{cell:<width$}")).collect();
                cells.join("  ").trim_end().to_string()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn sizes_read_well() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1536), "1.5 KB");
        assert_eq!(size(1024 * 1024 - 1), "1.0 MB");
    }

    #[test]
    fn table_aligns_columns() {
        let mut table = Table::new(&["A", "B"]);
        table.row(["long".into(), "x".into()]);
        assert_eq!(table.lines(), ["A     B", "long  x"]);
    }
}
