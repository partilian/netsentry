//! Runs the collector as a Windows service, and installs or removes it.

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use netsentry::blocking::installed_program;
use netsentry::history;
use netsentry::startup::Startup;
use tokio::sync::watch;
use windows_service::service::*;
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{firewall, security, server, trust};

const NAME: &str = "NetSentry";
const LOG: &str = "service.log";
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SERVICE_NOT_CONTROLLED: i32 = 1063;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

define_windows_service!(ffi_service_main, service_main);

pub fn run() -> Result<()> {
    service_dispatcher::start(NAME, ffi_service_main).map_err(|error| match code(&error) {
        Some(ERROR_SERVICE_NOT_CONTROLLED) => anyhow!("only Windows can start this; use \"netsentry serve\" instead"),
        _ => explain(error),
    })
}

fn service_main(_: Vec<OsString>) {
    // Start each run with an empty log, so it cannot grow without end.
    if let Some(path) = log_path() {
        let _ = std::fs::write(path, "");
    }
    if let Err(error) = serve() {
        log(&format!("stopped: {error:#}"));
    }
}

fn serve() -> Result<()> {
    let (stop, stopped) = watch::channel(false);
    let status = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let report = |state, exit_code| {
        let running = state == ServiceState::Running;
        status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code,
            checkpoint: 0,
            wait_hint: if state == ServiceState::StartPending { Duration::from_secs(10) } else { Duration::ZERO },
            process_id: None,
        })
    };
    report(ServiceState::StartPending, ServiceExitCode::NO_ERROR)?;
    let settings = server::Settings { pipe: netsentry::message::PIPE.into(), session: "NetSentry service", history: history::folder(), log };
    let result = server::run(settings, stopped, || {
        if let Err(error) = report(ServiceState::Running, ServiceExitCode::NO_ERROR) {
            log(&format!("cannot report the state: {error}"));
        }
    });
    let exit_code = if result.is_ok() { ServiceExitCode::NO_ERROR } else { ServiceExitCode::ServiceSpecific(1) };
    report(ServiceState::Stopped, exit_code)?;
    result
}

/// The log is next to the program, where only administrators can write.
fn log_path() -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.with_file_name(LOG))
}

fn log(text: &str) {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock();
    let Some(path) = log_path() else { return };
    // A repeating problem must not fill the disk.
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1024 * 1024) {
        return;
    }
    let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    if let Ok(mut file) = std::fs::OpenOptions::new().append(true).create(true).open(path) {
        let _ = writeln!(file, "{seconds} {text}");
    }
}

/// The installed program and its folder
fn target() -> Result<(PathBuf, PathBuf)> {
    let target = installed_program().context("the Program Files folder is unknown")?;
    let folder = target.parent().context("the Program Files folder is unknown")?.to_path_buf();
    Ok((target, folder))
}

pub fn install() -> Result<()> {
    let manager = open_manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let existing = find(&manager, access)?;
    if let Some(service) = &existing {
        stop(service)?;
    }

    // The service runs with full rights, so its file must be where ordinary programs cannot replace it.
    let (target, folder) = target()?;
    std::fs::create_dir_all(&folder).with_context(|| format!("cannot create {}", folder.display()))?;
    let source = std::env::current_exe()?;
    if !same_file(&source, &target) {
        retry(|| std::fs::copy(&source, &target)).with_context(|| format!("cannot write {}", target.display()))?;
    }

    let info = ServiceInfo {
        name: NAME.into(),
        display_name: NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: target.clone(),
        launch_arguments: vec!["run-service".into()],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = match existing {
        Some(service) => {
            service.change_config(&info).map_err(explain)?;
            service
        }
        None => manager.create_service(&info, access).map_err(explain)?,
    };
    service.set_description("Shows which program is behind every network connection.").map_err(explain)?;
    let restart = |seconds| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(seconds) };
    let failure = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(5), restart(60)]),
    };
    service.update_failure_actions(failure).map_err(explain)?;
    service.set_failure_actions_on_non_crash_failures(true).map_err(explain)?;
    service.start::<&OsStr>(&[]).map_err(explain)?;
    wait_for(&service, ServiceState::Running)
        .with_context(|| format!("the service did not start, see {}", folder.join(LOG).display()))?;
    println!("The service is running. It starts with Windows from {}.", target.display());
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let manager = open_manager(ServiceManagerAccess::CONNECT)?;
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    match find(&manager, access)? {
        Some(service) => {
            stop(&service)?;
            service.delete().map_err(explain)?;
            println!("The service is removed.");
        }
        None => println!("The service is not installed."),
    }
    // Without NetSentry there would be nothing to undo the blocking with.
    let blocked = firewall::blocked()?;
    firewall::unblock_all()?;
    for path in blocked {
        println!("No longer blocked: {path}");
    }
    forget_history()?;
    // Only our own files: the folder stays if there is anything else in it.
    let (target, folder) = target()?;
    for path in [target, folder.join(LOG), folder.join(trust::FILE)] {
        if path.exists() && retry(|| std::fs::remove_file(&path)).is_err() {
            println!("Delete {} yourself, it is in use.", path.display());
        }
    }
    let _ = std::fs::remove_dir(&folder);
    // The panel of the user who runs this. Other users turn it off themselves.
    Startup::of_user().remove().context("cannot stop the panel from starting with Windows")
}

/// Deletes the history and what belongs to it.
fn forget_history() -> Result<()> {
    let Some(folder) = history::folder() else { return Ok(()) };
    clear_history()?;
    let _ = std::fs::remove_file(folder.join(history::OFF));
    let _ = std::fs::remove_dir(&folder);
    Ok(())
}

pub fn clear_history() -> Result<()> {
    let folder = history::folder().context("the Program Files folder is unknown")?;
    for file in history::files(&folder)? {
        std::fs::remove_file(&file).map_err(explain_file)?;
    }
    Ok(())
}

/// Turning it off also deletes what there is.
pub fn turn_history(on: bool) -> Result<()> {
    let folder = history::folder().context("the Program Files folder is unknown")?;
    if !folder.parent().is_some_and(Path::is_dir) {
        bail!("the service is not installed; install it with \"netsentry service install\"");
    }
    let off = folder.join(history::OFF);
    if !on {
        security::create_folder(&folder).map_err(explain_file)?;
        std::fs::write(&off, "").map_err(explain_file)?;
        return clear_history();
    }
    match std::fs::remove_file(&off) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(explain_file(e)),
        _ => Ok(()),
    }
}

fn explain_file(error: std::io::Error) -> anyhow::Error {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => {
            anyhow!("this needs administrator rights: run it in a terminal opened as administrator")
        }
        _ => anyhow!("cannot change the history: {error}"),
    }
}

pub fn status() -> Result<()> {
    let manager = open_manager(ServiceManagerAccess::CONNECT)?;
    let Some(service) = find(&manager, ServiceAccess::QUERY_STATUS)? else {
        println!("The service is not installed.");
        return Ok(());
    };
    let status = service.query_status().map_err(explain)?;
    println!("The service is {}.", state_name(status.current_state));
    Ok(())
}

fn state_name(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Running => "running",
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "starting",
        ServiceState::StopPending => "stopping",
        _ => "paused",
    }
}

fn open_manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access).map_err(explain)
}

fn find(manager: &ServiceManager, access: ServiceAccess) -> Result<Option<Service>> {
    match manager.open_service(NAME, access) {
        Ok(service) => Ok(Some(service)),
        Err(error) if code(&error) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
        Err(error) => Err(explain(error)),
    }
}

fn stop(service: &Service) -> Result<()> {
    if service.query_status().map_err(explain)?.current_state != ServiceState::Stopped {
        service.stop().map_err(explain)?;
    }
    wait_for(service, ServiceState::Stopped).context("the service does not stop")
}

fn wait_for(service: &Service, wanted: ServiceState) -> Result<()> {
    let began = Instant::now();
    loop {
        let state = service.query_status().map_err(explain)?.current_state;
        if state == wanted {
            return Ok(());
        }
        let gave_up = wanted == ServiceState::Running && state == ServiceState::Stopped;
        if gave_up || began.elapsed() > Duration::from_secs(20) {
            bail!("it is {}", state_name(state));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The file of a service stays locked for a moment after it has stopped.
fn retry<T>(action: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..30 {
        if let Ok(value) = action() {
            return Ok(value);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    action()
}

fn same_file(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

fn code(error: &windows_service::Error) -> Option<i32> {
    match error {
        windows_service::Error::Winapi(io) => io.raw_os_error(),
        _ => None,
    }
}

fn explain(error: windows_service::Error) -> anyhow::Error {
    match (code(&error), &error) {
        (Some(ERROR_ACCESS_DENIED), _) => {
            anyhow!("this needs administrator rights: run it in a terminal opened as administrator")
        }
        (_, windows_service::Error::Winapi(io)) => anyhow!("Windows refused: {io}"),
        _ => anyhow!(error),
    }
}
