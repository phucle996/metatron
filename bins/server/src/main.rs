use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use metatron_server::MetatronServer;

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::Release);
}

fn install_signal_handlers() {
    // SAFETY: handle_termination_signal is async-signal-safe (only performs an atomic store).
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
    }
}

fn parse_config_path() -> Result<Option<PathBuf>, String> {
    let mut args = env::args().skip(1);
    let mut config_path: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(None),
            "--config" => {
                let val = args
                    .next()
                    .ok_or_else(|| String::from("missing path after --config"))?;
                config_path = Some(PathBuf::from(val));
            }
            other if other.starts_with("--config=") => {
                let val = &other["--config=".len()..];
                if val.is_empty() {
                    return Err(String::from("--config path must not be empty"));
                }
                config_path = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!(
                    "unsupported argument '{other}'; usage: metatrond --config <path>"
                ));
            }
        }
    }

    let path =
        config_path.ok_or_else(|| String::from("missing required --config <path> argument"))?;
    Ok(Some(path))
}

fn main() -> ExitCode {
    let path = match parse_config_path() {
        Ok(Some(p)) => p,
        Ok(None) => {
            println!("Usage: metatrond --config <path>");
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let config = match metatron_config::from_file(&path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("failed to load config '{}': {e}", path.display());
            return ExitCode::FAILURE;
        }
    };

    install_signal_handlers();

    let server = match MetatronServer::start(config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to start metatrond: {e}");
            return ExitCode::FAILURE;
        }
    };

    server.wait_until_stopped(&SIGNAL_STOP);
    server.shutdown();
    ExitCode::SUCCESS
}
