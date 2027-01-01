//! The service `sr-vaultd`.
#![forbid(unsafe_code)]
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use sv_server::{Config, Hooks, start};
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "usage: sr-vaultd [--config FILE] | --version";

/// None: the arguments are wrong.
fn config_path(mut args: impl Iterator<Item = String>) -> Option<PathBuf> {
    match (args.next().as_deref(), args.next(), args.next()) {
        (None, None, None) => Some("/etc/sr-vault/sr-vaultd.toml".into()),
        (Some("--config"), Some(path), None) => Some(path.into()),
        _ => None,
    }
}

/// Keeps keys and values out of the swap file and out of core dumps.
#[cfg(target_os = "linux")]
fn protect_memory() -> std::io::Result<()> {
    use rustix::mm::{MlockAllFlags, mlockall};
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT)?;
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn protect_memory() -> std::io::Result<()> {
    Err(std::io::Error::other("only on Linux"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        #[allow(clippy::print_stdout)]
        {
            println!("sr-vaultd {}", env!("CARGO_PKG_VERSION"));
        }
        return ExitCode::SUCCESS;
    }
    let Some(path) = config_path(args.into_iter()) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let config = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sr-vaultd: {e}");
            return ExitCode::from(2);
        }
    };
    let log = sv_server::logging::subscriber(&config.log, std::io::stderr);
    if tracing::subscriber::set_global_default(log).is_err() {
        eprintln!("sr-vaultd: the log cannot be started");
        return ExitCode::FAILURE;
    }
    if config.memory_lock
        && let Err(e) = protect_memory()
    {
        tracing::error!(error = %e, "memory cannot be kept out of the swap file; set LimitMEMLOCK=infinity in the \
            service unit, or memory_lock = false when the machine has no swap");
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "no runtime");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run(config))
}

async fn run(config: Config) -> ExitCode {
    let signals = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::hangup()),
    );
    let (Ok(mut term), Ok(mut int), Ok(mut hup)) = signals else {
        tracing::error!("no signals");
        return ExitCode::FAILURE;
    };
    // On the appliance the helper beside the server restarts the machine and sets its clock.
    let mut hooks = Hooks::default();
    if let Some(socket) = std::env::var_os("SV_SYSD_SOCKET").filter(|s| !s.is_empty()) {
        hooks.auto_unseal = sv_server::appliance::TpmSeal::of(socket.clone().into())
            .map(|t| Arc::new(t) as Arc<dyn sv_core::AutoUnseal>);
        hooks.machine = Some(Arc::new(sv_server::appliance::Helper::new(socket.into())));
    }
    let server = match start(config, hooks).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "the server cannot start");
            return ExitCode::FAILURE;
        }
    };
    let app = Arc::clone(&server.app);
    let code = loop {
        tokio::select! {
            _ = term.recv() => break ExitCode::SUCCESS,
            _ = int.recv() => break ExitCode::SUCCESS,
            _ = hup.recv() => match app.tls.reload() {
                Ok(()) => tracing::info!("the server certificate was read again"),
                Err(e) => tracing::error!(error = %e, "the old server certificate stays"),
            },
            // The service manager starts the process again.
            () = app.restart.notified() => break ExitCode::FAILURE,
        }
    };
    server.stop().await;
    code
}
