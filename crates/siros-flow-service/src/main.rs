//! siros-flow-service — the deployable flow service. One binary, one
//! deployment's flows: the definitions, the PDP, the issuer backend —
//! and, with `[issuer.embedded]`, a complete issuer in-process: one
//! service standing as an additional trusted issuer AND verifier,
//! with no trust disabled anywhere (the PDP is go-trust's either way).

use siros_flow_core::{Error, Result};

use siros_flow_service::config::Config;

/// Bounded, nonblocking process logging: a stalled stderr never blocks a
/// Tokio worker or the SIGHUP handler, and write errors do not unwind it.
static LOG_CHANNEL: std::sync::OnceLock<std::sync::mpsc::SyncSender<LogMessage>> =
    std::sync::OnceLock::new();

struct LogMessage {
    text: String,
    acknowledgement: Option<std::sync::mpsc::Sender<()>>,
}

fn queue_log(message: String) {
    let sender = LOG_CHANNEL.get_or_init(|| {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<LogMessage>(64);
        std::thread::Builder::new()
            .name("siros-flow-logging".to_owned())
            .spawn(move || {
                use std::io::Write as _;
                while let Ok(message) = receiver.recv() {
                    let _ = writeln!(std::io::stderr(), "{}", message.text);
                    if let Some(acknowledgement) = message.acknowledgement {
                        let _ = acknowledgement.send(());
                    }
                }
            })
            .expect("the logging thread starts");
        sender
    });
    let _ = sender.try_send(LogMessage {
        text: message,
        acknowledgement: None,
    });
}

/// Drain fatal startup diagnostics before process exit, bounded so a
/// stalled stderr cannot hang shutdown either.
fn flush_logs() {
    let Some(sender) = LOG_CHANNEL.get() else {
        return;
    };
    let (acknowledgement, receipt) = std::sync::mpsc::channel();
    if sender
        .try_send(LogMessage {
            text: String::new(),
            acknowledgement: Some(acknowledgement),
        })
        .is_ok()
    {
        let _ = receipt.recv_timeout(std::time::Duration::from_millis(250));
    }
}

macro_rules! log_line {
    ($($arg:tt)*) => {
        queue_log(format!($($arg)*))
    };
}

fn main() {
    let mut args = std::env::args();
    let _program = args.next();
    // Issue #25: `siros-flow-service healthcheck` is the container
    // probe — the scratch image carries no curl, so the binary probes
    // its own /healthz over plain localhost HTTP (std-only: no TLS, no
    // new deps, fully static-friendly — the issuer service's design,
    // the family's images behaving the same). Everything else is the
    // config path, exactly as before.
    match args.next() {
        Some(word) if word == "healthcheck" => {
            // The probe's optional address word (the issuer service's
            // shape): `siros-flow-service healthcheck [host:port]`,
            // defaulting to the image's bind.
            std::process::exit(siros_flow_service::healthcheck::probe(
                std::env::args().nth(2).as_deref(),
            ));
        }
        Some(config_path) => run_service(&config_path),
        None => run_service("config.toml"),
    }
}

fn run_service(config_path: &str) {
    let config_path = config_path.to_owned();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("building the tokio runtime");
    runtime.block_on(async move {
        let text = std::fs::read_to_string(&config_path).unwrap_or_else(|e| {
            log_line!("siros-flow-service: reading {config_path}: {e}");
            flush_logs();
            std::process::exit(1);
        });
        let mut config = Config::from_toml_str(&text).unwrap_or_else(|e| {
            log_line!("siros-flow-service: {e}");
            flush_logs();
            std::process::exit(1);
        });
        // Env overrides (the compose/Fly deployments parameterize the
        // same file): FLOW_CORE_BIND / FLOW_CORE_PUBLIC_URL.
        if let Ok(bind) = std::env::var("FLOW_CORE_BIND") {
            config.service.bind = Some(bind);
        }
        if let Ok(public) = std::env::var("FLOW_CORE_PUBLIC_URL") {
            config.service.public_url = Some(public);
        }
        if let Err(e) = run(config).await {
            log_line!("siros-flow-service: {e}");
            flush_logs();
            std::process::exit(1);
        }
    });
}

async fn run(config: Config) -> Result<()> {
    let bind = config
        .service
        .bind
        .clone()
        .unwrap_or_else(|| "0.0.0.0:8080".to_owned());
    let retention = config.retention_after_final_seconds;
    let app = siros_flow_service::app::build(&config).await?;

    // The retention sweep (§10): expire past-TTL instances, purge
    // sealed data past retention, on an interval.
    let state = app.state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            let _ = state
                .store
                .sweep(siros_issuer_service::status::now_unix(), retention)
                .await;
        }
    });

    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| Error::configuration(format!("binding {bind}: {e}")))?;

    // v0.7.0 (issue #17): SIGHUP hot-reloads the embedded signing
    // set. A registrar (WRPAC-style) re-issues the key files; a
    // refused reload logs and keeps the live generation (never a
    // half-loaded set), a successful one swaps it atomically.
    // v0.7.0 (issue #17): SIGHUP hot-reloads the embedded signing
    // set. The handler installs HERE — synchronously, before the
    // readiness log below — so a registrar reacting to readiness can
    // never race the default action (terminate). A refused reload
    // logs and keeps the live generation (never a half-loaded set).
    if let Some(hot) = app.embedded_signing.clone() {
        let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .map_err(|e| Error::configuration(format!("installing the SIGHUP handler: {e}")))?;
        tokio::spawn(async move {
            loop {
                if sighup.recv().await.is_none() {
                    break;
                }
                match hot.reload() {
                    Ok(()) => {
                        log_line!(
                            "siros-flow-service: signing set reloaded (the registrar's re-issue is live)"
                        );
                    }
                    Err(e) => {
                        log_line!(
                            "siros-flow-service: signing set reload refused — the live generation stands: {e}"
                        );
                    }
                }
            }
        });
    }

    match app.embedded_issuer {
        Some(identifier) => log_line!(
            "siros-flow-service: listening on {bind} — {} flows, issuer {identifier} (embedded)",
            app.state.definitions.len(),
        ),
        None => log_line!(
            "siros-flow-service: listening on {bind} — {} flows (external issuer backend)",
            app.state.definitions.len(),
        ),
    }
    axum::serve(listener, app.router)
        .await
        .map_err(|e| Error::configuration(format!("serving: {e}")))?;
    Ok(())
}
