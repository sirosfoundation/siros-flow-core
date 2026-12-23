//! RFC 8417 Security Event Token audit emission (issue #31).
//!
//! The `[audit]` config decides whether emission exists: absent means no
//! emitter and unchanged behavior. Present means one `siros-set` emitter
//! owned by a dedicated outbox worker (clones share one hash chain).
//! The signer is the deployment's existing request-object key, through
//! the same kryptering adapter the presentation path uses.
//!
//! Event data carries identifiers only: flow instance id, from/to state
//! labels, and an outcome token. Never claim values, token material, or
//! provider payloads (design §10.1/§10.2).

use std::sync::Arc;

use siros_set::{uris, Destination, Emitter, Record};

/// `[audit]` — one optional config table, validated at startup.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCfg {
    /// `stderr` (default) | `stdout` | `file://<path>` | `unix://<path>`.
    /// `https://` parses upstream but is deliberately unimplemented and
    /// refuses startup rather than degrading to another destination.
    pub destination: Option<String>,
    /// Refuse ordinary audited operations when delivery fails. Final
    /// completion always requires delivery confirmation (design §10.2).
    #[serde(default)]
    pub fail_closed: bool,
    /// The SET `iss` claim. Defaults to the flow service's integrator id.
    pub issuer: Option<String>,
    /// The JWS `kid`. Defaults to `siros-audit`.
    pub kid: Option<String>,
}

/// One owned, prebuilt event. Its occurrence time is fixed at queueing.
struct AuditEvent {
    record: Record,
    acknowledgement: tokio::sync::oneshot::Sender<Result<(), String>>,
}

/// A file whose incomplete tail must be removed before `retry_pending()`
/// appends the whole pending line. The stable sidecar lock coordinates the
/// ENTIRE sign/write/recovery operation with external rotation. Rotators
/// must lock `<destination>.lock` exclusively around rename/copytruncate.
struct FileBoundary {
    path: String,
    rotation_lock: std::fs::File,
}

impl FileBoundary {
    fn capture(destination: &Destination) -> std::io::Result<Option<Self>> {
        let Destination::File { path, .. } = destination else {
            return Ok(None);
        };
        let rotation_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(format!("{path}.lock"))?;
        rotation_lock.lock()?;
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map(|_| {
                Some(Self {
                    path: path.clone(),
                    rotation_lock,
                })
            })
    }

    fn acquire_rotation_lock(&self) -> std::io::Result<()> {
        self.rotation_lock.lock()
    }

    fn release_rotation_lock(&self) -> std::io::Result<()> {
        self.rotation_lock.unlock()
    }

    fn restore(&self) -> std::io::Result<()> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)?;
        let complete_len = complete_prefix_len(&file, file.metadata()?.len())?;
        // The sidecar lock excludes coordinated rotation across this scan,
        // truncation, and the following retry. complete_len never exceeds
        // the current length, so this cannot extend with NUL bytes.
        file.set_len(complete_len)?;
        file.sync_all()
    }
}

/// Length through the final newline, reading backwards rather than loading
/// an arbitrarily large audit log. Any suffix after it is a partial record.
fn complete_prefix_len(file: &std::fs::File, mut end: u64) -> std::io::Result<u64> {
    use std::os::unix::fs::FileExt as _;

    let mut buffer = [0; 8192];
    while end != 0 {
        let start = end.saturating_sub(buffer.len() as u64);
        let read = file.read_at(&mut buffer[..(end - start) as usize], start)?;
        if read == 0 {
            break;
        }
        if let Some(newline) = buffer[..read].iter().rposition(|byte| *byte == b'\n') {
            return Ok(start + newline as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

/// Reject a crash-truncated tail instead of blessing its length as the
/// first recovery boundary. Operators can recover or rotate it explicitly.
fn validate_file_tail(destination: &Destination) -> std::io::Result<()> {
    use std::io::{Read as _, Seek as _};

    let Destination::File { path, .. } = destination else {
        return Ok(());
    };
    let mut file = match std::fs::OpenOptions::new().read(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if file.metadata()?.len() == 0 {
        return Ok(());
    }
    file.seek(std::io::SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    if last[0] != b'\n' {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "audit file has an incomplete final record; recover or rotate it before startup",
        ));
    }
    Ok(())
}

/// One process-wide audit outbox. `Clone` shares the worker and chain.
#[derive(Clone)]
pub struct Audit {
    events: std::sync::mpsc::SyncSender<AuditEvent>,
    diagnostics: std::sync::mpsc::SyncSender<String>,
    issuer: String,
    fail_closed: bool,
}

impl Audit {
    /// Build from config: `None` when `[audit]` is absent. Invalid or
    /// unimplemented destinations are boot refusals, never fallbacks.
    /// Destination validation itself runs on the delivery thread with a
    /// bounded startup acknowledgement, never on a Tokio worker.
    pub async fn from_config(
        cfg: &Option<AuditCfg>,
        signer: Arc<dyn kryptering::Signer>,
        default_issuer: &str,
    ) -> siros_flow_core::Result<Option<Self>> {
        let Some(cfg) = cfg else {
            return Ok(None);
        };
        let destination = Destination::parse(cfg.destination.as_deref().unwrap_or("stderr"))
            .map_err(|e| siros_flow_core::Error::configuration(e.to_string()))?;
        if matches!(destination, Destination::Https { .. }) {
            return Err(siros_flow_core::Error::configuration(
                "audit destination: https is not implemented — refusing startup, never falling back",
            ));
        }
        let issuer = cfg.issuer.as_deref().unwrap_or(default_issuer).to_owned();
        if issuer
            .chars()
            .any(|character| character == '"' || character == '\\' || character.is_control())
        {
            return Err(siros_flow_core::Error::configuration(
                "audit issuer: quotes, backslashes, and control characters are not valid JSONL configuration",
            ));
        }
        let mut emitter = Emitter::new(
            signer,
            &issuer,
            cfg.kid.as_deref().unwrap_or("siros-audit"),
            destination.clone(),
        );
        emitter.fail_closed = cfg.fail_closed;

        let (events, receiver) = std::sync::mpsc::sync_channel::<AuditEvent>(64);
        let diagnostics = diagnostics_channel();
        let worker_diagnostics = diagnostics.clone();
        let (startup, startup_receipt) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("siros-audit-delivery".to_owned())
            .spawn(move || {
                // Startup validation happens on this dedicated thread, so
                // a full Unix backlog cannot hang the async app builder.
                let startup_boundary = FileBoundary::capture(&destination).and_then(|boundary| {
                    destination.writer().and_then(|mut writer| writer.flush())?;
                    validate_file_tail(&destination)?;
                    Ok(boundary)
                });
                match startup_boundary {
                    Ok(boundary) => drop(boundary),
                    Err(error) => {
                        let _ = startup.send(Err(error.to_string()));
                        return;
                    }
                }
                let _ = startup.send(Ok(()));

                // One worker owns the emitter and serializes sign → write.
                // While the sink is broken it enters RECOVERY instead of
                // admitting more events: unsigned events remain queued,
                // and the upstream pending signed line retries first when
                // the destination becomes usable again.
                while let Ok(event) = receiver.recv() {
                    let AuditEvent {
                        record,
                        acknowledgement,
                    } = event;
                    let mut acknowledgement = Some(acknowledgement);
                    let boundary = match FileBoundary::capture(&destination) {
                        Ok(boundary) => boundary,
                        Err(error) => {
                            // No signing or writing before the boundary is
                            // known. Keep the UNSIGNED event queued in this
                            // worker while capture retries after the refusal.
                            let message =
                                format!("audit delivery to {destination} failed: {error}");
                            if let Some(acknowledgement) = acknowledgement.take() {
                                let _ = acknowledgement.send(Err(message.clone()));
                            }
                            let _ = worker_diagnostics.try_send(format!(
                                "siros-flow-service: audit delivery failed: {message}"
                            ));
                            loop {
                                std::thread::sleep(std::time::Duration::from_millis(100));
                                match FileBoundary::capture(&destination) {
                                    Ok(boundary) => break boundary,
                                    Err(_) => continue,
                                }
                            }
                        }
                    };
                    let mut result = emitter.emit_record(record.clone());
                    if let Err(error) = &result {
                        let message = error.to_string();
                        if let Some(acknowledgement) = acknowledgement.take() {
                            let _ = acknowledgement.send(Err(message.clone()));
                        }
                        // The caller may already be gone: the worker owns
                        // the diagnostic too, so cancelled requests stay
                        // observable.
                        let _ = worker_diagnostics.try_send(format!(
                            "siros-flow-service: audit delivery failed: {message}"
                        ));
                        loop {
                            match &result {
                                Err(siros_set::Error::Signing(_)) => {
                                    // Signing failed BEFORE a pending line
                                    // existed: retry the UNSIGNED record
                                    // with backoff, never drop it.
                                    std::thread::sleep(std::time::Duration::from_millis(100));
                                    result = emitter.emit_record(record.clone());
                                }
                                Err(siros_set::Error::Delivery { .. }) => {
                                    // A signed line is pending: restore the
                                    // last complete file boundary, then retry
                                    // its write and flush before dequeuing.
                                    // Without the rollback, retry_pending's
                                    // append would join JSON to a partial line.
                                    loop {
                                        if let Some(boundary) = boundary.as_ref() {
                                            if boundary.acquire_rotation_lock().is_err()
                                                || boundary.restore().is_err()
                                            {
                                                let _ = boundary.release_rotation_lock();
                                                std::thread::sleep(
                                                    std::time::Duration::from_millis(100),
                                                );
                                                continue;
                                            }
                                        }
                                        match emitter.retry_pending() {
                                            Ok(_) => break,
                                            Err(_) => {
                                                // A rotator may be exactly what
                                                // repairs the destination. Let it
                                                // in before the next relock+rescan.
                                                if let Some(boundary) = boundary.as_ref() {
                                                    let _ = boundary.release_rotation_lock();
                                                }
                                                std::thread::sleep(
                                                    std::time::Duration::from_millis(100),
                                                );
                                            }
                                        }
                                    }
                                    break;
                                }
                                Err(siros_set::Error::InvalidEventUri(_)) => break,
                                Ok(()) => break,
                            }
                        }
                    } else if let Some(acknowledgement) = acknowledgement {
                        let _ = acknowledgement.send(Ok(()));
                    }
                }
            })
            .expect("the audit delivery thread starts");

        match tokio::time::timeout(std::time::Duration::from_secs(5), startup_receipt).await {
            Ok(Ok(Ok(()))) => Ok(Some(Self {
                events,
                diagnostics,
                issuer,
                fail_closed: cfg.fail_closed,
            })),
            Ok(Ok(Err(error))) => Err(siros_flow_core::Error::configuration(format!(
                "audit destination: {error}"
            ))),
            Ok(Err(_)) => Err(siros_flow_core::Error::configuration(
                "audit delivery worker stopped during startup",
            )),
            Err(_) => Err(siros_flow_core::Error::configuration(
                "audit destination validation timed out after 5s",
            )),
        }
    }

    /// Queue one lifecycle transition, then await its acknowledgement.
    /// The prebuilt record is owned by the outbox before the await, so
    /// dropping the request future cannot lose a persisted transition.
    /// Ordinary transitions apply the configured delivery policy.
    pub async fn transitioned(
        &self,
        flow_instance: &str,
        from: siros_flow_core::engine::FlowState,
        to: siros_flow_core::engine::FlowState,
        outcome: &str,
    ) -> siros_flow_core::Result<()> {
        match self
            .deliver_transition(flow_instance, from, to, outcome)
            .await
        {
            Ok(()) => Ok(()),
            Err(error) if self.fail_closed => Err(audit_delivery_error(error)),
            Err(error) => {
                let _ = self.diagnostics.try_send(format!(
                    "siros-flow-service: audit delivery failed: {error}"
                ));
                Ok(())
            }
        }
    }

    /// Final completion requires the raw delivery result even when the
    /// ordinary transition policy is fail-open (design §10.2).
    pub(crate) async fn transitioned_confirmed(
        &self,
        flow_instance: &str,
        from: siros_flow_core::engine::FlowState,
        to: siros_flow_core::engine::FlowState,
        outcome: &str,
    ) -> siros_flow_core::Result<()> {
        self.deliver_transition(flow_instance, from, to, outcome)
            .await
            .map_err(audit_delivery_error)
    }

    /// Deliver without applying `fail_closed`: completion uses this raw
    /// acknowledgement as its confirmation gate.
    async fn deliver_transition(
        &self,
        flow_instance: &str,
        from: siros_flow_core::engine::FlowState,
        to: siros_flow_core::engine::FlowState,
        outcome: &str,
    ) -> Result<(), String> {
        let record = Record::new(&self.issuer, uris::FLOW_TRANSITIONED, {
            serde_json::json!({
                "flow": flow_instance,
                "from": from.label(),
                "to": to.label(),
                "outcome": outcome,
            })
        })
        .with_subject(&format!("flow:{flow_instance}"));
        let (acknowledgement, receipt) = tokio::sync::oneshot::channel();
        let event = AuditEvent {
            record,
            acknowledgement,
        };
        match self.events.try_send(event) {
            Ok(()) => {
                match tokio::time::timeout(std::time::Duration::from_secs(5), receipt).await {
                    Ok(Ok(Ok(()))) => Ok(()),
                    Ok(Ok(Err(error))) => Err(error.to_string()),
                    Ok(Err(error)) => Err(format!("audit acknowledgement failed: {error}")),
                    Err(_) => Err("audit delivery timed out after 5s".to_owned()),
                }
            }
            Err(_) => Err("audit outbox is full or stopped".to_owned()),
        }
    }
}

fn audit_delivery_error(error: String) -> siros_flow_core::Error {
    siros_flow_core::Error::new(
        siros_flow_core::error::code::TRANSPORT,
        format!("audit delivery failed: {error}"),
    )
}

/// A bounded diagnostic channel with one dedicated stderr writer. A
/// stalled stderr never blocks a Tokio worker; a full channel drops the
/// diagnostic (never the audit record or the operation's error result).
fn diagnostics_channel() -> std::sync::mpsc::SyncSender<String> {
    let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(16);
    std::thread::Builder::new()
        .name("siros-audit-diagnostics".to_owned())
        .spawn(move || {
            use std::io::Write as _;
            while let Ok(message) = receiver.recv() {
                // Fallible: a redirected-stderr error must not unwind the
                // diagnostic worker or permanently suppress later errors.
                let _ = writeln!(std::io::stderr(), "{message}");
            }
        })
        .expect("the audit diagnostics thread starts");
    sender
}
