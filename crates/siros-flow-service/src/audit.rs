//! RFC 8417 Security Event Token audit emission (issue #31).
//!
//! The `[audit]` config decides whether emission exists: absent means no
//! emitter and unchanged behavior. Present means one `siros-set` emitter
//! shared by every driver emission point (clones share one hash chain).
//! The signer is the deployment's existing request-object key, through
//! the same kryptering adapter the presentation path uses.
//!
//! Event data carries identifiers only: flow instance id, from/to state
//! labels, and an outcome token. Never claim values, token material, or
//! provider payloads (design §10.1/§10.2).

use std::sync::Arc;

use siros_set::{uris, Destination, Emitter};

/// `[audit]` — one optional config table, validated at startup.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCfg {
    /// `stderr` (default) | `stdout` | `file://<path>` | `unix://<path>`.
    /// `https://` parses upstream but is deliberately unimplemented and
    /// refuses startup rather than degrading to another destination.
    pub destination: Option<String>,
    /// Refuse the audited operation when delivery fails.
    #[serde(default)]
    pub fail_closed: bool,
    /// The SET `iss` claim. Defaults to the flow service's integrator id.
    pub issuer: Option<String>,
    /// The JWS `kid`. Defaults to `siros-audit`.
    pub kid: Option<String>,
}

/// A bounded diagnostic channel with one dedicated stderr writer. A
/// stalled stderr never blocks a Tokio worker; a full channel drops the
/// diagnostic (never the audit record or the operation's error result).
fn diagnostics_channel() -> std::sync::mpsc::SyncSender<String> {
    let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(16);
    std::thread::Builder::new()
        .name("siros-audit-diagnostics".to_owned())
        .spawn(move || {
            while let Ok(message) = receiver.recv() {
                eprintln!("{message}");
            }
        })
        .expect("the audit diagnostics thread starts");
    sender
}

/// One process-wide audit emitter. `Clone` shares the upstream chain.
#[derive(Clone)]
pub struct Audit {
    emitter: Emitter,
    /// Serialize the complete sign → destination-write sequence across
    /// every clone, so the file order is the chain order.
    delivery: Arc<tokio::sync::Mutex<()>>,
    /// Fail-open diagnostics never write stderr on the request path.
    diagnostics: std::sync::mpsc::SyncSender<String>,
}

impl Audit {
    /// Build from config: `None` when `[audit]` is absent. Invalid or
    /// unimplemented destinations are boot refusals, never fallbacks.
    pub fn from_config(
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
        // Validate destination usability at boot: an unwritable file or
        // unreachable Unix socket is a startup refusal, not a fail-open
        // process that silently loses every subsequent audit record.
        destination.writer().map_err(|error| {
            siros_flow_core::Error::configuration(format!("audit destination: {error}"))
        })?;
        let mut emitter = Emitter::new(
            signer,
            cfg.issuer.as_deref().unwrap_or(default_issuer),
            cfg.kid.as_deref().unwrap_or("siros-audit"),
            destination,
        );
        emitter.fail_closed = cfg.fail_closed;
        Ok(Some(Self {
            emitter,
            delivery: Arc::new(tokio::sync::Mutex::new(())),
            diagnostics: diagnostics_channel(),
        }))
    }

    /// Emit one lifecycle transition. Delivery errors propagate to the
    /// driver; fail-open deployments log and continue, fail-closed ones
    /// refuse the operation being audited.
    pub async fn transitioned(
        &self,
        flow_instance: &str,
        from: siros_flow_core::engine::FlowState,
        to: siros_flow_core::engine::FlowState,
        outcome: &str,
    ) -> siros_flow_core::Result<()> {
        // Acquire the OWNED guard asynchronously before spawning: only
        // one delivery task exists. It then moves into that task and
        // stays until the write completes, even if the caller times out.
        let result = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.delivery.clone().lock_owned(),
        )
        .await
        {
            Ok(delivery) => {
                let emitter = self.emitter.clone();
                let flow_instance = flow_instance.to_owned();
                let outcome = outcome.to_owned();
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    tokio::task::spawn_blocking(move || {
                        let _delivery = delivery;
                        emitter.emit_with_subject(
                            uris::FLOW_TRANSITIONED,
                            &format!("flow:{flow_instance}"),
                            serde_json::json!({
                                "flow": flow_instance,
                                "from": from.label(),
                                "to": to.label(),
                                "outcome": outcome,
                            }),
                        )
                    }),
                )
                .await
                {
                    Ok(Ok(result)) => result.map_err(|error| error.to_string()),
                    Ok(Err(error)) => Err(format!("audit worker failed: {error}")),
                    Err(_) => Err("audit delivery timed out after 5s".to_owned()),
                }
            }
            Err(_) => Err("audit delivery queue timed out after 5s".to_owned()),
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) if self.emitter.fail_closed => Err(siros_flow_core::Error::new(
                siros_flow_core::error::code::TRANSPORT,
                format!("audit delivery failed: {error}"),
            )),
            Err(error) => {
                let _ = self.diagnostics.try_send(format!(
                    "siros-flow-service: audit delivery failed: {error}"
                ));
                Ok(())
            }
        }
    }
}
