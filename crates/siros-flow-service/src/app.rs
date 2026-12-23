//! The application builder (main and the tests call the same code):
//! wires the flow service — and, when `[issuer.embedded]` is set, a
//! complete siros-issuer-service in-process, sharing the vault's PDP
//! and merging its wallet-facing OID4VCI routes with the flow API on
//! one port. One process = one additional trusted issuer + verifier,
//! nothing disabled: the PDP is go-trust's either way.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use url::Url;

use siros_flow_core::bind::BindRegistry;
use siros_flow_core::{Error, Result};

use crate::config::Config;
use crate::issuer_client::{IssuerClient, IssuerCoreClient};
use crate::state::FlowServiceState;
use crate::store::MemoryFlowStore;

/// Build the whole application from the config: the flow state, the
/// (optional) embedded issuer, and the merged router.
pub struct App {
    pub router: axum::Router,
    pub state: Arc<FlowServiceState>,
    /// The embedded issuer's identifier when configured (for the
    /// readiness log; the issuer surface serves on the same router).
    pub embedded_issuer: Option<String>,
    /// v0.7.0: the embedded signing set, when one is configured —
    /// `main` wires its SIGHUP reload loop (issue #17: a registrar
    /// re-issues the key files; a refused reload keeps the live
    /// generation, a successful one swaps it atomically).
    pub embedded_signing: Option<Arc<siros_issuer_service::credentials::HotSigning>>,
}

pub async fn build(config: &Config) -> Result<App> {
    // Configuration FIRST, before any I/O: an EMPTY backend word is a
    // naming mistake, not a presentation-only deployment — the silent
    // degrade (empty => no backend) would move the failure to the
    // first issuance step. Refuse at startup, named.
    if config
        .issuer
        .backend_url
        .as_ref()
        .is_some_and(|url| url.trim().is_empty())
    {
        return Err(Error::configuration(
            "issuer.backend_url: empty is not a backend — drop the key \
             (the presentation-only shape) or name a URL",
        ));
    }
    // The definitions: every one loads and validates, or startup
    // refuses (fail-closed — a deployment's flow set is reviewed).
    let definitions_dir = config
        .definitions
        .dir
        .clone()
        .unwrap_or_else(|| "flows".to_owned());
    let definitions = FlowServiceState::load_definitions(&definitions_dir)?;

    // The plugin-allowlist discipline (§8.3): every definition's bind
    // steps resolve against the registry and pass their primitive's
    // parameter validation HERE — an unknown primitive or malformed
    // params refuse startup (a load refusal), never a mid-flow walk.
    let bind_registry = BindRegistry::standard();
    // The plugin allowlist (§6.7): token plugins and fetch providers
    // built from config — reviewed code, registered by name.
    let mut token_registry = crate::plugins::TokenRegistry::new();
    for plugin_cfg in &config.plugins.token {
        token_registry = token_registry.with(Box::new(crate::plugins::IdTokenPlugin::from_config(
            plugin_cfg,
        )?));
    }
    let mut fetch_registry = crate::plugins::FetchRegistry::new();
    for plugin_cfg in &config.plugins.fetch {
        fetch_registry = fetch_registry.with(Box::new(
            crate::plugins::HttpJsonPlugin::from_config(plugin_cfg)?,
        ));
    }
    for definition in definitions.values() {
        siros_flow_core::bind::validate_definition(definition, &bind_registry)?;
        crate::plugins::validate_definition(definition, &token_registry, &fetch_registry)?;
    }

    let public_url = Url::parse(
        &config
            .service
            .public_url
            .clone()
            .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned()),
    )
    .map_err(|e| Error::configuration(format!("service.public_url: {e}")))?;

    // The request-object signer (the verifier role) + its x5c.
    let (verifier_signer, cert_chain_der) = verifier_signing(config)?;

    // The PDP: configured ⇒ go-trust's AuthZEN client; absent ⇒
    // fail-closed (every presentation trust decision refuses).
    let pdp: Arc<dyn siros_issuer_service::pdp::TrustPdp> = match &config.pdp {
        Some(url) => Arc::new(siros_issuer_service::pdp::AuthZenPdp::new(url.clone())),
        None => {
            eprintln!(
                "siros-flow-service: no pdp configured: every presentation trust decision is pdp_unavailable"
            );
            Arc::new(siros_issuer_service::pdp::FailClosedPdp)
        }
    };

    // The embedded issuer (the additional trusted issuer), when
    // configured — its OID4VCI routes merge with the flow API. Its
    // loaded catalog also becomes the START-time validation surface
    // (issue #11): the flows' issuance credentials resolve against
    // the same catalog the issuance steps will drive. Its SessionCfg
    // (the flattened [embedded.session]) rides through to the
    // AppState — D12's tx_code grinding lockout included, so a
    // deployment tunes the whole session posture per-environment.
    let mut issuer_router: Option<axum::Router> = None;
    let mut embedded_issuer_identifier = None;
    let mut embedded_signing: Option<Arc<siros_issuer_service::credentials::HotSigning>> = None;
    let mut embedded_catalog: Option<std::sync::Arc<siros_verifier_core::ts11::Catalog>> = None;
    if let Some(embedded) = &config.embedded {
        let identifier = siros_issuer_core::oid4vci::issuer_identifier(
            &Url::parse(&embedded.issuer.issuer.url)
                .map_err(|e| Error::configuration(format!("issuer.embedded.issuer.url: {e}")))?,
        );
        // status_mode lives on the FLOW config's issuer section (the
        // embedded issuer's own config carries no such knob).
        let status_mode = config
            .issuer
            .status_mode
            .clone()
            .unwrap_or_else(|| "local".to_owned());
        if embedded.issuer.status_service.is_some() && status_mode != "service" {
            return Err(Error::configuration(
                "issuer.status_mode: status_service is configured but the mode is not service",
            ));
        }
        let (router, issuer_state, local_list, hot_signing) =
            build_embedded_issuer(&embedded.issuer, &pdp, config, &status_mode).await?;
        // The catalog snapshot for the start-time validation (the
        // refresh task may swap the issuer's live copy; the validation
        // surface rides the snapshot the deployment booted with — a
        // refreshed catalog's additions appear after restart, its
        // removals refuse at the issuance step's runtime backstop).
        embedded_catalog = Some(
            issuer_state
                .catalog
                .read()
                .expect("the embedded catalog lock")
                .clone(),
        );
        // The local status list serves on the merged router (the
        // wallet's GET /lists/{id}).
        let mut merged = router;
        if let Some(list) = local_list {
            // v0.7.0: capture the HOT signing set (not a snapshot) so
            // each GET takes a fresh one — a reloaded generation
            // signs immediately, the retired key never lingers.
            let signing = issuer_state.signing.clone();
            merged = merged.route(
                format!("/lists/{}", list.id).as_str(),
                axum::routing::get({
                    let list = list.clone();
                    move |headers: axum::http::HeaderMap| {
                        let list = list.clone();
                        let signer = signing.snapshot().credential.clone();
                        async move { crate::local_status::serve_list(list, signer, headers).await }
                    }
                }),
            );
        }
        issuer_router = Some(merged);
        embedded_issuer_identifier = Some(identifier);
        embedded_signing = Some(hot_signing);
    }

    // The backend the issuance steps drive: the embedded issuer when
    // present (the flow drives itself over its own public backend
    // API), else the configured external backend — else NONE (the
    // presentation-only shape). The old default ("127.0.0.1:8080" —
    // the flow service ITSELF) made reachable() probe this service's
    // own /healthz, whose handler probes the backend: the probe
    // recursed into itself and every standalone health check hung
    // (issue #25's validation finding). The assertion's aud is the
    // issuer's IDENTIFIER (the normalized form verify_bearer_assertion
    // compares against), not the raw URL.
    let backend = match (&config.embedded, &config.issuer.backend_url) {
        (Some(embedded), _) => embedded.issuer.issuer.url.clone(),
        (None, Some(url)) => url.clone(),
        (None, None) => String::new(),
    };
    let audience = config.issuer.audience.clone().unwrap_or_else(|| {
        Url::parse(&backend)
            .map(|url| siros_issuer_core::oid4vci::issuer_identifier(&url).to_owned())
            .unwrap_or_else(|_| backend.clone())
    });
    let integrator_id = config
        .issuer
        .integrator_id
        .clone()
        .unwrap_or_else(|| "https://flow.siros.org/".to_owned());
    let key_path = config
        .issuer
        .integrator_key_path
        .clone()
        .unwrap_or_else(|| "config/integrator.jwk".to_owned());
    let issuer: Arc<dyn IssuerClient> = if backend.is_empty() {
        // Presentation-only: no backend to drive (the old fictional
        // default recursed the health probe into itself — #25's
        // validation finding). The integrator key still loads above
        // (the config names it; a deployment naming it without a
        // backend is a presentation-only deployment).
        Arc::new(IssuerCoreClient::unconfigured())
    } else {
        Arc::new(IssuerCoreClient::new(
            Url::parse(&backend)
                .map_err(|e| Error::configuration(format!("the issuer backend: {e}")))?,
            audience,
            integrator_id.clone(),
            &key_path,
        )?)
    };

    // One process-wide SET emitter, sharing the request-object signer
    // through the presentation adapter. Absent [audit] means no emission.
    let audit = crate::audit::Audit::from_config(
        &config.audit,
        Arc::new(crate::presentation::KrypteringSignerAdapter {
            inner: verifier_signer.clone(),
        }),
        &integrator_id,
    )
    .await?;

    let state = Arc::new(FlowServiceState {
        definitions,
        definitions_dir,
        store: Arc::new(MemoryFlowStore::new()),
        vault: siros_issuer_service::vault::Vault::new()
            .map_err(|e| Error::configuration(e.to_string()))?,
        signer: verifier_signer,
        cert_chain_der,
        pdp,
        issuer,
        public_url: public_url.clone(),
        presentation_ttl_seconds: config.presentation_ttl_seconds,
        instance_ttl_seconds: config.instance_ttl_seconds,
        default_carrier: config
            .service
            .default_carrier
            .unwrap_or(siros_flow_core::language::Carrier::Deeplink),
        retention_after_final_seconds: config.retention_after_final_seconds,
        bind_registry,
        token_registry,
        fetch_registry,
        audit,
        embedded_catalog,
    });

    // The embedded merge: the issuer's own /healthz serves the
    // composite origin (one app, one health), so the flow routes ride
    // without theirs.
    let router = match issuer_router {
        Some(issuer_router) => crate::http::routes(state.clone()).merge(issuer_router),
        None => crate::http::router(state.clone()),
    };
    Ok(App {
        router,
        state,
        embedded_issuer: embedded_issuer_identifier,
        embedded_signing,
    })
}

type VerifierSigning = (Arc<dyn siros_issuer_core::signer::Signer>, Vec<Vec<u8>>);

/// Load a PKCS#8 EC P-256 PEM into the JWK the signer wants (the
/// family's key shape — create-pki.sh's verifier-style private key).
/// A PEM certificate chain (leaf first) → DER vectors.
fn pem_chain_to_der(path: &str) -> Result<Vec<Vec<u8>>> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| Error::configuration(format!("reading {path}: {e}")))?;
    pem::parse_many(pem)
        .map_err(|e| Error::configuration(format!("parsing {path}: {e}")))
        .map(|blocks| {
            blocks
                .into_iter()
                .map(|block| block.contents().to_vec())
                .collect()
        })
}

/// The verifier role's signing material: the request-object JWK and
/// the x5c chain.
fn verifier_signing(config: &Config) -> Result<VerifierSigning> {
    let signer: Arc<dyn siros_issuer_core::signer::Signer> = match (
        &config.signing.jwk_path,
        &config.signing.pem_path,
    ) {
        (Some(path), None) => {
            // The verifier role signs with the key's own algorithm
            // (v0.12.0's alg-generic adapter): the gate refuses what
            // the signing surfaces cannot honor at load (issue #18)
            // and stamps the RFC 7638 thumbprint.
            let mut jwk: jose_rs::jwk::Jwk = crate::keys::load_signing_key_file(path)
                .map_err(|e| Error::configuration(e.to_string()))?;
            if jwk.kid.is_none() {
                jwk.kid = Some(
                    siros_issuer_service::auth::thumbprint(&jwk)
                        .map_err(|e| Error::configuration(e.to_string()))?,
                );
            }
            Arc::new(
                siros_issuer_core::signer::JwkSigner::new(jwk)
                    .map_err(|e| Error::configuration(e.to_string()))?,
            )
        }
        (None, Some(path)) => {
            // The family's PKCS#8 EC PEM (create-pki.sh's shape,
            // any supported curve) — loaded into the same JWK. The
            // verifier role signs with the key's own algorithm
            // (v0.12.0's alg-generic adapter): the gate refuses what
            // the signing surfaces cannot honor at load (issue #18).
            let jwk = crate::keys::load_signing_key_file(path)?;
            Arc::new(
                siros_issuer_core::signer::JwkSigner::new(jwk)
                    .map_err(|e| Error::configuration(e.to_string()))?,
            )
        }
        (Some(_), Some(_)) => {
            return Err(Error::configuration(
                "signing: exactly one of jwk_path and pem_path",
            ));
        }
        (None, None) => {
            eprintln!(
                "siros-flow-service: no signing key configured: an ephemeral dev key signs request objects; development only"
            );
            let jwk = jose_rs::jwk::generate_ec("P-256")
                .map_err(|e| Error::configuration(format!("keygen: {e}")))?;
            Arc::new(
                siros_issuer_core::signer::JwkSigner::new(jwk)
                    .map_err(|e| Error::configuration(e.to_string()))?,
            )
        }
    };
    // The verifier role's x5c: PEM chain, leaf first → DER vectors.
    let cert_chain_der = match &config.signing.cert_chain_path {
        Some(path) => pem_chain_to_der(path)?,
        None => Vec::new(),
    };
    Ok((signer, cert_chain_der))
}

/// Wire the embedded issuer: a complete siros-issuer-service AppState
/// and router, sharing the flow's PDP. The flow's own integrator
/// identity is registered into the client registry automatically —
/// the issuance steps drive this issuer over its own backend API.
/// The fourth member is the hot signing set (v0.7.0) for the SIGHUP
/// reload loop the entry point wires.
type EmbeddedIssuer = (
    axum::Router,
    Arc<siros_issuer_service::api::AppState>,
    Option<std::sync::Arc<crate::local_status::LocalStatusList>>,
    Arc<siros_issuer_service::credentials::HotSigning>,
);

async fn build_embedded_issuer(
    config: &siros_issuer_service::config::Config,
    pdp: &Arc<dyn siros_issuer_service::pdp::TrustPdp>,
    flow_config: &Config,
    status_mode: &str,
) -> Result<EmbeddedIssuer> {
    // The embedded builder bypasses upstream Config::validate, so apply
    // its response-encryption curve gate HERE, before any catalog I/O:
    // absent = P-256, "P-384" = the readiness arm; everything else is
    // a startup configuration error, not a request-time surprise.
    if let Some(curve) = &config.signing.response_encryption_curve {
        if curve != "P-384" {
            return Err(Error::configuration(format!(
                "issuer.embedded.signing.response_encryption_curve {curve:?} is none of absent (P-256), \"P-384\""
            )));
        }
    }
    let catalog_source = siros_issuer_service::fetch::CatalogSource::from_config(&config.catalog)
        .map_err(|e| Error::configuration(e.to_string()))?;
    // Await the catalog (a network load when mirrors are configured —
    // the registry; fail-closed on any refusal, the circuit-catalog
    // discipline). Metadata generation SKIPS types this deployment
    // cannot issue (issuer-core 467d073: the metadata advertises what
    // it issues; a skipped type still fails closed at resolve).
    let catalog = siros_issuer_service::fetch::load_catalog(&catalog_source)
        .await
        .map_err(|e| Error::configuration(e.to_string()))?;

    // The issuer's credential-signing hot-reload set (v0.7.0): the
    // credential signer + chain load as ONE generation, re-read
    // atomically on SIGHUP; a surface with nothing configured keeps
    // its live signer over a reload (never rotates a key nobody
    // re-issued). BOOT/RELOAD PARITY (the review's finds): the
    // embedded [signing] config is JWK-JSON only — upstream reload
    // re-reads with serde_json::from_str, so a PEM jwk_path would
    // parse at boot (flow's loader) and refuse every reload. PEM
    // and the metadata/request-encryption members are rejected at
    // startup with a message naming the constraint; the chain rides
    // DER exactly as upstream reload loads it (validated by the
    // issuer when present, absent when not).
    if config.signing.pkcs11.is_some() {
        return Err(Error::configuration(
            "issuer.embedded.signing: pkcs11 is not supported by the embedded posture (reload parity) — jwk JSON only",
        ));
    }
    // v0.12.0's own startup validation, restated here (flow-core
    // builds the embedded AppState directly, bypassing the upstream
    // boot path): the proof/assertion/attestation allowlist is a
    // NON-EMPTY subset of this build's verification vocabulary — an
    // empty list boots an issuer that refuses every proof, a foreign
    // name would sail past the vocabulary restriction, and both are
    // configuration errors, not runtime surprises.
    if config.signing.accepted_algs.is_empty() {
        return Err(Error::configuration(
            "issuer.embedded.signing.accepted_algs: empty — the issuer would refuse every proof",
        ));
    }
    if let Some(foreign) = config
        .signing
        .accepted_algs
        .iter()
        .find(|alg| !siros_issuer_core::signer::JWS_ALGS.contains(&alg.as_str()))
    {
        return Err(Error::configuration(format!(
            "issuer.embedded.signing.accepted_algs: {foreign:?} is none of this build's {} vocabulary",
            siros_issuer_core::signer::JWS_ALGS.join("/")
        )));
    }
    if config.signing.metadata_pkcs11.is_some()
        || config.signing.metadata_jwk_path.is_some()
        || config.signing.request_encryption_jwk_path.is_some()
    {
        return Err(Error::configuration(
            "issuer.embedded.signing: the metadata and request-encryption members are not supported by the embedded posture (restart rotates them); configure only signing.jwk_path",
        ));
    }
    let hot_signing: Arc<siros_issuer_service::credentials::HotSigning> = {
        let jwk = match &config.signing.jwk_path.clone() {
            Some(path) => {
                // Async context: read the key file off the runtime
                // thread (Sonar S2242) — the same parity-with-reload
                // parse and the ES256 gate, just not blocking the
                // reactor while doing it.
                let text = tokio::task::spawn_blocking({
                    let path = path.clone();
                    move || std::fs::read_to_string(&path)
                })
                .await
                .map_err(|e| Error::configuration(format!("reading {path:?}: {e}")))?
                .map_err(|e| Error::configuration(format!("reading {path:?}: {e}")))?;
                // JSON only, exactly what the reload re-reads.
                let jwk: jose_rs::jwk::Jwk = serde_json::from_str(&text).map_err(|e| {
                    Error::configuration(format!(
                        "issuer.embedded.signing.jwk_path: JWK JSON only (reload parity): {e}"
                    ))
                })?;
                // The label derives from the key's own curve and is
                // gated (issue #18): the ES256-only signer refuses
                // anything it cannot honor at load. The kid defaults
                // to the RFC 7638 thumbprint when absent (the same
                // derivation load_key_file performs).
                let mut jwk = jwk;
                jwk.alg = Some(crate::keys::derive_alg(&jwk, &path.display().to_string())?);
                if jwk.kid.is_none() {
                    jwk.kid = Some(
                        siros_issuer_service::auth::thumbprint(&jwk)
                            .map_err(|e| Error::configuration(e.to_string()))?,
                    );
                }
                crate::keys::validate_signing_alg(&jwk, &path.display().to_string())?;
                jwk
            }
            None => {
                eprintln!(
                    "siros-flow-service: the embedded issuer has no signing.jwk_path: an ephemeral dev key signs its credentials; development only"
                );
                // v0.12.0's dev_key_curve, honored and VALIDATED:
                // P-256 (the default) or P-384 — anything else is a
                // configuration error at boot, never a silent P-256.
                let curve = config.signing.dev_key_curve.as_str();
                let mut jwk = jose_rs::jwk::generate_ec(
                    if curve == "P-384" {
                        "P-384"
                    } else if curve == "P-256" {
                        "P-256"
                    } else {
                        return Err(Error::configuration(format!(
                            "issuer.embedded.signing.dev_key_curve: {curve:?} is none of P-256/P-384 (this build's dev-key vocabulary)"
                        )));
                    },
                )
                .map_err(|e| Error::configuration(format!("keygen: {e}")))?;
                // The RFC 7638 thumbprint as the kid (the verifier
                // refuses an SD-JWT with neither kid nor x5c).
                jwk.kid = Some(
                    siros_issuer_service::auth::thumbprint(&jwk)
                        .map_err(|e| Error::configuration(e.to_string()))?,
                );
                jwk
            }
        };
        let credential: Arc<dyn siros_issuer_core::signer::Signer> = Arc::new(
            siros_issuer_core::signer::JwkSigner::new(jwk)
                .map_err(|e| Error::configuration(e.to_string()))?,
        );
        let credential = Arc::new(siros_issuer_service::signers::AlgTaggedSigner::new(
            credential,
        ));
        let credential_chain = match &config.signing.cert_chain_path {
            Some(path) => pem_chain_to_der(&path.display().to_string())?,
            None => Vec::new(),
        };
        siros_issuer_service::credentials::HotSigning::from_set(
            siros_issuer_service::credentials::SigningSet {
                credential,
                credential_chain,
                metadata: None,
                request_encryption_jwk: None,
                request_encryption_key: None,
                previous_request_encryption_key: None,
            },
            &config.signing,
        )
    };
    // The status allocator: the deployment's status service when
    // configured; the LOCAL in-process list when the mode asks for it
    // (the embedded default — fail-closed would mean no issuance);
    // NoAllocator otherwise (fail-closed).
    let mut local_list: Option<std::sync::Arc<crate::local_status::LocalStatusList>> = None;
    let allocator: Arc<dyn siros_issuer_service::status::StatusAllocator> = match &config
        .status_service
    {
        Some(status_cfg) => {
            // v0.10.0: the status-service token surface is
            // configurable. The assertion signer is the dedicated
            // key when configured, else rides the hot signing
            // generation (the CredentialSignerProxy).
            status_cfg
                .validate()
                .map_err(|e| Error::configuration(e.to_string()))?;
            let assertion_signer: Arc<dyn siros_issuer_core::signer::Signer> =
                match &status_cfg.assertion_jwk_path {
                    Some(key_path) => Arc::new(
                        siros_issuer_core::signer::JwkSigner::new(
                            crate::keys::load_signing_key_file(&key_path.display().to_string())?,
                        )
                        .map_err(|e| Error::configuration(e.to_string()))?,
                    ),
                    None => Arc::new(crate::snapshot_signer::AssertionSnapshotSigner::new(
                        hot_signing.clone(),
                    )),
                };
            let client = siros_issuer_service::status::SirosStatusClient::from_config(
                status_cfg,
                assertion_signer,
                config.issuer.url.clone(),
            )
            .map_err(|e| Error::configuration(e.to_string()))?;
            // Only the hot snapshot signer with assertion authentication
            // has a mutable generation window. A dedicated key or static
            // bearer token must not queue unrelated network operations
            // behind this mutex (whose wait is outside the HTTP timeout).
            if status_cfg.assertion_jwk_path.is_none() && status_cfg.static_token_path.is_none() {
                Arc::new(crate::snapshot_signer::SerializedStatusAllocator::new(
                    Arc::new(client),
                ))
            } else {
                Arc::new(client)
            }
        }
        None if status_mode == "local" => {
            // The in-process list: one shared list, random indices —
            // dev/staging posture, the conformance fixtures'
            // discipline. The SAME Arc backs the allocator, the
            // /lists/{id} route, and the update path — one list.
            eprintln!(
                "siros-flow-service: the embedded issuer uses the LOCAL status list (dev/staging): no deployed status_service"
            );
            let issuer_public = Url::parse(&config.issuer.url)
                .map_err(|e| Error::configuration(format!("issuer.url: {e}")))?;
            let list = std::sync::Arc::new(crate::local_status::LocalStatusList::new(
                "local",
                issuer_public,
            ));
            local_list = Some(list.clone());
            Arc::new(crate::local_status::LocalAllocator(list))
        }
        None => {
            eprintln!(
                "siros-flow-service: the embedded issuer has no status_service: issuance refuses (fail-closed, no silent unrevocable credentials)"
            );
            Arc::new(siros_issuer_service::status::NoAllocator)
        }
    };

    // The client registry: the configured set, plus the flow's own
    // integrator identity (the issuance step drives this issuer over
    // its own backend API).
    let mut clients = config.authorization.clients.clone();
    let integrator_id = flow_config
        .issuer
        .integrator_id
        .clone()
        .unwrap_or_else(|| "https://flow.siros.org/".to_owned());
    if let Some(key_path) = &flow_config.issuer.integrator_key_path {
        // The family's key shape accepted: PKCS#8 EC P-256 PEM (detected
        // The integrator key signs backend assertions (ES256 via
        // sign_jwt): the same ES256 gate (issue #18).
        let jwk: jose_rs::jwk::Jwk = crate::keys::load_signing_key_file(key_path)?;
        let public = jwk.to_public_jwk();
        let jwk_value = serde_json::to_value(&public)
            .map_err(|e| Error::configuration(format!("the integrator key: {e}")))?;
        clients
            .clients
            .entry(integrator_id.clone())
            .or_insert_with(|| siros_issuer_service::client_auth::ClientRegistration {
                jwks: vec![jwk_value],
                redirect_uris: vec![],
                allow_any_redirect_uri: false,
                scope: None,
            });
    }

    let (events_tx, _) = tokio::sync::broadcast::channel(64);
    let state = Arc::new(siros_issuer_service::api::AppState {
        catalog: Arc::new(std::sync::RwLock::new(Arc::new(catalog))),
        issuer_base: Url::parse(&config.issuer.url)
            .map_err(|e| Error::configuration(format!("issuer.url: {e}")))?,
        authorization_servers: vec![],
        refresh: Arc::new(siros_issuer_service::api::RefreshStatus::default()),
        sessions: Arc::new(siros_issuer_service::store::MemoryStore::new()),
        // v0.12.0: the DPoP proof allowlist rides the embedded [signing]
        // config (accepted_algs, default ES256+ES384).
        dpop: Arc::new(siros_issuer_service::dpop::DpopValidator::new(
            60,
            config.signing.accepted_algs.clone(),
        )),
        // The nonce ring (issuer-core's #3): the embedded issuer holds a
        // window of live public nonces, not one slot.
        public_nonces: Arc::new(Mutex::new(std::collections::VecDeque::new())),
        public_nonce_slots: 8,
        login_url: None,
        clients: Arc::new(clients),
        scopes: config.authorization.scopes.clone(),
        endpoint_paths: siros_issuer_core::oid4vci::EndpointPaths::default(),
        deferred_interval_seconds: 5,
        auxiliary_data_plans: BTreeMap::new(),
        // v0.9.0: the commitment store (the in-process default).
        commitments: Arc::new(siros_issuer_service::commitments::MemoryCommitments::new()),
        // v0.7.0: the four signing members collapsed into one
        // hot-reloadable generation.
        signing: hot_signing.clone(),
        attestation: Arc::new(siros_issuer_service::client_auth::WildcardRulesPolicy::new(
            Vec::new(),
        )),
        wallet_attestation: None,
        // v0.12.0 (issue #78): the proofs/DPoP/assertion/attestation
        // allowlist — the embedded [signing] config's own (default
        // both). NOT the credential signing algorithm (that is the
        // signing key's own curve).
        accepted_algs: config.signing.accepted_algs.clone(),
        pre_auth_binding: None,
        // The postures from issuer-core's b50b510 line: the conformance
        // default (client auth required on the pre-authorized grant) and
        // the refresh_token grant OFF — the flow service's embedded
        // issuer speaks exactly what it spoke before the pin bump.
        pre_authorized_client_auth: siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        refresh_token: None,
        // The step-back review's #8 — the DELIBERATE visible decision:
        // the embedded issuer opts OUT of required response encryption
        // (the v0.2 default is TRUE — "as much as possible" — and the
        // gdc plain-mode wallets would be refused by it). A flow
        // deployment whose wallets speak encryption flips this. The
        // to_wallet floor holds EITHER way, endpoint-enforced.
        response_encryption_required: false,
        response_encryption_curve: config.signing.response_encryption_curve.clone(),
        // Issue #41 (issuer-core's response display members): OFF for
        // the embedded issuer — the flow deployments' responses keep
        // the closed member set until their catalog documents carry
        // display content and a deployment opts in. The knob only ever
        // ADDS members around the auxiliary-data carrier; it never
        // gates the openings.
        // v0.5.0 (deployability): five AppState members at their
        // NEUTRAL test posture — the session TTL defaults, unlimited
        // concurrency, the explicit 2 MiB body limit, no background
        // loops (intervals 0), the no-op meter. These are LITERALS in
        // this harness, deliberately: the deployment's [embedded.*]
        // knobs that flow-core forwards are the issuer-session ones
        // below, not these.
        session_default_ttl_seconds: 300,
        session_max_ttl_seconds: 3600,
        // The ONE config-backed knob this builder reads: D12's
        // tx_code grinding lockout rides the [embedded.session]
        // SessionCfg (per-environment tunable; the shipped default
        // is 5 — our flows use fixed tx codes, so the counter never
        // trips).
        tx_code_max_attempts: config.session.tx_code_max_attempts,
        concurrency: std::sync::Arc::new(siros_issuer_service::concurrency::ConcurrencyGauge::new(
            0,
        )),
        max_body_bytes: 2 * 1024 * 1024,
        task_beats: std::sync::Arc::new(siros_issuer_service::api::TaskBeats::default()),
        metrics: std::sync::Arc::new(siros_issuer_service::metrics::RequestMetrics::new()),
        emit_credential_metadata_on_response: false,
        // The ARF disclosure policies (issuer-core's gap 3): ABSENT —
        // the embedded issuer's credentials speak the conformance
        // closed set; a flow deployment wanting per-credential policy
        // tables (CIR 2024/2979 Annex III; ETSI TS 119 472-3 §4.2.5)
        // gets them when the flow config grows an issuer-policy
        // passthrough. Absent by default is the issuer's own posture.
        disclosure_policies: BTreeMap::new(),
        vault: Arc::new(
            siros_issuer_service::vault::Vault::new()
                .map_err(|e| Error::configuration(e.to_string()))?,
        ),
        pdp: pdp.clone(),
        allocator,
        events_tx,
        credential_validity_seconds: config.issuance.credential_validity_seconds,
        access_token_ttl_seconds: config.issuance.access_token_ttl_seconds,
        c_nonce_ttl_seconds: config.issuance.c_nonce_ttl_seconds,
        rulebooks: HashMap::new(),
        zk_seeds: Default::default(),
        rate_counters: siros_issuer_service::rate_limit::WalletRateCounters::from_config(
            &config.rate_limit,
        ),
        rate_limit: config.rate_limit.clone(),
        circuit_manifest: None,
    });

    Ok((
        siros_issuer_service::api::router((*state).clone()),
        state,
        local_list,
        hot_signing,
    ))
}
