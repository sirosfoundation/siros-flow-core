//! The shared test scaffolding for the e2e AppState literals (ONE
//! copy of the pin-line postures — sonar's duplication gate tripped on
//! the same three lines across three test files, then on the whole
//! pasted AppState block: the harness AppState is ONE helper now).

/// The embedded issuer's postures from the issuer-core v0.2 pin:
/// a FRESH public-nonce ring per service (a window of live public
/// nonces — issuer-core's #3), the ring bound (8 concurrent
/// pre-session proofs), and the DELIBERATE plain posture (the review's
/// #8: the v0.2 default is encryption REQUIRED and the gdc plain-mode
/// wallets would be refused by it; the to_wallet floor holds either
/// way — endpoint-enforced).
#[allow(clippy::type_complexity)]
pub fn embedded_postures() -> (
    std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<(String, i64)>>>,
    usize,
    bool,
) {
    (
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        8,
        false,
    )
}

/// The integrator + suite-wallet client registry every harness wires
/// (the flow service's own identity + the dev wallet's test key).
pub fn flow_integrator_registry(
    public: &jose_rs::jwk::Jwk,
) -> siros_issuer_service::client_auth::ClientRegistry {
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "https://flow.example.org/".to_owned(),
        siros_issuer_service::client_auth::ClientRegistration {
            jwks: vec![serde_json::to_value(public.to_public_jwk()).unwrap()],
            redirect_uris: vec![],
            allow_any_redirect_uri: false,
            scope: None,
        },
    );
    clients.insert(
        "suite-wallet".to_owned(),
        siros_issuer_service::client_auth::ClientRegistration {
            jwks: vec![serde_json::json!({
                "kty": "EC",
                "x": "MpY3glbcq9njtQLM1hCREOrfQqPgOKyGOl7xkMwHsSI",
                "y": "ZDT-zr7lt2R12MaFbXuapq4eXS5hprKjegb5yq3UlXE",
                "crv": "P-256",
                "kid": "test-client-key-1",
                "alg": "ES256",
                "use": "sig",
            })],
            redirect_uris: vec![],
            allow_any_redirect_uri: false,
            scope: None,
        },
    );
    siros_issuer_service::client_auth::ClientRegistry { clients }
}

/// The e2e harness AppState, assembled once (the duplication gate's
/// second trip: the whole block was pasted per test file). The
/// neutral test posture is fixed here; the per-test variables — the
/// issuer's origin, the loaded catalog, the credential signer + its
/// x5c, the status allocator, the PDP, the event channel — arrive as
/// parameters. D12's tx_code grinding lockout (the v0.6.0 member)
/// rides at the shipped default (5): the fixtures use fixed tx codes,
/// so a test never grinds.
#[allow(clippy::type_complexity)]
#[allow(clippy::too_many_arguments)]
pub fn issuer_app_state(
    base: url::Url,
    catalog: siros_verifier_core::ts11::Catalog,
    integrator_public: &jose_rs::jwk::Jwk,
    signer: siros_issuer_core::signer::JwkSigner,
    cert_chain_der: Vec<Vec<u8>>,
    allocator: std::sync::Arc<dyn siros_issuer_service::status::StatusAllocator>,
    pdp: std::sync::Arc<dyn siros_issuer_service::pdp::TrustPdp>,
    events_tx: tokio::sync::broadcast::Sender<siros_issuer_service::api::SessionEventMessage>,
) -> siros_issuer_service::api::AppState {
    use std::collections::HashMap;
    use std::sync::Arc;
    let (public_nonces, public_nonce_slots, response_encryption_required) = embedded_postures();
    let clients = flow_integrator_registry(integrator_public);
    siros_issuer_service::api::AppState {
        catalog: Arc::new(std::sync::RwLock::new(Arc::new(catalog))),
        issuer_base: base,
        authorization_servers: vec![],
        refresh: Arc::new(siros_issuer_service::api::RefreshStatus::default()),
        sessions: Arc::new(siros_issuer_service::store::MemoryStore::new()),
        dpop: Arc::new(siros_issuer_service::dpop::DpopValidator::new(60)),
        public_nonces,
        public_nonce_slots,
        login_url: None,
        pre_authorized_client_auth: siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        refresh_token: None,
        response_encryption_required,
        emit_credential_metadata_on_response: false,
        metadata_signer: None,
        // v0.5.0 (deployability): the neutral test posture — the
        // shipped session TTL defaults, unlimited concurrency, the
        // explicit 2 MiB body limit, no background loops (intervals
        // 0), the no-op meter. The v0.6.0 line: D12's lockout at the
        // shipped default (the fixtures use fixed tx codes).
        tx_code_max_attempts: 5,
        session_default_ttl_seconds: 300,
        session_max_ttl_seconds: 3600,
        concurrency: Arc::new(siros_issuer_service::concurrency::ConcurrencyGauge::new(0)),
        max_body_bytes: 2 * 1024 * 1024,
        task_beats: Arc::new(siros_issuer_service::api::TaskBeats::default()),
        metrics: Arc::new(siros_issuer_service::metrics::RequestMetrics::new()),
        disclosure_policies: Default::default(),
        clients: Arc::new(clients),
        scopes: HashMap::new(),
        endpoint_paths: siros_issuer_core::oid4vci::EndpointPaths::default(),
        deferred_interval_seconds: 5,
        auxiliary_data_plans: Default::default(),
        request_encryption_key: None,
        cert_chain_der,
        attestation: Arc::new(siros_issuer_service::client_auth::WildcardRulesPolicy::new(
            Vec::new(),
        )),
        wallet_attestation: None,
        pre_auth_binding: None,
        signer: Arc::new(signer),
        vault: Arc::new(siros_issuer_service::vault::Vault::new().unwrap()),
        pdp,
        allocator,
        events_tx,
        credential_validity_seconds: 3600,
        access_token_ttl_seconds: 300,
        c_nonce_ttl_seconds: 300,
        rulebooks: HashMap::new(),
        zk_seeds: Default::default(),
        rate_counters: siros_issuer_service::rate_limit::WalletRateCounters::from_config(
            &Default::default(),
        ),
        rate_limit: Default::default(),
        circuit_manifest: None,
    }
}
