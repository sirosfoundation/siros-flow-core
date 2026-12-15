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
/// way — endpoint-enforced). Used by three of the four harness
/// binaries; the allow covers the fourth's clippy.
#[allow(dead_code)]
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
/// Used by three of the four harness binaries; the allow covers the
/// fourth's clippy.
#[allow(dead_code)]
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
#[allow(dead_code)]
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
        dpop: Arc::new(siros_issuer_service::dpop::DpopValidator::new(
            60,
            vec!["ES256".to_owned(), "ES384".to_owned()],
        )),
        public_nonces,
        public_nonce_slots,
        login_url: None,
        pre_authorized_client_auth: siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        refresh_token: None,
        response_encryption_required,
        response_encryption_curve: None,
        emit_credential_metadata_on_response: false,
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
        // v0.9.0: the commitment store (in-process default).
        commitments: Arc::new(siros_issuer_service::commitments::MemoryCommitments::new()),
        // v0.7.0: the four signing members are ONE hot-reload set.
        signing: siros_issuer_service::credentials::HotSigning::from_set(
            siros_issuer_service::credentials::SigningSet {
                credential: Arc::new(siros_issuer_service::signers::AlgTaggedSigner::new(
                    Arc::new(signer),
                )),
                credential_chain: cert_chain_der,
                metadata: None,
                request_encryption_jwk: None,
                request_encryption_key: None,
                previous_request_encryption_key: None,
            },
            &siros_issuer_service::config::SigningCfg::default(),
        ),
        attestation: Arc::new(siros_issuer_service::client_auth::WildcardRulesPolicy::new(
            Vec::new(),
        )),
        wallet_attestation: None,
        // v0.12.0: the neutral test posture — this build's full
        // verification vocabulary.
        accepted_algs: vec!["ES256".to_owned(), "ES384".to_owned()],
        pre_auth_binding: None,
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

// ─── The shared harness doubles and helpers ─────────────────────────────────

/// The permit-everything PDP double (the harness's trust posture: no
/// refusal should come from the trust plane; the flows under test
/// gate themselves).
pub struct PermitPdp;

#[async_trait::async_trait]
impl siros_issuer_service::pdp::TrustPdp for PermitPdp {
    async fn permit(
        &self,
        _query: &siros_issuer_core::trust::IssuanceTrustQuery,
    ) -> siros_issuer_core::Result<()> {
        Ok(())
    }
    async fn permit_presentation(
        &self,
        _query: &siros_verifier_core::trust::TrustQuery,
    ) -> siros_issuer_core::Result<()> {
        Ok(())
    }
    async fn permit_wallet_provider(
        &self,
        _query: &siros_issuer_core::trust::WalletProviderTrustQuery,
    ) -> siros_issuer_core::Result<()> {
        Ok(())
    }
}

/// The recording allocator (status indices): a deterministic
/// per-harness index counter — the tests assert the indices the
/// issuance recorded.
#[allow(dead_code)]
pub struct RecordingAllocator {
    pub list_url: url::Url,
    pub next_index: std::sync::atomic::AtomicU64,
}

#[async_trait::async_trait]
impl siros_issuer_service::status::StatusAllocator for RecordingAllocator {
    async fn allocate(
        &self,
        _exp: Option<String>,
    ) -> siros_issuer_core::Result<siros_issuer_core::status_client::StatusRef> {
        Ok(siros_issuer_core::status_client::StatusRef {
            list_url: self.list_url.clone(),
            index: self
                .next_index
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst),
        })
    }
    async fn update(
        &self,
        _list_url: &url::Url,
        _index: u64,
        _status: siros_issuer_core::status_client::Status,
    ) -> siros_issuer_core::Result<()> {
        Ok(())
    }
}

/// The issuer harness's signing key (a fresh ES256 pair, kid-tagged).
pub fn test_signer(kid: &str) -> (siros_issuer_core::signer::JwkSigner, jose_rs::jwk::Jwk) {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    jwk.alg = Some("ES256".to_owned());
    jwk.kid = Some(kid.to_owned());
    let signer = siros_issuer_core::signer::JwkSigner::new(jwk.clone()).expect("signer");
    (signer, jwk)
}

/// The verifier-issuer leaf's DER chain (SAN DNS = the harness host).
pub fn signer_cert_chain(private: &jose_rs::jwk::Jwk) -> Vec<Vec<u8>> {
    let d = private.d.as_deref().expect("private scalar");
    let bytes = siros_issuer_core::sdjwt_issue::b64u_decode(d).expect("d is base64url");
    let key = p256::ecdsa::SigningKey::from_slice(&bytes).expect("signing key");
    use p256::pkcs8::EncodePrivateKey;
    let pkcs8 = key.to_pkcs8_der().unwrap();
    let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .unwrap();
    let params = rcgen::CertificateParams::new(vec!["flow.example.org".to_string()]).unwrap();
    vec![params.self_signed(&kp).unwrap().der().to_vec()]
}

/// A wallet-side ES256 key (used by two of the three harnesses; the
/// third's binary does not carry it, hence the allow).
#[allow(dead_code)]
pub fn ec_key() -> jose_rs::jwk::Jwk {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    jwk.alg = Some("ES256".to_owned());
    jwk
}

/// Sign a JWT with the harness's shape (typ-tagged, optional embedded JWK).
/// (Three of four harnesses; the allow covers the rest.)
#[allow(dead_code)]
pub fn sign_jwt(
    key: &jose_rs::jwk::Jwk,
    typ: &str,
    claims: &serde_json::Value,
    embed_jwk: bool,
) -> String {
    let mut header = jose_rs::JoseHeader::new("ES256");
    header.typ = Some(typ.to_owned());
    header.kid = key.kid.clone();
    if embed_jwk {
        header.jwk = Some(serde_json::to_value(key.to_public_jwk()).unwrap());
    }
    let payload = serde_json::to_vec(claims).unwrap();
    let mut opts = jose_rs::jws::compact::SignOptions::new();
    if embed_jwk {
        opts = opts.with_key_reference_headers(true);
    }
    jose_rs::jws::compact::sign_with_jwk_options(key, &payload, &header, &opts).expect("jwt signs")
}

/// The family clock.
pub fn now_unix() -> i64 {
    siros_issuer_service::status::now_unix()
}
