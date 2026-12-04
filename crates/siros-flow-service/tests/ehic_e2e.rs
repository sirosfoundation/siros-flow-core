//! The PID→EHIC end-to-end (P-bw1's exit criterion, the MVP flow):
//! the `ehic-pid-presentation` DEFINITION drives the whole journey —
//! no flow-specific code, the driver walks the definition.
//!
//! The path, each hop a protocol surface a vc-compatible wallet
//! already speaks:
//!
//! 1. `POST /flows/ehic-pid-presentation/start` → the signed OID4VP
//!    request object (verifier-core `create_request`, the Mode B
//!    shape) + the response_uri.
//! 2. The wallet presents a PID (issued by a test PID issuer,
//!    x5c-carried — the verifier resolves and verifies it; trust is
//!    the PDP's) to the response_uri (`direct_post.jwt`).
//! 3. The driver adopts the verified claims and runs the `issuance`
//!    step: the issuer backend API (the integrator surface,
//!    RFC 7523-authenticated — the same API a portal drives) creates
//!    the EHIC session; the reply carries the credential offer.
//! 4. The wallet redeems the offer at the issuer's own OID4VCI
//!    surface (offer → token → credential) — the flow never fronts
//!    issuance.
//! 5. The EHIC verifies in verifier-core with the issuer's key, its
//!    claims the PID's (the definition's declarative subject).
//!
//! Sources of truth: the OID4VP request/response shapes (verifier-core,
//! the OIDF-conformance-proven Mode B path), the OID4VCI offer/token/
//! credential traffic (issuer-core, the OIDF-conformance-proven
//! pre-authorized path), and the definition itself (flows/).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use url::Url;

use siros_flow_core::bind::BindRegistry;
use siros_flow_service::state::FlowServiceState;
use siros_flow_service::store::MemoryFlowStore;
use siros_flow_service::IssuerCoreClient;
// ONE copy of the pin-line postures (the duplication gate).
#[path = "common/mod.rs"]
mod common;

const ISSUER_BASE: &str = "http://127.0.0.1:8080";

// ─── Test PDPs (both boundaries permit; refusals are unit-tested) ───────────

struct PermitPdp;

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

// ─── The recording allocator (status indices) ──────────────────────────────

struct RecordingAllocator {
    list_url: Url,
    next_index: AtomicU64,
}

#[async_trait::async_trait]
impl siros_issuer_service::status::StatusAllocator for RecordingAllocator {
    async fn allocate(
        &self,
        _exp: Option<String>,
    ) -> siros_issuer_core::Result<siros_issuer_core::status_client::StatusRef> {
        Ok(siros_issuer_core::status_client::StatusRef {
            list_url: self.list_url.clone(),
            index: self.next_index.fetch_add(1, Ordering::SeqCst),
        })
    }
    async fn update(
        &self,
        _list_url: &Url,
        _index: u64,
        _status: siros_issuer_core::status_client::Status,
    ) -> siros_issuer_core::Result<()> {
        Ok(())
    }
}

// ─── Spawn helpers ─────────────────────────────────────────────────────────

fn test_signer(kid: &str) -> (siros_issuer_core::signer::JwkSigner, jose_rs::jwk::Jwk) {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    jwk.alg = Some("ES256".to_owned());
    jwk.kid = Some(kid.to_owned());
    let signer = siros_issuer_core::signer::JwkSigner::new(jwk.clone()).expect("signer");
    (signer, jwk)
}

fn signer_cert_chain(private: &jose_rs::jwk::Jwk) -> Vec<Vec<u8>> {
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

fn issuer_config() -> siros_issuer_service::config::Config {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .display()
        .to_string();
    siros_issuer_service::config::Config::from_toml_str(&format!(
        r#"
[issuer]
url = "http://127.0.0.1:8080"

[catalog]
static_dir = "{dir}/ts11"
refresh_seconds = 0
"#
    ))
    .unwrap()
}

/// The integrator identity the flow service presents to the issuer
/// backend (registered in the issuer's client registry).
const FLOW_INTEGRATOR_ID: &str = "https://flow.example.org/";

const CLIENT_PRIVATE_JWK: &str = r#"{"kty":"EC","x":"MpY3glbcq9njtQLM1hCREOrfQqPgOKyGOl7xkMwHsSI","y":"ZDT-zr7lt2R12MaFbXuapq4eXS5hprKjegb5yq3UlXE","crv":"P-256","d":"gaknst5YK3n03zh8vvDXA4HydaNQfzYtnC0CiMHADmI","kid":"test-client-key-1","alg":"ES256","use":"sig"}"#;

fn flow_integrator_registry(
    public: &jose_rs::jwk::Jwk,
) -> siros_issuer_service::client_auth::ClientRegistry {
    let mut clients = HashMap::new();
    clients.insert(
        FLOW_INTEGRATOR_ID.to_owned(),
        siros_issuer_service::client_auth::ClientRegistration {
            jwks: vec![serde_json::to_value(public.to_public_jwk()).unwrap()],
            redirect_uris: vec![],
            allow_any_redirect_uri: false,
            scope: None,
        },
    );
    // The suite-shaped wallet client (the issuer's token endpoint demands
    // client auth on every grant — the §12.2-resolved surface).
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
            redirect_uris: vec!["http://localhost:3000/cb".to_owned()],
            allow_any_redirect_uri: false,
            scope: Some("pid".to_owned()),
        },
    );
    siros_issuer_service::client_auth::ClientRegistry { clients }
}

async fn spawn_issuer(
    integrator_public: &jose_rs::jwk::Jwk,
) -> (
    String,
    siros_issuer_core::signer::JwkSigner,
    Arc<RecordingAllocator>,
) {
    let config = issuer_config();
    let (signer, private) = test_signer("test-issuer-key");
    let catalog_source =
        siros_issuer_service::fetch::CatalogSource::from_config(&config.catalog).unwrap();
    let catalog = futures_util::FutureExt::now_or_never(async {
        siros_issuer_service::fetch::load_catalog(&catalog_source).await
    })
    .unwrap()
    .unwrap();
    let (events_tx, _) = tokio::sync::broadcast::channel(64);
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(3),
    });
    let (public_nonces, public_nonce_slots, response_encryption_required) =
        common::embedded_postures();
    let state = siros_issuer_service::api::AppState {
        catalog: Arc::new(std::sync::RwLock::new(Arc::new(catalog))),
        issuer_base: Url::parse(ISSUER_BASE).unwrap(),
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
        // v0.5.0 (deployability): the six new AppState members, at
        // their neutral test posture — the configured session TTL
        // defaults, unlimited concurrency, the explicit 2 MiB body
        // limit, no background loops (intervals 0), the no-op meter.
        // The v0.6.0 member: D12's tx_code grinding lockout (the
        // neutral default; 0 = the old unlimited posture — our
        // flows use fixed tx codes, so the counter never trips).
        tx_code_max_attempts: 5,
        session_default_ttl_seconds: 300,
        session_max_ttl_seconds: 3600,
        concurrency: std::sync::Arc::new(siros_issuer_service::concurrency::ConcurrencyGauge::new(
            0,
        )),
        max_body_bytes: 2 * 1024 * 1024,
        task_beats: std::sync::Arc::new(siros_issuer_service::api::TaskBeats::default()),
        metrics: std::sync::Arc::new(siros_issuer_service::metrics::RequestMetrics::new()),
        disclosure_policies: Default::default(),
        clients: Arc::new(flow_integrator_registry(integrator_public)),
        scopes: HashMap::new(),
        endpoint_paths: siros_issuer_core::oid4vci::EndpointPaths::default(),
        deferred_interval_seconds: 5,
        auxiliary_data_plans: std::collections::BTreeMap::new(),
        request_encryption_key: None,
        cert_chain_der: signer_cert_chain(&private),
        attestation: Arc::new(siros_issuer_service::client_auth::WildcardRulesPolicy::new(
            Vec::new(),
        )),
        wallet_attestation: None,
        pre_auth_binding: None,
        signer: Arc::new(signer.clone()),
        vault: Arc::new(siros_issuer_service::vault::Vault::new().unwrap()),
        pdp: Arc::new(PermitPdp),
        allocator: allocator.clone(),
        events_tx,
        credential_validity_seconds: 3600,
        access_token_ttl_seconds: 300,
        c_nonce_ttl_seconds: 300,
        rulebooks: HashMap::new(),
        zk_seeds: Default::default(),
        rate_counters: siros_issuer_service::rate_limit::WalletRateCounters::from_config(
            &config.rate_limit,
        ),
        rate_limit: config.rate_limit.clone(),
        circuit_manifest: None,
    };
    let app = siros_issuer_service::api::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (
        format!("http://{addr}"),
        siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
        allocator,
    )
}

async fn spawn_flow(
    definitions_dir: &str,
    issuer_base_url: &str,
    issuer_public_identifier: String,
    integrator_key: jose_rs::jwk::Jwk,
) -> String {
    let definitions = FlowServiceState::load_definitions(definitions_dir).unwrap();
    let (signer, private) = test_signer("test-flow-key");
    let _ = signer;
    let client = IssuerCoreClient::new(
        Url::parse(issuer_base_url).unwrap(),
        issuer_public_identifier,
        FLOW_INTEGRATOR_ID.to_owned(),
        // The integrator key rides a temp file (the client reads the
        // path; the test writes the JWK it also registered).
        {
            // Unique per call: the tests run concurrently in one
            // process and a shared name races (one truncates while
            // another reads).
            static SPAWNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = SPAWNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let path = std::env::temp_dir()
                .join(format!("flow-integrator-{}-{n}.jwk", std::process::id()));
            std::fs::write(&path, serde_json::to_string(&integrator_key).unwrap()).unwrap();
            path.display().to_string()
        }
        .as_str(),
    )
    .unwrap();
    let state = Arc::new(FlowServiceState {
        definitions,
        definitions_dir: definitions_dir.to_owned(),
        store: Arc::new(MemoryFlowStore::new()),
        vault: siros_issuer_service::vault::Vault::new().unwrap(),
        signer: {
            // The verifier-role signer: signs request objects.
            let (verifier_signer, _) = test_signer("test-flow-verifier-key");
            Arc::new(verifier_signer)
        },
        cert_chain_der: signer_cert_chain(&private),
        pdp: Arc::new(PermitPdp),
        issuer: Arc::new(client),
        public_url: Url::parse("http://127.0.0.1:8080").unwrap(),
        presentation_ttl_seconds: 300,
        instance_ttl_seconds: 600,
        default_carrier: siros_flow_core::language::Carrier::Deeplink,
        retention_after_final_seconds: 3_600,
        bind_registry: BindRegistry::standard(),
        token_registry: siros_flow_service::plugins::TokenRegistry::new(),
        fetch_registry: siros_flow_service::plugins::FetchRegistry::new(),
        // No embedded issuer in this harness (an external backend): the
        // start-time catalog validation is the embedded path's (issue #11);
        // the runtime refusal is the backstop here.
        embedded_catalog: None,
    });
    let app = siros_flow_service::http::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

// ─── Wallet-side helpers (the vc-compatible shapes) ─────────────────────────

fn ec_key() -> jose_rs::jwk::Jwk {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    jwk.alg = Some("ES256".to_owned());
    jwk
}

fn sign_jwt(key: &jose_rs::jwk::Jwk, typ: &str, claims: &Value, embed_jwk: bool) -> String {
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

fn now_unix() -> i64 {
    siros_issuer_service::status::now_unix()
}

fn proof_jwt(holder: &jose_rs::jwk::Jwk, issuer_base: &Url, nonce: &str) -> String {
    sign_jwt(
        holder,
        "openid4vci-proof+jwt",
        &json!({
            "iss": "wallet",
            "aud": siros_issuer_core::oid4vci::issuer_identifier(issuer_base),
            "nonce": nonce,
            "iat": now_unix(),
        }),
        true,
    )
}

// ─── The flow ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_pid_to_ehic_flow_runs_definition_driven_end_to_end() {
    use siros_verifier_core::sdjwt::HashAlg;
    use siros_verifier_core::testutil::{self, IssueSpec, KbSpec, Seg};

    // The issuer and the flow service, side by side (the deployment
    // shape: the flow drives the issuer's backend API).
    let (integrator_signer, integrator_private) = test_signer("flow-integrator-key");
    let _ = integrator_signer;
    let (issuer_url, issuer_signer, allocator) =
        spawn_issuer(&integrator_private.to_public_jwk()).await;
    let definitions_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../flows")
        .display()
        .to_string();
    let issuer_identifier =
        siros_issuer_core::oid4vci::issuer_identifier(&Url::parse(ISSUER_BASE).unwrap()).to_owned();
    let flow_url = spawn_flow(
        &definitions_dir,
        &issuer_url,
        issuer_identifier.clone(),
        integrator_private,
    )
    .await;

    let client = reqwest::Client::new();

    // 1. Start the flow (the definition does the rest).
    let start_response = client
        .post(format!("{flow_url}/flows/ehic-pid-presentation/start"))
        .json(&json!({"coverage": {"pan": "n/a", "document_number": "n/a", "starting_date": "n/a", "ending_date": "n/a", "date_of_issuance": "n/a", "authentic_source": "n/a"}}))
        .send()
        .await
        .unwrap();
    let start_status = start_response.status();
    let start_text = start_response.text().await.unwrap();
    let start: Value = serde_json::from_str(&start_text)
        .unwrap_or_else(|_| panic!("the start reply (HTTP {start_status}): {start_text}"));
    let jar = start["authorization_request"]
        .as_str()
        .unwrap_or_else(|| panic!("the start reply carries no request object: {start_text}"))
        .to_owned();
    let instance = start["instance"].as_str().unwrap().to_owned();
    assert!(instance.starts_with("ehic-pid-presentation_"));

    // 1a. The request-by-reference shapes a real wallet consumes
    //     (§6.1: the deep-link carrier carries a request_uri): the
    //     JAR is served at request_uri (peek — a wallet may fetch it
    //     repeatedly), and the deep link opens
    //     openid4vp://?client_id=…&request_uri=… with the request
    //     object's own client_id (the x509_hash scheme id).
    // The configured public URL builds the request_uri (the one-URL
    // rule) — rewritten to the spawned port for the wallet leg, the
    // same convention the response_uri uses.
    let request_uri = start["request_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, flow_url.trim_end_matches('/'));
    let fetched = client.get(&request_uri).send().await.unwrap();
    assert_eq!(fetched.status(), 200);
    assert_eq!(
        fetched.headers()["content-type"],
        "application/oauth-authz-req+jwt",
        "the OID4VP request-object media type"
    );
    assert_eq!(
        fetched.headers()["access-control-allow-origin"],
        "*",
        "the wallet fetches the request cross-origin (vc's CORS discipline)"
    );
    assert_eq!(
        fetched.text().await.unwrap(),
        jar,
        "the same request object"
    );
    // Repeated fetches are fine (peek, not claim).
    assert_eq!(client.get(&request_uri).send().await.unwrap().status(), 200);

    let deep_link = start["deep_link"].as_str().unwrap().to_owned();
    assert!(deep_link.starts_with("openid4vp://?"), "{deep_link}");
    let deep: std::collections::BTreeMap<String, String> = deep_link
        .trim_start_matches("openid4vp://?")
        .split('&')
        .map(|pair| {
            pair.split_once('=')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .unwrap()
        })
        .map(|(k, v)| {
            (
                k,
                urlencoding::decode(&v).map(|v| v.to_string()).unwrap_or(v),
            )
        })
        .collect();
    let jar_payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        deep["client_id"],
        jar_payload["client_id"].as_str().unwrap(),
        "the deep link carries the request object's own client_id"
    );
    assert_eq!(
        deep["request_uri"].as_str(),
        start["request_uri"].as_str().unwrap(),
        "the deep link carries the request_uri"
    );
    // A bogus handle finds no request object (and the claim was not
    // consumed by the peeks: the flow still completes below).
    let bogus = client
        .get(format!("{flow_url}/request-object/fr_nope"))
        .send()
        .await
        .unwrap();
    assert_ne!(bogus.status(), 200);

    // 2. The wallet reads the request object: nonce, state, client_id,
    //    the ephemeral encryption key, the response_uri (rewritten to
    //    the spawned flow service's real port).
    let jar_payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    // vct_values matches ANY listed type (the registry's PID
    // generations + the classic v1) — the fixture lists them.
    let vct_values = jar_payload["dcql_query"]["credentials"][0]["meta"]["vct_values"]
        .as_array()
        .expect("the PID query lists its vct_values");
    assert!(vct_values.iter().any(|v| v == "urn:eudi:pid:arf-1.8:1"));
    let oid4vp_nonce = jar_payload["nonce"].as_str().unwrap().to_owned();
    let oid4vp_state = jar_payload["state"].as_str().unwrap().to_owned();
    let oid4vp_client_id = jar_payload["client_id"].as_str().unwrap().to_owned();
    let response_uri = jar_payload["response_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, flow_url.trim_end_matches('/'));
    let enc_pub: jose_rs::jwk::Jwk =
        serde_json::from_value(jar_payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let enc_kid = enc_pub.kid.clone().unwrap();

    // 3. The wallet holds a PID issued by another issuer (x5c-carried;
    //    trust is the PDP's — the same PID shape the Mode B e2e uses).
    let (pid_issuer_cert, pid_issuer_key) = testutil::self_signed_ec("pid-issuer.example", "ES256");
    let holder = testutil::ec_jwk("ES256", "holder");
    let now = now_unix();
    let mut spec = IssueSpec::new(json!({
        "iss": "https://pid-issuer.example",
        "vct": "urn:eudi:pid:1",
        "iat": now - 10,
        "exp": now + 100_000,
        "given_name": "Presented",
        "family_name": "Subject",
        "birthdate": "1999-12-31",
    }));
    spec.holder_pub = Some(testutil::public_of(&holder));
    spec.x5c_der = vec![pid_issuer_cert];
    spec.conceal = vec![
        vec![Seg::Key("given_name")],
        vec![Seg::Key("family_name")],
        vec![Seg::Key("birthdate")],
    ];
    let issued_pid = testutil::issue(&pid_issuer_key, &spec).unwrap();
    let presentation = testutil::present(
        &issued_pid,
        &[0, 1, 2],
        Some(KbSpec {
            holder: &holder,
            aud: &oid4vp_client_id,
            nonce: &oid4vp_nonce,
            iat: now,
        }),
        HashAlg::Sha256,
    )
    .unwrap();

    // 4. direct_post.jwt: vp_token + state, JWE-encrypted to the
    //    request's ephemeral key, POSTed to the response_uri.
    let body = serde_json::to_vec(&json!({
        "vp_token": { "pid": [presentation] },
        "state": oid4vp_state,
    }))
    .unwrap();
    let jwe = siros_issuer_core::response::encrypt_response(
        &enc_pub,
        &body,
        Some(&enc_kid),
        jose_rs::algorithm::JweEncryption::A128GCM,
    )
    .unwrap();
    let reply: Value = client
        .post(&response_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("response={}", urlencoding::encode(&jwe)))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reply["next"], "complete", "the walk completed: {reply}");
    let offer = &reply["credential_offers"][0];
    assert_eq!(offer["credential"], "urn:eudi:ehic:1");
    // The offer URI points at the issuer's configured base — rewritten
    // to the spawned issuer's port for the wallet leg.
    let offer_uri = offer["offer_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, issuer_url.trim_end_matches('/'));
    let deep_link = offer["deep_link"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, issuer_url.trim_end_matches('/'));

    // 5. The wallet fetches the offer (the offer URI is the bearer) and
    //    redeems the pre-authorized grant at the issuer's own surface.
    let offer_path = offer_uri.trim_start_matches(&issuer_url).to_owned();
    let offer_response = client
        .get(format!("{issuer_url}{offer_path}"))
        .send()
        .await
        .unwrap();
    let offer_status = offer_response.status();
    let offer_text = offer_response.text().await.unwrap();
    let offer: Value = serde_json::from_str(&offer_text)
        .unwrap_or_else(|_| panic!("the offer (HTTP {offer_status}): {offer_text}"));
    let code = offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]
        ["pre-authorized_code"]
        .as_str()
        .unwrap_or_else(|| panic!("the pre-authorized grant, offer: {offer}"));

    let client_key: jose_rs::jwk::Jwk =
        serde_json::from_str(CLIENT_PRIVATE_JWK).expect("the test client key");
    let client_assertion = sign_jwt(
        &client_key,
        "jwt",
        &json!({
            "iss": "suite-wallet",
            "sub": "suite-wallet",
            "aud": siros_issuer_core::oid4vci::issuer_identifier(&Url::parse(ISSUER_BASE).unwrap()),
            "iat": now_unix(),
            "exp": now_unix() + 300,
        }),
        true,
    );
    let token_response = client
        .post(format!("{issuer_url}/token"))
        .form(&[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:pre-authorized_code".to_owned(),
            ),
            ("pre-authorized_code", code.to_owned()),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion", client_assertion),
        ])
        .send()
        .await
        .unwrap();
    let token_status = token_response.status();
    let token_text = token_response.text().await.unwrap();
    let token: Value = serde_json::from_str(&token_text)
        .unwrap_or_else(|_| panic!("the token (HTTP {token_status}): {token_text}"));
    assert!(
        token["access_token"].is_string(),
        "the token answered: {token}"
    );
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();

    // 6. Proof + credential: the EHIC, its subject the PID's verified
    //    claims (the definition's declarative derivation).
    let wallet_key = ec_key();
    let proof = proof_jwt(&wallet_key, &Url::parse(ISSUER_BASE).unwrap(), &c_nonce);
    let credential: Value = client
        .post(format!("{issuer_url}/credential"))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "urn:eudi:ehic:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ehic = credential["credentials"][0]["credential"]
        .as_str()
        .expect("the EHIC");

    // 7. The oracle: the EHIC verifies in verifier-core with the
    //    issuer's key, and its claims are the PID's.
    use siros_verifier_core::sdjwt::{HolderBinding, StaticKey, VerifyParams};
    let verified = siros_verifier_core::sdjwt::verify(
        ehic,
        &StaticKey(
            siros_issuer_core::signer::Signer::public_jwk(&issuer_signer)
                .expect("the issuer's public key"),
        ),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("the EHIC verifies in verifier-core");
    assert_eq!(verified.vct, "urn:eudi:ehic:1");
    assert_eq!(verified.claims["given_name"], "Presented");
    assert_eq!(verified.claims["family_name"], "Subject");
    assert_eq!(verified.claims["birthdate"], "1999-12-31");

    // The flow instance is completed; a status read shows the
    // definition's digest (the PDP-evidence identity).
    let status: Value = client
        .get(format!("{flow_url}/flows/{instance}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["state"], "completed");
    assert!(
        status["definition_digest"]
            .as_str()
            .is_some_and(|digest| !digest.is_empty()),
        "the digest rides the instance"
    );
    // §6.6: the notify step's typed event rides the record — the
    // kind and the definition-authored message, never values.
    let events = status["events"].as_array().expect("the event log");
    assert!(
        events.iter().any(|e| e["event"] == "credential-issued"
            && e["step"] == "tell-issued"
            && e["message"].as_str().is_some_and(|m| m.contains("EHIC"))),
        "the events: {events:?}"
    );
    // The status is clear-data only: no claim values (§10).
    let raw = status.to_string();
    assert!(!raw.contains("Presented"), "no subject data in status");

    // The allocator recorded the EHIC's status index (a real index,
    // not the flow's bookkeeping).
    assert_eq!(allocator.next_index.load(Ordering::SeqCst), 4);

    // The deep link carries the same offer (the same-device carrier).
    assert!(
        deep_link.starts_with("openid-credential-offer://?credential_offer_uri="),
        "{deep_link}"
    );
}

// ─── §6.6: the typed SSE stream (the embedding frontend's audience) ────────

#[tokio::test]
async fn the_sse_stream_delivers_the_typed_event_live() {
    use futures_util::StreamExt;
    use siros_verifier_core::sdjwt::HashAlg;
    use siros_verifier_core::testutil::{self, IssueSpec, KbSpec, Seg};

    let (integrator_signer, integrator_private) = test_signer("flow-integrator-key");
    let _ = integrator_signer;
    let (issuer_url, _issuer_signer, _allocator) =
        spawn_issuer(&integrator_private.to_public_jwk()).await;
    let definitions_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../flows")
        .display()
        .to_string();
    let flow_url = spawn_flow(
        &definitions_dir,
        &issuer_url,
        siros_issuer_core::oid4vci::issuer_identifier(&Url::parse(ISSUER_BASE).unwrap()).to_owned(),
        integrator_private,
    )
    .await;
    let client = reqwest::Client::new();

    // Start the flow and SUBSCRIBE before driving the walk — the
    // stream must deliver the event as it is recorded.
    let start: Value = client
        .post(format!("{flow_url}/flows/ehic-pid-presentation/start"))
        .json(&json!({"coverage": {"pan": "n/a", "document_number": "n/a", "starting_date": "n/a", "ending_date": "n/a", "date_of_issuance": "n/a", "authentic_source": "n/a"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let instance = start["instance"].as_str().unwrap().to_owned();
    let jar = start["authorization_request"].as_str().unwrap().to_owned();
    let response = client
        .get(format!("{flow_url}/flows/{instance}/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.headers()["content-type"],
        "text/event-stream",
        "the SSE media type"
    );

    // Drive the walk (the same presentation leg as the main e2e).
    let payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    let nonce = payload["nonce"].as_str().unwrap().to_owned();
    let oid4vp_state = payload["state"].as_str().unwrap().to_owned();
    let client_id = payload["client_id"].as_str().unwrap().to_owned();
    let response_uri = payload["response_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, flow_url.trim_end_matches('/'));
    let enc_pub: jose_rs::jwk::Jwk =
        serde_json::from_value(payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let enc_kid = enc_pub.kid.clone().unwrap();

    let (issuer_cert, issuer_key) = testutil::self_signed_ec("pid-issuer.example", "ES256");
    let holder = testutil::ec_jwk("ES256", "holder");
    let now = now_unix();
    let mut spec = IssueSpec::new(json!({
        "iss": "https://pid-issuer.example",
        "vct": "urn:eudi:pid:1",
        "iat": now - 10,
        "exp": now + 100_000,
        "given_name": "Streamed",
        "family_name": "Event",
        "birthdate": "1999-12-31",
    }));
    spec.holder_pub = Some(testutil::public_of(&holder));
    spec.x5c_der = vec![issuer_cert];
    spec.conceal = vec![
        vec![Seg::Key("given_name")],
        vec![Seg::Key("family_name")],
        vec![Seg::Key("birthdate")],
    ];
    let issued = testutil::issue(&issuer_key, &spec).unwrap();
    let presentation = testutil::present(
        &issued,
        &[0, 1, 2],
        Some(KbSpec {
            holder: &holder,
            aud: &client_id,
            nonce: &nonce,
            iat: now,
        }),
        HashAlg::Sha256,
    )
    .unwrap();
    let body = serde_json::to_vec(&json!({
        "vp_token": { "pid": [presentation] },
        "state": oid4vp_state,
    }))
    .unwrap();
    let jwe = siros_issuer_core::response::encrypt_response(
        &enc_pub,
        &body,
        Some(&enc_kid),
        jose_rs::algorithm::JweEncryption::A128GCM,
    )
    .unwrap();
    let reply: Value = client
        .post(&response_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("response={}", urlencoding::encode(&jwe)))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reply["next"], "complete", "the walk completed: {reply}");

    // The stream: read frames until the typed event arrives (the
    // completion closed the walk, so the stream delivers and ends).
    let mut stream = response.bytes_stream();
    let mut received = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_secs(3), stream.next()).await {
            Ok(Some(Ok(bytes))) => received.push_str(&String::from_utf8_lossy(&bytes)),
            Ok(None) => break,  // the stream closed (final state)
            Err(_) => continue, // the poll tick — keep reading
            Ok(Some(Err(e))) => panic!("the stream errored: {e}"),
        }
        if received.contains("event: credential-issued") {
            break;
        }
    }
    assert!(
        received.contains("event: credential-issued") && received.contains("id: "),
        "the typed event frame: {received}"
    );
    assert!(
        received.contains("EHIC offer is ready"),
        "the definition-authored message rides the frame: {received}"
    );
}

// ─── §6.1: the plain direct_post mode (the shipped plain twin) ─────────────

#[tokio::test]
async fn the_plain_mode_completes_with_the_clear_response_form() {
    use siros_verifier_core::sdjwt::HashAlg;
    use siros_verifier_core::testutil::{self, IssueSpec, KbSpec, Seg};

    let (integrator_signer, integrator_private) = test_signer("flow-integrator-key");
    let _ = integrator_signer;
    let (issuer_url, issuer_signer, _allocator) =
        spawn_issuer(&integrator_private.to_public_jwk()).await;
    let definitions_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../flows")
        .display()
        .to_string();
    let flow_url = spawn_flow(
        &definitions_dir,
        &issuer_url,
        siros_issuer_core::oid4vci::issuer_identifier(&Url::parse(ISSUER_BASE).unwrap()).to_owned(),
        integrator_private,
    )
    .await;
    let client = reqwest::Client::new();

    // Start the SHIPPED plain flow.
    let start: Value = client
        .post(format!("{flow_url}/flows/ehic-pid-presentation-plain/start"))
        .json(&json!({"coverage": {"pan": "n/a", "document_number": "n/a", "starting_date": "n/a", "ending_date": "n/a", "date_of_issuance": "n/a", "authentic_source": "n/a"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jar = start["authorization_request"].as_str().unwrap().to_owned();
    let payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    // The armed mode: plain direct_post — and the request never
    // invites encryption.
    assert_eq!(payload["response_mode"], "direct_post");
    assert!(
        payload["client_metadata"]
            .get("authorization_encrypted_response_alg")
            .is_none(),
        "a plain-mode request carries no JARM parameters"
    );
    let nonce = payload["nonce"].as_str().unwrap().to_owned();
    let oid4vp_state = payload["state"].as_str().unwrap().to_owned();
    let client_id = payload["client_id"].as_str().unwrap().to_owned();
    let response_uri = payload["response_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, flow_url.trim_end_matches('/'));

    // The wallet presents the PID (key-bound as usual — the plain
    // mode changes only the response's transport, not the binding).
    let (issuer_cert, issuer_key) = testutil::self_signed_ec("pid-issuer.example", "ES256");
    let holder = testutil::ec_jwk("ES256", "holder");
    let now = now_unix();
    let mut spec = IssueSpec::new(json!({
        "iss": "https://pid-issuer.example",
        "vct": "urn:eudi:pid:arf-1.8:1",
        "iat": now - 10,
        "exp": now + 100_000,
        "given_name": "Plain",
        "family_name": "Response",
        "birthdate": "1999-12-31",
    }));
    spec.holder_pub = Some(testutil::public_of(&holder));
    spec.x5c_der = vec![issuer_cert];
    spec.conceal = vec![
        vec![Seg::Key("given_name")],
        vec![Seg::Key("family_name")],
        vec![Seg::Key("birthdate")],
    ];
    let issued = testutil::issue(&issuer_key, &spec).unwrap();
    let presentation = testutil::present(
        &issued,
        &[0, 1, 2],
        Some(KbSpec {
            holder: &holder,
            aud: &client_id,
            nonce: &nonce,
            iat: now,
        }),
        HashAlg::Sha256,
    )
    .unwrap();

    // THE CLEAR FORM: `vp_token` (a JSON string) + `state`,
    // urlencoded — OID4VP's direct_post body, no JWE layer.
    let form_body = format!(
        "vp_token={}&state={}",
        urlencoding::encode(
            &serde_json::to_string(&json!({
                "pid": [presentation],
            }))
            .unwrap()
        ),
        urlencoding::encode(&oid4vp_state),
    );
    let reply: Value = client
        .post(&response_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        reply["next"], "complete",
        "the plain walk completed: {reply}"
    );

    // The oracle: the EHIC verifies with the PID's claims (the same
    // derivation, the plain transport).
    let offer = &reply["credential_offers"][0];
    assert_eq!(offer["credential"], "urn:eudi:ehic:1");
    let offer_uri = offer["offer_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, issuer_url.trim_end_matches('/'));
    let fetched: Value = client
        .get(&offer_uri)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grants = &fetched["grants"];
    let grant = &grants["urn:ietf:params:oauth:grant-type:pre-authorized_code"];
    // issuer-core serializes the grant member hyphenated (OID4VCI ID1
    // §4.1.1 — like the grant URN's tail), not snake_case.
    let code = grant["pre-authorized_code"]
        .as_str()
        .unwrap_or_else(|| panic!("the pre-authorized grant, offer: {fetched}"))
        .to_owned();
    let client_key: jose_rs::jwk::Jwk =
        serde_json::from_str(CLIENT_PRIVATE_JWK).expect("the test client key");
    let client_assertion = sign_jwt(
        &client_key,
        "jwt",
        &json!({
            "iss": "suite-wallet",
            "sub": "suite-wallet",
            "aud": siros_issuer_core::oid4vci::issuer_identifier(&Url::parse(ISSUER_BASE).unwrap()),
            "iat": now_unix(),
            "exp": now_unix() + 300,
        }),
        true,
    );
    let token: Value = client
        .post(format!("{issuer_url}/token"))
        .form(&[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:pre-authorized_code".to_owned(),
            ),
            ("pre_authorized_code", code),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion", client_assertion),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();
    let wallet_key = ec_key();
    let proof = sign_jwt(
        &wallet_key,
        "openid4vci-proof+jwt",
        &json!({
            "iss": "wallet",
            "aud": siros_issuer_core::oid4vci::issuer_identifier(&Url::parse(ISSUER_BASE).unwrap()),
            "nonce": c_nonce,
            "iat": now_unix(),
        }),
        true,
    );
    let credential: Value = client
        .post(format!("{issuer_url}/credential"))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "urn:eudi:ehic:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ehic = credential["credentials"][0]["credential"]
        .as_str()
        .expect("the EHIC");

    use siros_verifier_core::sdjwt::{HolderBinding, StaticKey, VerifyParams};
    let verified = siros_verifier_core::sdjwt::verify(
        ehic,
        &StaticKey(
            siros_issuer_core::signer::Signer::public_jwk(&issuer_signer)
                .expect("the issuer's public key"),
        ),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("the EHIC verifies");
    assert_eq!(verified.claims["given_name"], "Plain");
    assert_eq!(verified.claims["family_name"], "Response");
}

#[tokio::test]
async fn the_response_modes_never_cross() {
    let (integrator_signer, integrator_private) = test_signer("flow-integrator-key");
    let _ = integrator_signer;
    let (issuer_url, _issuer_signer, _allocator) =
        spawn_issuer(&integrator_private.to_public_jwk()).await;
    let definitions_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../flows")
        .display()
        .to_string();
    let flow_url = spawn_flow(
        &definitions_dir,
        &issuer_url,
        siros_issuer_core::oid4vci::issuer_identifier(&Url::parse(ISSUER_BASE).unwrap()).to_owned(),
        integrator_private,
    )
    .await;
    let client = reqwest::Client::new();

    // An ENCRYPTED-mode flow: the plain form must refuse (and the
    // refusal consumes the single-use arm — the honest fail).
    let start: Value = client
        .post(format!("{flow_url}/flows/ehic-pid-presentation/start"))
        .json(&json!({"coverage": {"pan": "n/a", "document_number": "n/a", "starting_date": "n/a", "ending_date": "n/a", "date_of_issuance": "n/a", "authentic_source": "n/a"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jar = start["authorization_request"].as_str().unwrap().to_owned();
    let payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    let response_uri = payload["response_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, flow_url.trim_end_matches('/'));
    let form_body = format!(
        "vp_token={}&state={}",
        urlencoding::encode(
            &serde_json::to_string(&json!({
                "pid": ["anything"],
            }))
            .unwrap()
        ),
        urlencoding::encode(payload["state"].as_str().unwrap_or_default()),
    );
    let reply_response = client
        .post(&response_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
        .unwrap();
    let text = reply_response.text().await.unwrap();
    assert!(
        text.contains("plain direct_post mode"),
        "a plain body answers only the plain mode: {text}"
    );
}
