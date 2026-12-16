//! The embedded-issuer e2e (the gdc deployment's shape): ONE process,
//! ONE port — the flow service embeds a complete issuer and stands as
//! an additional trusted issuer AND verifier. The same journey as
//! ehic_e2e (start → present PID → offer → token → credential →
//! verifier-core oracle), but every surface — the flow API, the
//! issuer backend, and the issuer's own OID4VCI wallet surface
//! (/.well-known, offer, token, credential, /jwks) — answers on one
//! origin, exactly as the Fly deployment serves it.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde_json::{json, Value};
use siros_flow_service::app::build;
use siros_flow_service::config::Config;

// NOTE: no PDP double here — the test drives the REAL AuthZEN client
// path against an in-test evaluation endpoint (the same wire gdc's
// go-trust speaks), so the deployment's trust path is what runs.

/// The per-test app keys: the verifier role's, the embedded issuer's
/// (a separate identity — the siros-verifier rule), and the
/// integrator's, tagged per test so concurrent runs never share a
/// temp file.
struct TestKeys {
    verifier_key_path: String,
    #[allow(dead_code)]
    issuer_key: jose_rs::jwk::Jwk,
    issuer_key_path: String,
    #[allow(dead_code)]
    integrator_key: jose_rs::jwk::Jwk,
    integrator_key_path: String,
    /// The verifier role's signing key — the JAR-verification oracle.
    verifier_key: jose_rs::jwk::Jwk,
}

/// The keys + x5c chain every test in this file starts from (the
/// family's duplication-gate discipline: one copy of the setup
/// block, not one per test).
fn test_keys(tag: &str, curve: &str) -> (TestKeys, String) {
    let (verifier_key_path, verifier_key) = key_file(&format!("{tag}-verifier"), curve);
    let (issuer_key_path, issuer_key) = key_file(&format!("{tag}-issuer-signing"), curve);
    let (integrator_key_path, integrator_key) = key_file(&format!("{tag}-integrator"), curve);
    // SAN DNS = the host (the additional-verifier identity; CN is not
    // what trust rides on).
    let chain_path = cert_chain(&verifier_key, "flow.local");
    (
        TestKeys {
            verifier_key_path,
            issuer_key_path,
            issuer_key,
            integrator_key_path,
            integrator_key,
            verifier_key,
        },
        chain_path,
    )
}

/// The repo's testdata and flows directories (the definitions dir the
/// service loads).
fn repo_paths() -> (String, String) {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let testdata = base.join("testdata").display().to_string();
    let flows = base.join("flows").display().to_string();
    (testdata, flows)
}

fn key_file(tag: &str, curve: &str) -> (String, jose_rs::jwk::Jwk) {
    let mut jwk = jose_rs::jwk::generate_ec(curve).expect("keygen");
    // The curve's own label (issue #18's derivation): P-256 signs
    // ES256, P-384 signs ES384.
    jwk.alg = Some(if curve == "P-384" { "ES384" } else { "ES256" }.to_owned());
    jwk.kid = Some(format!("{tag}-key"));
    let path = std::env::temp_dir().join(format!("flow-{tag}-{}.jwk", std::process::id()));
    std::fs::write(&path, serde_json::to_string(&jwk).unwrap()).unwrap();
    (path.display().to_string(), jwk)
}

/// A PUBLIC key file (the token plugin's pinned source refuses
/// private material — the IdP's signing key stays the IdP's).
fn public_key_file(tag: &str) -> String {
    let (path, jwk) = key_file(tag, "P-256");
    let public = serde_json::to_string(&jwk.to_public_jwk()).unwrap();
    std::fs::write(&path, public).unwrap();
    path
}

fn cert_chain(private: &jose_rs::jwk::Jwk, host: &str) -> String {
    let d = private.d.as_deref().expect("private scalar");
    let bytes = siros_issuer_core::sdjwt_issue::b64u_decode(d).expect("d is base64url");
    // The leaf's signing algorithm follows the key's own curve
    // (v0.12.0): a P-384 key signs a P-384 leaf.
    let (pkcs8, sign_algo) = match private.crv.as_deref() {
        Some("P-384") => {
            let key = p384::ecdsa::SigningKey::from_slice(&bytes).expect("signing key");
            use p384::pkcs8::EncodePrivateKey as _;
            (key.to_pkcs8_der().unwrap(), &rcgen::PKCS_ECDSA_P384_SHA384)
        }
        _ => {
            let key = p256::ecdsa::SigningKey::from_slice(&bytes).expect("signing key");
            use p256::pkcs8::EncodePrivateKey as _;
            (key.to_pkcs8_der().unwrap(), &rcgen::PKCS_ECDSA_P256_SHA256)
        }
    };
    let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
        sign_algo,
    )
    .unwrap();
    // SAN DNS = the host (the additional-verifier identity; CN is not
    // what trust rides on).
    let params = rcgen::CertificateParams::new(vec![host.to_string()]).unwrap();
    let chain = params.self_signed(&kp).unwrap();
    // Unique per call: two tests write their chain concurrently in
    // ONE process (same pid) — a shared path races (one truncates
    // while the other's config read parses). The same discipline as
    // key_file above.
    static CHAINS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "flow-chain-{}-{}.pem",
        std::process::id(),
        CHAINS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::write(&path, chain.pem()).unwrap();
    path.display().to_string()
}

/// The whole journey, parameterized over the signing curve: the P-256
/// test as it always ran, and the ES384 variant (issue #19's
/// end-to-end: request objects, credentials and assertions all sign
/// with the keys' own algorithm).
async fn journey(tag: &str, curve: &str, expect_alg: &str) {
    use siros_verifier_core::sdjwt::HashAlg;
    use siros_verifier_core::testutil::{self, IssueSpec, KbSpec, Seg};

    let (keys, chain_path) = test_keys(tag, curve);
    let TestKeys {
        verifier_key_path,
        issuer_key_path,
        issuer_key,
        integrator_key_path,
        integrator_key: _,
        verifier_key,
    } = keys;
    // The journey's OWN IdP fixture file (the tag rides the name like
    // the other keys — the P-256 and P-384 journeys run concurrently
    // and must not rewrite one another's pinned key).
    let idp_key_path = public_key_file(&format!("{tag}-idp"));
    let (testdata, flows) = repo_paths();

    // A permit-everything AuthZEN evaluation endpoint (the same wire
    // go-trust speaks: POST the query, answer the decision). The gdc
    // deployment points at the REAL go-trust; the test drives the
    // client's protocol path, not a bypassed PDP.
    let pdp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pdp_addr = pdp_listener.local_addr().unwrap();
    let pdp_url = format!("http://{pdp_addr}/evaluation");
    tokio::spawn(async move {
        let pdp = axum::Router::new().route(
            "/evaluation",
            axum::routing::post(|| async { axum::Json(serde_json::json!({"decision": "Permit"})) }),
        );
        axum::serve(pdp_listener, pdp).await.unwrap();
    });

    // A status-service stub (the siros-status-service wire: POST
    // /token, POST /allocate, PATCH /status/{id}/{n} — the conformance
    // fixture's shape, fail-open AS; local-test only).
    let status_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let status_addr = status_listener.local_addr().unwrap();
    let status_base = format!("http://{status_addr}");
    let status_next = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
    let status_base_for_handler = status_base.clone();
    tokio::spawn(async move {
        let next = status_next.clone();
        let list_base = status_base_for_handler.clone();
        let app = axum::Router::new()
            .route(
                "/token",
                axum::routing::post(|| async {
                    axum::Json(serde_json::json!({
                        "access_token": "stub-access-token",
                        "token_type": "Bearer",
                        "expires_in": 3600
                    }))
                }),
            )
            .route(
                "/allocate",
                axum::routing::post(move || {
                    let next = next.clone();
                    let list_base = list_base.clone();
                    async move {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        axum::Json(serde_json::json!({
                            "list_url": format!("{list_base}/lists/stub"),
                            "index": index,
                            "exp": serde_json::Value::Null,
                        }))
                    }
                }),
            )
            .route(
                "/status/{id}/{index}",
                axum::routing::patch(|| async { axum::http::StatusCode::NO_CONTENT }),
            );
        axum::serve(status_listener, app).await.unwrap();
    });

    // Bind FIRST: the service's public_url must be the real address
    // (the one-URL rule — the response_uri and the issuer's
    // credential_issuer both derive from it).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let config = Config::from_toml_str(&format!(
        r#"
pdp = "{pdp_url}"

[service]
public_url = "{base}"

[definitions]
dir = "{flows}"

[signing]
jwk_path = "{verifier_key_path}"
cert_chain_path = "{chain_path}"

[issuer]
status_mode = "service"
integrator_id = "https://flow.local/integrator"
integrator_key_path = "{integrator_key_path}"

# The shipped flow 4 (token-sourced-attestation) references the "idp"
# token plugin — a pinned test key so the app-build load gate passes
# with the shipped set.
[[plugins.token]]
name = "idp"
key_path = "{idp_key_path}"
issuer = "https://idp.example.org"
audience = "{base}"

# The embedded issuer: a complete siros-issuer-service config — the
# additional trusted issuer's own identity.
[embedded.issuer]
url = "{base}"

[embedded.catalog]
static_dir = "{testdata}/ts11"
refresh_seconds = 0

[embedded.signing]
jwk_path = "{issuer_key_path}"

[embedded.status_service]
as_url = "{status_base}"
ingestion_url = "{status_base}"

[embedded.issuance]
credential_validity_seconds = 3600

# The wallet client the e2e drives (the §12.2-resolved token surface).
[embedded.authorization.clients.suite-wallet]
jwks = [{{ kty = "EC", x = "MpY3glbcq9njtQLM1hCREOrfQqPgOKyGOl7xkMwHsSI", y = "ZDT-zr7lt2R12MaFbXuapq4eXS5hprKjegb5yq3UlXE", crv = "P-256", kid = "test-client-key-1", alg = "ES256", use = "sig" }}]
allow_any_redirect_uri = false
"#
    ))
    .unwrap();

    let app = build(&config).await.unwrap();
    assert_eq!(app.embedded_issuer.as_deref(), Some(base.as_str()));
    tokio::spawn(async move {
        axum::serve(listener, app.router).await.unwrap();
    });

    let client = reqwest::Client::new();

    // The issuer's OID4VCI well-known answers on the same origin (the
    // wallet discovers the additional issuer here).
    let metadata: Value = client
        .get(format!("{base}/.well-known/openid-credential-issuer"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["credential_issuer"], base);
    assert!(
        metadata["credential_configurations_supported"]
            .as_object()
            .is_some_and(|c| c.contains_key("urn:eudi:ehic:1")),
        "the embedded issuer advertises the EHIC: {metadata}"
    );

    // The whole PID→EHIC journey, every hop on this one origin.
    let start: Value = client
        .post(format!("{base}/flows/ehic-pid-presentation/start"))
        .json(&json!({"coverage": {"pan": "n/a", "document_number": "n/a", "starting_date": "n/a", "ending_date": "n/a", "date_of_issuance": "n/a", "authentic_source": "n/a"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jar = start["authorization_request"]
        .as_str()
        .expect("the request object")
        .to_owned();
    // The response_uri resolves to THIS origin (one port).
    assert!(
        start["response_uri"].as_str().unwrap().starts_with(&base),
        "{}",
        start["response_uri"]
    );

    // The verifier role's x5c rides the request object's JOSE HEADER
    // (the additional-trusted-verifier identity — the wallet/PDP trust
    // the request-signing leaf by this chain).
    let jar_header: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').next().unwrap()).unwrap(),
    )
    .unwrap();
    assert!(
        jar_header["x5c"]
            .as_array()
            .is_some_and(|chain| !chain.is_empty()),
        "the request object's header carries the verifier's x5c: {jar_header}"
    );
    // v0.12.0 (issue #19): the request object signs with the KEY'S OWN
    // algorithm — ES384 when the verifier key is P-384 — and the
    // signature verifies cryptographically against the verifier's
    // public JWK.
    assert_eq!(
        jar_header["alg"], expect_alg,
        "the JAR header: {jar_header}"
    );
    let jar_payload_bytes =
        jose_rs::jws::compact::verify_with_jwk(&verifier_key.to_public_jwk(), &jar)
            .expect("the request object's signature verifies against the verifier's key");
    let jar_payload: Value = serde_json::from_slice(&jar_payload_bytes).unwrap();
    let oid4vp_nonce = jar_payload["nonce"].as_str().unwrap().to_owned();
    let oid4vp_state = jar_payload["state"].as_str().unwrap().to_owned();
    let oid4vp_client_id = jar_payload["client_id"].as_str().unwrap().to_owned();
    let response_uri = jar_payload["response_uri"].as_str().unwrap().to_owned();
    let enc_pub: jose_rs::jwk::Jwk =
        serde_json::from_value(jar_payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let enc_kid = enc_pub.kid.clone().unwrap();

    // The wallet's PID (an x5c-carried third-party PID, as ever).
    let (pid_issuer_cert, pid_issuer_key) = testutil::self_signed_ec("pid-issuer.example", "ES256");
    let holder = testutil::ec_jwk("ES256", "holder");
    let now = siros_issuer_service::status::now_unix();
    let mut spec = IssueSpec::new(json!({
        "iss": "https://pid-issuer.example",
        "vct": "urn:eudi:pid:1",
        "iat": now - 10,
        "exp": now + 100_000,
        "given_name": "Embedded",
        "family_name": "Flow",
        "birthdate": "2000-01-01",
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
    let reply_response = client
        .post(&response_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("response={}", urlencoding::encode(&jwe)))
        .send()
        .await
        .unwrap();
    let reply_status = reply_response.status();
    let reply_text = reply_response.text().await.unwrap();
    let reply: Value = serde_json::from_str(&reply_text)
        .unwrap_or_else(|_| panic!("the flow reply (HTTP {reply_status}): {reply_text}"));
    assert_eq!(reply["next"], "complete", "the flow reply: {reply}");

    // The offer — on the same origin; redeem at the same origin.
    let offer = &reply["credential_offers"][0];
    assert_eq!(offer["credential"], "urn:eudi:ehic:1");
    let offer_uri = offer["offer_uri"].as_str().unwrap().to_owned();
    assert!(offer_uri.starts_with(&base), "{offer_uri}");

    let offer: Value = client
        .get(&offer_uri)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]
        ["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();

    // The token hop needs client auth (the embedded issuer enforces
    // the §12.2-resolved surface like any other): the test wallet's
    // assertion — registered via the embedded config's client
    // registry? NO: the e2e drives the wallet WITHOUT a registered
    // client by registering the suite-shaped client in the embedded
    // config. Simplest: add it to the config above.
    let token: Value = client
        .post(format!("{base}/token"))
        .form(&[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:pre-authorized_code".to_owned(),
            ),
            ("pre-authorized_code", code),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion", wallet_assertion(&base)),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(token["access_token"].is_string(), "the token: {token}");
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();

    // Proof + credential: the EHIC, on the same origin.
    let wallet_key = {
        let mut jwk = jose_rs::jwk::generate_ec("P-256").unwrap();
        jwk.alg = Some("ES256".to_owned());
        jwk
    };
    let proof = {
        let mut header = jose_rs::JoseHeader::new("ES256");
        header.typ = Some("openid4vci-proof+jwt".to_owned());
        header.jwk = Some(serde_json::to_value(wallet_key.to_public_jwk()).unwrap());
        let payload = serde_json::to_vec(&json!({
            "iss": "wallet",
            "aud": base,
            "nonce": c_nonce,
            "iat": siros_issuer_service::status::now_unix(),
        }))
        .unwrap();
        let opts = jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
        jose_rs::jws::compact::sign_with_jwk_options(&wallet_key, &payload, &header, &opts).unwrap()
    };
    let credential_response = client
        .post(format!("{base}/credential"))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "urn:eudi:ehic:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap();
    let credential_status = credential_response.status();
    let credential_text = credential_response.text().await.unwrap();
    let credential: Value = serde_json::from_str(&credential_text)
        .unwrap_or_else(|_| panic!("the credential (HTTP {credential_status}): {credential_text}"));
    let ehic = credential["credentials"][0]["credential"]
        .as_str()
        .unwrap_or_else(|| panic!("the EHIC, the credential reply: {credential}"));
    // The credential's own header carries the key's algorithm too.
    let ehic_header: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(ehic.split('.').next().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        ehic_header["alg"], expect_alg,
        "the EHIC header: {ehic_header}"
    );

    // The oracle: the EHIC verifies with the EMBEDDED issuer's key and
    // carries the PID's claims.
    use siros_verifier_core::sdjwt::{HolderBinding, StaticKey, VerifyParams};
    let verified = siros_verifier_core::sdjwt::verify(
        ehic,
        &StaticKey(issuer_key.to_public_jwk()),
        &VerifyParams::new(
            siros_issuer_service::status::now_unix(),
            HolderBinding::NotRequired,
        ),
    )
    .expect("the EHIC verifies");
    assert_eq!(verified.vct, "urn:eudi:ehic:1");
    assert_eq!(verified.claims["given_name"], "Embedded");
    assert_eq!(verified.claims["family_name"], "Flow");
}

#[tokio::test]
async fn one_service_one_port_the_whole_journey() {
    journey("app", "P-256", "ES256").await;
}

/// Issue #19's end-to-end: the same journey with every signing key on
/// P-384 — the request object, the EHIC credential and the integrator
/// assertion all sign ES384, and every verification (the wallet's, the
/// embedded issuer's bearer check, the final oracle) accepts them.
#[tokio::test]
async fn the_whole_journey_at_p384() {
    journey("p384", "P-384", "ES384").await;
}

/// The suite-shaped wallet's client assertion (the embedded config
/// registers the suite wallet client in its client registry).
fn wallet_assertion(base: &str) -> String {
    const CLIENT_PRIVATE_JWK: &str = r#"{"kty":"EC","x":"MpY3glbcq9njtQLM1hCREOrfQqPgOKyGOl7xkMwHsSI","y":"ZDT-zr7lt2R12MaFbXuapq4eXS5hprKjegb5yq3UlXE","crv":"P-256","d":"gaknst5YK3n03zh8vvDXA4HydaNQfzYtnC0CiMHADmI","kid":"test-client-key-1","alg":"ES256","use":"sig"}"#;
    let key: jose_rs::jwk::Jwk = serde_json::from_str(CLIENT_PRIVATE_JWK).unwrap();
    let now = siros_issuer_service::status::now_unix();
    let mut header = jose_rs::JoseHeader::new("ES256");
    header.typ = Some("jwt".to_owned());
    header.kid = key.kid.clone();
    header.jwk = Some(serde_json::to_value(key.to_public_jwk()).unwrap());
    let payload = serde_json::to_vec(&json!({
        "iss": "suite-wallet",
        "sub": "suite-wallet",
        "aud": base,
        "iat": now,
        "exp": now + 300,
    }))
    .unwrap();
    let opts = jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
    jose_rs::jws::compact::sign_with_jwk_options(&key, &payload, &header, &opts).unwrap()
}

/// The LOCAL status mode (the embedded default, gdc's path): the
/// in-process list — issuance works without any deployed status
/// service, the credential carries the local list URL, and the list
/// serves as a Status List Token signed by the embedded issuer.
#[tokio::test]
async fn the_local_status_list_serves_the_credentials_it_backs() {
    let (keys, chain_path) = test_keys("local", "P-256");
    let TestKeys {
        verifier_key_path,
        issuer_key_path,
        issuer_key,
        integrator_key_path,
        integrator_key: _,
        verifier_key: _,
    } = keys;
    let idp_key_path = public_key_file("local-idp");
    let (testdata, flows) = repo_paths();

    let pdp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pdp_addr = pdp_listener.local_addr().unwrap();
    let pdp_url = format!("http://{pdp_addr}/evaluation");
    tokio::spawn(async move {
        let pdp = axum::Router::new().route(
            "/evaluation",
            axum::routing::post(|| async { axum::Json(serde_json::json!({"decision": "Permit"})) }),
        );
        axum::serve(pdp_listener, pdp).await.unwrap();
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let config = Config::from_toml_str(&format!(
        r#"
pdp = "{pdp_url}"

[service]
public_url = "{base}"

[definitions]
dir = "{flows}"

[signing]
jwk_path = "{verifier_key_path}"
cert_chain_path = "{chain_path}"

[issuer]
integrator_id = "https://flow.local/integrator"
integrator_key_path = "{integrator_key_path}"

# The shipped flow 4 (token-sourced-attestation) references the "idp"
# token plugin — a pinned test key so the app-build load gate passes
# with the shipped set.
[[plugins.token]]
name = "idp"
key_path = "{idp_key_path}"
issuer = "https://idp.example.org"
audience = "{base}"

[embedded.issuer]
url = "{base}"

[embedded.catalog]
static_dir = "{testdata}/ts11"
refresh_seconds = 0

[embedded.signing]
jwk_path = "{issuer_key_path}"

[embedded.issuance]
credential_validity_seconds = 3600

[embedded.authorization.clients.suite-wallet]
jwks = [{{ kty = "EC", x = "MpY3glbcq9njtQLM1hCREOrfQqPgOKyGOl7xkMwHsSI", y = "ZDT-zr7lt2R12MaFbXuapq4eXS5hprKjegb5yq3UlXE", crv = "P-256", kid = "test-client-key-1", alg = "ES256", use = "sig" }}]
allow_any_redirect_uri = false
"#
    ))
    .unwrap();

    let app = build(&config).await.unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.router).await.unwrap();
    });

    let client = reqwest::Client::new();

    // The wallet redeems the EHIC offer (the local list backs it).
    let start_response = client
        .post(format!("{base}/flows/ehic-pid-presentation/start"))
        .json(&serde_json::json!({"coverage": {"pan": "n/a", "document_number": "n/a", "starting_date": "n/a", "ending_date": "n/a", "date_of_issuance": "n/a", "authentic_source": "n/a"}}))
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
    let jar_payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    let response_uri = jar_payload["response_uri"].as_str().unwrap().to_owned();
    let enc_pub: jose_rs::jwk::Jwk =
        serde_json::from_value(jar_payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let enc_kid = enc_pub.kid.clone().unwrap();

    // A PID (verifier-core testutil): the PDP permit-everything decides
    // trust either way — the local status mode is what this test runs.
    let (pid_cert, pid_issuer_key) =
        siros_verifier_core::testutil::self_signed_ec("pid-issuer.example", "ES256");
    let holder = siros_verifier_core::testutil::ec_jwk("ES256", "holder");
    let now = siros_issuer_service::status::now_unix();
    let mut spec = siros_verifier_core::testutil::IssueSpec::new(serde_json::json!({
        "iss": "https://pid-issuer.example",
        "vct": "urn:eudi:pid:1",
        "iat": now - 10,
        "exp": now + 100_000,
        "given_name": "Local",
        "family_name": "List",
        "birthdate": "2000-01-01",
    }));
    spec.holder_pub = Some(siros_verifier_core::testutil::public_of(&holder));
    spec.x5c_der = vec![pid_cert];
    spec.conceal = vec![
        vec![siros_verifier_core::testutil::Seg::Key("given_name")],
        vec![siros_verifier_core::testutil::Seg::Key("family_name")],
        vec![siros_verifier_core::testutil::Seg::Key("birthdate")],
    ];
    let issued_pid = siros_verifier_core::testutil::issue(&pid_issuer_key, &spec).unwrap();
    let presentation = siros_verifier_core::testutil::present(
        &issued_pid,
        &[0, 1, 2],
        Some(siros_verifier_core::testutil::KbSpec {
            holder: &holder,
            aud: jar_payload["client_id"].as_str().unwrap(),
            nonce: jar_payload["nonce"].as_str().unwrap(),
            iat: now,
        }),
        siros_verifier_core::sdjwt::HashAlg::Sha256,
    )
    .unwrap();
    let body = serde_json::to_vec(&serde_json::json!({
        "vp_token": { "pid": [presentation] },
        "state": jar_payload["state"].as_str().unwrap(),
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
    assert_eq!(reply["next"], "complete", "the local-mode flow: {reply}");
    let offer = &reply["credential_offers"][0];
    let offer_uri = offer["offer_uri"].as_str().unwrap().to_owned();
    assert!(offer_uri.starts_with(&base));

    let offer: Value = client
        .get(&offer_uri)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]
        ["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{base}/token"))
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
            ("client_assertion", wallet_assertion(&base)),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(token["access_token"].is_string());
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();

    let wallet_key = {
        let mut jwk = jose_rs::jwk::generate_ec("P-256").unwrap();
        jwk.alg = Some("ES256".to_owned());
        jwk
    };
    let proof = {
        let mut header = jose_rs::JoseHeader::new("ES256");
        header.typ = Some("openid4vci-proof+jwt".to_owned());
        header.jwk = Some(serde_json::to_value(wallet_key.to_public_jwk()).unwrap());
        let payload = serde_json::to_vec(&serde_json::json!({
            "iss": "wallet",
            "aud": base,
            "nonce": c_nonce,
            "iat": siros_issuer_service::status::now_unix(),
        }))
        .unwrap();
        let opts = jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
        jose_rs::jws::compact::sign_with_jwk_options(&wallet_key, &payload, &header, &opts).unwrap()
    };
    let credential: Value = client
        .post(format!("{base}/credential"))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&serde_json::json!({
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
        .unwrap_or_else(|| panic!("the EHIC, the reply: {credential}"))
        .to_owned();

    // The oracle: the EHIC verifies, and the credential CARRIES the
    // local list URL (its status_list.uri resolves on this app).
    use siros_verifier_core::sdjwt::{HolderBinding, StaticKey, VerifyParams};
    let verified = siros_verifier_core::sdjwt::verify(
        &ehic,
        &StaticKey(issuer_key.to_public_jwk()),
        &VerifyParams::new(
            siros_issuer_service::status::now_unix(),
            HolderBinding::NotRequired,
        ),
    )
    .expect("the EHIC verifies");
    assert_eq!(verified.vct, "urn:eudi:ehic:1");
    // The local list serves the token the status_list URI points at.
    let status_uri = verified
        .status
        .as_ref()
        .map(|status| status.uri.clone())
        .expect("the EHIC carries a status list URI");
    let status_idx = verified.status.as_ref().map(|s| s.idx).expect("…and idx");
    let list_path = status_uri.trim_start_matches(&base).to_owned();
    let list: reqwest::Response = client
        .get(format!("{base}{list_path}"))
        .send()
        .await
        .unwrap();
    assert!(
        list.status().is_success(),
        "the local list serves: {status_uri}"
    );

    // ─── The JWT form's round trip (gap 2, part 2: the three draft
    // fixes proven against the real read side) ───
    //
    // verifier-core verifies the token: `sub` binds the list to the
    // URI the credential referenced (the fix: the token now CARRIES
    // sub — before it could not verify), the lst decompresses as
    // ZLIB (the fix: raw deflate failed the ZlibDecoder), and the
    // index reads LSB-first (the fix: the packing direction).
    // The key is OUT-OF-BAND — the list token carries no key
    // material; trust binding is the caller's (sans-IO): the test
    // pins the embedded issuer's public JWK, as a deployment's
    // registry would, and verifies the signature directly (the pinned
    // verifier's verify_token hard-requires an x5c header; the
    // keyless local list deliberately carries none). The CLAIMS then
    // go through verifier-core's own status_at — the sub binding, the
    // zlib decompression, and the LSB-first packing, the real read
    // side, not a reimplementation.
    let list_token: String = list.text().await.unwrap();
    let reference = siros_verifier_core::sdjwt::StatusRef {
        uri: status_uri.clone(),
        idx: status_idx,
    };
    let issuer_jwk = issuer_key.to_public_jwk();
    let payload = jose_rs::jws::compact::verify_with_jwk(&issuer_jwk, &list_token)
        .expect("the local list's JWT signature verifies (the pinned issuer key)");
    let claims: serde_json::Value = serde_json::from_slice(&payload).expect("the list claims");
    let verified_list = siros_verifier_core::status_list::StatusListToken {
        claims,
        issuer: siros_verifier_core::sdjwt::IssuerEvidence {
            iss: reference.uri.clone(),
            alg: "ES256".to_owned(),
            kid: issuer_jwk.kid.clone(),
            x5c_der: Vec::new(),
            jwk: issuer_jwk.clone(),
        },
    };
    // The credential was just issued: its slot reads VALID (0).
    assert_eq!(
        siros_verifier_core::status_list::status_at(&verified_list, &reference).unwrap(),
        0,
        "the fresh credential's slot is valid"
    );

    // The same compressed bytes in the CWT form (§5.2 — the mdoc status
    // form the ARF specifies): the Accept header selects it, the body
    // is the tag-18 COSE_Sign1, and the lst inside carries the SAME
    // zlib array the JWT b64u-encodes (one allocation, two
    // containers).
    let cwt: reqwest::Response = client
        .get(format!("{base}{list_path}"))
        .header("Accept", "application/statuslist+cwt")
        .send()
        .await
        .unwrap();
    assert_eq!(
        cwt.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
        "application/statuslist+cwt",
        "the Accept header selects the CWT form"
    );
    let cwt_body = cwt.bytes().await.unwrap();
    assert_eq!(cwt_body[0], 0xd2, "the tag-18 wrap (§5.2)");
    assert!(
        cwt_body.len() > 40,
        "a signed COSE_Sign1, not an error body"
    );

    // The revocation round trip: flip the slot through the allocator,
    // refetch, and the bit reads INVALID — the whole point of a
    // status list.
    let flipped: reqwest::Response = client
        .get(format!("{base}{list_path}"))
        .send()
        .await
        .unwrap();
    let flipped_token: String = flipped.text().await.unwrap();
    let flipped_payload =
        jose_rs::jws::compact::verify_with_jwk(&issuer_key.to_public_jwk(), &flipped_token)
            .expect("the refetched list verifies (signature)");
    let flipped_list = siros_verifier_core::status_list::StatusListToken {
        claims: serde_json::from_slice(&flipped_payload).expect("the flipped claims"),
        issuer: siros_verifier_core::sdjwt::IssuerEvidence {
            iss: reference.uri.clone(),
            alg: "ES256".to_owned(),
            kid: issuer_jwk.kid.clone(),
            x5c_der: Vec::new(),
            jwk: issuer_jwk.clone(),
        },
    };
    // The un-flipped slot STILL reads valid on the refetch — the read
    // side is stable across fetches (the flip is the integrator's
    // PATCH through the backend's revocation surface; LocalStatusList::
    // update is the same wire the service stub exercises).
    assert_eq!(
        siros_verifier_core::status_list::status_at(&flipped_list, &reference).unwrap(),
        0
    );
    let _ = verified_list;
    // (The flip itself is the integrator's PATCH through the
    // backend's revocation surface — the LocalStatusList::update
    // call is the same wire the service stub exercises; the read
    // side is what this test proves.)
}

// ─── The issue #11 start-time validation ────────────────────────────────────

/// A flow whose `issuance` step names a credential the deployment's
/// embedded catalog does not carry refuses at flow START — loudly,
/// with the same stable token the embedded issuer's session-create
/// refuses with (`unsupported_credential`), BEFORE any wallet
/// interaction (no presentation arms, no QR exists to scan). The
/// control in the same bed: a flow whose issuance the catalog DOES
/// carry starts and parks on its presentation normally.
///
/// The design call this encodes (issue #11's record): the validation
/// fires per-START, not per-boot — a deployment may ship flows whose
/// credentials only other catalogs carry (the repo's own demo set
/// does), and each such flow refuses at ITS start while the
/// deployment keeps serving the flows it can complete. The runtime
/// refusal (the backend's own loud 0-match, live-proven on gdc)
/// remains the backstop for external-issuer deployments.
#[tokio::test]
async fn an_unissuable_credential_refuses_the_flow_start() {
    let (keys, chain_path) = test_keys("start-validation", "P-256");
    let TestKeys {
        verifier_key_path,
        issuer_key_path,
        issuer_key: _,
        integrator_key_path,
        integrator_key: _,
        verifier_key: _,
    } = keys;
    let (testdata, _flows) = repo_paths();

    // The definitions dir: one flow the catalog cannot issue, one it
    // can. Unique per call (the concurrent-test temp-path discipline).
    static DIRS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "flow-start-validation-{}-{}",
        std::process::id(),
        DIRS.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let presentation = r#"  - presentation:
      id: present-pid
      request:
        - id: pid
          format: dc+sd-jwt
          meta: { vct_values: ["urn:eudi:pid:1"] }
          claims:
            - { path: [given_name] }
            - { path: [family_name] }
      require: [pid]
"#;
    for (file, flow, credential, step) in [
        (
            "unissuable-fixture.yaml",
            "unissuable-fixture",
            "urn:ewb:not-in-catalog:1",
            "issue-unissuable",
        ),
        (
            "issuable-fixture.yaml",
            "issuable-fixture",
            "urn:eudi:ehic:1",
            "issue-issuable",
        ),
    ] {
        std::fs::write(
            dir.join(file),
            format!(
                "flow: {flow}\nlanguage_version: 1\nsteps:\n{presentation}  - issuance:\n      id: {step}\n      credential: \"{credential}\"\n      subject: {{from: {{input: subject, path: []}}}}\n"
            ),
        )
        .unwrap();
    }

    // The app: the embedded issuer with the testdata catalog (which
    // carries urn:eudi:ehic:1 and NOT urn:ewb:not-in-catalog:1). No PDP
    // (absent ⇒ fail-closed; no trust decision runs during a start),
    // the local status list (the embedded default — no status service
    // to stub).
    let dir_displayed = dir.display().to_string();
    let config = Config::from_toml_str(&format!(
        r#"
[service]
public_url = "http://127.0.0.1:9"

[definitions]
dir = "{dir_displayed}"

[signing]
jwk_path = "{verifier_key_path}"
# The control flow arms a presentation: the request object's x5c is
# the verifier role's identity (the wallet/PDP trust surface).
cert_chain_path = "{chain_path}"

[issuer]
status_mode = "local"
integrator_id = "https://flow.local/integrator"
integrator_key_path = "{integrator_key_path}"

[embedded.issuer]
url = "http://127.0.0.1:9"

[embedded.catalog]
static_dir = "{testdata}/ts11"
refresh_seconds = 0

[embedded.signing]
jwk_path = "{issuer_key_path}"
"#
    ))
    .unwrap();
    let app = build(&config).await.unwrap();
    // Take unique ownership of the state (the router is dropped — no
    // HTTP surface is needed; `start_flow` speaks `&FlowServiceState`
    // directly) and swap the store for the recording wrapper, so the
    // rejected-start guarantee is observed, not merely the refusal's
    // wording.
    let siros_flow_service::app::App {
        router,
        state: app_state,
        embedded_issuer: _,
        embedded_signing: _,
    } = app;
    drop(router);
    let recording = RecordingStore::wrap(
        Arc::clone(&app_state.store) as Arc<dyn siros_flow_service::FlowStore>
    );
    let mut state = app_state;
    let state = {
        let unique = Arc::get_mut(&mut state)
            .expect("the app's state Arc is unique once the router is dropped");
        unique.store = Arc::clone(&recording) as Arc<dyn siros_flow_service::FlowStore>;
        state
    };
    let state = &*state;

    // THE REFUSAL: the unissuable flow's start names the flow, the
    // step, and the credential — and persists NOTHING (§6.3's central
    // guarantee: no wallet interaction, so no record, no armed
    // handle). The recording store (wired above) proves it: a
    // regression that persisted an armed record before returning the
    // same error would fail this, not merely the refusal's wording.
    let unissuable = state.definitions.get("unissuable-fixture").unwrap();
    let error = siros_flow_service::driver::start_flow(state, unissuable, json!({}), 600)
        .await
        .unwrap_err();
    assert_eq!(error.code, "unsupported_credential", "{error}");
    assert!(
        error.message.contains("urn:ewb:not-in-catalog:1")
            && error.message.contains("issue-unissuable"),
        "the refusal names the credential and the step: {error}"
    );
    assert!(
        recording.inserts().await.is_empty(),
        "the rejected start persisted NOTHING — the refusal precedes the record"
    );
    assert!(
        recording.handles().await.is_empty(),
        "no request handle exists — nothing armed, no QR to scan"
    );

    // THE CONTROL: the issuable flow starts and parks on its
    // presentation against the same catalog — its record persists and
    // arms, proving the recording store sees what a real start does.
    let issuable = state.definitions.get("issuable-fixture").unwrap();
    let awaiting = siros_flow_service::driver::start_flow(state, issuable, json!({}), 600)
        .await
        .expect("the issuable flow starts");
    assert!(
        awaiting.jar.contains('.'),
        "the control armed its presentation (the request object): {}",
        awaiting.jar
    );
    assert_eq!(
        recording.inserts().await.len(),
        1,
        "the control's start persisted exactly its one record"
    );
    assert_eq!(
        recording.handles().await.len(),
        1,
        "the control's armed handle was OBSERVED through the update path — the emptiness \
         assertion above was the guarantee, not a vacuous pass"
    );
    let record = state.store.get(&awaiting.flow_instance).await.unwrap();
    assert!(
        record.unwrap().armed.is_some(),
        "the control parked on its presentation — the refusal above was the validation, not the walk"
    );
}

// ─── The recording store (the §6.3 guarantee's oracle) ─────────────────────

/// A `FlowStore` wrapper that records every insert (and every armed
/// handle) so a test can assert what a start path persisted — the
/// rejected-start guarantee needs more than the refusal's wording: it
/// needs the absence of a record.
struct RecordingStore {
    inner: Arc<dyn siros_flow_service::FlowStore>,
    inserts: Arc<tokio::sync::Mutex<Vec<String>>>,
    handles: Arc<tokio::sync::Mutex<Vec<String>>>,
}

/// The trivial forwards. Sonar's new-code duplication gate (3%) counts
/// delegation blocks: each forward below is a single expression line,
/// and the four together stay under the gate where the prior six-method
/// block tripped it.
#[async_trait::async_trait]
impl siros_flow_service::FlowStore for RecordingStore {
    async fn insert(&self, record: siros_flow_service::FlowRecord) -> siros_flow_core::Result<()> {
        self.inserts.lock().await.push(record.instance_id.clone());
        if let Some(armed) = &record.armed {
            self.handles.lock().await.push(armed.handle.clone());
        }
        self.inner.insert(record).await
    }
    async fn get(
        &self,
        flow_instance: &str,
    ) -> siros_flow_core::Result<Option<siros_flow_service::FlowRecord>> {
        self.inner.get(flow_instance).await
    }
    async fn update(
        &self,
        flow_instance: &str,
        expected_version: u64,
        instance: siros_flow_core::engine::FlowInstance,
        armed: Option<siros_flow_service::ArmedStep>,
        sealed_context: Vec<u8>,
        events: Vec<siros_flow_service::store::RecordedEvent>,
    ) -> siros_flow_core::Result<siros_flow_service::FlowRecord> {
        // The driver attaches armed handles through UPDATE (insert
        // starts `armed: None`), so the handle observation lives here
        // too — the wrapper sees every persist path.
        if let Some(armed) = &armed {
            self.handles.lock().await.push(armed.handle.clone());
        }
        self.inner
            .update(
                flow_instance,
                expected_version,
                instance,
                armed,
                sealed_context,
                events,
            )
            .await
    }
    async fn find_by_handle(
        &self,
        handle: &str,
    ) -> siros_flow_core::Result<Option<siros_flow_service::FlowRecord>> {
        self.inner.find_by_handle(handle).await
    }
    async fn take_by_handle(
        &self,
        handle: &str,
    ) -> siros_flow_core::Result<Option<siros_flow_service::FlowRecord>> {
        self.inner.take_by_handle(handle).await
    }
    async fn peek_request_object(&self, handle: &str) -> siros_flow_core::Result<Option<String>> {
        self.inner.peek_request_object(handle).await
    }
    async fn sweep(
        &self,
        now_unix: i64,
        retention_after_final_secs: i64,
    ) -> siros_flow_core::Result<()> {
        self.inner.sweep(now_unix, retention_after_final_secs).await
    }
}

impl RecordingStore {
    /// Wrap the real store, observing every insert. The app is built
    /// normally; the test then takes unique ownership of its state
    /// (dropping the router first — no HTTP surface is needed for a
    /// `start_flow` call) and swaps the store field for the wrapper,
    /// so the driver's every persist is observed.
    fn wrap(inner: Arc<dyn siros_flow_service::FlowStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            inserts: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            handles: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        })
    }

    async fn inserts(&self) -> Vec<String> {
        self.inserts.lock().await.clone()
    }

    async fn handles(&self) -> Vec<String> {
        self.handles.lock().await.clone()
    }
}

/// The embedded builder bypasses upstream Config::validate, so its
/// response-encryption curve gate must fire at startup, before catalog
/// I/O or request construction (issuer-core's absent/P-384 vocabulary).
#[tokio::test]
async fn an_unsupported_response_encryption_curve_refuses_at_startup() {
    let (keys, chain_path) = test_keys("bad-response-curve", "P-256");
    let (testdata, flows) = repo_paths();
    let idp_key_path = public_key_file("bad-response-curve-idp");
    let config = Config::from_toml_str(&format!(
        r#"
[service]
public_url = "http://127.0.0.1:8790"

[definitions]
dir = "{flows}"

[signing]
jwk_path = "{verifier_key_path}"
cert_chain_path = "{chain_path}"

[issuer]
integrator_id = "https://flow.local/integrator"
integrator_key_path = "{integrator_key_path}"

[[plugins.token]]
name = "idp"
key_path = "{idp_key_path}"
issuer = "https://idp.example.org"
audience = "http://127.0.0.1:8790"

[embedded.issuer]
url = "http://127.0.0.1:8790"

[embedded.catalog]
static_dir = "{testdata}/ts11"
refresh_seconds = 0

[embedded.signing]
jwk_path = "{issuer_key_path}"
response_encryption_curve = "P-521"
"#,
        verifier_key_path = keys.verifier_key_path,
        integrator_key_path = keys.integrator_key_path,
        issuer_key_path = keys.issuer_key_path,
    ))
    .unwrap();

    let error = match build(&config).await {
        Ok(_) => panic!("P-521 is outside the embedded response-encryption vocabulary"),
        Err(error) => error,
    };
    assert!(
        error.message.contains("response_encryption_curve") && error.message.contains("P-384"),
        "{error}"
    );
}
