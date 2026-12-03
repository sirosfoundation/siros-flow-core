//! The LIVE gdc round trip (run explicitly: `cargo test --test live_gdc --
//! --ignored` with `LIVE_GDC_URL`): the whole journey against the DEPLOYED
//! flow service, every trust decision made by gdc's REAL go-trust.
//!
//! 1. Start the `ehic-pid-presentation` flow → the signed OID4VP request.
//! 2. Issue a REAL PID from the flow service's own EMBEDDED issuer (the
//!    additional trusted issuer: backend session → pre-authorized offer →
//!    token (client auth) → credential, the holder key binding it).
//! 3. Present that PID to the flow's response_uri (`direct_post.jwt`) —
//!    verifier-core verifies, gdc's go-trust DECIDES (the issuer identity
//!    is whitelisted in environments/gdc.yaml — trust added, never
//!    disabled).
//! 4. The walk completes: the embedded issuer issues the EHIC over the
//!    PID's claims (the definition's declarative subject) → redeem the
//!    offer → the EHIC verifies with the PID's claims.
//!
//! Local test only (the suite-shaped dev wallet client + the fixture
//! integrator identity); the deployment under test is real.

use serde_json::{json, Value};
use url::Url;

fn b64u(bytes: &[u8]) -> String {
    siros_issuer_core::sdjwt_issue::b64u(bytes)
}

const DEFAULT_URL: &str = "https://sirosid-gdc-flow-core.fly.dev";

/// The suite-shaped dev wallet client's private key (the conformance
/// fixtures' published test key — LOCAL TEST ONLY).
const DEV_WALLET_PRIVATE_JWK: &str = r#"{"kty":"EC","x":"MpY3glbcq9njtQLM1hCREOrfQqPgOKyGOl7xkMwHsSI","y":"ZDT-zr7lt2R12MaFbXuapq4eXS5hprKjegb5yq3UlXE","crv":"P-256","d":"gaknst5YK3n03zh8vvDXA4HydaNQfzYtnC0CiMHADmI","kid":"test-client-key-1","alg":"ES256","use":"sig"}"#;

/// The deployment base WITHOUT a trailing slash (Url::parse normalizes a
/// bare origin to "/" — format! would then build "//paths").
/// Load a PKCS#8 EC P-256 PEM into a JWK (the test-side twin of the
/// service's loader).
fn load_pem_jwk(path: &str) -> jose_rs::jwk::Jwk {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
    let blocks: Vec<pem::Pem> = pem::parse_many(&text).expect("pem");
    let der = blocks
        .iter()
        .find(|block| block.tag() == "PRIVATE KEY")
        .map(|block| block.contents().to_vec())
        .unwrap_or_else(|| panic!("no PRIVATE KEY block in {path}"));
    let secret: p256::SecretKey = p256::pkcs8::DecodePrivateKey::from_pkcs8_der(&der)
        .unwrap_or_else(|e| panic!("key in {path}: {e}"));
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    let point = secret.public_key().to_sec1_point(false);
    let bytes = point.as_bytes();
    let scalar = secret.to_bytes();
    serde_json::from_value(serde_json::json!({
        "kty": "EC", "crv": "P-256",
        "x": b64u(&bytes[1..33]),
        "y": b64u(&bytes[33..]),
        "d": b64u(scalar.as_slice()),
        "kid": "integrator", "alg": "ES256", "use": "sig",
    }))
    .unwrap()
}

fn base() -> Url {
    let raw = std::env::var("LIVE_GDC_URL").unwrap_or_else(|_| DEFAULT_URL.to_owned());
    Url::parse(raw.trim_end_matches('/')).unwrap()
}

/// The base as a path-joinable string (Url Display keeps the root slash —
/// format! would build "//paths").
fn base_str(base: &Url) -> String {
    base.as_str().trim_end_matches('/').to_owned()
}

fn now() -> i64 {
    siros_issuer_service::status::now_unix()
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

fn ec_key() -> jose_rs::jwk::Jwk {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").unwrap();
    jwk.alg = Some("ES256".to_owned());
    jwk
}

/// The RFC 7523 client assertion (the dev wallet, registered in the
/// deployment's embedded client registry).
fn client_assertion(base: &Url) -> String {
    let key: jose_rs::jwk::Jwk = serde_json::from_str(DEV_WALLET_PRIVATE_JWK).unwrap();
    sign_jwt(
        &key,
        "jwt",
        &json!({
            "iss": "suite-wallet",
            "sub": "suite-wallet",
            "aud": base_str(base),
            "iat": now(),
            "exp": now() + 300,
        }),
        true,
    )
}

async fn post_form(client: &reqwest::Client, url: String, pairs: &[(&str, String)]) -> Value {
    let response = client.post(url).form(pairs).send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("HTTP {status}: {text}"))
}

async fn post_json(
    client: &reqwest::Client,
    url: String,
    bearer: Option<&str>,
    body: Value,
) -> Value {
    let mut request = client.post(url);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    let response = request.json(&body).send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("HTTP {status}: {text}"))
}

/// Redeem a pre-authorized offer at the embedded issuer's own OID4VCI
/// surface: token (client auth) → proof → the credential.
async fn redeem_pre_authorized(
    client: &reqwest::Client,
    base: &Url,
    offer_uri: &str,
    credential_id: &str,
    holder: &jose_rs::jwk::Jwk,
) -> String {
    let offer: Value = client
        .get(offer_uri)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]
        ["pre-authorized_code"]
        .as_str()
        .expect("the pre-authorized grant")
        .to_owned();
    let token = post_form(
        client,
        format!("{}/token", base_str(base)),
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:pre-authorized_code".to_owned(),
            ),
            ("pre_authorized_code", code),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion", client_assertion(base)),
        ],
    )
    .await;
    let access_token = token["access_token"]
        .as_str()
        .expect("the access token")
        .to_owned();
    let c_nonce = token["c_nonce"].as_str().expect("the c_nonce").to_owned();
    let proof = sign_jwt(
        holder,
        "openid4vci-proof+jwt",
        &json!({
            "iss": "wallet",
            "aud": base_str(base),
            "nonce": c_nonce,
            "iat": now(),
        }),
        true,
    );
    let credential = post_json(
        client,
        format!("{}/credential", base_str(base)),
        Some(&access_token),
        json!({
            "credential_configuration_id": credential_id,
            "proof": { "proof_type": "jwt", "jwt": proof },
        }),
    )
    .await;
    credential["credentials"][0]["credential"]
        .as_str()
        .expect("the credential")
        .to_owned()
}

#[tokio::test]
#[ignore = "the live gdc deployment (LIVE_GDC_URL)"]
async fn the_live_gdc_round_trip() {
    use siros_verifier_core::sdjwt::HashAlg;
    use siros_verifier_core::testutil::{self, Issued, KbSpec};

    let base = base();
    let client = reqwest::Client::new();

    // ── 1. Start the flow ────────────────────────────────────────────────
    // The coverage input: the integrator's own record (the EHIC-specific
    // fields — PAN, document number, the validity window, the authentic
    // source). The PID presentation derives the identity base.
    let start = post_json(
        &client,
        format!("{}/flows/ehic-pid-presentation/start", base_str(&base)),
        None,
        json!({
            "coverage": {
                "pan": "18880307-9999",
                "document_number": "EHIC-2026-0001",
                "starting_date": "2026-01-01",
                "ending_date": "2027-01-01",
                "date_of_issuance": "2026-01-01",
                "authentic_source": "SIROS"
            }
        }),
    )
    .await;
    let jar = start["authorization_request"]
        .as_str()
        .expect("the request object")
        .to_owned();
    let jar_header: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').next().unwrap()).unwrap(),
    )
    .unwrap();
    let jar_payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    let response_uri = jar_payload["response_uri"].as_str().unwrap().to_owned();
    let oid4vp_client_id = jar_payload["client_id"].as_str().unwrap().to_owned();
    let oid4vp_nonce = jar_payload["nonce"].as_str().unwrap().to_owned();
    let oid4vp_state = jar_payload["state"].as_str().unwrap().to_owned();
    let enc_pub: jose_rs::jwk::Jwk =
        serde_json::from_value(jar_payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let enc_kid = enc_pub.kid.clone().unwrap();
    assert!(
        jar_header["x5c"].as_array().is_some_and(|c| !c.is_empty()),
        "the verifier's x5c rides the request"
    );

    // ── 2. Issue a REAL PID from the embedded issuer ─────────────────────
    let pid_vct = "urn:eudi:pid:arf-1.8:1";
    let holder = ec_key();

    // The backend session: the deployment's OWN identity — the URL gdc's
    // PDP whitelists as a pid-issuer, presented with the embedded
    // ISSUER's key (one deployment, one key: the PDP's entity-to-key
    // binding, resolved from the issuer's own JWKS, matches). The test
    // reads the rendered issuer-signing PEM locally.
    let integrator_key_path = std::env::var("LIVE_GDC_INTEGRATOR_KEY").unwrap_or_else(|_| {
        "/home/leifj/work/siros.org/sirosid-dev/fixtures/rendered/fly-gdc/vc-pki/flow_issuer_ec_private.pem"
            .to_owned()
    });
    let integrator_key = load_pem_jwk(&integrator_key_path);
    let integrator_assertion = sign_jwt(
        &integrator_key,
        "jwt",
        &json!({
            "iss": base_str(&base),
            "sub": base_str(&base),
            "aud": base_str(&base),
            "iat": now(),
            "exp": now() + 300,
        }),
        true,
    );
    let create = post_json(
        &client,
        format!("{}/api/v1/issuance/sessions", base_str(&base)),
        Some(&integrator_assertion),
        // The registry's arf-1.8 PID schema gate: its mandatory claims
        // (birthdate/place_of_birth/nationalities/... — the arf shape,
        // birth_date's arf spelling) must all be present.
        json!({
            "credential": pid_vct,
            "subject": {
                "given_name": "Live",
                "family_name": "Roundtrip",
                "birthdate": "1990-01-01",
                "place_of_birth": "Stockholm",
                "nationalities": ["SE"],
                "issuing_authority": "SIROS",
                "issuing_country": "SE",
                "date_of_expiry": "2030-01-01"
            },
            "ttl_seconds": 600,
        }),
    )
    .await;
    let pid_offer_uri = create["offer_uri"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("the create reply: {create}"));

    let pid = redeem_pre_authorized(&client, &base, &pid_offer_uri, pid_vct, &holder).await;
    assert!(pid.contains('~'), "an SD-JWT with disclosures: {pid}");

    // ── 3. Present the PID to the flow ────────────────────────────────────
    // The wallet discloses every claim the DCQL asked for.
    let mut parts = pid.splitn(2, '~');
    let pid_jwt = parts.next().unwrap().to_owned();
    let disclosures: Vec<String> = pid
        .split('~')
        .skip(1)
        .filter(|d| !d.is_empty() && !d.starts_with("urn:"))
        .map(str::to_owned)
        .collect();
    // The KB-JWT is the last ~-part when it carries a key binding (the
    // issuer-core SD-JWT ends with the KB-JWT segment: jwt~d...~kb).
    let issued = Issued {
        jwt: pid_jwt,
        disclosures,
    };
    let presentation = testutil::present(
        &issued,
        &(0..issued.disclosures.len()).collect::<Vec<_>>(),
        Some(KbSpec {
            holder: &holder,
            aud: &oid4vp_client_id,
            nonce: &oid4vp_nonce,
            iat: now(),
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
    assert_eq!(
        reply["next"], "complete",
        "the live flow completed: {reply}"
    );

    // ── 4. Redeem the EHIC the walk issued ──────────────────────────────
    let offer = &reply["credential_offers"][0];
    assert_eq!(offer["credential"], "urn:eudi:ehic:1");
    let offer_uri = offer["offer_uri"].as_str().unwrap().to_owned();
    let wallet_key = ec_key();
    let ehic =
        redeem_pre_authorized(&client, &base, &offer_uri, "urn:eudi:ehic:1", &wallet_key).await;

    // The oracle: the EHIC's claims are the PID's (the declarative subject).
    use siros_verifier_core::sdjwt::{HolderBinding, StaticKey, VerifyParams};
    let verified = siros_verifier_core::sdjwt::verify(
        &ehic,
        &StaticKey(issuer_core::public_key_of_the_embedded_issuer(&client, &base).await),
        &VerifyParams::new(now(), HolderBinding::NotRequired),
    )
    .expect("the EHIC verifies");
    assert_eq!(verified.vct, "urn:eudi:ehic:1");
    // The live registry EHIC's schema: the coverage fields from the flow
    // input, the identity fields from the presented PID.
    assert_eq!(
        verified.claims["personal_administrative_number"], "18880307-9999",
        "the EHIC's claims: {:?}",
        verified.claims
    );
    assert_eq!(
        verified.claims["document_number"], "EHIC-2026-0001",
        "the EHIC's claims: {:?}",
        verified.claims
    );
    assert_eq!(
        verified.claims["issuing_country"], "SE",
        "the EHIC's claims: {:?}",
        verified.claims
    );
}

/// Fetch the embedded issuer's public JWK from its own JWKS (the verifier
/// role publishes /jwks on the same origin).
mod issuer_core {
    pub async fn public_key_of_the_embedded_issuer(
        client: &reqwest::Client,
        base: &url::Url,
    ) -> jose_rs::jwk::Jwk {
        let jwks: serde_json::Value = client
            .get(format!("{}/jwks", base.as_str().trim_end_matches('/')))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let key = &jwks["keys"][0];
        serde_json::from_value(key.clone()).expect("the issuer's public key")
    }
}

/// The incident's live regression (issue #11): the EXACT call the
/// issuance step makes — create_session with the credential spelling
/// that started the incident — refuses LOUDLY at the embedded issuer,
/// never falls through to another configuration's credential. The
/// control (the identical call with the catalog's real vct) succeeds,
/// proving the refusal was the id and nothing else.
///
/// Live-proven 2026-12-03 (the incident's closure): the bad spelling
/// answers HTTP 404 `unsupported_credential`, the credential named; the
/// control answers HTTP 201. The full story — no resolver fall-through
/// anywhere, the login-leg bootstrapped OID misread as the flow's
/// answer — is issue #11's record.
#[tokio::test]
#[ignore = "the live gdc deployment (LIVE_GDC_URL)"]
async fn the_wrong_credential_spelling_refuses_loudly_live() {
    let base = base();
    let client = reqwest::Client::new();

    // The deployment's own integrator identity — the same assertion
    // the issuance step presents to the embedded backend.
    let integrator_key_path = std::env::var("LIVE_GDC_INTEGRATOR_KEY").unwrap_or_else(|_| {
        "/home/leifj/work/siros.org/sirosid-dev/fixtures/rendered/fly-gdc/vc-pki/flow_issuer_ec_private.pem"
            .to_owned()
    });
    let integrator_key = load_pem_jwk(&integrator_key_path);
    let integrator_assertion = sign_jwt(
        &integrator_key,
        "jwt",
        &json!({
            "iss": base_str(&base),
            "sub": base_str(&base),
            "aud": base_str(&base),
            "iat": now(),
            "exp": now() + 300,
        }),
        true,
    );

    // ── THE INCIDENT'S CALL: the bad credential spelling ────────────
    // The SAME subject as the control below (the full EUCC mandatory
    // set): the only variable is the credential spelling, so the
    // refusal is proven to be the id — never the subject, the caller,
    // or the auth. (The resolver runs before the schema gate: the
    // 0-match refusal names the credential, not a missing claim.)
    let eucc_subject = json!({
        "registration_member_state": "SE",
        "legal_person_status": "active",
        "legal_person_name": "Nordic Tech Solutions AB",
        "issuing_authority_id": "SE:BOLAGSVERKET",
        "authentic_source_id": "SE:BOLAGSVERKET",
        "legal_person_id": "SEBOLAG.5591234567",
        "legal_form_type": "AB",
        "issuing_authority": "Bolagsverket",
        "issuance_date": "2026-12-03",
        "authentic_source_name": "Bolagsverket",
        "issuing_country": "SE",
        "legal_representative": "Erik Lindström",
        "registered_address": "Sveavägen 42, 111 34 Stockholm, Sweden",
        "registration_date": "2015-06-01",
        "legal_person_activity": "Computer programming activities"
    });
    let response = client
        .post(format!("{}/api/v1/issuance/sessions", base_str(&base)))
        .bearer_auth(&integrator_assertion)
        .json(&json!({
            "credential": "urn:ewb:eucc:1",
            "subject": eucc_subject,
            "ttl_seconds": 300,
        }))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        reqwest::StatusCode::NOT_FOUND,
        "the misspelled credential answers the unsupported-credential class: HTTP {status}: {text}"
    );
    let reply: Value =
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("the refusal body: {text}"));
    assert_eq!(
        reply["error"], "unsupported_credential",
        "the stable code, not any 5xx: {text}"
    );
    assert!(
        text.contains("urn:ewb:eucc:1"),
        "the refusal names the credential: {text}"
    );

    // ── THE CONTROL: the identical call with the catalog's real vct ──
    // (only the credential spelling differs) creates a REAL session —
    // HTTP 201 with a JSON body carrying an offer_uri (the shape
    // IssuerCoreClient::create_session requires), not merely any 2xx.
    let response = client
        .post(format!("{}/api/v1/issuance/sessions", base_str(&base)))
        .bearer_auth(&integrator_assertion)
        .json(&json!({
            "credential": "urn:eudi:eucc:1",
            "subject": eucc_subject,
            "ttl_seconds": 300,
        }))
        .send()
        .await
        .unwrap();
    let control_status = response.status();
    let control_text = response.text().await.unwrap();
    assert_eq!(
        control_status,
        reqwest::StatusCode::CREATED,
        "the control creates the session: HTTP {control_status}: {control_text}"
    );
    let control: Value = serde_json::from_str(&control_text)
        .unwrap_or_else(|_| panic!("the control body is JSON: {control_text}"));
    let offer_uri = control["offer_uri"]
        .as_str()
        .filter(|uri| !uri.is_empty())
        .unwrap_or_else(|| panic!("the control carries a real offer_uri: {control_text}"));
    let _ = offer_uri; // the session exists; redeeming it is the round
                       // trip's job, not the decider's
}
