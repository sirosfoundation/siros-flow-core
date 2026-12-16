//! The 2026-12-13 security audit's regression tests: each finding's
//! own decider, outside the source files, against the public API.

use std::sync::Arc;

use siros_flow_service::plugins::FetchPlugin as _;
use siros_flow_service::snapshot_signer::AssertionSnapshotSigner;
use siros_issuer_core::signer::Signer as _;
use siros_issuer_service::credentials::{HotSigning, SigningSet};

/// A minimal in-memory JwkSigner over a fresh P-256 key.
fn test_signer(kid: &str) -> siros_issuer_core::signer::JwkSigner {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    jwk.alg = Some("ES256".to_owned());
    jwk.kid = Some(kid.to_owned());
    siros_issuer_core::signer::JwkSigner::new(jwk).expect("signer")
}

/// A hot signing set over one key file, reloadable to another via its
/// own public reload API (the configured key path is what it re-reads).
fn hot_with_key_file(kid: &str, path: &std::path::Path) -> Arc<HotSigning> {
    let signer = test_signer(kid);
    let set = SigningSet {
        credential: Arc::new(siros_issuer_service::signers::AlgTaggedSigner::new(
            Arc::new(signer),
        )),
        credential_chain: Vec::new(),
        metadata: None,
        request_encryption_jwk: None,
        request_encryption_key: None,
        previous_request_encryption_key: None,
    };
    let cfg = siros_issuer_service::config::SigningCfg {
        jwk_path: Some(path.to_path_buf()),
        ..Default::default()
    };
    HotSigning::from_set(set, &cfg)
}

/// Write a JWK key file for the reload's configured path.
fn key_file(kid: &str, path: &std::path::Path) {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    jwk.alg = Some("ES256".to_owned());
    jwk.kid = Some(kid.to_owned());
    std::fs::write(path, serde_json::to_string(&jwk).unwrap()).unwrap();
}

/// Verify an ES256 raw signature through the same kryptering boundary
/// the presentation adapter uses (design §6.1).
fn raw_signature_verifies(jwk: &jose_rs::jwk::Jwk, tbs: &[u8], signature: &[u8]) -> bool {
    let key = jose_rs::jwk::jwk_to_signature_key(
        jwk,
        jose_rs::JwsAlgorithm::ES256,
        jose_rs::jwk::JwkOp::Verify,
    )
    .expect("the public JWK converts");
    let verifier =
        kryptering::SoftwareVerifier::new(jose_rs::JwsAlgorithm::ES256.to_crypto().unwrap(), key)
            .expect("the verifier builds");
    kryptering::Verifier::verify(&verifier, tbs, signature).expect("raw verification runs")
}

/// The audit's snapshot-signer finding, exercised end to end: a reload
/// through the SAME HotSigning's public reload() between public-key
/// capture and signing must NOT change which key signs the assertion —
/// and the next assertion on the SAME signer advertises the NEW
/// generation.
/// The pinned issuer client's ACTUAL assertion sequence
/// (`64271cd…/service/src/status.rs::client_assertion`):
/// public_jwk() (the kid) → alg() → public_jwk() (the embedded JWK) →
/// sign() (the RFC 7523 JWS). A reload between the two public-key reads
/// must NOT mix generations: both reads and both signatures in the
/// window use the originally advertised key.
#[tokio::test]
async fn the_assertion_sequence_pins_both_public_key_reads() {
    let dir = std::env::temp_dir().join(format!("audit-seq-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let old_path = dir.join("old.jwk");
    let new_path = dir.join("new.jwk");
    key_file("old-generation", &old_path);
    key_file("new-generation", &new_path);

    let hot = hot_with_key_file("old-generation", &old_path);
    let signer = AssertionSnapshotSigner::new(hot.clone());

    // The actual sequence: public_jwk() (the kid) → alg() →
    // public_jwk() (the embedded JWK) → sign() (the JWS).
    let kid_key = signer.public_jwk().expect("the kid read");
    let alg = signer.alg();

    // A SIGHUP reload BETWEEN the two public-key reads: the configured
    // key file now names the NEW key, and the second read must NOT
    // refresh to it (the window holds the first capture).
    std::fs::copy(&new_path, &old_path).unwrap();
    hot.reload().expect("the reload swaps the live generation");
    let embedded = signer.public_jwk().expect("the embedded read");

    // Both public-key reads answered from the SAME held generation
    // (the reload between them did not mix an ES256 header with a
    // P-384 key).
    assert_eq!(kid_key.kid, embedded.kid, "both reads, one generation");
    assert_eq!(alg, "ES256");

    // Two JWS signatures in the SAME window both use the held (old)
    // generation: the first call must not consume it and expose the
    // reloaded key to the second call.
    let mut header = jose_rs::JoseHeader::new(alg);
    header.kid = kid_key.kid.clone();
    header.jwk = Some(serde_json::to_value(&embedded).unwrap());
    let first = signer.sign(&header, b"payload-one").expect("the JWS signs");
    let second = signer
        .sign(&header, b"payload-two")
        .expect("the second JWS signs with the held generation");
    assert_eq!(
        jose_rs::jws::compact::verify_with_jwk(&embedded, &first).unwrap(),
        b"payload-one"
    );
    assert_eq!(
        jose_rs::jws::compact::verify_with_jwk(&embedded, &second).unwrap(),
        b"payload-two"
    );

    // The next assertion advertises the NEW generation, which cannot
    // verify either old assertion's signature.
    let next_public = signer
        .public_jwk()
        .expect("the next generation's public jwk");
    assert_eq!(next_public.kid.as_deref(), Some("new-generation"));
    assert!(jose_rs::jws::compact::verify_with_jwk(&next_public, &first).is_err());
    assert!(jose_rs::jws::compact::verify_with_jwk(&next_public, &second).is_err());
}

#[tokio::test]
async fn the_assertion_signer_pins_the_generation_across_a_reload() {
    let dir = std::env::temp_dir().join(format!("audit-reload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let old_path = dir.join("old.jwk");
    let new_path = dir.join("new.jwk");
    key_file("old-generation", &old_path);
    key_file("new-generation", &new_path);

    let hot = hot_with_key_file("old-generation", &old_path);
    let signer = AssertionSnapshotSigner::new(hot.clone());

    // The assertion window opens: the advertised public key is the OLD
    // generation's.
    let advertised = signer.public_jwk().expect("the advertised public jwk");
    assert_eq!(advertised.kid.as_deref(), Some("old-generation"));

    // A SIGHUP reload on the SAME hot set: the configured key file now
    // names the NEW key (the reload re-reads the configured path).
    std::fs::copy(&new_path, &old_path).unwrap();
    hot.reload().expect("the reload swaps the live generation");

    // The assertion signs — with the window's HELD (old) generation,
    // not the new live one.
    let header = jose_rs::JoseHeader::new("ES256");
    let jws = signer.sign(&header, b"payload").expect("the JWS signs");
    // The signature verifies against the ADVERTISED (old) public key.
    // A second JWS in the same window uses that same generation too.
    let verified = jose_rs::jws::compact::verify_with_jwk(&advertised, &jws)
        .expect("the signature verifies against the advertised (old) key");
    assert_eq!(verified.as_slice(), b"payload");
    let second = signer
        .sign(&header, b"second-payload")
        .expect("the second JWS signs with the held generation");
    let verified = jose_rs::jws::compact::verify_with_jwk(&advertised, &second)
        .expect("the second signature also verifies against the old key");
    assert_eq!(verified.as_slice(), b"second-payload");

    // The raw-signing half obeys the same window: two raw signatures
    // after the reload both verify against the advertised generation.
    let raw_first = signer
        .sign_raw(b"raw-one")
        .expect("the first raw signature");
    let raw_second = signer
        .sign_raw(b"raw-two")
        .expect("the second raw signature");
    assert!(raw_signature_verifies(&advertised, b"raw-one", &raw_first));
    assert!(raw_signature_verifies(&advertised, b"raw-two", &raw_second));

    // The next assertion on the SAME signer advertises the NEW
    // generation (the reload's key), which verifies none of the old
    // window's raw signatures.
    let next_public = signer
        .public_jwk()
        .expect("the next generation's public jwk");
    assert_eq!(next_public.kid.as_deref(), Some("new-generation"));
    assert!(!raw_signature_verifies(
        &next_public,
        b"raw-one",
        &raw_first
    ));
    assert!(!raw_signature_verifies(
        &next_public,
        b"raw-two",
        &raw_second
    ));
}

/// A probe that observes whether allocator operations overlap. Without
/// the serialization boundary all four calls overlap at the sleep.
struct ConcurrencyProbe {
    active: std::sync::atomic::AtomicUsize,
    maximum: std::sync::atomic::AtomicUsize,
    delay: std::time::Duration,
}

impl Default for ConcurrencyProbe {
    fn default() -> Self {
        Self {
            active: std::sync::atomic::AtomicUsize::new(0),
            maximum: std::sync::atomic::AtomicUsize::new(0),
            delay: std::time::Duration::from_millis(20),
        }
    }
}

impl ConcurrencyProbe {
    /// Hold the operation long enough to expose overlapping calls.
    async fn hold(&self) {
        use std::sync::atomic::Ordering;
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.maximum.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl siros_issuer_service::status::StatusAllocator for ConcurrencyProbe {
    async fn allocate(
        &self,
        _exp: Option<String>,
    ) -> siros_issuer_core::Result<siros_issuer_core::status_client::StatusRef> {
        self.hold().await;
        Ok(siros_issuer_core::status_client::StatusRef {
            list_url: url::Url::parse("https://status.example.org/lists/one").unwrap(),
            index: 0,
        })
    }

    async fn update(
        &self,
        _list_url: &url::Url,
        _index: u64,
        _status: siros_issuer_core::status_client::Status,
    ) -> siros_issuer_core::Result<()> {
        self.hold().await;
        Ok(())
    }
}

/// The shared signer's multi-call assertion window is safe only when
/// the whole allocator operation is serialized (the app wraps the
/// upstream status client in this boundary).
#[tokio::test]
async fn the_status_allocator_serializes_assertion_windows() {
    use siros_issuer_service::status::StatusAllocator as _;

    let probe = Arc::new(ConcurrencyProbe::default());
    let allocator = Arc::new(
        siros_flow_service::snapshot_signer::SerializedStatusAllocator::new(probe.clone()),
    );
    let mut calls = Vec::new();
    for index in 0..4 {
        let allocator = allocator.clone();
        calls.push(tokio::spawn(async move {
            if index % 2 == 0 {
                allocator
                    .allocate(None)
                    .await
                    .expect("the allocation answers");
            } else {
                allocator
                    .update(
                        &url::Url::parse("https://status.example.org/lists/one").unwrap(),
                        index,
                        siros_issuer_core::status_client::Status::Invalid,
                    )
                    .await
                    .expect("the revocation answers");
            }
        }));
    }
    for call in calls {
        call.await.expect("the allocator task finishes");
    }
    assert_eq!(
        probe.maximum.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "no second assertion enters while another window is open"
    );
}

/// Queue admission is bounded too: a stalled status operation cannot
/// park another caller behind the assertion-window mutex indefinitely.
#[tokio::test]
async fn the_status_allocator_bounds_queue_admission() {
    use siros_issuer_service::status::StatusAllocator as _;

    let probe = Arc::new(ConcurrencyProbe {
        delay: std::time::Duration::from_secs(20),
        ..Default::default()
    });
    let allocator =
        Arc::new(siros_flow_service::snapshot_signer::SerializedStatusAllocator::new(probe));
    let first = {
        let allocator = allocator.clone();
        tokio::spawn(async move { allocator.allocate(None).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let started = std::time::Instant::now();
    let error = allocator
        .update(
            &url::Url::parse("https://status.example.org/lists/one").unwrap(),
            0,
            siros_issuer_core::status_client::Status::Invalid,
        )
        .await
        .expect_err("the queued revocation times out instead of waiting indefinitely");
    let elapsed = started.elapsed();
    assert!(error.to_string().contains("queue exceeded 10s"), "{error}");
    assert!(
        elapsed >= std::time::Duration::from_secs(9)
            && elapsed < std::time::Duration::from_secs(12),
        "the admission deadline is 10s: {elapsed:?}"
    );
    first.abort();
    let _ = first.await;
}

/// The audit's redirect finding, exercised through the public plugin
/// paths: a redirecting endpoint must NOT be followed — the provider's
/// response is the refusal, never a redirected fetch.
/// The JWKS discovery path's redirect refusal: a JWKS endpoint that
/// redirects to a VALID JWKS is refused (never followed) — and the
/// redirect target receives no request.
#[tokio::test]
async fn the_jwks_discovery_refuses_a_redirect() {
    use siros_flow_service::plugins::TokenPlugin as _;

    // The redirect target (a valid JWKS endpoint) must receive NO
    // request: the discovery client refuses the redirect outright.
    let target_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let target_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the target listener");
    let target_addr = target_listener.local_addr().expect("the target's address");
    let hits = target_hits.clone();
    std::thread::spawn(move || {
        for stream in target_listener.incoming().flatten() {
            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut stream = stream;
            use std::io::{Read, Write};
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            // A valid JWKS answer (if anyone followed the redirect).
            let body = r#"{"keys":[]}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    // The JWKS endpoint itself: a 307 to the target.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the listener");
    let addr = listener.local_addr().expect("the listener's address");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            use std::io::{Read, Write};
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let response = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{target_addr}/jwks\r\ncontent-length: 0\r\n\r\n"
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    let cfg = siros_flow_service::config::TokenPluginCfg {
        name: "audit-idp".to_owned(),
        key_path: None,
        jwks_uri: Some(format!("http://{addr}/jwks")),
        issuer: "https://idp.example.org".to_owned(),
        audience: "https://rp.example.org".to_owned(),
        leeway_seconds: 60,
    };
    let plugin = siros_flow_service::plugins::IdTokenPlugin::from_config(&cfg)
        .expect("the discovery plugin builds");

    // A well-formed token: the discovery fetch must refuse the
    // redirect — and the target must receive no request.
    let token = {
        let mut key = jose_rs::jwk::generate_ec("P-256").expect("keygen");
        key.alg = Some("ES256".to_owned());
        let header = jose_rs::JoseHeader::new("ES256");
        let payload = serde_json::to_vec(&serde_json::json!({
            "iss": "https://idp.example.org",
            "aud": "https://rp.example.org",
            "exp": siros_issuer_service::status::now_unix() + 3600,
        }))
        .unwrap();
        let opts = jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
        jose_rs::jws::compact::sign_with_jwk_options(&key, &payload, &header, &opts).unwrap()
    };
    let context = siros_flow_core::context::FlowContext::default();
    let params = serde_json::json!({ "token": { "input": "idp_assertion", "path": [] } });
    let mut context = context;
    context
        .inputs
        .insert("idp_assertion".to_owned(), serde_json::json!(token));
    let error = plugin
        .verify(&context, &params)
        .await
        .expect_err("a redirecting JWKS endpoint is refused, never followed");
    assert!(
        error.message.contains("redirect")
            || error.message.contains("transport")
            || error.message.contains("JWKS"),
        "{error}"
    );
    assert_eq!(
        target_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the redirect target receives no request"
    );
}

#[tokio::test]
async fn the_fetch_provider_refuses_a_redirect() {
    // A local endpoint that redirects: the provider's own response is
    // the redirect, and the plugin must refuse it, not follow.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the listener");
    let addr = listener.local_addr().expect("the listener's address");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            use std::io::{Read, Write};
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(
                b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/internal\r\ncontent-length: 0\r\n\r\n",
            );
            let _ = stream.flush();
        }
    });
    let cfg = siros_flow_service::config::FetchPluginCfg {
        name: "audit-fetch".to_owned(),
        url: format!("http://{addr}/fetch"),
        timeout_ms: 5000,
        max_response_bytes: 65_536,
        inputs: vec!["x".to_owned()],
    };
    let plugin = siros_flow_service::plugins::HttpJsonPlugin::from_config(&cfg)
        .expect("the fetch plugin builds");
    let mut inputs = std::collections::BTreeMap::new();
    inputs.insert("x".to_owned(), serde_json::json!("value"));
    let error = plugin
        .fetch(inputs)
        .await
        .expect_err("a redirecting endpoint is refused, never followed");
    assert!(
        error.message.contains("redirect")
            || error.message.contains("307")
            || error.message.contains("transport"),
        "{error}"
    );
}
