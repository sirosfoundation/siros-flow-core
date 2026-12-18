//! RFC 8417 audit wiring (issue #31): signed SET records, one chain,
//! identifiers-only event data, and delivery policy. The events are
//! driven through the public app builder and driver, not constructed by
//! the test itself.

use siros_flow_service::{app, driver};

static NEXT_FIXTURE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A self-signed leaf for the presentation request object's x5c.
fn cert_chain(private: &jose_rs::jwk::Jwk, dir: &std::path::Path) -> String {
    use p256::pkcs8::EncodePrivateKey as _;
    let bytes = siros_issuer_core::sdjwt_issue::b64u_decode(private.d.as_deref().unwrap()).unwrap();
    let signing = p256::ecdsa::SigningKey::from_slice(&bytes).unwrap();
    let pkcs8 = signing.to_pkcs8_der().unwrap();
    let keypair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .unwrap();
    let params = rcgen::CertificateParams::new(vec!["flow.example.org".to_owned()]).unwrap();
    let path = dir.join("chain.pem");
    std::fs::write(&path, params.self_signed(&keypair).unwrap().pem()).unwrap();
    path.display().to_string()
}

struct Fixture {
    dir: std::path::PathBuf,
    verifier_key: jose_rs::jwk::Jwk,
    verifier_key_path: String,
    cert_chain_path: String,
    definitions_dir: String,
    fetch_url: String,
}

impl Fixture {
    fn new(fetch_status: u16) -> Self {
        let serial = NEXT_FIXTURE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("flow-audit-{}-{serial}", std::process::id()));
        let definitions = dir.join("definitions");
        std::fs::create_dir_all(&definitions).unwrap();
        std::fs::write(
            definitions.join("audit-fetch.yaml"),
            r#"flow: audit-fetch
language_version: 1
steps:
  - fetch:
      id: fetch-data
      plugin: test
  - presentation:
      id: present
      request:
        - id: pid
          format: dc+sd-jwt
          meta:
            vct_values: ["urn:test:pid"]
          claims:
            - { path: [given_name] }
      require: [pid]
"#,
        )
        .unwrap();

        let mut verifier_key = jose_rs::jwk::generate_ec("P-256").unwrap();
        verifier_key.alg = Some("ES256".to_owned());
        verifier_key.kid = Some("audit-test-signer".to_owned());
        let verifier_key_path = dir.join("verifier.jwk");
        std::fs::write(
            &verifier_key_path,
            serde_json::to_string(&verifier_key).unwrap(),
        )
        .unwrap();
        let cert_chain_path = cert_chain(&verifier_key, &dir);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fetch_url = format!("http://{}/fetch", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                use std::io::{Read, Write};
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                let body = r#"{"ok":true}"#;
                let reason = if fetch_status == 200 { "OK" } else { "ERROR" };
                let response = format!(
                    "HTTP/1.1 {fetch_status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        Self {
            dir,
            verifier_key,
            verifier_key_path: verifier_key_path.display().to_string(),
            cert_chain_path,
            definitions_dir: definitions.display().to_string(),
            fetch_url,
        }
    }

    fn config(&self, audit: Option<(&str, bool)>) -> siros_flow_service::config::Config {
        let audit = match audit {
            Some((destination, fail_closed)) => format!(
                "[audit]\ndestination = \"{destination}\"\nfail_closed = {fail_closed}\nissuer = \"https://flow.example.org\"\nkid = \"audit-test\"\n"
            ),
            None => String::new(),
        };
        siros_flow_service::config::Config::from_toml_str(&format!(
            r#"
[service]
public_url = "http://127.0.0.1:8790"

[definitions]
dir = "{}"

[signing]
jwk_path = "{}"
cert_chain_path = "{}"

[[plugins.fetch]]
name = "test"
url = "{}"
timeout_ms = 5000
max_response_bytes = 65536
inputs = []

{audit}
"#,
            self.definitions_dir, self.verifier_key_path, self.cert_chain_path, self.fetch_url
        ))
        .unwrap()
    }

    fn audit_path(&self) -> std::path::PathBuf {
        self.dir.join("audit.log")
    }

    fn records(&self) -> Vec<(String, serde_json::Value, serde_json::Value)> {
        let content = std::fs::read_to_string(self.audit_path()).unwrap();
        content
            .lines()
            .map(|line| {
                let outer: serde_json::Value = serde_json::from_str(line).unwrap();
                let jws = outer["jws"].as_str().unwrap().to_owned();
                let public = self.verifier_key.to_public_jwk();
                let record = siros_set::parse_and_verify(&jws, &|_, _| {
                    jose_rs::jws::compact::verify_with_jwk(&public, &jws).is_ok()
                })
                .expect("the SET signature verifies");
                (jws, outer, record.payload)
            })
            .collect()
    }
}

/// A store whose update fails, used to prove no un-persisted failure is
/// ever signed as a transition.
#[derive(Default)]
struct FailingUpdateStore {
    inner: siros_flow_service::store::MemoryFlowStore,
}

#[async_trait::async_trait]
impl siros_flow_service::store::FlowStore for FailingUpdateStore {
    async fn insert(
        &self,
        record: siros_flow_service::store::FlowRecord,
    ) -> siros_flow_core::Result<()> {
        self.inner.insert(record).await
    }

    async fn get(
        &self,
        flow_instance: &str,
    ) -> siros_flow_core::Result<Option<siros_flow_service::store::FlowRecord>> {
        self.inner.get(flow_instance).await
    }

    async fn update(
        &self,
        _flow_instance: &str,
        _expected_version: u64,
        _instance: siros_flow_core::engine::FlowInstance,
        _armed: Option<siros_flow_service::store::ArmedStep>,
        _sealed_context: Vec<u8>,
        _events: Vec<siros_flow_service::store::RecordedEvent>,
    ) -> siros_flow_core::Result<siros_flow_service::store::FlowRecord> {
        Err(siros_flow_core::Error::configuration(
            "injected store update failure",
        ))
    }

    async fn find_by_handle(
        &self,
        handle: &str,
    ) -> siros_flow_core::Result<Option<siros_flow_service::store::FlowRecord>> {
        self.inner.find_by_handle(handle).await
    }

    async fn take_by_handle(
        &self,
        handle: &str,
    ) -> siros_flow_core::Result<Option<siros_flow_service::store::FlowRecord>> {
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

#[tokio::test]
async fn transitions_and_fetch_outcomes_form_one_signed_chain() {
    let fixture = Fixture::new(200);
    let destination = format!("file://{}", fixture.audit_path().display());
    let config = fixture.config(Some((&destination, false)));
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-fetch"].clone();

    // Concurrent starts force interleaved signing and delivery unless
    // the whole emission is serialized: every file line must still link
    // to the immediately preceding line.
    let starts = (0..4).map(|_| {
        driver::start_flow(
            &app.state,
            &definition,
            serde_json::json!({"sensitive": "never-write-this-value"}),
            600,
        )
    });
    for result in futures_util::future::join_all(starts).await {
        result.expect("the concurrent flow starts");
    }

    let records = fixture.records();
    assert_eq!(records.len(), 12, "four flows, three events each");
    for index in 1..records.len() {
        assert_eq!(
            records[index].2["prev"],
            siros_set::sha256_hex(records[index - 1].0.as_bytes()),
            "record {index} links to its predecessor"
        );
    }
    let mut by_flow = std::collections::BTreeMap::new();
    for (_, _, payload) in &records {
        let event = &payload["events"][siros_set::uris::FLOW_TRANSITIONED];
        by_flow
            .entry(event["flow"].as_str().unwrap())
            .or_insert_with(Vec::new)
            .push(event["outcome"].as_str().unwrap());
    }
    assert_eq!(by_flow.len(), 4);
    for (flow, outcomes) in by_flow {
        assert_eq!(
            outcomes,
            ["started", "fetch_completed", "step_armed"],
            "{flow}'s own transition order"
        );
    }
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["from"],
        "created"
    );
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["to"],
        "running"
    );
    assert!(records.iter().any(|(_, _, payload)| {
        let event = &payload["events"][siros_set::uris::FLOW_TRANSITIONED];
        event["outcome"] == "step_armed" && event["to"] == "waiting"
    }));
    let content = std::fs::read_to_string(fixture.audit_path()).unwrap();
    assert!(!content.contains("never-write-this-value"));
}

#[tokio::test]
async fn a_failed_fetch_is_audited_as_a_failed_transition() {
    let fixture = Fixture::new(500);
    let destination = format!("file://{}", fixture.audit_path().display());
    let config = fixture.config(Some((&destination, false)));
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-fetch"].clone();

    driver::start_flow(&app.state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("the provider failure fails the flow");
    let records = fixture.records();
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[1].2["events"][siros_set::uris::FLOW_TRANSITIONED]["outcome"],
        "fetch_failed"
    );
    assert_eq!(
        records[1].2["events"][siros_set::uris::FLOW_TRANSITIONED]["to"],
        "failed"
    );
}

#[tokio::test]
async fn a_failed_delivery_retries_before_the_next_event() {
    let fixture = Fixture::new(200);
    let destination_path = fixture.audit_path();
    let destination = format!("file://{}", destination_path.display());
    let config = fixture.config(Some((&destination, true)));
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-fetch"].clone();

    // Break a previously valid destination AFTER construction: the file
    // becomes a directory, so the next destination open fails. The signed
    // line must remain pending, not be superseded by a later event.
    std::fs::remove_file(&destination_path).unwrap();
    std::fs::create_dir(&destination_path).unwrap();
    driver::start_flow(&app.state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("the first destination open fails");

    // Restore the destination. The next emission retries the pending
    // signed line BEFORE signing/delivering the new flow's records.
    std::fs::remove_dir(&destination_path).unwrap();
    driver::start_flow(&app.state, &definition, serde_json::json!({}), 600)
        .await
        .expect("the recovered destination accepts the retry and next events");

    let records = fixture.records();
    assert_eq!(
        records.len(),
        4,
        "the retry plus the next flow's three events"
    );
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["outcome"],
        "started"
    );
    assert_eq!(
        records[1].2["events"][siros_set::uris::FLOW_TRANSITIONED]["outcome"],
        "started"
    );
    for (index, (_, _, payload)) in records.iter().enumerate() {
        assert_eq!(payload["bseq"].as_u64().unwrap_or(0), index as u64);
        if index > 0 {
            assert_eq!(
                payload["prev"],
                siros_set::sha256_hex(records[index - 1].0.as_bytes()),
                "recovery preserves the chain at record {index}"
            );
        }
    }
}

#[tokio::test]
async fn delivery_policy_is_honored() {
    let fixture = Fixture::new(200);
    let destination_path = fixture.audit_path();
    let destination = format!("file://{}", destination_path.display());
    let fail_closed_config = fixture.config(Some((&destination, true)));
    let fail_open_config = fixture.config(Some((&destination, false)));
    let fail_closed = app::build(&fail_closed_config).await.unwrap();
    let fail_open = app::build(&fail_open_config).await.unwrap();
    let definition = fail_closed.state.definitions["audit-fetch"].clone();

    // Break a valid destination AFTER both apps constructed: the file
    // becomes a directory, so every subsequent delivery fails.
    std::fs::remove_file(&destination_path).unwrap();
    std::fs::create_dir(&destination_path).unwrap();

    let error = driver::start_flow(&fail_closed.state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("fail-closed refuses the operation when delivery fails");
    assert_eq!(error.code, siros_flow_core::error::code::TRANSPORT);
    assert!(error.message.contains("audit delivery failed"), "{error}");

    driver::start_flow(&fail_open.state, &definition, serde_json::json!({}), 600)
        .await
        .expect("fail-open logs and continues");
}

#[tokio::test]
async fn invalid_and_unimplemented_destinations_refuse_startup() {
    let fixture = Fixture::new(200);
    let unwritable = format!("file://{}", fixture.dir.display());
    for destination in [
        "kafka://audit",
        "https://audit.example.org",
        unwritable.as_str(),
    ] {
        let config = fixture.config(Some((destination, false)));
        let error = match app::build(&config).await {
            Ok(_) => panic!("{destination} must refuse startup"),
            Err(error) => error,
        };
        assert!(error.message.contains("audit destination"), "{error}");
    }
}

#[tokio::test]
async fn an_absent_audit_section_builds_no_emitter() {
    let fixture = Fixture::new(200);
    let config = fixture.config(None);
    let app = app::build(&config).await.unwrap();
    assert!(app.state.audit.is_none());
}

#[tokio::test]
async fn a_failed_persistence_emits_no_failed_transition() {
    let fixture = Fixture::new(500);
    let destination = format!("file://{}", fixture.audit_path().display());
    let config = fixture.config(Some((&destination, false)));
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-fetch"].clone();
    drop(app.router);
    let state = std::sync::Arc::try_unwrap(app.state)
        .unwrap_or_else(|_| panic!("the state is uniquely owned"));
    let state = std::sync::Arc::new(siros_flow_service::state::FlowServiceState {
        store: std::sync::Arc::new(FailingUpdateStore::default()),
        ..state
    });

    // The provider failure still returns its original refusal, but the
    // injected store-update failure means no failed transition is signed.
    driver::start_flow(&state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("the provider failure remains the answer");
    let records = fixture.records();
    assert_eq!(
        records.len(),
        1,
        "only the successfully persisted start is audited"
    );
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["outcome"],
        "started"
    );
}
