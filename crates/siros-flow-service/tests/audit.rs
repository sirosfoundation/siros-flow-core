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
            definitions.join("audit-complete.yaml"),
            "flow: audit-complete\nlanguage_version: 1\nsteps:\n  - end\n",
        )
        .unwrap();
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

/// A signer that blocks until released, so cancellation happens only
/// after the delivery worker is provably inside the signing operation.
struct GatedSigner {
    inner: kryptering::SoftwareSigner,
    started: std::sync::Arc<std::sync::atomic::AtomicBool>,
    release: std::sync::Arc<std::sync::atomic::AtomicBool>,
    calls: std::sync::atomic::AtomicUsize,
    block_on: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    fail_on_release: bool,
}

impl GatedSigner {
    fn new(jwk: &jose_rs::jwk::Jwk) -> Self {
        let key = jose_rs::jwk::jwk_to_signature_key(
            jwk,
            jose_rs::JwsAlgorithm::ES256,
            jose_rs::jwk::JwkOp::Sign,
        )
        .unwrap();
        Self {
            inner: kryptering::SoftwareSigner::new(
                kryptering::SignatureAlgorithm::Ecdsa(
                    kryptering::EcCurve::P256,
                    kryptering::HashAlgorithm::Sha256,
                ),
                key,
            )
            .unwrap(),
            started: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            release: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            calls: std::sync::atomic::AtomicUsize::new(0),
            block_on: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(1)),
            fail_on_release: false,
        }
    }
}

impl kryptering::Signer for GatedSigner {
    fn algorithm(&self) -> kryptering::SignatureAlgorithm {
        self.inner.algorithm()
    }

    fn sign(&self, data: &[u8]) -> kryptering::error::Result<Vec<u8>> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if call == self.block_on.load(std::sync::atomic::Ordering::SeqCst) {
            self.started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            while !self.release.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            if self.fail_on_release {
                return Err(kryptering::error::Error::Crypto(
                    "the gated final audit fails".to_owned(),
                ));
            }
        }
        self.inner.sign(data)
    }
}

/// A signer that fails once, then succeeds on retry.
struct FlakySigner {
    inner: kryptering::SoftwareSigner,
    failures: std::sync::atomic::AtomicUsize,
    calls: std::sync::atomic::AtomicUsize,
    fail_on: Option<usize>,
}

impl FlakySigner {
    fn new(jwk: &jose_rs::jwk::Jwk) -> Self {
        let key = jose_rs::jwk::jwk_to_signature_key(
            jwk,
            jose_rs::JwsAlgorithm::ES256,
            jose_rs::jwk::JwkOp::Sign,
        )
        .unwrap();
        Self {
            inner: kryptering::SoftwareSigner::new(
                kryptering::SignatureAlgorithm::Ecdsa(
                    kryptering::EcCurve::P256,
                    kryptering::HashAlgorithm::Sha256,
                ),
                key,
            )
            .unwrap(),
            failures: std::sync::atomic::AtomicUsize::new(1),
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail_on: None,
        }
    }
}

impl kryptering::Signer for FlakySigner {
    fn algorithm(&self) -> kryptering::SignatureAlgorithm {
        self.inner.algorithm()
    }

    fn sign(&self, data: &[u8]) -> kryptering::error::Result<Vec<u8>> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if self.fail_on == Some(call)
            || (self.fail_on.is_none()
                && self
                    .failures
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst)
                    > 0)
        {
            return Err(kryptering::error::Error::Crypto(
                "transient signer failure".to_owned(),
            ));
        }
        self.inner.sign(data)
    }
}

fn rotation_lock(path: &std::path::Path) -> std::fs::File {
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(format!("{}.lock", path.display()))
        .unwrap();
    lock.lock().unwrap();
    lock
}

async fn wait_until(deadline: std::time::Duration, mut ready: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while !ready() {
        assert!(
            started.elapsed() < deadline,
            "condition did not become ready"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// A recording store that remembers the last inserted flow instance.
#[derive(Default)]
struct RecordingStore {
    inner: siros_flow_service::store::MemoryFlowStore,
    last_id: std::sync::Arc<tokio::sync::Mutex<Option<String>>>,
    saw_armed: std::sync::atomic::AtomicBool,
    updates: std::sync::atomic::AtomicUsize,
    fail_completed_only: bool,
}

impl RecordingStore {
    async fn last_id(&self) -> String {
        self.last_id.lock().await.clone().unwrap()
    }

    fn saw_armed(&self) -> bool {
        self.saw_armed.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn updates(&self) -> usize {
        self.updates.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl siros_flow_service::store::FlowStore for RecordingStore {
    async fn insert(
        &self,
        record: siros_flow_service::store::FlowRecord,
    ) -> siros_flow_core::Result<()> {
        *self.last_id.lock().await = Some(record.instance_id.clone());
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
        flow_instance: &str,
        expected_version: u64,
        instance: siros_flow_core::engine::FlowInstance,
        armed: Option<siros_flow_service::store::ArmedStep>,
        sealed_context: Vec<u8>,
        events: Vec<siros_flow_service::store::RecordedEvent>,
    ) -> siros_flow_core::Result<siros_flow_service::store::FlowRecord> {
        self.updates
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_completed_only
            && instance.state == siros_flow_core::engine::FlowState::Completed
            && !instance.finalizing
        {
            return Err(siros_flow_core::Error::configuration(
                "injected completed update failure",
            ));
        }
        if armed.is_some() {
            self.saw_armed
                .store(true, std::sync::atomic::Ordering::SeqCst);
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
    for (_, _, payload) in &records {
        assert!(
            !payload.to_string().contains("never-write-this-value"),
            "the decoded, verified payload carries no sensitive input: {payload}"
        );
    }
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
    let queued_at = siros_set::now();
    std::fs::remove_file(&destination_path).unwrap();
    std::fs::create_dir(&destination_path).unwrap();
    driver::start_flow(&app.state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("the first destination open fails");

    // Two more events hit the same broken sink. They must remain queued,
    // not be dropped merely because the previous pending line is failing.
    let audit = app.state.audit.clone().unwrap();
    for (from, to, outcome) in [
        (
            siros_flow_core::engine::FlowState::Running,
            siros_flow_core::engine::FlowState::Running,
            "fetch_completed",
        ),
        (
            siros_flow_core::engine::FlowState::Running,
            siros_flow_core::engine::FlowState::Waiting,
            "step_armed",
        ),
    ] {
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            audit.transitioned("queued-flow", from, to, outcome),
        )
        .await;
    }

    // Restore the destination. The pending signed line retries first,
    // then every queued event follows in order.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let recovered_at = siros_set::now();
    std::fs::remove_dir(&destination_path).unwrap();
    driver::start_flow(&app.state, &definition, serde_json::json!({}), 600)
        .await
        .expect("the recovered destination accepts the retry and next events");

    let records = fixture.records();
    assert_eq!(
        records.len(),
        6,
        "the retry, both queued events, and the next flow's complete sequence"
    );
    let first_toe = records[0].2["toe"].as_i64().unwrap();
    assert!(first_toe >= queued_at, "toe is the queue time");
    assert!(first_toe < recovered_at, "toe is not the recovery time");
    for (index, (_, _, payload)) in records.iter().enumerate() {
        if matches!(index, 0 | 3) {
            assert_eq!(
                payload["events"][siros_set::uris::FLOW_TRANSITIONED]["outcome"],
                "started",
                "the retry and both subsequent starts survive: {index}"
            );
        }
    }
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
async fn a_relative_file_path_recovers_the_pending_record() {
    let fixture = Fixture::new(200);
    let serial = NEXT_FIXTURE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let relative = std::path::PathBuf::from(format!(
        "flow-audit-relative-{}-{serial}.log",
        std::process::id()
    ));
    let destination = format!("file://{}", relative.display());
    let mut signer = FlakySigner::new(&fixture.verifier_key);
    signer.fail_on = Some(usize::MAX);
    let audit = siros_flow_service::audit::Audit::from_config(
        &Some(siros_flow_service::audit::AuditCfg {
            destination: Some(destination),
            fail_closed: true,
            issuer: Some("https://flow.example.org".to_owned()),
            kid: Some("audit-test".to_owned()),
        }),
        std::sync::Arc::new(signer),
        "https://flow.example.org",
    )
    .await
    .unwrap()
    .unwrap();
    audit
        .transitioned(
            "relative-before-outage",
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .unwrap();
    let before = std::fs::read_to_string(&relative).unwrap();

    std::fs::remove_file(&relative).unwrap();
    std::fs::create_dir(&relative).unwrap();
    audit
        .transitioned(
            "relative-after-outage",
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .expect_err("the destination open fails");
    let rotation = rotation_lock(&relative);
    std::fs::remove_dir(&relative).unwrap();
    std::fs::write(&relative, before).unwrap();
    drop(rotation);

    wait_until(std::time::Duration::from_secs(2), || {
        std::fs::read_to_string(&relative)
            .map(|content| content.lines().count() == 2 && content.ends_with('\n'))
            .unwrap_or(false)
    })
    .await;
    let content = std::fs::read_to_string(&relative).unwrap();
    for line in content.lines() {
        serde_json::from_str::<serde_json::Value>(line).unwrap();
    }
    std::fs::remove_file(&relative).unwrap();
    std::fs::remove_file(format!("{}.lock", relative.display())).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn file_recovery_restores_boundaries_and_preserves_replacements() {
    // RLIMIT_FSIZE is process-wide, so the fault runs in a child test
    // process. SIGXFSZ is ignored there to turn the second write into EFBIG.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "partial_file_write_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "partial-write helper failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "driven in a child process by file_recovery_restores_boundaries_and_preserves_replacements"]
async fn partial_file_write_helper() {
    let fixture = Fixture::new(200);
    let destination = format!("file://{}", fixture.audit_path().display());
    let mut signer = FlakySigner::new(&fixture.verifier_key);
    signer.fail_on = Some(usize::MAX);
    let audit = siros_flow_service::audit::Audit::from_config(
        &Some(siros_flow_service::audit::AuditCfg {
            destination: Some(destination),
            fail_closed: true,
            issuer: Some("https://flow.example.org".to_owned()),
            kid: Some("audit-test".to_owned()),
        }),
        std::sync::Arc::new(signer),
        "https://flow.example.org",
    )
    .await
    .unwrap()
    .unwrap();
    audit
        .transitioned(
            "complete-before-partial",
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .unwrap();
    let before = std::fs::read_to_string(fixture.audit_path()).unwrap();

    // Permit only a prefix of the next JSON line. The worker acknowledges
    // that failure, then recovery restores the boundary before retrying.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
    }
    let mut original = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut original) },
        0
    );
    let limited = libc::rlimit {
        rlim_cur: before.len() as libc::rlim_t + 32,
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limited) }, 0);
    audit
        .transitioned(
            "partial-then-retried",
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .expect_err("the partial write fails");
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &original) }, 0);

    wait_until(std::time::Duration::from_secs(2), || {
        std::fs::read_to_string(fixture.audit_path())
            .map(|content| content.lines().count() == 2 && content.ends_with('\n'))
            .unwrap_or(false)
    })
    .await;
    let content = std::fs::read_to_string(fixture.audit_path()).unwrap();
    assert!(
        content.starts_with(&before),
        "recovery preserves the confirmed prefix exactly"
    );
    let records = fixture.records();
    assert_eq!(records.len(), 2, "both complete JSON records ingest");
    assert_eq!(
        records[1].2["events"][siros_set::uris::FLOW_TRANSITIONED]["flow"],
        "partial-then-retried"
    );

    // A coordinated copytruncate runs between failed attempts. The next
    // partial record is LONGER than the old confirmed file, so recovery must
    // reacquire the lock and rescan rather than trust an earlier length.
    let before_copytruncate = std::fs::read_to_string(fixture.audit_path()).unwrap();
    let copytruncate_flow = format!("copytruncate-between-retries-{}", "x".repeat(2048));
    let limited = libc::rlimit {
        rlim_cur: before_copytruncate.len() as libc::rlim_t + 32,
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limited) }, 0);
    audit
        .transitioned(
            &copytruncate_flow,
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .expect_err("the initial partial write fails");
    let rotation = rotation_lock(&fixture.audit_path());
    std::fs::write(
        fixture.dir.join("copytruncate-archive.log"),
        &before_copytruncate,
    )
    .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(fixture.audit_path())
        .unwrap()
        .set_len(0)
        .unwrap();
    drop(rotation);
    wait_until(std::time::Duration::from_secs(10), || {
        std::fs::metadata(fixture.audit_path())
            .map(|metadata| metadata.len() == before_copytruncate.len() as u64 + 32)
            .unwrap_or(false)
    })
    .await;
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &original) }, 0);
    wait_until(std::time::Duration::from_secs(10), || {
        std::fs::read_to_string(fixture.audit_path())
            .map(|content| content.ends_with('\n'))
            .unwrap_or(false)
    })
    .await;
    let content = std::fs::read_to_string(fixture.audit_path()).unwrap();
    assert!(!content.as_bytes().contains(&0));
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["flow"],
        copytruncate_flow
    );

    // A coordinated rotator can replace the destination once the failed
    // attempt releases the lock. Its fresh file then receives a partial retry.
    let limited = libc::rlimit {
        rlim_cur: 32,
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limited) }, 0);
    audit
        .transitioned(
            "empty-replacement-after-partial",
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .expect_err("the full-size destination refuses the write");
    let rotation = rotation_lock(&fixture.audit_path());
    std::fs::rename(
        fixture.audit_path(),
        fixture.dir.join("rotated-partial.log"),
    )
    .unwrap();
    let replacement = fixture.dir.join("empty-replacement.log");
    std::fs::write(&replacement, []).unwrap();
    std::fs::rename(replacement, fixture.audit_path()).unwrap();
    drop(rotation);
    wait_until(std::time::Duration::from_secs(10), || {
        std::fs::metadata(fixture.audit_path())
            .map(|metadata| metadata.len() == 32)
            .unwrap_or(false)
    })
    .await;
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &original) }, 0);
    wait_until(std::time::Duration::from_secs(10), || {
        std::fs::read_to_string(fixture.audit_path())
            .map(|content| content.ends_with('\n'))
            .unwrap_or(false)
    })
    .await;
    let records = fixture.records();
    assert_eq!(
        records.len(),
        1,
        "the fresh replacement has one JSON record"
    );
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["flow"],
        "empty-replacement-after-partial"
    );

    // A non-empty replacement cannot share the old boundary. Recovery keeps
    // its complete prefix and appends the pending line as a new valid record.
    let before_nonempty_replacement = std::fs::read_to_string(fixture.audit_path()).unwrap();
    let limited = libc::rlimit {
        rlim_cur: before_nonempty_replacement.len() as libc::rlim_t + 32,
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limited) }, 0);
    audit
        .transitioned(
            "nonempty-replacement-preserves-complete-prefix",
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .expect_err("the third partial write fails");
    let rotation = rotation_lock(&fixture.audit_path());
    std::fs::rename(
        fixture.audit_path(),
        fixture.dir.join("rotated-before-nonempty.log"),
    )
    .unwrap();
    let replacement = fixture.dir.join("nonempty-replacement.log");
    std::fs::write(&replacement, &before_nonempty_replacement).unwrap();
    std::fs::rename(replacement, fixture.audit_path()).unwrap();
    drop(rotation);
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &original) }, 0);
    wait_until(std::time::Duration::from_secs(10), || {
        std::fs::read_to_string(fixture.audit_path())
            .map(|content| content.lines().count() == 2 && content.ends_with('\n'))
            .unwrap_or(false)
    })
    .await;
    let content = std::fs::read_to_string(fixture.audit_path()).unwrap();
    assert!(
        content.starts_with(&before_nonempty_replacement),
        "recovery preserves every complete record in the replacement"
    );
    let records = fixture.records();
    assert_eq!(records.len(), 2, "the replacement and retry both ingest");
    assert_eq!(
        records[1].2["events"][siros_set::uris::FLOW_TRANSITIONED]["flow"],
        "nonempty-replacement-preserves-complete-prefix"
    );

    // A failed capture retains the unsigned event. Once capture can create
    // the file, a partial first write still recovers from length zero.
    let rotation = rotation_lock(&fixture.audit_path());
    std::fs::rename(
        fixture.audit_path(),
        fixture.dir.join("before-capture-failure.log"),
    )
    .unwrap();
    std::fs::create_dir(fixture.audit_path()).unwrap();
    drop(rotation);
    audit
        .transitioned(
            "capture-failure-then-partial",
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .expect_err("the directory prevents boundary capture");
    let limited = libc::rlimit {
        rlim_cur: 32,
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limited) }, 0);
    let rotation = rotation_lock(&fixture.audit_path());
    std::fs::remove_dir(fixture.audit_path()).unwrap();
    drop(rotation);
    wait_until(std::time::Duration::from_secs(10), || {
        std::fs::metadata(fixture.audit_path())
            .map(|metadata| metadata.len() == 32)
            .unwrap_or(false)
    })
    .await;
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &original) }, 0);
    wait_until(std::time::Duration::from_secs(10), || {
        std::fs::read_to_string(fixture.audit_path())
            .map(|content| content.ends_with('\n'))
            .unwrap_or(false)
    })
    .await;
    let records = fixture.records();
    assert_eq!(
        records.len(),
        1,
        "the retained unsigned event delivers once"
    );
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["flow"],
        "capture-failure-then-partial"
    );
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
async fn an_unusable_rotation_sidecar_refuses_startup() {
    let fixture = Fixture::new(200);
    std::fs::create_dir(format!("{}.lock", fixture.audit_path().display())).unwrap();
    let destination = format!("file://{}", fixture.audit_path().display());
    let config = fixture.config(Some((&destination, false)));
    let error = match app::build(&config).await {
        Ok(_) => panic!("an unusable rotation sidecar must refuse startup"),
        Err(error) => error,
    };
    assert!(error.message.contains("audit destination"), "{error}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_destination_that_cannot_flush_refuses_startup() {
    let fixture = Fixture::new(200);
    let config = fixture.config(Some(("file:///dev/null", false)));
    let error = match app::build(&config).await {
        Ok(_) => panic!("/dev/null's sync failure must refuse startup"),
        Err(error) => error,
    };
    assert!(error.message.contains("audit destination"), "{error}");
}

#[tokio::test]
async fn an_incomplete_audit_file_tail_refuses_startup() {
    let fixture = Fixture::new(200);
    std::fs::write(fixture.audit_path(), "{\"time\":\"truncated").unwrap();
    let destination = format!("file://{}", fixture.audit_path().display());
    let config = fixture.config(Some((&destination, false)));
    let error = match app::build(&config).await {
        Ok(_) => panic!("a crash-truncated audit tail must refuse startup"),
        Err(error) => error,
    };
    assert!(error.message.contains("incomplete final record"), "{error}");
}

#[tokio::test]
async fn unsafe_issuer_strings_refuse_startup() {
    let fixture = Fixture::new(200);
    for issuer in ["bad\"issuer", "bad\\issuer", "bad\nissuer"] {
        let error = siros_flow_service::audit::Audit::from_config(
            &Some(siros_flow_service::audit::AuditCfg {
                destination: Some("stderr".to_owned()),
                fail_closed: true,
                issuer: Some(issuer.to_owned()),
                kid: Some("audit-test".to_owned()),
            }),
            std::sync::Arc::new(FlakySigner::new(&fixture.verifier_key)),
            "https://flow.example.org",
        )
        .await
        .err()
        .expect("an issuer that breaks outer JSONL is refused");
        assert!(error.message.contains("audit issuer"), "{error}");
    }

    let error = siros_flow_service::audit::Audit::from_config(
        &Some(siros_flow_service::audit::AuditCfg {
            destination: Some("stderr".to_owned()),
            fail_closed: true,
            issuer: None,
            kid: Some("audit-test".to_owned()),
        }),
        std::sync::Arc::new(FlakySigner::new(&fixture.verifier_key)),
        "https://flow.example.org\ninvalid",
    )
    .await
    .err()
    .expect("the default issuer is validated too");
    assert!(error.message.contains("audit issuer"), "{error}");
}

#[tokio::test]
async fn an_absent_audit_section_builds_no_emitter() {
    let fixture = Fixture::new(200);
    let config = fixture.config(None);
    let app = app::build(&config).await.unwrap();
    assert!(app.state.audit.is_none());
}

#[tokio::test]
async fn audit_free_completion_uses_one_store_update() {
    use siros_flow_service::store::FlowStore as _;

    let fixture = Fixture::new(200);
    let config = fixture.config(None);
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-complete"].clone();
    drop(app.router);
    let state = std::sync::Arc::try_unwrap(app.state)
        .unwrap_or_else(|_| panic!("the state is uniquely owned"));
    let store = std::sync::Arc::new(RecordingStore::default());
    let state = std::sync::Arc::new(siros_flow_service::state::FlowServiceState {
        store: store.clone(),
        ..state
    });
    assert!(state.audit.is_none());

    let error = driver::start_flow(&state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("the v1 start response requires a presentation step");
    assert!(error.message.contains("no presentation step"), "{error}");

    // Without an audit gate, §8.6 completion remains the original single
    // CAS: no durable finalizing marker and no confirmation update.
    assert_eq!(store.updates(), 1);
    let instance_id = store.last_id().await;
    let record = store
        .get(&instance_id)
        .await
        .unwrap()
        .expect("the completed record remains inspectable");
    assert_eq!(
        record.instance.state,
        siros_flow_core::engine::FlowState::Completed
    );
    assert!(!record.instance.finalizing);
}

#[tokio::test]
async fn a_transient_signing_failure_retries_the_unsigned_record() {
    let fixture = Fixture::new(200);
    let destination = format!("file://{}", fixture.audit_path().display());
    let audit = siros_flow_service::audit::Audit::from_config(
        &Some(siros_flow_service::audit::AuditCfg {
            destination: Some(destination),
            fail_closed: true,
            issuer: Some("https://flow.example.org".to_owned()),
            kid: Some("audit-test".to_owned()),
        }),
        std::sync::Arc::new(FlakySigner::new(&fixture.verifier_key)),
        "https://flow.example.org",
    )
    .await
    .unwrap()
    .unwrap();

    // The first signing failure is reported, but the unsigned record is
    // retained and signed on the worker's retry.
    audit
        .transitioned(
            "retry-signing",
            siros_flow_core::engine::FlowState::Created,
            siros_flow_core::engine::FlowState::Running,
            "started",
        )
        .await
        .expect_err("the initial signing failure is acknowledged");
    wait_until(std::time::Duration::from_secs(2), || {
        std::fs::read_to_string(fixture.audit_path())
            .map(|content| !content.is_empty())
            .unwrap_or(false)
    })
    .await;
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["flow"],
        "retry-signing"
    );
}

#[tokio::test]
async fn caller_cancellation_does_not_drop_a_queued_event() {
    let fixture = Fixture::new(200);
    let destination = format!("file://{}", fixture.audit_path().display());
    let signer = GatedSigner::new(&fixture.verifier_key);
    let started = signer.started.clone();
    let release = signer.release.clone();
    let audit = siros_flow_service::audit::Audit::from_config(
        &Some(siros_flow_service::audit::AuditCfg {
            destination: Some(destination),
            fail_closed: false,
            issuer: Some("https://flow.example.org".to_owned()),
            kid: Some("audit-test".to_owned()),
        }),
        std::sync::Arc::new(signer),
        "https://flow.example.org",
    )
    .await
    .unwrap()
    .unwrap();

    let task = tokio::spawn(async move {
        audit
            .transitioned(
                "cancelled-flow",
                siros_flow_core::engine::FlowState::Created,
                siros_flow_core::engine::FlowState::Running,
                "started",
            )
            .await
    });
    // Cancel only after the worker is blocked in the gated signer.
    wait_until(std::time::Duration::from_secs(1), || {
        started.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    task.abort();
    let _ = task.await;
    release.store(true, std::sync::atomic::Ordering::SeqCst);

    // Await the actual record with a bounded deadline, not a fixed sleep.
    wait_until(std::time::Duration::from_secs(2), || {
        std::fs::read_to_string(fixture.audit_path())
            .map(|content| !content.is_empty())
            .unwrap_or(false)
    })
    .await;
    let records = fixture.records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].2["events"][siros_set::uris::FLOW_TRANSITIONED]["flow"],
        "cancelled-flow"
    );
}

async fn assert_failed_final_audit_cannot_complete(fail_closed: bool) {
    use siros_flow_service::store::FlowStore as _;

    let fixture = Fixture::new(200);
    let mut signer = FlakySigner::new(&fixture.verifier_key);
    // started succeeds; flow_completed fails deterministically.
    signer.fail_on = Some(2);
    let destination = format!("file://{}", fixture.audit_path().display());
    let audit = siros_flow_service::audit::Audit::from_config(
        &Some(siros_flow_service::audit::AuditCfg {
            destination: Some(destination),
            fail_closed,
            issuer: Some("https://flow.example.org".to_owned()),
            kid: Some("audit-test".to_owned()),
        }),
        std::sync::Arc::new(signer),
        "https://flow.example.org",
    )
    .await
    .unwrap()
    .unwrap();
    let config = fixture.config(None);
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-complete"].clone();
    drop(app.router);
    let state = std::sync::Arc::try_unwrap(app.state)
        .unwrap_or_else(|_| panic!("the state is uniquely owned"));
    let store = std::sync::Arc::new(RecordingStore::default());
    let state = std::sync::Arc::new(siros_flow_service::state::FlowServiceState {
        store: store.clone(),
        audit: Some(audit),
        ..state
    });

    driver::start_flow(&state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("the final audit failure is not a successful completion");
    let instance_id = store.last_id().await;
    let record = store
        .get(&instance_id)
        .await
        .unwrap()
        .expect("the flow record remains inspectable");
    assert_eq!(
        record.instance.state,
        siros_flow_core::engine::FlowState::Failed,
        "the required final audit gates completion"
    );
    assert!(record.sealed_context.is_empty());
}

#[tokio::test]
async fn a_failed_final_audit_cannot_leave_a_completed_flow() {
    // §10.2's completion guarantee does not inherit the ordinary
    // transition policy: both fail-closed and fail-open require delivery.
    for fail_closed in [true, false] {
        assert_failed_final_audit_cannot_complete(fail_closed).await;
    }
}

#[tokio::test]
async fn finalization_continues_after_the_driver_is_cancelled() {
    use siros_flow_service::store::FlowStore as _;

    let fixture = Fixture::new(200);
    let mut signer = GatedSigner::new(&fixture.verifier_key);
    signer.block_on = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(2));
    signer.fail_on_release = true;
    let started = signer.started.clone();
    let release = signer.release.clone();
    let destination = format!("file://{}", fixture.audit_path().display());
    let audit = siros_flow_service::audit::Audit::from_config(
        &Some(siros_flow_service::audit::AuditCfg {
            destination: Some(destination),
            fail_closed: true,
            issuer: Some("https://flow.example.org".to_owned()),
            kid: Some("audit-test".to_owned()),
        }),
        std::sync::Arc::new(signer),
        "https://flow.example.org",
    )
    .await
    .unwrap()
    .unwrap();

    let config = fixture.config(None);
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-complete"].clone();
    drop(app.router);
    let state = std::sync::Arc::try_unwrap(app.state)
        .unwrap_or_else(|_| panic!("the state is uniquely owned"));
    let store = std::sync::Arc::new(RecordingStore::default());
    let state = std::sync::Arc::new(siros_flow_service::state::FlowServiceState {
        store: store.clone(),
        audit: Some(audit),
        ..state
    });

    let task = tokio::spawn(async move {
        driver::start_flow(&state, &definition, serde_json::json!({}), 600).await
    });
    wait_until(std::time::Duration::from_secs(1), || {
        started.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    task.abort();
    let _ = task.await;
    release.store(true, std::sync::atomic::Ordering::SeqCst);

    let instance_id = store.last_id().await;
    let record = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if let Some(record) = store.get(&instance_id).await.unwrap() {
                if record.instance.state == siros_flow_core::engine::FlowState::Failed {
                    break record;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the service-owned finalizer completes");
    assert!(record.sealed_context.is_empty());
}

#[tokio::test]
async fn an_audit_failure_after_the_arm_marks_the_flow_failed() {
    use siros_flow_service::store::FlowStore as _;

    let fixture = Fixture::new(200);
    let mut signer = FlakySigner::new(&fixture.verifier_key);
    // started and fetch_completed succeed; step_armed fails exactly.
    signer.fail_on = Some(3);
    let destination = format!("file://{}", fixture.audit_path().display());
    let audit = siros_flow_service::audit::Audit::from_config(
        &Some(siros_flow_service::audit::AuditCfg {
            destination: Some(destination),
            fail_closed: true,
            issuer: Some("https://flow.example.org".to_owned()),
            kid: Some("audit-test".to_owned()),
        }),
        std::sync::Arc::new(signer),
        "https://flow.example.org",
    )
    .await
    .unwrap()
    .unwrap();
    let config = fixture.config(None);
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-fetch"].clone();
    drop(app.router);
    let state = std::sync::Arc::try_unwrap(app.state)
        .unwrap_or_else(|_| panic!("the state is uniquely owned"));
    let store = std::sync::Arc::new(RecordingStore::default());
    let state = std::sync::Arc::new(siros_flow_service::state::FlowServiceState {
        store: store.clone(),
        audit: Some(audit),
        ..state
    });

    driver::start_flow(&state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("the arm's audit delivery fails");
    let instance_id = store.last_id().await;
    let record = store
        .get(&instance_id)
        .await
        .unwrap()
        .expect("the flow record remains inspectable");
    assert!(
        store.saw_armed(),
        "the presentation arm was persisted before its audit failed"
    );
    assert_eq!(
        record.instance.state,
        siros_flow_core::engine::FlowState::Failed,
        "the audit failure does not strand the flow"
    );
}

#[tokio::test]
async fn a_failed_final_update_never_reports_completed() {
    use siros_flow_service::store::FlowStore as _;

    let fixture = Fixture::new(200);
    let destination = format!("file://{}", fixture.audit_path().display());
    let config = fixture.config(Some((&destination, true)));
    let app = app::build(&config).await.unwrap();
    let definition = app.state.definitions["audit-complete"].clone();
    drop(app.router);
    let state = std::sync::Arc::try_unwrap(app.state)
        .unwrap_or_else(|_| panic!("the state is uniquely owned"));
    let store = std::sync::Arc::new(RecordingStore {
        fail_completed_only: true,
        ..Default::default()
    });
    let state = std::sync::Arc::new(siros_flow_service::state::FlowServiceState {
        store: store.clone(),
        ..state
    });

    driver::start_flow(&state, &definition, serde_json::json!({}), 600)
        .await
        .expect_err("the completed update fails after the audit succeeds");
    let instance_id = store.last_id().await;
    let record = store
        .get(&instance_id)
        .await
        .unwrap()
        .expect("the flow record remains inspectable");
    assert_eq!(
        record.instance.visible_state(),
        siros_flow_core::engine::FlowState::Running,
        "the completed update never became visible"
    );
    assert!(record.instance.finalizing);
    let records = fixture.records();
    assert_eq!(records.len(), 2, "started and the persisted completion");
    assert_eq!(
        records[1].2["events"][siros_set::uris::FLOW_TRANSITIONED]["to"],
        "completed"
    );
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
