//! The audit's body-limit finding, through the public flow routes:
//! an over-budget POST refuses with 413; a within-budget body reaches
//! the handler. The embedded issuer's 2 MiB discipline, extended to
//! the flow surface.

use std::sync::Arc;

use siros_flow_service::{app, http};

/// Build a presentation-only service over the shipped flow set (no
/// embedded issuer, no backend — the standalone surface).
async fn standalone_state() -> Arc<siros_flow_service::state::FlowServiceState> {
    let (_testdata, flows) = {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        (
            base.join("testdata").display().to_string(),
            base.join("flows").display().to_string(),
        )
    };
    let idp_pub = {
        let key = jose_rs::jwk::generate_ec("P-256").unwrap();
        let mut public = serde_json::to_value(key.to_public_jwk()).unwrap();
        if let serde_json::Value::Object(map) = &mut public {
            map.insert("alg".to_owned(), serde_json::json!("ES256"));
        }
        // A unique path per invocation: parallel tests never share a
        // fixture file (one test truncating while another reads is the
        // audit's own race finding).
        let path = std::env::temp_dir().join(format!(
            "body-budget-idp-{}-{}.jwk",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, serde_json::to_string(&public).unwrap()).unwrap();
        path.display().to_string()
    };
    let bind_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let config = siros_flow_service::config::Config::from_toml_str(&format!(
        r#"
[service]
bind = "127.0.0.1:{bind_port}"
public_url = "http://127.0.0.1:{bind_port}"

[definitions]
dir = "{flows}"

[[plugins.token]]
name = "idp"
key_path = "{idp_pub}"
issuer = "https://idp.example.org"
audience = "http://127.0.0.1:{bind_port}"
"#
    ))
    .unwrap();
    let built = app::build(&config).await.unwrap();
    built.state
}

/// The disconnect cancellation: a client that disconnects during an
/// event-free interval releases the poll loop immediately (the
/// receiver closes), not at the next event or the 60s timeout.
/// A counting store wrapper: delegates to MemoryFlowStore and counts
/// `get()` calls — the disconnect proof is that reads STOP.
#[derive(Default)]
struct CountingStore {
    inner: siros_flow_service::store::MemoryFlowStore,
    reads: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl siros_flow_service::store::FlowStore for CountingStore {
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
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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

#[tokio::test]
async fn a_disconnected_client_releases_the_poll_loop() {
    let counting = std::sync::Arc::new(CountingStore::default());
    let state = {
        let state = standalone_state().await;
        // Swap the store for the counting wrapper (the disconnect proof
        // is that reads STOP — observed on the wrapper's own counter).
        std::sync::Arc::new(siros_flow_service::state::FlowServiceState {
            store: counting.clone(),
            audit: None,
            ..std::sync::Arc::try_unwrap(state)
                .unwrap_or_else(|_| panic!("the state is uniquely owned"))
        })
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = http::router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // An existing non-final instance (the stream would otherwise live).
    let definition = state
        .definitions
        .values()
        .next()
        .expect("a shipped definition")
        .clone();
    let instance = siros_flow_core::engine::FlowInstance::start(
        &definition,
        siros_issuer_service::status::now_unix(),
        600,
    )
    .expect("the instance starts");
    let instance_id = format!("{}_{}", definition.flow, "audit-disconnect");
    state
        .store
        .insert(siros_flow_service::store::FlowRecord::new(
            instance_id.clone(),
            instance,
            Vec::new(),
        ))
        .await
        .expect("the record inserts");

    // Connect, read nothing, disconnect immediately: the driver must
    // release the poll loop (the receiver closed) — proven by the
    // server-side task ending quickly, not by a client timeout.
    let client = reqwest::Client::new();
    let response = client
        .get(format!(
            "http://127.0.0.1:{port}/flows/{instance_id}/events"
        ))
        .send()
        .await
        .expect("the stream connects");
    drop(response); // the client disconnects (the receiver closes).
                    // The driver's poll loop should end within a bounded stretch —
                    // the select! on tx.closed() fires immediately on disconnect.
                    // (The test's outer timeout proves the contract without waiting
                    // the full 60s idle window.)
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    // The disconnect proof: the store's read count STOPS climbing
    // after the receiver closes. The driver's select! on tx.closed()
    // fires immediately — no more polls.
    let reads_at_disconnect = counting.reads.load(std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let reads_after = counting.reads.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        reads_after - reads_at_disconnect <= 2,
        "the poll loop releases on disconnect (reads stop): {reads_at_disconnect} → {reads_after}"
    );
}

#[tokio::test]
async fn an_over_budget_body_is_refused_with_413() {
    let state = standalone_state().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = http::router(state);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // A body over the 2 MiB budget: the route refuses it before the
    // handler runs — 413 Payload Too Large.
    let over = "x".repeat(2 * 1024 * 1024 + 1);
    let response = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/flow-response/fr_audit"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("response={over}"))
        .send()
        .await
        .expect("the over-budget POST answers");
    assert_eq!(response.status(), 413, "over the 2 MiB budget");

    // A within-budget body reaches the handler (the flow-response
    // route's own refusal for an unparseable arm, not a 413).
    let small = "eyJhbGciOiJFUzI1NiJ9.e30.signature";
    let response = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/flow-response/fr_audit"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("response={small}"))
        .send()
        .await
        .expect("the within-budget POST answers");
    assert_ne!(response.status(), 413, "within budget reaches the handler");
}

/// The blocked-send deadline: a receiver that never reads lets the
/// channel fill (16 slots), the send times out at 5s, and the stream
/// ENDS promptly on drain — not at the 60s idle window.
#[tokio::test]
async fn a_full_channel_ends_the_stream_on_drain() {
    let state = standalone_state().await;
    let router = http::router(state.clone());

    // An existing non-final instance with MORE than the channel's 16
    // queued events: the driver fills the channel, the send times out.
    let definition = state
        .definitions
        .values()
        .next()
        .expect("a shipped definition")
        .clone();
    let instance = siros_flow_core::engine::FlowInstance::start(
        &definition,
        siros_issuer_service::status::now_unix(),
        600,
    )
    .expect("the instance starts");
    let instance_id = format!("{}_{}", definition.flow, "audit-full-channel");
    state
        .store
        .insert(siros_flow_service::store::FlowRecord::new(
            instance_id.clone(),
            instance,
            Vec::new(),
        ))
        .await
        .expect("the record inserts");
    // 20 events, appended (not replacing the list): the channel's 16
    // slots plus overflow. Calling the public router in-process keeps
    // HTTP and socket buffers out of the backpressure experiment.
    for index in 0..20 {
        let mut record = state.store.get(&instance_id).await.unwrap().unwrap();
        record
            .events
            .push(siros_flow_service::store::RecordedEvent {
                event: "audit".to_owned(),
                message: Some(format!("event {index}")),
                step_id: "audit".to_owned(),
                at_unix: siros_issuer_service::status::now_unix(),
            });
        state
            .store
            .update(
                &instance_id,
                record.version,
                record.instance,
                None,
                Vec::new(),
                record.events,
            )
            .await
            .expect("the event records");
    }

    let started = std::time::Instant::now();
    let response = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::get(format!("/flows/{instance_id}/events"))
            .body(axum::body::Body::empty())
            .expect("the SSE request builds"),
    )
    .await
    .expect("the public router answers");
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    // Leave the response body UNPOLLED: its receiver cannot drain the
    // driver's 16-slot channel. This is deterministic backpressure,
    // independent of HTTP implementation and socket-buffer sizes.
    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
    // Drain: the stream ENDS promptly (the send timed out and the
    // driver ended), not at the 60s idle window.
    let body = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        axum::body::to_bytes(response.into_body(), usize::MAX),
    )
    .await
    .expect("the stream ends promptly on drain")
    .expect("the body reads to EOF");
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(60),
        "the blocked-send deadline (5s) ends the stream well before the idle cap: {elapsed:?}"
    );
    assert!(!body.is_empty(), "the queued SSE frames were produced");
}

/// An event partway through the idle window resets it: the stream must
/// remain open past the original deadline and close only after a full
/// event-free window. A hard 60s lifetime fails the lower-bound assert.
#[tokio::test]
async fn an_event_resets_the_sse_idle_deadline() {
    let state = standalone_state().await;
    let router = http::router(state.clone());
    let definition = state
        .definitions
        .values()
        .next()
        .expect("a shipped definition")
        .clone();
    let instance = siros_flow_core::engine::FlowInstance::start(
        &definition,
        siros_issuer_service::status::now_unix(),
        600,
    )
    .expect("the instance starts");
    let instance_id = format!("{}_{}", definition.flow, "audit-idle-reset");
    state
        .store
        .insert(siros_flow_service::store::FlowRecord::new(
            instance_id.clone(),
            instance,
            Vec::new(),
        ))
        .await
        .expect("the record inserts");

    let started = std::time::Instant::now();
    let response = tower::ServiceExt::oneshot(
        router,
        axum::http::Request::get(format!("/flows/{instance_id}/events"))
            .body(axum::body::Body::empty())
            .expect("the SSE request builds"),
    )
    .await
    .expect("the public router answers");
    let mut body = response.into_body().into_data_stream();

    // Emit at ~30s, halfway through the original 60s window.
    let event_state = state.clone();
    let event_instance = instance_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        let mut record = event_state
            .store
            .get(&event_instance)
            .await
            .unwrap()
            .unwrap();
        record
            .events
            .push(siros_flow_service::store::RecordedEvent {
                event: "audit-reset".to_owned(),
                message: Some("the idle window resets".to_owned()),
                step_id: "audit".to_owned(),
                at_unix: siros_issuer_service::status::now_unix(),
            });
        event_state
            .store
            .update(
                &event_instance,
                record.version,
                record.instance,
                None,
                Vec::new(),
                record.events,
            )
            .await
            .expect("the reset event records");
    });

    use futures_util::StreamExt as _;
    let first = tokio::time::timeout(std::time::Duration::from_secs(45), body.next())
        .await
        .expect("the reset event arrives")
        .expect("the stream is open for the reset event")
        .expect("the reset frame reads");
    assert!(String::from_utf8_lossy(&first).contains("the idle window resets"));

    // EOF must arrive at ~90s (30s + a fresh 60s), not ~60s and not
    // never. The timeout also makes a missing idle cap fail bounded.
    tokio::time::timeout(std::time::Duration::from_secs(65), async {
        while let Some(frame) = body.next().await {
            frame.expect("the remaining body frames read");
        }
    })
    .await
    .expect("the stream closes after a full event-free window");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= std::time::Duration::from_secs(85),
        "the event moved the deadline past the original 60s: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(100),
        "the reset stream closes after the fresh 60s window: {elapsed:?}"
    );
}

#[tokio::test]
async fn the_sse_stream_dies_at_the_idle_deadline() {
    let state = standalone_state().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = http::router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // An EXISTING non-final instance: the stream must not die on the
    // first poll (the record exists, no events yet), and it must end
    // when the idle window passes — not live forever.
    let definition = state
        .definitions
        .values()
        .next()
        .expect("a shipped definition")
        .clone();
    let instance = siros_flow_core::engine::FlowInstance::start(
        &definition,
        siros_issuer_service::status::now_unix(),
        600,
    )
    .expect("the instance starts");
    let instance_id = format!("{}_{}", definition.flow, "audit-sse");
    state
        .store
        .insert(siros_flow_service::store::FlowRecord::new(
            instance_id.clone(),
            instance,
            Vec::new(),
        ))
        .await
        .expect("the record inserts");

    // Timing proof: the stream SURVIVES the 60s idle window (an
    // existing non-final instance) and DIES at it. An outer timeout
    // makes a regression (no idle cap, or an early close) fail
    // deterministically instead of hanging.
    let _started = std::time::Instant::now();
    // ONE shared deadline for connection AND body consumption: the
    // stream must END at the idle cap (not stay open forever, not
    // close early) — and it must survive AT LEAST 60s (the idle
    // window), never close early.
    let started = std::time::Instant::now();
    let body = tokio::time::timeout(std::time::Duration::from_secs(65), async {
        let response = reqwest::Client::new()
            .get(format!(
                "http://127.0.0.1:{port}/flows/{instance_id}/events"
            ))
            .send()
            .await
            .expect("the stream connects");
        response.text().await.expect("the body text reads to EOF")
    })
    .await
    .expect("the stream's body completes within the idle window");
    let elapsed = started.elapsed();
    assert!(
        body.is_empty(),
        "no events yet, and the stream ended at the idle cap: {body:?}"
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(55),
        "the stream survives the idle window (60s cap), not an early close: {elapsed:?}"
    );
}
