//! The standalone (presentation-only) deployment's `/healthz` (issue
//! #25's validation finding): the health route answers FAST when the
//! deployment names no issuance backend — the old fictional default
//! (`127.0.0.1:8080` — the flow service ITSELF) made `reachable()` GET
//! this service's own `/healthz`, whose handler probes the backend:
//! the probe recursed into itself and every health check hung. The
//! unconfigured issuer answers `reachable: false` without an HTTP call
//! and refuses issuance by name.

use serde_json::json;
use siros_flow_service::issuer_client::IssuerClient;
use siros_flow_service::{app, http, issuer_client::IssuerCoreClient};

fn repo_paths() -> (String, String) {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    (
        base.join("testdata").display().to_string(),
        base.join("flows").display().to_string(),
    )
}

#[tokio::test]
async fn the_unconfigured_issuer_answers_false_fast_and_refuses_by_name() {
    let unconfigured = IssuerCoreClient::unconfigured();
    // The probe NEVER issues an HTTP call in this shape — false, fast.
    assert!(
        !unconfigured.reachable().await,
        "an unconfigured issuer is not reachable"
    );
    // And an issuance drive refuses by name, never POSTs to a
    // fictional self.
    let error = unconfigured
        .create_session("urn:eudi:ehic:1", &json!({}), 60)
        .await
        .expect_err("issuance without a backend refuses");
    assert!(error.message.contains("issuer.backend_url"), "{error}");
    assert!(error.message.contains("presentation-only"), "{error}");
}

#[tokio::test]
async fn an_empty_backend_word_refuses_at_startup() {
    // An EMPTY backend_url is a naming mistake, not the
    // presentation-only shape: it refuses at startup, never silently
    // degrades into "no backend" (the failure would otherwise move to
    // the first issuance step).
    // An empty definitions dir: nothing loads, so the only refusal the
    // build can reach is the backend word's own.
    let empty_definitions =
        std::env::temp_dir().join(format!("standalone-empty-{}", std::process::id()));
    std::fs::create_dir_all(&empty_definitions).unwrap();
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
dir = "{}"

[issuer]
backend_url = ""
"#,
        empty_definitions.display()
    ))
    .unwrap();
    let error = match app::build(&config).await {
        Err(error) => error,
        Ok(_) => panic!("an empty backend word refuses at startup"),
    };
    assert!(error.message.contains("issuer.backend_url"), "{error}");
    assert!(error.message.contains("empty"), "{error}");
}

#[tokio::test]
async fn standalone_healthz_answers_fast_without_an_issuer_backend() {
    let (_testdata, flows) = repo_paths();
    // A public key fixture for the shipped token flow's plugin
    // allowlist (the load gate refuses without it).
    let idp_pub = {
        let key = jose_rs::jwk::generate_ec("P-256").unwrap();
        let mut public = serde_json::to_value(key.to_public_jwk()).unwrap();
        if let serde_json::Value::Object(map) = &mut public {
            map.insert("alg".to_owned(), json!("ES256"));
        }
        let path = std::env::temp_dir().join(format!("standalone-idp-{}.jwk", std::process::id()));
        std::fs::write(&path, serde_json::to_string(&public).unwrap()).unwrap();
        path.display().to_string()
    };

    // Reserve the serving port first (the config's bind names it), then
    // serve the built router on the SAME listener.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = siros_flow_service::config::Config::from_toml_str(&format!(
        r#"
[service]
bind = "127.0.0.1:{port}"
public_url = "http://127.0.0.1:{port}"

[definitions]
dir = "{flows}"

[[plugins.token]]
name = "idp"
key_path = "{idp_pub}"
issuer = "https://idp.example.org"
audience = "http://127.0.0.1:{port}"
"#
    ))
    .unwrap();

    let built = app::build(&config).await.unwrap();
    assert!(
        built.embedded_issuer.is_none(),
        "the presentation-only shape embeds no issuer"
    );
    let router = http::router(built.state);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // The health route answers FAST (the old shape hung forever): a
    // 3-second window is the healthcheck's own probe timeout.
    let started = std::time::Instant::now();
    let response = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/healthz"))
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await
        .expect("the standalone healthz answers");
    let body: serde_json::Value = response.json().await.unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "fast"
    );
    assert_eq!(body["status"], "ok", "{body}");
    assert_eq!(
        body["issuer_reachable"], false,
        "the unconfigured issuer reports false without a probe: {body}"
    );
    assert!(
        body["flows"]
            .as_array()
            .is_some_and(|flows| !flows.is_empty()),
        "the shipped flow set loaded: {body}"
    );
}
