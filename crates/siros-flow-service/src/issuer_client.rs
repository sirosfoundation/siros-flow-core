//! The `issuance` primitive's backend (design §6.3): the flow drives
//! an OpenID4VCI issuer's **backend session API** — the integrator
//! surface a portal uses. siros-issuer-core's §6.1 API is the v1
//! client (create-session → the credential offer); the vc platform's
//! prepare-issuance is the same trait — the interop point.
//!
//! The wallet redeems the offer against the issuer's own OID4VCI
//! surface (token / credential). The flow never fronts issuance and
//! never touches a private key of the issuer's.

use serde_json::Value;
use siros_flow_core::{Error, Result};
use url::Url;

/// What one issuance step produced: the offer the wallet redeems.
#[derive(Debug, Clone)]
pub struct IssuanceOutcome {
    /// The offer URI (the OID4VCI `credential_offer_uri`).
    pub offer_uri: String,
    /// The same-device deep link
    /// (`openid-credential-offer://?credential_offer_uri=…`).
    pub deep_link: String,
    /// The session id (observability: the issuer's own record).
    pub session_id: String,
}

/// One issuer backend. The flow's `issuance` step calls
/// `create_session` with the subject derived from the flow context;
/// everything else — the offer's grant shape, tx codes, TTL policy —
/// is the issuer's, configured on the issuer, not in the flow.
#[async_trait::async_trait]
pub trait IssuerClient: Send + Sync {
    async fn create_session(
        &self,
        credential: &str,
        subject: &Value,
        ttl_seconds: i64,
    ) -> Result<IssuanceOutcome>;
    /// A readiness ping (the service's healthz reports the issuer).
    async fn reachable(&self) -> bool;
}

/// The siros-issuer-core client: POST /api/v1/issuance/sessions with
/// an RFC 7523 bearer assertion (the integrator key; the issuer's
/// client registry carries the public key — the §12.2-resolved
/// surface, the same auth the conformance portal uses).
pub struct IssuerCoreClient {
    http: reqwest::Client,
    backend: Url,
    /// The assertion's `aud`: the issuer identifier.
    audience: String,
    /// The assertion's `iss`/`sub`: this service's integrator id.
    integrator_id: String,
    /// The integrator signing key (JWK with private material — the
    /// only private key this service holds; never the issuer's).
    key: jose_rs::jwk::Jwk,
    /// False when the deployment names no issuance backend (the
    /// presentation-only shape): there is nothing to probe and
    /// nothing to drive — `reachable()` answers false WITHOUT an HTTP
    /// call (the old default backend pointed at the flow service
    /// itself, so `reachable()` GET'd this service's own /healthz,
    /// which called `reachable()` — the probe recursed into itself
    /// and every health check hung), and an issuance step refuses
    /// with a named error instead of POSTing to itself.
    configured: bool,
}

impl IssuerCoreClient {
    pub fn new(
        backend: Url,
        audience: String,
        integrator_id: String,
        key_path: &str,
    ) -> Result<Self> {
        // The integrator key signs the backend assertion with its own
        // algorithm (v0.12.0's alg-generic Signer): the same gate as
        // the other signing surfaces (issue #18).
        let key: jose_rs::jwk::Jwk = crate::keys::load_signing_key_file(key_path)?;
        Ok(Self {
            http: reqwest::Client::new(),
            backend,
            audience,
            integrator_id,
            key,
            configured: true,
        })
    }

    /// The presentation-only shape (issue #25's validation finding):
    /// no backend named, no embedded issuer — an `IssuerClient` that
    /// answers `reachable: false` fast (NEVER probes; the old default
    /// backend was this service itself, and the probe recursed) and
    /// refuses issuance by name.
    pub fn unconfigured() -> Self {
        Self {
            http: reqwest::Client::new(),
            backend: Url::parse("http://127.0.0.1:0/unconfigured").expect("a placeholder URL"),
            audience: String::new(),
            integrator_id: String::new(),
            key: jose_rs::jwk::generate_ec("P-256").expect("a placeholder key"),
            configured: false,
        }
    }

    /// The named refusal for issuance without a backend: a fail-closed
    /// configuration error, not a POST to a fictional self.
    fn require_configured(&self) -> Result<()> {
        if !self.configured {
            return Err(Error::configuration(
                "issuer.backend_url: no issuance backend is configured (and no issuer is \
                 embedded) — an issuance step refuses; name issuer.backend_url or embed \
                 [embedded.issuer], or run a presentation-only deployment",
            ));
        }
        Ok(())
    }

    /// The RFC 7523 assertion (the issuer's `verify_bearer_assertion`
    /// verifies: iss/sub = the integrator id, aud = the issuer
    /// identifier, a fresh iat/exp window).
    fn assertion(&self) -> Result<String> {
        let now = siros_issuer_service::status::now_unix();
        // The assertion signs with the key's own algorithm (v0.12.0):
        // the gate labelled it at load — ES256 for P-256, ES384 for
        // P-384 — and the header must agree or the issuer's
        // bearer-verification refuses it.
        let alg = self
            .key
            .alg
            .as_deref()
            .expect("load_signing_key_file labels the integrator key");
        let mut header = jose_rs::JoseHeader::new(alg);
        header.typ = Some("jwt".to_owned());
        header.kid = self.key.kid.clone();
        // The issuer's bearer verification reads the JWK from the
        // assertion header (the RFC 7523 key-reference shape the
        // conformance portal uses).
        header.jwk = Some(
            serde_json::to_value(self.key.to_public_jwk()).expect("the public jwk serializes"),
        );
        let payload = serde_json::json!({
            "iss": self.integrator_id,
            "sub": self.integrator_id,
            "aud": self.audience,
            "iat": now,
            "exp": now + 300,
        });
        let mut opts = jose_rs::jws::compact::SignOptions::new();
        opts = opts.with_key_reference_headers(true);
        jose_rs::jws::compact::sign_with_jwk_options(
            &self.key,
            &serde_json::to_vec(&payload).expect("the assertion serializes"),
            &header,
            &opts,
        )
        .map_err(|e| Error::configuration(format!("signing the backend assertion: {e}")))
    }
}

#[async_trait::async_trait]
impl IssuerClient for IssuerCoreClient {
    async fn create_session(
        &self,
        credential: &str,
        subject: &Value,
        ttl_seconds: i64,
    ) -> Result<IssuanceOutcome> {
        // Presentation-only: refuse by name, never POST to the
        // fictional default backend (this service itself).
        self.require_configured()?;
        let url = self
            .backend
            .join("api/v1/issuance/sessions")
            .map_err(|e| Error::configuration(format!("the backend url: {e}")))?;
        let assertion = self.assertion()?;
        let response = self
            .http
            .post(url.as_str())
            // Bounded like the plugin surfaces (§6.5): a hung backend
            // fails the step, never parks the walk's handler forever.
            .timeout(std::time::Duration::from_secs(30))
            .header("Authorization", format!("Bearer {assertion}"))
            .json(&serde_json::json!({
                "credential": credential,
                "subject": subject,
                "ttl_seconds": ttl_seconds,
            }))
            .send()
            .await
            .map_err(|e| {
                Error::new(
                    siros_flow_core::error::code::TRANSPORT,
                    format!("the issuer backend: {e}"),
                )
            })?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(Error::new(
                siros_flow_core::error::code::TRANSPORT,
                format!("the issuer backend answered {status}: {body}"),
            ));
        }
        let reply: Value = response.json().await.map_err(|e| {
            Error::new(
                siros_flow_core::error::code::TRANSPORT,
                format!("the issuer backend reply: {e}"),
            )
        })?;
        Ok(IssuanceOutcome {
            offer_uri: reply["offer_uri"]
                .as_str()
                .ok_or_else(|| {
                    Error::new(
                        siros_flow_core::error::code::TRANSPORT,
                        "the backend reply carries no offer_uri",
                    )
                })?
                .to_owned(),
            deep_link: reply["wallet_redirect"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            session_id: reply["session_id"].as_str().unwrap_or_default().to_owned(),
        })
    }

    async fn reachable(&self) -> bool {
        // Presentation-only: nothing to probe — and NEVER a probe of
        // the old default backend (this service itself; the probe
        // recursed into /healthz forever).
        if !self.configured {
            return false;
        }
        let Ok(url) = self.backend.join("healthz") else {
            return false;
        };
        // The chain: this 2s < the healthcheck probe's 3s < Docker's
        // 5s — the handler always finishes before the probe expires
        // (a 5s issuer request here could outlast both).
        self.http
            .get(url.as_str())
            .timeout(std::time::Duration::from_secs(2))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }
}
