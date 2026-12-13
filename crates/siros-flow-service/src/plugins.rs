//! The plugin surface (design §6.7): the deliberate
//! Turing-completeness escape hatch — **code stays code, config
//! stays config**. A plugin is reviewed, tested code, registered by
//! name from deployment config; a flow definition referencing a
//! plugin not in the allowlist refuses the definition at LOAD (the
//! same discipline as the bind primitives, §8.3).
//!
//! Two step kinds ride plugins (§6):
//!
//! - `token` (§6.4): a JWT-shaped token → its verified claims. The
//!   token arrives as a flow input (an OIDC ID token, an RFC 7523
//!   assertion; the integrator that runs a SAML SP asserts its user
//!   the way issuer-core Mode A allows — flow-core parses no XML).
//!   The plugin performs the checks `verify_bearer_assertion` /
//!   `verify_private_key_jwt` perform in issuer-core, generalized to
//!   the deployment's own asserting party: signature, `iss`, `aud`,
//!   freshness windows.
//! - `fetch` (§6.5): an external API → a context value, bounded by
//!   the provider's config, with the provider's **input surface**
//!   declared in config — so the PII flow of a definition is
//!   checkable at load from the definition and the allowlist alone.
//!
//! Trust is never a plugin's: a token plugin verifies *keys and
//! windows*, it does not decide policy (§9); the PDP decides.

use std::collections::BTreeMap;

use siros_flow_core::context::FlowContext;
use siros_flow_core::language::ContextRef;
use siros_flow_core::{Error, Result};

// ─── The traits ────────────────────────────────────────────────────────────

/// A token-verification plugin (§6.4). Verification over the context
/// and its configured key material — no policy. The STATIC-key source
/// is pure (no I/O); the DISCOVERY source (a `jwks_uri` — the only
/// honest wiring for an IdP that mints ephemeral keys, like the
/// mini-oidc) fetches and caches the JWKS, so the trait is async.
#[async_trait::async_trait]
pub trait TokenPlugin: Send + Sync {
    /// The name the flow language references (`plugin: <name>`).
    fn name(&self) -> &str;
    /// Validate the step's parameters at LOAD (fail-closed: a
    /// definition naming malformed parameters never runs).
    fn validate_params(&self, params: &serde_json::Value) -> Result<()>;
    /// Verify the token the step's parameters name, from the flow
    /// context; the verified claims are the return value (the driver
    /// lands them in the context's derived values under the step id).
    async fn verify(
        &self,
        context: &FlowContext,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value>;
}

/// A fetch provider plugin (§6.5). Bounded by construction (the
/// implementation owns its timeout and response-size budget, wired
/// from config) and DECLARING its input surface — the context input
/// names it may be sent.
#[async_trait::async_trait]
pub trait FetchPlugin: Send + Sync {
    /// The name the flow language references (`plugin: <name>`).
    fn name(&self) -> &str;
    /// The input names this provider may receive — its configured
    /// surface (config, never definition). A fetch step declaring an
    /// input outside this surface refuses the definition at load
    /// (§6.5's PII-flow audit).
    fn input_surface(&self) -> Vec<String>;
    /// Fetch: exactly the step's declared inputs (surface-checked at
    /// load, resolved by the driver at runtime). A failed fetch is
    /// an error — fail-closed, never silently continues (§6.5).
    async fn fetch(&self, inputs: BTreeMap<String, serde_json::Value>)
        -> Result<serde_json::Value>;
}

// ─── The registries (the BindRegistry shape) ───────────────────────────────

/// The deployment's allowlisted token plugins, by name.
#[derive(Default)]
pub struct TokenRegistry {
    plugins: Vec<Box<dyn TokenPlugin>>,
}

impl TokenRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with(mut self, plugin: Box<dyn TokenPlugin>) -> Self {
        self.plugins.push(plugin);
        self
    }
    pub fn resolve(&self, name: &str) -> Result<&dyn TokenPlugin> {
        self.plugins
            .iter()
            .map(|plugin| plugin.as_ref())
            .find(|plugin| plugin.name() == name)
            .ok_or_else(|| {
                Error::new(
                    siros_flow_core::error::code::PLUGIN_UNKNOWN,
                    format!("token plugin {name:?} is not in the deployment's allowlist"),
                )
            })
    }
}

/// The deployment's allowlisted fetch providers, by name.
#[derive(Default)]
pub struct FetchRegistry {
    plugins: Vec<Box<dyn FetchPlugin>>,
}

impl FetchRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with(mut self, plugin: Box<dyn FetchPlugin>) -> Self {
        self.plugins.push(plugin);
        self
    }
    pub fn resolve(&self, name: &str) -> Result<&dyn FetchPlugin> {
        self.plugins
            .iter()
            .map(|plugin| plugin.as_ref())
            .find(|plugin| plugin.name() == name)
            .ok_or_else(|| {
                Error::new(
                    siros_flow_core::error::code::PLUGIN_UNKNOWN,
                    format!("fetch provider {name:?} is not in the deployment's allowlist"),
                )
            })
    }
}

/// The §6.7 allowlist discipline + §6.5's PII-flow audit, at LOAD:
/// every token step's plugin resolves and its parameters pass the
/// plugin's own validation; every fetch step's plugin resolves and
/// every input it declares is in that provider's configured surface.
/// The service runs this for every definition at startup — a
/// definition referencing an unregistered plugin (or routing
/// undeclared subject data to a provider) refuses the deployment.
pub fn validate_definition(
    definition: &siros_flow_core::language::FlowDefinition,
    tokens: &TokenRegistry,
    fetches: &FetchRegistry,
) -> Result<()> {
    use siros_flow_core::language::Step;
    for step in &definition.steps {
        match step {
            Step::Token(token) => {
                let plugin = tokens.resolve(&token.plugin)?;
                plugin.validate_params(&token.params)?;
            }
            Step::Fetch(fetch) => {
                let plugin = fetches.resolve(&fetch.plugin)?;
                let surface = plugin.input_surface();
                for name in fetch.inputs.keys() {
                    if !surface.contains(name) {
                        return Err(Error::language_invalid(format!(
                            "fetch {:?}: input {:?} is not in provider {:?}'s configured \
                             surface {:?} — the PII flow of a definition is checkable at \
                             load (§6.5)",
                            fetch.id, name, fetch.plugin, surface
                        )));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// ─── The reference token plugin: `id-token` ────────────────────────────────

/// The reference token plugin (§6.4): an ES256 JWT verified against
/// a configured public key, `iss`/`aud` pinned by config, `exp`/`iat`
/// freshness windows with leeway — the checks
/// `verify_bearer_assertion` performs in issuer-core (the RFC 7523
/// client-assertion discipline, service/src/auth.rs), generalized to
/// the deployment's own asserting party.
#[derive(Debug)]
pub struct IdTokenPlugin {
    name: String,
    /// The asserting party's key material: a pinned static key, or a
    /// discovered JWKS (fetched + cached, selected by `kid`).
    key_source: KeySource,
    /// The expected `iss`.
    issuer: String,
    /// The expected `aud` (a string, or an element of an array).
    audience: String,
    /// Clock-skew leeway on the freshness windows.
    leeway_seconds: i64,
}

/// How the reference plugin resolves the asserting party's key.
#[derive(Debug)]
enum KeySource {
    /// A pinned static key (config `key_path`) — a key-pinned party
    /// never rotates silently.
    Pinned(Box<jose_rs::jwk::Jwk>),
    /// OIDC discovery (config `jwks_uri`): the JWKS fetched on cache
    /// miss and held for the TTL — the only honest wiring for an IdP
    /// that mints ephemeral keys per boot (the mini-oidc).
    Discovered(Box<DiscoveredJwks>),
}

/// The discovery source's state.
#[derive(Debug)]
struct DiscoveredJwks {
    uri: url::Url,
    client: reqwest::Client,
    cache: std::sync::RwLock<Option<JwksCache>>,
}

/// The cached JWKS (fetched_at + the parsed keys).
#[derive(Debug)]
struct JwksCache {
    fetched_at_unix: i64,
    keys: Vec<jose_rs::jwk::Jwk>,
}

/// The JWKS cache TTL: a redeployed IdP's new keys are picked up
/// within five minutes.
const JWKS_TTL_SECONDS: i64 = 300;

impl IdTokenPlugin {
    /// Build from the deployment's `[[plugins.token]]` stanza: exactly
    /// one of `key_path` (pinned) or `jwks_uri` (discovery).
    pub fn from_config(cfg: &crate::config::TokenPluginCfg) -> Result<Self> {
        let key_source = match (&cfg.key_path, &cfg.jwks_uri) {
            (Some(path), None) => KeySource::Pinned(Box::new(crate::keys::load_public_key_file(path)?)),
            (None, Some(uri)) => {
                let uri: url::Url = uri.parse().map_err(|e| {
                    Error::configuration(format!("plugins.token {}: jwks_uri: {e}", cfg.name))
                })?;
                if !matches!(uri.scheme(), "http" | "https") {
                    return Err(Error::configuration(format!(
                        "plugins.token {}: jwks_uri must be HTTP(S)",
                        cfg.name
                    )));
                }
                KeySource::Discovered(Box::new(DiscoveredJwks {
                    uri,
                    // §10.4: redirects REFUSED outright. No
                    // approved-destination allowlist exists in this
                    // deployment's config, so any redirect is an
                    // unapproved hop — and a 307/308 would forward the
                    // request's body (subject inputs) to the redirect
                    // target, so capping hops does not stop subject
                    // data leaving for an internal destination. The
                    // only honest shape today: never redirect.
                    client: reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .build()
                        .map_err(|e| Error::configuration(format!("plugins.token {}: {e}", cfg.name)))?,
                    cache: std::sync::RwLock::new(None),
                }))
            }
            _ => {
                return Err(Error::configuration(format!(
                    "plugins.token {}: exactly one of key_path (pinned) or jwks_uri (discovery) is required",
                    cfg.name
                )))
            }
        };
        Ok(Self {
            name: cfg.name.clone(),
            key_source,
            issuer: cfg.issuer.clone(),
            audience: cfg.audience.clone(),
            leeway_seconds: cfg.leeway_seconds,
        })
    }

    /// Resolve the verification key for the presented `kid`.
    async fn resolve_key(&self, kid: Option<&str>) -> Result<jose_rs::jwk::Jwk> {
        match &self.key_source {
            KeySource::Pinned(key) => Ok((**key).clone()),
            KeySource::Discovered(discovered) => {
                let (uri, client, cache) = (&discovered.uri, &discovered.client, &discovered.cache);
                // Fresh cache: select by kid (or the single key when
                // the assertion carries none).
                {
                    let guard = cache
                        .read()
                        .map_err(|_| Error::configuration("the jwks cache lock"))?;
                    if let Some(cached) = guard.as_ref() {
                        if crate::status::now_unix() - cached.fetched_at_unix < JWKS_TTL_SECONDS {
                            return select_jwks_key(&cached.keys, kid);
                        }
                    }
                }
                // Miss or stale: fetch, parse, cache, select.
                let response = client
                    .get(uri.clone())
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| {
                        Error::new(siros_flow_core::error::code::TRANSPORT, e.to_string())
                    })?;
                let status = response.status();
                if !status.is_success() {
                    return Err(Error::new(
                        siros_flow_core::error::code::TRANSPORT,
                        format!("the IdP's JWKS endpoint answered {status}"),
                    ));
                }
                // The response-size budget: refused before allocation
                // on the header, capped while streaming (§10.4 — a
                // hostile IdP endpoint cannot buffer unbounded memory).
                let body = read_body_bounded(response, 65_536, "the IdP's JWKS").await?;
                let jwks: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
                    Error::new(
                        siros_flow_core::error::code::TRANSPORT,
                        format!("the IdP's JWKS is not JSON: {e}"),
                    )
                })?;
                let keys: Vec<jose_rs::jwk::Jwk> = jwks["keys"]
                    .as_array()
                    .ok_or_else(|| {
                        Error::new(
                            siros_flow_core::error::code::TRANSPORT,
                            "the IdP's JWKS carries no keys",
                        )
                    })?
                    .iter()
                    .filter_map(|k: &serde_json::Value| {
                        serde_json::from_value::<jose_rs::jwk::Jwk>(k.clone()).ok()
                    })
                    .filter(|k: &jose_rs::jwk::Jwk| k.d.is_none())
                    .collect();
                let fetched = JwksCache {
                    fetched_at_unix: crate::status::now_unix(),
                    keys: keys.clone(),
                };
                if let Ok(mut guard) = cache.write() {
                    *guard = Some(fetched);
                }
                select_jwks_key(&keys, kid)
            }
        }
    }
}

/// Pick the JWKS key: by the assertion's `kid`, else the single
/// candidate (a multi-key set without a kid is ambiguous — refuse,
/// never guess a verifier).
fn select_jwks_key(keys: &[jose_rs::jwk::Jwk], kid: Option<&str>) -> Result<jose_rs::jwk::Jwk> {
    match kid {
        Some(kid) => keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid))
            .cloned()
            .ok_or_else(|| {
                Error::new(
                    siros_flow_core::error::code::INVALID_INPUT,
                    format!("the IdP's JWKS carries no key for kid {kid:?}"),
                )
            }),
        None if keys.len() == 1 => Ok(keys[0].clone()),
        None => Err(Error::new(
            siros_flow_core::error::code::INVALID_INPUT,
            "the assertion carries no kid and the IdP's JWKS is not unambiguous",
        )),
    }
}

#[async_trait::async_trait]
impl TokenPlugin for IdTokenPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_params(&self, params: &serde_json::Value) -> Result<()> {
        // The step's parameters name the flow input carrying the
        // token — `{token: {input: <name>, path: []}}` (the token
        // arrives as a flow input, §6.4).
        let reference = token_reference(params)?;
        if reference.path.is_empty() {
            Ok(())
        } else {
            Err(Error::language_invalid(
                "the token input reference takes no path — the input is the compact JWT",
            ))
        }
    }

    async fn verify(
        &self,
        context: &FlowContext,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let reference = token_reference(params)?;
        let token = context.resolve(&reference)?;
        let Some(token) = token.as_str() else {
            return Err(Error::new(
                siros_flow_core::error::code::INVALID_INPUT,
                "the token input is not a string (a compact JWT)",
            ));
        };
        // The compact-JWT shape (issuer-core auth.rs's discipline):
        // exactly three segments.
        let mut parts = token.split('.');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(_), Some(_), Some(_)) if parts.next().is_none() => {}
            _ => {
                return Err(Error::new(
                    siros_flow_core::error::code::INVALID_INPUT,
                    "the token is not a compact JWT",
                ))
            }
        }
        // Signature: ES256 against the resolved key (the key's own
        // alg carries the algorithm-allowlist discipline; a discovered
        // key is selected by the assertion's kid header).
        let header = jose_rs::jws::decode_header(token)
            .map_err(|e| Error::new(siros_flow_core::error::code::INVALID_INPUT, e.to_string()))?;
        let key = self.resolve_key(header.kid.as_deref()).await?;
        let payload = jose_rs::jws::compact::verify_with_jwk(&key, token)
            .map_err(|e| Error::new(siros_flow_core::error::code::INVALID_INPUT, e.to_string()))?;
        let claims: serde_json::Value = serde_json::from_slice(&payload).map_err(|e| {
            Error::new(
                siros_flow_core::error::code::INVALID_INPUT,
                format!("the token payload: {e}"),
            )
        })?;
        // `iss` pinned by config.
        if claims["iss"].as_str() != Some(self.issuer.as_str()) {
            return Err(Error::new(
                siros_flow_core::error::code::INVALID_INPUT,
                "the token's iss is not the configured issuer",
            ));
        }
        // `aud`: the configured audience, string or array element.
        let aud_ok = match &claims["aud"] {
            serde_json::Value::String(aud) => aud == &self.audience,
            serde_json::Value::Array(auds) => auds
                .iter()
                .any(|aud| aud.as_str() == Some(self.audience.as_str())),
            _ => false,
        };
        if !aud_ok {
            return Err(Error::new(
                siros_flow_core::error::code::INVALID_INPUT,
                "the token's aud is not the configured audience",
            ));
        }
        // Freshness windows with leeway (the issuer-core discipline).
        let now = crate::status::now_unix();
        let exp = claims["exp"].as_i64().ok_or_else(|| {
            Error::new(
                siros_flow_core::error::code::INVALID_INPUT,
                "the token has no exp",
            )
        })?;
        if now >= exp + self.leeway_seconds {
            return Err(Error::new(
                siros_flow_core::error::code::INVALID_INPUT,
                "the token is expired",
            ));
        }
        if let Some(iat) = claims["iat"].as_i64() {
            if iat > now + self.leeway_seconds {
                return Err(Error::new(
                    siros_flow_core::error::code::INVALID_INPUT,
                    "the token is issued in the future",
                ));
            }
        }
        if let Some(nbf) = claims["nbf"].as_i64() {
            if now + self.leeway_seconds < nbf {
                return Err(Error::new(
                    siros_flow_core::error::code::INVALID_INPUT,
                    "the token is not yet valid",
                ));
            }
        }
        Ok(claims)
    }
}

/// The `{token: {input: …}}` reference every step names — parsed at
/// both load and run (fail-closed on malformed shapes).
fn token_reference(params: &serde_json::Value) -> Result<ContextRef> {
    let reference = params.get("token").ok_or_else(|| {
        Error::language_invalid("the token step needs a token reference ({token: {input: …}})")
    })?;
    let reference: ContextRef = serde_json::from_value(reference.clone())
        .map_err(|e| Error::language_invalid(format!("the token reference: {e}")))?;
    if reference.input.is_none() {
        return Err(Error::language_invalid(
            "the token reference names a flow input (the token arrives as an input, §6.4)",
        ));
    }
    Ok(reference)
}

// ─── Bounded remote reads (§10.4: the ts11 discipline) ──────────────────────

/// Read a remote response body **bounded**: the length header is
/// refused before any allocation when it already exceeds the budget,
/// and the stream is capped while it arrives — a hostile or hung
/// provider can never buffer unbounded memory into the process first.
/// (The design doc's own rule: "streaming budgets *before*
/// allocation", verifier-core's ts11 discipline.)
async fn read_body_bounded(
    response: reqwest::Response,
    max_bytes: usize,
    who: &str,
) -> Result<Vec<u8>> {
    if let Some(length) = response.content_length() {
        if length > max_bytes as u64 {
            return Err(Error::new(
                siros_flow_core::error::code::TRANSPORT,
                format!("{who} announces {length} bytes over the configured budget"),
            ));
        }
    }
    let mut response = response;
    let mut body: Vec<u8> = Vec::new();
    loop {
        let chunk = response.chunk().await.map_err(|e| {
            Error::new(
                siros_flow_core::error::code::TRANSPORT,
                format!("{who}: {e}"),
            )
        })?;
        let Some(chunk) = chunk else { break };
        if body.len() + chunk.len() > max_bytes {
            return Err(Error::new(
                siros_flow_core::error::code::TRANSPORT,
                format!("{who} streams over the configured budget"),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

// ─── The reference fetch provider: `http-json` ─────────────────────────────

/// The reference fetch provider (§6.5): POSTs the step's declared
/// inputs as a JSON object to the configured URL, bounded by the
/// configured timeout and response-size budget; the JSON response
/// becomes the step's derived value.
pub struct HttpJsonPlugin {
    name: String,
    url: url::Url,
    timeout: std::time::Duration,
    max_response_bytes: usize,
    surface: Vec<String>,
    client: reqwest::Client,
}

impl HttpJsonPlugin {
    /// Build from the deployment's `[[plugins.fetch]]` stanza.
    pub fn from_config(cfg: &crate::config::FetchPluginCfg) -> Result<Self> {
        let url: url::Url = cfg
            .url
            .parse()
            .map_err(|e| Error::configuration(format!("plugins.fetch {}: url: {e}", cfg.name)))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Error::configuration(format!(
                "plugins.fetch {}: url must be HTTP(S)",
                cfg.name
            )));
        }
        let client = reqwest::Client::builder()
            // §10.4: redirects REFUSED outright — no approved-
            // destination allowlist exists, and a 307/308 would
            // forward the POSTed subject inputs to the redirect
            // target. The only honest shape today: never redirect.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::configuration(format!("plugins.fetch {}: {e}", cfg.name)))?;
        Ok(Self {
            name: cfg.name.clone(),
            url,
            timeout: std::time::Duration::from_millis(cfg.timeout_ms),
            max_response_bytes: cfg.max_response_bytes,
            surface: cfg.inputs.clone(),
            client,
        })
    }
}

#[async_trait::async_trait]
impl FetchPlugin for HttpJsonPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn input_surface(&self) -> Vec<String> {
        self.surface.clone()
    }

    async fn fetch(
        &self,
        inputs: BTreeMap<String, serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let response = self
            .client
            .post(self.url.clone())
            .timeout(self.timeout)
            .json(&inputs)
            .send()
            .await
            .map_err(|e| Error::new(siros_flow_core::error::code::TRANSPORT, e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::new(
                siros_flow_core::error::code::TRANSPORT,
                format!("the provider answered {status}"),
            ));
        }
        // The response-size budget: refused before allocation on the
        // header, capped while streaming (§10.4 — the budget bounds the
        // buffer, never the other way around).
        let body =
            read_body_bounded(response, self.max_response_bytes, "the provider's response").await?;
        serde_json::from_slice(&body).map_err(|e| {
            Error::new(
                siros_flow_core::error::code::TRANSPORT,
                format!("the provider's response is not JSON: {e}"),
            )
        })
    }
}
