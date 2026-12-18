//! The flow service state: the loaded definitions (the general
//! service — every definition in the configured set is exposed, not
//! just one flow), the store, the vault, the signer, the PDP, and the
//! issuer client the `issuance` primitive drives.

use std::collections::BTreeMap;
use std::sync::Arc;

use siros_flow_core::language::FlowDefinition;
use siros_flow_core::{Error, Result};

use crate::issuer_client::IssuerClient;
use crate::store::FlowStore;

/// The service state every handler shares.
pub struct FlowServiceState {
    /// The loaded, validated definitions by flow name (startup
    /// refuses an invalid definition — fail-closed, the circuit-
    /// catalog load discipline). The service is general: ANY loaded
    /// flow is startable.
    pub definitions: BTreeMap<String, FlowDefinition>,
    /// The definition directory the definitions were loaded from (for
    /// the readiness report).
    pub definitions_dir: String,
    pub store: Arc<dyn FlowStore>,
    /// The vault sealing subject-shaped context (the issuer-core
    /// vault shape, reused).
    pub vault: siros_issuer_service::vault::Vault,
    /// The signer for OID4VP request objects (the verifier role).
    pub signer: Arc<dyn siros_issuer_core::signer::Signer>,
    /// The certificate chain (DER, leaf first) the request object's
    /// x5c carries.
    pub cert_chain_der: Vec<Vec<u8>>,
    /// The PDP deciding presentation trust (fail-closed by the
    /// trait's default).
    pub pdp: Arc<dyn siros_issuer_service::pdp::TrustPdp>,
    /// The issuer backend the `issuance` primitive drives.
    pub issuer: Arc<dyn IssuerClient>,
    /// The externally visible base URL (response_uri derivation).
    pub public_url: url::Url,
    pub presentation_ttl_seconds: i64,
    /// Flow instance lifetime from start to final (config
    /// `instance_ttl_seconds`): the sweep expires instances past it.
    pub instance_ttl_seconds: i64,
    /// The carrier a step rides when its definition names none
    /// (§7; config `service.default_carrier`, default `deeplink`).
    pub default_carrier: siros_flow_core::language::Carrier,
    pub retention_after_final_seconds: i64,
    /// The bind registry the driver resolves `primitive:` names
    /// against: the standard set (same-key + the reference plugins);
    /// a deployment adds its own on the same trait.
    pub bind_registry: siros_flow_core::bind::BindRegistry,
    /// The deployment's token-plugin allowlist (§6.7): the names
    /// `token` steps may reference; anything else is a load refusal.
    pub token_registry: crate::plugins::TokenRegistry,
    /// The deployment's fetch-provider allowlist (§6.7): the names
    /// `fetch` steps may reference, each declaring its input
    /// surface (§6.5).
    pub fetch_registry: crate::plugins::FetchRegistry,
    /// The optional RFC 8417 audit emitter (one per process, shared by
    /// every driver transition; absent means no emission).
    pub audit: Option<crate::audit::Audit>,
    /// The embedded issuer's loaded catalog, when the deployment
    /// embeds one — the START-time validation surface (issue #11):
    /// a flow whose `issuance` steps name credentials the catalog
    /// does not carry refuses at its start, loudly, before any
    /// wallet interaction. Absent (external-issuer deployments) ⇒
    /// the runtime refusal is the backstop (the backend's own loud
    /// `unsupported_credential` — live-proven on gdc, issue #11).
    pub embedded_catalog: Option<std::sync::Arc<siros_verifier_core::ts11::Catalog>>,
}

impl FlowServiceState {
    /// Load every `.yaml` in the definitions directory. One invalid
    /// definition refuses startup: a deployment's flow set is
    /// reviewed, or it does not run.
    pub fn load_definitions(dir: &str) -> Result<BTreeMap<String, FlowDefinition>> {
        let mut definitions = BTreeMap::new();
        let entries = std::fs::read_dir(dir)
            .map_err(|e| Error::configuration(format!("the definitions directory {dir:?}: {e}")))?;
        for entry in entries {
            let path = entry
                .map_err(|e| Error::configuration(format!("the definitions directory: {e}")))?
                .path();
            if path
                .extension()
                .is_some_and(|extension| extension == "yaml")
            {
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| Error::configuration(format!("reading {path:?}: {e}")))?;
                let definition = FlowDefinition::from_yaml(&text)
                    .map_err(|e| Error::configuration(format!("{}: {e}", path.display())))?;
                definitions.insert(definition.flow.clone(), definition);
            }
        }
        if definitions.is_empty() {
            return Err(Error::configuration(format!(
                "the definitions directory {dir:?} carries no flow definitions"
            )));
        }
        Ok(definitions)
    }
}
