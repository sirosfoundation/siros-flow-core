//! The family's key-file shapes, loaded once: a PKCS#8 EC PEM
//! (create-pki.sh's shape — any supported curve, since the DER import
//! dispatches on the key's own OID) or JWK JSON, detected by the PEM
//! header — the same two shapes the verifier signing loader, the
//! embedded issuer, the integrator client and the token plugins take.
//!
//! # The alg labelling (issue #18)
//!
//! A key loaded without `alg` used to be labelled ES256 whatever its
//! curve or type — a P-384 key then got `alg: ES256` and failed at
//! signing time (or, worse, signed wrong). The label is now DERIVED
//! from the key (P-256 → ES256, P-384 → ES384, P-521 → ES512,
//! Ed25519/Ed448 → EdDSA, RSA → RS256) and a labelling that
//! contradicts the key's curve is a load refusal. `load_signing_key_file`
//! additionally refuses algorithms the signing surfaces cannot honor:
//! both signing paths (the verifier role's `sign_es256_raw` and the
//! embedded issuer's `Signer`) are ES256 until issuer-core #78 makes
//! the trait algorithm-generic — the refusal names the algorithm and
//! the upstream dependency rather than failing mid-protocol.

use siros_flow_core::{Error, Result};

/// The algorithms the service's SIGNING surfaces support today: the
/// verifier role signs request objects through
/// `KrypteringSignerAdapter::sign_es256_raw` and the embedded issuer
/// signs through issuer-core's `Signer::sign_es256` — both ES256,
/// until <https://github.com/sirosfoundation/siros-issuer-core/issues/78>
/// makes the trait algorithm-generic. A stronger key is refused at
/// load time (naming the algorithm and the constraint), never
/// discovered mid-protocol.
const SUPPORTED_SIGNING_ALGS: &[&str] = &["ES256"];

/// A PKCS#8 EC PEM text → the JWK, the curve's own `alg` label. Any
/// curve the DER import supports is accepted (P-256/P-384/P-521;
/// Ed25519 rides its own label through the same importer) — the
/// label comes from the key, not from a P-256 assumption.
pub fn pkcs8_pem_jwk(text: &str, path: &str) -> Result<jose_rs::jwk::Jwk> {
    let blocks: Vec<pem::Pem> =
        pem::parse_many(text).map_err(|e| Error::configuration(format!("parsing {path}: {e}")))?;
    let block = blocks
        .iter()
        .find(|block| block.tag() == "PRIVATE KEY")
        .ok_or_else(|| Error::configuration(format!("{path}: no PRIVATE KEY block")))?;
    // jose-rs's own importer: one block, dispatched by label, the
    // curve's own algorithm labelling (P-384 → ES384, not ES256).
    jose_rs::jwk::pem::jwk_from_pem(&pem::encode(block))
        .map_err(|e| Error::configuration(format!("{path}: {e}")))
}

/// The algorithm a key's own material implies: EC P-256 -> ES256,
/// P-384 -> ES384, P-521 -> ES512, OKP Ed25519/Ed448 -> EdDSA --
/// mirroring the labels jose-rs importers attach. An RSA key may
/// carry any of the six supported RSA JWS names (the family is its
/// own; which member the signing surfaces honor is the gate's
/// call). A label that contradicts the curve is refused, not
/// relabelled (issue #18: the label must be the key's own).
pub fn derive_alg(jwk: &jose_rs::jwk::Jwk, path: &str) -> Result<String> {
    let derived = match (jwk.kty.as_str(), jwk.crv.as_deref()) {
        ("EC", Some("P-256")) => "ES256",
        ("EC", Some("P-384")) => "ES384",
        ("EC", Some("P-521")) => "ES512",
        ("OKP", Some("Ed25519" | "Ed448")) => "EdDSA",
        // RSA keys carry no crv; the family label rides `alg`. An
        // explicit alg outside the six supported RSA JWS names (say
        // ES256 on an RSA key) refuses -- never a silent default,
        // which would let an incompatible key through the gates
        // (the review's find).
        ("RSA", _) => {
            return match jwk.alg.as_deref() {
                Some(alg @ ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512")) => {
                    Ok(alg.to_owned())
                }
                Some(alg) => Err(Error::configuration(format!(
                    "{path}: an RSA key with alg {alg:?} carries no supported label (the RSA family is RS*/PS*)"
                ))),
                None => Ok("RS256".to_owned()),
            }
        }
        _ => {
            return Err(Error::configuration(format!(
                "{path}: a key of kty {:?} crv {:?} carries no supported algorithm label",
                jwk.kty, jwk.crv
            )))
        }
    };
    match jwk.alg.as_deref() {
        Some(alg) if alg != derived => Err(Error::configuration(format!(
            "{path}: the key's alg label {alg:?} contradicts its curve {:?} ({} implied)",
            jwk.crv, derived
        ))),
        _ => Ok(derived.to_owned()),
    }
}

/// A key FILE: the family's two shapes — PKCS#8 PEM (detected by the
/// header) or JWK JSON. The `alg` label is derived from the key's own
/// curve (issue #18), never assumed ES256; the kid defaults to the
/// RFC 7638 thumbprint when absent (a signing key without a kid is
/// awkward to reference; the thumbprint is its canonical name).
pub fn load_key_file(path: &str) -> Result<jose_rs::jwk::Jwk> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::configuration(format!("reading {path}: {e}")))?;
    let mut jwk = if text.trim_start().starts_with("-----BEGIN") {
        pkcs8_pem_jwk(&text, path)?
    } else {
        serde_json::from_str::<jose_rs::jwk::Jwk>(&text)
            .map_err(|e| Error::configuration(format!("parsing {path}: {e}")))?
    };
    let derived = derive_alg(&jwk, path)?;
    jwk.alg.get_or_insert(derived.to_owned());
    if jwk.kid.is_none() {
        let kid = jose_rs::jwk::thumbprint::thumbprint_sha256(&jwk)
            .map_err(|e| Error::configuration(format!("thumbprinting {path}: {e}")))?;
        jwk.kid = Some(kid);
    }
    Ok(jwk)
}

/// A SIGNING key FILE: `load_key_file` plus the signing-surface
/// support gate (issue #18) — a key whose algorithm the ES256-only
/// signing paths cannot honor (everything but ES256 today, until
/// issuer-core #78) refuses at load, naming both.
/// Validate a SIGNING key's algorithm WITHOUT loading a file — the
/// path `app.rs`'s embedded signing builder takes so the boot's
/// JSON parse and the ES256 gate read identically (issue #18's
/// gate; `load_signing_key_file` is the file-loading wrapper).
pub fn validate_signing_alg(jwk: &jose_rs::jwk::Jwk, source: &str) -> Result<()> {
    let Some(alg) = jwk.alg.as_deref() else {
        return Err(Error::configuration(format!(
            "{source}: a signing key needs its alg label"
        )));
    };
    if !SUPPORTED_SIGNING_ALGS.contains(&alg) {
        return Err(Error::configuration(format!(
            "{source}: a {alg} signing key is not supported (the signing surfaces are {} \
             until issuer-core #78 makes the signer algorithm-generic)",
            SUPPORTED_SIGNING_ALGS.join("/")
        )));
    }
    Ok(())
}

/// A SIGNING key FILE: `load_key_file` plus the signing-surface
/// support gate (issue #18) — a key whose algorithm the ES256-only
/// signing paths cannot honor (everything but ES256 today, until
/// issuer-core #78) refuses at load, naming both.
pub fn load_signing_key_file(path: &str) -> Result<jose_rs::jwk::Jwk> {
    let jwk = load_key_file(path)?;
    let alg = jwk.alg.as_deref().expect("load_key_file labelled it");
    if !SUPPORTED_SIGNING_ALGS.contains(&alg) {
        return Err(Error::configuration(format!(
            "{path}: a {alg} signing key is not supported (the signing surfaces are {} \
             until issuer-core #78 makes the signer algorithm-generic)",
            SUPPORTED_SIGNING_ALGS.join("/")
        )));
    }
    Ok(jwk)
}

/// A public key FILE (the same two shapes, public members only):
/// what a verifier-side config points at an asserting party's key
/// with. Verification is algorithm-generic (jose-rs derives the
/// verifier from the key), so no support gate applies here.
pub fn load_public_key_file(path: &str) -> Result<jose_rs::jwk::Jwk> {
    let jwk = load_key_file(path)?;
    if jwk.d.is_some() {
        return Err(Error::configuration(format!(
            "{path}: a public-key configuration carries private material — refused"
        )));
    }
    Ok(jwk)
}
