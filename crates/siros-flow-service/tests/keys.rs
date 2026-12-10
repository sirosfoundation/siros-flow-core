//! The key-file alg labelling (issue #18): a key loaded without
//! `alg` used to be labelled ES256 whatever its curve or type. The
//! label is now derived from the key's own material, and the signing
//! surfaces refuse what they cannot honor.
//!
//! Sources of truth: RFC 7518 §6 (the JWK `crv` names), jose-rs's
//! importers (the kty/crv → alg mapping), and the signer surfaces
//! (`presentation.rs`'s adapter, issuer-core's `Signer` — the key's
//! own ES256/ES384 under v0.12.0's algorithm-generic Signer).

use siros_flow_service::keys::{load_key_file, load_public_key_file, load_signing_key_file};

fn temp_key_file(name: &str, contents: &str) -> String {
    let path = std::env::temp_dir().join(format!("flow-keys-{}-{name}.jwk", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path.display().to_string()
}

#[test]
fn a_p256_key_without_alg_is_labelled_es256() {
    // The family's default: a P-256 key, no explicit alg.
    let key = jose_rs::jwk::generate_ec("P-256").unwrap();
    let mut bare = key.clone();
    bare.alg = None;
    let path = temp_key_file("p256-bare", &serde_json::to_string(&bare).unwrap());
    let loaded = load_key_file(&path).unwrap();
    assert_eq!(loaded.alg.as_deref(), Some("ES256"), "{loaded:?}");
    // No kid in the source (generate_ec stamps none): the loader
    // supplies the RFC 7638 thumbprint (a signing key without a
    // kid is awkward to reference; the thumbprint is its canonical
    // name).
    assert!(loaded.kid.is_some(), "{loaded:?}");
}

#[test]
fn a_p384_key_without_alg_is_labelled_es384() {
    // The bug this issue names: a P-384 key used to get ES256.
    let mut key = jose_rs::jwk::generate_ec("P-384").unwrap();
    key.alg = None;
    let path = temp_key_file("p384-bare", &serde_json::to_string(&key).unwrap());
    let loaded = load_key_file(&path).unwrap();
    assert_eq!(
        loaded.alg.as_deref(),
        Some("ES384"),
        "the label is the curve's own, not an ES256 assumption: {loaded:?}"
    );
}

#[test]
fn a_mislabeled_alg_is_refused() {
    // A P-384 key carrying alg: ES256 is a contradiction, not a
    // configuration — refused, never relabelled.
    let mut key = jose_rs::jwk::generate_ec("P-384").unwrap();
    key.alg = Some("ES256".to_owned());
    let path = temp_key_file("p384-mislabeled", &serde_json::to_string(&key).unwrap());
    let error = load_key_file(&path).unwrap_err();
    assert!(error.message.contains("contradicts"), "{error}");
    assert!(error.message.contains("ES384"), "{error}");
}

#[test]
fn a_pem_key_keeps_its_curve_label() {
    // The PEM path: jose-rs's importer labels the curve honestly.
    let key = jose_rs::jwk::generate_ec("P-256").unwrap();
    let pem = jose_rs::jwk::pem::private_pem_from_jwk(&key).unwrap();
    let path = temp_key_file("p256-pem", &pem);
    let loaded = load_key_file(&path).unwrap();
    assert_eq!(loaded.alg.as_deref(), Some("ES256"), "{loaded:?}");
    assert_eq!(loaded.crv, key.crv);

    // A P-384 PEM key too — the curve's label, not ES256.
    let key384 = jose_rs::jwk::generate_ec("P-384").unwrap();
    let pem384 = jose_rs::jwk::pem::private_pem_from_jwk(&key384).unwrap();
    let path384 = temp_key_file("p384-pem", &pem384);
    let loaded384 = load_key_file(&path384).unwrap();
    assert_eq!(loaded384.alg.as_deref(), Some("ES384"), "{loaded384:?}");
}

#[test]
fn a_p384_signing_key_loads_under_v0_12() {
    // v0.12.0 (issuer-core #78, closed): the Signer is
    // algorithm-generic — a P-384 key signs ES384 on every signing
    // surface (the verifier role's request objects, the embedded
    // issuer's credentials, the integrator assertions). The gate
    // passes it with its own label.
    let key = jose_rs::jwk::generate_ec("P-384").unwrap();
    let path = temp_key_file("p384-signing", &serde_json::to_string(&key).unwrap());
    let loaded = load_signing_key_file(&path).unwrap();
    assert_eq!(loaded.alg.as_deref(), Some("ES384"), "{loaded:?}");
}

#[test]
fn a_p521_signing_key_is_refused() {
    // The signing vocabulary is the key's own ES256/ES384 (v0.12.0's
    // JWS_ALGS). A P-521 key — derivable, honest, but beyond what
    // any signing surface honors — refuses at load, naming the
    // algorithm and the constraint.
    let key = jose_rs::jwk::generate_ec("P-521").unwrap();
    let path = temp_key_file("p521-signing", &serde_json::to_string(&key).unwrap());
    let error = load_signing_key_file(&path).unwrap_err();
    assert!(error.message.contains("ES512"), "{error}");
    assert!(
        error.message.contains("algorithm-generic Signer"),
        "{error}"
    );
}

#[test]
fn a_public_key_needs_no_signing_gate() {
    // Verification (the token plugins' pinned keys) is algorithm-generic
    // in jose-rs — a P-384 public key loads for verification.
    let mut key = jose_rs::jwk::generate_ec("P-384").unwrap();
    key.alg = None;
    let public = key.to_public_jwk();
    let path = temp_key_file("p384-public", &serde_json::to_string(&public).unwrap());
    let loaded = load_public_key_file(&path).unwrap();
    assert_eq!(loaded.alg.as_deref(), Some("ES384"), "{loaded:?}");
    assert!(
        loaded.d.is_none(),
        "no private material rides the public load"
    );
}

#[test]
fn a_public_load_refuses_private_material() {
    let key = jose_rs::jwk::generate_ec("P-256").unwrap();
    let path = temp_key_file("private-as-public", &serde_json::to_string(&key).unwrap());
    let error = load_public_key_file(&path).unwrap_err();
    assert!(error.message.contains("private material"), "{error}");
}

#[test]
fn an_rsa_key_with_a_bogus_alg_refuses() {
    // An RSA key labelled ES256 (a nonsense pairing) refuses —
    // never a silent RS256 default that would let it through the
    // ES256 signing gate (the review's find).
    let mut key = jose_rs::jwk::generate_rsa(2048).unwrap();
    key.alg = Some("ES256".to_owned());
    let path = temp_key_file("rsa-mislabeled", &serde_json::to_string(&key).unwrap());
    let error = load_key_file(&path).unwrap_err();
    assert!(error.message.contains("RSA family"), "{error}");
    assert!(error.message.contains("ES256"), "{error}");
}
