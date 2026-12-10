//! The mdoc device-key conversion (issue #19's verifier half + the
//! #20 groundwork): `presentation::device_key_jwk` maps the verifier's
//! generic `EcKey` (P-256 or P-384) to the EC JWK members. The
//! conversion is what `same-key` binding compares against, so the
//! coordinate slicing is protected here for BOTH curves: the members
//! round-trip to the original point and the RFC 7638 thumbprint
//! matches the one jose-rs computes over the same key independently
//! (the SPKI import path — a different importer, the same kid).

use p256::pkcs8::EncodePublicKey as _;

/// One curve's conversion oracle: the key's SEC1 point → EcKey →
/// JWK members, checked against jose-rs's own SPKI-imported JWK.
fn check_device_key_curve(curve: &str, sec1: Vec<u8>, spki_der: Vec<u8>) {
    let ec_key = siros_verifier_core::mdoc::EcKey::from_sec1_bytes(&sec1).expect("the curve's key");

    // The conversion under test.
    let jwk_value = siros_flow_service::presentation::device_key_jwk(&ec_key);
    let jwk: jose_rs::jwk::Jwk =
        serde_json::from_value(jwk_value.clone()).expect("the device-key JWK parses");
    assert_eq!(jwk.crv.as_deref(), Some(curve), "{jwk_value:?}");

    // The reference: jose-rs imports the SAME key over SPKI DER.
    let reference = jose_rs::jwk::import::jwk_from_spki_der(&spki_der)
        .expect("the SPKI import works on this curve");
    assert_eq!(jwk.x, reference.x, "the x coordinate: {jwk_value:?}");
    assert_eq!(jwk.y, reference.y, "the y coordinate: {jwk_value:?}");
    assert_eq!(jwk.kty, reference.kty);

    // The RFC 7638 thumbprint: the conversion's JWK and the reference
    // JWK must carry the SAME canonical members (the kid every stack
    // derives for this key — the same-key binding's comparison basis).
    let thumb = jose_rs::jwk::thumbprint::thumbprint_sha256(&jwk).unwrap();
    let reference_thumb = jose_rs::jwk::thumbprint::thumbprint_sha256(&reference).unwrap();
    assert_eq!(
        thumb, reference_thumb,
        "the device key's kid: {jwk_value:?}"
    );

    // The coordinate slicing itself: x || y decode back to the exact
    // original SEC1 point (after the 0x04 prefix).
    let x = siros_issuer_core::sdjwt_issue::b64u_decode(jwk.x.as_deref().unwrap()).unwrap();
    let y = siros_issuer_core::sdjwt_issue::b64u_decode(jwk.y.as_deref().unwrap()).unwrap();
    let coord_len = (sec1.len() - 1) / 2;
    assert_eq!(x.len(), coord_len, "the x length: {jwk_value:?}");
    assert_eq!(y.len(), coord_len, "the y length: {jwk_value:?}");
    assert_eq!(&x[..], &sec1[1..1 + coord_len], "x round-trips");
    assert_eq!(&y[..], &sec1[1 + coord_len..], "y round-trips");
}

#[test]
fn the_p256_device_key_converts_with_the_canonical_kid() {
    // A fixed-scalar P-256 key (deterministic, no RNG surface).
    let signing = p256::ecdsa::SigningKey::from_slice(&[1u8; 32]).expect("a P-256 key");
    let verifying = signing.verifying_key();
    check_device_key_curve(
        "P-256",
        verifying.to_sec1_bytes().into_vec(),
        verifying.to_public_key_der().unwrap().as_bytes().to_vec(),
    );
}

#[test]
fn the_p384_device_key_converts_with_the_canonical_kid() {
    // A fixed-scalar P-384 key (deterministic).
    let signing = p384::ecdsa::SigningKey::from_slice(&[1u8; 48]).expect("a P-384 key");
    let verifying = signing.verifying_key();
    check_device_key_curve(
        "P-384",
        verifying.to_sec1_bytes().into_vec(),
        verifying.to_public_key_der().unwrap().as_bytes().to_vec(),
    );
}
