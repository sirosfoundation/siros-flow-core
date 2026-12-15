//! The mdoc device-key conversion (issues #19 + #20): `presentation::
//! device_key_jwk` maps the verifier's generic `EcKey` to the JOSE
//! members. The conversion is what `same-key` binding compares against,
//! so every form's members are protected here: EC (P-256/P-384), OKP
//! (Ed25519/Ed448) and AKP (ML-DSA) — the campaign's thumbprint member
//! table (RFC 7518 §6.2 / RFC 8037 §2 / RFC 9964 §6). The OKP and AKP
//! tests drive the verifier's own COSE_Key parser (`cose_key_for_test`
//! — the same wire shape presentations carry), then check the
//! conversion's JWK against an independently-built reference through
//! jose-rs's canonical thumbprint: a different construction of the
//! same key, the same kid.

use ciborium::Value as C;
use p256::pkcs8::EncodePublicKey as _;

/// One EC curve's conversion oracle (issue #19): the key's SEC1 point
/// → EcKey → JWK members, checked against jose-rs's own SPKI-imported
/// JWK.
fn check_device_key_curve(curve: &str, sec1: Vec<u8>, spki_der: Vec<u8>) {
    let ec_key = siros_verifier_core::mdoc::EcKey::from_sec1_bytes(&sec1).expect("the curve's key");

    // The conversion under test.
    let jwk_value = siros_flow_service::presentation::device_key_jwk(&ec_key)
        .expect("the EC device key converts");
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
    // JWK carry the SAME canonical members (the kid every stack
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

/// Drive the verifier's COSE_Key parser (the same parse the
/// presentation device-key path runs) and convert.
fn cose_device_key_jwk(cose: C) -> serde_json::Value {
    let ec_key = siros_verifier_core::mdoc::cose_key_for_test(&cose)
        .expect("the verifier's COSE_Key parse accepts this shape");
    siros_flow_service::presentation::device_key_jwk(&ec_key).expect("the conversion")
}

#[test]
fn the_okp_ed25519_device_key_carries_the_campaigns_kid() {
    // The wire shape (RFC 9053 §7): kty 1, the curve at -1, the raw
    // public key at -2. The key itself comes from jose-rs — the
    // reference JWK's thumbprint must equal the conversion's.
    let generated = jose_rs::jwk::generate_ed25519().expect("an Ed25519 key");
    let x = siros_issuer_core::sdjwt_issue::b64u_decode(generated.x.as_deref().unwrap()).unwrap();
    let jwk_value = cose_device_key_jwk(C::Map(vec![
        (C::Integer(1.into()), C::Integer(1.into())),
        (C::Integer(3.into()), C::Integer((-19).into())),
        (C::Integer((-1).into()), C::Integer(6.into())),
        (C::Integer((-2).into()), C::Bytes(x)),
    ]));
    assert_eq!(jwk_value["kty"], "OKP");
    assert_eq!(jwk_value["crv"], "Ed25519");
    assert_eq!(jwk_value["x"], generated.x.as_deref().unwrap());

    // The kid: jose-rs's thumbprint over the same members — the
    // conversion's JWK and the generated reference agree.
    let converted: jose_rs::jwk::Jwk =
        serde_json::from_value(jwk_value).expect("the OKP JWK parses");
    assert_eq!(
        jose_rs::jwk::thumbprint::thumbprint_sha256(&converted).unwrap(),
        jose_rs::jwk::thumbprint::thumbprint_sha256(&generated).unwrap(),
        "the OKP device key's kid agrees with jose-rs's own key"
    );
}

#[test]
fn the_okp_ed448_device_key_maps_its_members() {
    // Ed448's raw public key is 57 bytes (RFC 8037 §4.2); the COSE
    // curve number is 7. No Ed448 generator exists in jose-rs 0.10 —
    // the members and the thumbprint computation are the oracle.
    let key: Vec<u8> = (0u8..57).collect();
    let jwk_value = cose_device_key_jwk(C::Map(vec![
        (C::Integer(1.into()), C::Integer(1.into())),
        (C::Integer(3.into()), C::Integer((-53).into())),
        (C::Integer((-1).into()), C::Integer(7.into())),
        (C::Integer((-2).into()), C::Bytes(key.clone())),
    ]));
    assert_eq!(jwk_value["kty"], "OKP");
    assert_eq!(jwk_value["crv"], "Ed448");
    assert_eq!(jwk_value["x"], siros_issuer_core::sdjwt_issue::b64u(&key));
    // The thumbprint computes over the OKP member set (crv/kty/x) —
    // the same-key binding's parse path accepts the form.
    let converted: jose_rs::jwk::Jwk =
        serde_json::from_value(jwk_value).expect("the Ed448 JWK parses");
    assert!(jose_rs::jwk::thumbprint::thumbprint_sha256(&converted).is_ok());
}

#[test]
fn legacy_eddsa_alg_is_accepted_for_both_okp_curves() {
    // RFC 9053's polymorphic EdDSA (-8) is deprecated by RFC 9864 but
    // remains an explicit compatibility posture: the curve member still
    // determines which Edwards key this is. Fully-specified -19/-53 are
    // the preferred declarations used by the main fixtures.
    for (crv, key) in [(6, vec![0u8; 32]), (7, vec![0u8; 57])] {
        let jwk_value = cose_device_key_jwk(C::Map(vec![
            (C::Integer(1.into()), C::Integer(1.into())),
            (C::Integer(3.into()), C::Integer((-8).into())),
            (C::Integer((-1).into()), C::Integer(crv.into())),
            (C::Integer((-2).into()), C::Bytes(key)),
        ]));
        assert_eq!(jwk_value["kty"], "OKP");
        assert_eq!(jwk_value["crv"], if crv == 6 { "Ed25519" } else { "Ed448" });
    }
}

#[test]
fn an_okp_curve_with_no_jose_name_refuses() {
    // COSE curve 9 carries no JOSE crv name — the conversion refuses
    // naming the number, never a guessed label.
    let cose = C::Map(vec![
        (C::Integer(1.into()), C::Integer(1.into())),
        (C::Integer(3.into()), C::Integer((-19).into())),
        (C::Integer((-1).into()), C::Integer(9.into())),
        (C::Integer((-2).into()), C::Bytes(vec![0u8; 32])),
    ]);
    let ec_key = siros_verifier_core::mdoc::cose_key_for_test(&cose)
        .expect("the verifier parses the OKP shape");
    let error = siros_flow_service::presentation::device_key_jwk(&ec_key)
        .expect_err("no JOSE name for curve 9");
    assert!(error.message.contains("9"), "{error}");
}

#[test]
fn the_akp_device_key_maps_every_ml_dsa_parameter_set() {
    // AKP (RFC 9964): COSE kty 7, the raw public key at -1. The
    // thumbprint's required member `alg` is a function of the public
    // key's SIZE (FIPS 204) — a bijection: each size names exactly
    // one parameter set. Table-driven across all three, because the
    // alg member IS part of the key's thumbprint — a wrong mapping
    // would change binding identity without failing anything else.
    for (size, alg, cose_alg) in [
        (1312usize, "ML-DSA-44", -48),
        (1952, "ML-DSA-65", -49),
        (2592, "ML-DSA-87", -50),
    ] {
        let key: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let jwk_value = cose_device_key_jwk(C::Map(vec![
            (C::Integer(1.into()), C::Integer(7.into())),
            (C::Integer(3.into()), C::Integer(cose_alg.into())),
            (C::Integer((-1).into()), C::Bytes(key.clone())),
        ]));
        assert_eq!(jwk_value["kty"], "AKP", "size {size}");
        assert_eq!(
            jwk_value["alg"], alg,
            "the FIPS 204 parameter set for {size} bytes"
        );
        assert_eq!(jwk_value["pub"], siros_issuer_core::sdjwt_issue::b64u(&key));

        // The kid over the AKP member set (alg/kty/pub, RFC 9964
        // §6): an independently-built reference JWK — same members,
        // a different construction — thumbprints to the same kid.
        // A distinct-size key thumbprints DIFFERENTLY (the members
        // differ), pinning the mapping's identity effect.
        let converted: jose_rs::jwk::Jwk =
            serde_json::from_value(jwk_value).expect("the AKP JWK parses");
        let reference: jose_rs::jwk::Jwk = serde_json::from_value(serde_json::json!({
            "kty": "AKP",
            "alg": alg,
            "pub": siros_issuer_core::sdjwt_issue::b64u(&key),
        }))
        .expect("the reference AKP JWK parses");
        assert_eq!(
            jose_rs::jwk::thumbprint::thumbprint_sha256(&converted).unwrap(),
            jose_rs::jwk::thumbprint::thumbprint_sha256(&reference).unwrap(),
            "the {alg} device key's kid agrees across constructions"
        );
    }

    // The identity pin: different parameter sets thumbprint apart
    // (the alg member rides the thumbprint — a swapped mapping would
    // collide or diverge and this catches it).
    let kid_of = |size: usize, alg: &str| {
        let key: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let jwk: jose_rs::jwk::Jwk = serde_json::from_value(serde_json::json!({
            "kty": "AKP", "alg": alg,
            "pub": siros_issuer_core::sdjwt_issue::b64u(&key),
        }))
        .unwrap();
        jose_rs::jwk::thumbprint::thumbprint_sha256(&jwk).unwrap()
    };
    assert_ne!(kid_of(1312, "ML-DSA-44"), kid_of(1952, "ML-DSA-65"));
    assert_ne!(kid_of(1952, "ML-DSA-65"), kid_of(2592, "ML-DSA-87"));
    // The ALG member alone changes the kid: same pub bytes, different
    // alg labels — RFC 9964 §6's required member participates in the
    // thumbprint, so a binding identity can never drift on alg
    // silently. (The conversion itself never produces this pair —
    // size→alg is a bijection — this isolates the thumbprint's
    // member set.)
    let key: Vec<u8> = (0..1312).map(|i| (i % 251) as u8).collect();
    let kid_for_alg = |alg: &str| {
        let jwk: jose_rs::jwk::Jwk = serde_json::from_value(serde_json::json!({
            "kty": "AKP", "alg": alg,
            "pub": siros_issuer_core::sdjwt_issue::b64u(&key),
        }))
        .unwrap();
        jose_rs::jwk::thumbprint::thumbprint_sha256(&jwk).unwrap()
    };
    assert_ne!(
        kid_for_alg("ML-DSA-44"),
        kid_for_alg("ML-DSA-65"),
        "the alg member rides the AKP thumbprint"
    );
}

#[test]
fn the_okp_alg_declaration_is_required_and_checked() {
    // Ed448's fully-specified COSE alg is -53 (RFC 9864 §2.2). A missing
    // declaration and Ed25519's -19 are both refused; legacy EdDSA -8 is
    // covered separately as an explicit compatibility posture.
    for (label, cose) in [
        (
            "missing",
            C::Map(vec![
                (C::Integer(1.into()), C::Integer(1.into())),
                (C::Integer((-1).into()), C::Integer(7.into())),
                (C::Integer((-2).into()), C::Bytes(vec![0u8; 57])),
            ]),
        ),
        (
            "mismatched",
            C::Map(vec![
                (C::Integer(1.into()), C::Integer(1.into())),
                (C::Integer(3.into()), C::Integer((-19).into())),
                (C::Integer((-1).into()), C::Integer(7.into())),
                (C::Integer((-2).into()), C::Bytes(vec![0u8; 57])),
            ]),
        ),
    ] {
        let ec_key = siros_verifier_core::mdoc::cose_key_for_test(&cose)
            .expect("the verifier parses the declaration");
        let error = siros_flow_service::presentation::device_key_jwk(&ec_key)
            .expect_err("an absent or wrong OKP alg refuses");
        assert!(error.message.contains("alg"), "{label}: {error}");
    }
}

#[test]
fn the_akp_alg_declaration_is_required_and_checked() {
    // ML-DSA-44 requires COSE alg -48 (RFC 9964 §8.1.1). The key size
    // alone must not rescue a missing or contradictory declaration.
    for (label, cose) in [
        (
            "missing",
            C::Map(vec![
                (C::Integer(1.into()), C::Integer(7.into())),
                (C::Integer((-1).into()), C::Bytes(vec![0u8; 1312])),
            ]),
        ),
        (
            "mismatched",
            C::Map(vec![
                (C::Integer(1.into()), C::Integer(7.into())),
                (C::Integer(3.into()), C::Integer((-49).into())),
                (C::Integer((-1).into()), C::Bytes(vec![0u8; 1312])),
            ]),
        ),
    ] {
        let ec_key = siros_verifier_core::mdoc::cose_key_for_test(&cose)
            .expect("the verifier parses the declaration");
        let error = siros_flow_service::presentation::device_key_jwk(&ec_key)
            .expect_err("an absent or wrong AKP alg refuses");
        assert!(error.message.contains("alg"), "{label}: {error}");
    }
}

#[test]
fn an_akp_key_of_no_ml_dsa_size_refuses() {
    // A size that is none of 1312/1952/2592 refuses naming the size —
    // the alg member the thumbprint requires cannot be derived.
    let cose = C::Map(vec![
        (C::Integer(1.into()), C::Integer(7.into())),
        (C::Integer(3.into()), C::Integer((-48).into())),
        (C::Integer((-1).into()), C::Bytes(vec![0u8; 64])),
    ]);
    let ec_key = siros_verifier_core::mdoc::cose_key_for_test(&cose)
        .expect("the verifier parses the AKP shape (the size gate is the conversion's)");
    let error = siros_flow_service::presentation::device_key_jwk(&ec_key)
        .expect_err("64 bytes is no ML-DSA public key");
    assert!(error.message.contains("64"), "{error}");
    assert!(error.message.contains("ML-DSA"), "{error}");
}
