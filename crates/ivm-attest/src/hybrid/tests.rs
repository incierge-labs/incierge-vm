// SPDX-License-Identifier: Apache-2.0
//! The algorithms against vectors that others have made, and the combination.

use serde_json::Value;

use super::*;

const NIST_VERIFY: &str = include_str!("../../tests/fixtures/nist_acvp_mldsa_sigver_fips204.json");
const NIST_GENERATE: &str =
    include_str!("../../tests/fixtures/nist_acvp_mldsa65_keygen_siggen_fips204.json");
const WYCHEPROOF: &str = include_str!("../../tests/fixtures/wycheproof_mldsa_65_verify_test.json");
const HYBRID: &str = include_str!("../../tests/fixtures/hybrid_vectors.json");

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// `None` for anything but a string of pairs of hexadecimal digits. An empty one is fine.
fn try_unhex(value: &Value) -> Option<Vec<u8>> {
    let digit = |d: u8| char::from(d).to_digit(16);
    let pairs = value.as_str()?.as_bytes().chunks(2);
    pairs
        .map(|pair| match *pair {
            [high, low] => u8::try_from(digit(high)? << 4 | digit(low)?).ok(),
            _ => None,
        })
        .collect()
}

/// A field that is missing or malformed is an error of the vectors. Taken for an empty one,
/// it would be refused for its length, and not for what the case is about.
#[track_caller]
fn unhex(value: &Value) -> Vec<u8> {
    try_unhex(value).unwrap_or_else(|| panic!("not a hexadecimal string: {value}"))
}

#[test]
fn malformed_fields_of_vectors_are_not_taken_for_empty_ones() {
    let case = serde_json::json!({
        "good": "00fF", "empty": "", "null": null, "number": 12, "odd": "abc", "sign": "+f",
    });
    assert_eq!(try_unhex(&case["good"]), Some(vec![0, 0xff]));
    assert_eq!(try_unhex(&case["empty"]), Some(Vec::new()));
    for bad in ["null", "number", "odd", "sign", "missing"] {
        assert_eq!(try_unhex(&case[bad]), None, "{bad}");
    }
}

/// What a case of Wycheproof expects. `None` for anything but the two results that the vectors
/// for this algorithm have, so that no other is taken for a refusal.
fn expected_validity(case: &Value) -> Option<bool> {
    match case["result"].as_str()? {
        "valid" => Some(true),
        "invalid" => Some(false),
        _ => None,
    }
}

#[test]
fn malformed_results_of_vectors_are_not_taken_for_invalid_ones() {
    let case = |result: Value| serde_json::json!({ "result": result });
    assert_eq!(expected_validity(&case("valid".into())), Some(true));
    assert_eq!(expected_validity(&case("invalid".into())), Some(false));
    let others = ["", "Invalid", "acceptable"].map(Value::from);
    for bad in others.into_iter().chain([Value::Null, false.into()]) {
        assert_eq!(expected_validity(&case(bad.clone())), None, "{bad}");
    }
    assert_eq!(expected_validity(&serde_json::json!({})), None);
}

/// The function that a case of NIST is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interface {
    Pure,
    Internal,
}

/// `None` for anything but the two interfaces that the vectors have, so that a refusal by the
/// wrong one is not taken for the expected one.
fn interface(case: &Value) -> Option<Interface> {
    match case["interface"].as_str()? {
        "pure" => Some(Interface::Pure),
        "internal" => Some(Interface::Internal),
        _ => None,
    }
}

#[test]
fn malformed_interfaces_of_vectors_are_not_taken_for_internal_ones() {
    let case = |name: Value| serde_json::json!({ "interface": name });
    assert_eq!(interface(&case("pure".into())), Some(Interface::Pure));
    let internal = interface(&case("internal".into()));
    assert_eq!(internal, Some(Interface::Internal));
    let others = ["", "Pure", "external", "preHash"].map(Value::from);
    for bad in others.into_iter().chain([Value::Null, false.into()]) {
        assert_eq!(interface(&case(bad.clone())), None, "{bad}");
    }
    assert_eq!(interface(&serde_json::json!({})), None);
}

fn decode_key(bytes: &[u8]) -> Option<ml_dsa::VerifyingKey<MlDsa65>> {
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes).ok()?;
    Some(ml_dsa::VerifyingKey::decode(&encoded))
}

#[test]
fn ml_dsa_65_verifies_exactly_what_the_nist_vectors_say() {
    let (mut valid, mut invalid) = (0, 0);
    for case in parse(NIST_VERIFY)["cases"].as_array().unwrap() {
        if case["params"] != "ml-dsa-65" {
            continue;
        }
        let key = decode_key(&unhex(&case["pk"])).unwrap();
        let (message, signature) = (unhex(&case["message"]), unhex(&case["signature"]));
        let interface = interface(case).unwrap_or_else(|| panic!("interface of {}", case["tcId"]));
        let verified = match interface {
            Interface::Pure => {
                verify_ml_dsa_65(&key, &message, &unhex(&case["context"]), &signature)
            }
            Interface::Internal => {
                let encoded = EncodedSignature::<MlDsa65>::try_from(&*signature).ok();
                encoded
                    .and_then(|e| ml_dsa::Signature::<MlDsa65>::decode(&e))
                    .is_some_and(|s| key.verify_internal(&message, &s))
            }
        };
        assert_eq!(
            verified, case["pass"],
            "{} {}",
            case["tcId"], case["reason"]
        );
        *if verified { &mut valid } else { &mut invalid } += 1;
    }
    assert_eq!((valid, invalid), (4, 14));
}

#[test]
fn ml_dsa_65_generates_the_keys_and_signatures_of_the_nist_vectors() {
    let vectors = parse(NIST_GENERATE);
    let keys = vectors["key_gen"]["cases"].as_array().unwrap();
    assert_eq!(keys.len(), 25);
    for case in keys {
        let mut seed = [0; SEED_LEN];
        seed[..32].copy_from_slice(&unhex(&case["seed"]));
        let public = SigningKey::from_seed(&seed).public_key();
        let expected = unhex(&case["pk"]);
        assert_eq!(public.as_bytes()[..ML_DSA_65_PUBLIC_KEY_LEN], expected);
    }
    let signatures = vectors["sig_gen"]["cases"].as_array().unwrap();
    assert_eq!(signatures.len(), 5);
    for case in signatures {
        let expanded = unhex(&case["sk"]);
        let expanded = ml_dsa::ExpandedSigningKeyBytes::<MlDsa65>::try_from(&*expanded).unwrap();
        // Discouraged for keys, but this is the form in which NIST has them.
        #[allow(deprecated)]
        let key = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_expanded(&expanded);
        let signature = key
            .sign_deterministic(&unhex(&case["message"]), &unhex(&case["context"]))
            .unwrap();
        let expected = unhex(&case["signature"]);
        assert!(signature.encode()[..] == expected[..], "{}", case["tcId"]);
    }
}

#[test]
fn ml_dsa_65_verifies_exactly_what_wycheproof_says() {
    let vectors = parse(WYCHEPROOF);
    let (mut valid, mut invalid) = (0, 0);
    for group in vectors["testGroups"].as_array().unwrap() {
        let key = decode_key(&unhex(&group["publicKey"]));
        for case in group["tests"].as_array().unwrap() {
            let (message, signature) = (unhex(&case["msg"]), unhex(&case["sig"]));
            // Only the cases that are about the context have one.
            let context = case.get("ctx").map_or_else(Vec::new, unhex);
            let verified = key
                .as_ref()
                .is_some_and(|key| verify_ml_dsa_65(key, &message, &context, &signature));
            let expected = expected_validity(case);
            assert_eq!(Some(verified), expected, "{case}");
            *if verified { &mut valid } else { &mut invalid } += 1;
        }
    }
    assert_eq!((valid, invalid), (79, 131));
}

#[test]
fn signatures_of_the_other_implementation_are_valid_here() {
    let vector = &parse(HYBRID)["vectors"]["ml-dsa-65"];
    assert_eq!(vector["alg"], ALGORITHM);
    let key = PublicKey::from_bytes(&unhex(&vector["public_key"])).unwrap();
    let message = unhex(&vector["message"]);
    let signature = unhex(&vector["composite_sig"]);
    assert!(key.check(&message, &signature).all());

    // Signatures of the message alone, by the same keys, are no replacement.
    let alone = [
        unhex(&vector["standalone_pq_sig"]),
        unhex(&vector["standalone_ed25519_sig"]),
    ];
    // Control: they are valid ones of the message itself, and wrong only as parts.
    let is_valid_alone = |message: &[u8]| {
        let ed25519 = ed25519_dalek::Signature::from_slice(&alone[1]).unwrap();
        Parts {
            ml_dsa_65: verify_ml_dsa_65(&key.ml_dsa_65, message, &[], &alone[0]),
            ed25519: key.ed25519.verify_strict(message, &ed25519).is_ok(),
        }
    };
    assert!(is_valid_alone(&message).all());
    let other = is_valid_alone(b"another message");
    assert!(!other.ml_dsa_65 && !other.ed25519);
    let (ml_dsa_65, ed25519) = signature.split_at(ML_DSA_65_SIGNATURE_LEN);
    let parts = |ml_dsa_65, ed25519| Parts { ml_dsa_65, ed25519 };
    let mixed = [&alone[0], ed25519].concat();
    assert_eq!(key.check(&message, &mixed), parts(false, true));
    let mixed = [ml_dsa_65, &alone[1]].concat();
    assert_eq!(key.check(&message, &mixed), parts(true, false));
}

#[test]
fn each_part_is_needed_and_each_bit_of_it() {
    let key = SigningKey::from_seed(&[7; SEED_LEN]);
    let public = PublicKey::from_bytes(key.public_key().as_bytes()).unwrap();
    let good = key.sign(b"message").unwrap();
    assert!(public.check(b"message", &good).all());
    assert_ne!(key.sign(b"message").unwrap(), good, "signing is randomized");

    let wrong = public.check(b"massage", &good);
    assert!(!wrong.ml_dsa_65 && !wrong.ed25519);
    // Only the part that has the bit is wrong.
    let mut bad = good.clone();
    for at in 0..SIGNATURE_LEN {
        let is_in_first = at < ML_DSA_65_SIGNATURE_LEN;
        for bit in 0..8 {
            bad[at] ^= 1_u8 << bit;
            let parts = public.check(b"message", &bad);
            assert_eq!(parts.ml_dsa_65, !is_in_first, "byte {at}, bit {bit}");
            assert_eq!(parts.ed25519, is_in_first, "byte {at}, bit {bit}");
            assert!(!parts.all(), "byte {at}, bit {bit}");
            bad[at] ^= 1_u8 << bit;
        }
    }
    // Control: each was put back, so none was judged by the bits before it.
    assert_eq!(bad, good);
    for len in [0, ML_DSA_65_SIGNATURE_LEN, SIGNATURE_LEN - 1] {
        assert!(!public.check(b"message", &good[..len]).all());
    }
    assert!(!public.check(b"message", &[&good[..], b"x"].concat()).all());
    let other = SigningKey::from_seed(&[8; SEED_LEN]).public_key();
    assert!(!other.check(b"message", &good).all());
}

#[test]
fn keys_with_which_anything_verifies_are_refused() {
    let good = SigningKey::from_seed(&[7; SEED_LEN]).public_key();
    assert!(PublicKey::from_bytes(good.as_bytes()).is_some());
    let mut weak = good.as_bytes().to_vec();
    // The neutral element of the curve.
    weak[ML_DSA_65_PUBLIC_KEY_LEN..].fill(0);
    weak[ML_DSA_65_PUBLIC_KEY_LEN] = 1;
    assert!(PublicKey::from_bytes(&weak).is_none());
    assert!(PublicKey::from_bytes(&good.as_bytes()[1..]).is_none());
}

#[test]
fn messages_whose_length_has_no_representation_are_refused() {
    let key = SigningKey::from_seed(&[7; 64]);
    let public = key.public_key();
    let signature = key.sign(b"short").unwrap();
    assert!(public.check(b"short", &signature).ed25519);
    // Its pages are never touched, so this takes no memory.
    let long = vec![0; 1 << 32];
    assert!(key.sign(&long).is_err());
    for signature in [&signature[..], &[]] {
        let parts = public.check(&long, signature);
        assert!(!parts.ml_dsa_65 && !parts.ed25519);
    }
}
