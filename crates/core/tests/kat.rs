//! Known-answer test against values that passed a real Groth16 prove + verify
//! on the reference circuit. Each fixture is an e2e dump of that run: claim
//! secrets, issuer key, audiences, the prove request the adapter built (anchor
//! in decimal), and the proofs' public inputs.

use std::str::FromStr;

use ark_ff::PrimeField;
use serde_json::Value;
use zkap_zkp_core::{
    derive_selector, generate_anchor, generate_audience_hashes, generate_issuer_key_hash,
    AnchorSecret, AudienceHashRequest, CircuitConfig, GenerateAnchorRequest, IssuerKeyHashRequest,
    ProveCredential, ProveRequest, F,
};

/// `0x` hex (our outputs) or decimal (the dump) to a field element.
fn fe(s: &str) -> F {
    match s.strip_prefix("0x") {
        Some(h) => F::from_be_bytes_mod_order(&hex::decode(h).unwrap()),
        None => F::from_str(s).unwrap(),
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn check_shape(dump: &str) {
    let d: Value = serde_json::from_str(dump).unwrap();
    let shape = d["shape"].as_str().unwrap();
    let cfg: CircuitConfig = serde_json::from_value(d["config"].clone()).unwrap();
    let secrets: Vec<AnchorSecret> = d["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| AnchorSecret {
            subject: s["sub"].as_str().unwrap().into(),
            issuer: s["iss"].as_str().unwrap().into(),
            audience: s["aud"].as_str().unwrap().into(),
        })
        .collect();
    let anchor = strings(&d["request"]["anchor"]);
    let public_inputs = &d["public_inputs"][0];

    let generated = generate_anchor(
        &cfg,
        GenerateAnchorRequest {
            secrets: secrets.clone(),
        },
    )
    .unwrap();
    let got: Vec<F> = generated.anchor_evaluations.iter().map(|s| fe(s)).collect();
    let want: Vec<F> = anchor.iter().map(|s| fe(s)).collect();
    assert_eq!(got, want, "{shape}: anchor evaluations");
    assert_eq!(
        fe(&generated.hanchor),
        fe(public_inputs[0].as_str().unwrap()),
        "{shape}: hanchor (public input 0)"
    );

    let leaf = generate_issuer_key_hash(
        &cfg,
        IssuerKeyHashRequest {
            issuer: d["iss"].as_str().unwrap().into(),
            rsa_modulus_b64: d["pk_b64"].as_str().unwrap().into(),
        },
    )
    .unwrap();
    assert_eq!(
        fe(&leaf.hash),
        fe(d["leaf"].as_str().unwrap()),
        "{shape}: issuer-key leaf"
    );

    let auds = generate_audience_hashes(
        &cfg,
        AudienceHashRequest {
            audiences: strings(&d["auds"]),
        },
    )
    .unwrap();
    assert_eq!(
        fe(&auds.audience_list_hash),
        fe(public_inputs[7].as_str().unwrap()),
        "{shape}: h_aud_list (public input 7)"
    );

    let (n, k) = (cfg.n as usize, cfg.k as usize);
    let selector = derive_selector(&cfg, &secrets[..k], &anchor).unwrap();
    let want: Vec<u8> = (0..n).map(|i| u8::from(i < k)).collect();
    assert_eq!(selector, want, "{shape}: selector of the first k secrets");
}

#[test]
fn host_rules_match_reference_circuit() {
    check_shape(include_str!("fixtures/1-of-1.json"));
    check_shape(include_str!("fixtures/3-of-6.json"));
}

/// The reference circuit parses anchor evaluations with the strict parser, so an
/// evaluation at or above the modulus is an error here too, not a silent `mod
/// r` that would search the wrong anchor.
#[test]
fn derive_selector_rejects_an_anchor_evaluation_not_below_the_modulus() {
    let d: Value = serde_json::from_str(include_str!("fixtures/3-of-6.json")).unwrap();
    let cfg: CircuitConfig = serde_json::from_value(d["config"].clone()).unwrap();
    let secrets: Vec<AnchorSecret> = d["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| AnchorSecret {
            subject: s["sub"].as_str().unwrap().into(),
            issuer: s["iss"].as_str().unwrap().into(),
            audience: s["aud"].as_str().unwrap().into(),
        })
        .collect();

    let mut anchor = strings(&d["request"]["anchor"]);
    anchor[0] = F::MODULUS.to_string();

    let e = derive_selector(&cfg, &secrets[..cfg.k as usize], &anchor)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("anchor_evaluations[0]") && e.contains("not below the field modulus"),
        "{e}"
    );
}

/// Claim lengths are packed in whole 31-byte limbs in the circuit. A config
/// whose padded length is not a whole number of limbs would hash a short last
/// limb that no circuit builds, so it is an error rather than a wrong hash.
#[test]
fn claim_length_that_is_not_whole_limbs_is_rejected() {
    let d: Value = serde_json::from_str(include_str!("fixtures/1-of-1.json")).unwrap();
    let mut cfg: CircuitConfig = serde_json::from_value(d["config"].clone()).unwrap();
    cfg.max_aud_len -= 1;

    let e = generate_audience_hashes(
        &cfg,
        AudienceHashRequest {
            audiences: strings(&d["auds"]),
        },
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("expected multiple of 31"), "{e}");
}

/// The request built from the on-chain Merkle path is, byte for byte, the
/// one the reference circuit proved: the leaf sibling stays first and the
/// inner siblings are reversed.
#[test]
fn prove_request_from_the_onchain_merkle_path_is_the_proven_request() {
    for dump in [
        include_str!("fixtures/1-of-1.json"),
        include_str!("fixtures/3-of-6.json"),
    ] {
        let d: Value = serde_json::from_str(dump).unwrap();
        let r = &d["request"];
        let credentials = r["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let p = strings(&c["merkle_path"]);
                let onchain = vec![
                    p[0].clone(),
                    p[4].clone(),
                    p[3].clone(),
                    p[2].clone(),
                    p[1].clone(),
                ];
                ProveCredential::new(
                    c["jwt"].as_str().unwrap().into(),
                    c["rsa_modulus_b64"].as_str().unwrap().into(),
                    onchain,
                    c["merkle_leaf_idx"].as_u64().unwrap(),
                )
            })
            .collect();
        let request = ProveRequest {
            random: r["random"].as_str().unwrap().into(),
            h_sign_user_op: r["h_sign_user_op"].as_str().unwrap().into(),
            anchor: strings(&r["anchor"]),
            merkle_root: r["merkle_root"].as_str().unwrap().into(),
            credentials,
        };
        assert_eq!(serde_json::to_value(&request).unwrap(), *r);
    }
}
