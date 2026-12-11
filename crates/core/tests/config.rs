use serde_json::Value;
use zkap_zkp_core::{
    derive_selector, generate_anchor, generate_audience_hashes, generate_issuer_key_hash,
    AnchorSecret, ApplicationError, AudienceHashRequest, CircuitConfig, GenerateAnchorRequest,
    IssuerKeyHashRequest,
};

fn release_config() -> CircuitConfig {
    let d: Value = serde_json::from_str(include_str!("fixtures/3-of-6.json")).unwrap();
    serde_json::from_value(d["config"].clone()).unwrap()
}

fn secret() -> AnchorSecret {
    AnchorSecret {
        subject: "s".into(),
        issuer: "i".into(),
        audience: "a".into(),
    }
}

fn results(cfg: &CircuitConfig) -> Vec<Result<(), ApplicationError>> {
    let n = cfg.n.min(16) as usize;
    let k = cfg.k.min(16) as usize;
    let anchor_len = n.saturating_sub(k) + 1;
    vec![
        generate_anchor(
            cfg,
            GenerateAnchorRequest {
                secrets: vec![secret(); n],
            },
        )
        .map(drop),
        derive_selector(cfg, &vec![secret(); k], &vec!["0".to_string(); anchor_len]).map(drop),
        generate_audience_hashes(
            cfg,
            AudienceHashRequest {
                audiences: vec!["a".into()],
            },
        )
        .map(drop),
        generate_issuer_key_hash(
            cfg,
            IssuerKeyHashRequest {
                issuer: "i".into(),
                rsa_modulus_b64: format!("{}==", "A".repeat(342)),
            },
        )
        .map(drop),
    ]
}

#[test]
fn configs_the_host_rules_cannot_use_are_rejected() {
    let base = release_config();
    let cases: Vec<(&str, CircuitConfig)> = vec![
        (
            "k > n",
            CircuitConfig {
                n: 2,
                k: 4,
                ..base.clone()
            },
        ),
        (
            "k = 0",
            CircuitConfig {
                n: 3,
                k: 0,
                ..base.clone()
            },
        ),
        (
            "n above 16",
            CircuitConfig {
                n: 17,
                k: 3,
                ..base.clone()
            },
        ),
        (
            "n = u64::MAX",
            CircuitConfig {
                n: u64::MAX,
                k: 3,
                ..base.clone()
            },
        ),
        (
            "no audience slots",
            CircuitConfig {
                num_audience_limit: 0,
                ..base.clone()
            },
        ),
        (
            "audience slots above 64",
            CircuitConfig {
                num_audience_limit: 65,
                ..base.clone()
            },
        ),
        (
            "max_aud_len above 8192",
            CircuitConfig {
                max_aud_len: 8_215,
                ..base.clone()
            },
        ),
        (
            "max_iss_len above 8192",
            CircuitConfig {
                max_iss_len: 8_215,
                ..base.clone()
            },
        ),
        (
            "max_aud_len = u64::MAX",
            CircuitConfig {
                max_aud_len: u64::MAX,
                ..base.clone()
            },
        ),
        (
            "65536 audience slots of 65534 bytes",
            CircuitConfig {
                num_audience_limit: 65_536,
                max_aud_len: 65_534,
                ..base.clone()
            },
        ),
    ];
    for (name, cfg) in cases {
        for (rule, result) in results(&cfg).into_iter().enumerate() {
            assert!(
                matches!(result, Err(ApplicationError::InvalidCircuitConfig(_))),
                "{name}, rule {rule}: {result:?}"
            );
        }
    }
}

#[test]
fn configs_at_the_caps_pass() {
    let cfg = CircuitConfig {
        num_audience_limit: 64,
        max_aud_len: 8_184,
        max_iss_len: 8_184,
        ..release_config()
    };
    let [_, _, auds, leaf] = <[_; 4]>::try_from(results(&cfg)).unwrap();
    assert!(auds.is_ok() && leaf.is_ok(), "{auds:?} {leaf:?}");
}

#[test]
fn the_release_config_passes() {
    let cfg = release_config();
    let [anchor, _, auds, leaf] = <[_; 4]>::try_from(results(&cfg)).unwrap();
    assert!(anchor.is_ok() && auds.is_ok() && leaf.is_ok());
}
