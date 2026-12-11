//! Wire formats every binding shares: the `witness_gen.wasm` output header
//! and the on-chain `uint256[16]` proof words.

use ark_bls12_381::{Fq, Fq2, G1Affine, G2Affine};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalDeserialize;
use zkap_zkp_core::{Proof, ProofComponents, WitnessBundle, E};

/// `witness_gen.wasm` output starts with this magic, then one curve id byte.
const WITNESS_MAGIC: &[u8; 4] = b"ZKWB";
/// Curve id byte of BLS12-381 in the witness header.
const BLS12_381_CURVE_ID: u8 = 0x02;

/// Check the `ZKWB` + curve header of a `witness_gen.wasm` output and decode
/// the `Vec<WitnessBundle>` after it. Field bytes of one curve parse as field
/// elements of another, so the header is checked before decoding.
pub fn decode_witness_bundles(bytes: &[u8]) -> Result<Vec<WitnessBundle>, String> {
    let body = match bytes
        .strip_prefix(WITNESS_MAGIC)
        .and_then(|b| b.split_first())
    {
        Some((&BLS12_381_CURVE_ID, body)) => body,
        Some((&id, _)) => return Err(format!("witness bundle curve id 0x{id:02x}, not BLS12-381")),
        None => return Err("witness bundle has no ZKWB curve header".into()),
    };
    Vec::<WitnessBundle>::deserialize_uncompressed(body)
        .map_err(|e| format!("WitnessBundle CanonicalDeserialize: {e}"))
}

/// Encode a proof as the on-chain verifier's `uint256[16]`: A.x, A.y,
/// B.x.c0, B.x.c1, B.y.c0, B.y.c1, C.x, C.y, each 48-byte Fp left-padded to
/// 64 bytes and split into (hi, lo) 32-byte words. Every word is `0x` + 64
/// lowercase hex chars.
pub fn proof_words(p: &ProofComponents) -> Vec<String> {
    // `ProofComponents.b` is [x.c1, x.c0, y.c1, y.c0]; the verifier takes c0 first.
    [
        &p.a[0], &p.a[1], &p.b[1], &p.b[0], &p.b[3], &p.b[2], &p.c[0], &p.c[1],
    ]
    .into_iter()
    .flat_map(|fp| {
        let padded = format!("{:0>128}", fp.strip_prefix("0x").unwrap_or(fp));
        [
            format!("0x{}", &padded[..64]),
            format!("0x{}", &padded[64..]),
        ]
    })
    .collect()
}

/// Inverse of [`proof_words`]. Rejects a word count other than 16, an Fp that
/// does not fit 48 bytes or is not below the modulus, and a point that is off
/// its curve or outside the prime-order subgroup.
pub fn proof_from_words(words: &[String]) -> Result<Proof<E>, String> {
    if words.len() != 16 {
        return Err(format!("proof must have 16 words, got {}", words.len()));
    }
    let fp = words
        .chunks(2)
        .map(|w| fp_from_words(&w[0], &w[1]))
        .collect::<Result<Vec<_>, _>>()?;
    let [ax, ay, bx0, bx1, by0, by1, cx, cy]: [Fq; 8] = fp.try_into().expect("16 words make 8 Fp");
    let a = G1Affine::new_unchecked(ax, ay);
    let b = G2Affine::new_unchecked(Fq2::new(bx0, bx1), Fq2::new(by0, by1));
    let c = G1Affine::new_unchecked(cx, cy);
    let g1_ok = |p: &G1Affine| p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve();
    if !(g1_ok(&a) && g1_ok(&c) && b.is_on_curve() && b.is_in_correct_subgroup_assuming_on_curve())
    {
        return Err("proof point is not on the BLS12-381 curve subgroup".into());
    }
    Ok(Proof { a, b, c })
}

/// One Fp from its (hi, lo) words.
fn fp_from_words(hi: &str, lo: &str) -> Result<Fq, String> {
    let mut bytes = [0u8; 64];
    for (word, out) in [hi, lo].into_iter().zip(bytes.chunks_mut(32)) {
        let digits = word.strip_prefix("0x").unwrap_or(word);
        if digits.len() > 64 {
            return Err(format!("proof word {word:?} exceeds 32 bytes"));
        }
        hex::decode_to_slice(format!("{digits:0>64}"), out)
            .map_err(|e| format!("proof word {word:?}: {e}"))?;
    }
    let (pad, be) = bytes.split_at(16);
    let fq = Fq::from_be_bytes_mod_order(be);
    if pad.iter().any(|&b| b != 0) || fq.into_bigint().to_bytes_be() != be {
        return Err(format!("proof words ({hi}, {lo}) are not a canonical Fp"));
    }
    Ok(fq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_serialize::CanonicalSerialize;

    fn empty_bundles() -> Vec<u8> {
        let mut out = Vec::new();
        Vec::<WitnessBundle>::new()
            .serialize_uncompressed(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn witness_header_accepts_bls12_381() {
        let bytes = [b"ZKWB".as_slice(), &[0x02], &empty_bundles()].concat();
        assert!(decode_witness_bundles(&bytes).unwrap().is_empty());
    }

    #[test]
    fn witness_header_rejects_another_curve() {
        let bytes = [b"ZKWB".as_slice(), &[0x01], &empty_bundles()].concat();
        let e = decode_witness_bundles(&bytes).unwrap_err();
        assert!(e.contains("curve id 0x01"), "{e}");
    }

    #[test]
    fn witness_header_rejects_untagged_bytes() {
        let e = decode_witness_bundles(&empty_bundles()).unwrap_err();
        assert!(e.contains("no ZKWB curve header"), "{e}");
    }

    /// Proof 0 of the contracts' `test/fixtures/bls12-381/1of1.json`, as
    /// `ProofComponents` (b = [x.c1, x.c0, y.c1, y.c0]).
    fn fixture_components() -> ProofComponents {
        let s = |v: &str| v.to_string();
        ProofComponents {
            a: [
                s("0x0fc1cd1a840b4ef24f58ec47dd5fc07b78db83bcd150d59a6c481fdbf233f668d9b7d4e254bbb8b35603a1f28d4894cd"),
                s("0x12f4aedf4f37ebff6fb1aa4f80551a527ed881c5e62f2ba42be9a39f9405571eb60d870f0ffbe4026a0a740fdaa5b8ff"),
            ],
            b: [
                s("0x18c19460d9b6c59de027eb91d86c1a811ba8c7864011bef5622f9a43816d03662bd4308eedd0f874837d83d90d2021e4"),
                s("0x0154061b200d45e4dbc3810cb70e5c2051bcf2f6fb628a14e1c0f3e3b09d0414670aba5f9283b93f3ff8bd8ff23d33bc"),
                s("0x13fa061fd96d4ca9ecea9dbd5b4cf2cd6071286f169ceec0630466b170bed903044db9c55734adbba73b01121e23a767"),
                s("0x1394f4d2aa4031203a2097b6dbe6b7df2a37601d26e088e844a7d9bf6257c21e3adf8d4edfa58e9d70fd594afd15d351"),
            ],
            c: [
                s("0x02ce68277c2b0eeef928756071b203d4d3b9713ce6138f43cd826b351a2a35fc434be7053aa557882beb345e79f07ad5"),
                s("0x0c5d6d3211faafbf30a27ed90dd10b10607df67aeb1bfe3aa4eefb492c753d2afddee695bfc084180903540d96297b22"),
            ],
        }
    }

    /// The same proof through the contracts' `encodeProof` (test/helpers/blsFixture.ts).
    const FIXTURE_WORDS: [&str; 16] = [
        "0x000000000000000000000000000000000fc1cd1a840b4ef24f58ec47dd5fc07b",
        "0x78db83bcd150d59a6c481fdbf233f668d9b7d4e254bbb8b35603a1f28d4894cd",
        "0x0000000000000000000000000000000012f4aedf4f37ebff6fb1aa4f80551a52",
        "0x7ed881c5e62f2ba42be9a39f9405571eb60d870f0ffbe4026a0a740fdaa5b8ff",
        "0x000000000000000000000000000000000154061b200d45e4dbc3810cb70e5c20",
        "0x51bcf2f6fb628a14e1c0f3e3b09d0414670aba5f9283b93f3ff8bd8ff23d33bc",
        "0x0000000000000000000000000000000018c19460d9b6c59de027eb91d86c1a81",
        "0x1ba8c7864011bef5622f9a43816d03662bd4308eedd0f874837d83d90d2021e4",
        "0x000000000000000000000000000000001394f4d2aa4031203a2097b6dbe6b7df",
        "0x2a37601d26e088e844a7d9bf6257c21e3adf8d4edfa58e9d70fd594afd15d351",
        "0x0000000000000000000000000000000013fa061fd96d4ca9ecea9dbd5b4cf2cd",
        "0x6071286f169ceec0630466b170bed903044db9c55734adbba73b01121e23a767",
        "0x0000000000000000000000000000000002ce68277c2b0eeef928756071b203d4",
        "0xd3b9713ce6138f43cd826b351a2a35fc434be7053aa557882beb345e79f07ad5",
        "0x000000000000000000000000000000000c5d6d3211faafbf30a27ed90dd10b10",
        "0x607df67aeb1bfe3aa4eefb492c753d2afddee695bfc084180903540d96297b22",
    ];

    #[test]
    fn proof_words_match_contract_encoding_and_round_trip() {
        let words = proof_words(&fixture_components());
        assert_eq!(words, FIXTURE_WORDS);
        let proof = proof_from_words(&words).unwrap();
        assert_eq!(ProofComponents::from(&proof), fixture_components());
    }

    /// [`proof_from_words`] error for the fixture proof with `edit` applied.
    fn reject(edit: impl FnOnce(&mut ProofComponents)) -> String {
        let mut p = fixture_components();
        edit(&mut p);
        proof_from_words(&proof_words(&p)).unwrap_err()
    }

    #[test]
    fn proof_from_words_rejects_malformed_words() {
        let words: Vec<String> = FIXTURE_WORDS.iter().map(|w| w.to_string()).collect();
        assert!(proof_from_words(&words[..15])
            .unwrap_err()
            .contains("16 words"));
        // A.x hi word wider than 128 bits.
        let mut wide = words.clone();
        wide[0] = format!("0x01{}", "0".repeat(62));
        assert!(proof_from_words(&wide)
            .unwrap_err()
            .contains("canonical Fp"));
        // A.x = p (BLS12-381 base field modulus).
        let p = "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";
        assert!(reject(|c| c.a[0] = p.into()).contains("canonical Fp"));
        // x + p: the same field element, still 48 bytes (contracts' Groth16Verifier.rejects.test.ts).
        let ax_p = "0x29c2df04bd8b358c9a7493fe20ab6d52dd52cf41c4d5e859d378f27ce8e4ec8cf863d4e1060fb8b31002a1f28d483f78";
        let bx1_p = "0x32c2a64b1336ac382b4393481bb7c7588020130b3396d1b4c9606ce4781df98a4a80308d9f24f8743d7c83d90d1fcc8f";
        let cy_p = "0x265e7f1c4b7a96597bbe268f511cb7e7c4f541ffdea110fa0c1fcdea2326334f1c8ae69471148417c302540d962925cd";
        assert!(reject(|c| c.a[0] = ax_p.into()).contains("canonical Fp"));
        assert!(reject(|c| c.b[0] = bx1_p.into()).contains("canonical Fp"));
        assert!(reject(|c| c.c[1] = cy_p.into()).contains("canonical Fp"));
        // A.y changed: off the curve.
        assert!(reject(|c| c.a[1] = format!("0x{}", "1".repeat(96))).contains("subgroup"));
    }

    #[test]
    fn proof_from_words_rejects_points_outside_the_subgroup() {
        // On the curve, not in the r-order subgroup: `nonSubgroupG1/G2` of the
        // contracts' script/verifier/bls12381.ts. G1 = (4, y), G2.x = 1 + u.
        let g1 = [
            "0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004",
            "0x0a989badd40d6212b33cffc3f3763e9bc760f988c9926b26da9dd85e928483446346b8ed00e1de5d5ea93e354abe706c",
        ];
        // [x.c1, x.c0, y.c1, y.c0], the `ProofComponents.b` order.
        let g2 = [
            "0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "0x1934ffa59d993a4bcbe529440126a8af9f7bff4bc127e15ab9f75688bf07e7157d06cb8933608b225495cba14be0d33d",
            "0x02066bca274eb64b2410222895b74acec54cf001baf6c7aeeff616820743dce87eddb1700e7a2d717dc4cea5582195e1",
        ];
        let g1 = g1.map(String::from);
        assert!(reject(|c| c.a = g1.clone()).contains("subgroup"));
        assert!(reject(|c| c.c = g1.clone()).contains("subgroup"));
        assert!(reject(|c| c.b = g2.map(String::from)).contains("subgroup"));
    }
}
