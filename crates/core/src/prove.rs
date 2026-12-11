//! Groth16 over a release CRS bundle: load and hash-check the artifacts, prove
//! witness bundles from `witness_gen.wasm`, verify proofs.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

use ark_ar1cs::{format::ArcsFile, prove_with_mode, PreflightMode, PreparedArcs};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::rngs::OsRng;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::codec::field_to_hex;
use crate::manifest::{ArtifactEntry, Manifest};
use crate::{ApplicationError, CircuitConfig, E, F};

/// One credential's witness as `witness_gen.wasm` emits it. Public inputs:
/// `[hanchor, h_a, root, h_sign_user_op, jwt_exp, partial_rhs, lhs, h_aud_list]`.
#[derive(Debug, Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct WitnessBundle {
    /// Full wire assignment.
    pub full_assignment: Vec<F>,
    /// The 8 public inputs.
    pub public_inputs: Vec<F>,
}

/// Proof points as hex: `a`, `c` are `[x, y]`; `b` is
/// `[x.c1, x.c0, y.c1, y.c0]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofComponents {
    /// G1 `a`.
    pub a: [String; 2],
    /// G2 `b`.
    pub b: [String; 4],
    /// G1 `c`.
    pub c: [String; 2],
}

impl From<&Proof<E>> for ProofComponents {
    fn from(proof: &Proof<E>) -> Self {
        let Proof { a, b, c } = proof;
        ProofComponents {
            a: [field_to_hex(a.x), field_to_hex(a.y)],
            b: [
                field_to_hex(b.x.c1),
                field_to_hex(b.x.c0),
                field_to_hex(b.y.c1),
                field_to_hex(b.y.c0),
            ],
            c: [field_to_hex(c.x), field_to_hex(c.y)],
        }
    }
}

/// Public inputs per proof: `[hanchor, h_a, root, h_sign_user_op, jwt_exp,
/// partial_rhs, lhs, h_aud_list]`.
const NUM_PUBLIC_INPUTS: usize = 8;

/// Indices of the public inputs every proof of a batch shares.
const SHARED_INPUTS: [usize; 6] = [0, 1, 2, 3, 6, 7];

/// Public inputs equal across the batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedPublicInputs {
    /// Index 0.
    pub hanchor: String,
    /// Index 1.
    pub h_a: String,
    /// Index 2.
    pub root: String,
    /// Index 3.
    pub h_sign_user_op: String,
    /// Index 6.
    pub lhs: String,
    /// Index 7.
    pub h_aud_list: String,
}

/// Proofs in bundle order, with the per-proof public inputs 4 and 5 as
/// parallel columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProveResponse {
    /// One proof per bundle.
    pub proofs: Vec<ProofComponents>,
    /// Shared public inputs.
    pub shared_public_inputs: SharedPublicInputs,
    /// Public input 4 per proof.
    pub jwt_exp: Vec<String>,
    /// Public input 5 per proof.
    pub verification_rhs: Vec<String>,
}

impl ProveResponse {
    /// Fails on an empty batch and on proofs whose shared inputs differ.
    fn new(proved: &[(Proof<E>, [F; NUM_PUBLIC_INPUTS])]) -> Result<Self, ApplicationError> {
        let Some((_, first)) = proved.first() else {
            return Err(ApplicationError::InvalidFormat(
                "prove_bundles: no witness bundles to prove".into(),
            ));
        };
        if let Some(i) = proved
            .iter()
            .position(|(_, inputs)| SHARED_INPUTS.iter().any(|&j| inputs[j] != first[j]))
        {
            return Err(ApplicationError::ProofGenerationFailed(format!(
                "proof {i} does not share public inputs {SHARED_INPUTS:?} with proof 0"
            )));
        }
        Ok(Self {
            proofs: proved
                .iter()
                .map(|(p, _)| ProofComponents::from(p))
                .collect(),
            shared_public_inputs: SharedPublicInputs {
                hanchor: field_to_hex(first[0]),
                h_a: field_to_hex(first[1]),
                root: field_to_hex(first[2]),
                h_sign_user_op: field_to_hex(first[3]),
                lhs: field_to_hex(first[6]),
                h_aud_list: field_to_hex(first[7]),
            },
            jwt_exp: proved.iter().map(|(_, v)| field_to_hex(v[4])).collect(),
            verification_rhs: proved.iter().map(|(_, v)| field_to_hex(v[5])).collect(),
        })
    }
}

/// Prove every bundle (rayon-parallel, order kept) against the loaded proving
/// key, verifying each proof against `pk.vk` before returning it. The public
/// inputs reported are the ones each proof was verified against,
/// `full_assignment[1..=8]`; a bundle whose `public_inputs` say otherwise is
/// rejected.
pub fn prove_bundles(
    artifact: &ArtifactSet,
    bundles: Vec<WitnessBundle>,
) -> Result<ProveResponse, ApplicationError> {
    let num_instance = artifact.prepared_arcs.num_instance_variables();
    if num_instance != NUM_PUBLIC_INPUTS + 1 {
        return Err(ApplicationError::ProofGenerationFailed(format!(
            "circuit has {} public inputs, expected {NUM_PUBLIC_INPUTS}",
            num_instance.saturating_sub(1)
        )));
    }
    let proved = bundles
        .into_par_iter()
        .enumerate()
        .map(|(i, bundle)| {
            let proof = prove_with_mode::<E, _>(
                &artifact.pk,
                &artifact.prepared_arcs,
                &bundle.full_assignment,
                &mut OsRng,
                PreflightMode::VerifyAfter,
            )
            .map_err(|e| {
                ApplicationError::ProofGenerationFailed(format!("ark_ar1cs::prove_with_mode: {e}"))
            })?;
            let inputs: [F; NUM_PUBLIC_INPUTS] = bundle
                .full_assignment
                .get(1..num_instance)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    ApplicationError::ProofGenerationFailed(format!(
                        "witness bundle {i}: assignment has no {NUM_PUBLIC_INPUTS} public inputs"
                    ))
                })?;
            if bundle.public_inputs != inputs {
                return Err(ApplicationError::ProofGenerationFailed(format!(
                    "witness bundle {i}: public_inputs differ from the proven assignment"
                )));
            }
            Ok((proof, inputs))
        })
        .collect::<Result<Vec<_>, ApplicationError>>()?;
    ProveResponse::new(&proved)
}

/// Groth16-verify `proof` against the 8 public inputs (no leading 1).
/// `Ok(false)` is a failed pairing check; `Err` means the verifier errored.
pub fn verify(
    artifact: &ArtifactSet,
    proof: &Proof<E>,
    public_inputs: &[F],
) -> Result<bool, ApplicationError> {
    Groth16::<E>::verify_proof(&artifact.pvk, proof, public_inputs).map_err(|e| {
        ApplicationError::ProofGenerationFailed(format!("ark_groth16::verify_proof: {e}"))
    })
}

/// Why loading a bundle failed.
#[derive(Debug, Error)]
pub enum ArtifactError {
    /// Reading `path` failed.
    #[error("io error reading {path}: {source}")]
    Io {
        /// File that failed.
        path: PathBuf,
        /// OS error.
        #[source]
        source: std::io::Error,
    },
    /// `circuit.ar1cs` failed format or checksum validation.
    #[error("circuit.ar1cs parse error: {0}")]
    ArcsFormat(String),
    /// A key or `config.json` failed to decode.
    #[error("{what} deserialize error: {message}")]
    Deserialize {
        /// Artifact name.
        what: &'static str,
        /// Decoder message.
        message: String,
    },
    /// A file disagrees with its manifest hash.
    #[error("hash mismatch on {field}: expected {expected}, got {got}")]
    HashMismatch {
        /// Manifest field.
        field: &'static str,
        /// Manifest value.
        expected: String,
        /// Computed value.
        got: String,
    },
}

/// Wall-clock milliseconds spent per artifact while loading.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArtifactLoadTiming {
    /// Whole load.
    pub total_ms: f64,
    /// `circuit.ar1cs`.
    pub ar1cs_ms: f64,
    /// `pk.bin`.
    pub pk_ms: f64,
    /// `vk.bin`.
    pub vk_ms: f64,
    /// `pvk.bin`.
    pub pvk_ms: f64,
    /// `config.json`.
    pub circuit_config_ms: f64,
    /// `Groth16Verifier.sol` hash check.
    pub evm_verifier_ms: f64,
    /// Optional unverified `witness_gen.wasm` in the bundle directory.
    pub witness_gen_wasm_ms: f64,
}

/// A loaded CRS bundle.
pub struct ArtifactSet {
    pk: ProvingKey<E>,
    pvk: PreparedVerifyingKey<E>,
    prepared_arcs: PreparedArcs<F>,
    /// `config.json` of the bundle.
    pub cfg: CircuitConfig,
    /// `<dir>/witness_gen.wasm` bytes when present. Not a manifest artifact
    /// and not hash-checked.
    pub witness_gen_wasm: Option<Vec<u8>>,
}

impl ArtifactSet {
    /// Load every artifact in `manifest` from `dir`, checking each sha256 and
    /// the `.ar1cs` body hash against the manifest. The manifest itself is
    /// trusted as given; its signature is not checked.
    pub fn load_unsigned(manifest: &Manifest, dir: &Path) -> Result<Self, ArtifactError> {
        Ok(Self::load_unsigned_with_timing(manifest, dir)?.0)
    }

    /// [`Self::load_unsigned`] plus per-artifact timing.
    pub fn load_unsigned_with_timing(
        manifest: &Manifest,
        dir: &Path,
    ) -> Result<(Self, ArtifactLoadTiming), ArtifactError> {
        let total_start = Instant::now();
        let mut timing = ArtifactLoadTiming::default();

        let start = Instant::now();
        let prepared_arcs = load_arcs(dir, &manifest.artifacts.ar1cs, &manifest.ar1cs_blake3)?;
        timing.ar1cs_ms = elapsed_ms(start);

        let start = Instant::now();
        let pk = load_canonical::<ProvingKey<E>>(dir, &manifest.artifacts.pk, "pk")?;
        timing.pk_ms = elapsed_ms(start);

        // vk.bin is checked like the others; proving and verifying use pk and pvk.
        let start = Instant::now();
        load_canonical::<VerifyingKey<E>>(dir, &manifest.artifacts.vk, "vk")?;
        timing.vk_ms = elapsed_ms(start);

        let start = Instant::now();
        let pvk = load_canonical::<PreparedVerifyingKey<E>>(dir, &manifest.artifacts.pvk, "pvk")?;
        timing.pvk_ms = elapsed_ms(start);

        let start = Instant::now();
        let cfg = load_circuit_config(dir, &manifest.artifacts.circuit_config)?;
        timing.circuit_config_ms = elapsed_ms(start);

        if let Some(entry) = manifest.artifacts.evm_verifier.as_ref() {
            let start = Instant::now();
            verify_sha256(dir, entry, "artifacts.evm_verifier.sha256")?;
            timing.evm_verifier_ms = elapsed_ms(start);
        }

        let start = Instant::now();
        let wg_path = dir.join("witness_gen.wasm");
        let witness_gen_wasm = if wg_path.is_file() {
            Some(std::fs::read(&wg_path).map_err(|e| io_err(&wg_path, e))?)
        } else {
            None
        };
        timing.witness_gen_wasm_ms = elapsed_ms(start);
        timing.total_ms = elapsed_ms(total_start);

        Ok((
            Self {
                pk,
                pvk,
                prepared_arcs,
                cfg,
                witness_gen_wasm,
            },
            timing,
        ))
    }
}

fn io_err(path: &Path, source: std::io::Error) -> ArtifactError {
    ArtifactError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn load_circuit_config(dir: &Path, entry: &ArtifactEntry) -> Result<CircuitConfig, ArtifactError> {
    let path = dir.join(&entry.path);
    let bytes = std::fs::read(&path).map_err(|e| io_err(&path, e))?;
    let sha_hex = hex::encode(Sha256::digest(&bytes));
    if sha_hex != entry.sha256 {
        return Err(ArtifactError::HashMismatch {
            field: "artifacts.circuit_config.sha256",
            expected: entry.sha256.clone(),
            got: sha_hex,
        });
    }
    serde_json::from_slice(&bytes).map_err(|e| ArtifactError::Deserialize {
        what: "circuit_config",
        message: format!("{e}"),
    })
}

fn load_arcs(
    dir: &Path,
    entry: &ArtifactEntry,
    expected_body_blake3_hex: &str,
) -> Result<PreparedArcs<F>, ArtifactError> {
    let path = dir.join(&entry.path);
    verify_sha256(dir, entry, "artifacts.ar1cs.sha256")?;

    // Parsing verifies the 32-byte trailer against the body, so the trailer
    // is the body hash; streaming from disk avoids buffering the whole file.
    let file = File::open(&path).map_err(|e| io_err(&path, e))?;
    let arcs = ArcsFile::<F>::read_seek(&mut BufReader::new(file))
        .map_err(|e| ArtifactError::ArcsFormat(format!("{e}")))?;
    let body_blake3_hex = hex::encode(read_ar1cs_trailer(&path)?);
    if body_blake3_hex != expected_body_blake3_hex {
        return Err(ArtifactError::HashMismatch {
            field: "ar1cs_blake3",
            expected: expected_body_blake3_hex.to_string(),
            got: body_blake3_hex,
        });
    }
    Ok(arcs.prepare())
}

/// Hash-check, then decode without subgroup checks: the sha256 already binds
/// the bytes to the manifest, and a wrong key fails at prove/verify.
fn load_canonical<T: CanonicalDeserialize>(
    dir: &Path,
    entry: &ArtifactEntry,
    what: &'static str,
) -> Result<T, ArtifactError> {
    let field = match what {
        "pk" => "artifacts.pk.sha256",
        "vk" => "artifacts.vk.sha256",
        _ => "artifacts.pvk.sha256",
    };
    verify_sha256(dir, entry, field)?;
    let path = dir.join(&entry.path);
    let file = File::open(&path).map_err(|e| io_err(&path, e))?;
    T::deserialize_uncompressed_unchecked(&mut BufReader::new(file)).map_err(|e| {
        ArtifactError::Deserialize {
            what,
            message: format!("{e}"),
        }
    })
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1_000.0
}

fn verify_sha256(
    dir: &Path,
    entry: &ArtifactEntry,
    field: &'static str,
) -> Result<(), ArtifactError> {
    let path = dir.join(&entry.path);
    let file = File::open(&path).map_err(|e| io_err(&path, e))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 1024 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| io_err(&path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha_hex = hex::encode(hasher.finalize());
    if sha_hex != entry.sha256 {
        return Err(ArtifactError::HashMismatch {
            field,
            expected: entry.sha256.clone(),
            got: sha_hex,
        });
    }
    Ok(())
}

fn read_ar1cs_trailer(path: &Path) -> Result<[u8; 32], ArtifactError> {
    let mut file = File::open(path).map_err(|e| io_err(path, e))?;
    let len = file.metadata().map_err(|e| io_err(path, e))?.len();
    if len < 32 {
        return Err(ArtifactError::ArcsFormat(
            "file too short to contain checksum trailer".into(),
        ));
    }
    file.seek(SeekFrom::End(-32)).map_err(|e| io_err(path, e))?;
    let mut trailer = [0u8; 32];
    file.read_exact(&mut trailer).map_err(|e| io_err(path, e))?;
    Ok(trailer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ar1cs::format::{ArcsFile, ConstraintMatrices, CurveId};
    use ark_ff::{One, Zero};
    use ark_groth16::prepare_verifying_key;
    use ark_relations::gr1cs::{
        ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, OptimizationGoal,
        SynthesisError, SynthesisMode, Variable,
    };

    /// `n` public inputs, each bound by `x * 1 = x`.
    struct PublicInputs(usize);

    impl ConstraintSynthesizer<F> for PublicInputs {
        fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
            for _ in 0..self.0 {
                let x = cs.new_input_variable(|| Ok(F::zero()))?;
                cs.enforce_r1cs_constraint(|| x.into(), || Variable::One.into(), || x.into())?;
            }
            Ok(())
        }
    }

    /// A real Groth16 setup of [`PublicInputs`] with `n` inputs.
    fn artifact(n: usize) -> ArtifactSet {
        let pk =
            Groth16::<E>::generate_random_parameters_with_reduction(PublicInputs(n), &mut OsRng)
                .unwrap();
        let cs = ConstraintSystem::<F>::new_ref();
        cs.set_optimization_goal(OptimizationGoal::Constraints);
        cs.set_mode(SynthesisMode::Setup);
        PublicInputs(n).generate_constraints(cs.clone()).unwrap();
        cs.finalize();
        let matrices = ConstraintMatrices::from_cs(&cs).unwrap();
        let arcs = ArcsFile::from_matrices(CurveId::Bls12_381, &matrices).unwrap();
        let cfg = serde_json::from_str(
            r#"{"max_jwt_b64_len":0,"max_payload_b64_len":0,"max_aud_len":0,"max_exp_len":0,
                "max_iss_len":0,"max_nonce_len":0,"max_sub_len":0,"n":1,"k":1,"tree_height":0,
                "num_audience_limit":1,"claims":[],"forbidden_string":""}"#,
        )
        .unwrap();
        ArtifactSet {
            pvk: prepare_verifying_key(&pk.vk),
            pk,
            prepared_arcs: arcs.prepare(),
            cfg,
            witness_gen_wasm: None,
        }
    }

    fn fields(values: &[u64]) -> Vec<F> {
        values.iter().map(|&v| F::from(v)).collect()
    }

    /// A bundle whose assignment carries `inputs` and which reports `reported`.
    fn bundle(inputs: &[u64], reported: &[u64]) -> WitnessBundle {
        WitnessBundle {
            full_assignment: [vec![F::one()], fields(inputs)].concat(),
            public_inputs: fields(reported),
        }
    }

    fn hex(v: u64) -> String {
        field_to_hex(F::from(v))
    }

    const A: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    const B: [u64; 8] = [1, 2, 3, 4, 50, 60, 7, 8];

    #[test]
    fn reports_the_inputs_each_proof_was_verified_against() {
        let r = prove_bundles(&artifact(8), vec![bundle(&A, &A), bundle(&B, &B)]).unwrap();
        assert_eq!(r.proofs.len(), 2);
        assert_eq!(
            r.shared_public_inputs,
            SharedPublicInputs {
                hanchor: hex(1),
                h_a: hex(2),
                root: hex(3),
                h_sign_user_op: hex(4),
                lhs: hex(7),
                h_aud_list: hex(8),
            }
        );
        assert_eq!(r.jwt_exp, [hex(5), hex(50)]);
        assert_eq!(r.verification_rhs, [hex(6), hex(60)]);
    }

    #[test]
    fn rejects_a_bundle_whose_reported_inputs_are_not_the_proven_ones() {
        let lie = [9, 2, 3, 4, 5, 6, 7, 8];
        let r = prove_bundles(&artifact(8), vec![bundle(&A, &lie)]);
        assert!(
            matches!(r, Err(ApplicationError::ProofGenerationFailed(_))),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_proofs_that_do_not_share_the_shared_inputs() {
        let other_root = [1, 2, 33, 4, 5, 6, 7, 8];
        let r = prove_bundles(
            &artifact(8),
            vec![bundle(&A, &A), bundle(&other_root, &other_root)],
        );
        assert!(
            matches!(r, Err(ApplicationError::ProofGenerationFailed(_))),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_an_empty_batch() {
        let r = prove_bundles(&artifact(8), vec![]);
        assert!(
            matches!(r, Err(ApplicationError::InvalidFormat(_))),
            "{r:?}"
        );
    }

    #[test]
    fn rejects_a_circuit_without_eight_public_inputs() {
        let r = prove_bundles(&artifact(2), vec![bundle(&[1, 2], &[1, 2])]);
        assert!(
            matches!(r, Err(ApplicationError::ProofGenerationFailed(_))),
            "{r:?}"
        );
    }
}
