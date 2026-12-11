//! Groth16 over a release CRS bundle: load and hash-check the artifacts, prove
//! witness bundles from `witness_gen.wasm`, verify proofs.

use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};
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
                .get(1..=NUM_PUBLIC_INPUTS)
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
/// `Ok(false)` is a failed pairing check; `Err` means another count of inputs
/// or a verifier error.
pub fn verify(
    artifact: &ArtifactSet,
    proof: &Proof<E>,
    public_inputs: &[F],
) -> Result<bool, ApplicationError> {
    if public_inputs.len() != NUM_PUBLIC_INPUTS {
        return Err(ApplicationError::InvalidFormat(format!(
            "verify: expected {NUM_PUBLIC_INPUTS} public inputs, got {}",
            public_inputs.len()
        )));
    }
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
    /// An artifact failed to decode (for `ar1cs`, including its trailer
    /// checksum).
    #[error("{what} deserialize error: {message}")]
    Deserialize {
        /// Artifact name.
        what: &'static str,
        /// Decoder message.
        message: String,
    },
    /// The circuit or a key does not take exactly 8 public inputs. Groth16
    /// verification pairs inputs with the key's points without checking the
    /// count, so such a key ignores extra inputs and reads missing ones as 0.
    #[error("{what} takes {got} public inputs, expected {NUM_PUBLIC_INPUTS}")]
    PublicInputCount {
        /// Artifact name: `ar1cs`, `pk` or `pvk`.
        what: &'static str,
        /// Its count of public inputs.
        got: usize,
    },
    /// A manifest path that is not a relative path to a regular file inside
    /// the bundle directory: absolute, with `..`, through a symlink that
    /// leaves the directory, or a directory, FIFO or device.
    #[error("manifest path {path:?} is not a regular file inside the bundle")]
    UnsafePath {
        /// The path as the manifest gives it.
        path: String,
    },
    /// A file disagrees with its manifest hash.
    #[error("hash mismatch on {field}: expected {expected}, got {got}")]
    HashMismatch {
        /// Artifact name, or `ar1cs_blake3` for the `.ar1cs` body hash.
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
}

/// A loaded CRS bundle.
pub struct ArtifactSet {
    pk: ProvingKey<E>,
    pvk: PreparedVerifyingKey<E>,
    prepared_arcs: PreparedArcs<F>,
    /// `config.json` of the bundle.
    pub cfg: CircuitConfig,
}

impl ArtifactSet {
    /// Load every artifact in `manifest` from `dir`, checking each sha256 and
    /// the `.ar1cs` body hash against the manifest. Whether the manifest is
    /// the right one is the caller's to check (`loadRelease` checks it against
    /// the release's `SHA256SUMS`).
    pub fn load(manifest: &Manifest, dir: &Path) -> Result<Self, ArtifactError> {
        Ok(Self::load_with_timing(manifest, dir)?.0)
    }

    /// [`Self::load`] plus per-artifact timing.
    pub fn load_with_timing(
        manifest: &Manifest,
        dir: &Path,
    ) -> Result<(Self, ArtifactLoadTiming), ArtifactError> {
        let total_start = Instant::now();
        let mut timing = ArtifactLoadTiming::default();

        let artifacts = &manifest.artifacts;
        let start = Instant::now();
        let prepared_arcs = load_arcs(dir, &artifacts.ar1cs, &manifest.ar1cs_blake3)?;
        timing.ar1cs_ms = elapsed_ms(start);
        expect_public_inputs("ar1cs", prepared_arcs.num_instance_variables())?;

        let start = Instant::now();
        let pk = load_key_unchecked::<ProvingKey<E>>(dir, &artifacts.pk, "pk")?;
        timing.pk_ms = elapsed_ms(start);
        expect_public_inputs("pk", pk.vk.gamma_abc_g1.len())?;

        // vk.bin is checked like the others; proving and verifying use pk and pvk.
        let start = Instant::now();
        load_key_unchecked::<VerifyingKey<E>>(dir, &artifacts.vk, "vk")?;
        timing.vk_ms = elapsed_ms(start);

        let start = Instant::now();
        let pvk = load_key_unchecked::<PreparedVerifyingKey<E>>(dir, &artifacts.pvk, "pvk")?;
        timing.pvk_ms = elapsed_ms(start);
        expect_public_inputs("pvk", pvk.vk.gamma_abc_g1.len())?;

        let start = Instant::now();
        let cfg = load_circuit_config(manifest, dir)?;
        timing.circuit_config_ms = elapsed_ms(start);

        if let Some(entry) = artifacts.evm_verifier.as_ref() {
            let start = Instant::now();
            read_hashed(dir, entry, "evm_verifier", |_| Ok(()))?;
            timing.evm_verifier_ms = elapsed_ms(start);
        }

        timing.total_ms = elapsed_ms(total_start);

        Ok((
            Self {
                pk,
                pvk,
                prepared_arcs,
                cfg,
            },
            timing,
        ))
    }
}

/// Read the bundle's `config.json` as the manifest names it, checked against
/// its sha256, without loading the keys.
pub fn load_circuit_config(
    manifest: &Manifest,
    dir: &Path,
) -> Result<CircuitConfig, ArtifactError> {
    read_hashed(
        dir,
        &manifest.artifacts.circuit_config,
        "circuit_config",
        |r| serde_json::from_reader(r).map_err(|e| e.to_string()),
    )
}

/// `instance_len` counts the leading constant 1.
fn expect_public_inputs(what: &'static str, instance_len: usize) -> Result<(), ArtifactError> {
    if instance_len == NUM_PUBLIC_INPUTS + 1 {
        return Ok(());
    }
    Err(ArtifactError::PublicInputCount {
        what,
        got: instance_len.saturating_sub(1),
    })
}

fn io_err(path: &Path, source: std::io::Error) -> ArtifactError {
    ArtifactError::Io {
        path: path.to_path_buf(),
        source,
    }
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn read_hashed<T>(
    dir: &Path,
    entry: &ArtifactEntry,
    what: &'static str,
    decode: impl FnOnce(&mut HashingReader<BufReader<File>>) -> Result<T, String>,
) -> Result<T, ArtifactError> {
    let (path, file) = open_artifact(dir, &entry.path)?;
    let mut reader = HashingReader {
        inner: BufReader::with_capacity(1 << 20, file),
        hasher: Sha256::new(),
    };
    let value = decode(&mut reader);
    std::io::copy(&mut reader, &mut std::io::sink()).map_err(|e| io_err(&path, e))?;
    let got = hex::encode(reader.hasher.finalize());
    if got != entry.sha256 {
        return Err(ArtifactError::HashMismatch {
            field: what,
            expected: entry.sha256.clone(),
            got,
        });
    }
    value.map_err(|message| ArtifactError::Deserialize { what, message })
}

/// Open `relative` under `dir` only as a regular file inside `dir`. The type
/// is checked before opening, as opening a FIFO blocks, and again on the
/// handle.
fn open_artifact(dir: &Path, relative: &str) -> Result<(PathBuf, File), ArtifactError> {
    let unsafe_path = || ArtifactError::UnsafePath {
        path: relative.to_string(),
    };
    if !Path::new(relative)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(unsafe_path());
    }
    let path = dir.join(relative);
    let root = fs::canonicalize(dir).map_err(|e| io_err(dir, e))?;
    let resolved = fs::canonicalize(&path).map_err(|e| io_err(&path, e))?;
    let is_file = |meta: std::io::Result<fs::Metadata>| meta.is_ok_and(|m| m.is_file());
    if !resolved.starts_with(&root) || !is_file(fs::metadata(&resolved)) {
        return Err(unsafe_path());
    }
    let file = File::open(&resolved).map_err(|e| io_err(&path, e))?;
    if !is_file(file.metadata()) {
        return Err(unsafe_path());
    }
    Ok((path, file))
}

fn load_arcs(
    dir: &Path,
    entry: &ArtifactEntry,
    expected_body_blake3_hex: &str,
) -> Result<PreparedArcs<F>, ArtifactError> {
    let arcs = read_hashed(dir, entry, "ar1cs", |r| {
        ArcsFile::<F>::read(r).map_err(|e| e.to_string())
    })?;
    let body_blake3_hex = hex::encode(arcs.body_blake3());
    if body_blake3_hex != expected_body_blake3_hex {
        return Err(ArtifactError::HashMismatch {
            field: "ar1cs_blake3",
            expected: expected_body_blake3_hex.to_string(),
            got: body_blake3_hex,
        });
    }
    Ok(arcs.prepare())
}

fn load_key_unchecked<T: CanonicalDeserialize>(
    dir: &Path,
    entry: &ArtifactEntry,
    what: &'static str,
) -> Result<T, ArtifactError> {
    read_hashed(dir, entry, what, |r| {
        T::deserialize_uncompressed_unchecked(r).map_err(|e| e.to_string())
    })
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1_000.0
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

    const CONFIG_JSON: &str = r#"{"max_jwt_b64_len":0,"max_payload_b64_len":0,"max_aud_len":0,
        "max_exp_len":0,"max_iss_len":0,"max_nonce_len":0,"max_sub_len":0,"n":1,"k":1,
        "tree_height":0,"num_audience_limit":1,"claims":[],"forbidden_string":""}"#;

    fn setup(n: usize) -> (ProvingKey<E>, ArcsFile<F>) {
        let pk =
            Groth16::<E>::generate_random_parameters_with_reduction(PublicInputs(n), &mut OsRng)
                .unwrap();
        let cs = ConstraintSystem::<F>::new_ref();
        cs.set_optimization_goal(OptimizationGoal::Constraints);
        cs.set_mode(SynthesisMode::Setup);
        PublicInputs(n).generate_constraints(cs.clone()).unwrap();
        cs.finalize();
        let matrices = ConstraintMatrices::from_cs(&cs).unwrap();
        (
            pk,
            ArcsFile::from_matrices(CurveId::Bls12_381, &matrices).unwrap(),
        )
    }

    fn artifact(n: usize) -> ArtifactSet {
        let (pk, arcs) = setup(n);
        ArtifactSet {
            pvk: prepare_verifying_key(&pk.vk),
            pk,
            prepared_arcs: arcs.prepare(),
            cfg: serde_json::from_str(CONFIG_JSON).unwrap(),
        }
    }

    fn fields(values: &[u64]) -> Vec<F> {
        values.iter().map(|&v| F::from(v)).collect()
    }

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
    fn verify_takes_exactly_eight_public_inputs() {
        let set = artifact(8);
        let assignment = [vec![F::one()], fields(&A)].concat();
        let proof = prove_with_mode::<E, _>(
            &set.pk,
            &set.prepared_arcs,
            &assignment,
            &mut OsRng,
            PreflightMode::Strict,
        )
        .unwrap();
        assert!(verify(&set, &proof, &fields(&A)).unwrap());
        let nine = fields(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        for inputs in [nine, fields(&A[..7])] {
            let r = verify(&set, &proof, &inputs);
            assert!(
                matches!(r, Err(ApplicationError::InvalidFormat(_))),
                "{r:?}"
            );
        }
    }

    fn uncompressed<T: CanonicalSerialize>(value: &T) -> Vec<u8> {
        let mut out = Vec::new();
        value.serialize_uncompressed(&mut out).unwrap();
        out
    }

    fn write_bundle(pk: &ProvingKey<E>, arcs: &ArcsFile<F>) -> (PathBuf, Manifest) {
        let dir = std::env::temp_dir().join(format!(
            "zkap-core-bundle-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut ar1cs = Vec::new();
        arcs.write(&mut ar1cs).unwrap();
        let files = [
            ("ar1cs", "circuit.ar1cs", ar1cs),
            ("pk", "pk.bin", uncompressed(pk)),
            ("vk", "vk.bin", uncompressed(&pk.vk)),
            (
                "pvk",
                "pvk.bin",
                uncompressed(&prepare_verifying_key(&pk.vk)),
            ),
            (
                "circuit_config",
                "config.json",
                CONFIG_JSON.as_bytes().to_vec(),
            ),
        ];
        let mut artifacts = serde_json::Map::new();
        for (key, path, bytes) in files {
            std::fs::write(dir.join(path), &bytes).unwrap();
            artifacts.insert(
                key.into(),
                serde_json::json!({
                    "path": path,
                    "sha256": hex::encode(Sha256::digest(&bytes)),
                    "size": bytes.len(),
                    "kind": "test",
                }),
            );
        }
        let manifest = serde_json::from_value(serde_json::json!({
            "manifest_version": "1",
            "circuit_id": "test",
            "circuit_tag": "test",
            "curve": "bls12-381",
            "proof_system": "groth16",
            "ar1cs_blake3": hex::encode(arcs.body_blake3()),
            "shape": {"num_instance": 9, "num_witness": 0, "num_constraints": 8},
            "public_input_names": [],
            "artifacts": artifacts,
            "setup_provenance": {"kind": "os-rng"},
            "toxic_waste_disclosure": {"kind": "test", "trust_model": "test"},
            "build": {
                "circuit_repo": "test",
                "circuit_commit": "test",
                "ark_ar1cs_rev": "test",
                "rustc": "test",
                "built_at": "test"
            }
        }))
        .unwrap();
        (dir, manifest)
    }

    #[test]
    fn loads_a_bundle_written_to_disk() {
        let (pk, arcs) = setup(8);
        let (dir, manifest) = write_bundle(&pk, &arcs);
        let set = ArtifactSet::load(&manifest, &dir).unwrap();
        assert_eq!(set.pvk.vk, pk.vk);
        let r = prove_bundles(&set, vec![bundle(&A, &A)]).unwrap();
        assert_eq!(r.proofs.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_a_bundle_that_does_not_take_eight_public_inputs() {
        let (pk, arcs) = setup(8);
        let mut short = pk.clone();
        short.vk.gamma_abc_g1.pop();
        let swaps = [
            ("pk", uncompressed(&short)),
            ("pvk", uncompressed(&prepare_verifying_key(&short.vk))),
        ];
        for (key, bytes) in swaps {
            let (dir, mut manifest) = write_bundle(&pk, &arcs);
            let entry = match key {
                "pk" => &mut manifest.artifacts.pk,
                _ => &mut manifest.artifacts.pvk,
            };
            std::fs::write(dir.join(&entry.path), &bytes).unwrap();
            entry.sha256 = hex::encode(Sha256::digest(&bytes));
            let e = ArtifactSet::load(&manifest, &dir).err();
            assert!(
                matches!(e, Some(ArtifactError::PublicInputCount { got: 7, .. })),
                "{key}: {e:?}"
            );
            std::fs::remove_dir_all(dir).unwrap();
        }

        let (pk, arcs) = setup(2);
        let (dir, manifest) = write_bundle(&pk, &arcs);
        let e = ArtifactSet::load(&manifest, &dir).err();
        assert!(
            matches!(
                e,
                Some(ArtifactError::PublicInputCount {
                    what: "ar1cs",
                    got: 2
                })
            ),
            "{e:?}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn load_error_within_a_minute(manifest: Manifest, dir: PathBuf) -> Option<ArtifactError> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(ArtifactSet::load(&manifest, &dir).err()));
        rx.recv_timeout(std::time::Duration::from_secs(60))
            .expect("ArtifactSet::load blocked")
    }

    #[cfg(unix)]
    #[test]
    fn opens_manifest_paths_only_as_regular_files_inside_the_bundle() {
        let (pk, arcs) = setup(8);
        let (dir, manifest) = write_bundle(&pk, &arcs);
        let outside = dir.with_extension("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let target = outside.join("Groth16Verifier.sol");
        std::fs::write(&target, b"sol").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link.sol")).unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        let fifo = dir.join("fifo.sol");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());

        let parent_relative = format!(
            "../{}/Groth16Verifier.sol",
            outside.file_name().unwrap().to_str().unwrap()
        );
        for path in [
            target.to_str().unwrap(),
            &parent_relative,
            "link.sol",
            "sub",
            "",
            "fifo.sol",
        ] {
            let mut manifest = manifest.clone();
            manifest.artifacts.evm_verifier = Some(ArtifactEntry {
                path: path.to_string(),
                sha256: hex::encode(Sha256::digest(b"sol")),
                size: 3,
                kind: "test".into(),
                schema_owner: None,
                schema_ref: None,
            });
            let e = load_error_within_a_minute(manifest, dir.clone());
            assert!(
                matches!(e, Some(ArtifactError::UnsafePath { .. })),
                "{path:?}: {e:?}"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn rejects_an_artifact_that_does_not_match_the_manifest() {
        let (pk, arcs) = setup(8);
        let (other, _) = setup(8);
        let (dir, manifest) = write_bundle(&pk, &arcs);
        std::fs::write(dir.join("vk.bin"), uncompressed(&other.vk)).unwrap();
        let e = ArtifactSet::load(&manifest, &dir).err().unwrap();
        assert!(matches!(e, ArtifactError::HashMismatch { .. }), "{e}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
