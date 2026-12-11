//! `manifest.json` of a CRS bundle, and the `witness_gen.json` sidecar of the
//! separately shipped `witness_gen.wasm`. Every non-optional field must be
//! present even where the SDK never reads it; fields the SDK does not know,
//! such as a `signature` older releases carry, are ignored.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Per-shape `manifest.json`. Hashes are lowercase hex without `0x`.
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    /// Schema version.
    pub manifest_version: String,
    /// Circuit identifier.
    pub circuit_id: String,
    /// `{circuit_id}__{first 8 hex of sha256(config)}`.
    pub circuit_tag: String,
    /// Curve name.
    pub curve: String,
    /// Proof system.
    pub proof_system: String,
    /// `body_blake3` of `circuit.ar1cs`; the CRS shape identity.
    pub ar1cs_blake3: String,
    /// Constraint-system counts.
    pub shape: Shape,
    /// Public-input names in allocation order.
    pub public_input_names: Vec<String>,
    /// Artifact files.
    pub artifacts: Artifacts,
    /// Setup randomness provenance.
    pub setup_provenance: SetupProvenance,
    /// Trust-model disclosure.
    pub toxic_waste_disclosure: ToxicWasteDisclosure,
    /// Build metadata.
    pub build: BuildMetadata,
}

/// Constraint-system counts.
#[derive(Debug, Clone, Deserialize)]
pub struct Shape {
    /// Instance variables, constant-1 wire included.
    pub num_instance: u64,
    /// Witness variables.
    pub num_witness: u64,
    /// Constraints.
    pub num_constraints: u64,
}

/// Artifact files of the bundle.
#[derive(Debug, Clone, Deserialize)]
pub struct Artifacts {
    /// `circuit.ar1cs`.
    pub ar1cs: ArtifactEntry,
    /// `pk.bin`.
    pub pk: ArtifactEntry,
    /// `vk.bin`.
    pub vk: ArtifactEntry,
    /// `pvk.bin`.
    pub pvk: ArtifactEntry,
    /// `Groth16Verifier.sol`, optional.
    pub evm_verifier: Option<ArtifactEntry>,
    /// `config.json`.
    pub circuit_config: ArtifactEntry,
}

/// One artifact file.
#[derive(Debug, Clone, Deserialize)]
pub struct ArtifactEntry {
    /// Path relative to the manifest directory.
    pub path: String,
    /// SHA-256, lowercase hex.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// Classification.
    pub kind: String,
    /// Schema owner of `circuit_config`.
    pub schema_owner: Option<String>,
    /// Schema reference of `circuit_config`.
    pub schema_ref: Option<String>,
}

/// Setup randomness provenance, tagged by `kind`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SetupProvenance {
    /// OS randomness.
    OsRng,
    /// Deterministic seed.
    Seed {
        /// Hex seed.
        seed: String,
    },
    /// Powers-of-Tau plus phase-2 ceremony.
    Ceremony {
        /// Powers-of-Tau reference.
        ptau: PtauRef,
        /// Phase-2 contributions.
        phase2_attestations: Vec<Phase2Attestation>,
    },
}

/// Powers-of-Tau reference.
#[derive(Debug, Clone, Deserialize)]
pub struct PtauRef {
    /// Source URL or path.
    pub source: String,
    /// SHA-256 of the `.ptau` file.
    pub sha256: String,
    /// Maximum degree exponent.
    pub max_power: u32,
    /// Post-accumulator hash.
    pub accumulator_hash: String,
}

/// One phase-2 contribution.
#[derive(Debug, Clone, Deserialize)]
pub struct Phase2Attestation {
    /// Contributor identifier.
    pub contributor_id: String,
    /// Contribution hash.
    pub contribution_hash: String,
    /// Contribution public key.
    pub public_key: ContributionPublicKeyJson,
    /// RFC3339 timestamp.
    pub timestamp: String,
    /// Verifier identifier.
    pub verifier: String,
}

/// Phase-2 contribution public key.
#[derive(Debug, Clone, Deserialize)]
pub struct ContributionPublicKeyJson {
    /// `g1_s`.
    pub g1_s: String,
    /// `g1_s_alpha`.
    pub g1_s_alpha: String,
    /// `g2_alpha`.
    pub g2_alpha: String,
    /// Transcript hash.
    pub transcript_hash: String,
}

/// Trust-model disclosure.
#[derive(Debug, Clone, Deserialize)]
pub struct ToxicWasteDisclosure {
    /// Disclosure kind.
    pub kind: String,
    /// Trust assumption.
    pub trust_model: String,
    /// Attestation-chain hash.
    pub destroy_log: Option<String>,
}

/// Build metadata.
#[derive(Debug, Clone, Deserialize)]
pub struct BuildMetadata {
    /// Circuit repository.
    pub circuit_repo: String,
    /// Circuit commit.
    pub circuit_commit: String,
    /// `ark-ar1cs` revision.
    pub ark_ar1cs_rev: String,
    /// `rustc --version`.
    pub rustc: String,
    /// RFC3339 build time.
    pub built_at: String,
}

/// `witness_gen.json`: integrity hash of the wasm and the CRS shapes
/// (`ar1cs_blake3`) it may pair with. `circuit_commit` / `circuit_id` are
/// provenance only and never gate.
#[derive(Debug, Clone, Deserialize)]
pub struct WitnessGenSidecar {
    /// Witness-generator version, free text.
    pub version: String,
    /// SHA-256 of `witness_gen.wasm`, 64 lowercase hex.
    pub sha256: String,
    /// Compatible CRS `ar1cs_blake3` values, non-empty.
    pub compatible_ar1cs_blake3: Vec<String>,
    /// Source commit.
    pub circuit_commit: Option<String>,
    /// Circuit identifier.
    pub circuit_id: Option<String>,
}

/// Why a sidecar was rejected. Always fail-closed.
#[derive(Debug, Error)]
pub enum SidecarError {
    /// JSON parse failure.
    #[error("witness_gen sidecar parse error: {0}")]
    Parse(String),
    /// `sha256` is not 64 lowercase hex.
    #[error("witness_gen sidecar sha256 malformed (expected 64 lowercase-hex chars): {0}")]
    MalformedSha256(String),
    /// `compatible_ar1cs_blake3` is empty.
    #[error("witness_gen sidecar compatible_ar1cs_blake3 must be non-empty")]
    EmptyCompatibleList,
    /// A `compatible_ar1cs_blake3` entry is not 64 lowercase hex.
    #[error(
        "witness_gen sidecar compatible_ar1cs_blake3 entry malformed \
         (expected 64 lowercase-hex chars): {0}"
    )]
    MalformedCompatibleEntry(String),
    /// The wasm does not hash to `sha256`.
    #[error("witness_gen sidecar sha256 mismatch: expected {expected}, computed {actual}")]
    ShaMismatch {
        /// Claimed hash.
        expected: String,
        /// Computed hash.
        actual: String,
    },
    /// The CRS shape is not listed.
    #[error("witness_gen sidecar is not compatible with CRS ar1cs_blake3 {0}")]
    Incompatible(String),
}

impl WitnessGenSidecar {
    /// Parse and validate a `witness_gen.json`.
    pub fn from_json(bytes: &[u8]) -> Result<Self, SidecarError> {
        let sidecar: Self =
            serde_json::from_slice(bytes).map_err(|e| SidecarError::Parse(format!("{e}")))?;
        sidecar.validate()?;
        Ok(sidecar)
    }

    fn validate(&self) -> Result<(), SidecarError> {
        if !is_64_lc_hex(&self.sha256) {
            return Err(SidecarError::MalformedSha256(self.sha256.clone()));
        }
        if self.compatible_ar1cs_blake3.is_empty() {
            return Err(SidecarError::EmptyCompatibleList);
        }
        for entry in &self.compatible_ar1cs_blake3 {
            if !is_64_lc_hex(entry) {
                return Err(SidecarError::MalformedCompatibleEntry(entry.clone()));
            }
        }
        Ok(())
    }

    /// Check `sha256(wasm_bytes)` against the sidecar.
    pub fn verify_wasm_sha(&self, wasm_bytes: &[u8]) -> Result<(), SidecarError> {
        let actual = hex::encode(Sha256::digest(wasm_bytes));
        if actual != self.sha256 {
            return Err(SidecarError::ShaMismatch {
                expected: self.sha256.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Validate, then require `crs_ar1cs_blake3` in the compatible list.
    pub fn require_compatible(&self, crs_ar1cs_blake3: &str) -> Result<(), SidecarError> {
        self.validate()?;
        if !self
            .compatible_ar1cs_blake3
            .iter()
            .any(|e| e == crs_ar1cs_blake3)
        {
            return Err(SidecarError::Incompatible(crs_ar1cs_blake3.to_string()));
        }
        Ok(())
    }
}

fn is_64_lc_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Releases built before the field was dropped still carry `signature`.
    #[test]
    fn a_manifest_with_a_signature_key_parses() {
        let entry = r#"{"path":"x","sha256":"00","size":1,"kind":"x"}"#;
        let json = format!(
            r#"{{"manifest_version":"1","circuit_id":"c","circuit_tag":"t","curve":"bls12-381",
            "proof_system":"groth16","ar1cs_blake3":"00",
            "shape":{{"num_instance":9,"num_witness":1,"num_constraints":1}},
            "public_input_names":[],
            "artifacts":{{"ar1cs":{entry},"pk":{entry},"vk":{entry},"pvk":{entry},"circuit_config":{entry}}},
            "setup_provenance":{{"kind":"os-rng"}},
            "toxic_waste_disclosure":{{"kind":"k","trust_model":"m"}},
            "build":{{"circuit_repo":"r","circuit_commit":"c","ark_ar1cs_rev":"a","rustc":"r","built_at":"b"}},
            "signature":"ed25519:00"}}"#
        );
        let manifest: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(manifest.circuit_id, "c");
    }
}
