//! `manifest.json` of a CRS bundle, and the `witness_gen.json` sidecar of the
//! separately shipped `witness_gen.wasm`. Only the fields the SDK reads are
//! declared; every other field of a release's `manifest.json` is ignored.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Per-shape `manifest.json`. Hashes are lowercase hex without `0x`.
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    /// `body_blake3` of `circuit.ar1cs`; the CRS shape identity.
    pub ar1cs_blake3: String,
    /// Artifact files.
    pub artifacts: Artifacts,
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

    #[test]
    fn a_manifest_needs_only_the_fields_the_sdk_reads() {
        let entry = r#"{"path":"x","sha256":"00","size":1}"#;
        let json = format!(
            r#"{{"ar1cs_blake3":"00","setup_provenance":{{"kind":"unknown"}},
            "artifacts":{{"ar1cs":{entry},"pk":{entry},"vk":{entry},"pvk":{entry},"circuit_config":{entry}}}}}"#
        );
        let manifest: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(manifest.artifacts.pk.path, "x");
    }
}
