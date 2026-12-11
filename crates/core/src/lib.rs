//! Host-side ZKAP rules shared by the SDK bindings: Poseidon hashes, the
//! threshold anchor and slot selector, and, with the `prove` feature, Groth16
//! prove/verify over a release CRS bundle.
//!
//! The circuit reaches the SDK only as release files (`circuit.ar1cs`,
//! `witness_gen.wasm`, `config.json`, `manifest.json`); every circuit number
//! comes from that `config.json` as [`CircuitConfig`]. The hash rules here
//! must stay bit-identical to what the circuit recomputes.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod anchor;
mod codec;
mod dto;
mod error;
mod hash;
#[cfg(feature = "prove")]
mod manifest;
mod poseidon;
#[cfg(feature = "prove")]
mod prove;

use serde::{Deserialize, Serialize};

pub use anchor::{derive_selector, generate_anchor};
pub use dto::*;
pub use error::ApplicationError;
pub use hash::{generate_audience_hashes, generate_issuer_key_hash, generate_poseidon_hash};
#[cfg(feature = "prove")]
pub use manifest::*;
#[cfg(feature = "prove")]
pub use prove::{
    prove_bundles, verify, ArtifactError, ArtifactLoadTiming, ArtifactSet, ProofComponents,
    ProveResponse, SharedPublicInputs, WitnessBundle,
};

/// BLS12-381 scalar field, the circuit's field.
pub type F = ark_bls12_381::Fr;
/// BLS12-381 pairing engine.
pub type E = ark_bls12_381::Bls12_381;
#[cfg(feature = "prove")]
pub use ark_groth16::Proof;

/// Pad byte for fixed-length claim buffers.
const PAD_CHAR: char = '\0';

/// Largest `n` a config may declare: `derive_selector` tries every one of the
/// `C(n, k)` slot combinations.
const MAX_SLOTS: u64 = 16;

/// Largest padded claim length or audience slot count a config may declare.
/// Buffers of these sizes are allocated per call.
const MAX_LEN: u64 = 1 << 16;

/// Circuit parameters from a release `config.json`. Serialized field order is
/// part of the JSON handed to `witness_gen.wasm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CircuitConfig {
    /// Max base64 JWT length.
    pub max_jwt_b64_len: u64,
    /// Max base64 payload length.
    pub max_payload_b64_len: u64,
    /// Max quoted `aud` length.
    pub max_aud_len: u64,
    /// Max `exp` length.
    pub max_exp_len: u64,
    /// Max quoted `iss` length.
    pub max_iss_len: u64,
    /// Max `nonce` length.
    pub max_nonce_len: u64,
    /// Max quoted `sub` length.
    pub max_sub_len: u64,
    /// Anchor slots.
    pub n: u64,
    /// Threshold.
    pub k: u64,
    /// Issuer-key Merkle tree height.
    pub tree_height: u64,
    /// Audience slots.
    pub num_audience_limit: u64,
    /// Claim names in extraction order.
    pub claims: Vec<String>,
    /// Audience padding value.
    pub forbidden_string: String,
}

impl CircuitConfig {
    /// `1 <= k <= n <= MAX_SLOTS`, `1 <= num_audience_limit <= MAX_LEN`, and
    /// every `max_*_len` at most `MAX_LEN`.
    fn validate(&self) -> Result<(), ApplicationError> {
        let invalid = |message: String| Err(ApplicationError::InvalidCircuitConfig(message));
        if !(1 <= self.k && self.k <= self.n && self.n <= MAX_SLOTS) {
            return invalid(format!(
                "need 1 <= k <= n <= {MAX_SLOTS}, got k = {}, n = {}",
                self.k, self.n
            ));
        }
        if !(1..=MAX_LEN).contains(&self.num_audience_limit) {
            return invalid(format!(
                "num_audience_limit must be in 1..={MAX_LEN}, got {}",
                self.num_audience_limit
            ));
        }
        for (name, len) in [
            ("max_jwt_b64_len", self.max_jwt_b64_len),
            ("max_payload_b64_len", self.max_payload_b64_len),
            ("max_aud_len", self.max_aud_len),
            ("max_exp_len", self.max_exp_len),
            ("max_iss_len", self.max_iss_len),
            ("max_nonce_len", self.max_nonce_len),
            ("max_sub_len", self.max_sub_len),
        ] {
            if len > MAX_LEN {
                return invalid(format!("{name} must be at most {MAX_LEN}, got {len}"));
            }
        }
        Ok(())
    }
}
