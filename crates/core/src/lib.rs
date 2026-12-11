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
