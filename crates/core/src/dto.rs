//! Request/response shapes of the host API. Field elements cross as strings:
//! inputs accept `0x` hex or decimal, outputs are `0x` lowercase big-endian hex.

use serde::Serialize;

/// Raw (unquoted) JWT claims of one anchor slot.
#[derive(Debug, Clone)]
pub struct AnchorSecret {
    /// `sub`.
    pub subject: String,
    /// `iss`.
    pub issuer: String,
    /// `aud`.
    pub audience: String,
}

/// Input of [`crate::generate_anchor`]: one secret per anchor slot, `n` total.
#[derive(Debug, Clone)]
pub struct GenerateAnchorRequest {
    /// Slot-ordered secrets.
    pub secrets: Vec<AnchorSecret>,
}

/// Output of [`crate::generate_anchor`].
#[derive(Debug, Clone)]
pub struct GenerateAnchorResponse {
    /// `n - k + 1` anchor evaluations.
    pub anchor_evaluations: Vec<String>,
    /// Poseidon chain hash of the evaluations (public input `hanchor`).
    pub hanchor: String,
}

/// Input of [`crate::generate_poseidon_hash`].
#[derive(Debug, Clone)]
pub struct HashRequest {
    /// Field elements to absorb.
    pub field_elements: Vec<String>,
}

/// Output of [`crate::generate_poseidon_hash`].
#[derive(Debug, Clone)]
pub struct HashResponse {
    /// Poseidon output.
    pub hash: String,
}

/// Input of [`crate::generate_audience_hashes`].
#[derive(Debug, Clone)]
pub struct AudienceHashRequest {
    /// Raw audiences in slot order, at most `num_audience_limit`.
    pub audiences: Vec<String>,
}

/// Output of [`crate::generate_audience_hashes`].
#[derive(Debug, Clone)]
pub struct AudienceHashResponse {
    /// One hash per slot, padding slots included.
    pub audience_hashes: Vec<String>,
    /// Poseidon over `audience_hashes` (public input `h_aud_list`).
    pub audience_list_hash: String,
}

/// Input of [`crate::generate_issuer_key_hash`].
#[derive(Debug, Clone)]
pub struct IssuerKeyHashRequest {
    /// Raw `iss`.
    pub issuer: String,
    /// Base64 of the 256-byte RSA-2048 modulus.
    pub rsa_modulus_b64: String,
}

/// Output of [`crate::generate_issuer_key_hash`].
#[derive(Debug, Clone)]
pub struct IssuerKeyHashResponse {
    /// Issuer-key Merkle leaf.
    pub hash: String,
}

/// Prove request, serialized as JSON into the release `witness_gen.wasm`.
/// Field order is part of those bytes.
#[derive(Debug, Clone, Serialize)]
pub struct ProveRequest {
    /// Randomness salt.
    pub random: String,
    /// Hash of the signed user-op.
    pub h_sign_user_op: String,
    /// Anchor evaluations, `n - k + 1` of them.
    pub anchor: Vec<String>,
    /// Issuer-key Merkle root.
    pub merkle_root: String,
    /// One entry per JWT, `k` of them.
    pub credentials: Vec<ProveCredential>,
}

/// Per-JWT part of [`ProveRequest`].
#[derive(Debug, Clone, Serialize)]
pub struct ProveCredential {
    /// Compact JWT `header.payload.signature`.
    pub jwt: String,
    /// Base64 of the 256-byte RSA-2048 modulus.
    pub rsa_modulus_b64: String,
    /// Merkle siblings, leaf level first.
    pub merkle_path: Vec<String>,
    /// Leaf index.
    pub merkle_leaf_idx: u64,
}
