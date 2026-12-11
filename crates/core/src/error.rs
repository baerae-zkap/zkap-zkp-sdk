use thiserror::Error;

/// Error from every hashing, anchor, and prove/verify entry point. The
/// bindings forward `to_string()` to callers and classify on the variant.
#[derive(Debug, Error)]
pub enum ApplicationError {
    /// Malformed input.
    #[error("{0}")]
    InvalidFormat(String),

    /// A `CircuitConfig` number outside what the host rules accept.
    #[error("invalid circuit config: {0}")]
    InvalidCircuitConfig(String),

    /// Anchor scheme failure while building the anchor.
    #[error("Cryptographic operation failed: {0}")]
    CryptographicError(String),

    /// A text input exceeded its padded claim length.
    #[error("Text encoding error: {0}")]
    TextEncodingError(String),

    /// Groth16 prove or verify itself errored.
    #[error("Proof generation failed: {0}")]
    ProofGenerationFailed(String),

    /// `generate_poseidon_hash` input `index` is neither hex nor decimal.
    #[error("invalid field element at index {index}: {message}")]
    InvalidFieldElement {
        /// 0-based position of the offending input.
        index: usize,
        /// Parser description.
        message: String,
    },

    /// More audiences than `num_audience_limit`.
    #[error("audience limit exceeded: got {got}, limit {limit}")]
    AudienceLimitExceeded {
        /// Audiences supplied.
        got: usize,
        /// `CircuitConfig::num_audience_limit`.
        limit: usize,
    },

    /// An anchor claim (`subject`, `issuer`, `audience`) exceeded its length.
    #[error("invalid {which} value: {message}")]
    InvalidClaimValue {
        /// Claim name.
        which: String,
        /// Padding failure.
        message: String,
    },

    /// `rsa_modulus_b64` is not base64.
    #[error("invalid base64: {0}")]
    InvalidBase64(String),

    /// The RSA modulus is not 256 bytes.
    #[error("invalid RSA modulus: {0}")]
    InvalidRsaModulus(String),

    /// Poseidon or limb packing failed.
    #[error("hash computation failed: {0}")]
    HashFailed(String),

    /// `derive_selector` found no slot combination the secrets fill.
    #[error("Invalid parameters provided: No valid selector found")]
    NoValidSelector,

    /// `derive_selector` got a secret count other than `k`.
    #[error("Dimension mismatch: Number of known secrets must match k")]
    SelectorSecretCount {
        /// `CircuitConfig::k`.
        expected: usize,
        /// Secrets supplied.
        got: usize,
    },

    /// `derive_selector` got an anchor of a length other than `n - k + 1`.
    #[error("Dimension mismatch: anchor_evaluations length must be n - k + 1 = {expected}, got {got}")]
    AnchorEvaluationCount {
        /// `n - k + 1`.
        expected: usize,
        /// Evaluations supplied.
        got: usize,
    },

    /// `generate_anchor` got a secret count other than `n`.
    #[error("anchor dimension mismatch: expected {expected} secrets, got {got}")]
    AnchorDimensionMismatch {
        /// `CircuitConfig::n`.
        expected: usize,
        /// Secrets supplied.
        got: usize,
    },
}
