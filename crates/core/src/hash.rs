//! Host-side Poseidon hashes whose outputs the circuit recomputes: generic
//! field hash, audience list (public input `h_aud_list`), and issuer-key leaf.

use ark_crypto_primitives::crh::CRHScheme;
use ark_ff::PrimeField;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;

use crate::codec::{field_to_hex, hex_decimal_to_field_mod_order, str_to_limbs};
use crate::poseidon::{params, PoseidonHash};
use crate::{
    ApplicationError, AudienceHashRequest, AudienceHashResponse, CircuitConfig, HashRequest,
    HashResponse, IssuerKeyHashRequest, IssuerKeyHashResponse, F, PAD_CHAR,
};

/// RSA-2048 modulus length in bytes.
const RSA_2048_BYTES: usize = 256;

/// Poseidon over field elements given as hex or decimal strings. An empty list
/// is an error.
///
/// The sponge does not bind the number of inputs: trailing zero elements are
/// not distinguished (`[x]` and `[x, 0]` hash alike), as in the circuit. Fix
/// the count for each use; do not hash variable-length data with it.
///
/// Inputs are reduced `mod r`, as the circuit's `poseidon_hash` does: hosts
/// derive the JWT nonce as `poseidon_hash([userOpHash, random])` with the raw
/// 256-bit `userOpHash`, which must match the reduced `h_sign_user_op`.
pub fn generate_poseidon_hash(request: HashRequest) -> Result<HashResponse, ApplicationError> {
    if request.field_elements.is_empty() {
        return Err(ApplicationError::InvalidFormat(
            "generate_poseidon_hash: no field elements".into(),
        ));
    }
    let fields: Vec<F> = request
        .field_elements
        .iter()
        .enumerate()
        .map(|(index, s)| {
            hex_decimal_to_field_mod_order(s)
                .map_err(|message| ApplicationError::InvalidFieldElement { index, message })
        })
        .collect::<Result<_, _>>()?;

    let result = PoseidonHash::evaluate(params(), fields)
        .map_err(|e| ApplicationError::HashFailed(e.to_string()))?;

    Ok(HashResponse {
        hash: field_to_hex(result),
    })
}

/// Per-slot audience hashes and their list hash. Slots past the given
/// audiences are filled with `forbidden_string`; every value is wrapped in
/// `"` quotes, as the circuit reads it from the JWT payload.
pub fn generate_audience_hashes(
    config: &CircuitConfig,
    request: AudienceHashRequest,
) -> Result<AudienceHashResponse, ApplicationError> {
    config.validate()?;
    let num_audience_limit = config.num_audience_limit as usize;
    if request.audiences.len() > num_audience_limit {
        return Err(ApplicationError::AudienceLimitExceeded {
            got: request.audiences.len(),
            limit: num_audience_limit,
        });
    }

    let hash = |audience: &str| {
        let quoted = format!("\"{audience}\"");
        let limbs = str_to_limbs(&quoted, config.max_aud_len as usize, PAD_CHAR as u8)
            .map_err(ApplicationError::TextEncodingError)?;
        PoseidonHash::evaluate(params(), limbs)
            .map_err(|e| ApplicationError::HashFailed(e.to_string()))
    };
    let mut aud_fields: Vec<F> = request
        .audiences
        .iter()
        .map(|a| hash(a))
        .collect::<Result<_, _>>()?;
    if aud_fields.len() < num_audience_limit {
        let padding = hash(&config.forbidden_string)?;
        aud_fields.resize(num_audience_limit, padding);
    }

    let combined = PoseidonHash::evaluate(params(), &*aud_fields)
        .map_err(|e| ApplicationError::HashFailed(e.to_string()))?;

    Ok(AudienceHashResponse {
        audience_hashes: aud_fields.iter().map(|f| field_to_hex(*f)).collect(),
        audience_list_hash: field_to_hex(combined),
    })
}

/// Issuer-key Merkle leaf: Poseidon over the quoted, padded `iss` limbs and
/// the modulus as 32 little-endian 64-bit limbs. The exponent is fixed at
/// 65537 in-circuit and is not part of the leaf.
pub fn generate_issuer_key_hash(
    config: &CircuitConfig,
    request: IssuerKeyHashRequest,
) -> Result<IssuerKeyHashResponse, ApplicationError> {
    config.validate()?;
    let iss_quoted = format!("\"{}\"", request.issuer);
    let iss_limbs = str_to_limbs(&iss_quoted, config.max_iss_len as usize, PAD_CHAR as u8)
        .map_err(ApplicationError::TextEncodingError)?;

    let n = decode_any_base64(&request.rsa_modulus_b64).map_err(|e| {
        ApplicationError::InvalidBase64(format!(
            "rsa_modulus_b64: Failed to decode base64 string: {e}"
        ))
    })?;
    if n.len() != RSA_2048_BYTES {
        return Err(ApplicationError::InvalidRsaModulus(format!(
            "expected {} bytes (RSA-2048), got {}",
            RSA_2048_BYTES,
            n.len()
        )));
    }
    let n_limbs = n.rchunks(8).map(F::from_be_bytes_mod_order);

    let leaf_inputs: Vec<F> = iss_limbs.into_iter().chain(n_limbs).collect();
    let leaf = PoseidonHash::evaluate(params(), &*leaf_inputs)
        .map_err(|e| ApplicationError::HashFailed(e.to_string()))?;

    Ok(IssuerKeyHashResponse {
        hash: field_to_hex(leaf),
    })
}

/// URL-safe or standard alphabet, padded or not; the error is the standard
/// padded decoder's.
fn decode_any_base64(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| STANDARD.decode(input))
}
