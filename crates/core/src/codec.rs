//! String and byte forms of field elements. Error strings are what callers
//! see inside `ApplicationError` messages.

use std::str::FromStr;

use ark_ff::{BigInteger, PrimeField};

use crate::F;

/// Bytes per limb when packing text into `F`: one byte under the modulus size,
/// so every chunk is below the modulus and the packing is injective.
const LIMB_BYTES: usize = (F::MODULUS_BIT_SIZE as usize - 1) / 8;

/// `0x`-prefixed lowercase big-endian hex, full width of the field.
pub(crate) fn field_to_hex<P: PrimeField>(f: P) -> String {
    format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
}

/// `0x`/`0X` hex (reduced mod r) or decimal.
pub(crate) fn hex_decimal_to_field(s: &str) -> Result<F, String> {
    if s.starts_with("0x") || s.starts_with("0X") {
        let mut hex_body = s[2..].to_owned();
        if hex_body.len() % 2 == 1 {
            hex_body.insert(0, '0');
        }
        let bytes = hex::decode(&hex_body).map_err(|e| format!("Invalid hex string: {e}"))?;
        Ok(F::from_be_bytes_mod_order(&bytes))
    } else {
        F::from_str(s).map_err(|_| format!("Invalid decimal string: {s}"))
    }
}

fn too_long(len: usize, target_len: usize) -> String {
    format!("Invalid format: String length {len} exceeds target length {target_len}")
}

/// Right-pad `s` with `pad_char` to `target_len` bytes.
pub(crate) fn pad(s: &str, target_len: usize, pad_char: char) -> Result<String, String> {
    if s.len() > target_len {
        return Err(too_long(s.len(), target_len));
    }
    let mut result = String::with_capacity(target_len);
    result.push_str(s);
    result.extend(std::iter::repeat_n(pad_char, target_len - s.len()));
    Ok(result)
}

/// Pack `s` into big-endian `LIMB_BYTES` chunks; the length must already be a
/// multiple of `LIMB_BYTES`.
pub(crate) fn try_str_to_fields(s: &str) -> Result<Vec<F>, String> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(LIMB_BYTES) {
        return Err(format!(
            "Invalid length: expected multiple of {LIMB_BYTES}, got {}",
            bytes.len()
        ));
    }
    Ok(bytes
        .chunks(LIMB_BYTES)
        .map(F::from_be_bytes_mod_order)
        .collect())
}

/// Right-pad `s` with `pad` bytes to `target_len`, then pack like
/// [`try_str_to_fields`] (a short last chunk is packed as is).
pub(crate) fn str_to_limbs(s: &str, target_len: usize, pad: u8) -> Result<Vec<F>, String> {
    if s.len() > target_len {
        return Err(too_long(s.len(), target_len));
    }
    let mut bytes = s.as_bytes().to_vec();
    bytes.resize(target_len, pad);
    Ok(bytes
        .chunks(LIMB_BYTES)
        .map(F::from_be_bytes_mod_order)
        .collect())
}
