//! String and byte forms of field elements. Error strings are what callers
//! see inside `ApplicationError` messages.

use ark_ff::{BigInteger, PrimeField, Zero};

use crate::F;

/// Bytes per limb when packing text into `F`: one byte under the modulus size,
/// so every chunk is below the modulus and the packing is injective.
const LIMB_BYTES: usize = (F::MODULUS_BIT_SIZE as usize - 1) / 8;

/// `0x`-prefixed lowercase big-endian hex, full width of the field.
pub(crate) fn field_to_hex<P: PrimeField>(f: P) -> String {
    format!("0x{}", hex::encode(f.into_bigint().to_bytes_be()))
}

/// Splits off the `0x`/`0X` prefix, identifying the input as hex.
fn hex_body(s: &str) -> Option<&str> {
    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
}

/// Decodes a hex body to big-endian bytes, left-padding an odd-length body
/// with one `0` nibble first.
fn hex_body_to_bytes(body: &str) -> Result<Vec<u8>, String> {
    let mut even = body.to_owned();
    if !even.len().is_multiple_of(2) {
        even.insert(0, '0');
    }
    hex::decode(&even).map_err(|e| format!("Invalid hex string: {e}"))
}

/// Drops leading zero bytes so two big-endian encodings of the same integer
/// compare equal regardless of width.
fn trim_leading_zero_bytes(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

/// `0x`/`0X` hex or decimal digits, with a value `>= r` rejected rather than
/// reduced.
///
/// Rejecting is what the reference circuit's `hex_decimal_to_field` does at the
/// host boundary: `mod r` folds many distinct wire values onto one field
/// element, so a caller that sent `r + c` would silently be treated as having
/// sent `c`. Use [`hex_decimal_to_field_mod_order`] only for inputs that are
/// wider than the field by definition.
pub(crate) fn hex_decimal_to_field(s: &str) -> Result<F, String> {
    let value = hex_decimal_to_field_mod_order(s)?;

    // The reduction is the identity exactly when the input is already below
    // the modulus, so an input whose canonical re-encoding differs from it is
    // precisely an input that was reduced.
    let is_canonical = match hex_body(s) {
        Some(body) => {
            trim_leading_zero_bytes(&hex_body_to_bytes(body)?)
                == trim_leading_zero_bytes(&value.into_bigint().to_bytes_be())
        }
        None => s.trim_start_matches('0') == value.to_string().trim_start_matches('0'),
    };

    if is_canonical {
        Ok(value)
    } else {
        Err(format!("Value is not below the field modulus: {s}"))
    }
}

/// Same input format as [`hex_decimal_to_field`], but reduces `mod r` instead
/// of rejecting.
///
/// Only for inputs that are wider than the field by definition. The circuit's
/// `hex_decimal_to_field_mod_order` is the counterpart, and
/// [`crate::generate_poseidon_hash`] is the one caller: hosts derive the JWT
/// nonce from the raw 256-bit `userOpHash`, which the contract binds as
/// `userOpHash mod r`.
pub(crate) fn hex_decimal_to_field_mod_order(s: &str) -> Result<F, String> {
    match hex_body(s) {
        Some(body) => Ok(F::from_be_bytes_mod_order(&hex_body_to_bytes(body)?)),
        None => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("Invalid decimal string: {s}"));
            }
            let ten = F::from(10u64);
            Ok(s.bytes().fold(F::zero(), |acc, digit| {
                acc * ten + F::from(u64::from(digit - b'0'))
            }))
        }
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
/// [`try_str_to_fields`]. `target_len` must be a multiple of `LIMB_BYTES`, as
/// the circuit's padded claim lengths are; another length would pack a short
/// last limb the circuit never builds.
pub(crate) fn str_to_limbs(s: &str, target_len: usize, pad: u8) -> Result<Vec<F>, String> {
    if !target_len.is_multiple_of(LIMB_BYTES) {
        return Err(format!(
            "Invalid length: expected multiple of {LIMB_BYTES}, got {target_len}"
        ));
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{Field, One};

    /// `s + 1` on a decimal string, so every boundary case below is derived
    /// from `F::MODULUS` instead of a second hand-copied modulus.
    fn inc_decimal(s: &str) -> String {
        let mut digits: Vec<u8> = s.bytes().collect();
        for d in digits.iter_mut().rev() {
            if *d < b'9' {
                *d += 1;
                return String::from_utf8(digits).unwrap();
            }
            *d = b'0';
        }
        format!("1{}", String::from_utf8(digits).unwrap())
    }

    /// `bytes + 1`, big-endian.
    fn inc_bytes_be(bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        for b in out.iter_mut().rev() {
            if *b < 0xff {
                *b += 1;
                return out;
            }
            *b = 0;
        }
        out.insert(0, 1);
        out
    }

    fn hex_str(bytes: &[u8]) -> String {
        format!("0x{}", hex::encode(bytes))
    }

    /// `r - 1` is the largest value that parses; `r` and `r + 1` are errors in
    /// every spelling, as they are in the reference circuit's
    /// `hex_decimal_to_field`. The hex and decimal branches must agree: an
    /// asymmetry would let a host smuggle an out-of-range value in through
    /// whichever branch is lax.
    #[test]
    fn hex_decimal_to_field_rejects_values_not_below_modulus() {
        let r_dec = F::MODULUS.to_string();
        let r_bytes = F::MODULUS.to_bytes_be();

        assert_eq!(hex_decimal_to_field(&(-F::one()).to_string()).unwrap(), -F::one());
        let r_minus_1_hex = hex_str(&(-F::one()).into_bigint().to_bytes_be());
        assert_eq!(hex_decimal_to_field(&r_minus_1_hex).unwrap(), -F::one());
        assert_eq!(hex_decimal_to_field("0x000000ff").unwrap(), F::from(255u64));
        assert_eq!(hex_decimal_to_field("0").unwrap(), F::zero());

        for s in [
            r_dec.clone(),
            inc_decimal(&r_dec),
            hex_str(&r_bytes),
            format!("0X{}", hex::encode_upper(&r_bytes)),
            hex_str(&inc_bytes_be(&r_bytes)),
        ] {
            let e = hex_decimal_to_field(&s).unwrap_err();
            assert!(e.starts_with("Value is not below the field modulus"), "{s}: {e}");
        }

        for s in ["-1", "+1", "1_0", "", " 1", "0xg"] {
            assert!(hex_decimal_to_field(s).is_err(), "{s:?} must be rejected");
        }
    }

    /// The reducing half keeps the one input class that is wider than the
    /// field by definition usable, and still rejects a decimal that is not
    /// digits-only.
    #[test]
    fn hex_decimal_to_field_mod_order_reduces_instead_of_rejecting() {
        let r_dec = F::MODULUS.to_string();

        assert_eq!(hex_decimal_to_field_mod_order(&r_dec).unwrap(), F::zero());
        assert_eq!(
            hex_decimal_to_field_mod_order(&inc_decimal(&r_dec)).unwrap(),
            F::one()
        );
        assert_eq!(
            hex_decimal_to_field_mod_order(&hex_str(&F::MODULUS.to_bytes_be())).unwrap(),
            F::zero()
        );
        let all_ones = format!("0x{}", "f".repeat(64));
        assert_eq!(
            hex_decimal_to_field_mod_order(&all_ones).unwrap(),
            F::from(2u64).pow([256u64]) - F::one()
        );

        for s in ["-1", "+1", "1_0", "", " 1", "0xg"] {
            assert!(
                hex_decimal_to_field_mod_order(s).is_err(),
                "{s:?} must be rejected"
            );
        }
    }
}
