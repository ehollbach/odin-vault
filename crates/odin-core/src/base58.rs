//! Pure `no_std` Base58 encoder/decoder (zero dependencies, canonical Solana length validation).

use crate::CoreError;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const fn decode_digit(b: u8) -> Option<u8> {
    match b {
        b'1'..=b'9' => Some(b - b'1'),
        b'A'..=b'H' => Some(b - b'A' + 9),
        b'J'..=b'N' => Some(b - b'J' + 17),
        b'P'..=b'Z' => Some(b - b'P' + 22),
        b'a'..=b'k' => Some(b - b'a' + 33),
        b'm'..=b'z' => Some(b - b'm' + 44),
        _ => None,
    }
}

/// Decodes a Base58 string into an exact `N`-byte array using canonical Solana zero-prefix rules.
pub const fn decode_exact<const N: usize>(s: &str) -> Result<[u8; N], CoreError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(CoreError::InvalidBase58);
    }

    let mut zeros = 0usize;
    while zeros < bytes.len() && bytes[zeros] == b'1' {
        zeros += 1;
    }

    let mut buf = [0u8; N];
    let mut idx = zeros;
    while idx < bytes.len() {
        let Some(digit) = decode_digit(bytes[idx]) else {
            return Err(CoreError::InvalidBase58);
        };
        let mut carry = digit as u32;
        let mut j = N;
        while j > 0 {
            j -= 1;
            carry += (buf[j] as u32) * 58;
            buf[j] = (carry & 0xff) as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Err(CoreError::InvalidBase58);
        }
        idx += 1;
    }

    let mut leading_buf_zeros = 0usize;
    while leading_buf_zeros < N && buf[leading_buf_zeros] == 0 {
        leading_buf_zeros += 1;
    }
    if leading_buf_zeros != zeros {
        return Err(CoreError::InvalidBase58);
    }
    Ok(buf)
}

/// Decodes a canonical 32-byte Solana Base58 pubkey at compile time or runtime.
pub const fn decode_pubkey(s: &str) -> Result<[u8; 32], CoreError> {
    decode_exact::<32>(s)
}

/// Compile-time Base58 decoder for known valid constant pubkeys.
pub const fn const_pubkey(s: &str) -> [u8; 32] {
    match decode_pubkey(s) {
        Ok(pk) => pk,
        Err(_) => panic!("invalid constant base58 pubkey"),
    }
}

/// Encodes `input` bytes into caller-supplied `out` buffer, returning the UTF-8 `&str` slice.
/// For 32-byte pubkeys, `M` should be at least 44; for 64-byte signatures, at least 88.
pub fn encode_into<'a, const M: usize>(input: &[u8], out: &'a mut [u8; M]) -> Result<&'a str, CoreError> {
    let mut zeros = 0usize;
    while zeros < input.len() && input[zeros] == 0 {
        zeros += 1;
    }

    // Write base58 digits in reverse from the end of `out`.
    let mut write_pos = M;
    for &byte in &input[zeros..] {
        let mut carry = byte as u32;
        let mut i = M;
        while i > write_pos || carry != 0 {
            if i == 0 {
                return Err(CoreError::BufferTooSmall);
            }
            i -= 1;
            let cur = if i >= write_pos { out[i] as u32 } else { 0 };
            carry += cur * 256;
            out[i] = (carry % 58) as u8;
            carry /= 58;
        }
        write_pos = i;
    }

    if write_pos < zeros {
        return Err(CoreError::BufferTooSmall);
    }

    let start = write_pos - zeros;
    for b in &mut out[start..write_pos] {
        *b = b'1';
    }
    for b in &mut out[write_pos..M] {
        *b = ALPHABET[*b as usize];
    }

    core::str::from_utf8(&out[start..M]).map_err(|_| CoreError::InvalidBase58)
}

/// Encodes a 32-byte Solana pubkey into a stack-allocated `[u8; 44]` buffer.
pub fn encode_pubkey<'a>(pk: &[u8; 32], out: &'a mut [u8; 44]) -> &'a str {
    // 256^32 < 58^44, so 44 bytes is mathematically guaranteed to fit every 32-byte key.
    encode_into(pk, out).unwrap_or("11111111111111111111111111111111")
}
