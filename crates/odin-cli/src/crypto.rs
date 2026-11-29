//! Pure-Rust Solana `[u8; 64]` JSON keypair loader and Ed25519 SHA-512 signer.

use odin_core::ed25519::{pubkey_from_seed, sign, verify};
use odin_core::Pubkey;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct SolanaKeypair {
    pub seed: [u8; 32],
    pub pubkey: Pubkey,
}

impl SolanaKeypair {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != 64 {
            return Err(format!("expected 64 keypair bytes, got {}", raw.len()));
        }
        let mut seed = [0u8; 32];
        let mut pk_bytes = [0u8; 32];
        seed.copy_from_slice(&raw[0..32]);
        pk_bytes.copy_from_slice(&raw[32..64]);
        let derived = pubkey_from_seed(&seed);
        if derived != pk_bytes {
            return Err("keypair public key bytes [32..64] do not match seed [0..32]".to_string());
        }
        Ok(Self {
            seed,
            pubkey: Pubkey(pk_bytes),
        })
    }

    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .ok_or_else(|| "keypair JSON must be a [u8; 64] array".to_string())?;
        let mut bytes = Vec::with_capacity(64);
        for tok in inner.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let b: u8 = t
                .parse()
                .map_err(|_| format!("invalid byte token in keypair JSON: {t}"))?;
            bytes.push(b);
        }
        Self::from_bytes(&bytes)
    }

    pub fn from_json_file(path: &Path) -> Result<Self, String> {
        let contents = fs::read_to_string(path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        Self::from_json_str(&contents)
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        sign(&self.seed, message)
    }

    pub fn verify(&self, message: &[u8], sig: &[u8; 64]) -> bool {
        verify(&self.pubkey.0, message, sig)
    }
}
