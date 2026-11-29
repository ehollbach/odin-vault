//! Pure `no_std` Solana Program Derived Address (PDA) and Associated Token Account derivation.

use crate::ed25519::is_on_curve;
use crate::sha256::Sha256;
use crate::{ASSOCIATED_TOKEN_PROGRAM_ID, CoreError, Pubkey, SPL_TOKEN_PROGRAM_ID};

const PDA_MARKER: &[u8; 21] = b"ProgramDerivedAddress";

fn create_program_address_with_optional_bump(
    seeds: &[&[u8]],
    bump: Option<&[u8]>,
    program_id: &Pubkey,
) -> Result<Pubkey, CoreError> {
    let total = seeds.len() + usize::from(bump.is_some());
    if total > 16 {
        return Err(CoreError::InvalidPdaSeeds);
    }
    let mut h = Sha256::new();
    for seed in seeds {
        if seed.len() > 32 {
            return Err(CoreError::InvalidPdaSeeds);
        }
        h.update(seed);
    }
    if let Some(b) = bump {
        if b.len() > 32 {
            return Err(CoreError::InvalidPdaSeeds);
        }
        h.update(b);
    }
    h.update(&program_id.0);
    h.update(PDA_MARKER);
    let hash = h.finalize();
    if is_on_curve(&hash) {
        return Err(CoreError::InvalidPda);
    }
    Ok(Pubkey(hash))
}

pub fn create_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> Result<Pubkey, CoreError> {
    create_program_address_with_optional_bump(seeds, None, program_id)
}

pub fn find_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> Result<(Pubkey, u8), CoreError> {
    if seeds.len() > 15 {
        return Err(CoreError::InvalidPdaSeeds);
    }
    for bump in (0u8..=255).rev() {
        let bump_slice = [bump];
        if let Ok(pda) =
            create_program_address_with_optional_bump(seeds, Some(&bump_slice), program_id)
        {
            return Ok((pda, bump));
        }
    }
    Err(CoreError::InvalidPda)
}

pub fn associated_token_address(owner: &Pubkey, mint: &Pubkey) -> Result<(Pubkey, u8), CoreError> {
    find_program_address(
        &[&owner.0, &SPL_TOKEN_PROGRAM_ID.0, &mint.0],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )
}

pub fn whirlpool_position_address(
    whirlpool_program: &Pubkey,
    position_mint: &Pubkey,
) -> Result<(Pubkey, u8), CoreError> {
    find_program_address(&[b"position", &position_mint.0], whirlpool_program)
}

pub fn whirlpool_oracle_address(
    whirlpool_program: &Pubkey,
    whirlpool: &Pubkey,
) -> Result<(Pubkey, u8), CoreError> {
    find_program_address(&[b"oracle", &whirlpool.0], whirlpool_program)
}

/// Derive an Orca Whirlpool `TickArray` PDA: `[b"tick_array", whirlpool, start_tick_index_ascii]`.
pub fn whirlpool_tick_array_address(
    whirlpool_program: &Pubkey,
    whirlpool: &Pubkey,
    start_tick_index: i32,
) -> Result<(Pubkey, u8), CoreError> {
    let mut buf = [0u8; 16];
    let mut idx = buf.len();
    let mut abs = start_tick_index.unsigned_abs();
    if abs == 0 {
        idx -= 1;
        buf[idx] = b'0';
    } else {
        while abs > 0 {
            idx -= 1;
            buf[idx] = b'0' + (abs % 10) as u8;
            abs /= 10;
        }
        if start_tick_index < 0 {
            idx -= 1;
            buf[idx] = b'-';
        }
    }
    find_program_address(&[b"tick_array", &whirlpool.0, &buf[idx..]], whirlpool_program)
}

pub fn vault_pda(program_id: &Pubkey, owner: &Pubkey) -> Result<(Pubkey, u8), CoreError> {
    find_program_address(&[b"vault", &owner.0], program_id)
}

pub fn protocol_config_pda(program_id: &Pubkey) -> Result<(Pubkey, u8), CoreError> {
    find_program_address(&[b"protocol_config"], program_id)
}

pub fn oracle_signal_pda(
    program_id: &Pubkey,
    oracle_authority: &Pubkey,
) -> Result<(Pubkey, u8), CoreError> {
    find_program_address(&[b"oracle", &oracle_authority.0], program_id)
}

pub fn charity_dao_pda(program_id: &Pubkey) -> Result<(Pubkey, u8), CoreError> {
    find_program_address(&[b"charity_dao"], program_id)
}
