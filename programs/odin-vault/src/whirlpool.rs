//! Orca Whirlpool & SPL Token binary decoders and Anchor 8-byte CPI instruction builders.

use odin_core::{
    Pubkey, ASSOCIATED_TOKEN_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, SYSVAR_RENT_ID,
    WHIRLPOOL_PROGRAM_ID,
};

use crate::error::VaultError;
use crate::sbf::CpiAccountMeta;

pub const WHIRLPOOL_DISCRIMINATOR: [u8; 8] = [63, 149, 209, 12, 225, 128, 99, 9];
pub const WHIRLPOOL_SIZE: usize = 653;

pub const POSITION_DISCRIMINATOR: [u8; 8] = [170, 188, 143, 228, 122, 64, 247, 208];
pub const POSITION_SIZE: usize = 216;

pub const SPL_TOKEN_ACCOUNT_LEN: usize = 165;

pub const IX_CLOSE_POSITION_DISC: [u8; 8] = [123, 134, 81, 0, 49, 68, 98, 98];
pub const IX_COLLECT_FEES_DISC: [u8; 8] = [164, 152, 207, 99, 30, 186, 19, 182];
pub const IX_DECREASE_LIQUIDITY_DISC: [u8; 8] = [160, 38, 208, 111, 104, 91, 44, 1];
pub const IX_INCREASE_LIQUIDITY_DISC: [u8; 8] = [46, 156, 243, 118, 13, 205, 251, 178];
pub const IX_OPEN_POSITION_DISC: [u8; 8] = [135, 128, 47, 77, 15, 152, 240, 49];
pub const IX_SWAP_DISC: [u8; 8] = [248, 198, 158, 145, 225, 117, 135, 200];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhirlpoolAccount {
    pub tick_spacing: u16,
    pub fee_rate: u16,
    pub protocol_fee_rate: u16,
    pub liquidity: u128,
    pub sqrt_price: u128,
    pub tick_current_index: i32,
    pub token_mint_a: Pubkey,
    pub token_vault_a: Pubkey,
    pub fee_growth_global_a: u128,
    pub token_mint_b: Pubkey,
    pub token_vault_b: Pubkey,
    pub fee_growth_global_b: u128,
}

impl WhirlpoolAccount {
    pub fn decode(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < WHIRLPOOL_SIZE || data[0..8] != WHIRLPOOL_DISCRIMINATOR {
            return Err(VaultError::InvalidWhirlpool);
        }
        Ok(Self {
            tick_spacing: u16::from_le_bytes([data[41], data[42]]),
            fee_rate: u16::from_le_bytes([data[45], data[46]]),
            protocol_fee_rate: u16::from_le_bytes([data[47], data[48]]),
            liquidity: read_u128(&data[49..65]),
            sqrt_price: read_u128(&data[65..81]),
            tick_current_index: read_i32(&data[81..85]),
            token_mint_a: read_pk(&data[101..133]),
            token_vault_a: read_pk(&data[133..165]),
            fee_growth_global_a: read_u128(&data[165..181]),
            token_mint_b: read_pk(&data[181..213]),
            token_vault_b: read_pk(&data[213..245]),
            fee_growth_global_b: read_u128(&data[245..261]),
        })
    }

    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), VaultError> {
        if out.len() < WHIRLPOOL_SIZE {
            return Err(VaultError::InvalidWhirlpool);
        }
        out[0..8].copy_from_slice(&WHIRLPOOL_DISCRIMINATOR);
        out[41..43].copy_from_slice(&self.tick_spacing.to_le_bytes());
        out[45..47].copy_from_slice(&self.fee_rate.to_le_bytes());
        out[47..49].copy_from_slice(&self.protocol_fee_rate.to_le_bytes());
        out[49..65].copy_from_slice(&self.liquidity.to_le_bytes());
        out[65..81].copy_from_slice(&self.sqrt_price.to_le_bytes());
        out[81..85].copy_from_slice(&self.tick_current_index.to_le_bytes());
        out[101..133].copy_from_slice(&self.token_mint_a.0);
        out[133..165].copy_from_slice(&self.token_vault_a.0);
        out[165..181].copy_from_slice(&self.fee_growth_global_a.to_le_bytes());
        out[181..213].copy_from_slice(&self.token_mint_b.0);
        out[213..245].copy_from_slice(&self.token_vault_b.0);
        out[245..261].copy_from_slice(&self.fee_growth_global_b.to_le_bytes());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionAccount {
    pub whirlpool: Pubkey,
    pub position_mint: Pubkey,
    pub liquidity: u128,
    pub tick_lower_index: i32,
    pub tick_upper_index: i32,
    pub fee_owed_a: u64,
    pub fee_owed_b: u64,
}

impl PositionAccount {
    pub fn decode(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < POSITION_SIZE || data[0..8] != POSITION_DISCRIMINATOR {
            return Err(VaultError::PositionMismatch);
        }
        Ok(Self {
            whirlpool: read_pk(&data[8..40]),
            position_mint: read_pk(&data[40..72]),
            liquidity: read_u128(&data[72..88]),
            tick_lower_index: read_i32(&data[88..92]),
            tick_upper_index: read_i32(&data[92..96]),
            fee_owed_a: read_u64(&data[112..120]),
            fee_owed_b: read_u64(&data[136..144]),
        })
    }

    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), VaultError> {
        if out.len() < POSITION_SIZE {
            return Err(VaultError::PositionMismatch);
        }
        out[0..8].copy_from_slice(&POSITION_DISCRIMINATOR);
        out[8..40].copy_from_slice(&self.whirlpool.0);
        out[40..72].copy_from_slice(&self.position_mint.0);
        out[72..88].copy_from_slice(&self.liquidity.to_le_bytes());
        out[88..92].copy_from_slice(&self.tick_lower_index.to_le_bytes());
        out[92..96].copy_from_slice(&self.tick_upper_index.to_le_bytes());
        out[112..120].copy_from_slice(&self.fee_owed_a.to_le_bytes());
        out[136..144].copy_from_slice(&self.fee_owed_b.to_le_bytes());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplTokenAccount {
    pub mint: Pubkey,
    pub owner: Pubkey,
    pub amount: u64,
    pub state: u8,
}

impl SplTokenAccount {
    pub fn decode(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < SPL_TOKEN_ACCOUNT_LEN {
            return Err(VaultError::InvalidTokenAccount);
        }
        let state = data[108];
        if state == 0 {
            return Err(VaultError::InvalidTokenAccount);
        }
        Ok(Self {
            mint: read_pk(&data[0..32]),
            owner: read_pk(&data[32..64]),
            amount: read_u64(&data[64..72]),
            state,
        })
    }

    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), VaultError> {
        if out.len() < SPL_TOKEN_ACCOUNT_LEN {
            return Err(VaultError::InvalidTokenAccount);
        }
        out[0..32].copy_from_slice(&self.mint.0);
        out[32..64].copy_from_slice(&self.owner.0);
        out[64..72].copy_from_slice(&self.amount.to_le_bytes());
        out[108] = self.state;
        Ok(())
    }
}

pub fn build_spl_transfer(
    source: Pubkey,
    destination: Pubkey,
    authority: Pubkey,
    amount: u64,
) -> ([u8; 9], [CpiAccountMeta; 3]) {
    let mut data = [0u8; 9];
    data[0] = 3;
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    let metas = [
        CpiAccountMeta { pubkey: source, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: destination, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: authority, is_signer: true, is_writable: false },
    ];
    (data, metas)
}

#[allow(clippy::too_many_arguments)]
pub fn build_whirlpool_swap(
    token_authority: Pubkey,
    whirlpool: Pubkey,
    token_owner_a: Pubkey,
    token_vault_a: Pubkey,
    token_owner_b: Pubkey,
    token_vault_b: Pubkey,
    tick_array_0: Pubkey,
    tick_array_1: Pubkey,
    tick_array_2: Pubkey,
    oracle: Pubkey,
    amount: u64,
    other_amount_threshold: u64,
    sqrt_price_limit: u128,
    amount_specified_is_input: bool,
    a_to_b: bool,
) -> ([u8; 42], [CpiAccountMeta; 11]) {
    let mut data = [0u8; 42];
    data[0..8].copy_from_slice(&IX_SWAP_DISC);
    data[8..16].copy_from_slice(&amount.to_le_bytes());
    data[16..24].copy_from_slice(&other_amount_threshold.to_le_bytes());
    data[24..40].copy_from_slice(&sqrt_price_limit.to_le_bytes());
    data[40] = u8::from(amount_specified_is_input);
    data[41] = u8::from(a_to_b);
    let metas = [
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: token_authority, is_signer: true, is_writable: false },
        CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_owner_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_vault_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_owner_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_vault_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: tick_array_0, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: tick_array_1, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: tick_array_2, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: oracle, is_signer: false, is_writable: false },
    ];
    (data, metas)
}

#[allow(clippy::too_many_arguments)]
pub fn build_whirlpool_open_position(
    funder: Pubkey,
    owner: Pubkey,
    position: Pubkey,
    position_mint: Pubkey,
    position_token_account: Pubkey,
    whirlpool: Pubkey,
    position_bump: u8,
    tick_lower: i32,
    tick_upper: i32,
) -> ([u8; 17], [CpiAccountMeta; 10]) {
    let mut data = [0u8; 17];
    data[0..8].copy_from_slice(&IX_OPEN_POSITION_DISC);
    data[8] = position_bump;
    data[9..13].copy_from_slice(&tick_lower.to_le_bytes());
    data[13..17].copy_from_slice(&tick_upper.to_le_bytes());
    let metas = [
        CpiAccountMeta { pubkey: funder, is_signer: true, is_writable: true },
        CpiAccountMeta { pubkey: owner, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: position, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: position_mint, is_signer: true, is_writable: true },
        CpiAccountMeta { pubkey: position_token_account, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: SYSTEM_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: SYSVAR_RENT_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: ASSOCIATED_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
    ];
    (data, metas)
}

#[allow(clippy::too_many_arguments)]
pub fn build_whirlpool_increase_liquidity(
    whirlpool: Pubkey,
    position_authority: Pubkey,
    position: Pubkey,
    position_token_account: Pubkey,
    token_owner_a: Pubkey,
    token_owner_b: Pubkey,
    token_vault_a: Pubkey,
    token_vault_b: Pubkey,
    tick_array_lower: Pubkey,
    tick_array_upper: Pubkey,
    liquidity_amount: u128,
    token_max_a: u64,
    token_max_b: u64,
) -> ([u8; 40], [CpiAccountMeta; 11]) {
    let mut data = [0u8; 40];
    data[0..8].copy_from_slice(&IX_INCREASE_LIQUIDITY_DISC);
    data[8..24].copy_from_slice(&liquidity_amount.to_le_bytes());
    data[24..32].copy_from_slice(&token_max_a.to_le_bytes());
    data[32..40].copy_from_slice(&token_max_b.to_le_bytes());
    let metas = [
        CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: position_authority, is_signer: true, is_writable: false },
        CpiAccountMeta { pubkey: position, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: position_token_account, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: token_owner_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_owner_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_vault_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_vault_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: tick_array_lower, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: tick_array_upper, is_signer: false, is_writable: true },
    ];
    (data, metas)
}

#[allow(clippy::too_many_arguments)]
pub fn build_whirlpool_decrease_liquidity(
    whirlpool: Pubkey,
    position_authority: Pubkey,
    position: Pubkey,
    position_token_account: Pubkey,
    token_owner_a: Pubkey,
    token_owner_b: Pubkey,
    token_vault_a: Pubkey,
    token_vault_b: Pubkey,
    tick_array_lower: Pubkey,
    tick_array_upper: Pubkey,
    liquidity_amount: u128,
    token_min_a: u64,
    token_min_b: u64,
) -> ([u8; 40], [CpiAccountMeta; 11]) {
    let mut data = [0u8; 40];
    data[0..8].copy_from_slice(&IX_DECREASE_LIQUIDITY_DISC);
    data[8..24].copy_from_slice(&liquidity_amount.to_le_bytes());
    data[24..32].copy_from_slice(&token_min_a.to_le_bytes());
    data[32..40].copy_from_slice(&token_min_b.to_le_bytes());
    let metas = [
        CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: position_authority, is_signer: true, is_writable: false },
        CpiAccountMeta { pubkey: position, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: position_token_account, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: token_owner_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_owner_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_vault_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_vault_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: tick_array_lower, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: tick_array_upper, is_signer: false, is_writable: true },
    ];
    (data, metas)
}

#[allow(clippy::too_many_arguments)]
pub fn build_whirlpool_collect_fees(
    whirlpool: Pubkey,
    position_authority: Pubkey,
    position: Pubkey,
    position_token_account: Pubkey,
    token_owner_a: Pubkey,
    token_vault_a: Pubkey,
    token_owner_b: Pubkey,
    token_vault_b: Pubkey,
) -> ([u8; 8], [CpiAccountMeta; 9]) {
    let metas = [
        CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: position_authority, is_signer: true, is_writable: false },
        CpiAccountMeta { pubkey: position, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: position_token_account, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: token_owner_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_vault_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_owner_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: token_vault_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
    ];
    (IX_COLLECT_FEES_DISC, metas)
}

pub fn build_whirlpool_close_position(
    position_authority: Pubkey,
    receiver: Pubkey,
    position: Pubkey,
    position_mint: Pubkey,
    position_token_account: Pubkey,
) -> ([u8; 8], [CpiAccountMeta; 6]) {
    let metas = [
        CpiAccountMeta { pubkey: position_authority, is_signer: true, is_writable: false },
        CpiAccountMeta { pubkey: receiver, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: position, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: position_mint, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: position_token_account, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
    ];
    (IX_CLOSE_POSITION_DISC, metas)
}

pub fn build_system_create_account(
    from: Pubkey,
    to: Pubkey,
    lamports: u64,
    space: u64,
    owner: Pubkey,
) -> ([u8; 52], [CpiAccountMeta; 2]) {
    let mut data = [0u8; 52];
    data[0..4].copy_from_slice(&0u32.to_le_bytes());
    data[4..12].copy_from_slice(&lamports.to_le_bytes());
    data[12..20].copy_from_slice(&space.to_le_bytes());
    data[20..52].copy_from_slice(&owner.0);
    let metas = [
        CpiAccountMeta { pubkey: from, is_signer: true, is_writable: true },
        CpiAccountMeta { pubkey: to, is_signer: true, is_writable: true },
    ];
    (data, metas)
}

pub const ORCA_WHIRLPOOL_PROGRAM_ID: Pubkey = WHIRLPOOL_PROGRAM_ID;

pub const JITO_STAKE_POOL_DISCRIMINATOR: [u8; 8] = *b"JITO_SPL";
pub const JITO_STAKE_POOL_SIZE: usize = 128;
pub const IX_JITO_DEPOSIT_SOL_TAG: u8 = 14;
pub const IX_JITO_WITHDRAW_SOL_TAG: u8 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JitoStakePoolAccount {
    pub pool_mint: Pubkey,
    pub reserve_stake: Pubkey,
    pub withdraw_authority: Pubkey,
    pub total_lamports: u64,
    pub pool_token_supply: u64,
}

impl JitoStakePoolAccount {
    pub fn decode(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < JITO_STAKE_POOL_SIZE || data[0..8] != JITO_STAKE_POOL_DISCRIMINATOR {
            return Err(VaultError::InvalidAccountData);
        }
        Ok(Self {
            pool_mint: read_pk(&data[8..40]),
            reserve_stake: read_pk(&data[40..72]),
            withdraw_authority: read_pk(&data[72..104]),
            total_lamports: read_u64(&data[104..112]),
            pool_token_supply: read_u64(&data[112..120]),
        })
    }

    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), VaultError> {
        if out.len() < JITO_STAKE_POOL_SIZE {
            return Err(VaultError::InvalidAccountData);
        }
        out[0..8].copy_from_slice(&JITO_STAKE_POOL_DISCRIMINATOR);
        out[8..40].copy_from_slice(&self.pool_mint.0);
        out[40..72].copy_from_slice(&self.reserve_stake.0);
        out[72..104].copy_from_slice(&self.withdraw_authority.0);
        out[104..112].copy_from_slice(&self.total_lamports.to_le_bytes());
        out[112..120].copy_from_slice(&self.pool_token_supply.to_le_bytes());
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_jito_deposit_sol(
    stake_pool: Pubkey,
    withdraw_authority: Pubkey,
    reserve_stake: Pubkey,
    funding_wsol: Pubkey,
    dest_jitosol: Pubkey,
    pool_mint: Pubkey,
    vault_authority: Pubkey,
    wsol_lamports: u64,
) -> ([u8; 9], [CpiAccountMeta; 8]) {
    let mut data = [0u8; 9];
    data[0] = IX_JITO_DEPOSIT_SOL_TAG;
    data[1..9].copy_from_slice(&wsol_lamports.to_le_bytes());
    let metas = [
        CpiAccountMeta { pubkey: stake_pool, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: withdraw_authority, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: reserve_stake, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: funding_wsol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: dest_jitosol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: pool_mint, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: vault_authority, is_signer: true, is_writable: false },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
    ];
    (data, metas)
}

#[allow(clippy::too_many_arguments)]
pub fn build_jito_withdraw_sol(
    stake_pool: Pubkey,
    withdraw_authority: Pubkey,
    source_jitosol: Pubkey,
    reserve_stake: Pubkey,
    dest_wsol: Pubkey,
    pool_mint: Pubkey,
    vault_authority: Pubkey,
    jitosol_amount: u64,
) -> ([u8; 9], [CpiAccountMeta; 8]) {
    let mut data = [0u8; 9];
    data[0] = IX_JITO_WITHDRAW_SOL_TAG;
    data[1..9].copy_from_slice(&jitosol_amount.to_le_bytes());
    let metas = [
        CpiAccountMeta { pubkey: stake_pool, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: withdraw_authority, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: vault_authority, is_signer: true, is_writable: false },
        CpiAccountMeta { pubkey: source_jitosol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: reserve_stake, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: dest_wsol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: pool_mint, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
    ];
    (data, metas)
}

#[inline]
fn read_pk(s: &[u8]) -> Pubkey {
    let mut a = [0u8; 32];
    a.copy_from_slice(s);
    Pubkey(a)
}

#[inline]
fn read_i32(s: &[u8]) -> i32 {
    i32::from_le_bytes([s[0], s[1], s[2], s[3]])
}

#[inline]
fn read_u64(s: &[u8]) -> u64 {
    u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

#[inline]
fn read_u128(s: &[u8]) -> u128 {
    let mut a = [0u8; 16];
    a.copy_from_slice(s);
    u128::from_le_bytes(a)
}
