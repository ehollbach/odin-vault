#![no_std]
//! `odin-core`: Pure `no_std` Solana Whirlpool Q64.64 math, cyclical 8h shelf top-exit detector,
//! risk/alpha guardrails, 50/50 charity/founder fee split math, Base58, and Solana PDA/Ed25519 primitives.

pub mod base58;
pub mod defense;
pub mod ed25519;
pub mod pda;
pub mod risk;
pub mod sha256;
pub mod top_exit;
pub mod u256;
pub mod whirlpool_math;

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidBase58,
    BufferTooSmall,
    TickOutOfBounds,
    SqrtPriceOutOfBounds,
    InvalidTickRange,
    MathOverflow,
    InvalidPdaSeeds,
    InvalidPda,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct Pubkey(pub [u8; 32]);

impl Pubkey {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn new_from_array(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn from_base58_const(s: &str) -> Self {
        Self(base58::const_pubkey(s))
    }

    pub fn from_base58(s: &str) -> Result<Self, CoreError> {
        base58::decode_pubkey(s).map(Self)
    }

    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    pub const fn as_ref_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Pubkey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 44];
        let s = base58::encode_pubkey(&self.0, &mut buf);
        f.write_str(s)
    }
}

impl fmt::Debug for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

// Canonical Solana & Orca Mainnet Constants
pub const LIVE_WALLET: Pubkey =
    Pubkey::from_base58_const("EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v");
pub const MAINNET_WHIRLPOOL: Pubkey =
    Pubkey::from_base58_const("Czfq3xZZDmsdGdUyrNLtRhGc47cXcZtLG4crryfu44zE");
pub const WSOL_MINT: Pubkey =
    Pubkey::from_base58_const("So11111111111111111111111111111111111111112");
pub const USDC_MINT: Pubkey =
    Pubkey::from_base58_const("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
pub const WHIRLPOOL_PROGRAM_ID: Pubkey =
    Pubkey::from_base58_const("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc");
pub const SPL_TOKEN_PROGRAM_ID: Pubkey =
    Pubkey::from_base58_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const ASSOCIATED_TOKEN_PROGRAM_ID: Pubkey =
    Pubkey::from_base58_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
pub const SYSTEM_PROGRAM_ID: Pubkey =
    Pubkey::from_base58_const("11111111111111111111111111111111");
pub const SYSVAR_RENT_ID: Pubkey =
    Pubkey::from_base58_const("SysvarRent111111111111111111111111111111111");
pub const SYSVAR_CLOCK_ID: Pubkey =
    Pubkey::from_base58_const("SysvarC1ock11111111111111111111111111111111");

// Canonical Solana Mainnet Jito Liquid Staking (SPL Stake Pool + JitoSOL) Constants
pub const SPL_STAKE_POOL_PROGRAM_ID: Pubkey =
    Pubkey::from_base58_const("SPoo1Ku8WFXoNDMHPsrGSTSG1Y47rzgn41SLUNakuHy");
pub const JITO_STAKE_POOL: Pubkey =
    Pubkey::from_base58_const("Jito4APyf642JPZPx3hGc6WWJ8zPKtRbRs4P815Awbb");
pub const JITOSOL_MINT: Pubkey =
    Pubkey::from_base58_const("J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn");
pub const JITO_WITHDRAW_AUTHORITY: Pubkey =
    Pubkey::from_base58_const("6iQKfEyhr3bZMotVkW6beNZz5CPAkiwvgV2CTje9pVSS");
pub const JITO_RESERVE_STAKE: Pubkey =
    Pubkey::from_base58_const("BgKUXdS29YcHCFrPm5M8oLHiTzZaMDjsebggjoaQ6KFL");
pub const JITO_FEE_ACCOUNT: Pubkey =
    Pubkey::from_base58_const("feeeFLLsam6xZJFc6UQFrHqkvVt4jfmVvi2BRLkUZ4i");

/// Default placeholder program ID before `solana program deploy` assigns your anonymous mainnet pubkey.
pub const DEFAULT_ODIN_VAULT_PROGRAM_ID: Pubkey =
    Pubkey::from_base58_const("Vau1tProg1111111111111111111111111111111111");
