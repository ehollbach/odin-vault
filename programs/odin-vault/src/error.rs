//! Error codes for `odin-vault`.

use odin_core::CoreError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VaultError {
    InvalidInstruction = 1,
    InvalidAccountData = 2,
    NotEnoughAccounts = 3,
    MissingRequiredSignature = 4,
    UnauthorizedOwner = 5,
    UnauthorizedSignal = 6,
    InvalidPda = 7,
    InvalidProgramId = 8,
    InvalidWhirlpool = 9,
    InvalidTokenAccount = 10,
    InvalidConfig = 11,
    AlreadyInitialized = 12,
    VaultHalted = 13,
    NotHalted = 14,
    InsufficientFunds = 15,
    PositionMismatch = 16,
    MissingPositionAccounts = 17,
    SlippageExceeded = 18,
    MathError = 19,
    CpiFailed = 20,
    AccountNotWritable = 21,
    InvalidProtocolConfig = 22,
    InvalidOracleSignal = 23,
    InvalidFeeTreasury = 24,
}

impl From<VaultError> for u64 {
    fn from(e: VaultError) -> Self {
        e as u64
    }
}

impl From<CoreError> for VaultError {
    fn from(_: CoreError) -> Self {
        VaultError::MathError
    }
}
