#![cfg_attr(target_os = "solana", no_std)]
//! Native Solana EDH smart contract for open multi-tenant AMM LP + 8-hour cyclical shelf
//! top-exit + Odin headline inference oracle + 80/20 incoming-capital profit split.

pub mod error;
pub mod instructions;
pub mod processor;
pub mod sbf;
pub use sbf as edh;
pub mod state;
pub mod whirlpool;

#[cfg(not(target_os = "solana"))]
pub mod harness;

pub use error::VaultError;
pub use instructions::OdinVaultInstruction;
pub use odin_core;
pub use processor::process_instruction;
pub use state::{
    decode_benefactor_code, encode_benefactor_code, AllocationMode, BenefactorCandidate,
    CharityDaoState, OracleSignal, ProtocolConfig, VaultConfig, VaultState,
    CHARITY_DAO_DISCRIMINATOR, CHARITY_DAO_LEN, GENESIS_BENEFACTOR_GAMBIA,
    GENESIS_BENEFACTOR_GRCS_NUTRITION, GENESIS_BENEFACTOR_UP_GAMBIA_FOOD,
    GENESIS_GAMBIA_EFFECTIVE_CHARITIES, MAX_DAO_CANDIDATES, ORACLE_DISCRIMINATOR,
    ORACLE_SIGNAL_LEN, PROTOCOL_CONFIG_LEN, PROTOCOL_DISCRIMINATOR, VAULT_DISCRIMINATOR,
    VAULT_STATE_LEN,
};

#[cfg(target_os = "solana")]
mod entrypoint_solana {
    use core::mem::MaybeUninit;
    use core::panic::PanicInfo;

    use crate::processor::process_instruction;
    use crate::sbf::{deserialize_sbf_entrypoint, AccountSlot, SbfCpi, MAX_ACCOUNTS};

    #[no_mangle]
    pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
        let mut slots: [MaybeUninit<AccountSlot<'_>>; MAX_ACCOUNTS] =
            MaybeUninit::uninit().assume_init();
        let (num_accounts, ix_data, program_id) =
            match deserialize_sbf_entrypoint(input, &mut slots) {
                Ok(parsed) => parsed,
                Err(code) => return code,
            };
        let accounts =
            core::slice::from_raw_parts(slots.as_ptr() as *const AccountSlot<'_>, num_accounts);
        let mut cpi = SbfCpi;
        match process_instruction(program_id, accounts, ix_data, &mut cpi) {
            Ok(()) => 0,
            Err(e) => u64::from(e),
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        loop {}
    }
}
