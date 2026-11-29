//! Pinocchio-style zero-copy Solana EDH ABI layer, raw VM syscalls, and host test abstractions.

use odin_core::Pubkey;

use crate::error::VaultError;

pub const MAX_ACCOUNTS: usize = 36;
pub const MAX_PERMITTED_DATA_INCREASE: usize = 10_240;
const DUP_ACCOUNT_MARKER: u8 = 0xff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpiAccountMeta {
    pub pubkey: Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

pub trait CpiExecutor {
    fn unix_timestamp(&self) -> Result<i64, VaultError>;
    fn find_pda(&self, seeds: &[&[u8]], program_id: &Pubkey) -> Result<(Pubkey, u8), VaultError>;
    fn create_pda(&self, seeds: &[&[u8]], program_id: &Pubkey) -> Result<Pubkey, VaultError>;
    fn invoke_signed(
        &mut self,
        program_id: &Pubkey,
        metas: &[CpiAccountMeta],
        data: &[u8],
        accounts: &[AccountSlot<'_>],
        signer_seeds: &[&[&[u8]]],
    ) -> Result<(), VaultError>;
    fn log(&self, msg: &str);
}

#[cfg(target_os = "solana")]
mod sbf_impl {
    use super::*;
    use core::mem::MaybeUninit;
    use core::slice;

    #[repr(C)]
    struct SolClock {
        slot: u64,
        epoch_start_timestamp: i64,
        epoch: u64,
        leader_schedule_epoch: u64,
        unix_timestamp: i64,
    }

    #[repr(C)]
    struct SolAccountMeta {
        pubkey: *const Pubkey,
        is_writable: bool,
        is_signer: bool,
    }

    #[repr(C)]
    struct SolInstruction {
        program_id: *const Pubkey,
        accounts: *const SolAccountMeta,
        account_len: u64,
        data: *const u8,
        data_len: u64,
    }

    #[repr(C)]
    struct SolAccountInfo {
        key: *const Pubkey,
        lamports: *mut u64,
        data_len: u64,
        data: *mut u8,
        owner: *const Pubkey,
        rent_epoch: u64,
        is_signer: bool,
        is_writable: bool,
        executable: bool,
    }

    #[repr(C)]
    struct SolSignerSeed {
        addr: *const u8,
        len: u64,
    }

    #[repr(C)]
    struct SolSignerSeeds {
        addr: *const SolSignerSeed,
        len: u64,
    }

    extern "C" {
        fn sol_log_(message: *const u8, len: u64);
        fn sol_get_clock_sysvar(addr: *mut u8) -> u64;
        fn sol_try_find_program_address(
            seeds_addr: *const u8,
            seeds_len: u64,
            program_id: *const Pubkey,
            address_bytes: *mut Pubkey,
            bump_seed: *mut u8,
        ) -> u64;
        fn sol_create_program_address(
            seeds_addr: *const u8,
            seeds_len: u64,
            program_id: *const Pubkey,
            address_bytes: *mut Pubkey,
        ) -> u64;
        fn sol_invoke_signed_c(
            instruction_addr: *const SolInstruction,
            account_infos_addr: *const SolAccountInfo,
            account_infos_len: u64,
            signers_seeds_addr: *const SolSignerSeeds,
            signers_seeds_len: u64,
        ) -> u64;
    }

    #[derive(Clone, Copy)]
    pub struct AccountSlot<'a> {
        pub key: &'a Pubkey,
        pub owner: &'a Pubkey,
        pub is_signer: bool,
        pub is_writable: bool,
        pub executable: bool,
        lamports: *mut u64,
        data_len_ptr: *mut u64,
        data_ptr: *mut u8,
        rent_epoch: u64,
        _marker: core::marker::PhantomData<&'a mut [u8]>,
    }

    impl<'a> AccountSlot<'a> {
        pub fn key(&self) -> &Pubkey {
            self.key
        }
        pub fn owner(&self) -> &Pubkey {
            self.owner
        }
        pub fn lamports(&self) -> u64 {
            unsafe { *self.lamports }
        }
        pub fn data_len(&self) -> usize {
            unsafe { *self.data_len_ptr as usize }
        }
        pub fn with_data<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
            let slice = unsafe { slice::from_raw_parts(self.data_ptr, self.data_len()) };
            f(slice)
        }
        pub fn with_data_mut<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
            let slice = unsafe { slice::from_raw_parts_mut(self.data_ptr, self.data_len()) };
            f(slice)
        }
    }

    pub struct SbfCpi;

    impl CpiExecutor for SbfCpi {
        fn unix_timestamp(&self) -> Result<i64, VaultError> {
            let mut clk = MaybeUninit::<SolClock>::uninit();
            let rc = unsafe { sol_get_clock_sysvar(clk.as_mut_ptr() as *mut u8) };
            if rc != 0 {
                return Err(VaultError::CpiFailed);
            }
            Ok(unsafe { clk.assume_init() }.unix_timestamp)
        }

        fn find_pda(
            &self,
            seeds: &[&[u8]],
            program_id: &Pubkey,
        ) -> Result<(Pubkey, u8), VaultError> {
            let mut raw_seeds: [SolSignerSeed; 16] = unsafe { core::mem::zeroed() };
            if seeds.len() > 16 {
                return Err(VaultError::InvalidPda);
            }
            for (i, s) in seeds.iter().enumerate() {
                raw_seeds[i] = SolSignerSeed {
                    addr: s.as_ptr(),
                    len: s.len() as u64,
                };
            }
            let mut out = Pubkey::ZERO;
            let mut bump = 0u8;
            let rc = unsafe {
                sol_try_find_program_address(
                    raw_seeds.as_ptr() as *const u8,
                    seeds.len() as u64,
                    program_id as *const Pubkey,
                    &mut out as *mut Pubkey,
                    &mut bump as *mut u8,
                )
            };
            if rc != 0 {
                return Err(VaultError::InvalidPda);
            }
            Ok((out, bump))
        }

        fn create_pda(&self, seeds: &[&[u8]], program_id: &Pubkey) -> Result<Pubkey, VaultError> {
            let mut raw_seeds: [SolSignerSeed; 16] = unsafe { core::mem::zeroed() };
            if seeds.len() > 16 {
                return Err(VaultError::InvalidPda);
            }
            for (i, s) in seeds.iter().enumerate() {
                raw_seeds[i] = SolSignerSeed {
                    addr: s.as_ptr(),
                    len: s.len() as u64,
                };
            }
            let mut out = Pubkey::ZERO;
            let rc = unsafe {
                sol_create_program_address(
                    raw_seeds.as_ptr() as *const u8,
                    seeds.len() as u64,
                    program_id as *const Pubkey,
                    &mut out as *mut Pubkey,
                )
            };
            if rc != 0 {
                return Err(VaultError::InvalidPda);
            }
            Ok(out)
        }

        fn invoke_signed(
            &mut self,
            program_id: &Pubkey,
            metas: &[CpiAccountMeta],
            data: &[u8],
            accounts: &[AccountSlot<'_>],
            signer_seeds: &[&[&[u8]]],
        ) -> Result<(), VaultError> {
            if metas.len() > 16 || signer_seeds.len() > 4 {
                return Err(VaultError::CpiFailed);
            }
            let mut sol_metas: [SolAccountMeta; 16] = unsafe { core::mem::zeroed() };
            // Only pack SolAccountInfo entries actually referenced by metas (keeps stack well under 4KB SBF limit).
            let mut sol_infos: [SolAccountInfo; 16] = unsafe { core::mem::zeroed() };
            let mut info_len = 0usize;

            for (i, m) in metas.iter().enumerate() {
                sol_metas[i] = SolAccountMeta {
                    pubkey: &m.pubkey as *const Pubkey,
                    is_writable: m.is_writable,
                    is_signer: m.is_signer,
                };
                if let Some(slot) = accounts.iter().find(|a| a.key == &m.pubkey) {
                    if !sol_infos[..info_len]
                        .iter()
                        .any(|info| unsafe { *info.key == *slot.key })
                    {
                        sol_infos[info_len] = SolAccountInfo {
                            key: slot.key as *const Pubkey,
                            lamports: slot.lamports,
                            data_len: slot.data_len() as u64,
                            data: slot.data_ptr,
                            owner: slot.owner as *const Pubkey,
                            rent_epoch: slot.rent_epoch,
                            is_signer: slot.is_signer,
                            is_writable: slot.is_writable,
                            executable: slot.executable,
                        };
                        info_len += 1;
                    }
                }
            }

            let mut seed_storage: [[SolSignerSeed; 8]; 4] = unsafe { core::mem::zeroed() };
            let mut signer_groups: [SolSignerSeeds; 4] = unsafe { core::mem::zeroed() };
            for (g, group) in signer_seeds.iter().enumerate() {
                if group.len() > 8 {
                    return Err(VaultError::InvalidPda);
                }
                for (s, seed) in group.iter().enumerate() {
                    seed_storage[g][s] = SolSignerSeed {
                        addr: seed.as_ptr(),
                        len: seed.len() as u64,
                    };
                }
                signer_groups[g] = SolSignerSeeds {
                    addr: seed_storage[g].as_ptr(),
                    len: group.len() as u64,
                };
            }

            let ix = SolInstruction {
                program_id: program_id as *const Pubkey,
                accounts: sol_metas.as_ptr(),
                account_len: metas.len() as u64,
                data: data.as_ptr(),
                data_len: data.len() as u64,
            };

            let rc = unsafe {
                sol_invoke_signed_c(
                    &ix,
                    sol_infos.as_ptr(),
                    info_len as u64,
                    signer_groups.as_ptr(),
                    signer_seeds.len() as u64,
                )
            };
            if rc == 0 {
                for info in &sol_infos[..info_len] {
                    let info_key = unsafe { &*info.key };
                    for slot in accounts {
                        if slot.key == info_key {
                            unsafe { *slot.data_len_ptr = info.data_len };
                        }
                    }
                }
                Ok(())
            } else {
                Err(VaultError::CpiFailed)
            }
        }

        fn log(&self, msg: &str) {
            unsafe { sol_log_(msg.as_ptr(), msg.len() as u64) };
        }
    }

    pub unsafe fn deserialize_sbf_entrypoint<'a>(
        input: *mut u8,
        slots: &mut [MaybeUninit<AccountSlot<'a>>; MAX_ACCOUNTS],
    ) -> Result<(usize, &'a [u8], &'a Pubkey), u64> {
        let mut offset = 0usize;
        let num_accounts = *(input.add(offset) as *const u64) as usize;
        offset += 8;
        if num_accounts > MAX_ACCOUNTS {
            return Err(VaultError::NotEnoughAccounts as u64);
        }
        for i in 0..num_accounts {
            let dup = *input.add(offset);
            if dup == DUP_ACCOUNT_MARKER {
                let is_signer = *input.add(offset + 1) != 0;
                let is_writable = *input.add(offset + 2) != 0;
                let executable = *input.add(offset + 3) != 0;
                offset += 8;
                let key = &*(input.add(offset) as *const Pubkey);
                offset += 32;
                let owner = &*(input.add(offset) as *const Pubkey);
                offset += 32;
                let lamports = input.add(offset) as *mut u64;
                offset += 8;
                let data_len_ptr = input.add(offset) as *mut u64;
                let data_len = *data_len_ptr as usize;
                offset += 8;
                let data_ptr = input.add(offset);
                offset += data_len + MAX_PERMITTED_DATA_INCREASE;
                let align_pad = (8 - (data_len % 8)) % 8;
                offset += align_pad;
                let rent_epoch = *(input.add(offset) as *const u64);
                offset += 8;
                slots[i].write(AccountSlot {
                    key,
                    owner,
                    is_signer,
                    is_writable,
                    executable,
                    lamports,
                    data_len_ptr,
                    data_ptr,
                    rent_epoch,
                    _marker: core::marker::PhantomData,
                });
            } else {
                let orig = dup as usize;
                if orig >= i {
                    return Err(VaultError::InvalidAccountData as u64);
                }
                offset += 8;
                let copied = slots[orig].assume_init();
                slots[i].write(copied);
            }
        }
        let ix_len = *(input.add(offset) as *const u64) as usize;
        offset += 8;
        let ix_data = slice::from_raw_parts(input.add(offset), ix_len);
        offset += ix_len;
        let program_id = &*(input.add(offset) as *const Pubkey);
        Ok((num_accounts, ix_data, program_id))
    }
}

#[cfg(not(target_os = "solana"))]
mod host_impl {
    use super::*;
    use core::cell::RefCell;

    #[derive(Clone, Debug)]
    pub struct SimAccount {
        pub key: Pubkey,
        pub owner: Pubkey,
        pub lamports: u64,
        pub data: Vec<u8>,
        pub executable: bool,
    }

    #[derive(Clone, Copy)]
    pub struct AccountSlot<'a> {
        pub key: &'a Pubkey,
        pub owner: &'a Pubkey,
        pub is_signer: bool,
        pub is_writable: bool,
        pub executable: bool,
        pub cell: &'a RefCell<SimAccount>,
    }

    impl<'a> AccountSlot<'a> {
        pub fn key(&self) -> &Pubkey {
            self.key
        }
        pub fn owner(&self) -> &Pubkey {
            self.owner
        }
        pub fn lamports(&self) -> u64 {
            self.cell.borrow().lamports
        }
        pub fn data_len(&self) -> usize {
            self.cell.borrow().data.len()
        }
        pub fn with_data<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
            let guard = self.cell.borrow();
            f(&guard.data)
        }
        pub fn with_data_mut<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
            let mut guard = self.cell.borrow_mut();
            f(&mut guard.data)
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ParsedSbfHeader<'a> {
        pub num_accounts: usize,
        pub ix_data: &'a [u8],
        pub program_id: Pubkey,
    }

    pub fn parse_raw_sbf_buffer_for_test(buf: &[u8]) -> Result<ParsedSbfHeader<'_>, VaultError> {
        if buf.len() < 8 {
            return Err(VaultError::InvalidAccountData);
        }
        let num_accounts = u64::from_le_bytes(buf[0..8].try_into().unwrap()) as usize;
        let mut off = 8usize;
        if num_accounts > MAX_ACCOUNTS {
            return Err(VaultError::NotEnoughAccounts);
        }
        for _ in 0..num_accounts {
            if off >= buf.len() {
                return Err(VaultError::InvalidAccountData);
            }
            let dup = buf[off];
            if dup == DUP_ACCOUNT_MARKER {
                if off + 88 > buf.len() {
                    return Err(VaultError::InvalidAccountData);
                }
                off += 8 + 32 + 32 + 8;
                let data_len = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap()) as usize;
                off += 8;
                let align_pad = (8 - (data_len % 8)) % 8;
                off = off
                    .checked_add(data_len + MAX_PERMITTED_DATA_INCREASE + align_pad + 8)
                    .ok_or(VaultError::InvalidAccountData)?;
            } else {
                off += 8;
            }
        }
        if off + 8 > buf.len() {
            return Err(VaultError::InvalidAccountData);
        }
        let ix_len = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap()) as usize;
        off += 8;
        if off + ix_len + 32 > buf.len() {
            return Err(VaultError::InvalidAccountData);
        }
        let ix_data = &buf[off..off + ix_len];
        off += ix_len;
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&buf[off..off + 32]);
        Ok(ParsedSbfHeader {
            num_accounts,
            ix_data,
            program_id: Pubkey(pk),
        })
    }
}

#[cfg(not(target_os = "solana"))]
pub use host_impl::{parse_raw_sbf_buffer_for_test, AccountSlot, ParsedSbfHeader, SimAccount};
#[cfg(target_os = "solana")]
pub use sbf_impl::{deserialize_sbf_entrypoint, AccountSlot, SbfCpi};
