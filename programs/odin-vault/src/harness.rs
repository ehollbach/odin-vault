//! Deterministic in-memory Solana SVM + SPL Token + Orca Whirlpool AMM simulator for host tests & CLI simulation.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use odin_core::pda::{
    associated_token_address, charity_dao_pda, create_program_address, find_program_address,
    oracle_signal_pda, protocol_config_pda, vault_pda, whirlpool_oracle_address,
    whirlpool_position_address,
};
use odin_core::risk::{
    jitosol_for_deposit_lamports, lamports_for_jitosol, DEFAULT_PROTOCOL_FEE_BPS,
};
use odin_core::whirlpool_math::{
    get_tick_array_start_tick_index, position_amounts, price_e6_to_sqrt_price,
    sqrt_price_to_price_e6, sqrt_price_to_tick_index, tick_index_to_sqrt_price, SOL_DECIMALS,
};
use odin_core::{
    Pubkey, ASSOCIATED_TOKEN_PROGRAM_ID, DEFAULT_ODIN_VAULT_PROGRAM_ID, JITOSOL_MINT,
    JITO_RESERVE_STAKE, JITO_STAKE_POOL, JITO_WITHDRAW_AUTHORITY, MAINNET_WHIRLPOOL,
    SPL_STAKE_POOL_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, SYSVAR_RENT_ID, USDC_MINT,
    WHIRLPOOL_PROGRAM_ID, WSOL_MINT,
};

use crate::error::VaultError;
use crate::instructions::{
    ix_call_bottom, ix_crank, ix_deposit, ix_disburse_gambia_carveout, ix_finalize_charity_epoch,
    ix_initialize_charity_dao, ix_initialize_protocol, ix_initialize_vault,
    ix_propose_charity_benefactor, ix_publish_oracle_signal, ix_reset_halt,
    ix_rotate_signal_authority, ix_set_oracle_subscription, ix_set_protocol_split, ix_stake_jito,
    ix_unstake_jito, ix_vote_charity_benefactor, ix_withdraw, BuiltIx, LiquidityPositionContext,
};
use crate::processor::process_instruction;
use crate::sbf::{AccountSlot, CpiAccountMeta, CpiExecutor, SimAccount};
use crate::state::{
    encode_benefactor_code, AllocationMode, CharityDaoState, OracleSignal, ProtocolConfig,
    VaultConfig, VaultState,
};
use crate::whirlpool::{
    JitoStakePoolAccount, PositionAccount, SplTokenAccount, WhirlpoolAccount,
    IX_CLOSE_POSITION_DISC, IX_COLLECT_FEES_DISC, IX_DECREASE_LIQUIDITY_DISC,
    IX_INCREASE_LIQUIDITY_DISC, IX_JITO_DEPOSIT_SOL_TAG, IX_JITO_WITHDRAW_SOL_TAG,
    IX_OPEN_POSITION_DISC, IX_SWAP_DISC, JITO_STAKE_POOL_SIZE, POSITION_SIZE,
    SPL_TOKEN_ACCOUNT_LEN, WHIRLPOOL_SIZE,
};

pub struct HostSvmHarness {
    pub program_id: Pubkey,
    pub whirlpool: Pubkey,
    pub pool_vault_a: Pubkey,
    pub pool_vault_b: Pubkey,
    pub admin: Pubkey,
    pub charity_treasury: Pubkey,
    pub charity_wsol: Pubkey,
    pub charity_usdc: Pubkey,
    pub founder_treasury: Pubkey,
    pub founder_wsol: Pubkey,
    pub founder_usdc: Pubkey,
    pub unix_ts: i64,
    pub accounts: BTreeMap<Pubkey, Rc<RefCell<SimAccount>>>,
    nonce: u64,
}

impl HostSvmHarness {
    pub fn new(initial_price_e6: u64, tick_spacing: u16, start_ts: i64) -> Self {
        let program_id = DEFAULT_ODIN_VAULT_PROGRAM_ID;
        let whirlpool = MAINNET_WHIRLPOOL;
        let mut h = Self {
            program_id,
            whirlpool,
            pool_vault_a: Pubkey::new_from_array([0xA1; 32]),
            pool_vault_b: Pubkey::new_from_array([0xB2; 32]),
            admin: Pubkey::ZERO,
            charity_treasury: Pubkey::ZERO,
            charity_wsol: Pubkey::ZERO,
            charity_usdc: Pubkey::ZERO,
            founder_treasury: Pubkey::ZERO,
            founder_wsol: Pubkey::ZERO,
            founder_usdc: Pubkey::ZERO,
            unix_ts: start_ts,
            accounts: BTreeMap::new(),
            nonce: 1,
        };

        for prog in [
            program_id,
            WHIRLPOOL_PROGRAM_ID,
            SPL_STAKE_POOL_PROGRAM_ID,
            SPL_TOKEN_PROGRAM_ID,
            ASSOCIATED_TOKEN_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
            SYSVAR_RENT_ID,
        ] {
            h.accounts.insert(
                prog,
                Rc::new(RefCell::new(SimAccount {
                    key: prog,
                    owner: SYSTEM_PROGRAM_ID,
                    lamports: 1_000_000_000,
                    data: Vec::new(),
                    executable: true,
                })),
            );
        }

        // Initialize simulated Mainnet Jito Stake Pool (`Jito4APyf642JPZPx3hGc6WWJ8zPKtRbRs4P815Awbb`)
        let jito_pool = JitoStakePoolAccount {
            pool_mint: JITOSOL_MINT,
            reserve_stake: JITO_RESERVE_STAKE,
            withdraw_authority: JITO_WITHDRAW_AUTHORITY,
            total_lamports: 1_000_000 * 1_000_000_000,
            pool_token_supply: 1_000_000 * 1_000_000_000,
        };
        let mut jito_buf = vec![0u8; JITO_STAKE_POOL_SIZE];
        jito_pool.encode_into(&mut jito_buf).unwrap();
        h.accounts.insert(
            JITO_STAKE_POOL,
            Rc::new(RefCell::new(SimAccount {
                key: JITO_STAKE_POOL,
                owner: SPL_STAKE_POOL_PROGRAM_ID,
                lamports: 10_000_000,
                data: jito_buf,
                executable: false,
            })),
        );
        h.insert_token_account(
            JITO_RESERVE_STAKE,
            WSOL_MINT,
            JITO_WITHDRAW_AUTHORITY,
            1_000_000 * 1_000_000_000,
        );
        h.ensure_empty_account(JITO_WITHDRAW_AUTHORITY);
        h.ensure_empty_account(JITOSOL_MINT);

        h.insert_token_account(
            h.pool_vault_a,
            WSOL_MINT,
            whirlpool,
            1_000_000 * 1_000_000_000,
        );
        h.insert_token_account(h.pool_vault_b, USDC_MINT, whirlpool, 100_000_000 * 1_000_000);

        let sp = price_e6_to_sqrt_price(initial_price_e6);
        let tick = sqrt_price_to_tick_index(sp).unwrap();
        let wp = WhirlpoolAccount {
            tick_spacing,
            fee_rate: 400,
            protocol_fee_rate: 1_300,
            liquidity: 500_000_000_000_000,
            sqrt_price: sp,
            tick_current_index: tick,
            token_mint_a: WSOL_MINT,
            token_vault_a: h.pool_vault_a,
            fee_growth_global_a: 0,
            token_mint_b: USDC_MINT,
            token_vault_b: h.pool_vault_b,
            fee_growth_global_b: 0,
        };
        let mut wp_buf = vec![0u8; WHIRLPOOL_SIZE];
        wp.encode_into(&mut wp_buf).unwrap();
        h.accounts.insert(
            whirlpool,
            Rc::new(RefCell::new(SimAccount {
                key: whirlpool,
                owner: WHIRLPOOL_PROGRAM_ID,
                lamports: 10_000_000,
                data: wp_buf,
                executable: false,
            })),
        );

        let (oracle_wp, _) =
            whirlpool_oracle_address(&WHIRLPOOL_PROGRAM_ID, &whirlpool).unwrap();
        h.ensure_empty_account(oracle_wp);

        // Initialize default protocol treasuries (50% charity / 50% founder, 10% fee on profits only)
        let (admin, _, _) = h.create_wallet(0, 0);
        let (charity, cw, cu) = h.create_wallet(0, 0);
        let (founder, fw, fu) = h.create_wallet(0, 0);
        h.admin = admin;
        h.charity_treasury = charity;
        h.charity_wsol = cw;
        h.charity_usdc = cu;
        h.founder_treasury = founder;
        h.founder_wsol = fw;
        h.founder_usdc = fu;
        h.init_protocol(admin, charity, founder, DEFAULT_PROTOCOL_FEE_BPS)
            .unwrap();

        h
    }

    pub fn next_keypair_pubkey(&mut self) -> Pubkey {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&self.nonce.to_le_bytes());
        bytes[31] = 0x55;
        self.nonce += 1;
        Pubkey(bytes)
    }

    pub fn insert_token_account(&mut self, key: Pubkey, mint: Pubkey, owner: Pubkey, amount: u64) {
        let tok = SplTokenAccount {
            mint,
            owner,
            amount,
            state: 1,
        };
        let mut buf = vec![0u8; SPL_TOKEN_ACCOUNT_LEN];
        tok.encode_into(&mut buf).unwrap();
        self.accounts.insert(
            key,
            Rc::new(RefCell::new(SimAccount {
                key,
                owner: SPL_TOKEN_PROGRAM_ID,
                lamports: 2_039_280,
                data: buf,
                executable: false,
            })),
        );
    }

    pub fn ensure_empty_account(&mut self, key: Pubkey) {
        self.accounts.entry(key).or_insert_with(|| {
            Rc::new(RefCell::new(SimAccount {
                key,
                owner: SYSTEM_PROGRAM_ID,
                lamports: 0,
                data: Vec::new(),
                executable: false,
            }))
        });
    }

    pub fn create_wallet(
        &mut self,
        wsol_lamports: u64,
        usdc_micros: u64,
    ) -> (Pubkey, Pubkey, Pubkey) {
        let owner = self.next_keypair_pubkey();
        self.accounts.insert(
            owner,
            Rc::new(RefCell::new(SimAccount {
                key: owner,
                owner: SYSTEM_PROGRAM_ID,
                lamports: 10_000_000_000,
                data: Vec::new(),
                executable: false,
            })),
        );
        let (wsol_ata, _) = associated_token_address(&owner, &WSOL_MINT).unwrap();
        let (usdc_ata, _) = associated_token_address(&owner, &USDC_MINT).unwrap();
        self.insert_token_account(wsol_ata, WSOL_MINT, owner, wsol_lamports);
        self.insert_token_account(usdc_ata, USDC_MINT, owner, usdc_micros);
        (owner, wsol_ata, usdc_ata)
    }

    pub fn vault_accounts_for_owner(&mut self, owner: &Pubkey) -> (Pubkey, Pubkey, Pubkey, u8) {
        let (vault_state, bump) = vault_pda(&self.program_id, owner).unwrap();
        let (vault_wsol, _) = associated_token_address(&vault_state, &WSOL_MINT).unwrap();
        let (vault_usdc, _) = associated_token_address(&vault_state, &USDC_MINT).unwrap();
        let (vault_jitosol, _) = associated_token_address(&vault_state, &JITOSOL_MINT).unwrap();
        self.insert_token_account(vault_wsol, WSOL_MINT, vault_state, 0);
        self.insert_token_account(vault_usdc, USDC_MINT, vault_state, 0);
        self.insert_token_account(vault_jitosol, JITOSOL_MINT, vault_state, 0);
        (vault_state, vault_wsol, vault_usdc, bump)
    }

    pub fn read_jito_pool(&self) -> JitoStakePoolAccount {
        let cell = self.accounts.get(&JITO_STAKE_POOL).unwrap();
        JitoStakePoolAccount::decode(&cell.borrow().data).unwrap()
    }

    /// Simulates Jito validator + MEV staking rewards growing the Jito Stake Pool's underlying
    /// `total_lamports` by `yield_bps` basis points relative to `pool_token_supply`.
    pub fn accrue_jito_validator_yield_bps(&mut self, yield_bps: u64) {
        let mut pool = self.read_jito_pool();
        let added = ((pool.total_lamports as u128) * (yield_bps as u128) / 10_000) as u64;
        pool.total_lamports = pool.total_lamports.saturating_add(added);
        {
            let cell = self.accounts.get(&JITO_STAKE_POOL).unwrap();
            let mut guard = cell.borrow_mut();
            pool.encode_into(&mut guard.data).unwrap();
        }
        {
            let cell = self.accounts.get(&JITO_RESERVE_STAKE).unwrap();
            let mut guard = cell.borrow_mut();
            let mut tok = SplTokenAccount::decode(&guard.data).unwrap();
            tok.amount = tok.amount.saturating_add(added);
            tok.encode_into(&mut guard.data).unwrap();
        }
    }

    pub fn set_market_price_e6(&mut self, price_e6: u64) {
        let sp = price_e6_to_sqrt_price(price_e6);
        let tick = sqrt_price_to_tick_index(sp).unwrap();
        let cell = self.accounts.get(&self.whirlpool).unwrap();
        let mut guard = cell.borrow_mut();
        let mut wp = WhirlpoolAccount::decode(&guard.data).unwrap();
        wp.sqrt_price = sp;
        wp.tick_current_index = tick;
        wp.encode_into(&mut guard.data).unwrap();
    }

    pub fn accrue_lp_fees(&mut self, position_mint: &Pubkey, fee_a: u64, fee_b: u64) {
        let (pos_pda, _) =
            whirlpool_position_address(&WHIRLPOOL_PROGRAM_ID, position_mint).unwrap();
        let cell = self.accounts.get(&pos_pda).unwrap();
        let mut guard = cell.borrow_mut();
        let mut pos = PositionAccount::decode(&guard.data).unwrap();
        pos.fee_owed_a = pos.fee_owed_a.saturating_add(fee_a);
        pos.fee_owed_b = pos.fee_owed_b.saturating_add(fee_b);
        pos.encode_into(&mut guard.data).unwrap();
    }

    pub fn advance_clock(&mut self, secs: i64) {
        self.unix_ts += secs;
    }

    pub fn token_balance(&self, acc: &Pubkey) -> u64 {
        let Some(cell) = self.accounts.get(acc) else {
            return 0;
        };
        let guard = cell.borrow();
        if guard.data.len() < SPL_TOKEN_ACCOUNT_LEN {
            return 0;
        }
        SplTokenAccount::decode(&guard.data)
            .map(|t| t.amount)
            .unwrap_or(0)
    }

    pub fn read_vault(&self, vault_pda_key: &Pubkey) -> VaultState {
        let cell = self.accounts.get(vault_pda_key).unwrap();
        VaultState::deserialize(&cell.borrow().data).unwrap()
    }

    pub fn read_protocol(&self) -> ProtocolConfig {
        let (p, _) = protocol_config_pda(&self.program_id).unwrap();
        let cell = self.accounts.get(&p).unwrap();
        ProtocolConfig::deserialize(&cell.borrow().data).unwrap()
    }

    pub fn read_charity_dao(&self) -> CharityDaoState {
        let (d, _) = charity_dao_pda(&self.program_id).unwrap();
        let cell = self.accounts.get(&d).unwrap();
        CharityDaoState::deserialize(&cell.borrow().data).unwrap()
    }

    pub fn read_oracle_signal(&self, oracle_pda: &Pubkey) -> OracleSignal {
        let cell = self.accounts.get(oracle_pda).unwrap();
        OracleSignal::deserialize(&cell.borrow().data).unwrap()
    }

    pub fn read_whirlpool(&self) -> WhirlpoolAccount {
        let cell = self.accounts.get(&self.whirlpool).unwrap();
        WhirlpoolAccount::decode(&cell.borrow().data).unwrap()
    }

    pub fn read_position(&self, pos_mint: &Pubkey) -> Option<PositionAccount> {
        let (pos_pda, _) = whirlpool_position_address(&WHIRLPOOL_PROGRAM_ID, pos_mint).ok()?;
        let cell = self.accounts.get(&pos_pda)?;
        PositionAccount::decode(&cell.borrow().data).ok()
    }

    pub fn vault_book_e6(&self, vault_pda_key: &Pubkey) -> u64 {
        let st = self.read_vault(vault_pda_key);
        let wp = self.read_whirlpool();
        let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);
        let wsol = self.token_balance(&st.vault_wsol);
        let usdc = self.token_balance(&st.vault_usdc);
        let (pa, pb, fa, fb) = if st.has_position {
            if let Some(pos) = self.read_position(&st.position_mint) {
                let (a, b) = position_amounts(
                    pos.liquidity,
                    wp.sqrt_price,
                    pos.tick_lower_index,
                    pos.tick_upper_index,
                )
                .unwrap_or((0, 0));
                (a, b, pos.fee_owed_a, pos.fee_owed_b)
            } else {
                (0, 0, 0, 0)
            }
        } else {
            (0, 0, 0, 0)
        };
        let (vault_jitosol, _) = associated_token_address(vault_pda_key, &JITOSOL_MINT).unwrap();
        let jito_bal = self.token_balance(&vault_jitosol);
        let jito_pool = self.read_jito_pool();
        let jito_sol_lamports = lamports_for_jitosol(
            jito_bal,
            jito_pool.total_lamports,
            jito_pool.pool_token_supply,
        );
        odin_core::risk::book_usd_e6(wsol + jito_sol_lamports + pa + fa, usdc + pb + fb, price_e6)
    }

    pub fn tick_arrays_for_whirlpool(&mut self) -> (Pubkey, Pubkey, Pubkey) {
        let wp = self.read_whirlpool();
        let start = get_tick_array_start_tick_index(wp.tick_current_index, wp.tick_spacing);
        let span = 88 * (wp.tick_spacing as i32);
        let mut arr = [Pubkey::ZERO; 3];
        for (i, offset) in [-span, 0, span].iter().enumerate() {
            let s = format!("{}", start + offset);
            let (ta, _) = find_program_address(
                &[b"tick_array", &self.whirlpool.0, s.as_bytes()],
                &WHIRLPOOL_PROGRAM_ID,
            )
            .unwrap();
            self.ensure_empty_account(ta);
            arr[i] = ta;
        }
        (arr[0], arr[1], arr[2])
    }

    pub fn execute_ix(&mut self, ix: &BuiltIx, signers: &[&Pubkey]) -> Result<(), VaultError> {
        let signer_set: BTreeSet<Pubkey> = signers.iter().map(|k| **k).collect();
        let mut cells: Vec<Rc<RefCell<SimAccount>>> = Vec::with_capacity(ix.accounts.len());
        let mut keys: Vec<Pubkey> = Vec::with_capacity(ix.accounts.len());
        let mut owners: Vec<Pubkey> = Vec::with_capacity(ix.accounts.len());
        let mut execs: Vec<bool> = Vec::with_capacity(ix.accounts.len());

        for meta in &ix.accounts {
            self.ensure_empty_account(meta.pubkey);
            let rc = self.accounts.get(&meta.pubkey).unwrap().clone();
            {
                let b = rc.borrow();
                keys.push(b.key);
                owners.push(b.owner);
                execs.push(b.executable);
            }
            cells.push(rc);
        }

        let mut slots: Vec<AccountSlot<'_>> = Vec::with_capacity(ix.accounts.len());
        for i in 0..ix.accounts.len() {
            let meta = &ix.accounts[i];
            slots.push(AccountSlot {
                key: &keys[i],
                owner: &owners[i],
                is_signer: meta.is_signer && signer_set.contains(&meta.pubkey),
                is_writable: meta.is_writable,
                executable: execs[i],
                cell: &cells[i],
            });
        }

        let program_id = ix.program_id;
        process_instruction(&program_id, &slots, &ix.data, self)
    }

    pub fn init_protocol(
        &mut self,
        admin: Pubkey,
        charity: Pubkey,
        founder: Pubkey,
        fee_bps: u16,
    ) -> Result<Pubkey, VaultError> {
        let ix = ix_initialize_protocol(self.program_id, admin, charity, founder, fee_bps)?;
        self.execute_ix(&ix, &[&admin])?;
        Ok(protocol_config_pda(&self.program_id)?.0)
    }

    pub fn publish_oracle_signal(
        &mut self,
        oracle_authority: Pubkey,
        regime: AllocationMode,
        confidence_bps: u16,
        headline_hash: [u8; 32],
        shelf_hours: u8,
    ) -> Result<Pubkey, VaultError> {
        let ix = ix_publish_oracle_signal(
            self.program_id,
            oracle_authority,
            regime,
            confidence_bps,
            headline_hash,
            shelf_hours,
        )?;
        self.execute_ix(&ix, &[&oracle_authority])?;
        Ok(oracle_signal_pda(&self.program_id, &oracle_authority)?.0)
    }

    pub fn init_vault(
        &mut self,
        owner: Pubkey,
        signal_authority: Pubkey,
        config: VaultConfig,
    ) -> Result<Pubkey, VaultError> {
        let (vault_state, vault_wsol, vault_usdc, _) = self.vault_accounts_for_owner(&owner);
        let ix = ix_initialize_vault(
            self.program_id,
            owner,
            signal_authority,
            self.whirlpool,
            vault_wsol,
            vault_usdc,
            config,
        )?;
        self.execute_ix(&ix, &[&owner])?;
        Ok(vault_state)
    }

    pub fn deposit(
        &mut self,
        owner: Pubkey,
        owner_wsol: Pubkey,
        owner_usdc: Pubkey,
        wsol_lamports: u64,
        usdc_micros: u64,
    ) -> Result<(), VaultError> {
        let (vault_state, _) = vault_pda(&self.program_id, &owner)?;
        let st = self.read_vault(&vault_state);
        let ix = ix_deposit(
            self.program_id,
            owner,
            owner_wsol,
            owner_usdc,
            st.vault_wsol,
            st.vault_usdc,
            self.whirlpool,
            wsol_lamports,
            usdc_micros,
        )?;
        self.execute_ix(&ix, &[&owner])
    }

    pub fn build_context(
        &mut self,
        old_mint: Option<Pubkey>,
        new_mint: Option<Pubkey>,
        odin_oracle_signal: Option<Pubkey>,
    ) -> LiquidityPositionContext {
        let (ta0, ta1, ta2) = self.tick_arrays_for_whirlpool();
        LiquidityPositionContext {
            whirlpool: self.whirlpool,
            pool_vault_a: self.pool_vault_a,
            pool_vault_b: self.pool_vault_b,
            charity_treasury: self.charity_treasury,
            founder_treasury: self.founder_treasury,
            tick_array_0: ta0,
            tick_array_1: ta1,
            tick_array_2: ta2,
            old_position_mint: old_mint,
            old_tick_array_lower: Some(ta0),
            old_tick_array_upper: Some(ta2),
            new_position_mint: new_mint,
            new_tick_array_lower: Some(ta0),
            new_tick_array_upper: Some(ta2),
            odin_oracle_signal,
        }
    }

    pub fn call_bottom(
        &mut self,
        owner: Pubkey,
        authority: Pubkey,
        mode: AllocationMode,
    ) -> Result<(), VaultError> {
        let (vault_state, _) = vault_pda(&self.program_id, &owner)?;
        let st = self.read_vault(&vault_state);
        let old_mint = if st.has_position {
            Some(st.position_mint)
        } else {
            None
        };
        let new_mint = self.next_keypair_pubkey();
        let ctx = self.build_context(old_mint, Some(new_mint), None);
        let ix = ix_call_bottom(
            self.program_id,
            owner,
            authority,
            authority,
            st.vault_wsol,
            st.vault_usdc,
            mode,
            &ctx,
        )?;
        self.execute_ix(&ix, &[&authority, &new_mint])
    }

    pub fn crank(
        &mut self,
        owner: Pubkey,
        authority: Pubkey,
        authority_signs: bool,
        observed_daily_vol_bps: Option<u32>,
    ) -> Result<(), VaultError> {
        let (vault_state, _) = vault_pda(&self.program_id, &owner)?;
        let st = self.read_vault(&vault_state);
        let old_mint = if st.has_position {
            Some(st.position_mint)
        } else {
            None
        };
        let oracle_opt = if st.config.subscribed_oracle != Pubkey::ZERO {
            Some(st.config.subscribed_oracle)
        } else {
            None
        };
        let new_mint = self.next_keypair_pubkey();
        let ctx = self.build_context(old_mint, Some(new_mint), oracle_opt);
        let ix = ix_crank(
            self.program_id,
            owner,
            authority,
            authority_signs,
            authority,
            true,
            st.vault_wsol,
            st.vault_usdc,
            observed_daily_vol_bps,
            &ctx,
        )?;
        self.execute_ix(&ix, &[&authority, &new_mint])
    }

    pub fn rotate_signal(
        &mut self,
        owner: Pubkey,
        signer: Pubkey,
        new_signal: Pubkey,
    ) -> Result<(), VaultError> {
        let ix = ix_rotate_signal_authority(self.program_id, owner, signer, new_signal)?;
        self.execute_ix(&ix, &[&signer])
    }

    pub fn set_oracle_subscription(
        &mut self,
        owner: Pubkey,
        signer: Pubkey,
        oracle_signal: Pubkey,
        min_confidence_bps: u16,
    ) -> Result<(), VaultError> {
        let ix = ix_set_oracle_subscription(
            self.program_id,
            owner,
            signer,
            oracle_signal,
            min_confidence_bps,
        )?;
        self.execute_ix(&ix, &[&signer])
    }

    pub fn reset_halt(&mut self, owner: Pubkey, signer: Pubkey) -> Result<(), VaultError> {
        let (vault_state, _) = vault_pda(&self.program_id, &owner)?;
        let st = self.read_vault(&vault_state);
        let ix = ix_reset_halt(
            self.program_id,
            owner,
            signer,
            self.whirlpool,
            st.vault_wsol,
            st.vault_usdc,
        )?;
        self.execute_ix(&ix, &[&signer])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn withdraw(
        &mut self,
        owner: Pubkey,
        signer: Pubkey,
        dest_wsol: Pubkey,
        dest_usdc: Pubkey,
        wsol_lamports: u64,
        usdc_micros: u64,
        close_lp: bool,
    ) -> Result<(), VaultError> {
        let (vault_state, _) = vault_pda(&self.program_id, &owner)?;
        let st = self.read_vault(&vault_state);
        let close_ctx = if close_lp && st.has_position {
            let (ta0, _, ta2) = self.tick_arrays_for_whirlpool();
            Some((
                self.charity_treasury,
                self.founder_treasury,
                self.pool_vault_a,
                self.pool_vault_b,
                st.position_mint,
                ta0,
                ta2,
            ))
        } else {
            None
        };
        let ix = ix_withdraw(
            self.program_id,
            owner,
            signer,
            st.vault_wsol,
            st.vault_usdc,
            dest_wsol,
            dest_usdc,
            self.whirlpool,
            wsol_lamports,
            usdc_micros,
            close_lp,
            close_ctx,
        )?;
        self.execute_ix(&ix, &[&signer])
    }

    pub fn stake_jito(
        &mut self,
        owner: Pubkey,
        authority: Pubkey,
        wsol_lamports: u64,
    ) -> Result<(), VaultError> {
        let ix = ix_stake_jito(self.program_id, owner, authority, wsol_lamports)?;
        self.execute_ix(&ix, &[&authority])
    }

    pub fn unstake_jito(
        &mut self,
        owner: Pubkey,
        authority: Pubkey,
        jitosol_amount: u64,
    ) -> Result<(), VaultError> {
        let ix = ix_unstake_jito(
            self.program_id,
            owner,
            authority,
            self.whirlpool,
            self.charity_treasury,
            self.founder_treasury,
            jitosol_amount,
        )?;
        self.execute_ix(&ix, &[&authority])
    }

    pub fn set_protocol_split(
        &mut self,
        admin: Pubkey,
        charity_share_bps: u16,
    ) -> Result<(), VaultError> {
        let ix = ix_set_protocol_split(self.program_id, admin, charity_share_bps)?;
        self.execute_ix(&ix, &[&admin])
    }

    pub fn disburse_gambia_carveout(
        &mut self,
        owner: Pubkey,
        authority: Pubkey,
    ) -> Result<(), VaultError> {
        let ix = ix_disburse_gambia_carveout(
            self.program_id,
            owner,
            authority,
            self.charity_treasury,
        )?;
        self.execute_ix(&ix, &[&authority])
    }

    pub fn init_charity_dao(&mut self, admin: Pubkey) -> Result<Pubkey, VaultError> {
        let ix = ix_initialize_charity_dao(self.program_id, admin)?;
        self.execute_ix(&ix, &[&admin])?;
        Ok(charity_dao_pda(&self.program_id)?.0)
    }

    pub fn propose_charity_benefactor(
        &mut self,
        proposer: Pubkey,
        name: &str,
        treasury: Pubkey,
    ) -> Result<(), VaultError> {
        let ix = ix_propose_charity_benefactor(
            self.program_id,
            proposer,
            encode_benefactor_code(name),
            treasury,
        )?;
        self.execute_ix(&ix, &[&proposer])
    }

    pub fn vote_charity_benefactor(
        &mut self,
        owner: Pubkey,
        candidate_index: u8,
    ) -> Result<(), VaultError> {
        let ix = ix_vote_charity_benefactor(self.program_id, owner, candidate_index)?;
        self.execute_ix(&ix, &[&owner])
    }

    pub fn finalize_charity_epoch(&mut self, admin: Pubkey) -> Result<(), VaultError> {
        let ix = ix_finalize_charity_epoch(self.program_id, admin)?;
        self.execute_ix(&ix, &[&admin])?;
        let proto = self.read_protocol();
        self.charity_treasury = proto.charity_treasury;
        let (cw, _) = associated_token_address(&proto.charity_treasury, &WSOL_MINT)?;
        let (cu, _) = associated_token_address(&proto.charity_treasury, &USDC_MINT)?;
        self.charity_wsol = cw;
        self.charity_usdc = cu;
        Ok(())
    }

    /// End-to-end automated off-chain oracle -> public multi-tenant on-chain repricing + Jito
    /// idle-wSOL staking loop:
    /// 1. Publishes `PublishOracleSignal` once on-chain for `oracle_authority`.
    /// 2. For each subscribed public vault in `owners`:
    ///    - If transitioning into `Buy80_20` or `Hodl50_50` while holding staked `JitoSOL`,
    ///      automatically calls `UnstakeJito` first so principal + Jito validator yield deploy into LP.
    ///    - Executes permissionless `Crank` against the published `OracleSignal` PDA.
    ///    - If `auto_stake_idle_jito` is true and idle `vault_wsol` remains after `Crank`,
    ///      automatically stakes idle `vault_wsol` into Jito's validator pool (`StakeJito`).
    #[allow(clippy::too_many_arguments)]
    pub fn auto_reprice_public_vaults(
        &mut self,
        oracle_authority: Pubkey,
        keeper_funder: Pubkey,
        regime: AllocationMode,
        confidence_bps: u16,
        headline_hash: [u8; 32],
        shelf_hours: u8,
        owners: &[Pubkey],
        auto_stake_idle_jito: bool,
    ) -> Result<Pubkey, VaultError> {
        let oracle_pda = self.publish_oracle_signal(
            oracle_authority,
            regime,
            confidence_bps,
            headline_hash,
            shelf_hours,
        )?;
        for &owner in owners {
            let (vpda, _) = vault_pda(&self.program_id, &owner)?;
            let st_before = self.read_vault(&vpda);
            if matches!(regime, AllocationMode::Buy80_20 | AllocationMode::Hodl50_50)
                && st_before.staked_jitosol_amount > 0
            {
                let auth = st_before.signal_authority;
                self.unstake_jito(owner, auth, u64::MAX)?;
            }
            self.crank(owner, keeper_funder, false, None)?;
            if auto_stake_idle_jito {
                let st_after = self.read_vault(&vpda);
                let idle_wsol = self.token_balance(&st_after.vault_wsol);
                if idle_wsol > 0 {
                    let auth = st_after.signal_authority;
                    self.stake_jito(owner, auth, idle_wsol)?;
                }
            }
        }
        Ok(oracle_pda)
    }
}

impl CpiExecutor for HostSvmHarness {
    fn unix_timestamp(&self) -> Result<i64, VaultError> {
        Ok(self.unix_ts)
    }

    fn find_pda(&self, seeds: &[&[u8]], program_id: &Pubkey) -> Result<(Pubkey, u8), VaultError> {
        Ok(find_program_address(seeds, program_id)?)
    }

    fn create_pda(&self, seeds: &[&[u8]], program_id: &Pubkey) -> Result<Pubkey, VaultError> {
        Ok(create_program_address(seeds, program_id)?)
    }

    fn invoke_signed(
        &mut self,
        program_id: &Pubkey,
        metas: &[CpiAccountMeta],
        data: &[u8],
        accounts: &[AccountSlot<'_>],
        signer_seeds: &[&[&[u8]]],
    ) -> Result<(), VaultError> {
        let mut effective_signers: BTreeSet<Pubkey> = BTreeSet::new();
        let mut writable_keys: BTreeSet<Pubkey> = BTreeSet::new();
        for a in accounts {
            if a.is_signer {
                effective_signers.insert(*a.key());
            }
            if a.is_writable {
                writable_keys.insert(*a.key());
            }
        }
        for group in signer_seeds {
            let pda = create_program_address(group, &self.program_id)?;
            effective_signers.insert(pda);
        }

        for m in metas {
            if m.is_signer && !effective_signers.contains(&m.pubkey) {
                return Err(VaultError::MissingRequiredSignature);
            }
            if m.is_writable && !writable_keys.contains(&m.pubkey) {
                return Err(VaultError::AccountNotWritable);
            }
        }

        if *program_id == SYSTEM_PROGRAM_ID {
            return self.exec_system(metas, data, &effective_signers);
        }
        if *program_id == SPL_TOKEN_PROGRAM_ID {
            return self.exec_spl_token(metas, data, &effective_signers);
        }
        if *program_id == WHIRLPOOL_PROGRAM_ID {
            return self.exec_whirlpool(metas, data, &effective_signers);
        }
        if *program_id == SPL_STAKE_POOL_PROGRAM_ID {
            return self.exec_jito_stake_pool(metas, data, &effective_signers);
        }
        Err(VaultError::InvalidProgramId)
    }

    fn log(&self, msg: &str) {
        let _ = msg;
    }
}

impl HostSvmHarness {
    fn exec_system(
        &mut self,
        metas: &[CpiAccountMeta],
        data: &[u8],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if data.len() < 52 || u32::from_le_bytes(data[0..4].try_into().unwrap()) != 0 {
            return Err(VaultError::CpiFailed);
        }
        let lamports = u64::from_le_bytes(data[4..12].try_into().unwrap());
        let space = u64::from_le_bytes(data[12..20].try_into().unwrap()) as usize;
        let mut owner_bytes = [0u8; 32];
        owner_bytes.copy_from_slice(&data[20..52]);
        let new_owner = Pubkey(owner_bytes);

        let from = metas[0].pubkey;
        let to = metas[1].pubkey;
        if !signers.contains(&from) || !signers.contains(&to) {
            return Err(VaultError::MissingRequiredSignature);
        }
        {
            let mut f = self.accounts.get(&from).ok_or(VaultError::CpiFailed)?.borrow_mut();
            if f.lamports < lamports {
                return Err(VaultError::InsufficientFunds);
            }
            f.lamports -= lamports;
        }
        {
            let mut t = self.accounts.get(&to).ok_or(VaultError::CpiFailed)?.borrow_mut();
            t.lamports += lamports;
            t.owner = new_owner;
            t.data = vec![0u8; space];
        }
        Ok(())
    }

    fn exec_spl_token(
        &mut self,
        metas: &[CpiAccountMeta],
        data: &[u8],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if data.len() < 9 || data[0] != 3 || metas.len() < 3 {
            return Err(VaultError::CpiFailed);
        }
        let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
        let src_key = metas[0].pubkey;
        let dst_key = metas[1].pubkey;
        let auth_key = metas[2].pubkey;
        if !signers.contains(&auth_key) {
            return Err(VaultError::MissingRequiredSignature);
        }
        self.transfer_spl(src_key, dst_key, auth_key, amount)
    }

    fn transfer_spl(
        &mut self,
        src_key: Pubkey,
        dst_key: Pubkey,
        auth_key: Pubkey,
        amount: u64,
    ) -> Result<(), VaultError> {
        if amount == 0 || src_key == dst_key {
            return Ok(());
        }
        let mint = {
            let mut src = self.accounts.get(&src_key).ok_or(VaultError::CpiFailed)?.borrow_mut();
            let mut tok = SplTokenAccount::decode(&src.data)?;
            if tok.owner != auth_key || tok.amount < amount {
                return Err(VaultError::InsufficientFunds);
            }
            tok.amount -= amount;
            tok.encode_into(&mut src.data)?;
            tok.mint
        };
        let mut dst = self.accounts.get(&dst_key).ok_or(VaultError::CpiFailed)?.borrow_mut();
        let mut tok = SplTokenAccount::decode(&dst.data)?;
        if tok.mint != mint {
            return Err(VaultError::InvalidTokenAccount);
        }
        tok.amount = tok.amount.saturating_add(amount);
        tok.encode_into(&mut dst.data)?;
        Ok(())
    }

    fn exec_whirlpool(
        &mut self,
        metas: &[CpiAccountMeta],
        data: &[u8],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if data.len() < 8 {
            return Err(VaultError::CpiFailed);
        }
        let disc: [u8; 8] = data[0..8].try_into().unwrap();
        match disc {
            IX_SWAP_DISC => self.wp_swap(metas, data, signers),
            IX_OPEN_POSITION_DISC => self.wp_open_position(metas, data, signers),
            IX_INCREASE_LIQUIDITY_DISC => self.wp_increase_liquidity(metas, data, signers),
            IX_DECREASE_LIQUIDITY_DISC => self.wp_decrease_liquidity(metas, data, signers),
            IX_COLLECT_FEES_DISC => self.wp_collect_fees(metas, signers),
            IX_CLOSE_POSITION_DISC => self.wp_close_position(metas, signers),
            _ => Err(VaultError::CpiFailed),
        }
    }

    fn wp_swap(
        &mut self,
        metas: &[CpiAccountMeta],
        data: &[u8],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if data.len() < 42 || metas.len() < 11 {
            return Err(VaultError::CpiFailed);
        }
        let amount = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let threshold = u64::from_le_bytes(data[16..24].try_into().unwrap());
        let amount_is_input = data[40] != 0;
        let a_to_b = data[41] != 0;
        if !amount_is_input {
            return Err(VaultError::CpiFailed);
        }
        let auth = metas[1].pubkey;
        let wp_key = metas[2].pubkey;
        let owner_a = metas[3].pubkey;
        let vault_a = metas[4].pubkey;
        let owner_b = metas[5].pubkey;
        let vault_b = metas[6].pubkey;
        if !signers.contains(&auth) {
            return Err(VaultError::MissingRequiredSignature);
        }
        let wp = {
            let cell = self.accounts.get(&wp_key).ok_or(VaultError::CpiFailed)?;
            let guard = cell.borrow();
            WhirlpoolAccount::decode(&guard.data)?
        };
        let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);
        let lamports_per_sol = 10u128.pow(SOL_DECIMALS as u32);
        let fee_num = 1_000_000u128 - wp.fee_rate as u128;

        if a_to_b {
            let gross_out = (amount as u128) * (price_e6 as u128) / lamports_per_sol;
            let net_out = (gross_out * fee_num / 1_000_000) as u64;
            if net_out < threshold {
                return Err(VaultError::SlippageExceeded);
            }
            self.transfer_spl(owner_a, vault_a, auth, amount)?;
            self.transfer_spl(vault_b, owner_b, wp_key, net_out)?;
        } else {
            let gross_out = (amount as u128) * lamports_per_sol / (price_e6 as u128);
            let net_out = (gross_out * fee_num / 1_000_000) as u64;
            if net_out < threshold {
                return Err(VaultError::SlippageExceeded);
            }
            self.transfer_spl(owner_b, vault_b, auth, amount)?;
            self.transfer_spl(vault_a, owner_a, wp_key, net_out)?;
        }
        Ok(())
    }

    fn wp_open_position(
        &mut self,
        metas: &[CpiAccountMeta],
        data: &[u8],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if data.len() < 17 || metas.len() < 10 {
            return Err(VaultError::CpiFailed);
        }
        let funder = metas[0].pubkey;
        let owner = metas[1].pubkey;
        let pos_key = metas[2].pubkey;
        let pos_mint = metas[3].pubkey;
        let pos_ata = metas[4].pubkey;
        let wp_key = metas[5].pubkey;
        if !signers.contains(&funder) || !signers.contains(&pos_mint) {
            return Err(VaultError::MissingRequiredSignature);
        }
        let (exp_pos, _) = whirlpool_position_address(&WHIRLPOOL_PROGRAM_ID, &pos_mint)?;
        let (exp_ata, _) = associated_token_address(&owner, &pos_mint)?;
        if pos_key != exp_pos || pos_ata != exp_ata {
            return Err(VaultError::InvalidPda);
        }

        let tick_lower = i32::from_le_bytes(data[9..13].try_into().unwrap());
        let tick_upper = i32::from_le_bytes(data[13..17].try_into().unwrap());
        if tick_lower >= tick_upper {
            return Err(VaultError::CpiFailed);
        }

        let rent_lamports = 2_500_000u64;
        {
            let mut f = self.accounts.get(&funder).ok_or(VaultError::CpiFailed)?.borrow_mut();
            if f.lamports < rent_lamports {
                return Err(VaultError::InsufficientFunds);
            }
            f.lamports -= rent_lamports;
        }
        {
            let mut m = self.accounts.get(&pos_mint).ok_or(VaultError::CpiFailed)?.borrow_mut();
            m.owner = SPL_TOKEN_PROGRAM_ID;
            m.data = vec![0u8; 82];
            m.lamports = 500_000;
        }
        self.insert_token_account(pos_ata, pos_mint, owner, 1);

        let pos = PositionAccount {
            whirlpool: wp_key,
            position_mint: pos_mint,
            liquidity: 0,
            tick_lower_index: tick_lower,
            tick_upper_index: tick_upper,
            fee_owed_a: 0,
            fee_owed_b: 0,
        };
        let mut buf = vec![0u8; POSITION_SIZE];
        pos.encode_into(&mut buf)?;
        let mut p = self.accounts.get(&pos_key).ok_or(VaultError::CpiFailed)?.borrow_mut();
        p.owner = WHIRLPOOL_PROGRAM_ID;
        p.lamports = rent_lamports - 500_000;
        p.data = buf;
        Ok(())
    }

    fn wp_increase_liquidity(
        &mut self,
        metas: &[CpiAccountMeta],
        data: &[u8],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if data.len() < 40 || metas.len() < 11 {
            return Err(VaultError::CpiFailed);
        }
        let liq = u128::from_le_bytes(data[8..24].try_into().unwrap());
        let max_a = u64::from_le_bytes(data[24..32].try_into().unwrap());
        let max_b = u64::from_le_bytes(data[32..40].try_into().unwrap());

        let wp_key = metas[0].pubkey;
        let auth = metas[2].pubkey;
        let pos_key = metas[3].pubkey;
        let owner_a = metas[5].pubkey;
        let owner_b = metas[6].pubkey;
        let vault_a = metas[7].pubkey;
        let vault_b = metas[8].pubkey;
        if !signers.contains(&auth) {
            return Err(VaultError::MissingRequiredSignature);
        }

        let mut wp = {
            let cell = self.accounts.get(&wp_key).ok_or(VaultError::CpiFailed)?;
            let guard = cell.borrow();
            WhirlpoolAccount::decode(&guard.data)?
        };
        let mut pos = {
            let cell = self.accounts.get(&pos_key).ok_or(VaultError::CpiFailed)?;
            let guard = cell.borrow();
            PositionAccount::decode(&guard.data)?
        };
        let (amt_a, amt_b) = position_amounts(
            liq,
            wp.sqrt_price,
            pos.tick_lower_index,
            pos.tick_upper_index,
        )?;
        let req_a = if amt_a > 0 { amt_a.saturating_add(1).min(max_a) } else { 0 };
        let req_b = if amt_b > 0 { amt_b.saturating_add(1).min(max_b) } else { 0 };
        if req_a > max_a || req_b > max_b {
            return Err(VaultError::SlippageExceeded);
        }

        self.transfer_spl(owner_a, vault_a, auth, req_a)?;
        self.transfer_spl(owner_b, vault_b, auth, req_b)?;

        pos.liquidity = pos.liquidity.saturating_add(liq);
        {
            let mut p = self.accounts.get(&pos_key).unwrap().borrow_mut();
            pos.encode_into(&mut p.data)?;
        }
        let sa = tick_index_to_sqrt_price(pos.tick_lower_index)?;
        let sb = tick_index_to_sqrt_price(pos.tick_upper_index)?;
        if wp.sqrt_price >= sa && wp.sqrt_price < sb {
            wp.liquidity = wp.liquidity.saturating_add(liq);
            let mut w = self.accounts.get(&wp_key).unwrap().borrow_mut();
            wp.encode_into(&mut w.data)?;
        }
        Ok(())
    }

    fn wp_decrease_liquidity(
        &mut self,
        metas: &[CpiAccountMeta],
        data: &[u8],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if data.len() < 40 || metas.len() < 11 {
            return Err(VaultError::CpiFailed);
        }
        let liq = u128::from_le_bytes(data[8..24].try_into().unwrap());
        let min_a = u64::from_le_bytes(data[24..32].try_into().unwrap());
        let min_b = u64::from_le_bytes(data[32..40].try_into().unwrap());

        let wp_key = metas[0].pubkey;
        let auth = metas[2].pubkey;
        let pos_key = metas[3].pubkey;
        let pos_ata = metas[4].pubkey;
        let owner_a = metas[5].pubkey;
        let owner_b = metas[6].pubkey;
        let vault_a = metas[7].pubkey;
        let vault_b = metas[8].pubkey;
        if !signers.contains(&auth) {
            return Err(VaultError::MissingRequiredSignature);
        }
        {
            let ata = self.accounts.get(&pos_ata).ok_or(VaultError::CpiFailed)?.borrow();
            let tok = SplTokenAccount::decode(&ata.data)?;
            if tok.owner != auth || tok.amount != 1 {
                return Err(VaultError::UnauthorizedOwner);
            }
        }

        let mut wp = {
            let cell = self.accounts.get(&wp_key).ok_or(VaultError::CpiFailed)?;
            let guard = cell.borrow();
            WhirlpoolAccount::decode(&guard.data)?
        };
        let mut pos = {
            let cell = self.accounts.get(&pos_key).ok_or(VaultError::CpiFailed)?;
            let guard = cell.borrow();
            PositionAccount::decode(&guard.data)?
        };
        if pos.liquidity < liq {
            return Err(VaultError::InsufficientFunds);
        }
        let (amt_a, amt_b) = position_amounts(
            liq,
            wp.sqrt_price,
            pos.tick_lower_index,
            pos.tick_upper_index,
        )?;
        if amt_a < min_a || amt_b < min_b {
            return Err(VaultError::SlippageExceeded);
        }

        self.transfer_spl(vault_a, owner_a, wp_key, amt_a)?;
        self.transfer_spl(vault_b, owner_b, wp_key, amt_b)?;

        pos.liquidity -= liq;
        {
            let mut p = self.accounts.get(&pos_key).unwrap().borrow_mut();
            pos.encode_into(&mut p.data)?;
        }
        let sa = tick_index_to_sqrt_price(pos.tick_lower_index)?;
        let sb = tick_index_to_sqrt_price(pos.tick_upper_index)?;
        if wp.sqrt_price >= sa && wp.sqrt_price < sb {
            wp.liquidity = wp.liquidity.saturating_sub(liq);
            let mut w = self.accounts.get(&wp_key).unwrap().borrow_mut();
            wp.encode_into(&mut w.data)?;
        }
        Ok(())
    }

    fn wp_collect_fees(
        &mut self,
        metas: &[CpiAccountMeta],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if metas.len() < 9 {
            return Err(VaultError::CpiFailed);
        }
        let wp_key = metas[0].pubkey;
        let auth = metas[1].pubkey;
        let pos_key = metas[2].pubkey;
        let owner_a = metas[4].pubkey;
        let vault_a = metas[5].pubkey;
        let owner_b = metas[6].pubkey;
        let vault_b = metas[7].pubkey;
        if !signers.contains(&auth) {
            return Err(VaultError::MissingRequiredSignature);
        }

        let mut pos = {
            let cell = self.accounts.get(&pos_key).ok_or(VaultError::CpiFailed)?;
            let guard = cell.borrow();
            PositionAccount::decode(&guard.data)?
        };
        let fa = pos.fee_owed_a;
        let fb = pos.fee_owed_b;
        self.transfer_spl(vault_a, owner_a, wp_key, fa)?;
        self.transfer_spl(vault_b, owner_b, wp_key, fb)?;
        pos.fee_owed_a = 0;
        pos.fee_owed_b = 0;
        let mut p = self.accounts.get(&pos_key).unwrap().borrow_mut();
        pos.encode_into(&mut p.data)?;
        Ok(())
    }

    fn wp_close_position(
        &mut self,
        metas: &[CpiAccountMeta],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if metas.len() < 6 {
            return Err(VaultError::CpiFailed);
        }
        let auth = metas[0].pubkey;
        let receiver = metas[1].pubkey;
        let pos_key = metas[2].pubkey;
        let pos_mint = metas[3].pubkey;
        let pos_ata = metas[4].pubkey;
        if !signers.contains(&auth) {
            return Err(VaultError::MissingRequiredSignature);
        }
        {
            let pos = PositionAccount::decode(&self.accounts.get(&pos_key).unwrap().borrow().data)?;
            if pos.liquidity != 0 || pos.fee_owed_a != 0 || pos.fee_owed_b != 0 {
                return Err(VaultError::CpiFailed);
            }
        }
        let mut refund = 0u64;
        for k in [pos_key, pos_mint, pos_ata] {
            let mut acc = self.accounts.get(&k).unwrap().borrow_mut();
            refund += acc.lamports;
            acc.lamports = 0;
            acc.data.clear();
            acc.owner = SYSTEM_PROGRAM_ID;
        }
        let mut rec = self.accounts.get(&receiver).unwrap().borrow_mut();
        rec.lamports += refund;
        Ok(())
    }

    fn exec_jito_stake_pool(
        &mut self,
        metas: &[CpiAccountMeta],
        data: &[u8],
        signers: &BTreeSet<Pubkey>,
    ) -> Result<(), VaultError> {
        if data.len() < 9 || metas.len() < 8 {
            return Err(VaultError::CpiFailed);
        }
        let tag = data[0];
        let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
        let pool_key = metas[0].pubkey;
        if pool_key != JITO_STAKE_POOL {
            return Err(VaultError::InvalidAccountData);
        }
        let mut pool = {
            let cell = self.accounts.get(&pool_key).ok_or(VaultError::CpiFailed)?;
            let guard = cell.borrow();
            JitoStakePoolAccount::decode(&guard.data)?
        };

        match tag {
            IX_JITO_DEPOSIT_SOL_TAG => {
                let reserve_key = metas[2].pubkey;
                let funding_wsol = metas[3].pubkey;
                let dest_jitosol = metas[4].pubkey;
                let vault_auth = metas[6].pubkey;
                if !signers.contains(&vault_auth) {
                    return Err(VaultError::MissingRequiredSignature);
                }
                let minted = jitosol_for_deposit_lamports(
                    amount,
                    pool.total_lamports,
                    pool.pool_token_supply,
                );
                if minted == 0 {
                    return Err(VaultError::InsufficientFunds);
                }
                self.transfer_spl(funding_wsol, reserve_key, vault_auth, amount)?;
                {
                    let mut dst = self
                        .accounts
                        .get(&dest_jitosol)
                        .ok_or(VaultError::CpiFailed)?
                        .borrow_mut();
                    let mut tok = SplTokenAccount::decode(&dst.data)?;
                    if tok.mint != JITOSOL_MINT {
                        return Err(VaultError::InvalidTokenAccount);
                    }
                    tok.amount = tok.amount.saturating_add(minted);
                    tok.encode_into(&mut dst.data)?;
                }
                pool.total_lamports = pool.total_lamports.saturating_add(amount);
                pool.pool_token_supply = pool.pool_token_supply.saturating_add(minted);
                let mut p = self.accounts.get(&pool_key).unwrap().borrow_mut();
                pool.encode_into(&mut p.data)?;
                Ok(())
            }
            IX_JITO_WITHDRAW_SOL_TAG => {
                let withdraw_auth = metas[1].pubkey;
                let vault_auth = metas[2].pubkey;
                let source_jitosol = metas[3].pubkey;
                let reserve_key = metas[4].pubkey;
                let dest_wsol = metas[5].pubkey;
                if !signers.contains(&vault_auth) {
                    return Err(VaultError::MissingRequiredSignature);
                }
                let out_lamports = lamports_for_jitosol(
                    amount,
                    pool.total_lamports,
                    pool.pool_token_supply,
                );
                {
                    let mut src = self
                        .accounts
                        .get(&source_jitosol)
                        .ok_or(VaultError::CpiFailed)?
                        .borrow_mut();
                    let mut tok = SplTokenAccount::decode(&src.data)?;
                    if tok.owner != vault_auth || tok.mint != JITOSOL_MINT || tok.amount < amount {
                        return Err(VaultError::InsufficientFunds);
                    }
                    tok.amount -= amount;
                    tok.encode_into(&mut src.data)?;
                }
                self.transfer_spl(reserve_key, dest_wsol, withdraw_auth, out_lamports)?;
                pool.total_lamports = pool.total_lamports.saturating_sub(out_lamports);
                pool.pool_token_supply = pool.pool_token_supply.saturating_sub(amount);
                let mut p = self.accounts.get(&pool_key).unwrap().borrow_mut();
                pool.encode_into(&mut p.data)?;
                Ok(())
            }
            _ => Err(VaultError::CpiFailed),
        }
    }
}
