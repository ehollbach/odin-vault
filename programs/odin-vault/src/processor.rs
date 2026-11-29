//! Instruction processor, 50/50 charity/founder fee split, Odin Oracle integration, and security invariants.

use odin_core::defense::{
    adaptive_half_width_bps, auto_max_vol_bps, blend_fee_level_e12, check_churn_brake,
    decide_live, observed_fee_level_e12, record_recenter, regime, update_trend, vol_gate,
    DownPolicy, LiveDecision, Regime, TREND_BAND_BPS, WARMUP_SECS,
};
use odin_core::risk::{
    book_usd_e6, capped_deposit_raw, derisk_sell_lamports, effective_charity_share_bps,
    gambia_poc_carveout_payout_e6, goal_adjusted_cap, plan_sell_20_80_swap_e6, rebalance_swap_e6,
    should_halt, split_protocol_fee_with_share, DAO_PROFIT_TIP_BPS, FUN_MONEY_CHARITY_SHARE_BPS,
    MAX_PROTOCOL_FEE_BPS, MIN_SWAP_USD_E6, REAL_LAUNCH_CHARITY_SHARE_BPS,
};
use odin_core::top_exit::{step_top_exit, TopExitAction, TopExitState};
use odin_core::whirlpool_math::{
    liquidity_for_amounts, position_amounts, position_ratio_bps, range_status, solve_skewed_range,
    solve_tick_range_for_ratio, sqrt_price_to_price_e6, MAX_SQRT_PRICE_X64, MIN_SQRT_PRICE_X64,
    RangeStatus, SOL_DECIMALS,
};
use odin_core::{
    Pubkey, ASSOCIATED_TOKEN_PROGRAM_ID, JITOSOL_MINT, JITO_RESERVE_STAKE, JITO_STAKE_POOL,
    JITO_WITHDRAW_AUTHORITY, SPL_STAKE_POOL_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID,
    USDC_MINT, WHIRLPOOL_PROGRAM_ID, WSOL_MINT,
};

use crate::error::VaultError;
use crate::instructions::OdinVaultInstruction;
use crate::sbf::{AccountSlot, CpiExecutor};
use crate::state::{
    AllocationMode, BenefactorCandidate, CharityDaoState, FeeTracking, OracleSignal,
    ProtocolConfig, RiskState, VaultConfig, VaultState, CHARITY_DAO_DISCRIMINATOR,
    CHARITY_DAO_LEN, GENESIS_BENEFACTOR_GAMBIA, GENESIS_GAMBIA_EFFECTIVE_CHARITIES,
    MAX_DAO_CANDIDATES, ORACLE_DISCRIMINATOR, ORACLE_SIGNAL_LEN, PROTOCOL_CONFIG_LEN,
    PROTOCOL_DISCRIMINATOR, VAULT_DISCRIMINATOR, VAULT_STATE_LEN,
};
use crate::whirlpool::{
    build_jito_deposit_sol, build_jito_withdraw_sol, build_spl_transfer,
    build_system_create_account, build_whirlpool_close_position, build_whirlpool_collect_fees,
    build_whirlpool_decrease_liquidity, build_whirlpool_increase_liquidity,
    build_whirlpool_open_position, build_whirlpool_swap, JitoStakePoolAccount, PositionAccount,
    SplTokenAccount, WhirlpoolAccount,
};

const VOL_FRESH_SECS: i64 = 3 * 3_600;
const PDA_RENT_LAMPORTS_MIN: u64 = 5_000_000;

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    instruction_data: &[u8],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    let ix = OdinVaultInstruction::decode(instruction_data)?;
    match ix {
        OdinVaultInstruction::InitializeProtocol {
            charity_treasury,
            founder_treasury,
            protocol_fee_bps,
            bump,
        } => process_initialize_protocol(
            program_id,
            accounts,
            charity_treasury,
            founder_treasury,
            protocol_fee_bps,
            bump,
            cpi,
        ),
        OdinVaultInstruction::UpdateProtocol {
            charity_treasury,
            founder_treasury,
            protocol_fee_bps,
        } => process_update_protocol(
            program_id,
            accounts,
            charity_treasury,
            founder_treasury,
            protocol_fee_bps,
            cpi,
        ),
        OdinVaultInstruction::PublishOracleSignal {
            regime,
            confidence_bps,
            headline_hash,
            shelf_hours,
            bump,
        } => process_publish_oracle_signal(
            program_id,
            accounts,
            regime,
            confidence_bps,
            headline_hash,
            shelf_hours,
            bump,
            cpi,
        ),
        OdinVaultInstruction::InitializeVault {
            signal_authority,
            config,
            bump,
        } => process_initialize_vault(program_id, accounts, signal_authority, config, bump, cpi),
        OdinVaultInstruction::Deposit {
            wsol_lamports,
            usdc_micros,
        } => process_deposit(program_id, accounts, wsol_lamports, usdc_micros, cpi),
        OdinVaultInstruction::CallBottom { mode } => {
            process_call_bottom(program_id, accounts, mode, cpi)
        }
        OdinVaultInstruction::Crank {
            observed_daily_vol_bps,
        } => process_crank(program_id, accounts, observed_daily_vol_bps, cpi),
        OdinVaultInstruction::RotateSignalAuthority {
            new_signal_authority,
        } => process_rotate_signal(program_id, accounts, new_signal_authority, cpi),
        OdinVaultInstruction::SetOracleSubscription {
            oracle_signal,
            min_confidence_bps,
        } => process_set_oracle_subscription(
            program_id,
            accounts,
            oracle_signal,
            min_confidence_bps,
            cpi,
        ),
        OdinVaultInstruction::ResetHalt => process_reset_halt(program_id, accounts, cpi),
        OdinVaultInstruction::Withdraw {
            wsol_lamports,
            usdc_micros,
            close_lp,
        } => process_withdraw(program_id, accounts, wsol_lamports, usdc_micros, close_lp, cpi),
        OdinVaultInstruction::StakeJito { wsol_lamports } => {
            process_stake_jito(program_id, accounts, wsol_lamports, cpi)
        }
        OdinVaultInstruction::UnstakeJito { jitosol_amount } => {
            process_unstake_jito(program_id, accounts, jitosol_amount, cpi)
        }
        OdinVaultInstruction::SetProtocolSplit { charity_share_bps } => {
            process_set_protocol_split(program_id, accounts, charity_share_bps, cpi)
        }
        OdinVaultInstruction::DisburseGambiaCarveout => {
            process_disburse_gambia_carveout(program_id, accounts, cpi)
        }
        OdinVaultInstruction::InitializeCharityDao { bump } => {
            process_initialize_charity_dao(program_id, accounts, bump, cpi)
        }
        OdinVaultInstruction::ProposeCharityBenefactor { code, treasury } => {
            process_propose_charity_benefactor(program_id, accounts, code, treasury, cpi)
        }
        OdinVaultInstruction::VoteCharityBenefactor { candidate_index } => {
            process_vote_charity_benefactor(program_id, accounts, candidate_index, cpi)
        }
        OdinVaultInstruction::FinalizeCharityEpoch => {
            process_finalize_charity_epoch(program_id, accounts, cpi)
        }
    }
}

fn verify_vault_pda(
    program_id: &Pubkey,
    owner: &Pubkey,
    bump: u8,
    vault_key: &Pubkey,
    cpi: &dyn CpiExecutor,
) -> Result<(), VaultError> {
    let derived = cpi.create_pda(&[b"vault", &owner.0, &[bump]], program_id)?;
    if derived != *vault_key {
        return Err(VaultError::InvalidPda);
    }
    Ok(())
}

fn verify_protocol_pda(
    program_id: &Pubkey,
    bump: u8,
    protocol_key: &Pubkey,
    cpi: &dyn CpiExecutor,
) -> Result<(), VaultError> {
    let derived = cpi.create_pda(&[b"protocol_config", &[bump]], program_id)?;
    if derived != *protocol_key {
        return Err(VaultError::InvalidPda);
    }
    Ok(())
}

fn verify_oracle_pda(
    program_id: &Pubkey,
    oracle_authority: &Pubkey,
    bump: u8,
    oracle_key: &Pubkey,
    cpi: &dyn CpiExecutor,
) -> Result<(), VaultError> {
    let derived = cpi.create_pda(&[b"oracle", &oracle_authority.0, &[bump]], program_id)?;
    if derived != *oracle_key {
        return Err(VaultError::InvalidPda);
    }
    Ok(())
}

fn load_vault(
    program_id: &Pubkey,
    vault_acc: &AccountSlot<'_>,
    cpi: &dyn CpiExecutor,
) -> Result<VaultState, VaultError> {
    if vault_acc.owner() != program_id {
        return Err(VaultError::InvalidAccountData);
    }
    let state = vault_acc.with_data(VaultState::deserialize)?;
    verify_vault_pda(program_id, &state.owner, state.bump, vault_acc.key(), cpi)?;
    Ok(state)
}

fn save_vault(vault_acc: &AccountSlot<'_>, state: &VaultState) -> Result<(), VaultError> {
    if !vault_acc.is_writable {
        return Err(VaultError::AccountNotWritable);
    }
    vault_acc.with_data_mut(|buf| state.serialize(buf))
}

fn load_protocol_and_verify_treasuries(
    program_id: &Pubkey,
    protocol_acc: &AccountSlot<'_>,
    charity_wsol_acc: &AccountSlot<'_>,
    charity_usdc_acc: &AccountSlot<'_>,
    founder_wsol_acc: &AccountSlot<'_>,
    founder_usdc_acc: &AccountSlot<'_>,
    cpi: &dyn CpiExecutor,
) -> Result<ProtocolConfig, VaultError> {
    if protocol_acc.owner() != program_id {
        return Err(VaultError::InvalidProtocolConfig);
    }
    let protocol = protocol_acc.with_data(ProtocolConfig::deserialize)?;
    verify_protocol_pda(program_id, protocol.bump, protocol_acc.key(), cpi)?;
    protocol.validate()?;
    decode_verified_token(
        charity_wsol_acc,
        None,
        &WSOL_MINT,
        &protocol.charity_treasury,
    )
    .map_err(|_| VaultError::InvalidFeeTreasury)?;
    decode_verified_token(
        charity_usdc_acc,
        None,
        &USDC_MINT,
        &protocol.charity_treasury,
    )
    .map_err(|_| VaultError::InvalidFeeTreasury)?;
    decode_verified_token(
        founder_wsol_acc,
        None,
        &WSOL_MINT,
        &protocol.founder_treasury,
    )
    .map_err(|_| VaultError::InvalidFeeTreasury)?;
    decode_verified_token(
        founder_usdc_acc,
        None,
        &USDC_MINT,
        &protocol.founder_treasury,
    )
    .map_err(|_| VaultError::InvalidFeeTreasury)?;
    Ok(protocol)
}

fn save_protocol(
    protocol_acc: &AccountSlot<'_>,
    protocol: &ProtocolConfig,
) -> Result<(), VaultError> {
    if !protocol_acc.is_writable {
        return Err(VaultError::AccountNotWritable);
    }
    protocol_acc.with_data_mut(|buf| protocol.serialize(buf))
}

fn decode_verified_whirlpool(
    acc: &AccountSlot<'_>,
    expected_key: Option<&Pubkey>,
) -> Result<WhirlpoolAccount, VaultError> {
    if let Some(k) = expected_key {
        if acc.key() != k {
            return Err(VaultError::InvalidWhirlpool);
        }
    }
    if acc.owner() != &WHIRLPOOL_PROGRAM_ID {
        return Err(VaultError::InvalidWhirlpool);
    }
    let wp = acc.with_data(WhirlpoolAccount::decode)?;
    if wp.token_mint_a != WSOL_MINT || wp.token_mint_b != USDC_MINT {
        return Err(VaultError::InvalidWhirlpool);
    }
    Ok(wp)
}

fn decode_verified_token(
    acc: &AccountSlot<'_>,
    expected_key: Option<&Pubkey>,
    expected_mint: &Pubkey,
    expected_owner: &Pubkey,
) -> Result<SplTokenAccount, VaultError> {
    if let Some(k) = expected_key {
        if acc.key() != k {
            return Err(VaultError::InvalidTokenAccount);
        }
    }
    if acc.owner() != &SPL_TOKEN_PROGRAM_ID {
        return Err(VaultError::InvalidTokenAccount);
    }
    let tok = acc.with_data(SplTokenAccount::decode)?;
    if tok.mint != *expected_mint || tok.owner != *expected_owner {
        return Err(VaultError::InvalidTokenAccount);
    }
    Ok(tok)
}

fn process_initialize_protocol(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    charity_treasury: Pubkey,
    founder_treasury: Pubkey,
    protocol_fee_bps: u16,
    bump: u8,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 3 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let admin = &accounts[0];
    let protocol_acc = &accounts[1];
    let system_acc = &accounts[2];
    if !admin.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if !protocol_acc.is_writable {
        return Err(VaultError::AccountNotWritable);
    }
    if system_acc.key() != &SYSTEM_PROGRAM_ID {
        return Err(VaultError::InvalidProgramId);
    }
    verify_protocol_pda(program_id, bump, protocol_acc.key(), cpi)?;

    let cfg = ProtocolConfig {
        bump,
        admin: *admin.key(),
        charity_treasury,
        founder_treasury,
        protocol_fee_bps,
        total_charity_paid_wsol: 0,
        total_charity_paid_usdc: 0,
        total_founder_paid_wsol: 0,
        total_founder_paid_usdc: 0,
        total_charity_paid_usd_e6: 0,
        total_founder_paid_usd_e6: 0,
        total_protocol_fees_usd_e6: 0,
        charity_share_bps: FUN_MONEY_CHARITY_SHARE_BPS,
        total_gambia_carveout_usd_e6: 0,
    };
    cfg.validate()?;

    if protocol_acc.data_len() == 0 {
        let (ix_data, metas) = build_system_create_account(
            *admin.key(),
            *protocol_acc.key(),
            PDA_RENT_LAMPORTS_MIN,
            PROTOCOL_CONFIG_LEN as u64,
            *program_id,
        );
        let bump_arr = [bump];
        let seeds: &[&[u8]] = &[b"protocol_config", &bump_arr];
        cpi.invoke_signed(&SYSTEM_PROGRAM_ID, &metas, &ix_data, accounts, &[seeds])?;
    } else {
        if protocol_acc.owner() != program_id || protocol_acc.data_len() < PROTOCOL_CONFIG_LEN {
            return Err(VaultError::InvalidAccountData);
        }
        if protocol_acc.with_data(|d| d[0..8] == PROTOCOL_DISCRIMINATOR) {
            return Err(VaultError::AlreadyInitialized);
        }
    }

    save_protocol(protocol_acc, &cfg)?;
    cpi.log("odin-vault: protocol config initialized (50/50 charity/founder)");
    Ok(())
}

fn process_update_protocol(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    charity_treasury: Pubkey,
    founder_treasury: Pubkey,
    protocol_fee_bps: u16,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 2 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let admin = &accounts[0];
    let protocol_acc = &accounts[1];
    if !admin.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if protocol_acc.owner() != program_id {
        return Err(VaultError::InvalidProtocolConfig);
    }
    let mut cfg = protocol_acc.with_data(ProtocolConfig::deserialize)?;
    verify_protocol_pda(program_id, cfg.bump, protocol_acc.key(), cpi)?;
    if admin.key() != &cfg.admin {
        return Err(VaultError::UnauthorizedOwner);
    }
    if protocol_fee_bps > MAX_PROTOCOL_FEE_BPS {
        return Err(VaultError::InvalidProtocolConfig);
    }
    cfg.charity_treasury = charity_treasury;
    cfg.founder_treasury = founder_treasury;
    cfg.protocol_fee_bps = protocol_fee_bps;
    cfg.validate()?;
    save_protocol(protocol_acc, &cfg)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_publish_oracle_signal(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    regime: AllocationMode,
    confidence_bps: u16,
    headline_hash: [u8; 32],
    shelf_hours: u8,
    bump: u8,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 3 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let oracle_authority = &accounts[0];
    let oracle_acc = &accounts[1];
    let system_acc = &accounts[2];
    if !oracle_authority.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if !oracle_acc.is_writable {
        return Err(VaultError::AccountNotWritable);
    }
    if system_acc.key() != &SYSTEM_PROGRAM_ID {
        return Err(VaultError::InvalidProgramId);
    }
    if confidence_bps > 10_000 || regime == AllocationMode::Flat {
        return Err(VaultError::InvalidOracleSignal);
    }
    verify_oracle_pda(program_id, oracle_authority.key(), bump, oracle_acc.key(), cpi)?;

    let now_ts = cpi.unix_timestamp()?;
    let prev_seq = if oracle_acc.data_len() == 0 {
        let (ix_data, metas) = build_system_create_account(
            *oracle_authority.key(),
            *oracle_acc.key(),
            PDA_RENT_LAMPORTS_MIN,
            ORACLE_SIGNAL_LEN as u64,
            *program_id,
        );
        let bump_arr = [bump];
        let seeds: &[&[u8]] = &[b"oracle", &oracle_authority.key().0, &bump_arr];
        cpi.invoke_signed(&SYSTEM_PROGRAM_ID, &metas, &ix_data, accounts, &[seeds])?;
        0
    } else {
        if oracle_acc.owner() != program_id || oracle_acc.data_len() < ORACLE_SIGNAL_LEN {
            return Err(VaultError::InvalidOracleSignal);
        }
        let is_init = oracle_acc.with_data(|d| d[0..8] == ORACLE_DISCRIMINATOR);
        if is_init {
            let existing = oracle_acc.with_data(OracleSignal::deserialize)?;
            if existing.oracle_authority != *oracle_authority.key() {
                return Err(VaultError::UnauthorizedSignal);
            }
            existing.seq
        } else {
            0
        }
    };

    let sig = OracleSignal {
        bump,
        oracle_authority: *oracle_authority.key(),
        regime,
        confidence_bps,
        headline_hash,
        shelf_hours,
        published_ts: now_ts,
        seq: prev_seq.saturating_add(1),
    };
    oracle_acc.with_data_mut(|buf| sig.serialize(buf))?;
    cpi.log("odin-vault: oracle signal published");
    Ok(())
}

fn process_initialize_vault(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    signal_authority: Pubkey,
    config: VaultConfig,
    bump: u8,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 6 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let owner = &accounts[0];
    let vault_acc = &accounts[1];
    let whirlpool_acc = &accounts[2];
    let vault_wsol_acc = &accounts[3];
    let vault_usdc_acc = &accounts[4];
    let system_acc = &accounts[5];

    if !owner.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if !vault_acc.is_writable {
        return Err(VaultError::AccountNotWritable);
    }
    if system_acc.key() != &SYSTEM_PROGRAM_ID {
        return Err(VaultError::InvalidProgramId);
    }

    let cfg = config.validate_and_clamp()?;
    verify_vault_pda(program_id, owner.key(), bump, vault_acc.key(), cpi)?;
    let _wp = decode_verified_whirlpool(whirlpool_acc, None)?;
    let _wsol = decode_verified_token(vault_wsol_acc, None, &WSOL_MINT, vault_acc.key())?;
    let _usdc = decode_verified_token(vault_usdc_acc, None, &USDC_MINT, vault_acc.key())?;

    if vault_acc.data_len() == 0 {
        let (ix_data, metas) = build_system_create_account(
            *owner.key(),
            *vault_acc.key(),
            PDA_RENT_LAMPORTS_MIN,
            VAULT_STATE_LEN as u64,
            *program_id,
        );
        let bump_arr = [bump];
        let seeds: &[&[u8]] = &[b"vault", &owner.key().0, &bump_arr];
        cpi.invoke_signed(&SYSTEM_PROGRAM_ID, &metas, &ix_data, accounts, &[seeds])?;
    } else {
        if vault_acc.owner() != program_id || vault_acc.data_len() < VAULT_STATE_LEN {
            return Err(VaultError::InvalidAccountData);
        }
        if vault_acc.with_data(|d| d[0..8] == VAULT_DISCRIMINATOR) {
            return Err(VaultError::AlreadyInitialized);
        }
    }

    let state = VaultState {
        bump,
        owner: *owner.key(),
        signal_authority,
        whirlpool: *whirlpool_acc.key(),
        vault_wsol: *vault_wsol_acc.key(),
        vault_usdc: *vault_usdc_acc.key(),
        position_mint: Pubkey::ZERO,
        has_position: false,
        pos_tick_lower: 0,
        pos_tick_upper: 0,
        pos_liquidity: 0,
        pos_opened_ts: 0,
        pos_entry_price_e6: 0,
        allocation: AllocationMode::Flat,
        last_oracle_seq: 0,
        config: cfg,
        top_exit_state: TopExitState::default(),
        risk_state: RiskState::default(),
        trend_state: Default::default(),
        fee_tracking: FeeTracking::default(),
        recenters: [0; 4],
        total_enters: 0,
        total_recenters: 0,
        total_swaps: 0,
        total_top_exits: 0,
        last_crank_ts: 0,
        staked_jitosol_amount: 0,
        staked_wsol_principal_lamports: 0,
        total_jito_yield_lamports: 0,
        gambia_carveout_paid_usd_e6: 0,
        last_voted_dao_epoch: 0,
    };
    save_vault(vault_acc, &state)?;
    cpi.log("odin-vault: vault initialized");
    Ok(())
}

fn process_deposit(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    wsol_lamports: u64,
    usdc_micros: u64,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 8 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let owner = &accounts[0];
    let vault_acc = &accounts[1];
    let owner_wsol = &accounts[2];
    let owner_usdc = &accounts[3];
    let vault_wsol = &accounts[4];
    let vault_usdc = &accounts[5];
    let whirlpool_acc = &accounts[6];
    let token_prog = &accounts[7];

    if !owner.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if token_prog.key() != &SPL_TOKEN_PROGRAM_ID {
        return Err(VaultError::InvalidProgramId);
    }

    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if owner.key() != &state.owner {
        return Err(VaultError::UnauthorizedOwner);
    }

    let _ = decode_verified_token(owner_wsol, None, &WSOL_MINT, owner.key())?;
    let _ = decode_verified_token(owner_usdc, None, &USDC_MINT, owner.key())?;
    let _ = decode_verified_token(vault_wsol, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?;
    let _ = decode_verified_token(vault_usdc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?;
    let wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;

    if wsol_lamports > 0 {
        let (ix_data, metas) = build_spl_transfer(
            *owner_wsol.key(),
            *vault_wsol.key(),
            *owner.key(),
            wsol_lamports,
        );
        cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &metas, &ix_data, accounts, &[])?;
    }
    if usdc_micros > 0 {
        let (ix_data, metas) = build_spl_transfer(
            *owner_usdc.key(),
            *vault_usdc.key(),
            *owner.key(),
            usdc_micros,
        );
        cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &metas, &ix_data, accounts, &[])?;
    }

    let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);
    let dep_usd_e6 = book_usd_e6(wsol_lamports, usdc_micros, price_e6);
    state.risk_state.initial_book_usd_e6 =
        state.risk_state.initial_book_usd_e6.saturating_add(dep_usd_e6);
    if state.risk_state.cycle_entry_book_usd_e6 > 0 {
        state.risk_state.cycle_entry_book_usd_e6 = state
            .risk_state
            .cycle_entry_book_usd_e6
            .saturating_add(dep_usd_e6);
    }
    save_vault(vault_acc, &state)?;
    cpi.log("odin-vault: deposited");
    Ok(())
}

fn process_rotate_signal(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    new_signal_authority: Pubkey,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 2 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let owner = &accounts[0];
    let vault_acc = &accounts[1];
    if !owner.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if owner.key() != &state.owner {
        return Err(VaultError::UnauthorizedOwner);
    }
    state.signal_authority = new_signal_authority;
    save_vault(vault_acc, &state)?;
    Ok(())
}

fn process_set_oracle_subscription(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    oracle_signal: Pubkey,
    min_confidence_bps: u16,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 2 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let owner = &accounts[0];
    let vault_acc = &accounts[1];
    if !owner.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if min_confidence_bps > 10_000 {
        return Err(VaultError::InvalidConfig);
    }
    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if owner.key() != &state.owner {
        return Err(VaultError::UnauthorizedOwner);
    }
    state.config.subscribed_oracle = oracle_signal;
    state.config.min_oracle_confidence_bps = min_confidence_bps;
    state.last_oracle_seq = 0;
    save_vault(vault_acc, &state)?;
    Ok(())
}

fn process_reset_halt(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 5 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let owner = &accounts[0];
    let vault_acc = &accounts[1];
    let whirlpool_acc = &accounts[2];
    let vault_wsol_acc = &accounts[3];
    let vault_usdc_acc = &accounts[4];

    if !owner.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if owner.key() != &state.owner {
        return Err(VaultError::UnauthorizedOwner);
    }
    if !state.risk_state.halted {
        return Err(VaultError::NotHalted);
    }

    let wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let wsol = decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?;
    let usdc = decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?;
    let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);
    let book = book_usd_e6(wsol.amount, usdc.amount, price_e6);

    state.risk_state.halted = false;
    state.risk_state.halted_ts = 0;
    state.risk_state.initial_book_usd_e6 = book;
    state.risk_state.cycle_entry_book_usd_e6 = book;
    save_vault(vault_acc, &state)?;
    Ok(())
}

fn process_withdraw(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    wsol_lamports: u64,
    usdc_micros: u64,
    close_lp: bool,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 8 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let owner = &accounts[0];
    let vault_acc = &accounts[1];
    let vault_wsol_acc = &accounts[2];
    let vault_usdc_acc = &accounts[3];
    let owner_wsol_acc = &accounts[4];
    let owner_usdc_acc = &accounts[5];
    let whirlpool_acc = &accounts[6];
    let token_prog = &accounts[7];

    if !owner.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if token_prog.key() != &SPL_TOKEN_PROGRAM_ID {
        return Err(VaultError::InvalidProgramId);
    }

    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if owner.key() != &state.owner {
        return Err(VaultError::UnauthorizedOwner);
    }

    let _ = decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?;
    let _ = decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?;
    let _ = decode_verified_token(owner_wsol_acc, None, &WSOL_MINT, owner.key())?;
    let _ = decode_verified_token(owner_usdc_acc, None, &USDC_MINT, owner.key())?;
    let wp_before = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;

    let mut tip_settled_on_withdraw = false;
    if close_lp && state.has_position {
        if accounts.len() < 21 {
            return Err(VaultError::MissingPositionAccounts);
        }
        if accounts[20].key() != &WHIRLPOOL_PROGRAM_ID {
            return Err(VaultError::InvalidProgramId);
        }
        let protocol_acc = &accounts[8];
        let charity_wsol_acc = &accounts[9];
        let charity_usdc_acc = &accounts[10];
        let founder_wsol_acc = &accounts[11];
        let founder_usdc_acc = &accounts[12];
        let mut protocol = load_protocol_and_verify_treasuries(
            program_id,
            protocol_acc,
            charity_wsol_acc,
            charity_usdc_acc,
            founder_wsol_acc,
            founder_usdc_acc,
            cpi,
        )?;
        let close_receiver = if owner.is_writable { owner } else { vault_acc };
        let price_e6 = sqrt_price_to_price_e6(wp_before.sqrt_price);
        close_position_with_fee_split_cpi(
            &mut state,
            &mut protocol,
            vault_acc,
            whirlpool_acc,
            vault_wsol_acc,
            vault_usdc_acc,
            charity_wsol_acc,
            charity_usdc_acc,
            founder_wsol_acc,
            founder_usdc_acc,
            &accounts[13],
            &accounts[14],
            &accounts[15],
            &accounts[16],
            &accounts[17],
            &accounts[18],
            &accounts[19],
            close_receiver,
            price_e6,
            accounts,
            cpi,
        )?;

        // Ensure incoming capital profits ALWAYS split 80/20 (80% back to the originating wallet,
        // 20% / protocol_fee_bps tipped out to the DAO/charity & founder treasuries) on withdrawal.
        let w_post = decode_verified_token(
            vault_wsol_acc,
            Some(&state.vault_wsol),
            &WSOL_MINT,
            vault_acc.key(),
        )?
        .amount;
        let u_post = decode_verified_token(
            vault_usdc_acc,
            Some(&state.vault_usdc),
            &USDC_MINT,
            vault_acc.key(),
        )?
        .amount;
        let post_book_e6 = book_usd_e6(
            w_post.saturating_add(state.staked_wsol_principal_lamports),
            u_post,
            price_e6,
        );
        let baseline_e6 = if state.risk_state.cycle_entry_book_usd_e6 > 0 {
            state.risk_state.cycle_entry_book_usd_e6
        } else {
            state.risk_state.initial_book_usd_e6
        };
        let realized_profit_e6 = if baseline_e6 > 0 {
            post_book_e6.saturating_sub(baseline_e6)
        } else {
            0
        };
        if realized_profit_e6 > 0 && protocol.protocol_fee_bps > 0 {
            let (_, charity_tip_e6, founder_tip_e6) = split_protocol_fee_with_share(
                realized_profit_e6,
                protocol.protocol_fee_bps,
                protocol.charity_share_bps,
            );
            let c_usdc = charity_tip_e6.min(u_post);
            let f_usdc = founder_tip_e6.min(u_post.saturating_sub(c_usdc));
            let rem_c_e6 = charity_tip_e6.saturating_sub(c_usdc);
            let rem_f_e6 = founder_tip_e6.saturating_sub(f_usdc);
            let lamports_per_sol = 10u128.pow(SOL_DECIMALS as u32);
            let c_wsol = if rem_c_e6 > 0 && price_e6 > 0 {
                (((rem_c_e6 as u128) * lamports_per_sol / (price_e6 as u128)) as u64).min(w_post)
            } else {
                0
            };
            let f_wsol = if rem_f_e6 > 0 && price_e6 > 0 {
                (((rem_f_e6 as u128) * lamports_per_sol / (price_e6 as u128)) as u64)
                    .min(w_post.saturating_sub(c_wsol))
            } else {
                0
            };

            let bump_arr = [state.bump];
            let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];
            if c_usdc > 0 {
                let (d, m) = build_spl_transfer(
                    *vault_usdc_acc.key(),
                    *charity_usdc_acc.key(),
                    *vault_acc.key(),
                    c_usdc,
                );
                cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
            }
            if f_usdc > 0 {
                let (d, m) = build_spl_transfer(
                    *vault_usdc_acc.key(),
                    *founder_usdc_acc.key(),
                    *vault_acc.key(),
                    f_usdc,
                );
                cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
            }
            if c_wsol > 0 {
                let (d, m) = build_spl_transfer(
                    *vault_wsol_acc.key(),
                    *charity_wsol_acc.key(),
                    *vault_acc.key(),
                    c_wsol,
                );
                cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
            }
            if f_wsol > 0 {
                let (d, m) = build_spl_transfer(
                    *vault_wsol_acc.key(),
                    *founder_wsol_acc.key(),
                    *vault_acc.key(),
                    f_wsol,
                );
                cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
            }

            let c_usd = book_usd_e6(c_wsol, c_usdc, price_e6);
            let f_usd = book_usd_e6(f_wsol, f_usdc, price_e6);
            let paid_usd = c_usd.saturating_add(f_usd);
            protocol.total_charity_paid_wsol =
                protocol.total_charity_paid_wsol.saturating_add(c_wsol);
            protocol.total_charity_paid_usdc =
                protocol.total_charity_paid_usdc.saturating_add(c_usdc);
            protocol.total_founder_paid_wsol =
                protocol.total_founder_paid_wsol.saturating_add(f_wsol);
            protocol.total_founder_paid_usdc =
                protocol.total_founder_paid_usdc.saturating_add(f_usdc);
            protocol.total_charity_paid_usd_e6 =
                protocol.total_charity_paid_usd_e6.saturating_add(c_usd);
            protocol.total_founder_paid_usd_e6 =
                protocol.total_founder_paid_usd_e6.saturating_add(f_usd);
            protocol.total_protocol_fees_usd_e6 =
                protocol.total_protocol_fees_usd_e6.saturating_add(paid_usd);
            state.fee_tracking.total_charity_paid_usd_e6 = state
                .fee_tracking
                .total_charity_paid_usd_e6
                .saturating_add(c_usd);
            state.fee_tracking.total_founder_paid_usd_e6 = state
                .fee_tracking
                .total_founder_paid_usd_e6
                .saturating_add(f_usd);
            state.risk_state.cycle_entry_book_usd_e6 = post_book_e6.saturating_sub(paid_usd);
            tip_settled_on_withdraw = paid_usd > 0;
        }
        save_protocol(protocol_acc, &protocol)?;
    }

    let wsol_bal =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let usdc_bal =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;

    let take_wsol = if wsol_lamports == u64::MAX || (tip_settled_on_withdraw && wsol_lamports > wsol_bal) {
        wsol_bal
    } else {
        if wsol_lamports > wsol_bal {
            return Err(VaultError::InsufficientFunds);
        }
        wsol_lamports
    };
    let take_usdc = if usdc_micros == u64::MAX || (tip_settled_on_withdraw && usdc_micros > usdc_bal) {
        usdc_bal
    } else {
        if usdc_micros > usdc_bal {
            return Err(VaultError::InsufficientFunds);
        }
        usdc_micros
    };

    let bump_arr = [state.bump];
    let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];

    if take_wsol > 0 {
        let (ix_data, metas) = build_spl_transfer(
            *vault_wsol_acc.key(),
            *owner_wsol_acc.key(),
            *vault_acc.key(),
            take_wsol,
        );
        cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &metas, &ix_data, accounts, &[vault_seeds])?;
    }
    if take_usdc > 0 {
        let (ix_data, metas) = build_spl_transfer(
            *vault_usdc_acc.key(),
            *owner_usdc_acc.key(),
            *vault_acc.key(),
            take_usdc,
        );
        cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &metas, &ix_data, accounts, &[vault_seeds])?;
    }

    let price_e6 = sqrt_price_to_price_e6(wp_before.sqrt_price);
    let withdrawn_usd = book_usd_e6(take_wsol, take_usdc, price_e6);
    state.risk_state.initial_book_usd_e6 =
        state.risk_state.initial_book_usd_e6.saturating_sub(withdrawn_usd);
    state.risk_state.cycle_entry_book_usd_e6 = state
        .risk_state
        .cycle_entry_book_usd_e6
        .saturating_sub(withdrawn_usd);
    if take_wsol == wsol_bal && take_usdc == usdc_bal && !state.has_position {
        state.risk_state.initial_book_usd_e6 = 0;
        state.risk_state.cycle_entry_book_usd_e6 = 0;
        state.allocation = AllocationMode::Flat;
    }

    save_vault(vault_acc, &state)?;
    Ok(())
}

fn process_call_bottom(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    mode: AllocationMode,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 32 {
        return Err(VaultError::MissingPositionAccounts);
    }
    let authority = &accounts[0];
    let vault_acc = &accounts[1];
    let protocol_acc = &accounts[2];
    let charity_wsol_acc = &accounts[3];
    let charity_usdc_acc = &accounts[4];
    let founder_wsol_acc = &accounts[5];
    let founder_usdc_acc = &accounts[6];
    let whirlpool_acc = &accounts[7];
    let vault_wsol_acc = &accounts[8];
    let vault_usdc_acc = &accounts[9];
    let pool_vault_a_acc = &accounts[10];
    let pool_vault_b_acc = &accounts[11];
    let ta0 = &accounts[12];
    let ta1 = &accounts[13];
    let ta2 = &accounts[14];
    let oracle_wp = &accounts[15];
    let funder = &accounts[16];

    verify_common_liquidity_programs(accounts)?;

    if !authority.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if authority.key() != &state.owner && authority.key() != &state.signal_authority {
        return Err(VaultError::UnauthorizedSignal);
    }
    if state.risk_state.halted {
        return Err(VaultError::VaultHalted);
    }

    let mut protocol = load_protocol_and_verify_treasuries(
        program_id,
        protocol_acc,
        charity_wsol_acc,
        charity_usdc_acc,
        founder_wsol_acc,
        founder_usdc_acc,
        cpi,
    )?;

    let wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    if pool_vault_a_acc.key() != &wp.token_vault_a || pool_vault_b_acc.key() != &wp.token_vault_b {
        return Err(VaultError::InvalidWhirlpool);
    }
    let _ = decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?;
    let _ = decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?;

    let now_ts = cpi.unix_timestamp()?;
    let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);

    state.top_exit_state = TopExitState::default();
    state.risk_state.aside = false;
    state.risk_state.parked = false;
    state.allocation = mode;
    state.trend_state = update_trend(state.trend_state, price_e6, now_ts);

    if state.has_position {
        close_position_with_fee_split_cpi(
            &mut state,
            &mut protocol,
            vault_acc,
            whirlpool_acc,
            vault_wsol_acc,
            vault_usdc_acc,
            charity_wsol_acc,
            charity_usdc_acc,
            founder_wsol_acc,
            founder_usdc_acc,
            pool_vault_a_acc,
            pool_vault_b_acc,
            &accounts[22],
            &accounts[23],
            &accounts[24],
            &accounts[25],
            &accounts[26],
            funder,
            price_e6,
            accounts,
            cpi,
        )?;
    }

    let wsol_bal =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let usdc_bal =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;
    let book_e6 = book_usd_e6(
        wsol_bal.saturating_add(state.staked_wsol_principal_lamports),
        usdc_bal,
        price_e6,
    );
    if state.risk_state.initial_book_usd_e6 == 0 {
        state.risk_state.initial_book_usd_e6 = book_e6;
    }

    let (active_cap_e6, goal_reached) = goal_adjusted_cap(
        state.config.cap_usd_e6,
        book_e6,
        state.config.goal_usd_e6,
        state.config.carveout_usd_e6,
        state.risk_state.goal_reached,
    );
    if goal_reached && !state.risk_state.goal_reached {
        state.risk_state.goal_reached = true;
        state.risk_state.goal_reached_ts = now_ts;
    }

    let hw = state.config.half_width_bps;
    open_allocation_position(
        &mut state,
        mode,
        hw,
        false,
        active_cap_e6,
        now_ts,
        vault_acc,
        whirlpool_acc,
        vault_wsol_acc,
        vault_usdc_acc,
        pool_vault_a_acc,
        pool_vault_b_acc,
        ta0,
        ta1,
        ta2,
        oracle_wp,
        funder,
        &accounts[27],
        &accounts[28],
        &accounts[29],
        &accounts[30],
        &accounts[31],
        accounts,
        cpi,
    )?;

    // Record post-entry book value as baseline for positive top-capture alpha performance fees.
    let post_wsol =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let post_usdc =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;
    let post_wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let post_px = sqrt_price_to_price_e6(post_wp.sqrt_price);
    let (pa, pb) = if state.has_position {
        position_amounts(
            state.pos_liquidity,
            post_wp.sqrt_price,
            state.pos_tick_lower,
            state.pos_tick_upper,
        )?
    } else {
        (0, 0)
    };
    state.risk_state.cycle_entry_book_usd_e6 = book_usd_e6(
        post_wsol
            .saturating_add(pa)
            .saturating_add(state.staked_wsol_principal_lamports),
        post_usdc.saturating_add(pb),
        post_px,
    );
    state.total_enters = state.total_enters.saturating_add(1);
    state.last_crank_ts = now_ts;

    save_protocol(protocol_acc, &protocol)?;
    save_vault(vault_acc, &state)?;
    cpi.log("odin-vault: call-bottom executed");
    Ok(())
}

fn process_crank(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    observed_daily_vol_bps: Option<u32>,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 27 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let authority = &accounts[0];
    let vault_acc = &accounts[1];
    let protocol_acc = &accounts[2];
    let charity_wsol_acc = &accounts[3];
    let charity_usdc_acc = &accounts[4];
    let founder_wsol_acc = &accounts[5];
    let founder_usdc_acc = &accounts[6];
    let whirlpool_acc = &accounts[7];
    let vault_wsol_acc = &accounts[8];
    let vault_usdc_acc = &accounts[9];
    let pool_vault_a_acc = &accounts[10];
    let pool_vault_b_acc = &accounts[11];
    let ta0 = &accounts[12];
    let ta1 = &accounts[13];
    let ta2 = &accounts[14];
    let oracle_wp = &accounts[15];
    let funder = &accounts[16];

    verify_common_liquidity_programs(accounts)?;

    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if observed_daily_vol_bps.is_some()
        && (!authority.is_signer
            || (authority.key() != &state.owner && authority.key() != &state.signal_authority))
    {
        return Err(VaultError::UnauthorizedSignal);
    }

    let mut protocol = load_protocol_and_verify_treasuries(
        program_id,
        protocol_acc,
        charity_wsol_acc,
        charity_usdc_acc,
        founder_wsol_acc,
        founder_usdc_acc,
        cpi,
    )?;

    let wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    if pool_vault_a_acc.key() != &wp.token_vault_a || pool_vault_b_acc.key() != &wp.token_vault_b {
        return Err(VaultError::InvalidWhirlpool);
    }
    let wsol =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?;
    let usdc =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?;

    let now_ts = cpi.unix_timestamp()?;
    let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);

    if state.risk_state.halted {
        if state.has_position {
            close_position_with_fee_split_cpi(
                &mut state,
                &mut protocol,
                vault_acc,
                whirlpool_acc,
                vault_wsol_acc,
                vault_usdc_acc,
                charity_wsol_acc,
                charity_usdc_acc,
                founder_wsol_acc,
                founder_usdc_acc,
                pool_vault_a_acc,
                pool_vault_b_acc,
                &accounts[22],
                &accounts[23],
                &accounts[24],
                &accounts[25],
                &accounts[26],
                funder,
                price_e6,
                accounts,
                cpi,
            )?;
            if state.config.halt_to_usdc {
                derisk_to_usdc_cpi(
                    &mut state,
                    vault_acc,
                    whirlpool_acc,
                    vault_wsol_acc,
                    vault_usdc_acc,
                    pool_vault_a_acc,
                    pool_vault_b_acc,
                    ta0,
                    ta1,
                    ta2,
                    oracle_wp,
                    accounts,
                    cpi,
                )?;
            }
            save_protocol(protocol_acc, &protocol)?;
            save_vault(vault_acc, &state)?;
            return Ok(());
        }
        return Err(VaultError::VaultHalted);
    }

    state.trend_state = update_trend(state.trend_state, price_e6, now_ts);
    if let Some(v) = observed_daily_vol_bps {
        state.fee_tracking.last_observed_vol_bps = v;
        state.fee_tracking.last_vol_ts = now_ts;
    }

    let (pos_a, pos_b, fee_a, fee_b, pos_liq) = if state.has_position {
        let pos = decode_verified_position(&accounts[22], &state, accounts[23].key())?;
        let (a, b) = position_amounts(
            pos.liquidity,
            wp.sqrt_price,
            pos.tick_lower_index,
            pos.tick_upper_index,
        )?;
        (a, b, pos.fee_owed_a, pos.fee_owed_b, pos.liquidity)
    } else {
        (0, 0, 0, 0, 0)
    };

    let range_st = if state.has_position {
        Some(range_status(
            wp.tick_current_index,
            state.pos_tick_lower,
            state.pos_tick_upper,
            state.config.edge_frac_bps,
        ))
    } else {
        None
    };

    if !state.has_position || range_st == Some(RangeStatus::Out) {
        state.fee_tracking.last_fee_obs_ts = 0;
    } else {
        if state.fee_tracking.last_fee_obs_ts > 0 && now_ts > state.fee_tracking.last_fee_obs_ts {
            let da = fee_a.saturating_sub(state.fee_tracking.last_fee_owed_a);
            let db = fee_b.saturating_sub(state.fee_tracking.last_fee_owed_b);
            let df_e6 = book_usd_e6(da, db, price_e6);
            let l_sp_e6 = (odin_core::u256::U256::mul_u128(pos_liq, wp.sqrt_price)
                .shr(64)
                .to_u128()
                .unwrap_or(0))
            .min(u64::MAX as u128) as u64;
            let dt = now_ts - state.fee_tracking.last_fee_obs_ts;
            let obs = observed_fee_level_e12(df_e6, l_sp_e6, dt);
            state.fee_tracking.psi_e12 = blend_fee_level_e12(state.fee_tracking.psi_e12, obs, dt);
        }
        state.fee_tracking.last_fee_obs_ts = now_ts;
        state.fee_tracking.last_fee_owed_a = fee_a;
        state.fee_tracking.last_fee_owed_b = fee_b;
    }

    let book_e6 = book_usd_e6(
        wsol.amount
            .saturating_add(pos_a)
            .saturating_add(fee_a)
            .saturating_add(state.staked_wsol_principal_lamports),
        usdc.amount.saturating_add(pos_b).saturating_add(fee_b),
        price_e6,
    );

    // 1. 75% Loss-Halt Circuit Breaker (zero protocol fee on losses)
    if should_halt(
        book_e6,
        state.risk_state.initial_book_usd_e6,
        state.config.halt_fraction_bps,
    ) {
        state.risk_state.halted = true;
        state.risk_state.halted_ts = now_ts;
        if state.has_position {
            close_position_with_fee_split_cpi(
                &mut state,
                &mut protocol,
                vault_acc,
                whirlpool_acc,
                vault_wsol_acc,
                vault_usdc_acc,
                charity_wsol_acc,
                charity_usdc_acc,
                founder_wsol_acc,
                founder_usdc_acc,
                pool_vault_a_acc,
                pool_vault_b_acc,
                &accounts[22],
                &accounts[23],
                &accounts[24],
                &accounts[25],
                &accounts[26],
                funder,
                price_e6,
                accounts,
                cpi,
            )?;
        }
        if state.config.halt_to_usdc {
            derisk_to_usdc_cpi(
                &mut state,
                vault_acc,
                whirlpool_acc,
                vault_wsol_acc,
                vault_usdc_acc,
                pool_vault_a_acc,
                pool_vault_b_acc,
                ta0,
                ta1,
                ta2,
                oracle_wp,
                accounts,
                cpi,
            )?;
        }
        state.last_crank_ts = now_ts;
        save_protocol(protocol_acc, &protocol)?;
        save_vault(vault_acc, &state)?;
        cpi.log("odin-vault: loss-halt circuit breaker triggered");
        return Ok(());
    }

    // 2. $250 -> $200 Cat-NFT Goal Carve-Out
    let (active_cap_e6, goal_reached) = goal_adjusted_cap(
        state.config.cap_usd_e6,
        book_e6,
        state.config.goal_usd_e6,
        state.config.carveout_usd_e6,
        state.risk_state.goal_reached,
    );
    if goal_reached && !state.risk_state.goal_reached {
        state.risk_state.goal_reached = true;
        state.risk_state.goal_reached_ts = now_ts;
    }

    // 3. Odin Headline / Macro Inference Oracle Check (for subscribed vaults)
    if state.config.subscribed_oracle != Pubkey::ZERO && accounts.len() >= 33 {
        let odin_oracle_acc = &accounts[32];
        if odin_oracle_acc.key() != &state.config.subscribed_oracle {
            return Err(VaultError::InvalidOracleSignal);
        }
        if odin_oracle_acc.owner() != program_id {
            return Err(VaultError::InvalidOracleSignal);
        }
        let sig = odin_oracle_acc.with_data(OracleSignal::deserialize)?;
        verify_oracle_pda(
            program_id,
            &sig.oracle_authority,
            sig.bump,
            odin_oracle_acc.key(),
            cpi,
        )?;
        if sig.seq > state.last_oracle_seq
            && sig.confidence_bps >= state.config.min_oracle_confidence_bps
        {
            state.last_oracle_seq = sig.seq;
            if sig.shelf_hours > 0 {
                state.config.top_shelf_duration_secs = (sig.shelf_hours as u32) * 3_600;
            }
            match sig.regime {
                AllocationMode::Sell20_80 => {
                    if !state.top_exit_state.shelf_exit_locked {
                        if accounts.len() < 32 {
                            return Err(VaultError::MissingPositionAccounts);
                        }
                        execute_top_capture_sell_20_80(
                            &mut state,
                            &mut protocol,
                            active_cap_e6,
                            now_ts,
                            price_e6,
                            vault_acc,
                            charity_wsol_acc,
                            charity_usdc_acc,
                            founder_wsol_acc,
                            founder_usdc_acc,
                            whirlpool_acc,
                            vault_wsol_acc,
                            vault_usdc_acc,
                            pool_vault_a_acc,
                            pool_vault_b_acc,
                            ta0,
                            ta1,
                            ta2,
                            oracle_wp,
                            funder,
                            accounts,
                            cpi,
                        )?;
                        save_protocol(protocol_acc, &protocol)?;
                        save_vault(vault_acc, &state)?;
                        cpi.log("odin-vault: oracle Sell20_80 defensive reprice executed");
                        return Ok(());
                    }
                }
                AllocationMode::Buy80_20 | AllocationMode::Hodl50_50 => {
                    if accounts.len() < 32 {
                        return Err(VaultError::MissingPositionAccounts);
                    }
                    state.top_exit_state = TopExitState::default();
                    state.risk_state.aside = false;
                    state.risk_state.parked = false;
                    state.allocation = sig.regime;
                    if state.has_position {
                        close_position_with_fee_split_cpi(
                            &mut state,
                            &mut protocol,
                            vault_acc,
                            whirlpool_acc,
                            vault_wsol_acc,
                            vault_usdc_acc,
                            charity_wsol_acc,
                            charity_usdc_acc,
                            founder_wsol_acc,
                            founder_usdc_acc,
                            pool_vault_a_acc,
                            pool_vault_b_acc,
                            &accounts[22],
                            &accounts[23],
                            &accounts[24],
                            &accounts[25],
                            &accounts[26],
                            funder,
                            price_e6,
                            accounts,
                            cpi,
                        )?;
                    }
                    let hw = state.config.half_width_bps;
                    open_allocation_position(
                        &mut state,
                        sig.regime,
                        hw,
                        false,
                        active_cap_e6,
                        now_ts,
                        vault_acc,
                        whirlpool_acc,
                        vault_wsol_acc,
                        vault_usdc_acc,
                        pool_vault_a_acc,
                        pool_vault_b_acc,
                        ta0,
                        ta1,
                        ta2,
                        oracle_wp,
                        funder,
                        &accounts[27],
                        &accounts[28],
                        &accounts[29],
                        &accounts[30],
                        &accounts[31],
                        accounts,
                        cpi,
                    )?;
                    let pw = decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?.amount;
                    let pu = decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?.amount;
                    let pwp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
                    let ppx = sqrt_price_to_price_e6(pwp.sqrt_price);
                    let (pa, pb) = position_amounts(state.pos_liquidity, pwp.sqrt_price, state.pos_tick_lower, state.pos_tick_upper)?;
                    state.risk_state.cycle_entry_book_usd_e6 = book_usd_e6(pw + pa, pu + pb, ppx);
                    state.total_enters = state.total_enters.saturating_add(1);
                    state.last_crank_ts = now_ts;
                    save_protocol(protocol_acc, &protocol)?;
                    save_vault(vault_acc, &state)?;
                    cpi.log("odin-vault: oracle cyclical entry executed");
                    return Ok(());
                }
                AllocationMode::Flat => {}
            }
        }
    }

    // 4. 8-Hour Shelf Top-Exit Detector
    if state.allocation != AllocationMode::Flat {
        let top_step = step_top_exit(
            state.top_exit_state,
            price_e6,
            state.pos_entry_price_e6,
            now_ts,
            state.config.top_exit_policy(),
        );
        state.top_exit_state = top_step.state;
        match top_step.action {
            TopExitAction::Sell(_) => {
                if accounts.len() < 32 {
                    return Err(VaultError::MissingPositionAccounts);
                }
                execute_top_capture_sell_20_80(
                    &mut state,
                    &mut protocol,
                    active_cap_e6,
                    now_ts,
                    price_e6,
                    vault_acc,
                    charity_wsol_acc,
                    charity_usdc_acc,
                    founder_wsol_acc,
                    founder_usdc_acc,
                    whirlpool_acc,
                    vault_wsol_acc,
                    vault_usdc_acc,
                    pool_vault_a_acc,
                    pool_vault_b_acc,
                    ta0,
                    ta1,
                    ta2,
                    oracle_wp,
                    funder,
                    accounts,
                    cpi,
                )?;
                save_protocol(protocol_acc, &protocol)?;
                save_vault(vault_acc, &state)?;
                cpi.log("odin-vault: shelf top captured into protected 20/80");
                return Ok(());
            }
            TopExitAction::Locked => {
                state.last_crank_ts = now_ts;
                save_protocol(protocol_acc, &protocol)?;
                save_vault(vault_acc, &state)?;
                return Ok(());
            }
            TopExitAction::Idle | TopExitAction::Armed { .. } => {}
        }
    }

    if state.allocation == AllocationMode::Flat {
        state.last_crank_ts = now_ts;
        save_protocol(protocol_acc, &protocol)?;
        save_vault(vault_acc, &state)?;
        return Ok(());
    }

    // 5. Normal Range Management (vol gate, regime, churn brake)
    let reg = regime(&state.trend_state, TREND_BAND_BPS, WARMUP_SECS);
    let gate_on = state.config.auto_vol_gate || state.config.max_vol_bps > 0;
    let max_vol = if state.config.auto_vol_gate {
        auto_max_vol_bps(state.fee_tracking.psi_e12, state.config.gate_margin_bps)
    } else {
        state.config.max_vol_bps as u32
    };
    let vol_fresh = state.fee_tracking.last_vol_ts > 0
        && now_ts - state.fee_tracking.last_vol_ts <= VOL_FRESH_SECS;
    let obs_vol = if vol_fresh {
        Some(state.fee_tracking.last_observed_vol_bps)
    } else {
        None
    };
    let gated = gate_on
        && vol_gate(
            obs_vol,
            state.risk_state.parked,
            max_vol,
            state.config.resume_vol_bps as u32,
        );
    let brake = check_churn_brake(&state.recenters, now_ts);
    let decision = decide_live(
        state.has_position,
        range_st,
        brake,
        gate_on,
        gated,
        vol_fresh,
        state.risk_state.aside,
        reg,
        state.config.down_policy,
    );

    let hw = adaptive_half_width_bps(
        state.config.half_width_bps,
        state.config.vol_mult_bps,
        state.config.min_half_width_bps,
        state.config.max_half_width_bps,
        obs_vol,
    );

    match decision {
        LiveDecision::Hold | LiveDecision::Wait => {
            if gated {
                state.risk_state.parked = true;
            }
        }
        LiveDecision::Park { derisk } => {
            state.risk_state.parked = true;
            if state.has_position {
                close_position_with_fee_split_cpi(
                    &mut state,
                    &mut protocol,
                    vault_acc,
                    whirlpool_acc,
                    vault_wsol_acc,
                    vault_usdc_acc,
                    charity_wsol_acc,
                    charity_usdc_acc,
                    founder_wsol_acc,
                    founder_usdc_acc,
                    pool_vault_a_acc,
                    pool_vault_b_acc,
                    &accounts[22],
                    &accounts[23],
                    &accounts[24],
                    &accounts[25],
                    &accounts[26],
                    funder,
                    price_e6,
                    accounts,
                    cpi,
                )?;
            }
            if derisk {
                state.risk_state.aside = true;
                derisk_to_usdc_cpi(
                    &mut state,
                    vault_acc,
                    whirlpool_acc,
                    vault_wsol_acc,
                    vault_usdc_acc,
                    pool_vault_a_acc,
                    pool_vault_b_acc,
                    ta0,
                    ta1,
                    ta2,
                    oracle_wp,
                    accounts,
                    cpi,
                )?;
            }
        }
        LiveDecision::Derisk => {
            state.risk_state.aside = true;
            derisk_to_usdc_cpi(
                &mut state,
                vault_acc,
                whirlpool_acc,
                vault_wsol_acc,
                vault_usdc_acc,
                pool_vault_a_acc,
                pool_vault_b_acc,
                ta0,
                ta1,
                ta2,
                oracle_wp,
                accounts,
                cpi,
            )?;
        }
        LiveDecision::Recenter => {
            if state.has_position {
                close_position_with_fee_split_cpi(
                    &mut state,
                    &mut protocol,
                    vault_acc,
                    whirlpool_acc,
                    vault_wsol_acc,
                    vault_usdc_acc,
                    charity_wsol_acc,
                    charity_usdc_acc,
                    founder_wsol_acc,
                    founder_usdc_acc,
                    pool_vault_a_acc,
                    pool_vault_b_acc,
                    &accounts[22],
                    &accounts[23],
                    &accounts[24],
                    &accounts[25],
                    &accounts[26],
                    funder,
                    price_e6,
                    accounts,
                    cpi,
                )?;
            }
            record_recenter(&mut state.recenters, now_ts);
            state.total_recenters = state.total_recenters.saturating_add(1);
            if state.config.down_policy == DownPolicy::Aside && reg == Regime::Down {
                state.risk_state.aside = true;
                derisk_to_usdc_cpi(
                    &mut state,
                    vault_acc,
                    whirlpool_acc,
                    vault_wsol_acc,
                    vault_usdc_acc,
                    pool_vault_a_acc,
                    pool_vault_b_acc,
                    ta0,
                    ta1,
                    ta2,
                    oracle_wp,
                    accounts,
                    cpi,
                )?;
            } else {
                if accounts.len() < 32 {
                    return Err(VaultError::MissingPositionAccounts);
                }
                let alloc = state.allocation;
                let skew_down = reg == Regime::Down
                    && state.config.down_policy == DownPolicy::Skew
                    && alloc == AllocationMode::Hodl50_50;
                open_allocation_position(
                    &mut state,
                    alloc,
                    hw,
                    skew_down,
                    active_cap_e6,
                    now_ts,
                    vault_acc,
                    whirlpool_acc,
                    vault_wsol_acc,
                    vault_usdc_acc,
                    pool_vault_a_acc,
                    pool_vault_b_acc,
                    ta0,
                    ta1,
                    ta2,
                    oracle_wp,
                    funder,
                    &accounts[27],
                    &accounts[28],
                    &accounts[29],
                    &accounts[30],
                    &accounts[31],
                    accounts,
                    cpi,
                )?;
            }
        }
        LiveDecision::Enter => {
            if accounts.len() < 32 {
                return Err(VaultError::MissingPositionAccounts);
            }
            state.risk_state.parked = false;
            state.risk_state.aside = false;
            let alloc = state.allocation;
            let skew_down = reg == Regime::Down
                && state.config.down_policy == DownPolicy::Skew
                && alloc == AllocationMode::Hodl50_50;
            open_allocation_position(
                &mut state,
                alloc,
                hw,
                skew_down,
                active_cap_e6,
                now_ts,
                vault_acc,
                whirlpool_acc,
                vault_wsol_acc,
                vault_usdc_acc,
                pool_vault_a_acc,
                pool_vault_b_acc,
                ta0,
                ta1,
                ta2,
                oracle_wp,
                funder,
                &accounts[27],
                &accounts[28],
                &accounts[29],
                &accounts[30],
                &accounts[31],
                accounts,
                cpi,
            )?;
            state.total_enters = state.total_enters.saturating_add(1);
        }
    }

    state.last_crank_ts = now_ts;
    save_protocol(protocol_acc, &protocol)?;
    save_vault(vault_acc, &state)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_top_capture_sell_20_80(
    state: &mut VaultState,
    protocol: &mut ProtocolConfig,
    active_cap_e6: u64,
    now_ts: i64,
    price_e6: u64,
    vault_acc: &AccountSlot<'_>,
    charity_wsol_acc: &AccountSlot<'_>,
    charity_usdc_acc: &AccountSlot<'_>,
    founder_wsol_acc: &AccountSlot<'_>,
    founder_usdc_acc: &AccountSlot<'_>,
    whirlpool_acc: &AccountSlot<'_>,
    vault_wsol_acc: &AccountSlot<'_>,
    vault_usdc_acc: &AccountSlot<'_>,
    pool_vault_a_acc: &AccountSlot<'_>,
    pool_vault_b_acc: &AccountSlot<'_>,
    ta0: &AccountSlot<'_>,
    ta1: &AccountSlot<'_>,
    ta2: &AccountSlot<'_>,
    oracle_wp: &AccountSlot<'_>,
    funder: &AccountSlot<'_>,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if state.has_position {
        close_position_with_fee_split_cpi(
            state,
            protocol,
            vault_acc,
            whirlpool_acc,
            vault_wsol_acc,
            vault_usdc_acc,
            charity_wsol_acc,
            charity_usdc_acc,
            founder_wsol_acc,
            founder_usdc_acc,
            pool_vault_a_acc,
            pool_vault_b_acc,
            &accounts[22],
            &accounts[23],
            &accounts[24],
            &accounts[25],
            &accounts[26],
            funder,
            price_e6,
            accounts,
            cpi,
        )?;
    }

    // Swap excess SOL -> USDC for 20/80 posture BEFORE computing realized positive top-capture alpha fee.
    let w0 = decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?.amount;
    let u0 = decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?.amount;
    let swap_usd = plan_sell_20_80_swap_e6(book_usd_e6(w0, 0, price_e6), u0, active_cap_e6);
    swap_usd_cpi(
        state,
        swap_usd,
        vault_acc,
        whirlpool_acc,
        vault_wsol_acc,
        vault_usdc_acc,
        pool_vault_a_acc,
        pool_vault_b_acc,
        ta0,
        ta1,
        ta2,
        oracle_wp,
        accounts,
        cpi,
    )?;

    // Performance fee on realized positive top-capture alpha ONLY (0 if unprofitable!).
    let w_post = decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?.amount;
    let u_post = decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?.amount;
    let wp_post = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let px_post = sqrt_price_to_price_e6(wp_post.sqrt_price);
    let post_book_e6 = book_usd_e6(
        w_post.saturating_add(state.staked_wsol_principal_lamports),
        u_post,
        px_post,
    );

    let realized_alpha_e6 = if state.risk_state.cycle_entry_book_usd_e6 > 0 {
        post_book_e6.saturating_sub(state.risk_state.cycle_entry_book_usd_e6)
    } else {
        0
    };
    if realized_alpha_e6 > 0 && protocol.protocol_fee_bps > 0 {
        let (_, charity_usdc, founder_usdc) = split_protocol_fee_with_share(
            realized_alpha_e6,
            protocol.protocol_fee_bps,
            protocol.charity_share_bps,
        );
        let avail_usdc = u_post.saturating_sub(1_000_000);
        let c_pay = charity_usdc.min(avail_usdc / 2);
        let f_pay = founder_usdc.min(avail_usdc.saturating_sub(c_pay));
        let bump_arr = [state.bump];
        let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];

        if c_pay > 0 {
            let (d, m) = build_spl_transfer(
                *vault_usdc_acc.key(),
                *charity_usdc_acc.key(),
                *vault_acc.key(),
                c_pay,
            );
            cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
        }
        if f_pay > 0 {
            let (d, m) = build_spl_transfer(
                *vault_usdc_acc.key(),
                *founder_usdc_acc.key(),
                *vault_acc.key(),
                f_pay,
            );
            cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
        }
        let paid = c_pay.saturating_add(f_pay);
        protocol.total_charity_paid_usdc = protocol.total_charity_paid_usdc.saturating_add(c_pay);
        protocol.total_founder_paid_usdc = protocol.total_founder_paid_usdc.saturating_add(f_pay);
        protocol.total_charity_paid_usd_e6 = protocol.total_charity_paid_usd_e6.saturating_add(c_pay);
        protocol.total_founder_paid_usd_e6 = protocol.total_founder_paid_usd_e6.saturating_add(f_pay);
        protocol.total_protocol_fees_usd_e6 = protocol.total_protocol_fees_usd_e6.saturating_add(paid);
        state.fee_tracking.total_charity_paid_usd_e6 =
            state.fee_tracking.total_charity_paid_usd_e6.saturating_add(c_pay);
        state.fee_tracking.total_founder_paid_usd_e6 =
            state.fee_tracking.total_founder_paid_usd_e6.saturating_add(f_pay);
        state.risk_state.cycle_entry_book_usd_e6 = post_book_e6.saturating_sub(paid);
    }

    state.allocation = AllocationMode::Sell20_80;
    let sell_hw = state.config.half_width_bps;
    open_allocation_position(
        state,
        AllocationMode::Sell20_80,
        sell_hw,
        false,
        active_cap_e6,
        now_ts,
        vault_acc,
        whirlpool_acc,
        vault_wsol_acc,
        vault_usdc_acc,
        pool_vault_a_acc,
        pool_vault_b_acc,
        ta0,
        ta1,
        ta2,
        oracle_wp,
        funder,
        &accounts[27],
        &accounts[28],
        &accounts[29],
        &accounts[30],
        &accounts[31],
        accounts,
        cpi,
    )?;
    state.top_exit_state.shelf_exit_locked = true;
    state.top_exit_state.triggered = false;
    state.top_exit_state.sold_price_e6 = price_e6;
    state.top_exit_state.sold_ts = now_ts;
    state.risk_state.aside = true;
    state.risk_state.parked = true;
    state.total_top_exits = state.total_top_exits.saturating_add(1);
    state.last_crank_ts = now_ts;
    Ok(())
}

fn verify_common_liquidity_programs(accounts: &[AccountSlot<'_>]) -> Result<(), VaultError> {
    if accounts[17].key() != &WHIRLPOOL_PROGRAM_ID
        || accounts[18].key() != &SPL_TOKEN_PROGRAM_ID
        || accounts[19].key() != &ASSOCIATED_TOKEN_PROGRAM_ID
        || accounts[20].key() != &SYSTEM_PROGRAM_ID
    {
        return Err(VaultError::InvalidProgramId);
    }
    Ok(())
}

fn decode_verified_position(
    pos_acc: &AccountSlot<'_>,
    state: &VaultState,
    pos_mint_key: &Pubkey,
) -> Result<PositionAccount, VaultError> {
    if pos_acc.owner() != &WHIRLPOOL_PROGRAM_ID {
        return Err(VaultError::PositionMismatch);
    }
    let pos = pos_acc.with_data(PositionAccount::decode)?;
    if pos.whirlpool != state.whirlpool || pos.position_mint != state.position_mint {
        return Err(VaultError::PositionMismatch);
    }
    if pos_mint_key != &state.position_mint {
        return Err(VaultError::PositionMismatch);
    }
    Ok(pos)
}

#[allow(clippy::too_many_arguments)]
fn close_position_with_fee_split_cpi(
    state: &mut VaultState,
    protocol: &mut ProtocolConfig,
    vault_acc: &AccountSlot<'_>,
    whirlpool_acc: &AccountSlot<'_>,
    vault_wsol_acc: &AccountSlot<'_>,
    vault_usdc_acc: &AccountSlot<'_>,
    charity_wsol_acc: &AccountSlot<'_>,
    charity_usdc_acc: &AccountSlot<'_>,
    founder_wsol_acc: &AccountSlot<'_>,
    founder_usdc_acc: &AccountSlot<'_>,
    pool_vault_a_acc: &AccountSlot<'_>,
    pool_vault_b_acc: &AccountSlot<'_>,
    pos_acc: &AccountSlot<'_>,
    pos_mint_acc: &AccountSlot<'_>,
    pos_ata_acc: &AccountSlot<'_>,
    ta_lower_acc: &AccountSlot<'_>,
    ta_upper_acc: &AccountSlot<'_>,
    funder_acc: &AccountSlot<'_>,
    price_e6: u64,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    let pos = decode_verified_position(pos_acc, state, pos_mint_acc.key())?;
    let _ata = decode_verified_token(pos_ata_acc, None, pos_mint_acc.key(), vault_acc.key())?;
    let bump_arr = [state.bump];
    let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];

    if pos.liquidity > 0 {
        let (ix_data, metas) = build_whirlpool_decrease_liquidity(
            *whirlpool_acc.key(),
            *vault_acc.key(),
            *pos_acc.key(),
            *pos_ata_acc.key(),
            *vault_wsol_acc.key(),
            *vault_usdc_acc.key(),
            *pool_vault_a_acc.key(),
            *pool_vault_b_acc.key(),
            *ta_lower_acc.key(),
            *ta_upper_acc.key(),
            pos.liquidity,
            0,
            0,
        );
        cpi.invoke_signed(&WHIRLPOOL_PROGRAM_ID, &metas, &ix_data, accounts, &[vault_seeds])?;
    }

    let mid_wsol =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let mid_usdc =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;

    let (coll_data, coll_metas) = build_whirlpool_collect_fees(
        *whirlpool_acc.key(),
        *vault_acc.key(),
        *pos_acc.key(),
        *pos_ata_acc.key(),
        *vault_wsol_acc.key(),
        *pool_vault_a_acc.key(),
        *vault_usdc_acc.key(),
        *pool_vault_b_acc.key(),
    );
    cpi.invoke_signed(&WHIRLPOOL_PROGRAM_ID, &coll_metas, &coll_data, accounts, &[vault_seeds])?;

    let post_wsol =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let post_usdc =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;
    let fee_a = post_wsol.saturating_sub(mid_wsol);
    let fee_b = post_usdc.saturating_sub(mid_usdc);

    let gross_fees_usd = book_usd_e6(fee_a, fee_b, price_e6);
    state.fee_tracking.fees_collected_usd_e6 = state
        .fee_tracking
        .fees_collected_usd_e6
        .saturating_add(gross_fees_usd);

    // Collect performance fee ONLY on harvested AMM LP fees and split according to protocol.charity_share_bps (50/50 POC or 80/20 launch).
    if (fee_a > 0 || fee_b > 0) && protocol.protocol_fee_bps > 0 {
        let (_, charity_a, founder_a) = split_protocol_fee_with_share(
            fee_a,
            protocol.protocol_fee_bps,
            protocol.charity_share_bps,
        );
        let (_, charity_b, founder_b) = split_protocol_fee_with_share(
            fee_b,
            protocol.protocol_fee_bps,
            protocol.charity_share_bps,
        );

        if charity_a > 0 {
            let (d, m) = build_spl_transfer(
                *vault_wsol_acc.key(),
                *charity_wsol_acc.key(),
                *vault_acc.key(),
                charity_a,
            );
            cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
        }
        if founder_a > 0 {
            let (d, m) = build_spl_transfer(
                *vault_wsol_acc.key(),
                *founder_wsol_acc.key(),
                *vault_acc.key(),
                founder_a,
            );
            cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
        }
        if charity_b > 0 {
            let (d, m) = build_spl_transfer(
                *vault_usdc_acc.key(),
                *charity_usdc_acc.key(),
                *vault_acc.key(),
                charity_b,
            );
            cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
        }
        if founder_b > 0 {
            let (d, m) = build_spl_transfer(
                *vault_usdc_acc.key(),
                *founder_usdc_acc.key(),
                *vault_acc.key(),
                founder_b,
            );
            cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
        }

        let c_usd = book_usd_e6(charity_a, charity_b, price_e6);
        let f_usd = book_usd_e6(founder_a, founder_b, price_e6);

        protocol.total_charity_paid_wsol = protocol.total_charity_paid_wsol.saturating_add(charity_a);
        protocol.total_charity_paid_usdc = protocol.total_charity_paid_usdc.saturating_add(charity_b);
        protocol.total_founder_paid_wsol = protocol.total_founder_paid_wsol.saturating_add(founder_a);
        protocol.total_founder_paid_usdc = protocol.total_founder_paid_usdc.saturating_add(founder_b);
        protocol.total_charity_paid_usd_e6 = protocol.total_charity_paid_usd_e6.saturating_add(c_usd);
        protocol.total_founder_paid_usd_e6 = protocol.total_founder_paid_usd_e6.saturating_add(f_usd);
        protocol.total_protocol_fees_usd_e6 =
            protocol.total_protocol_fees_usd_e6.saturating_add(c_usd + f_usd);

        state.fee_tracking.total_charity_paid_usd_e6 =
            state.fee_tracking.total_charity_paid_usd_e6.saturating_add(c_usd);
        state.fee_tracking.total_founder_paid_usd_e6 =
            state.fee_tracking.total_founder_paid_usd_e6.saturating_add(f_usd);
    }

    let receiver_key = if funder_acc.is_signer
        && (funder_acc.key() == &state.owner || funder_acc.key() == &state.signal_authority)
    {
        *funder_acc.key()
    } else {
        *vault_acc.key()
    };

    let (close_data, close_metas) = build_whirlpool_close_position(
        *vault_acc.key(),
        receiver_key,
        *pos_acc.key(),
        *pos_mint_acc.key(),
        *pos_ata_acc.key(),
    );
    cpi.invoke_signed(&WHIRLPOOL_PROGRAM_ID, &close_metas, &close_data, accounts, &[vault_seeds])?;

    state.has_position = false;
    state.position_mint = Pubkey::ZERO;
    state.pos_liquidity = 0;
    state.pos_tick_lower = 0;
    state.pos_tick_upper = 0;
    state.fee_tracking.last_fee_obs_ts = 0;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn swap_usd_cpi(
    state: &mut VaultState,
    swap_usd_e6: i64,
    vault_acc: &AccountSlot<'_>,
    whirlpool_acc: &AccountSlot<'_>,
    vault_wsol_acc: &AccountSlot<'_>,
    vault_usdc_acc: &AccountSlot<'_>,
    pool_vault_a_acc: &AccountSlot<'_>,
    pool_vault_b_acc: &AccountSlot<'_>,
    ta0: &AccountSlot<'_>,
    ta1: &AccountSlot<'_>,
    ta2: &AccountSlot<'_>,
    oracle: &AccountSlot<'_>,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if swap_usd_e6.unsigned_abs() < MIN_SWAP_USD_E6 {
        return Ok(());
    }
    let wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);
    if price_e6 == 0 {
        return Err(VaultError::MathError);
    }
    let wsol_bal =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let usdc_bal =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;

    let slip = state.config.slippage_bps as u128;
    let lamports_per_sol = 10u128.pow(SOL_DECIMALS as u32);

    let (a_to_b, amount_in, min_out, sqrt_limit) = if swap_usd_e6 > 0 {
        let amt = (swap_usd_e6 as u64).min(usdc_bal);
        let est_sol = (amt as u128) * lamports_per_sol / (price_e6 as u128);
        let min_sol = (est_sol * (10_000 - slip) / 10_000) as u64;
        (false, amt, min_sol, MAX_SQRT_PRICE_X64)
    } else {
        let sell_usd = (-swap_usd_e6) as u128;
        let amt = (sell_usd * lamports_per_sol / (price_e6 as u128)).min(wsol_bal as u128) as u64;
        let est_usdc = (amt as u128) * (price_e6 as u128) / lamports_per_sol;
        let min_usdc = (est_usdc * (10_000 - slip) / 10_000) as u64;
        (true, amt, min_usdc, MIN_SQRT_PRICE_X64)
    };

    swap_exact_in_cpi(
        state,
        a_to_b,
        amount_in,
        min_out,
        sqrt_limit,
        vault_acc,
        whirlpool_acc,
        vault_wsol_acc,
        vault_usdc_acc,
        pool_vault_a_acc,
        pool_vault_b_acc,
        ta0,
        ta1,
        ta2,
        oracle,
        accounts,
        cpi,
    )
}

#[allow(clippy::too_many_arguments)]
fn swap_exact_in_cpi(
    state: &mut VaultState,
    a_to_b: bool,
    amount_in: u64,
    min_out: u64,
    sqrt_limit: u128,
    vault_acc: &AccountSlot<'_>,
    whirlpool_acc: &AccountSlot<'_>,
    vault_wsol_acc: &AccountSlot<'_>,
    vault_usdc_acc: &AccountSlot<'_>,
    pool_vault_a_acc: &AccountSlot<'_>,
    pool_vault_b_acc: &AccountSlot<'_>,
    ta0: &AccountSlot<'_>,
    ta1: &AccountSlot<'_>,
    ta2: &AccountSlot<'_>,
    oracle: &AccountSlot<'_>,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if amount_in == 0 {
        return Ok(());
    }
    let bump_arr = [state.bump];
    let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];

    let (ix_data, metas) = build_whirlpool_swap(
        *vault_acc.key(),
        *whirlpool_acc.key(),
        *vault_wsol_acc.key(),
        *pool_vault_a_acc.key(),
        *vault_usdc_acc.key(),
        *pool_vault_b_acc.key(),
        *ta0.key(),
        *ta1.key(),
        *ta2.key(),
        *oracle.key(),
        amount_in,
        min_out,
        sqrt_limit,
        true,
        a_to_b,
    );
    cpi.invoke_signed(&WHIRLPOOL_PROGRAM_ID, &metas, &ix_data, accounts, &[vault_seeds])?;
    state.total_swaps = state.total_swaps.saturating_add(1);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn derisk_to_usdc_cpi(
    state: &mut VaultState,
    vault_acc: &AccountSlot<'_>,
    whirlpool_acc: &AccountSlot<'_>,
    vault_wsol_acc: &AccountSlot<'_>,
    vault_usdc_acc: &AccountSlot<'_>,
    pool_vault_a_acc: &AccountSlot<'_>,
    pool_vault_b_acc: &AccountSlot<'_>,
    ta0: &AccountSlot<'_>,
    ta1: &AccountSlot<'_>,
    ta2: &AccountSlot<'_>,
    oracle: &AccountSlot<'_>,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    let wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);
    let wsol_bal =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let sell_lamports = derisk_sell_lamports(wsol_bal, price_e6, state.config.cap_usd_e6);
    let sell_usd = book_usd_e6(sell_lamports, 0, price_e6);
    if sell_usd < MIN_SWAP_USD_E6 {
        return Ok(());
    }
    let lamports_per_sol = 10u128.pow(SOL_DECIMALS as u32);
    let slip = state.config.slippage_bps as u128;
    let est_usdc = (sell_lamports as u128) * (price_e6 as u128) / lamports_per_sol;
    let min_usdc = (est_usdc * (10_000 - slip) / 10_000) as u64;
    swap_exact_in_cpi(
        state,
        true,
        sell_lamports,
        min_usdc,
        MIN_SQRT_PRICE_X64,
        vault_acc,
        whirlpool_acc,
        vault_wsol_acc,
        vault_usdc_acc,
        pool_vault_a_acc,
        pool_vault_b_acc,
        ta0,
        ta1,
        ta2,
        oracle,
        accounts,
        cpi,
    )
}

#[allow(clippy::too_many_arguments)]
fn open_allocation_position(
    state: &mut VaultState,
    mode: AllocationMode,
    half_width_bps: u16,
    skew_down: bool,
    active_cap_e6: u64,
    now_ts: i64,
    vault_acc: &AccountSlot<'_>,
    whirlpool_acc: &AccountSlot<'_>,
    vault_wsol_acc: &AccountSlot<'_>,
    vault_usdc_acc: &AccountSlot<'_>,
    pool_vault_a_acc: &AccountSlot<'_>,
    pool_vault_b_acc: &AccountSlot<'_>,
    ta0: &AccountSlot<'_>,
    ta1: &AccountSlot<'_>,
    ta2: &AccountSlot<'_>,
    oracle: &AccountSlot<'_>,
    funder_acc: &AccountSlot<'_>,
    new_pos_acc: &AccountSlot<'_>,
    new_pos_mint_acc: &AccountSlot<'_>,
    new_pos_ata_acc: &AccountSlot<'_>,
    new_ta_lower_acc: &AccountSlot<'_>,
    new_ta_upper_acc: &AccountSlot<'_>,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if !new_pos_mint_acc.is_signer || !funder_acc.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }

    let (expected_pos, pos_bump) =
        cpi.find_pda(&[b"position", &new_pos_mint_acc.key().0], &WHIRLPOOL_PROGRAM_ID)?;
    if new_pos_acc.key() != &expected_pos {
        return Err(VaultError::InvalidPda);
    }
    let (expected_ata, _) = cpi.find_pda(
        &[
            &vault_acc.key().0,
            &SPL_TOKEN_PROGRAM_ID.0,
            &new_pos_mint_acc.key().0,
        ],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )?;
    if new_pos_ata_acc.key() != &expected_ata {
        return Err(VaultError::InvalidPda);
    }

    let skew_bps = state.config.skew_bps;
    let solve_ticks = |sqrt_price: u128, tick_spacing: u16| -> Result<(i32, i32), VaultError> {
        match mode {
            AllocationMode::Buy80_20 => {
                Ok(solve_tick_range_for_ratio(sqrt_price, tick_spacing, half_width_bps, 8_000)?)
            }
            AllocationMode::Hodl50_50 => {
                if skew_down {
                    Ok(solve_skewed_range(sqrt_price, tick_spacing, half_width_bps, skew_bps)?)
                } else {
                    Ok(solve_tick_range_for_ratio(sqrt_price, tick_spacing, half_width_bps, 5_000)?)
                }
            }
            AllocationMode::Sell20_80 => {
                Ok(solve_tick_range_for_ratio(sqrt_price, tick_spacing, half_width_bps, 5_000)?)
            }
            AllocationMode::Flat => Err(VaultError::InvalidInstruction),
        }
    };

    let wp0 = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let price0 = sqrt_price_to_price_e6(wp0.sqrt_price);
    let (tl0, tu0) = solve_ticks(wp0.sqrt_price, wp0.tick_spacing)?;
    let (ra0, _) = position_ratio_bps(wp0.sqrt_price, tl0, tu0)?;
    let wsol0 =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let usdc0 =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;
    let sol_usd0 = book_usd_e6(wsol0, 0, price0);

    let swap_usd = match mode {
        AllocationMode::Sell20_80 => plan_sell_20_80_swap_e6(sol_usd0, usdc0, active_cap_e6),
        AllocationMode::Buy80_20 | AllocationMode::Hodl50_50 => {
            rebalance_swap_e6(sol_usd0, usdc0, ra0, active_cap_e6, 10_000)
        }
        AllocationMode::Flat => 0,
    };

    swap_usd_cpi(
        state,
        swap_usd,
        vault_acc,
        whirlpool_acc,
        vault_wsol_acc,
        vault_usdc_acc,
        pool_vault_a_acc,
        pool_vault_b_acc,
        ta0,
        ta1,
        ta2,
        oracle,
        accounts,
        cpi,
    )?;

    let wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);
    let (tick_lower, tick_upper) = solve_ticks(wp.sqrt_price, wp.tick_spacing)?;
    let (ratio_a, _) = position_ratio_bps(wp.sqrt_price, tick_lower, tick_upper)?;
    let wsol_bal =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let usdc_bal =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;

    let (lp_cap_e6, deploy_frac_bps) = if mode == AllocationMode::Sell20_80 {
        (active_cap_e6 * 4_000 / 10_000, 4_000)
    } else {
        (active_cap_e6, 10_000)
    };
    let (dep_a, dep_b) = capped_deposit_raw(
        wsol_bal,
        usdc_bal,
        price_e6,
        lp_cap_e6,
        deploy_frac_bps,
        Some(ratio_a),
    );

    // If the $250 -> $200 Cat-NFT carve-out is latched, ensure idle USDC meets carveout_usd_e6.
    if state.risk_state.goal_reached && state.config.carveout_usd_e6 > 0 {
        let idle_usdc = usdc_bal.saturating_sub(dep_b);
        if idle_usdc < state.config.carveout_usd_e6 {
            let idle_sol = wsol_bal.saturating_sub(dep_a);
            let idle_sol_usd = book_usd_e6(idle_sol, 0, price_e6);
            let need_carve_usdc = state.config.carveout_usd_e6 - idle_usdc;
            let convert_usd = need_carve_usdc.min(idle_sol_usd);
            if convert_usd >= MIN_SWAP_USD_E6 {
                swap_usd_cpi(
                    state,
                    -(convert_usd as i64),
                    vault_acc,
                    whirlpool_acc,
                    vault_wsol_acc,
                    vault_usdc_acc,
                    pool_vault_a_acc,
                    pool_vault_b_acc,
                    ta0,
                    ta1,
                    ta2,
                    oracle,
                    accounts,
                    cpi,
                )?;
            }
        }
    }

    let wp_final = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let price_final = sqrt_price_to_price_e6(wp_final.sqrt_price);
    let wsol_final =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let usdc_final =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;
    let (dep_a_final, dep_b_final) = capped_deposit_raw(
        wsol_final,
        usdc_final,
        price_final,
        lp_cap_e6,
        deploy_frac_bps,
        Some(ratio_a),
    );

    let liquidity = liquidity_for_amounts(
        wp_final.sqrt_price,
        tick_lower,
        tick_upper,
        dep_a_final,
        dep_b_final,
    )?;
    if liquidity == 0 {
        return Err(VaultError::InsufficientFunds);
    }

    let (open_data, open_metas) = build_whirlpool_open_position(
        *funder_acc.key(),
        *vault_acc.key(),
        *new_pos_acc.key(),
        *new_pos_mint_acc.key(),
        *new_pos_ata_acc.key(),
        *whirlpool_acc.key(),
        pos_bump,
        tick_lower,
        tick_upper,
    );
    cpi.invoke_signed(&WHIRLPOOL_PROGRAM_ID, &open_metas, &open_data, accounts, &[])?;

    let bump_arr = [state.bump];
    let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];
    let (inc_data, inc_metas) = build_whirlpool_increase_liquidity(
        *whirlpool_acc.key(),
        *vault_acc.key(),
        *new_pos_acc.key(),
        *new_pos_ata_acc.key(),
        *vault_wsol_acc.key(),
        *vault_usdc_acc.key(),
        *pool_vault_a_acc.key(),
        *pool_vault_b_acc.key(),
        *new_ta_lower_acc.key(),
        *new_ta_upper_acc.key(),
        liquidity,
        dep_a_final,
        dep_b_final,
    );
    cpi.invoke_signed(&WHIRLPOOL_PROGRAM_ID, &inc_metas, &inc_data, accounts, &[vault_seeds])?;

    state.has_position = true;
    state.position_mint = *new_pos_mint_acc.key();
    state.pos_tick_lower = tick_lower;
    state.pos_tick_upper = tick_upper;
    state.pos_liquidity = liquidity;
    state.pos_opened_ts = now_ts;
    state.pos_entry_price_e6 = price_final;
    Ok(())
}

/// Disburses the one-time `$25.00` Gambia POC payout (`gambia_poc_carveout_payout_e6`) from carved-out
/// idle USDC to `charity_usdc_acc` once the `$175 -> $250` goal is reached.
fn process_disburse_gambia_carveout(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 6 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let authority = &accounts[0];
    let vault_acc = &accounts[1];
    let protocol_acc = &accounts[2];
    let vault_usdc_acc = &accounts[3];
    let charity_usdc_acc = &accounts[4];
    let token_prog = &accounts[5];

    if !authority.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if token_prog.key() != &SPL_TOKEN_PROGRAM_ID {
        return Err(VaultError::InvalidProgramId);
    }
    if protocol_acc.owner() != program_id {
        return Err(VaultError::InvalidProtocolConfig);
    }

    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if authority.key() != &state.owner && authority.key() != &state.signal_authority {
        return Err(VaultError::UnauthorizedSignal);
    }
    let mut protocol = protocol_acc.with_data(ProtocolConfig::deserialize)?;
    verify_protocol_pda(program_id, protocol.bump, protocol_acc.key(), cpi)?;
    protocol.validate()?;
    decode_verified_token(
        charity_usdc_acc,
        None,
        &USDC_MINT,
        &protocol.charity_treasury,
    )
    .map_err(|_| VaultError::InvalidFeeTreasury)?;

    if !state.risk_state.goal_reached
        || state.gambia_carveout_paid_usd_e6 > 0
        || state.config.carveout_usd_e6 == 0
    {
        return Err(VaultError::InvalidConfig);
    }
    let avail_usdc =
        decode_verified_token(vault_usdc_acc, Some(&state.vault_usdc), &USDC_MINT, vault_acc.key())?
            .amount;
    let gambia_pay = gambia_poc_carveout_payout_e6(
        state.config.carveout_usd_e6,
        protocol.charity_share_bps,
        avail_usdc,
    );
    if gambia_pay == 0 {
        return Err(VaultError::InsufficientFunds);
    }
    let bump_arr = [state.bump];
    let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];
    let (d, m) = build_spl_transfer(
        *vault_usdc_acc.key(),
        *charity_usdc_acc.key(),
        *vault_acc.key(),
        gambia_pay,
    );
    cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;

    state.gambia_carveout_paid_usd_e6 = gambia_pay;
    protocol.total_gambia_carveout_usd_e6 = protocol
        .total_gambia_carveout_usd_e6
        .saturating_add(gambia_pay);
    protocol.total_charity_paid_usdc = protocol.total_charity_paid_usdc.saturating_add(gambia_pay);
    protocol.total_charity_paid_usd_e6 = protocol
        .total_charity_paid_usd_e6
        .saturating_add(gambia_pay);
    state.fee_tracking.total_charity_paid_usd_e6 = state
        .fee_tracking
        .total_charity_paid_usd_e6
        .saturating_add(gambia_pay);
    state.risk_state.cycle_entry_book_usd_e6 = state
        .risk_state
        .cycle_entry_book_usd_e6
        .saturating_sub(gambia_pay);
    save_protocol(protocol_acc, &protocol)?;
    save_vault(vault_acc, &state)?;
    cpi.log("odin-vault: $25 Gambia POC carve-out transferred to charity_treasury");
    Ok(())
}

fn process_stake_jito(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    wsol_lamports: u64,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 10 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let authority = &accounts[0];
    let vault_acc = &accounts[1];
    let vault_wsol_acc = &accounts[2];
    let vault_jitosol_acc = &accounts[3];
    let jito_pool_acc = &accounts[4];
    let jito_withdraw_auth_acc = &accounts[5];
    let jito_reserve_acc = &accounts[6];
    let jitosol_mint_acc = &accounts[7];
    let stake_pool_prog = &accounts[8];
    let token_prog = &accounts[9];

    if !authority.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if stake_pool_prog.key() != &SPL_STAKE_POOL_PROGRAM_ID
        || token_prog.key() != &SPL_TOKEN_PROGRAM_ID
    {
        return Err(VaultError::InvalidProgramId);
    }
    if jito_pool_acc.key() != &JITO_STAKE_POOL
        || jito_withdraw_auth_acc.key() != &JITO_WITHDRAW_AUTHORITY
        || jito_reserve_acc.key() != &JITO_RESERVE_STAKE
        || jitosol_mint_acc.key() != &JITOSOL_MINT
    {
        return Err(VaultError::InvalidAccountData);
    }

    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if authority.key() != &state.owner && authority.key() != &state.signal_authority {
        return Err(VaultError::UnauthorizedSignal);
    }

    let wsol_tok =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?;
    let jito_before =
        decode_verified_token(vault_jitosol_acc, None, &JITOSOL_MINT, vault_acc.key())?.amount;
    let _pool = jito_pool_acc.with_data(JitoStakePoolAccount::decode)?;

    let stake_amt = if wsol_lamports == u64::MAX {
        wsol_tok.amount
    } else {
        if wsol_lamports > wsol_tok.amount {
            return Err(VaultError::InsufficientFunds);
        }
        wsol_lamports
    };
    if stake_amt == 0 {
        return Ok(());
    }

    let bump_arr = [state.bump];
    let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];
    let (ix_data, metas) = build_jito_deposit_sol(
        *jito_pool_acc.key(),
        *jito_withdraw_auth_acc.key(),
        *jito_reserve_acc.key(),
        *vault_wsol_acc.key(),
        *vault_jitosol_acc.key(),
        *jitosol_mint_acc.key(),
        *vault_acc.key(),
        stake_amt,
    );
    cpi.invoke_signed(
        &SPL_STAKE_POOL_PROGRAM_ID,
        &metas,
        &ix_data,
        accounts,
        &[vault_seeds],
    )?;

    let jito_after =
        decode_verified_token(vault_jitosol_acc, None, &JITOSOL_MINT, vault_acc.key())?.amount;
    let minted_jitosol = jito_after.saturating_sub(jito_before);
    state.staked_jitosol_amount = state.staked_jitosol_amount.saturating_add(minted_jitosol);
    state.staked_wsol_principal_lamports = state
        .staked_wsol_principal_lamports
        .saturating_add(stake_amt);
    save_vault(vault_acc, &state)?;
    cpi.log("odin-vault: program-custodied wrapped SOL staked with Jito validator pool");
    Ok(())
}

fn process_unstake_jito(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    jitosol_amount: u64,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 16 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let authority = &accounts[0];
    let vault_acc = &accounts[1];
    let protocol_acc = &accounts[2];
    let charity_wsol_acc = &accounts[3];
    let charity_usdc_acc = &accounts[4];
    let founder_wsol_acc = &accounts[5];
    let founder_usdc_acc = &accounts[6];
    let whirlpool_acc = &accounts[7];
    let vault_wsol_acc = &accounts[8];
    let vault_jitosol_acc = &accounts[9];
    let jito_pool_acc = &accounts[10];
    let jito_withdraw_auth_acc = &accounts[11];
    let jito_reserve_acc = &accounts[12];
    let jitosol_mint_acc = &accounts[13];
    let stake_pool_prog = &accounts[14];
    let token_prog = &accounts[15];

    if !authority.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if stake_pool_prog.key() != &SPL_STAKE_POOL_PROGRAM_ID
        || token_prog.key() != &SPL_TOKEN_PROGRAM_ID
    {
        return Err(VaultError::InvalidProgramId);
    }
    if jito_pool_acc.key() != &JITO_STAKE_POOL
        || jito_withdraw_auth_acc.key() != &JITO_WITHDRAW_AUTHORITY
        || jito_reserve_acc.key() != &JITO_RESERVE_STAKE
        || jitosol_mint_acc.key() != &JITOSOL_MINT
    {
        return Err(VaultError::InvalidAccountData);
    }

    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if authority.key() != &state.owner && authority.key() != &state.signal_authority {
        return Err(VaultError::UnauthorizedSignal);
    }
    let mut protocol = load_protocol_and_verify_treasuries(
        program_id,
        protocol_acc,
        charity_wsol_acc,
        charity_usdc_acc,
        founder_wsol_acc,
        founder_usdc_acc,
        cpi,
    )?;
    let wp = decode_verified_whirlpool(whirlpool_acc, Some(&state.whirlpool))?;
    let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);

    let wsol_before =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let jito_bal =
        decode_verified_token(vault_jitosol_acc, None, &JITOSOL_MINT, vault_acc.key())?.amount;
    let _pool = jito_pool_acc.with_data(JitoStakePoolAccount::decode)?;

    let tracked_jito = state.staked_jitosol_amount.min(jito_bal);
    let burn_jito = if jitosol_amount == u64::MAX {
        tracked_jito
    } else {
        if jitosol_amount > tracked_jito {
            return Err(VaultError::InsufficientFunds);
        }
        jitosol_amount
    };
    if burn_jito == 0 {
        return Ok(());
    }

    let principal_portion = if state.staked_jitosol_amount > 0 {
        ((state.staked_wsol_principal_lamports as u128) * (burn_jito as u128)
            / (state.staked_jitosol_amount as u128)) as u64
    } else {
        0
    };

    let bump_arr = [state.bump];
    let vault_seeds: &[&[u8]] = &[b"vault", &state.owner.0, &bump_arr];
    let (ix_data, metas) = build_jito_withdraw_sol(
        *jito_pool_acc.key(),
        *jito_withdraw_auth_acc.key(),
        *vault_jitosol_acc.key(),
        *jito_reserve_acc.key(),
        *vault_wsol_acc.key(),
        *jitosol_mint_acc.key(),
        *vault_acc.key(),
        burn_jito,
    );
    cpi.invoke_signed(
        &SPL_STAKE_POOL_PROGRAM_ID,
        &metas,
        &ix_data,
        accounts,
        &[vault_seeds],
    )?;

    let wsol_after =
        decode_verified_token(vault_wsol_acc, Some(&state.vault_wsol), &WSOL_MINT, vault_acc.key())?
            .amount;
    let redeemed_wsol = wsol_after.saturating_sub(wsol_before);
    let yield_lamports = redeemed_wsol.saturating_sub(principal_portion);

    state.staked_jitosol_amount = state.staked_jitosol_amount.saturating_sub(burn_jito);
    state.staked_wsol_principal_lamports = state
        .staked_wsol_principal_lamports
        .saturating_sub(principal_portion);
    state.total_jito_yield_lamports = state
        .total_jito_yield_lamports
        .saturating_add(yield_lamports);

    if yield_lamports > 0 && protocol.protocol_fee_bps > 0 {
        let (_, charity_a, founder_a) = split_protocol_fee_with_share(
            yield_lamports,
            protocol.protocol_fee_bps,
            protocol.charity_share_bps,
        );
        if charity_a > 0 {
            let (d, m) = build_spl_transfer(
                *vault_wsol_acc.key(),
                *charity_wsol_acc.key(),
                *vault_acc.key(),
                charity_a,
            );
            cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
        }
        if founder_a > 0 {
            let (d, m) = build_spl_transfer(
                *vault_wsol_acc.key(),
                *founder_wsol_acc.key(),
                *vault_acc.key(),
                founder_a,
            );
            cpi.invoke_signed(&SPL_TOKEN_PROGRAM_ID, &m, &d, accounts, &[vault_seeds])?;
        }
        let c_usd = book_usd_e6(charity_a, 0, price_e6);
        let f_usd = book_usd_e6(founder_a, 0, price_e6);
        protocol.total_charity_paid_wsol = protocol.total_charity_paid_wsol.saturating_add(charity_a);
        protocol.total_founder_paid_wsol = protocol.total_founder_paid_wsol.saturating_add(founder_a);
        protocol.total_charity_paid_usd_e6 = protocol.total_charity_paid_usd_e6.saturating_add(c_usd);
        protocol.total_founder_paid_usd_e6 = protocol.total_founder_paid_usd_e6.saturating_add(f_usd);
        protocol.total_protocol_fees_usd_e6 =
            protocol.total_protocol_fees_usd_e6.saturating_add(c_usd + f_usd);
        state.fee_tracking.total_charity_paid_usd_e6 =
            state.fee_tracking.total_charity_paid_usd_e6.saturating_add(c_usd);
        state.fee_tracking.total_founder_paid_usd_e6 =
            state.fee_tracking.total_founder_paid_usd_e6.saturating_add(f_usd);
    }

    save_protocol(protocol_acc, &protocol)?;
    save_vault(vault_acc, &state)?;
    cpi.log("odin-vault: unstaked JitoSOL to vault_wsol and split Jito validator yield");
    Ok(())
}

fn process_set_protocol_split(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    charity_share_bps: u16,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 2 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let admin = &accounts[0];
    let protocol_acc = &accounts[1];
    if !admin.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if protocol_acc.owner() != program_id {
        return Err(VaultError::InvalidProtocolConfig);
    }
    if charity_share_bps == 0 || charity_share_bps > 10_000 {
        return Err(VaultError::InvalidProtocolConfig);
    }
    let mut cfg = protocol_acc.with_data(ProtocolConfig::deserialize)?;
    verify_protocol_pda(program_id, cfg.bump, protocol_acc.key(), cpi)?;
    if admin.key() != &cfg.admin {
        return Err(VaultError::UnauthorizedOwner);
    }
    cfg.charity_share_bps = effective_charity_share_bps(charity_share_bps);
    // In real-launch 80/20 mode, incoming capital profits split 80/20 between the originating wallet (80%)
    // and the DAO tip-out (20% = DAO_PROFIT_TIP_BPS) so the DAO always gets tipped out.
    if cfg.charity_share_bps >= REAL_LAUNCH_CHARITY_SHARE_BPS
        && cfg.protocol_fee_bps < DAO_PROFIT_TIP_BPS
    {
        cfg.protocol_fee_bps = DAO_PROFIT_TIP_BPS;
    }
    cfg.validate()?;
    save_protocol(protocol_acc, &cfg)?;
    cpi.log("odin-vault: protocol charity/founder split ratio updated");
    Ok(())
}

fn verify_dao_pda(
    program_id: &Pubkey,
    bump: u8,
    dao_key: &Pubkey,
    cpi: &dyn CpiExecutor,
) -> Result<(), VaultError> {
    let derived = cpi.create_pda(&[b"charity_dao", &[bump]], program_id)?;
    if derived != *dao_key {
        return Err(VaultError::InvalidPda);
    }
    Ok(())
}

fn save_dao(dao_acc: &AccountSlot<'_>, dao: &CharityDaoState) -> Result<(), VaultError> {
    if !dao_acc.is_writable {
        return Err(VaultError::AccountNotWritable);
    }
    dao_acc.with_data_mut(|buf| dao.serialize(buf))
}

fn process_initialize_charity_dao(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    bump: u8,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 4 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let admin = &accounts[0];
    let dao_acc = &accounts[1];
    let protocol_acc = &accounts[2];
    let system_acc = &accounts[3];

    if !admin.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if !dao_acc.is_writable {
        return Err(VaultError::AccountNotWritable);
    }
    if system_acc.key() != &SYSTEM_PROGRAM_ID {
        return Err(VaultError::InvalidProgramId);
    }
    if protocol_acc.owner() != program_id {
        return Err(VaultError::InvalidProtocolConfig);
    }
    let protocol = protocol_acc.with_data(ProtocolConfig::deserialize)?;
    verify_protocol_pda(program_id, protocol.bump, protocol_acc.key(), cpi)?;
    if admin.key() != &protocol.admin {
        return Err(VaultError::UnauthorizedOwner);
    }
    verify_dao_pda(program_id, bump, dao_acc.key(), cpi)?;

    if dao_acc.data_len() == 0 {
        let (ix_data, metas) = build_system_create_account(
            *admin.key(),
            *dao_acc.key(),
            PDA_RENT_LAMPORTS_MIN,
            CHARITY_DAO_LEN as u64,
            *program_id,
        );
        let bump_arr = [bump];
        let seeds: &[&[u8]] = &[b"charity_dao", &bump_arr];
        cpi.invoke_signed(&SYSTEM_PROGRAM_ID, &metas, &ix_data, accounts, &[seeds])?;
    } else {
        if dao_acc.owner() != program_id || dao_acc.data_len() < CHARITY_DAO_LEN {
            return Err(VaultError::InvalidAccountData);
        }
        if dao_acc.with_data(|d| d[0..8] == CHARITY_DAO_DISCRIMINATOR) {
            return Err(VaultError::AlreadyInitialized);
        }
    }

    let mut candidates = [BenefactorCandidate::default(); MAX_DAO_CANDIDATES];
    for (idx, code) in GENESIS_GAMBIA_EFFECTIVE_CHARITIES.iter().enumerate() {
        candidates[idx] = BenefactorCandidate {
            code: *code,
            treasury: protocol.charity_treasury,
            votes_weight: 0,
            total_distributed_usd_e6: if idx == 0 {
                protocol.total_charity_paid_usd_e6
            } else {
                0
            },
        };
    }

    let dao = CharityDaoState {
        bump,
        epoch: 1,
        candidate_count: GENESIS_GAMBIA_EFFECTIVE_CHARITIES.len() as u8,
        active_benefactor_code: GENESIS_BENEFACTOR_GAMBIA,
        active_benefactor_treasury: protocol.charity_treasury,
        total_votes_cast: 0,
        candidates,
    };
    save_dao(dao_acc, &dao)?;
    cpi.log("odin-vault: Charity Benefactor DAO initialized (Genesis Gambia effective nutrition charities: WFP_GAMBIA_MEALS, UP_GAMBIA_FOOD, GRCS_NUTRITION)");
    Ok(())
}

fn process_propose_charity_benefactor(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    code: [u8; 16],
    treasury: Pubkey,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 2 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let proposer = &accounts[0];
    let dao_acc = &accounts[1];
    if !proposer.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if dao_acc.owner() != program_id {
        return Err(VaultError::InvalidAccountData);
    }
    if code[0] == 0 || treasury == Pubkey::ZERO {
        return Err(VaultError::InvalidConfig);
    }

    let mut dao = dao_acc.with_data(CharityDaoState::deserialize)?;
    verify_dao_pda(program_id, dao.bump, dao_acc.key(), cpi)?;

    for i in 0..usize::from(dao.candidate_count) {
        if dao.candidates[i].code == code {
            dao.candidates[i].treasury = treasury;
            save_dao(dao_acc, &dao)?;
            return Ok(());
        }
    }
    let idx = usize::from(dao.candidate_count);
    if idx >= MAX_DAO_CANDIDATES {
        return Err(VaultError::InvalidConfig);
    }
    dao.candidates[idx] = BenefactorCandidate {
        code,
        treasury,
        votes_weight: 0,
        total_distributed_usd_e6: 0,
    };
    dao.candidate_count = (idx + 1) as u8;
    save_dao(dao_acc, &dao)?;
    cpi.log("odin-vault: charitable off-chain location candidate proposed");
    Ok(())
}

fn process_vote_charity_benefactor(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    candidate_index: u8,
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 3 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let owner = &accounts[0];
    let vault_acc = &accounts[1];
    let dao_acc = &accounts[2];
    if !owner.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if dao_acc.owner() != program_id {
        return Err(VaultError::InvalidAccountData);
    }

    let mut state = load_vault(program_id, vault_acc, cpi)?;
    if owner.key() != &state.owner {
        return Err(VaultError::UnauthorizedOwner);
    }
    let mut dao = dao_acc.with_data(CharityDaoState::deserialize)?;
    verify_dao_pda(program_id, dao.bump, dao_acc.key(), cpi)?;

    let idx = usize::from(candidate_index);
    if idx >= usize::from(dao.candidate_count) {
        return Err(VaultError::InvalidInstruction);
    }
    if state.last_voted_dao_epoch >= dao.epoch {
        return Err(VaultError::InvalidInstruction);
    }

    // Voting power scales with the staker's on-chain vault TVL + program-custodied JitoSOL
    let tvl_weight = state.risk_state.initial_book_usd_e6.max(1_000_000);
    let jito_weight = state.staked_jitosol_amount / 1_000;
    let vote_weight = tvl_weight.saturating_add(jito_weight);

    dao.candidates[idx].votes_weight = dao.candidates[idx]
        .votes_weight
        .saturating_add(vote_weight);
    dao.total_votes_cast = dao.total_votes_cast.saturating_add(vote_weight);
    state.last_voted_dao_epoch = dao.epoch;

    save_vault(vault_acc, &state)?;
    save_dao(dao_acc, &dao)?;
    cpi.log("odin-vault: TVL + JitoSOL-weighted DAO vote recorded for charitable benefactor");
    Ok(())
}

fn process_finalize_charity_epoch(
    program_id: &Pubkey,
    accounts: &[AccountSlot<'_>],
    cpi: &mut dyn CpiExecutor,
) -> Result<(), VaultError> {
    if accounts.len() < 3 {
        return Err(VaultError::NotEnoughAccounts);
    }
    let admin = &accounts[0];
    let dao_acc = &accounts[1];
    let protocol_acc = &accounts[2];
    if !admin.is_signer {
        return Err(VaultError::MissingRequiredSignature);
    }
    if dao_acc.owner() != program_id || protocol_acc.owner() != program_id {
        return Err(VaultError::InvalidAccountData);
    }

    let mut dao = dao_acc.with_data(CharityDaoState::deserialize)?;
    verify_dao_pda(program_id, dao.bump, dao_acc.key(), cpi)?;
    let mut protocol = protocol_acc.with_data(ProtocolConfig::deserialize)?;
    verify_protocol_pda(program_id, protocol.bump, protocol_acc.key(), cpi)?;
    if admin.key() != &protocol.admin {
        return Err(VaultError::UnauthorizedOwner);
    }
    if dao.candidate_count == 0 {
        return Err(VaultError::InvalidConfig);
    }

    let mut winner_idx = 0usize;
    let mut best_votes = dao.candidates[0].votes_weight;
    for i in 1..usize::from(dao.candidate_count) {
        if dao.candidates[i].votes_weight > best_votes {
            best_votes = dao.candidates[i].votes_weight;
            winner_idx = i;
        }
    }

    let winner = dao.candidates[winner_idx];
    dao.active_benefactor_code = winner.code;
    dao.active_benefactor_treasury = winner.treasury;
    protocol.charity_treasury = winner.treasury;

    for i in 0..usize::from(dao.candidate_count) {
        dao.candidates[i].votes_weight = 0;
    }
    dao.epoch = dao.epoch.saturating_add(1);

    save_protocol(protocol_acc, &protocol)?;
    save_dao(dao_acc, &dao)?;
    cpi.log("odin-vault: DAO epoch finalized and active charitable benefactor rotated");
    Ok(())
}
