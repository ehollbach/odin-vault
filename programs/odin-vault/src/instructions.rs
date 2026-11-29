//! Instruction codec and account-meta builders for `odin-vault`.

use odin_core::defense::DownPolicy;
use odin_core::Pubkey;
#[cfg(not(target_os = "solana"))]
use odin_core::{
    pda::{
        associated_token_address, charity_dao_pda, oracle_signal_pda, protocol_config_pda,
        vault_pda, whirlpool_oracle_address, whirlpool_position_address,
    },
    ASSOCIATED_TOKEN_PROGRAM_ID, JITOSOL_MINT, JITO_RESERVE_STAKE, JITO_STAKE_POOL,
    JITO_WITHDRAW_AUTHORITY, SPL_STAKE_POOL_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID,
    SYSVAR_RENT_ID, USDC_MINT, WHIRLPOOL_PROGRAM_ID, WSOL_MINT,
};

use crate::error::VaultError;
#[cfg(not(target_os = "solana"))]
use crate::sbf::CpiAccountMeta;
use crate::state::{AllocationMode, CursorMut, CursorRef, VaultConfig};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OdinVaultInstruction {
    InitializeProtocol {
        charity_treasury: Pubkey,
        founder_treasury: Pubkey,
        protocol_fee_bps: u16,
        bump: u8,
    },
    UpdateProtocol {
        charity_treasury: Pubkey,
        founder_treasury: Pubkey,
        protocol_fee_bps: u16,
    },
    PublishOracleSignal {
        regime: AllocationMode,
        confidence_bps: u16,
        headline_hash: [u8; 32],
        shelf_hours: u8,
        bump: u8,
    },
    InitializeVault {
        signal_authority: Pubkey,
        config: VaultConfig,
        bump: u8,
    },
    Deposit {
        wsol_lamports: u64,
        usdc_micros: u64,
    },
    CallBottom {
        mode: AllocationMode,
    },
    Crank {
        observed_daily_vol_bps: Option<u32>,
    },
    RotateSignalAuthority {
        new_signal_authority: Pubkey,
    },
    SetOracleSubscription {
        oracle_signal: Pubkey,
        min_confidence_bps: u16,
    },
    ResetHalt,
    Withdraw {
        wsol_lamports: u64,
        usdc_micros: u64,
        close_lp: bool,
    },
    /// Stakes program-custodied wrapped SOL (`vault_wsol`) into Jito's validator stake pool
    /// (`Jito4APyf642JPZPx3hGc6WWJ8zPKtRbRs4P815Awbb`), minting `JitoSOL` into `vault_jitosol`.
    StakeJito {
        wsol_lamports: u64,
    },
    /// Unstakes program-custodied `JitoSOL` (`vault_jitosol`) back into `vault_wsol` and
    /// splits harvested Jito validator + MEV staking yield according to `charity_share_bps`.
    UnstakeJito {
        jitosol_amount: u64,
    },
    /// Configures the protocol fee split between `charity_treasury` and `founder_treasury`
    /// (`5_000` = 50/50 fun-money POC; `2_000` = 80/20 real launch with actual capital).
    SetProtocolSplit {
        charity_share_bps: u16,
    },
    /// Disburses the one-time `$25.00` (`GAMBIA_POC_PAYOUT_USD_E6`) Gambia POC payout from the
    /// `$50` `$250 -> $200` goal carve-out in `vault_usdc` to `charity_treasury` once `goal_reached`.
    DisburseGambiaCarveout,
    /// Initializes the on-chain Charity Benefactor DAO (`[b"charity_dao"]`) with The Gambia
    /// (`"THE_GAMBIA"`) as the genesis #1 benefactor of protocol TVL and fee streams.
    InitializeCharityDao {
        bump: u8,
    },
    /// Proposes a charitable off-chain location (`code`, e.g. `"SENEGAL"`, `"SIERRA_LEONE"`)
    /// and its designated `treasury` pubkey for DAO voting.
    ProposeCharityBenefactor {
        code: [u8; 16],
        treasury: Pubkey,
    },
    /// Casts a TVL + JitoSOL-weighted vote from a `VaultState.owner` for `candidate_index`.
    VoteCharityBenefactor {
        candidate_index: u8,
    },
    /// Tallies DAO votes for the current epoch, rotates `ProtocolConfig.charity_treasury` to the
    /// winning charitable location's treasury, and advances to the next DAO voting epoch.
    FinalizeCharityEpoch,
}

impl OdinVaultInstruction {
    pub fn encode_into(&self, out: &mut [u8; 256]) -> usize {
        let mut w = CursorMut::new(out);
        match *self {
            Self::InitializeProtocol {
                charity_treasury,
                founder_treasury,
                protocol_fee_bps,
                bump,
            } => {
                w.write_u8(0);
                w.write_pubkey(&charity_treasury);
                w.write_pubkey(&founder_treasury);
                w.write_u16(protocol_fee_bps);
                w.write_u8(bump);
            }
            Self::UpdateProtocol {
                charity_treasury,
                founder_treasury,
                protocol_fee_bps,
            } => {
                w.write_u8(1);
                w.write_pubkey(&charity_treasury);
                w.write_pubkey(&founder_treasury);
                w.write_u16(protocol_fee_bps);
            }
            Self::PublishOracleSignal {
                regime,
                confidence_bps,
                headline_hash,
                shelf_hours,
                bump,
            } => {
                w.write_u8(2);
                w.write_u8(regime as u8);
                w.write_u16(confidence_bps);
                w.write_bytes(&headline_hash);
                w.write_u8(shelf_hours);
                w.write_u8(bump);
            }
            Self::InitializeVault {
                signal_authority,
                config,
                bump,
            } => {
                w.write_u8(3);
                w.write_pubkey(&signal_authority);
                w.write_u8(bump);
                w.write_u64(config.cap_usd_e6);
                w.write_u64(config.goal_usd_e6);
                w.write_u64(config.carveout_usd_e6);
                w.write_u16(config.halt_fraction_bps);
                w.write_bool(config.halt_to_usdc);
                w.write_u16(config.half_width_bps);
                w.write_u16(config.min_half_width_bps);
                w.write_u16(config.max_half_width_bps);
                w.write_u16(config.vol_mult_bps);
                w.write_u16(config.edge_frac_bps);
                w.write_u16(config.slippage_bps);
                w.write_u8(config.down_policy as u8);
                w.write_u16(config.skew_bps);
                w.write_u16(config.max_vol_bps);
                w.write_u16(config.resume_vol_bps);
                w.write_u16(config.gate_margin_bps);
                w.write_bool(config.auto_vol_gate);
                w.write_u16(config.top_arm_gain_bps);
                w.write_u64(config.top_arm_price_e6);
                w.write_u16(config.top_trail_bps);
                w.write_u16(config.top_min_trail_bps);
                w.write_u32(config.top_shelf_duration_secs);
                w.write_u64(config.top_hard_tp_price_e6);
                w.write_pubkey(&config.subscribed_oracle);
                w.write_u16(config.min_oracle_confidence_bps);
            }
            Self::Deposit {
                wsol_lamports,
                usdc_micros,
            } => {
                w.write_u8(4);
                w.write_u64(wsol_lamports);
                w.write_u64(usdc_micros);
            }
            Self::CallBottom { mode } => {
                w.write_u8(5);
                w.write_u8(mode as u8);
            }
            Self::Crank {
                observed_daily_vol_bps,
            } => {
                w.write_u8(6);
                match observed_daily_vol_bps {
                    Some(v) => {
                        w.write_u8(1);
                        w.write_u32(v);
                    }
                    None => {
                        w.write_u8(0);
                    }
                }
            }
            Self::RotateSignalAuthority {
                new_signal_authority,
            } => {
                w.write_u8(7);
                w.write_pubkey(&new_signal_authority);
            }
            Self::SetOracleSubscription {
                oracle_signal,
                min_confidence_bps,
            } => {
                w.write_u8(8);
                w.write_pubkey(&oracle_signal);
                w.write_u16(min_confidence_bps);
            }
            Self::ResetHalt => {
                w.write_u8(9);
            }
            Self::Withdraw {
                wsol_lamports,
                usdc_micros,
                close_lp,
            } => {
                w.write_u8(10);
                w.write_u64(wsol_lamports);
                w.write_u64(usdc_micros);
                w.write_bool(close_lp);
            }
            Self::StakeJito { wsol_lamports } => {
                w.write_u8(11);
                w.write_u64(wsol_lamports);
            }
            Self::UnstakeJito { jitosol_amount } => {
                w.write_u8(12);
                w.write_u64(jitosol_amount);
            }
            Self::SetProtocolSplit { charity_share_bps } => {
                w.write_u8(13);
                w.write_u16(charity_share_bps);
            }
            Self::DisburseGambiaCarveout => {
                w.write_u8(14);
            }
            Self::InitializeCharityDao { bump } => {
                w.write_u8(15);
                w.write_u8(bump);
            }
            Self::ProposeCharityBenefactor { code, treasury } => {
                w.write_u8(16);
                w.write_bytes(&code);
                w.write_pubkey(&treasury);
            }
            Self::VoteCharityBenefactor { candidate_index } => {
                w.write_u8(17);
                w.write_u8(candidate_index);
            }
            Self::FinalizeCharityEpoch => {
                w.write_u8(18);
            }
        }
        w.pos
    }

    #[cfg(not(target_os = "solana"))]
    pub fn encode_vec(&self) -> Vec<u8> {
        let mut buf = [0u8; 256];
        let len = self.encode_into(&mut buf);
        buf[..len].to_vec()
    }

    pub fn decode(data: &[u8]) -> Result<Self, VaultError> {
        let mut r = CursorRef::new(data);
        let tag = r.read_u8()?;
        match tag {
            0 => Ok(Self::InitializeProtocol {
                charity_treasury: r.read_pubkey()?,
                founder_treasury: r.read_pubkey()?,
                protocol_fee_bps: r.read_u16()?,
                bump: r.read_u8()?,
            }),
            1 => Ok(Self::UpdateProtocol {
                charity_treasury: r.read_pubkey()?,
                founder_treasury: r.read_pubkey()?,
                protocol_fee_bps: r.read_u16()?,
            }),
            2 => {
                let regime =
                    AllocationMode::from_u8(r.read_u8()?).ok_or(VaultError::InvalidInstruction)?;
                if regime == AllocationMode::Flat {
                    return Err(VaultError::InvalidInstruction);
                }
                Ok(Self::PublishOracleSignal {
                    regime,
                    confidence_bps: r.read_u16()?,
                    headline_hash: r.read_bytes32()?,
                    shelf_hours: r.read_u8()?,
                    bump: r.read_u8()?,
                })
            }
            3 => {
                let signal_authority = r.read_pubkey()?;
                let bump = r.read_u8()?;
                let config = VaultConfig {
                    cap_usd_e6: r.read_u64()?,
                    goal_usd_e6: r.read_u64()?,
                    carveout_usd_e6: r.read_u64()?,
                    halt_fraction_bps: r.read_u16()?,
                    halt_to_usdc: r.read_bool()?,
                    half_width_bps: r.read_u16()?,
                    min_half_width_bps: r.read_u16()?,
                    max_half_width_bps: r.read_u16()?,
                    vol_mult_bps: r.read_u16()?,
                    edge_frac_bps: r.read_u16()?,
                    slippage_bps: r.read_u16()?,
                    down_policy: DownPolicy::from_u8(r.read_u8()?)
                        .ok_or(VaultError::InvalidInstruction)?,
                    skew_bps: r.read_u16()?,
                    max_vol_bps: r.read_u16()?,
                    resume_vol_bps: r.read_u16()?,
                    gate_margin_bps: r.read_u16()?,
                    auto_vol_gate: r.read_bool()?,
                    top_arm_gain_bps: r.read_u16()?,
                    top_arm_price_e6: r.read_u64()?,
                    top_trail_bps: r.read_u16()?,
                    top_min_trail_bps: r.read_u16()?,
                    top_shelf_duration_secs: r.read_u32()?,
                    top_hard_tp_price_e6: r.read_u64()?,
                    subscribed_oracle: r.read_pubkey()?,
                    min_oracle_confidence_bps: r.read_u16()?,
                };
                Ok(Self::InitializeVault {
                    signal_authority,
                    config,
                    bump,
                })
            }
            4 => Ok(Self::Deposit {
                wsol_lamports: r.read_u64()?,
                usdc_micros: r.read_u64()?,
            }),
            5 => {
                let mode =
                    AllocationMode::from_u8(r.read_u8()?).ok_or(VaultError::InvalidInstruction)?;
                if mode == AllocationMode::Flat {
                    return Err(VaultError::InvalidInstruction);
                }
                Ok(Self::CallBottom { mode })
            }
            6 => {
                let has_vol = r.read_u8()?;
                let observed_daily_vol_bps = match has_vol {
                    0 => None,
                    1 => Some(r.read_u32()?),
                    _ => return Err(VaultError::InvalidInstruction),
                };
                Ok(Self::Crank {
                    observed_daily_vol_bps,
                })
            }
            7 => Ok(Self::RotateSignalAuthority {
                new_signal_authority: r.read_pubkey()?,
            }),
            8 => Ok(Self::SetOracleSubscription {
                oracle_signal: r.read_pubkey()?,
                min_confidence_bps: r.read_u16()?,
            }),
            9 => Ok(Self::ResetHalt),
            10 => Ok(Self::Withdraw {
                wsol_lamports: r.read_u64()?,
                usdc_micros: r.read_u64()?,
                close_lp: r.read_bool()?,
            }),
            11 => Ok(Self::StakeJito {
                wsol_lamports: r.read_u64()?,
            }),
            12 => Ok(Self::UnstakeJito {
                jitosol_amount: r.read_u64()?,
            }),
            13 => Ok(Self::SetProtocolSplit {
                charity_share_bps: r.read_u16()?,
            }),
            14 => Ok(Self::DisburseGambiaCarveout),
            15 => Ok(Self::InitializeCharityDao {
                bump: r.read_u8()?,
            }),
            16 => Ok(Self::ProposeCharityBenefactor {
                code: r.read_bytes16()?,
                treasury: r.read_pubkey()?,
            }),
            17 => Ok(Self::VoteCharityBenefactor {
                candidate_index: r.read_u8()?,
            }),
            18 => Ok(Self::FinalizeCharityEpoch),
            _ => Err(VaultError::InvalidInstruction),
        }
    }
}

#[cfg(not(target_os = "solana"))]
pub struct BuiltIx {
    pub program_id: Pubkey,
    pub accounts: Vec<CpiAccountMeta>,
    pub data: Vec<u8>,
}

#[cfg(not(target_os = "solana"))]
pub fn ix_initialize_protocol(
    program_id: Pubkey,
    admin: Pubkey,
    charity_treasury: Pubkey,
    founder_treasury: Pubkey,
    protocol_fee_bps: u16,
) -> Result<BuiltIx, VaultError> {
    let (protocol_config, bump) = protocol_config_pda(&program_id)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: admin, is_signer: true, is_writable: true },
            CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: SYSTEM_PROGRAM_ID, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::InitializeProtocol {
            charity_treasury,
            founder_treasury,
            protocol_fee_bps,
            bump,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_update_protocol(
    program_id: Pubkey,
    admin: Pubkey,
    charity_treasury: Pubkey,
    founder_treasury: Pubkey,
    protocol_fee_bps: u16,
) -> Result<BuiltIx, VaultError> {
    let (protocol_config, _) = protocol_config_pda(&program_id)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: admin, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: true },
        ],
        data: OdinVaultInstruction::UpdateProtocol {
            charity_treasury,
            founder_treasury,
            protocol_fee_bps,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_publish_oracle_signal(
    program_id: Pubkey,
    oracle_authority: Pubkey,
    regime: AllocationMode,
    confidence_bps: u16,
    headline_hash: [u8; 32],
    shelf_hours: u8,
) -> Result<BuiltIx, VaultError> {
    let (oracle_pda, bump) = oracle_signal_pda(&program_id, &oracle_authority)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: oracle_authority, is_signer: true, is_writable: true },
            CpiAccountMeta { pubkey: oracle_pda, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: SYSTEM_PROGRAM_ID, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::PublishOracleSignal {
            regime,
            confidence_bps,
            headline_hash,
            shelf_hours,
            bump,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_initialize_vault(
    program_id: Pubkey,
    owner: Pubkey,
    signal_authority: Pubkey,
    whirlpool: Pubkey,
    vault_wsol: Pubkey,
    vault_usdc: Pubkey,
    config: VaultConfig,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, bump) = vault_pda(&program_id, &owner)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: owner, is_signer: true, is_writable: true },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: vault_wsol, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: vault_usdc, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: SYSTEM_PROGRAM_ID, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::InitializeVault {
            signal_authority,
            config,
            bump,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
#[allow(clippy::too_many_arguments)]
pub fn ix_deposit(
    program_id: Pubkey,
    owner: Pubkey,
    owner_wsol: Pubkey,
    owner_usdc: Pubkey,
    vault_wsol: Pubkey,
    vault_usdc: Pubkey,
    whirlpool: Pubkey,
    wsol_lamports: u64,
    usdc_micros: u64,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: owner, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: owner_wsol, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: owner_usdc, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: vault_wsol, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: vault_usdc, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::Deposit {
            wsol_lamports,
            usdc_micros,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
#[derive(Clone, Copy, Debug)]
pub struct LiquidityPositionContext {
    pub whirlpool: Pubkey,
    pub pool_vault_a: Pubkey,
    pub pool_vault_b: Pubkey,
    pub charity_treasury: Pubkey,
    pub founder_treasury: Pubkey,
    pub tick_array_0: Pubkey,
    pub tick_array_1: Pubkey,
    pub tick_array_2: Pubkey,
    pub old_position_mint: Option<Pubkey>,
    pub old_tick_array_lower: Option<Pubkey>,
    pub old_tick_array_upper: Option<Pubkey>,
    pub new_position_mint: Option<Pubkey>,
    pub new_tick_array_lower: Option<Pubkey>,
    pub new_tick_array_upper: Option<Pubkey>,
    pub odin_oracle_signal: Option<Pubkey>,
}

#[cfg(not(target_os = "solana"))]
#[allow(clippy::too_many_arguments)]
fn build_liquidity_accounts(
    program_id: Pubkey,
    owner: Pubkey,
    authority: Pubkey,
    authority_is_signer: bool,
    funder: Pubkey,
    funder_is_signer: bool,
    vault_wsol: Pubkey,
    vault_usdc: Pubkey,
    ctx: &LiquidityPositionContext,
) -> Result<Vec<CpiAccountMeta>, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    let (protocol_config, _) = protocol_config_pda(&program_id)?;
    let (charity_wsol, _) = associated_token_address(&ctx.charity_treasury, &WSOL_MINT)?;
    let (charity_usdc, _) = associated_token_address(&ctx.charity_treasury, &USDC_MINT)?;
    let (founder_wsol, _) = associated_token_address(&ctx.founder_treasury, &WSOL_MINT)?;
    let (founder_usdc, _) = associated_token_address(&ctx.founder_treasury, &USDC_MINT)?;
    let (oracle_whirlpool, _) = whirlpool_oracle_address(&WHIRLPOOL_PROGRAM_ID, &ctx.whirlpool)?;

    let mut metas = vec![
        CpiAccountMeta { pubkey: authority, is_signer: authority_is_signer, is_writable: false },
        CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: charity_wsol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: charity_usdc, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: founder_wsol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: founder_usdc, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: ctx.whirlpool, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: vault_wsol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: vault_usdc, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: ctx.pool_vault_a, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: ctx.pool_vault_b, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: ctx.tick_array_0, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: ctx.tick_array_1, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: ctx.tick_array_2, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: oracle_whirlpool, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: funder, is_signer: funder_is_signer, is_writable: funder_is_signer },
        CpiAccountMeta { pubkey: WHIRLPOOL_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: ASSOCIATED_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: SYSTEM_PROGRAM_ID, is_signer: false, is_writable: false },
        CpiAccountMeta { pubkey: SYSVAR_RENT_ID, is_signer: false, is_writable: false },
    ];

    if let Some(old_mint) = ctx.old_position_mint {
        let (old_pos, _) = whirlpool_position_address(&WHIRLPOOL_PROGRAM_ID, &old_mint)?;
        let (old_ata, _) = associated_token_address(&vault_state, &old_mint)?;
        metas.push(CpiAccountMeta { pubkey: old_pos, is_signer: false, is_writable: true });
        metas.push(CpiAccountMeta { pubkey: old_mint, is_signer: false, is_writable: true });
        metas.push(CpiAccountMeta { pubkey: old_ata, is_signer: false, is_writable: true });
        metas.push(CpiAccountMeta {
            pubkey: ctx.old_tick_array_lower.unwrap_or(ctx.tick_array_0),
            is_signer: false,
            is_writable: true,
        });
        metas.push(CpiAccountMeta {
            pubkey: ctx.old_tick_array_upper.unwrap_or(ctx.tick_array_2),
            is_signer: false,
            is_writable: true,
        });
    } else {
        for _ in 0..5 {
            metas.push(CpiAccountMeta { pubkey: WHIRLPOOL_PROGRAM_ID, is_signer: false, is_writable: false });
        }
    }

    if let Some(new_mint) = ctx.new_position_mint {
        let (new_pos, _) = whirlpool_position_address(&WHIRLPOOL_PROGRAM_ID, &new_mint)?;
        let (new_ata, _) = associated_token_address(&vault_state, &new_mint)?;
        metas.push(CpiAccountMeta { pubkey: new_pos, is_signer: false, is_writable: true });
        metas.push(CpiAccountMeta { pubkey: new_mint, is_signer: true, is_writable: true });
        metas.push(CpiAccountMeta { pubkey: new_ata, is_signer: false, is_writable: true });
        metas.push(CpiAccountMeta {
            pubkey: ctx.new_tick_array_lower.unwrap_or(ctx.tick_array_0),
            is_signer: false,
            is_writable: true,
        });
        metas.push(CpiAccountMeta {
            pubkey: ctx.new_tick_array_upper.unwrap_or(ctx.tick_array_2),
            is_signer: false,
            is_writable: true,
        });
    } else if ctx.odin_oracle_signal.is_some() {
        for _ in 0..5 {
            metas.push(CpiAccountMeta { pubkey: WHIRLPOOL_PROGRAM_ID, is_signer: false, is_writable: false });
        }
    }

    if let Some(odin_oracle) = ctx.odin_oracle_signal {
        metas.push(CpiAccountMeta { pubkey: odin_oracle, is_signer: false, is_writable: false });
    }

    Ok(metas)
}

#[cfg(not(target_os = "solana"))]
#[allow(clippy::too_many_arguments)]
pub fn ix_call_bottom(
    program_id: Pubkey,
    owner: Pubkey,
    authority: Pubkey,
    funder: Pubkey,
    vault_wsol: Pubkey,
    vault_usdc: Pubkey,
    mode: AllocationMode,
    ctx: &LiquidityPositionContext,
) -> Result<BuiltIx, VaultError> {
    let accounts = build_liquidity_accounts(
        program_id,
        owner,
        authority,
        true,
        funder,
        true,
        vault_wsol,
        vault_usdc,
        ctx,
    )?;
    Ok(BuiltIx {
        program_id,
        accounts,
        data: OdinVaultInstruction::CallBottom { mode }.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
#[allow(clippy::too_many_arguments)]
pub fn ix_crank(
    program_id: Pubkey,
    owner: Pubkey,
    authority: Pubkey,
    authority_is_signer: bool,
    funder: Pubkey,
    funder_is_signer: bool,
    vault_wsol: Pubkey,
    vault_usdc: Pubkey,
    observed_daily_vol_bps: Option<u32>,
    ctx: &LiquidityPositionContext,
) -> Result<BuiltIx, VaultError> {
    let accounts = build_liquidity_accounts(
        program_id,
        owner,
        authority,
        authority_is_signer,
        funder,
        funder_is_signer,
        vault_wsol,
        vault_usdc,
        ctx,
    )?;
    Ok(BuiltIx {
        program_id,
        accounts,
        data: OdinVaultInstruction::Crank {
            observed_daily_vol_bps,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_rotate_signal_authority(
    program_id: Pubkey,
    owner: Pubkey,
    signer: Pubkey,
    new_signal_authority: Pubkey,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: signer, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
        ],
        data: OdinVaultInstruction::RotateSignalAuthority {
            new_signal_authority,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_set_oracle_subscription(
    program_id: Pubkey,
    owner: Pubkey,
    signer: Pubkey,
    oracle_signal: Pubkey,
    min_confidence_bps: u16,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: signer, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
        ],
        data: OdinVaultInstruction::SetOracleSubscription {
            oracle_signal,
            min_confidence_bps,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_reset_halt(
    program_id: Pubkey,
    owner: Pubkey,
    signer: Pubkey,
    whirlpool: Pubkey,
    vault_wsol: Pubkey,
    vault_usdc: Pubkey,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: signer, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: vault_wsol, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: vault_usdc, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::ResetHalt.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
#[allow(clippy::too_many_arguments)]
pub fn ix_withdraw(
    program_id: Pubkey,
    owner: Pubkey,
    signer: Pubkey,
    vault_wsol: Pubkey,
    vault_usdc: Pubkey,
    owner_wsol: Pubkey,
    owner_usdc: Pubkey,
    whirlpool: Pubkey,
    wsol_lamports: u64,
    usdc_micros: u64,
    close_lp: bool,
    close_lp_ctx: Option<(Pubkey, Pubkey, Pubkey, Pubkey, Pubkey, Pubkey, Pubkey)>,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    let mut accounts = vec![
        CpiAccountMeta { pubkey: signer, is_signer: true, is_writable: close_lp },
        CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: vault_wsol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: vault_usdc, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: owner_wsol, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: owner_usdc, is_signer: false, is_writable: true },
        CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: close_lp },
        CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
    ];
    if let Some((charity_treasury, founder_treasury, pool_vault_a, pool_vault_b, old_mint, ta_l, ta_u)) =
        close_lp_ctx
    {
        let (protocol_config, _) = protocol_config_pda(&program_id)?;
        let (charity_wsol, _) = associated_token_address(&charity_treasury, &WSOL_MINT)?;
        let (charity_usdc, _) = associated_token_address(&charity_treasury, &USDC_MINT)?;
        let (founder_wsol, _) = associated_token_address(&founder_treasury, &WSOL_MINT)?;
        let (founder_usdc, _) = associated_token_address(&founder_treasury, &USDC_MINT)?;
        let (old_pos, _) = whirlpool_position_address(&WHIRLPOOL_PROGRAM_ID, &old_mint)?;
        let (old_ata, _) = associated_token_address(&vault_state, &old_mint)?;
        accounts.push(CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: charity_wsol, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: charity_usdc, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: founder_wsol, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: founder_usdc, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: pool_vault_a, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: pool_vault_b, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: old_pos, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: old_mint, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: old_ata, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: ta_l, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: ta_u, is_signer: false, is_writable: true });
        accounts.push(CpiAccountMeta { pubkey: WHIRLPOOL_PROGRAM_ID, is_signer: false, is_writable: false });
    }
    Ok(BuiltIx {
        program_id,
        accounts,
        data: OdinVaultInstruction::Withdraw {
            wsol_lamports,
            usdc_micros,
            close_lp,
        }
        .encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_stake_jito(
    program_id: Pubkey,
    owner: Pubkey,
    authority: Pubkey,
    wsol_lamports: u64,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    let (vault_wsol, _) = associated_token_address(&vault_state, &WSOL_MINT)?;
    let (vault_jitosol, _) = associated_token_address(&vault_state, &JITOSOL_MINT)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: authority, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: vault_wsol, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: vault_jitosol, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: JITO_STAKE_POOL, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: JITO_WITHDRAW_AUTHORITY, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: JITO_RESERVE_STAKE, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: JITOSOL_MINT, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: SPL_STAKE_POOL_PROGRAM_ID, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::StakeJito { wsol_lamports }.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
#[allow(clippy::too_many_arguments)]
pub fn ix_unstake_jito(
    program_id: Pubkey,
    owner: Pubkey,
    authority: Pubkey,
    whirlpool: Pubkey,
    charity_treasury: Pubkey,
    founder_treasury: Pubkey,
    jitosol_amount: u64,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    let (protocol_config, _) = protocol_config_pda(&program_id)?;
    let (vault_wsol, _) = associated_token_address(&vault_state, &WSOL_MINT)?;
    let (vault_jitosol, _) = associated_token_address(&vault_state, &JITOSOL_MINT)?;
    let (charity_wsol, _) = associated_token_address(&charity_treasury, &WSOL_MINT)?;
    let (charity_usdc, _) = associated_token_address(&charity_treasury, &USDC_MINT)?;
    let (founder_wsol, _) = associated_token_address(&founder_treasury, &WSOL_MINT)?;
    let (founder_usdc, _) = associated_token_address(&founder_treasury, &USDC_MINT)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: authority, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: charity_wsol, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: charity_usdc, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: founder_wsol, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: founder_usdc, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: whirlpool, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: vault_wsol, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: vault_jitosol, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: JITO_STAKE_POOL, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: JITO_WITHDRAW_AUTHORITY, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: JITO_RESERVE_STAKE, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: JITOSOL_MINT, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: SPL_STAKE_POOL_PROGRAM_ID, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::UnstakeJito { jitosol_amount }.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_set_protocol_split(
    program_id: Pubkey,
    admin: Pubkey,
    charity_share_bps: u16,
) -> Result<BuiltIx, VaultError> {
    let (protocol_config, _) = protocol_config_pda(&program_id)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: admin, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: true },
        ],
        data: OdinVaultInstruction::SetProtocolSplit { charity_share_bps }.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_disburse_gambia_carveout(
    program_id: Pubkey,
    owner: Pubkey,
    authority: Pubkey,
    charity_treasury: Pubkey,
) -> Result<BuiltIx, VaultError> {
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    let (protocol_config, _) = protocol_config_pda(&program_id)?;
    let (vault_usdc, _) = associated_token_address(&vault_state, &USDC_MINT)?;
    let (charity_usdc, _) = associated_token_address(&charity_treasury, &USDC_MINT)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: authority, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: vault_usdc, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: charity_usdc, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: SPL_TOKEN_PROGRAM_ID, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::DisburseGambiaCarveout.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_initialize_charity_dao(
    program_id: Pubkey,
    admin: Pubkey,
) -> Result<BuiltIx, VaultError> {
    let (dao_pda, bump) = charity_dao_pda(&program_id)?;
    let (protocol_config, _) = protocol_config_pda(&program_id)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: admin, is_signer: true, is_writable: true },
            CpiAccountMeta { pubkey: dao_pda, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: false },
            CpiAccountMeta { pubkey: SYSTEM_PROGRAM_ID, is_signer: false, is_writable: false },
        ],
        data: OdinVaultInstruction::InitializeCharityDao { bump }.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_propose_charity_benefactor(
    program_id: Pubkey,
    proposer: Pubkey,
    code: [u8; 16],
    treasury: Pubkey,
) -> Result<BuiltIx, VaultError> {
    let (dao_pda, _) = charity_dao_pda(&program_id)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: proposer, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: dao_pda, is_signer: false, is_writable: true },
        ],
        data: OdinVaultInstruction::ProposeCharityBenefactor { code, treasury }.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_vote_charity_benefactor(
    program_id: Pubkey,
    owner: Pubkey,
    candidate_index: u8,
) -> Result<BuiltIx, VaultError> {
    let (dao_pda, _) = charity_dao_pda(&program_id)?;
    let (vault_state, _) = vault_pda(&program_id, &owner)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: owner, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: vault_state, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: dao_pda, is_signer: false, is_writable: true },
        ],
        data: OdinVaultInstruction::VoteCharityBenefactor { candidate_index }.encode_vec(),
    })
}

#[cfg(not(target_os = "solana"))]
pub fn ix_finalize_charity_epoch(
    program_id: Pubkey,
    admin: Pubkey,
) -> Result<BuiltIx, VaultError> {
    let (dao_pda, _) = charity_dao_pda(&program_id)?;
    let (protocol_config, _) = protocol_config_pda(&program_id)?;
    Ok(BuiltIx {
        program_id,
        accounts: vec![
            CpiAccountMeta { pubkey: admin, is_signer: true, is_writable: false },
            CpiAccountMeta { pubkey: dao_pda, is_signer: false, is_writable: true },
            CpiAccountMeta { pubkey: protocol_config, is_signer: false, is_writable: true },
        ],
        data: OdinVaultInstruction::FinalizeCharityEpoch.encode_vec(),
    })
}
