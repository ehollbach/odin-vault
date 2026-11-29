//! Live Solana on-chain context resolution, idempotent ATA builders, SOL wrapping instructions,
//! OS `/dev/urandom` Ed25519 keypair generation, and Orca Whirlpool TickArray derivation.

use std::fs::File;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use odin_core::ed25519::pubkey_from_seed;
use odin_core::pda::{
    associated_token_address, protocol_config_pda, vault_pda, whirlpool_tick_array_address,
};
use odin_core::top_exit::{step_top_exit, TopExitAction};
use odin_core::whirlpool_math::{
    get_tick_array_start_tick_index, solve_tick_range_for_ratio, sqrt_price_to_price_e6,
};
use odin_core::{
    Pubkey, ASSOCIATED_TOKEN_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID,
    SYSVAR_CLOCK_ID, WHIRLPOOL_PROGRAM_ID,
};
use odin_vault::instructions::BuiltIx;
use odin_vault::sbf::CpiAccountMeta;
use odin_vault::state::{AllocationMode, OracleSignal, ProtocolConfig, VaultState};
use odin_vault::whirlpool::WhirlpoolAccount;

use crate::crypto::SolanaKeypair;
use crate::rpc::fetch_account;

#[derive(Clone, Debug)]
pub struct ResolvedLiveContext {
    pub whirlpool: Pubkey,
    pub wp: WhirlpoolAccount,
    pub protocol_config: Option<ProtocolConfig>,
    pub vault_state: Option<VaultState>,
    pub oracle_signal: Option<OracleSignal>,
    pub charity_treasury: Pubkey,
    pub founder_treasury: Pubkey,
    pub tick_array_0: Pubkey,
    pub tick_array_1: Pubkey,
    pub tick_array_2: Pubkey,
    pub old_position_mint: Option<Pubkey>,
    pub old_tick_array_lower: Option<Pubkey>,
    pub old_tick_array_upper: Option<Pubkey>,
    pub subscribed_oracle: Option<Pubkey>,
    pub unix_timestamp: i64,
}

/// Generate a fresh random Ed25519 keypair from `/dev/urandom`.
pub fn generate_random_keypair() -> Result<SolanaKeypair, String> {
    let mut seed = [0u8; 32];
    let mut file =
        File::open("/dev/urandom").map_err(|e| format!("failed opening /dev/urandom: {e}"))?;
    file.read_exact(&mut seed)
        .map_err(|e| format!("failed reading /dev/urandom: {e}"))?;
    let pk = pubkey_from_seed(&seed);
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&seed);
    raw[32..].copy_from_slice(&pk);
    SolanaKeypair::from_bytes(&raw)
}

/// Associated Token Program `CreateIdempotent` (discriminator `[1]`).
pub fn build_create_ata_idempotent(
    payer: Pubkey,
    wallet_owner: Pubkey,
    mint: Pubkey,
) -> Result<BuiltIx, String> {
    let (ata, _) = associated_token_address(&wallet_owner, &mint).map_err(|e| format!("{e:?}"))?;
    Ok(BuiltIx {
        program_id: ASSOCIATED_TOKEN_PROGRAM_ID,
        accounts: vec![
            CpiAccountMeta {
                pubkey: payer,
                is_signer: true,
                is_writable: true,
            },
            CpiAccountMeta {
                pubkey: ata,
                is_signer: false,
                is_writable: true,
            },
            CpiAccountMeta {
                pubkey: wallet_owner,
                is_signer: false,
                is_writable: false,
            },
            CpiAccountMeta {
                pubkey: mint,
                is_signer: false,
                is_writable: false,
            },
            CpiAccountMeta {
                pubkey: SYSTEM_PROGRAM_ID,
                is_signer: false,
                is_writable: false,
            },
            CpiAccountMeta {
                pubkey: SPL_TOKEN_PROGRAM_ID,
                is_signer: false,
                is_writable: false,
            },
        ],
        data: vec![1u8],
    })
}

/// System Program `Transfer` (instruction tag `2u32` + `u64` lamports).
pub fn build_system_transfer_ix(from: Pubkey, to: Pubkey, lamports: u64) -> BuiltIx {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    BuiltIx {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            CpiAccountMeta {
                pubkey: from,
                is_signer: true,
                is_writable: true,
            },
            CpiAccountMeta {
                pubkey: to,
                is_signer: false,
                is_writable: true,
            },
        ],
        data,
    }
}

/// SPL Token Program `SyncNative` (instruction tag `17u8`).
pub fn build_spl_sync_native_ix(wsol_account: Pubkey) -> BuiltIx {
    BuiltIx {
        program_id: SPL_TOKEN_PROGRAM_ID,
        accounts: vec![CpiAccountMeta {
            pubkey: wsol_account,
            is_signer: false,
            is_writable: true,
        }],
        data: vec![17u8],
    }
}

/// Minimum rent-exempt lamports for an 82-byte SPL Token Mint account on Solana Mainnet (`1_461_600` lamports).
pub const SPL_MINT_ACCOUNT_LEN: u64 = 82;
pub const SPL_MINT_RENT_LAMPORTS: u64 = 1_461_600;

/// System Program `CreateAccount` (instruction tag `0u32` + `lamports: u64` + `space: u64` + `owner: Pubkey`).
pub fn build_system_create_account_ix(
    payer: Pubkey,
    new_account: Pubkey,
    lamports: u64,
    space: u64,
    owner_program: Pubkey,
) -> BuiltIx {
    let mut data = Vec::with_capacity(52);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&space.to_le_bytes());
    data.extend_from_slice(&owner_program.0);
    BuiltIx {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            CpiAccountMeta {
                pubkey: payer,
                is_signer: true,
                is_writable: true,
            },
            CpiAccountMeta {
                pubkey: new_account,
                is_signer: true,
                is_writable: true,
            },
        ],
        data,
    }
}

/// SPL Token Program `InitializeMint2` (instruction tag `20u8` + `decimals: u8` + `mint_authority: Pubkey` + `freeze_opt: u8` + `freeze_authority: [u8; 32]`).
pub fn build_spl_initialize_mint2_ix(
    mint: Pubkey,
    decimals: u8,
    mint_authority: Pubkey,
    freeze_authority: Option<Pubkey>,
) -> BuiltIx {
    let mut data = Vec::with_capacity(67);
    data.push(20u8);
    data.push(decimals);
    data.extend_from_slice(&mint_authority.0);
    match freeze_authority {
        Some(fa) => {
            data.push(1u8);
            data.extend_from_slice(&fa.0);
        }
        None => {
            data.push(0u8);
            data.extend_from_slice(&[0u8; 32]);
        }
    }
    BuiltIx {
        program_id: SPL_TOKEN_PROGRAM_ID,
        accounts: vec![CpiAccountMeta {
            pubkey: mint,
            is_signer: false,
            is_writable: true,
        }],
        data,
    }
}

/// SPL Token Program `MintTo` (instruction tag `7u8` + `amount: u64` LE).
pub fn build_spl_mint_to_ix(
    mint: Pubkey,
    destination_ata: Pubkey,
    mint_authority: Pubkey,
    amount: u64,
) -> BuiltIx {
    let mut data = Vec::with_capacity(9);
    data.push(7u8);
    data.extend_from_slice(&amount.to_le_bytes());
    BuiltIx {
        program_id: SPL_TOKEN_PROGRAM_ID,
        accounts: vec![
            CpiAccountMeta {
                pubkey: mint,
                is_signer: false,
                is_writable: true,
            },
            CpiAccountMeta {
                pubkey: destination_ata,
                is_signer: false,
                is_writable: true,
            },
            CpiAccountMeta {
                pubkey: mint_authority,
                is_signer: true,
                is_writable: false,
            },
        ],
        data,
    }
}

/// Append `CreateIdempotent` ATA instructions for any `(wallet_owner, mint)` ATA currently absent on-chain.
pub fn collect_missing_ata_ixs(
    rpc_url: Option<&str>,
    offline: bool,
    payer: Pubkey,
    targets: &[(Pubkey, Pubkey)],
    create_if_offline: bool,
) -> Result<Vec<BuiltIx>, String> {
    let mut out = Vec::new();
    for &(wallet_owner, mint) in targets {
        let should_create = match (rpc_url, offline) {
            (Some(url), false) => {
                let (ata, _) =
                    associated_token_address(&wallet_owner, &mint).map_err(|e| format!("{e:?}"))?;
                fetch_account(url, &ata)?.is_none()
            }
            _ => create_if_offline,
        };
        if should_create {
            out.push(build_create_ata_idempotent(payer, wallet_owner, mint)?);
        }
    }
    Ok(out)
}

/// Derive surrounding Orca Whirlpool TickArrays `[start - span, start, start + span]` around `tick_current_index`.
pub fn surrounding_tick_arrays(
    whirlpool: &Pubkey,
    tick_current_index: i32,
    tick_spacing: u16,
) -> Result<(Pubkey, Pubkey, Pubkey), String> {
    let start = get_tick_array_start_tick_index(tick_current_index, tick_spacing);
    let span = 88 * (tick_spacing as i32);
    let (ta0, _) = whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, whirlpool, start - span)
        .map_err(|e| format!("{e:?}"))?;
    let (ta1, _) = whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, whirlpool, start)
        .map_err(|e| format!("{e:?}"))?;
    let (ta2, _) = whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, whirlpool, start + span)
        .map_err(|e| format!("{e:?}"))?;
    Ok((ta0, ta1, ta2))
}

/// Solve analytical range `[tl, tu]` for `mode` at `wp` and derive matching lower/upper TickArray PDAs.
pub fn resolve_new_tick_arrays(
    whirlpool: &Pubkey,
    wp: &WhirlpoolAccount,
    half_width_bps: u16,
    mode: AllocationMode,
) -> Result<(Pubkey, Pubkey), String> {
    let target_ratio = match mode {
        AllocationMode::Buy80_20 => 8_000,
        AllocationMode::Hodl50_50 | AllocationMode::Sell20_80 | AllocationMode::Flat => 5_000,
    };
    let (tl, tu) = solve_tick_range_for_ratio(
        wp.sqrt_price,
        wp.tick_spacing,
        half_width_bps,
        target_ratio,
    )
    .map_err(|e| format!("{e:?}"))?;
    let start_l = get_tick_array_start_tick_index(tl, wp.tick_spacing);
    let start_u = get_tick_array_start_tick_index(tu, wp.tick_spacing);
    let (ta_l, _) = whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, whirlpool, start_l)
        .map_err(|e| format!("{e:?}"))?;
    let (ta_u, _) = whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, whirlpool, start_u)
        .map_err(|e| format!("{e:?}"))?;
    Ok((ta_l, ta_u))
}

/// Predict which allocation mode a `crank` transaction will open (if any) using live vault, oracle, pool & clock state.
pub fn predict_crank_target_mode(
    vault: &VaultState,
    wp: &WhirlpoolAccount,
    oracle: Option<&OracleSignal>,
    now_ts: i64,
) -> AllocationMode {
    if let Some(sig) = oracle {
        if sig.seq > vault.last_oracle_seq
            && sig.confidence_bps >= vault.config.min_oracle_confidence_bps
            && sig.regime != AllocationMode::Flat
        {
            return sig.regime;
        }
    }
    if vault.allocation != AllocationMode::Flat {
        let price_e6 = sqrt_price_to_price_e6(wp.sqrt_price);
        let step = step_top_exit(
            vault.top_exit_state,
            price_e6,
            vault.pos_entry_price_e6,
            now_ts,
            vault.config.top_exit_policy(),
        );
        if matches!(step.action, TopExitAction::Sell(_)) {
            return AllocationMode::Sell20_80;
        }
    }
    if vault.allocation == AllocationMode::Flat {
        AllocationMode::Hodl50_50
    } else {
        vault.allocation
    }
}

fn system_now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Fetch live `WhirlpoolAccount`, `ProtocolConfig`, `VaultState`, optional `OracleSignal`, and on-chain `Clock`
/// over JSON-RPC to populate all pool vaults, TickArrays, treasuries, and active position accounts.
pub fn resolve_live_context(
    rpc_url: &str,
    program_id: &Pubkey,
    owner: &Pubkey,
    whirlpool: &Pubkey,
    oracle_override: Option<Pubkey>,
    charity_override: Option<Pubkey>,
    founder_override: Option<Pubkey>,
) -> Result<ResolvedLiveContext, String> {
    let wp_acct = fetch_account(rpc_url, whirlpool)?
        .ok_or_else(|| format!("Whirlpool account {whirlpool} not found on RPC {rpc_url}"))?;
    let wp = WhirlpoolAccount::decode(&wp_acct.data)
        .map_err(|e| format!("failed decoding Whirlpool {whirlpool}: {e:?}"))?;

    let (tick_array_0, tick_array_1, tick_array_2) =
        surrounding_tick_arrays(whirlpool, wp.tick_current_index, wp.tick_spacing)?;

    let (proto_pda, _) = protocol_config_pda(program_id).map_err(|e| format!("{e:?}"))?;
    let protocol_config = match fetch_account(rpc_url, &proto_pda)? {
        Some(acc) => Some(
            ProtocolConfig::deserialize(&acc.data)
                .map_err(|e| format!("failed decoding ProtocolConfig {proto_pda}: {e:?}"))?,
        ),
        None => None,
    };

    let charity_treasury = charity_override
        .or_else(|| protocol_config.as_ref().map(|p| p.charity_treasury))
        .unwrap_or(*owner);
    let founder_treasury = founder_override
        .or_else(|| protocol_config.as_ref().map(|p| p.founder_treasury))
        .unwrap_or(*owner);

    let (vpda, _) = vault_pda(program_id, owner).map_err(|e| format!("{e:?}"))?;
    let vault_state = match fetch_account(rpc_url, &vpda)? {
        Some(acc) => Some(
            VaultState::deserialize(&acc.data)
                .map_err(|e| format!("failed decoding VaultState {vpda}: {e:?}"))?,
        ),
        None => None,
    };

    let (old_position_mint, old_tick_array_lower, old_tick_array_upper) = match &vault_state {
        Some(v) if v.has_position && v.position_mint != Pubkey::ZERO => {
            let sl = get_tick_array_start_tick_index(v.pos_tick_lower, wp.tick_spacing);
            let su = get_tick_array_start_tick_index(v.pos_tick_upper, wp.tick_spacing);
            let (ta_l, _) = whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, whirlpool, sl)
                .map_err(|e| format!("{e:?}"))?;
            let (ta_u, _) = whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, whirlpool, su)
                .map_err(|e| format!("{e:?}"))?;
            (Some(v.position_mint), Some(ta_l), Some(ta_u))
        }
        _ => (None, None, None),
    };

    let subscribed_oracle = oracle_override.or_else(|| {
        vault_state.as_ref().and_then(|v| {
            if v.config.subscribed_oracle != Pubkey::ZERO {
                Some(v.config.subscribed_oracle)
            } else {
                None
            }
        })
    });

    let oracle_signal = match subscribed_oracle {
        Some(opk) => match fetch_account(rpc_url, &opk)? {
            Some(acc) => Some(
                OracleSignal::deserialize(&acc.data)
                    .map_err(|e| format!("failed decoding OracleSignal {opk}: {e:?}"))?,
            ),
            None => None,
        },
        None => None,
    };

    let unix_timestamp = match fetch_account(rpc_url, &SYSVAR_CLOCK_ID)? {
        Some(acc) if acc.data.len() >= 40 => {
            i64::from_le_bytes(acc.data[32..40].try_into().unwrap())
        }
        _ => system_now_ts(),
    };

    Ok(ResolvedLiveContext {
        whirlpool: *whirlpool,
        wp,
        protocol_config,
        vault_state,
        oracle_signal,
        charity_treasury,
        founder_treasury,
        tick_array_0,
        tick_array_1,
        tick_array_2,
        old_position_mint,
        old_tick_array_lower,
        old_tick_array_upper,
        subscribed_oracle,
        unix_timestamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use odin_core::MAINNET_WHIRLPOOL;

    #[test]
    fn random_keypair_and_ata_transfer_sync_builders_work() {
        let kp1 = generate_random_keypair().unwrap();
        let kp2 = generate_random_keypair().unwrap();
        assert_ne!(kp1.pubkey, kp2.pubkey);
        assert_eq!(pubkey_from_seed(&kp1.seed), kp1.pubkey.0);

        let ata_ix = build_create_ata_idempotent(kp1.pubkey, kp2.pubkey, odin_core::WSOL_MINT).unwrap();
        assert_eq!(ata_ix.program_id, ASSOCIATED_TOKEN_PROGRAM_ID);
        assert_eq!(ata_ix.data, vec![1]);
        assert_eq!(ata_ix.accounts.len(), 6);

        let xfer_ix = build_system_transfer_ix(kp1.pubkey, kp2.pubkey, 500_000_000);
        assert_eq!(xfer_ix.program_id, SYSTEM_PROGRAM_ID);
        assert_eq!(&xfer_ix.data[0..4], &2u32.to_le_bytes());
        assert_eq!(&xfer_ix.data[4..12], &500_000_000u64.to_le_bytes());

        let sync_ix = build_spl_sync_native_ix(kp2.pubkey);
        assert_eq!(sync_ix.program_id, SPL_TOKEN_PROGRAM_ID);
        assert_eq!(sync_ix.data, vec![17]);
    }

    #[test]
    fn surrounding_tick_arrays_matches_whirlpool_layout() {
        let (ta0, ta1, ta2) = surrounding_tick_arrays(&MAINNET_WHIRLPOOL, -18_900, 4).unwrap();
        let expected_mid = Pubkey::from_base58("76W6gGZiGiNvZa2jKyEq3GvLcVukDCusKQYzJQS95htJ").unwrap();
        assert_eq!(ta1, expected_mid);
        assert_ne!(ta0, ta1);
        assert_ne!(ta1, ta2);
    }
}
