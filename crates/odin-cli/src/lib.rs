//! Off-chain signal/keeper, Odin Oracle publisher, live RPC resolver & cold-owner CLI for `odin-vault`.

pub mod crypto;
pub mod resolver;
pub mod rpc;
pub mod sim;
pub mod wire;

use std::path::PathBuf;

use odin_core::base58::decode_exact;
use odin_core::defense::DownPolicy;
use odin_core::pda::{
    associated_token_address, charity_dao_pda, oracle_signal_pda, protocol_config_pda, vault_pda,
    whirlpool_oracle_address, whirlpool_position_address,
};
use odin_core::risk::{
    book_usd_e6, dao_initial_token_allocation_raw, DAO_FIBONACCI_DENOMINATOR,
    DAO_FOUNDER_INITIAL_TOKENS, DAO_INITIAL_SUPPLY_NUMERATOR_TOKENS, DAO_TOKEN_DECIMALS,
    DEFAULT_PROTOCOL_FEE_BPS, FUN_MONEY_CHARITY_SHARE_BPS, HARD_CAP_USD_E6,
    REAL_LAUNCH_CHARITY_SHARE_BPS,
};
use odin_core::sha256::sha256;
use odin_core::whirlpool_math::{
    position_amounts, position_ratio_bps, price_e6_to_sqrt_price, solve_tick_range_for_ratio,
    sqrt_price_to_price_e6, sqrt_price_to_tick_index,
};
use odin_core::{
    Pubkey, DEFAULT_ODIN_VAULT_PROGRAM_ID, JITOSOL_MINT, JITO_STAKE_POOL, MAINNET_WHIRLPOOL,
    SPL_TOKEN_PROGRAM_ID, USDC_MINT, WHIRLPOOL_PROGRAM_ID, WSOL_MINT,
};
use odin_vault::instructions::{
    ix_call_bottom, ix_crank, ix_deposit, ix_disburse_gambia_carveout, ix_finalize_charity_epoch,
    ix_initialize_charity_dao, ix_initialize_protocol, ix_initialize_vault,
    ix_propose_charity_benefactor, ix_publish_oracle_signal, ix_reset_halt,
    ix_rotate_signal_authority, ix_set_protocol_split, ix_stake_jito, ix_unstake_jito,
    ix_vote_charity_benefactor, ix_withdraw, BuiltIx, LiquidityPositionContext,
};
use odin_vault::state::{encode_benefactor_code, AllocationMode, VaultConfig};
use odin_vault::whirlpool::{PositionAccount, SplTokenAccount};

use crate::crypto::SolanaKeypair;
use crate::resolver::{
    build_create_ata_idempotent, build_spl_initialize_mint2_ix, build_spl_mint_to_ix,
    build_spl_sync_native_ix, build_system_create_account_ix, build_system_transfer_ix,
    collect_missing_ata_ixs, generate_random_keypair, predict_crank_target_mode,
    resolve_live_context, resolve_new_tick_arrays, SPL_MINT_ACCOUNT_LEN, SPL_MINT_RENT_LAMPORTS,
};
use crate::rpc::{fetch_account, fetch_latest_blockhash, send_and_confirm_wire_tx};
use crate::wire::{
    build_wire_transaction, compile_legacy_message, encode_base64, encode_hex,
    json_rpc_send_tx_payload,
};

pub fn flag_val(args: &[String], name: &str) -> Option<String> {
    let prefix = format!("--{name}=");
    for i in 0..args.len() {
        if let Some(v) = args[i].strip_prefix(&prefix) {
            return Some(v.to_string());
        }
        if args[i] == format!("--{name}") && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
    }
    None
}

pub fn has_flag(args: &[String], name: &str) -> bool {
    let exact = format!("--{name}");
    args.iter().any(|a| a == &exact)
}

fn parse_pubkey(s: &str) -> Result<Pubkey, String> {
    Pubkey::from_base58(s).map_err(|_| format!("invalid Base58 pubkey '{s}'"))
}

fn parse_program_id(args: &[String]) -> Result<Pubkey, String> {
    match flag_val(args, "program-id") {
        Some(s) => parse_pubkey(&s),
        None => Ok(DEFAULT_ODIN_VAULT_PROGRAM_ID),
    }
}

fn parse_whirlpool(args: &[String]) -> Result<Pubkey, String> {
    match flag_val(args, "whirlpool") {
        Some(s) => parse_pubkey(&s),
        None => Ok(MAINNET_WHIRLPOOL),
    }
}

fn parse_mode(s: &str) -> Result<AllocationMode, String> {
    match s {
        "80-20" | "buy80-20" | "Buy80_20" => Ok(AllocationMode::Buy80_20),
        "50-50" | "hodl50-50" | "Hodl50_50" => Ok(AllocationMode::Hodl50_50),
        "20-80" | "sell20-80" | "Sell20_80" => Ok(AllocationMode::Sell20_80),
        _ => Err(format!("invalid mode '{s}', expected 80-20 | 50-50 | 20-80")),
    }
}

/// Deterministic zero-dependency headline classifier turning an off-chain Huginn/Odin feed item
/// into `(regime, confidence_bps, sha256_hash)` for on-chain `PublishOracleSignal`.
pub fn infer_oracle_signal_from_headline(headline: &str) -> (AllocationMode, u16, [u8; 32]) {
    let lower = headline.to_ascii_lowercase();
    let hash = sha256(headline.as_bytes());
    let is_defensive = [
        "top",
        "sell",
        "20-80",
        "derisk",
        "outflow",
        "dump",
        "unavailable",
        "overheated",
        "reject",
    ]
    .iter()
    .any(|kw| lower.contains(kw));
    let is_bottom_acc = [
        "bottom",
        "buy",
        "80-20",
        "inflow",
        "accumulate",
        "discount",
        "available",
        "rebound",
        "cut",
    ]
    .iter()
    .any(|kw| lower.contains(kw));

    if is_defensive && !is_bottom_acc {
        (AllocationMode::Sell20_80, 9_000, hash)
    } else if is_bottom_acc && !is_defensive {
        (AllocationMode::Buy80_20, 8_800, hash)
    } else {
        (AllocationMode::Hodl50_50, 8_200, hash)
    }
}

/// Extract the latest post `"text"` (or raw line) from a Huginn/Odin `feed.jsonl` payload.
pub fn extract_latest_headline_from_jsonl(raw_jsonl: &str) -> Option<String> {
    let last_line = raw_jsonl
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    if let Ok(val) = crate::rpc::parse_json(last_line) {
        if let Some(txt) = val.get("text").and_then(|v| v.as_str()) {
            return Some(txt.to_string());
        }
    }
    Some(last_line.to_string())
}

/// Parse non-negative base-10 decimal string into scaled integer units without float rounding drift.
pub fn parse_scaled_u64(s: &str, decimals: u32) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(format!("invalid non-negative decimal '{s}'"));
    }
    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };
    let scale = 10u64.pow(decimals);
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse()
            .map_err(|_| format!("invalid decimal '{s}'"))?
    };
    if frac_str.len() > decimals as usize && frac_str[decimals as usize..].bytes().any(|b| b != b'0')
    {
        return Err(format!("decimal '{s}' exceeds {decimals} fractional digits"));
    }
    let mut frac_val: u64 = 0;
    let d_usize = decimals as usize;
    for i in 0..d_usize {
        let digit = if i < frac_str.len() {
            let b = frac_str.as_bytes()[i];
            if !b.is_ascii_digit() {
                return Err(format!("invalid digit in '{s}'"));
            }
            (b - b'0') as u64
        } else {
            0
        };
        frac_val = frac_val * 10 + digit;
    }
    whole
        .checked_mul(scale)
        .and_then(|v| v.checked_add(frac_val))
        .ok_or_else(|| format!("decimal '{s}' overflows u64"))
}

fn resolve_rpc_url(args: &[String]) -> Result<Option<String>, String> {
    if let Some(u) = flag_val(args, "rpc-url") {
        return Ok(Some(u));
    }
    if has_flag(args, "helius") {
        if let Ok(k) = std::env::var("HELIUS_API_KEY") {
            let trimmed = k.trim();
            if !trimmed.is_empty() {
                return Ok(Some(format!(
                    "https://mainnet.helius-rpc.com/?api-key={trimmed}"
                )));
            }
        }
        let home = std::env::var("HOME").map_err(|_| "HOME not set for --helius")?;
        let env_path = PathBuf::from(home).join(".config/solana/helius.env");
        let raw = std::fs::read_to_string(&env_path)
            .map_err(|e| format!("failed reading {:?}: {e}", env_path))?;
        for line in raw.lines() {
            if let Some(val) = line.trim().strip_prefix("HELIUS_API_KEY=") {
                let key = val.trim().trim_matches('"').trim_matches('\'');
                if !key.is_empty() {
                    return Ok(Some(format!(
                        "https://mainnet.helius-rpc.com/?api-key={key}"
                    )));
                }
            }
        }
        return Err("HELIUS_API_KEY not found in ~/.config/solana/helius.env".to_string());
    }
    Ok(None)
}

fn load_opt_kp(args: &[String], flag: &str) -> Result<Option<SolanaKeypair>, String> {
    flag_val(args, flag)
        .map(|p| SolanaKeypair::from_json_file(&PathBuf::from(p)))
        .transpose()
}

fn resolve_owner_and_kp(args: &[String]) -> Result<(Pubkey, Option<SolanaKeypair>), String> {
    let kp = load_opt_kp(args, "owner-keypair")?;
    let owner = match flag_val(args, "owner") {
        Some(s) => parse_pubkey(&s)?,
        None => kp
            .as_ref()
            .map(|k| k.pubkey)
            .ok_or("--owner or --owner-keypair required")?,
    };
    Ok((owner, kp))
}

fn resolve_blockhash(
    args: &[String],
    rpc_url: Option<&str>,
    offline: bool,
) -> Result<[u8; 32], String> {
    if let Some(bh) = flag_val(args, "blockhash") {
        return decode_exact::<32>(&bh).map_err(|e| format!("invalid --blockhash '{bh}': {e:?}"));
    }
    if !offline {
        if let Some(url) = rpc_url {
            return fetch_latest_blockhash(url);
        }
    }
    Ok([0u8; 32])
}

#[allow(clippy::too_many_arguments)]
fn emit_transaction_output(
    label: &str,
    ixs: &[&BuiltIx],
    fee_payer: Pubkey,
    recent_blockhash: [u8; 32],
    signers: &[&SolanaKeypair],
    rpc_url: Option<&str>,
    offline: bool,
    dry_run: bool,
) -> Result<(), String> {
    let (_, msg_keys, num_sigs) = compile_legacy_message(fee_payer, recent_blockhash, ixs);
    let wire = build_wire_transaction(fee_payer, recent_blockhash, ixs, signers);
    let wire_b64 = encode_base64(&wire);

    println!("=== {label} ({} ix) ===", ixs.len());
    println!("fee_payer: {fee_payer}");
    println!("recent_blockhash: {}", Pubkey(recent_blockhash));
    for (ix_idx, ix) in ixs.iter().enumerate() {
        println!(
            "ix[{ix_idx}] program_id: {} (accounts={}, data_hex={}, data_base64={})",
            ix.program_id,
            ix.accounts.len(),
            encode_hex(&ix.data),
            encode_base64(&ix.data)
        );
        for (idx, m) in ix.accounts.iter().enumerate() {
            println!(
                "  [{idx:02}] {} (signer={}, writable={})",
                m.pubkey, m.is_signer, m.is_writable
            );
        }
    }
    println!("wire_tx_base64: {wire_b64}");
    let payload = json_rpc_send_tx_payload(&wire_b64);
    println!("json_rpc_payload: {payload}");

    if !dry_run && !offline {
        if let Some(url) = rpc_url {
            if signers.is_empty() {
                println!("note: --rpc-url skipped because no signing keypair was provided");
                return Ok(());
            }
            for req_key in &msg_keys[..usize::from(num_sigs)] {
                if !signers.iter().any(|s| &s.pubkey == req_key) {
                    return Err(format!(
                        "missing signing keypair for required signer {req_key} before submitting to {url}"
                    ));
                }
            }
            let sig = send_and_confirm_wire_tx(url, &wire)?;
            println!("tx_signature: {sig}");
        }
    }
    Ok(())
}

pub fn print_usage() {
    eprintln!(
        "odin-cli — Open Multi-Tenant Solana Cyclical Vault CLI\n\
         Global flags: [--program-id <base58>] [--whirlpool <base58>] [--rpc-url <url>] [--blockhash <base58>] [--offline] [--dry-run]\n\
         Subcommands:\n  \
         keygen-info <keypair.json>\n  \
         derive-vault --owner <base58>\n  \
         derive-protocol\n  \
         derive-oracle --authority <base58>\n  \
         init-protocol --charity <base58> --founder <base58> [--admin <base58> | --admin-keypair <path>] [--fee-bps 1000]\n  \
         publish-oracle [--authority <base58> | --authority-keypair <path>] --regime 80-20|50-50|20-80 --confidence-bps <u16> [--headline <str>] [--shelf-hours 8]\n  \
         init [--owner <base58> | --owner-keypair <path>] --signal <base58> [--oracle <base58>] [--cap-usd 250] [--half-width-bps 800] [--arm-bps 250] [--shelf-hours 8] [--create-atas]\n  \
         deposit [--owner <base58> | --owner-keypair <path>] [--wsol <sol>] [--usdc <usdc>] [--wrap-sol] [--create-atas]\n  \
         call-bottom --owner <base58> --mode 80-20|50-50|20-80 [--signal-keypair <path>] [--funder-keypair <path>] [--spot-price <f64>]\n  \
         crank --owner <base58> [--signal-keypair <path>] [--funder-keypair <path>] [--vol-bps <u32>] [--mode 80-20|50-50|20-80]\n  \
         rotate-signal [--owner <base58> | --owner-keypair <path>] [--signal-keypair <path>] --new-signal <base58>\n  \
         reset-halt [--owner <base58> | --owner-keypair <path>] [--signal-keypair <path>]\n  \
         withdraw [--owner <base58> | --owner-keypair <path>] [--wsol <sol>] [--usdc <usdc>] [--close-lp]\n  \
         stake-jito [--owner <base58> | --owner-keypair <path>] [--signal-keypair <path>] [--wsol <sol>]\n  \
         unstake-jito [--owner <base58> | --owner-keypair <path>] [--signal-keypair <path>] [--jitosol <amount>] [--charity <base58>] [--founder <base58>]\n  \
         set-protocol-split [--admin <base58> | --admin-keypair <path>] [--split 50-50|80-20 | --charity-share-bps <u16>]\n  \
         disburse-gambia [--owner <base58> | --owner-keypair <path>] [--signal-keypair <path>] [--charity <base58>]\n  \
         derive-dao\n  \
         init-dao [--admin <base58> | --admin-keypair <path>]\n  \
         propose-benefactor [--proposer <base58> | --proposer-keypair <path>] --name <LOCATION> --treasury <base58>\n  \
         vote-benefactor [--owner <base58> | --owner-keypair <path>] --candidate <u8>\n  \
         finalize-dao-epoch [--admin <base58> | --admin-keypair <path>]\n  \
         launch-dao-token [--owner <base58> | --owner-keypair <path>] [--mint-keypair <path>] [--decimals 6]\n  \
         auto-reprice [--authority <base58> | --authority-keypair <path>] --owners <pk1,pk2,...> [--feed-jsonl <path> | --headline <str>] [--regime 80-20|50-50|20-80] [--confidence-bps <u16>] [--auto-stake-jito]\n  \
         status --owner <base58> --rpc-url <url>\n  \
         simulate-cycle"
    );
}

fn cmd_init_vault_config(rest: &[String]) -> Result<VaultConfig, String> {
    let mut cfg = VaultConfig::default();
    if let Some(v) = flag_val(rest, "cap-usd") {
        let usd_e6 = parse_scaled_u64(&v, 6)?;
        cfg.cap_usd_e6 = usd_e6.min(HARD_CAP_USD_E6);
    }
    if let Some(v) = flag_val(rest, "half-width-bps") {
        cfg.half_width_bps = v.parse().map_err(|_| "invalid --half-width-bps")?;
    }
    if let Some(v) = flag_val(rest, "arm-bps") {
        cfg.top_arm_gain_bps = v.parse().map_err(|_| "invalid --arm-bps")?;
    }
    if let Some(v) = flag_val(rest, "shelf-hours") {
        let h: u32 = v.parse().map_err(|_| "invalid --shelf-hours")?;
        cfg.top_shelf_duration_secs = h * 3_600;
    }
    if let Some(v) = flag_val(rest, "trail-bps") {
        cfg.top_trail_bps = v.parse().map_err(|_| "invalid --trail-bps")?;
    }
    if let Some(v) = flag_val(rest, "min-trail-bps") {
        cfg.top_min_trail_bps = v.parse().map_err(|_| "invalid --min-trail-bps")?;
    }
    if let Some(v) = flag_val(rest, "down") {
        cfg.down_policy = match v.as_str() {
            "off" => DownPolicy::Off,
            "skew" => DownPolicy::Skew,
            "aside" => DownPolicy::Aside,
            _ => return Err("invalid --down (off|skew|aside)".to_string()),
        };
    }
    if has_flag(rest, "auto-vol-gate") {
        cfg.auto_vol_gate = true;
    }
    if let Some(o) = flag_val(rest, "oracle") {
        cfg.subscribed_oracle = parse_pubkey(&o)?;
    }
    Ok(cfg)
}

fn fetch_token_balance(rpc_url: &str, key: &Pubkey) -> Result<u64, String> {
    match fetch_account(rpc_url, key)? {
        Some(acc) => {
            if acc.data.len() < 165 {
                return Ok(0);
            }
            SplTokenAccount::decode(&acc.data)
                .map(|t| t.amount)
                .map_err(|e| format!("failed decoding SPL token account {key}: {e:?}"))
        }
        None => Ok(0),
    }
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    if args.is_empty() || has_flag(args, "help") || args[0] == "-h" {
        print_usage();
        return Ok(());
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    let program_id = parse_program_id(rest)?;
    let whirlpool = parse_whirlpool(rest)?;
    let dry_run = has_flag(rest, "dry-run");
    let offline = has_flag(rest, "offline");
    let rpc_url = resolve_rpc_url(rest)?;
    let live_rpc = if offline { None } else { rpc_url.as_deref() };

    match cmd {
        "keygen-info" => {
            let path = rest
                .first()
                .ok_or_else(|| "usage: keygen-info <keypair.json>".to_string())?;
            let kp = SolanaKeypair::from_json_file(&PathBuf::from(path))?;
            let seed_hash = sha256(&kp.seed);
            println!("pubkey: {}", kp.pubkey);
            println!("seed_sha256: {}", encode_hex(&seed_hash));
            Ok(())
        }
        "derive-vault" => {
            let owner = parse_pubkey(
                &flag_val(rest, "owner").ok_or_else(|| "--owner <base58> required".to_string())?,
            )?;
            let (vpda, bump) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;
            let (vault_wsol, _) =
                associated_token_address(&vpda, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (vault_usdc, _) =
                associated_token_address(&vpda, &USDC_MINT).map_err(|e| format!("{e:?}"))?;
            let (vault_jitosol, _) =
                associated_token_address(&vpda, &JITOSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (oracle_wp, _) =
                whirlpool_oracle_address(&WHIRLPOOL_PROGRAM_ID, &whirlpool)
                    .map_err(|e| format!("{e:?}"))?;
            println!("program_id: {program_id}");
            println!("owner: {owner}");
            println!("vault_pda: {vpda} (bump={bump})");
            println!("vault_wsol_ata: {vault_wsol}");
            println!("vault_usdc_ata: {vault_usdc}");
            println!("vault_jitosol_ata: {vault_jitosol}");
            println!("jito_stake_pool: {JITO_STAKE_POOL}");
            println!("jitosol_mint: {JITOSOL_MINT}");
            println!("whirlpool: {whirlpool}");
            println!("whirlpool_oracle: {oracle_wp}");
            Ok(())
        }
        "derive-protocol" => {
            let (proto_pda, bump) =
                protocol_config_pda(&program_id).map_err(|e| format!("{e:?}"))?;
            println!("program_id: {program_id}");
            println!("protocol_config_pda: {proto_pda} (bump={bump})");
            Ok(())
        }
        "derive-oracle" => {
            let auth = parse_pubkey(
                &flag_val(rest, "authority")
                    .ok_or_else(|| "--authority <base58> required".to_string())?,
            )?;
            let (opda, bump) =
                oracle_signal_pda(&program_id, &auth).map_err(|e| format!("{e:?}"))?;
            println!("program_id: {program_id}");
            println!("oracle_authority: {auth}");
            println!("oracle_signal_pda: {opda} (bump={bump})");
            Ok(())
        }
        "init-protocol" => {
            let kp = load_opt_kp(rest, "admin-keypair")?;
            let admin = match flag_val(rest, "admin") {
                Some(s) => parse_pubkey(&s)?,
                None => kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--admin or --admin-keypair required")?,
            };
            let charity =
                parse_pubkey(&flag_val(rest, "charity").ok_or("--charity <base58> required")?)?;
            let founder =
                parse_pubkey(&flag_val(rest, "founder").ok_or("--founder <base58> required")?)?;
            let fee_bps: u16 = flag_val(rest, "fee-bps")
                .map(|v| v.parse())
                .transpose()
                .map_err(|_| "invalid --fee-bps")?
                .unwrap_or(DEFAULT_PROTOCOL_FEE_BPS);
            let ix = ix_initialize_protocol(program_id, admin, charity, founder, fee_bps)
                .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "InitializeProtocol (50% Charity / 50% Founder)",
                &[&ix],
                admin,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "publish-oracle" => {
            let kp = load_opt_kp(rest, "authority-keypair")?;
            let auth = match flag_val(rest, "authority") {
                Some(s) => parse_pubkey(&s)?,
                None => kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--authority or --authority-keypair required")?,
            };
            let regime = parse_mode(
                &flag_val(rest, "regime").ok_or("--regime 80-20|50-50|20-80 required")?,
            )?;
            let confidence_bps: u16 = flag_val(rest, "confidence-bps")
                .ok_or("--confidence-bps required")?
                .parse()
                .map_err(|_| "invalid --confidence-bps")?;
            let headline = flag_val(rest, "headline").unwrap_or_else(|| "odin-headline".to_string());
            let shelf_hours: u8 = flag_val(rest, "shelf-hours")
                .map(|v| v.parse())
                .transpose()
                .map_err(|_| "invalid --shelf-hours")?
                .unwrap_or(8);
            let ix = ix_publish_oracle_signal(
                program_id,
                auth,
                regime,
                confidence_bps,
                sha256(headline.as_bytes()),
                shelf_hours,
            )
            .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "PublishOracleSignal (Odin Headline Inference)",
                &[&ix],
                auth,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "init" => {
            let (owner, kp) = resolve_owner_and_kp(rest)?;
            let signal =
                parse_pubkey(&flag_val(rest, "signal").ok_or("--signal <base58> required")?)?;
            let (vpda, _) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;
            let (vault_wsol, _) =
                associated_token_address(&vpda, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (vault_usdc, _) =
                associated_token_address(&vpda, &USDC_MINT).map_err(|e| format!("{e:?}"))?;
            let cfg = cmd_init_vault_config(rest)?;

            let mut ixs = collect_missing_ata_ixs(
                live_rpc,
                offline,
                owner,
                &[(vpda, WSOL_MINT), (vpda, USDC_MINT)],
                has_flag(rest, "create-atas"),
            )?;
            let main_ix = ix_initialize_vault(
                program_id,
                owner,
                signal,
                whirlpool,
                vault_wsol,
                vault_usdc,
                cfg,
            )
            .map_err(|e| format!("{e:?}"))?;
            ixs.push(main_ix);
            let ix_refs: Vec<&BuiltIx> = ixs.iter().collect();
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "InitializeVault",
                &ix_refs,
                owner,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "deposit" => {
            let (owner, kp) = resolve_owner_and_kp(rest)?;
            let wsol_lamports = flag_val(rest, "wsol")
                .map(|v| parse_scaled_u64(&v, 9))
                .transpose()?
                .unwrap_or(0);
            let usdc_micros = flag_val(rest, "usdc")
                .map(|v| parse_scaled_u64(&v, 6))
                .transpose()?
                .unwrap_or(0);
            let wrap_sol = has_flag(rest, "wrap-sol");

            let (vpda, _) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;
            let (vault_wsol, _) =
                associated_token_address(&vpda, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (vault_usdc, _) =
                associated_token_address(&vpda, &USDC_MINT).map_err(|e| format!("{e:?}"))?;
            let (owner_wsol, _) =
                associated_token_address(&owner, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (owner_usdc, _) =
                associated_token_address(&owner, &USDC_MINT).map_err(|e| format!("{e:?}"))?;

            let mut ixs = collect_missing_ata_ixs(
                live_rpc,
                offline,
                owner,
                &[(vpda, WSOL_MINT), (vpda, USDC_MINT)],
                has_flag(rest, "create-atas"),
            )?;

            if wrap_sol && wsol_lamports > 0 {
                let mut owner_ata = collect_missing_ata_ixs(
                    live_rpc,
                    offline,
                    owner,
                    &[(owner, WSOL_MINT)],
                    true,
                )?;
                ixs.append(&mut owner_ata);
                ixs.push(build_system_transfer_ix(owner, owner_wsol, wsol_lamports));
                ixs.push(build_spl_sync_native_ix(owner_wsol));
            }

            let dep_ix = ix_deposit(
                program_id,
                owner,
                owner_wsol,
                owner_usdc,
                vault_wsol,
                vault_usdc,
                whirlpool,
                wsol_lamports,
                usdc_micros,
            )
            .map_err(|e| format!("{e:?}"))?;
            ixs.push(dep_ix);

            let ix_refs: Vec<&BuiltIx> = ixs.iter().collect();
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "Deposit",
                &ix_refs,
                owner,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "call-bottom" => {
            let owner =
                parse_pubkey(&flag_val(rest, "owner").ok_or("--owner <base58> required")?)?;
            let mode = parse_mode(
                &flag_val(rest, "mode").ok_or("--mode 80-20|50-50|20-80 required")?,
            )?;
            let auth_kp = load_opt_kp(rest, "signal-keypair")?
                .or(load_opt_kp(rest, "authority-keypair")?);
            let funder_kp = load_opt_kp(rest, "funder-keypair")?
                .or(load_opt_kp(rest, "payer-keypair")?);
            let authority = match flag_val(rest, "authority") {
                Some(s) => parse_pubkey(&s)?,
                None => auth_kp.as_ref().map(|k| k.pubkey).unwrap_or(owner),
            };
            let funder = match flag_val(rest, "funder") {
                Some(s) => parse_pubkey(&s)?,
                None => funder_kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .unwrap_or(authority),
            };
            let charity_arg = flag_val(rest, "charity").map(|s| parse_pubkey(&s)).transpose()?;
            let founder_arg = flag_val(rest, "founder").map(|s| parse_pubkey(&s)).transpose()?;
            let oracle_arg = flag_val(rest, "oracle").map(|s| parse_pubkey(&s)).transpose()?;

            if let Some(px_str) = flag_val(rest, "spot-price") {
                let px: f64 = px_str.parse().map_err(|_| "invalid --spot-price")?;
                let sp = price_e6_to_sqrt_price((px * 1e6) as u64);
                let target_r = match mode {
                    AllocationMode::Buy80_20 => 8_000,
                    AllocationMode::Hodl50_50 | AllocationMode::Sell20_80 | AllocationMode::Flat => {
                        5_000
                    }
                };
                let (tl, tu) = solve_tick_range_for_ratio(sp, 4, 800, target_r)
                    .map_err(|e| format!("{e:?}"))?;
                let (ra, rb) = position_ratio_bps(sp, tl, tu).map_err(|e| format!("{e:?}"))?;
                println!(
                    "analytical_range_preview @ ${px:.2} (tick={}): [{tl}, {tu}] ratio={ra}/{rb} bps",
                    sqrt_price_to_tick_index(sp).unwrap_or(0)
                );
            }

            let (vpda, _) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;
            let (vault_wsol, _) =
                associated_token_address(&vpda, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (vault_usdc, _) =
                associated_token_address(&vpda, &USDC_MINT).map_err(|e| format!("{e:?}"))?;
            let new_pos_mint_kp = generate_random_keypair()?;

            let ctx = if let Some(url) = live_rpc {
                let live = resolve_live_context(
                    url,
                    &program_id,
                    &owner,
                    &whirlpool,
                    oracle_arg,
                    charity_arg,
                    founder_arg,
                )?;
                let hw = live
                    .vault_state
                    .as_ref()
                    .map(|v| v.config.half_width_bps)
                    .unwrap_or(800);
                let (new_ta_l, new_ta_u) =
                    resolve_new_tick_arrays(&whirlpool, &live.wp, hw, mode)?;
                LiquidityPositionContext {
                    whirlpool,
                    pool_vault_a: live.wp.token_vault_a,
                    pool_vault_b: live.wp.token_vault_b,
                    charity_treasury: live.charity_treasury,
                    founder_treasury: live.founder_treasury,
                    tick_array_0: live.tick_array_0,
                    tick_array_1: live.tick_array_1,
                    tick_array_2: live.tick_array_2,
                    old_position_mint: live.old_position_mint,
                    old_tick_array_lower: live.old_tick_array_lower,
                    old_tick_array_upper: live.old_tick_array_upper,
                    new_position_mint: Some(new_pos_mint_kp.pubkey),
                    new_tick_array_lower: Some(new_ta_l),
                    new_tick_array_upper: Some(new_ta_u),
                    odin_oracle_signal: live.subscribed_oracle,
                }
            } else {
                LiquidityPositionContext {
                    whirlpool,
                    pool_vault_a: whirlpool,
                    pool_vault_b: whirlpool,
                    charity_treasury: charity_arg.unwrap_or(owner),
                    founder_treasury: founder_arg.unwrap_or(owner),
                    tick_array_0: whirlpool,
                    tick_array_1: whirlpool,
                    tick_array_2: whirlpool,
                    old_position_mint: None,
                    old_tick_array_lower: None,
                    old_tick_array_upper: None,
                    new_position_mint: Some(new_pos_mint_kp.pubkey),
                    new_tick_array_lower: None,
                    new_tick_array_upper: None,
                    odin_oracle_signal: oracle_arg,
                }
            };

            let ix = ix_call_bottom(
                program_id,
                owner,
                authority,
                funder,
                vault_wsol,
                vault_usdc,
                mode,
                &ctx,
            )
            .map_err(|e| format!("{e:?}"))?;

            let mut signers: Vec<&SolanaKeypair> = Vec::new();
            if let Some(ref fk) = funder_kp {
                signers.push(fk);
            }
            if let Some(ref ak) = auth_kp {
                if !signers.iter().any(|s| s.pubkey == ak.pubkey) {
                    signers.push(ak);
                }
            }
            signers.push(&new_pos_mint_kp);

            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "CallBottom",
                &[&ix],
                funder,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "crank" => {
            let owner =
                parse_pubkey(&flag_val(rest, "owner").ok_or("--owner <base58> required")?)?;
            let signal_kp = load_opt_kp(rest, "signal-keypair")?
                .or(load_opt_kp(rest, "authority-keypair")?);
            let funder_kp = load_opt_kp(rest, "funder-keypair")?
                .or(load_opt_kp(rest, "payer-keypair")?);
            let vol_bps: Option<u32> = flag_val(rest, "vol-bps")
                .map(|v| v.parse())
                .transpose()
                .map_err(|_| "invalid --vol-bps")?;
            let mode_override = flag_val(rest, "mode").map(|s| parse_mode(&s)).transpose()?;
            let oracle_arg = flag_val(rest, "oracle").map(|s| parse_pubkey(&s)).transpose()?;
            let charity_arg = flag_val(rest, "charity").map(|s| parse_pubkey(&s)).transpose()?;
            let founder_arg = flag_val(rest, "founder").map(|s| parse_pubkey(&s)).transpose()?;

            let funder = match flag_val(rest, "funder") {
                Some(s) => parse_pubkey(&s)?,
                None => funder_kp
                    .as_ref()
                    .or(signal_kp.as_ref())
                    .map(|k| k.pubkey)
                    .unwrap_or(owner),
            };
            let authority_is_signer = vol_bps.is_some() || signal_kp.is_some();
            let authority = match flag_val(rest, "authority") {
                Some(s) => parse_pubkey(&s)?,
                None => signal_kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .unwrap_or(funder),
            };

            let (vpda, _) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;
            let (vault_wsol, _) =
                associated_token_address(&vpda, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (vault_usdc, _) =
                associated_token_address(&vpda, &USDC_MINT).map_err(|e| format!("{e:?}"))?;
            let new_pos_mint_kp = generate_random_keypair()?;

            let ctx = if let Some(url) = live_rpc {
                let live = resolve_live_context(
                    url,
                    &program_id,
                    &owner,
                    &whirlpool,
                    oracle_arg,
                    charity_arg,
                    founder_arg,
                )?;
                let target_mode = mode_override.unwrap_or_else(|| {
                    live.vault_state
                        .as_ref()
                        .map(|v| {
                            predict_crank_target_mode(
                                v,
                                &live.wp,
                                live.oracle_signal.as_ref(),
                                live.unix_timestamp,
                            )
                        })
                        .unwrap_or(AllocationMode::Hodl50_50)
                });
                let hw = live
                    .vault_state
                    .as_ref()
                    .map(|v| v.config.half_width_bps)
                    .unwrap_or(800);
                let (new_ta_l, new_ta_u) =
                    resolve_new_tick_arrays(&whirlpool, &live.wp, hw, target_mode)?;
                LiquidityPositionContext {
                    whirlpool,
                    pool_vault_a: live.wp.token_vault_a,
                    pool_vault_b: live.wp.token_vault_b,
                    charity_treasury: live.charity_treasury,
                    founder_treasury: live.founder_treasury,
                    tick_array_0: live.tick_array_0,
                    tick_array_1: live.tick_array_1,
                    tick_array_2: live.tick_array_2,
                    old_position_mint: live.old_position_mint,
                    old_tick_array_lower: live.old_tick_array_lower,
                    old_tick_array_upper: live.old_tick_array_upper,
                    new_position_mint: Some(new_pos_mint_kp.pubkey),
                    new_tick_array_lower: Some(new_ta_l),
                    new_tick_array_upper: Some(new_ta_u),
                    odin_oracle_signal: live.subscribed_oracle,
                }
            } else {
                LiquidityPositionContext {
                    whirlpool,
                    pool_vault_a: whirlpool,
                    pool_vault_b: whirlpool,
                    charity_treasury: charity_arg.unwrap_or(owner),
                    founder_treasury: founder_arg.unwrap_or(owner),
                    tick_array_0: whirlpool,
                    tick_array_1: whirlpool,
                    tick_array_2: whirlpool,
                    old_position_mint: None,
                    old_tick_array_lower: None,
                    old_tick_array_upper: None,
                    new_position_mint: Some(new_pos_mint_kp.pubkey),
                    new_tick_array_lower: None,
                    new_tick_array_upper: None,
                    odin_oracle_signal: oracle_arg,
                }
            };

            let ix = ix_crank(
                program_id,
                owner,
                authority,
                authority_is_signer,
                funder,
                true,
                vault_wsol,
                vault_usdc,
                vol_bps,
                &ctx,
            )
            .map_err(|e| format!("{e:?}"))?;

            let mut signers: Vec<&SolanaKeypair> = Vec::new();
            if let Some(ref fk) = funder_kp {
                signers.push(fk);
            }
            if let Some(ref sk) = signal_kp {
                if !signers.iter().any(|s| s.pubkey == sk.pubkey) {
                    signers.push(sk);
                }
            }
            signers.push(&new_pos_mint_kp);

            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "Crank",
                &[&ix],
                funder,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "rotate-signal" => {
            let owner_kp = load_opt_kp(rest, "owner-keypair")?;
            let signal_kp = load_opt_kp(rest, "signal-keypair")?;
            let signer_kp = owner_kp.as_ref().or(signal_kp.as_ref());
            let owner = match flag_val(rest, "owner") {
                Some(s) => parse_pubkey(&s)?,
                None => owner_kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--owner or --owner-keypair required")?,
            };
            let new_signal = parse_pubkey(
                &flag_val(rest, "new-signal").ok_or("--new-signal <base58> required")?,
            )?;
            let signer = signer_kp.map(|k| k.pubkey).unwrap_or(owner);
            let ix = ix_rotate_signal_authority(program_id, owner, signer, new_signal)
                .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = signer_kp.into_iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "RotateSignalAuthority",
                &[&ix],
                signer,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "reset-halt" => {
            let owner_kp = load_opt_kp(rest, "owner-keypair")?;
            let signal_kp = load_opt_kp(rest, "signal-keypair")?;
            let signer_kp = owner_kp.as_ref().or(signal_kp.as_ref());
            let owner = match flag_val(rest, "owner") {
                Some(s) => parse_pubkey(&s)?,
                None => owner_kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--owner or --owner-keypair required")?,
            };
            let signer = signer_kp.map(|k| k.pubkey).unwrap_or(owner);
            let (vpda, _) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;
            let (vault_wsol, _) =
                associated_token_address(&vpda, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (vault_usdc, _) =
                associated_token_address(&vpda, &USDC_MINT).map_err(|e| format!("{e:?}"))?;
            let ix = ix_reset_halt(
                program_id,
                owner,
                signer,
                whirlpool,
                vault_wsol,
                vault_usdc,
            )
            .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = signer_kp.into_iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "ResetHalt",
                &[&ix],
                signer,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "withdraw" => {
            let (owner, kp) = resolve_owner_and_kp(rest)?;
            let wsol_lamports = flag_val(rest, "wsol")
                .map(|v| parse_scaled_u64(&v, 9))
                .transpose()?
                .unwrap_or(u64::MAX);
            let usdc_micros = flag_val(rest, "usdc")
                .map(|v| parse_scaled_u64(&v, 6))
                .transpose()?
                .unwrap_or(u64::MAX);
            let close_lp = has_flag(rest, "close-lp");
            let charity_arg = flag_val(rest, "charity").map(|s| parse_pubkey(&s)).transpose()?;
            let founder_arg = flag_val(rest, "founder").map(|s| parse_pubkey(&s)).transpose()?;

            let (vpda, _) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;
            let (vault_wsol, _) =
                associated_token_address(&vpda, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (vault_usdc, _) =
                associated_token_address(&vpda, &USDC_MINT).map_err(|e| format!("{e:?}"))?;
            let (owner_wsol, _) =
                associated_token_address(&owner, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
            let (owner_usdc, _) =
                associated_token_address(&owner, &USDC_MINT).map_err(|e| format!("{e:?}"))?;

            let mut ixs = collect_missing_ata_ixs(
                live_rpc,
                offline,
                owner,
                &[(owner, WSOL_MINT), (owner, USDC_MINT)],
                false,
            )?;

            let close_lp_ctx = if close_lp {
                if let Some(url) = live_rpc {
                    let live = resolve_live_context(
                        url,
                        &program_id,
                        &owner,
                        &whirlpool,
                        None,
                        charity_arg,
                        founder_arg,
                    )?;
                    live.old_position_mint.map(|old_mint| {
                        (
                            live.charity_treasury,
                            live.founder_treasury,
                            live.wp.token_vault_a,
                            live.wp.token_vault_b,
                            old_mint,
                            live.old_tick_array_lower.unwrap_or(live.tick_array_0),
                            live.old_tick_array_upper.unwrap_or(live.tick_array_2),
                        )
                    })
                } else {
                    None
                }
            } else {
                None
            };

            let w_ix = ix_withdraw(
                program_id,
                owner,
                owner,
                vault_wsol,
                vault_usdc,
                owner_wsol,
                owner_usdc,
                whirlpool,
                wsol_lamports,
                usdc_micros,
                close_lp,
                close_lp_ctx,
            )
            .map_err(|e| format!("{e:?}"))?;
            ixs.push(w_ix);
            let ix_refs: Vec<&BuiltIx> = ixs.iter().collect();
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "Withdraw",
                &ix_refs,
                owner,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "stake-jito" => {
            let owner_kp = load_opt_kp(rest, "owner-keypair")?;
            let signal_kp = load_opt_kp(rest, "signal-keypair")?;
            let signer_kp = owner_kp.as_ref().or(signal_kp.as_ref());
            let owner = match flag_val(rest, "owner") {
                Some(s) => parse_pubkey(&s)?,
                None => owner_kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--owner or --owner-keypair required")?,
            };
            let authority = signer_kp.map(|k| k.pubkey).unwrap_or(owner);
            let wsol_lamports = flag_val(rest, "wsol")
                .map(|v| parse_scaled_u64(&v, 9))
                .transpose()?
                .unwrap_or(u64::MAX);
            let (vpda, _) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;
            let mut ixs = collect_missing_ata_ixs(
                live_rpc,
                offline,
                authority,
                &[(vpda, JITOSOL_MINT)],
                has_flag(rest, "create-atas"),
            )?;
            let ix = ix_stake_jito(program_id, owner, authority, wsol_lamports)
                .map_err(|e| format!("{e:?}"))?;
            ixs.push(ix);
            let ix_refs: Vec<&BuiltIx> = ixs.iter().collect();
            let signers: Vec<&SolanaKeypair> = signer_kp.into_iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "StakeJito (Program-Custodied wSOL -> Jito Validator Pool JitoSOL)",
                &ix_refs,
                authority,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "unstake-jito" => {
            let owner_kp = load_opt_kp(rest, "owner-keypair")?;
            let signal_kp = load_opt_kp(rest, "signal-keypair")?;
            let signer_kp = owner_kp.as_ref().or(signal_kp.as_ref());
            let owner = match flag_val(rest, "owner") {
                Some(s) => parse_pubkey(&s)?,
                None => owner_kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--owner or --owner-keypair required")?,
            };
            let authority = signer_kp.map(|k| k.pubkey).unwrap_or(owner);
            let jitosol_amount = flag_val(rest, "jitosol")
                .map(|v| parse_scaled_u64(&v, 9))
                .transpose()?
                .unwrap_or(u64::MAX);
            let charity = flag_val(rest, "charity")
                .map(|s| parse_pubkey(&s))
                .transpose()?
                .unwrap_or(owner);
            let founder = flag_val(rest, "founder")
                .map(|s| parse_pubkey(&s))
                .transpose()?
                .unwrap_or(owner);
            let ix = ix_unstake_jito(
                program_id,
                owner,
                authority,
                whirlpool,
                charity,
                founder,
                jitosol_amount,
            )
            .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = signer_kp.into_iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "UnstakeJito (JitoSOL -> Program-Custodied wSOL + Yield Fee Split)",
                &[&ix],
                authority,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "set-protocol-split" => {
            let kp = load_opt_kp(rest, "admin-keypair")?;
            let admin = match flag_val(rest, "admin") {
                Some(s) => parse_pubkey(&s)?,
                None => kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--admin or --admin-keypair required")?,
            };
            let charity_share_bps: u16 = if let Some(s) = flag_val(rest, "split") {
                match s.as_str() {
                    "50-50" | "poc" | "fun" => FUN_MONEY_CHARITY_SHARE_BPS,
                    "80-20" | "launch" | "real" => REAL_LAUNCH_CHARITY_SHARE_BPS,
                    _ => return Err(format!("invalid --split '{s}', expected 50-50 | 80-20")),
                }
            } else if let Some(v) = flag_val(rest, "charity-share-bps") {
                v.parse().map_err(|_| "invalid --charity-share-bps")?
            } else {
                return Err("--split 50-50|80-20 or --charity-share-bps <u16> required".to_string());
            };
            let ix = ix_set_protocol_split(program_id, admin, charity_share_bps)
                .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "SetProtocolSplit",
                &[&ix],
                admin,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "disburse-gambia" => {
            let owner_kp = load_opt_kp(rest, "owner-keypair")?;
            let signal_kp = load_opt_kp(rest, "signal-keypair")?;
            let signer_kp = owner_kp.as_ref().or(signal_kp.as_ref());
            let owner = match flag_val(rest, "owner") {
                Some(s) => parse_pubkey(&s)?,
                None => owner_kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--owner or --owner-keypair required")?,
            };
            let authority = signer_kp.map(|k| k.pubkey).unwrap_or(owner);
            let charity = flag_val(rest, "charity")
                .map(|s| parse_pubkey(&s))
                .transpose()?
                .unwrap_or(owner);
            let ix = ix_disburse_gambia_carveout(program_id, owner, authority, charity)
                .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = signer_kp.into_iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "DisburseGambiaCarveout ($25.00 POC Goal Disbursement to The Gambia)",
                &[&ix],
                authority,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "derive-dao" => {
            let (dao_pda, bump) =
                charity_dao_pda(&program_id).map_err(|e| format!("{e:?}"))?;
            println!("program_id: {program_id}");
            println!("charity_dao_pda: {dao_pda} (bump={bump})");
            println!("genesis_active_benefactor: WFP_GAMBIA_MEALS (UN WFP The Gambia Home-Grown School Feeding)");
            println!("genesis_proposed_charities: WFP_GAMBIA_MEALS, UP_GAMBIA_FOOD (United Purpose / Self Help Africa), GRCS_NUTRITION (Gambia Red Cross Society)");
            Ok(())
        }
        "init-dao" => {
            let kp = load_opt_kp(rest, "admin-keypair")?;
            let admin = match flag_val(rest, "admin") {
                Some(s) => parse_pubkey(&s)?,
                None => kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--admin or --admin-keypair required")?,
            };
            let ix = ix_initialize_charity_dao(program_id, admin)
                .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "InitializeCharityDao (Genesis Gambia Direct-Nutrition Charities: WFP_GAMBIA_MEALS, UP_GAMBIA_FOOD, GRCS_NUTRITION)",
                &[&ix],
                admin,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "propose-benefactor" => {
            let kp = load_opt_kp(rest, "proposer-keypair")?
                .or(load_opt_kp(rest, "admin-keypair")?);
            let proposer = match flag_val(rest, "proposer").or_else(|| flag_val(rest, "admin")) {
                Some(s) => parse_pubkey(&s)?,
                None => kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--proposer or --proposer-keypair required")?,
            };
            let name = flag_val(rest, "name").ok_or("--name <LOCATION> required")?;
            let treasury =
                parse_pubkey(&flag_val(rest, "treasury").ok_or("--treasury <base58> required")?)?;
            let ix = ix_propose_charity_benefactor(
                program_id,
                proposer,
                encode_benefactor_code(&name),
                treasury,
            )
            .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "ProposeCharityBenefactor",
                &[&ix],
                proposer,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "vote-benefactor" => {
            let (owner, kp) = resolve_owner_and_kp(rest)?;
            let candidate_index: u8 = flag_val(rest, "candidate")
                .ok_or("--candidate <u8> required")?
                .parse()
                .map_err(|_| "invalid --candidate")?;
            let ix = ix_vote_charity_benefactor(program_id, owner, candidate_index)
                .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "VoteCharityBenefactor (TVL + JitoSOL Weighted DAO Vote)",
                &[&ix],
                owner,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "finalize-dao-epoch" => {
            let kp = load_opt_kp(rest, "admin-keypair")?;
            let admin = match flag_val(rest, "admin") {
                Some(s) => parse_pubkey(&s)?,
                None => kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--admin or --admin-keypair required")?,
            };
            let ix = ix_finalize_charity_epoch(program_id, admin)
                .map_err(|e| format!("{e:?}"))?;
            let signers: Vec<&SolanaKeypair> = kp.iter().collect();
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "FinalizeCharityEpoch (Rotate Active Charitable Benefactor Treasury)",
                &[&ix],
                admin,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "launch-dao-token" => {
            let (owner, owner_kp) = resolve_owner_and_kp(rest)?;
            let mint_kp = if let Some(k) = load_opt_kp(rest, "mint-keypair")? {
                k
            } else if let Some(save_path) = flag_val(rest, "save-mint-keypair") {
                let p = PathBuf::from(&save_path);
                if p.exists() {
                    SolanaKeypair::from_json_file(&p)?
                } else {
                    let k = generate_random_keypair()?;
                    let mut raw = [0u8; 64];
                    raw[..32].copy_from_slice(&k.seed);
                    raw[32..].copy_from_slice(&k.pubkey.0);
                    let json_arr = format!(
                        "[{}]\n",
                        raw.iter()
                            .map(|b| b.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    );
                    if let Some(parent) = p.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    std::fs::write(&p, json_arr)
                        .map_err(|e| format!("failed saving mint keypair to {save_path}: {e}"))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                    }
                    k
                }
            } else {
                generate_random_keypair()?
            };
            let decimals: u8 = flag_val(rest, "decimals")
                .map(|v| v.parse())
                .transpose()
                .map_err(|_| "invalid --decimals")?
                .unwrap_or(DAO_TOKEN_DECIMALS);
            if decimals > 9 {
                return Err("--decimals must be <= 9".to_string());
            }
            let (total_raw, founder_raw, dao_reserve_raw) =
                dao_initial_token_allocation_raw(decimals);
            let scale = 10f64.powi(i32::from(decimals));
            let (dao_pda, dao_bump) =
                charity_dao_pda(&program_id).map_err(|e| format!("{e:?}"))?;
            let (founder_ata, _) =
                associated_token_address(&owner, &mint_kp.pubkey).map_err(|e| format!("{e:?}"))?;
            let (dao_reserve_ata, _) =
                associated_token_address(&dao_pda, &mint_kp.pubkey).map_err(|e| format!("{e:?}"))?;

            println!("=== DAO Governance Token Launch (1/{DAO_FIBONACCI_DENOMINATOR} * 10^8 Fibonacci Allocation) ===");
            println!("dao_mint: {}", mint_kp.pubkey);
            println!("decimals: {decimals}");
            println!(
                "initial_supply: {:.6} tokens ({total_raw} raw = 1/{DAO_FIBONACCI_DENOMINATOR} * {})",
                total_raw as f64 / scale,
                DAO_INITIAL_SUPPLY_NUMERATOR_TOKENS
            );
            println!(
                "founder_allocation (89.00%): {:.6} tokens ({founder_raw} raw = {} tokens) -> owner {owner} (ATA {founder_ata})",
                founder_raw as f64 / scale,
                DAO_FOUNDER_INITIAL_TOKENS
            );
            println!(
                "dao_reserve_allocation (11.00%): {:.6} tokens ({dao_reserve_raw} raw) -> charity_dao_pda {dao_pda} (bump={dao_bump}, ATA {dao_reserve_ata})",
                dao_reserve_raw as f64 / scale
            );

            let create_mint_ix = build_system_create_account_ix(
                owner,
                mint_kp.pubkey,
                SPL_MINT_RENT_LAMPORTS,
                SPL_MINT_ACCOUNT_LEN,
                SPL_TOKEN_PROGRAM_ID,
            );
            let init_mint_ix = build_spl_initialize_mint2_ix(mint_kp.pubkey, decimals, owner, None);
            let create_founder_ata_ix = build_create_ata_idempotent(owner, owner, mint_kp.pubkey)?;
            let create_dao_ata_ix = build_create_ata_idempotent(owner, dao_pda, mint_kp.pubkey)?;
            let mint_founder_ix =
                build_spl_mint_to_ix(mint_kp.pubkey, founder_ata, owner, founder_raw);
            let mint_dao_ix =
                build_spl_mint_to_ix(mint_kp.pubkey, dao_reserve_ata, owner, dao_reserve_raw);

            let ixs = [
                &create_mint_ix,
                &init_mint_ix,
                &create_founder_ata_ix,
                &create_dao_ata_ix,
                &mint_founder_ix,
                &mint_dao_ix,
            ];
            let mut signers: Vec<&SolanaKeypair> = Vec::new();
            if let Some(ref okp) = owner_kp {
                signers.push(okp);
            }
            signers.push(&mint_kp);
            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            emit_transaction_output(
                "LaunchDaoToken (1/89 * 10^8 Supply: 1,000,000 Founder [89%] + 123,595.505617 DAO Reserve [11%])",
                &ixs,
                owner,
                bh,
                &signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )
        }
        "auto-reprice" => {
            let auth_kp = load_opt_kp(rest, "authority-keypair")?
                .or(load_opt_kp(rest, "signal-keypair")?);
            let funder_kp = load_opt_kp(rest, "funder-keypair")?;
            let auth = match flag_val(rest, "authority") {
                Some(s) => parse_pubkey(&s)?,
                None => auth_kp
                    .as_ref()
                    .map(|k| k.pubkey)
                    .ok_or("--authority or --authority-keypair required")?,
            };
            let funder = funder_kp.as_ref().map(|k| k.pubkey).unwrap_or(auth);
            let owners_raw = flag_val(rest, "owners")
                .or_else(|| flag_val(rest, "owner"))
                .ok_or("--owners <pk1,pk2,...> or --owner <pk> required")?;
            let mut owners: Vec<Pubkey> = Vec::new();
            for part in owners_raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                owners.push(parse_pubkey(part)?);
            }
            if owners.is_empty() {
                return Err("at least one vault owner pubkey is required in --owners".to_string());
            }

            let headline = if let Some(feed_path) = flag_val(rest, "feed-jsonl") {
                let raw = std::fs::read_to_string(&feed_path)
                    .map_err(|e| format!("failed reading --feed-jsonl '{feed_path}': {e}"))?;
                extract_latest_headline_from_jsonl(&raw)
                    .ok_or_else(|| format!("no headline entries found in '{feed_path}'"))?
            } else {
                flag_val(rest, "headline").unwrap_or_else(|| "odin-public-auto-reprice".to_string())
            };

            let (inferred_regime, inferred_conf, headline_hash) =
                infer_oracle_signal_from_headline(&headline);
            let regime = match flag_val(rest, "regime") {
                Some(r) => parse_mode(&r)?,
                None => inferred_regime,
            };
            let confidence_bps: u16 = match flag_val(rest, "confidence-bps") {
                Some(c) => c.parse().map_err(|_| "invalid --confidence-bps")?,
                None => inferred_conf,
            };
            let shelf_hours: u8 = flag_val(rest, "shelf-hours")
                .map(|v| v.parse())
                .transpose()
                .map_err(|_| "invalid --shelf-hours")?
                .unwrap_or(8);
            let auto_stake_jito = has_flag(rest, "auto-stake-jito");
            let (oracle_pda, _) =
                oracle_signal_pda(&program_id, &auth).map_err(|e| format!("{e:?}"))?;

            println!(
                "auto_reprice_inference: regime={:?} confidence_bps={} shelf_hours={} oracle_pda={} subscribers={}",
                regime,
                confidence_bps,
                shelf_hours,
                oracle_pda,
                owners.len()
            );

            let bh = resolve_blockhash(rest, live_rpc, offline)?;
            let pub_ix = ix_publish_oracle_signal(
                program_id,
                auth,
                regime,
                confidence_bps,
                headline_hash,
                shelf_hours,
            )
            .map_err(|e| format!("{e:?}"))?;
            let pub_signers: Vec<&SolanaKeypair> = auth_kp.iter().collect();
            emit_transaction_output(
                "AutoReprice[0]: PublishOracleSignal (Off-Chain Headline -> On-Chain Oracle PDA)",
                &[&pub_ix],
                auth,
                bh,
                &pub_signers,
                rpc_url.as_deref(),
                offline,
                dry_run,
            )?;

            for (idx, owner) in owners.iter().enumerate() {
                let (vpda, _) = vault_pda(&program_id, owner).map_err(|e| format!("{e:?}"))?;
                let (vault_wsol, _) =
                    associated_token_address(&vpda, &WSOL_MINT).map_err(|e| format!("{e:?}"))?;
                let (vault_usdc, _) =
                    associated_token_address(&vpda, &USDC_MINT).map_err(|e| format!("{e:?}"))?;
                let new_pos_mint_kp = generate_random_keypair()?;
                let ctx = LiquidityPositionContext {
                    whirlpool,
                    pool_vault_a: whirlpool,
                    pool_vault_b: whirlpool,
                    charity_treasury: *owner,
                    founder_treasury: *owner,
                    tick_array_0: whirlpool,
                    tick_array_1: whirlpool,
                    tick_array_2: whirlpool,
                    old_position_mint: None,
                    old_tick_array_lower: None,
                    old_tick_array_upper: None,
                    new_position_mint: Some(new_pos_mint_kp.pubkey),
                    new_tick_array_lower: None,
                    new_tick_array_upper: None,
                    odin_oracle_signal: Some(oracle_pda),
                };

                let mut vault_ixs: Vec<BuiltIx> = Vec::new();
                if matches!(regime, AllocationMode::Buy80_20 | AllocationMode::Hodl50_50)
                    && auto_stake_jito
                {
                    vault_ixs.push(
                        ix_unstake_jito(
                            program_id,
                            *owner,
                            auth,
                            whirlpool,
                            *owner,
                            *owner,
                            u64::MAX,
                        )
                        .map_err(|e| format!("{e:?}"))?,
                    );
                }
                vault_ixs.push(
                    ix_crank(
                        program_id,
                        *owner,
                        funder,
                        false,
                        funder,
                        true,
                        vault_wsol,
                        vault_usdc,
                        None,
                        &ctx,
                    )
                    .map_err(|e| format!("{e:?}"))?,
                );
                if auto_stake_jito {
                    vault_ixs.push(
                        ix_stake_jito(program_id, *owner, auth, u64::MAX)
                            .map_err(|e| format!("{e:?}"))?,
                    );
                }
                let ix_refs: Vec<&BuiltIx> = vault_ixs.iter().collect();
                let mut signers: Vec<&SolanaKeypair> = Vec::new();
                if let Some(ref fk) = funder_kp {
                    signers.push(fk);
                } else if let Some(ref ak) = auth_kp {
                    signers.push(ak);
                }
                signers.push(&new_pos_mint_kp);
                emit_transaction_output(
                    &format!("AutoReprice[{}]: Public Vault Crank + Jito Sweep ({owner})", idx + 1),
                    &ix_refs,
                    funder,
                    bh,
                    &signers,
                    rpc_url.as_deref(),
                    offline,
                    dry_run,
                )?;
            }
            Ok(())
        }
        "status" => {
            let url = live_rpc.ok_or("--rpc-url <url> (without --offline) required for status")?;
            let owner =
                parse_pubkey(&flag_val(rest, "owner").ok_or("--owner <base58> required")?)?;
            let live = resolve_live_context(url, &program_id, &owner, &whirlpool, None, None, None)?;
            let vault = live
                .vault_state
                .ok_or_else(|| format!("Vault PDA for {owner} is not initialized on {url}"))?;
            let vault_wsol_amt = fetch_token_balance(url, &vault.vault_wsol)?;
            let vault_usdc_amt = fetch_token_balance(url, &vault.vault_usdc)?;
            let price_e6 = sqrt_price_to_price_e6(live.wp.sqrt_price);

            let (pos_a, pos_b, fee_a, fee_b, pos_range) = if vault.has_position {
                let (pos_pda, _) = whirlpool_position_address(&WHIRLPOOL_PROGRAM_ID, &vault.position_mint)
                    .map_err(|e| format!("{e:?}"))?;
                if let Some(acc) = fetch_account(url, &pos_pda)? {
                    let pos = PositionAccount::decode(&acc.data)
                        .map_err(|e| format!("failed decoding position {pos_pda}: {e:?}"))?;
                    let (a, b) = position_amounts(
                        pos.liquidity,
                        live.wp.sqrt_price,
                        pos.tick_lower_index,
                        pos.tick_upper_index,
                    )
                    .map_err(|e| format!("{e:?}"))?;
                    (
                        a,
                        b,
                        pos.fee_owed_a,
                        pos.fee_owed_b,
                        Some((pos.tick_lower_index, pos.tick_upper_index, pos.liquidity)),
                    )
                } else {
                    (0, 0, 0, 0, None)
                }
            } else {
                (0, 0, 0, 0, None)
            };

            let total_book_e6 = book_usd_e6(
                vault_wsol_amt + pos_a + fee_a,
                vault_usdc_amt + pos_b + fee_b,
                price_e6,
            );
            let (vpda, _) = vault_pda(&program_id, &owner).map_err(|e| format!("{e:?}"))?;

            println!("=== Vault Status ===");
            println!("vault_pda: {vpda}");
            println!("owner: {owner}");
            println!("signal_authority: {}", vault.signal_authority);
            println!("whirlpool: {} (price=${:.6})", vault.whirlpool, price_e6 as f64 / 1e6);
            println!("allocation: {:?}", vault.allocation);
            println!(
                "balances: vault_wsol={} lamports ({:.6} SOL), vault_usdc={} micros (${:.2}), pos_a={} pos_b={}, total_book=${:.2}",
                vault_wsol_amt,
                vault_wsol_amt as f64 / 1e9,
                vault_usdc_amt,
                vault_usdc_amt as f64 / 1e6,
                pos_a,
                pos_b,
                total_book_e6 as f64 / 1e6
            );
            if let Some((tl, tu, liq)) = pos_range {
                println!(
                    "position: mint={} ticks=[{}, {}] liquidity={}",
                    vault.position_mint, tl, tu, liq
                );
            } else {
                println!("position: none");
            }
            println!(
                "top_exit: armed={} peak=${:.2} locked={} sold=${:.2}",
                vault.top_exit_state.armed,
                vault.top_exit_state.peak_price_e6 as f64 / 1e6,
                vault.top_exit_state.shelf_exit_locked,
                vault.top_exit_state.sold_price_e6 as f64 / 1e6
            );
            println!(
                "risk: initial_book=${:.2} goal_reached={} halted={} aside={} parked={}",
                vault.risk_state.initial_book_usd_e6 as f64 / 1e6,
                vault.risk_state.goal_reached,
                vault.risk_state.halted,
                vault.risk_state.aside,
                vault.risk_state.parked
            );
            println!(
                "protocol_fees: charity=${:.4} (gambia_poc_carveout=${:.2}) founder=${:.4}",
                vault.fee_tracking.total_charity_paid_usd_e6 as f64 / 1e6,
                vault.gambia_carveout_paid_usd_e6 as f64 / 1e6,
                vault.fee_tracking.total_founder_paid_usd_e6 as f64 / 1e6
            );
            println!(
                "jito_staking: staked_jitosol={:.6} staked_wsol_principal={:.6} SOL harvested_yield={:.6} SOL",
                vault.staked_jitosol_amount as f64 / 1e9,
                vault.staked_wsol_principal_lamports as f64 / 1e9,
                vault.total_jito_yield_lamports as f64 / 1e9
            );
            if let Some(proto) = live.protocol_config {
                println!(
                    "global_protocol: charity={} (${:.4}) founder={} (${:.4}) fee_bps={} charity_share_bps={} gambia_carveout_total=${:.2}",
                    proto.charity_treasury,
                    proto.total_charity_paid_usd_e6 as f64 / 1e6,
                    proto.founder_treasury,
                    proto.total_founder_paid_usd_e6 as f64 / 1e6,
                    proto.protocol_fee_bps,
                    proto.charity_share_bps,
                    proto.total_gambia_carveout_usd_e6 as f64 / 1e6
                );
            }
            Ok(())
        }
        "simulate-cycle" => {
            let report = sim::run_simulation()?;
            print!("{report}");
            Ok(())
        }
        _ => {
            print_usage();
            Err(format!("unknown subcommand '{cmd}'"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use odin_core::ed25519::{pubkey_from_seed, verify};
    use odin_core::LIVE_WALLET;

    #[test]
    fn keypair_json_loader_and_wire_tx_ed25519_signing() {
        let seed: [u8; 32] = [0x42; 32];
        let pk = pubkey_from_seed(&seed);
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&seed);
        raw[32..].copy_from_slice(&pk);
        let json = format!(
            "[{}]",
            raw.iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let kp = SolanaKeypair::from_json_str(&json).unwrap();
        assert_eq!(kp.pubkey.0, pk);

        let ix = ix_initialize_vault(
            DEFAULT_ODIN_VAULT_PROGRAM_ID,
            kp.pubkey,
            LIVE_WALLET,
            MAINNET_WHIRLPOOL,
            LIVE_WALLET,
            LIVE_WALLET,
            VaultConfig::default(),
        )
        .unwrap();
        let blockhash = [0x99; 32];
        let (msg, keys, num_sigs) = compile_legacy_message(kp.pubkey, blockhash, &[&ix]);
        assert_eq!(num_sigs, 1);
        assert_eq!(keys[0], kp.pubkey);

        let tx = build_wire_transaction(kp.pubkey, blockhash, &[&ix], &[&kp]);
        assert_eq!(tx[0], 1);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&tx[1..65]);
        assert!(verify(&kp.pubkey.0, &msg, &sig));
        assert_eq!(&tx[65..], msg.as_slice());

        let mut bad_raw = raw;
        bad_raw[63] ^= 1;
        let bad_json = format!(
            "[{}]",
            bad_raw
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(SolanaKeypair::from_json_str(&bad_json).is_err());
    }

    #[test]
    fn decimal_parser_base64_and_simulation_work() {
        assert_eq!(parse_scaled_u64("0.686", 9).unwrap(), 686_000_000);
        assert_eq!(parse_scaled_u64("94.50", 6).unwrap(), 94_500_000);
        assert_eq!(parse_scaled_u64("250", 6).unwrap(), 250_000_000);
        assert!(parse_scaled_u64("-1", 6).is_err());
        assert_eq!(encode_base64(b"odin"), "b2Rpbg==");
        assert_eq!(crate::wire::decode_base64("b2Rpbg==").unwrap(), b"odin");

        let report = sim::run_simulation().unwrap();
        assert!(report.contains("8H SHELF TOP CAPTURED -> Sell20_80 (locked)"));
        assert!(report.contains("LATCHED ($50 FREE)"));
        assert!(report.contains("50/50 Fees Paid: Charity"));
        assert!(report.contains("Dump Protected"));
    }

    #[test]
    fn cli_subcommands_dry_run_work() {
        let args = |parts: &[&str]| parts.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(run_cli(&args(&[
            "derive-vault",
            "--owner",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v"
        ]))
        .is_ok());
        assert!(run_cli(&args(&["derive-protocol"])).is_ok());
        assert!(run_cli(&args(&[
            "derive-oracle",
            "--authority",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "call-bottom",
            "--owner",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--mode",
            "80-20",
            "--spot-price",
            "80",
            "--blockhash",
            "11111111111111111111111111111111",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "deposit",
            "--owner",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--wsol",
            "0.686",
            "--usdc",
            "94.50",
            "--wrap-sol",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "stake-jito",
            "--owner",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--wsol",
            "0.5",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "unstake-jito",
            "--owner",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--jitosol",
            "0.5",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "set-protocol-split",
            "--admin",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--split",
            "80-20",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&["derive-dao"])).is_ok());
        assert!(run_cli(&args(&[
            "init-dao",
            "--admin",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "propose-benefactor",
            "--proposer",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--name",
            "SENEGAL",
            "--treasury",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "vote-benefactor",
            "--owner",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--candidate",
            "1",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "finalize-dao-epoch",
            "--admin",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "launch-dao-token",
            "--owner",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--dry-run"
        ]))
        .is_ok());
        assert!(run_cli(&args(&[
            "auto-reprice",
            "--authority",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--owners",
            "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v",
            "--headline",
            "ETF inflow macro bottom discount available",
            "--auto-stake-jito",
            "--dry-run"
        ]))
        .is_ok());
    }

    #[test]
    fn jito_validator_staking_gambia_25_carveout_and_50_50_vs_80_20_split() {
        use odin_core::pda::associated_token_address;
        use odin_core::risk::{
            split_incoming_capital_profit, split_protocol_fee_with_share, DAO_PROFIT_TIP_BPS,
            FUN_MONEY_CHARITY_SHARE_BPS, GAMBIA_POC_PAYOUT_USD_E6,
            ORIGINATING_WALLET_PROFIT_SHARE_BPS, REAL_LAUNCH_CHARITY_SHARE_BPS,
        };
        use odin_vault::harness::HostSvmHarness;
        use odin_vault::state::decode_benefactor_code;

        // 1. Verify 50/50 fun-money POC split vs 80/20 real-launch split (80% of profits to originating wallet,
        //    20% tipped out to the DAO, with 80% of fees routed to charitable off-chain locations!)
        //    and 1/89 * 10^8 Fibonacci DAO token allocation (1,000,000 to founder = 89.0%, 123,595.505617 to DAO = 11.0%)
        assert_eq!(ORIGINATING_WALLET_PROFIT_SHARE_BPS + DAO_PROFIT_TIP_BPS, 10_000);
        let (orig_wallet_profit, dao_tip_profit) = split_incoming_capital_profit(100_000_000);
        assert_eq!(orig_wallet_profit, 80_000_000);
        assert_eq!(dao_tip_profit, 20_000_000);

        let (tot_supply_e6, founder_e6, reserve_e6) = dao_initial_token_allocation_raw(6);
        assert_eq!(tot_supply_e6, 1_123_595_505_617);
        assert_eq!(founder_e6, 1_000_000_000_000);
        assert_eq!(reserve_e6, 123_595_505_617);
        assert_eq!(founder_e6 + reserve_e6, tot_supply_e6);
        let (tot_50, char_50, found_50) =
            split_protocol_fee_with_share(100_000_000, 1_000, FUN_MONEY_CHARITY_SHARE_BPS);
        assert_eq!(tot_50, 10_000_000);
        assert_eq!(char_50, 5_000_000);
        assert_eq!(found_50, 5_000_000);

        let (tot_80, char_80, found_20) =
            split_protocol_fee_with_share(100_000_000, 1_000, REAL_LAUNCH_CHARITY_SHARE_BPS);
        assert_eq!(tot_80, 10_000_000);
        assert_eq!(char_80, 8_000_000);
        assert_eq!(found_20, 2_000_000);

        // 2. Verify program-custodied wrapped SOL staking with Jito's validator pool + $25 Gambia payout + DAO voting
        let mut h = HostSvmHarness::new(80_000_000, 4, 1_700_000_000);
        let admin = h.admin;
        h.init_charity_dao(admin).unwrap();
        let dao_initial = h.read_charity_dao();
        assert_eq!(dao_initial.epoch, 1);
        assert_eq!(dao_initial.candidate_count, 3);
        assert_eq!(
            decode_benefactor_code(&dao_initial.active_benefactor_code),
            "WFP_GAMBIA_MEALS"
        );
        assert_eq!(
            decode_benefactor_code(&dao_initial.candidates[0].code),
            "WFP_GAMBIA_MEALS"
        );
        assert_eq!(
            decode_benefactor_code(&dao_initial.candidates[1].code),
            "UP_GAMBIA_FOOD"
        );
        assert_eq!(
            decode_benefactor_code(&dao_initial.candidates[2].code),
            "GRCS_NUTRITION"
        );

        let (owner, owner_wsol, owner_usdc) = h.create_wallet(5_000_000_000, 500_000_000);
        let (signal, _, _) = h.create_wallet(1_000_000_000, 0);
        let vault_pda = h
            .init_vault(owner, signal, VaultConfig::default())
            .unwrap();

        // Deposit 2.0 wSOL ($160) + $95 USDC = $255 (>= $250 goal)
        h.deposit(owner, owner_wsol, owner_usdc, 2_000_000_000, 95_000_000)
            .unwrap();

        // Stake 1.0 program-custodied wSOL into Jito's validator stake pool (`JitoSOL`)
        h.stake_jito(owner, signal, 1_000_000_000).unwrap();
        let st_staked = h.read_vault(&vault_pda);
        assert_eq!(st_staked.staked_wsol_principal_lamports, 1_000_000_000);
        assert_eq!(st_staked.staked_jitosol_amount, 1_000_000_000);
        let (vault_jitosol, _) = associated_token_address(&vault_pda, &JITOSOL_MINT).unwrap();
        assert_eq!(h.token_balance(&vault_jitosol), 1_000_000_000);

        // Accrue +5% Jito validator + MEV staking yield and unstake
        h.accrue_jito_validator_yield_bps(500);
        h.unstake_jito(owner, signal, u64::MAX).unwrap();
        let st_unstaked = h.read_vault(&vault_pda);
        assert_eq!(st_unstaked.staked_jitosol_amount, 0);
        assert_eq!(st_unstaked.staked_wsol_principal_lamports, 0);
        assert!(st_unstaked.total_jito_yield_lamports >= 49_000_000);

        // Trigger CallBottom at $255+ book -> latches $250 goal and disburses $25.00 to The Gambia (`charity_usdc`)
        h.call_bottom(owner, signal, AllocationMode::Hodl50_50)
            .unwrap();
        h.disburse_gambia_carveout(owner, signal).unwrap();
        let st_after = h.read_vault(&vault_pda);
        let proto_after = h.read_protocol();
        assert!(st_after.risk_state.goal_reached);
        assert_eq!(st_after.gambia_carveout_paid_usd_e6, GAMBIA_POC_PAYOUT_USD_E6);
        assert_eq!(
            proto_after.total_gambia_carveout_usd_e6,
            GAMBIA_POC_PAYOUT_USD_E6
        );
        assert!(h.token_balance(&h.charity_usdc) >= GAMBIA_POC_PAYOUT_USD_E6);

        // Switch protocol split to 80/20 (80% of incoming capital profits back to originating wallet,
        // 20% tipped out to the DAO, with 80% of fees to charitable off-chain locations) for real launch
        h.set_protocol_split(admin, REAL_LAUNCH_CHARITY_SHARE_BPS)
            .unwrap();
        assert_eq!(
            h.read_protocol().charity_share_bps,
            REAL_LAUNCH_CHARITY_SHARE_BPS
        );
        assert_eq!(h.read_protocol().protocol_fee_bps, DAO_PROFIT_TIP_BPS);

        // Propose/update treasury for Genesis #2 effective Gambia food charity ("UP_GAMBIA_FOOD")
        // or a new candidate ("SENEGAL"), vote with TVL weight, and finalize DAO epoch
        let (up_gambia_treasury, _, _) = h.create_wallet(0, 0);
        h.propose_charity_benefactor(admin, "UP_GAMBIA_FOOD", up_gambia_treasury)
            .unwrap();
        h.vote_charity_benefactor(owner, 1).unwrap();
        // Double-vote in same epoch must be rejected
        assert!(h.vote_charity_benefactor(owner, 1).is_err());

        h.finalize_charity_epoch(admin).unwrap();
        let dao_after = h.read_charity_dao();
        assert_eq!(dao_after.epoch, 2);
        assert_eq!(
            decode_benefactor_code(&dao_after.active_benefactor_code),
            "UP_GAMBIA_FOOD"
        );
        assert_eq!(h.read_protocol().charity_treasury, up_gambia_treasury);

        // 3. Verify public multi-tenant `auto_reprice_public_vaults` with automatic Jito idle-wSOL sweep
        let (oracle_auth, _, _) = h.create_wallet(1_000_000_000, 0);
        let (keeper, _, _) = h.create_wallet(1_000_000_000, 0);
        let (oracle_pda, _) = oracle_signal_pda(&h.program_id, &oracle_auth).unwrap();

        let cfg_sub = VaultConfig {
            subscribed_oracle: oracle_pda,
            min_oracle_confidence_bps: 7_000,
            ..Default::default()
        };
        let (user_a, ua_wsol, ua_usdc) = h.create_wallet(3_000_000_000, 300_000_000);
        let (user_b, ub_wsol, ub_usdc) = h.create_wallet(3_000_000_000, 300_000_000);
        let vpda_a = h.init_vault(user_a, signal, cfg_sub).unwrap();
        let vpda_b = h.init_vault(user_b, signal, cfg_sub).unwrap();
        h.deposit(user_a, ua_wsol, ua_usdc, 1_500_000_000, 120_000_000)
            .unwrap();
        h.deposit(user_b, ub_wsol, ub_usdc, 1_500_000_000, 120_000_000)
            .unwrap();

        let (reg_inferred, conf_inferred, h_hash) =
            infer_oracle_signal_from_headline("ETF inflow macro bottom discount available");
        assert_eq!(reg_inferred, AllocationMode::Buy80_20);

        h.auto_reprice_public_vaults(
            oracle_auth,
            keeper,
            reg_inferred,
            conf_inferred,
            h_hash,
            8,
            &[user_a, user_b],
            true,
        )
        .unwrap();

        let va = h.read_vault(&vpda_a);
        let vb = h.read_vault(&vpda_b);
        assert_eq!(va.allocation, AllocationMode::Buy80_20);
        assert_eq!(vb.allocation, AllocationMode::Buy80_20);
        assert!(va.has_position && vb.has_position);
        // Any remaining idle wSOL in both public vaults was swept into Jito validator staking (zero idle dust!)
        assert_eq!(h.token_balance(&va.vault_wsol), 0);
        assert_eq!(h.token_balance(&vb.vault_wsol), 0);

        // 4. Incoming capital depositor (`user_a`) rides rally to $90 and withdraws (`close_lp = true`) ->
        //    80% of realized profit returns to originating wallet (`user_a`) and 20% tips out to the DAO!
        let proto_before_withdraw = h.read_protocol();
        h.set_market_price_e6(90_000_000);
        h.withdraw(user_a, user_a, ua_wsol, ua_usdc, u64::MAX, u64::MAX, true)
            .unwrap();
        let proto_after_withdraw = h.read_protocol();
        let tip_paid_e6 = proto_after_withdraw
            .total_protocol_fees_usd_e6
            .saturating_sub(proto_before_withdraw.total_protocol_fees_usd_e6);
        assert!(
            tip_paid_e6 > 0,
            "DAO must always be tipped out 20% of realized profit when originating wallet withdraws"
        );
    }

    #[test]
    fn open_source_hygiene_license_gitignore_and_no_personal_paths() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let lic = std::fs::read_to_string(root.join("LICENSE")).expect("LICENSE file must exist");
        assert!(lic.contains("MIT License"));
        let gi =
            std::fs::read_to_string(root.join(".gitignore")).expect(".gitignore file must exist");
        assert!(gi.contains("/target/"));

        let forbidden = [
            format!("/{}", "Users/"),
            format!("edh-{}", "systems"),
            format!("solana-lp-{}", "rebalancer"),
        ];
        for sub in ["crates", "programs"] {
            let mut stack = vec![root.join(sub)];
            while let Some(dir) = stack.pop() {
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                            let txt = std::fs::read_to_string(&p).unwrap_or_default();
                            for tok in &forbidden {
                                assert!(
                                    !txt.contains(tok),
                                    "{} contains forbidden path/repo token {tok:?}",
                                    p.display()
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
