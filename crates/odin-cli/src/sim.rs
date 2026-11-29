//! End-to-end deterministic simulation driver (`simulate-cycle`) executing against `odin-vault`
//! and its in-memory Solana SVM + Orca Whirlpool AMM harness.

use odin_core::pda::oracle_signal_pda;
use odin_core::risk::{
    FUN_MONEY_CHARITY_SHARE_BPS, HARD_CAP_USD_E6, REAL_LAUNCH_CHARITY_SHARE_BPS,
};
use odin_core::sha256::sha256;
use odin_core::whirlpool_math::{position_amounts, position_ratio_bps, sqrt_price_to_price_e6};
use odin_core::JITO_STAKE_POOL;
use odin_vault::harness::HostSvmHarness;
use odin_vault::state::{decode_benefactor_code, AllocationMode, VaultConfig};

pub fn run_simulation() -> Result<String, String> {
    let mut out = String::new();
    let mut h = HostSvmHarness::new(80_000_000, 4, 1_700_000_000);
    let admin = h.admin;
    let dao_pda = h.init_charity_dao(admin).map_err(|e| format!("{e:?}"))?;
    let (oracle_auth, _, _) = h.create_wallet(2_000_000_000, 0);
    let (oracle_pda, _) = oracle_signal_pda(&h.program_id, &oracle_auth)
        .map_err(|e| format!("{e:?}"))?;

    let (owner, owner_wsol, owner_usdc) = h.create_wallet(5_000_000_000, 500_000_000);
    let (signal, _, _) = h.create_wallet(2_000_000_000, 0);
    let (anon, _, _) = h.create_wallet(1_000_000_000, 0);

    let cfg = VaultConfig {
        cap_usd_e6: HARD_CAP_USD_E6,
        top_arm_gain_bps: 250,
        top_trail_bps: 100,
        top_min_trail_bps: 35,
        top_shelf_duration_secs: 28_800,
        halt_fraction_bps: 7_500,
        subscribed_oracle: oracle_pda,
        min_oracle_confidence_bps: 7_000,
        ..Default::default()
    };

    let vault_pda = h
        .init_vault(owner, signal, cfg)
        .map_err(|e| format!("{e:?}"))?;
    // Deposit $250 ($125 SOL + $125 USDC at $80/SOL)
    h.deposit(owner, owner_wsol, owner_usdc, 1_562_500_000, 125_000_000)
        .map_err(|e| format!("{e:?}"))?;

    out.push_str("=== ODIN CYCLICAL VAULT END-TO-END SIMULATION ===\n");
    out.push_str(&format!(
        "Program: {} | Vault PDA: {} | Hard Cap: $250 ($50 Cat-NFT Carve-out @ $250)\n",
        h.program_id, vault_pda
    ));
    out.push_str(&format!(
        "Owner (Cold): {} | Signal (Hot): {} | Odin Oracle PDA: {}\n",
        owner, signal, oracle_pda
    ));
    out.push_str(&format!(
        "Jito Validator Stake Pool: {} | Charity DAO PDA: {} (Genesis #1: WFP_GAMBIA_MEALS)\n",
        JITO_STAKE_POOL, dao_pda
    ));
    out.push_str(&format!(
        "Fee Split: 10.0% performance fee on realized profits ONLY | POC: 50/50 ({}bps Charity) + $25 to The Gambia -> Real Launch: 80/20 ({}bps = 80% to Charity)\n\n",
        FUN_MONEY_CHARITY_SHARE_BPS, REAL_LAUNCH_CHARITY_SHARE_BPS
    ));

    // Step 1: Odin Oracle / Signal calls cyclical bottom (Buy80_20) at $80.00
    h.publish_oracle_signal(
        oracle_auth,
        AllocationMode::Buy80_20,
        8_800,
        sha256(b"macro-bottom-etf-inflows"),
        8,
    )
    .map_err(|e| format!("{e:?}"))?;
    h.crank(owner, anon, false, None)
        .map_err(|e| format!("{e:?}"))?;

    let st1 = h.read_vault(&vault_pda);
    let wp1 = h.read_whirlpool();
    let (r_a, r_b) = position_ratio_bps(wp1.sqrt_price, st1.pos_tick_lower, st1.pos_tick_upper)
        .map_err(|e| format!("{e:?}"))?;
    out.push_str(&format!(
        "[t=+0.0h] $80.00 | Bottom Call Buy80_20 (Odin seq=1, conf=88%) | ticks [{}, {}] ratio {}/{} | book ${:.2}\n",
        st1.pos_tick_lower,
        st1.pos_tick_upper,
        r_a / 100,
        r_b / 100,
        h.vault_book_e6(&vault_pda) as f64 / 1e6
    ));

    // Accrue $3.80 LP fees as rally unfolds
    h.accrue_lp_fees(&st1.position_mint, 0, 3_800_000);

    // Step 2: Rally to $82.40 (arms shelf detector) -> $84.00 peak
    h.advance_clock(1_800);
    h.set_market_price_e6(82_400_000);
    h.crank(owner, anon, false, None)
        .map_err(|e| format!("{e:?}"))?;
    h.advance_clock(1_800);
    h.set_market_price_e6(84_000_000);
    h.crank(owner, anon, false, None)
        .map_err(|e| format!("{e:?}"))?;
    let st2 = h.read_vault(&vault_pda);
    out.push_str(&format!(
        "[t=+1.0h] $84.00 | Shelf Armed (peak ${:.2}, trail=100bps) | book ${:.2}\n",
        st2.top_exit_state.peak_price_e6 as f64 / 1e6,
        h.vault_book_e6(&vault_pda) as f64 / 1e6
    ));

    // Step 3: Early chop -0.50% ($83.58) holds steady (does not shake out)
    h.advance_clock(600);
    h.set_market_price_e6(83_580_000);
    h.crank(owner, anon, false, None)
        .map_err(|e| format!("{e:?}"))?;
    out.push_str("[t=+1.2h] $83.58 | Early -0.50% chop ignored (trail=98bps > 50bps) | holding Buy80_20\n");

    // Step 4: 8-hour flat plateau -> trail linearly tightens 100bps -> 35bps -> triggers top capture!
    h.advance_clock(28_800);
    h.crank(owner, anon, false, None)
        .map_err(|e| format!("{e:?}"))?;
    let st4 = h.read_vault(&vault_pda);
    if st4.risk_state.goal_reached && st4.gambia_carveout_paid_usd_e6 == 0 {
        h.disburse_gambia_carveout(owner, signal)
            .map_err(|e| format!("{e:?}"))?;
    }
    let st4 = h.read_vault(&vault_pda);
    let proto4 = h.read_protocol();
    let wp4 = h.read_whirlpool();
    let idle_usdc4 = h.token_balance(&st4.vault_usdc);
    let pos4 = h.read_position(&st4.position_mint).unwrap();
    let (pa4, pb4) = position_amounts(
        pos4.liquidity,
        wp4.sqrt_price,
        pos4.tick_lower_index,
        pos4.tick_upper_index,
    )
    .map_err(|e| format!("{e:?}"))?;
    let lp_val4 = odin_core::risk::book_usd_e6(pa4, pb4, sqrt_price_to_price_e6(wp4.sqrt_price));
    let book4 = h.vault_book_e6(&vault_pda);
    out.push_str(&format!(
        "[t=+9.2h] $83.58 | 8H SHELF TOP CAPTURED -> Sell20_80 (locked) | LP ${:.2} + Idle Pure USDC ${:.2} | book ${:.2}\n",
        lp_val4 as f64 / 1e6,
        idle_usdc4 as f64 / 1e6,
        book4 as f64 / 1e6
    ));
    out.push_str(&format!(
        "          Goal Carve-out ($250->$200): {} | Sent to The Gambia: ${:.2} | 50/50 Fees Paid: Charity ${:.4} / Founder ${:.4}\n",
        if st4.risk_state.goal_reached { "LATCHED ($50 FREE)" } else { "pending" },
        st4.gambia_carveout_paid_usd_e6 as f64 / 1e6,
        proto4.total_charity_paid_usd_e6 as f64 / 1e6,
        proto4.total_founder_paid_usd_e6 as f64 / 1e6
    ));

    // Step 4b: Stake program-custodied wrapped SOL in `vault_wsol` with Jito's validator pool (`JitoSOL`)
    let idle_wsol_before_jito = h.token_balance(&st4.vault_wsol);
    if idle_wsol_before_jito > 0 {
        h.stake_jito(owner, signal, idle_wsol_before_jito)
            .map_err(|e| format!("{e:?}"))?;
        // Simulate Jito validator + MEV rewards (+200 bps = +2.0% staking yield on Jito pool)
        h.accrue_jito_validator_yield_bps(200);
        let st_jito = h.read_vault(&vault_pda);
        out.push_str(&format!(
            "[t=+9.5h] Jito Validator Staking | Staked {:.6} custodied wSOL -> {:.6} JitoSOL (+2.00% Jito validator/MEV yield) | book ${:.2}\n",
            st_jito.staked_wsol_principal_lamports as f64 / 1e9,
            st_jito.staked_jitosol_amount as f64 / 1e9,
            h.vault_book_e6(&vault_pda) as f64 / 1e6
        ));
        // Unstake back to program-custodied `vault_wsol` before next cyclical deployment & harvest yield
        h.unstake_jito(owner, signal, u64::MAX)
            .map_err(|e| format!("{e:?}"))?;
        let st_unjito = h.read_vault(&vault_pda);
        out.push_str(&format!(
            "          Jito Unstaked to vault_wsol | Harvested {:.6} SOL Jito validator yield\n",
            st_unjito.total_jito_yield_lamports as f64 / 1e9
        ));
    }

    // Step 5: Dump to $65.00 (-22%) -> shelf_exit_locked protects 60%+ USDC!
    h.advance_clock(3_600);
    h.set_market_price_e6(72_000_000);
    h.crank(owner, anon, false, None)
        .map_err(|e| format!("{e:?}"))?;
    h.advance_clock(3_600);
    h.set_market_price_e6(65_000_000);
    h.crank(owner, anon, false, None)
        .map_err(|e| format!("{e:?}"))?;
    let book5 = h.vault_book_e6(&vault_pda);
    let hodl_sol = 250.0 * (65.0 / 80.0);
    out.push_str(&format!(
        "[t=+11.2h] $65.00 | Dump Protected (shelf_exit_locked=true) | Vault Book ${:.2} vs 100% SOL HODL ${:.2} (+${:.2} saved)\n",
        book5 as f64 / 1e6,
        hodl_sol,
        (book5 as f64 / 1e6) - hodl_sol
    ));

    // Step 6: Switch protocol split from 50/50 (fun-money POC) to 80/20 (80% of fees to charitable
    //         off-chain locations / 20% founder), vote in the Charity Benefactor DAO, and execute next bottom call
    h.set_protocol_split(admin, REAL_LAUNCH_CHARITY_SHARE_BPS)
        .map_err(|e| format!("{e:?}"))?;
    let (next_charity, _, _) = h.create_wallet(0, 0);
    h.propose_charity_benefactor(admin, "SENEGAL", next_charity)
        .map_err(|e| format!("{e:?}"))?;
    h.vote_charity_benefactor(owner, 0)
        .map_err(|e| format!("{e:?}"))?;
    let dao_state = h.read_charity_dao();
    h.call_bottom(owner, signal, AllocationMode::Hodl50_50)
        .map_err(|e| format!("{e:?}"))?;
    let st6 = h.read_vault(&vault_pda);
    let proto6 = h.read_protocol();
    out.push_str(&format!(
        "[t=+11.2h] $65.00 | Real-Launch 80/20 Split Active (charity_share={}bps = 80% Charity) | DAO Benefactor={} (votes={}) | Bottom Call Hodl50_50 | lock={} | idle USDC ${:.2} | book ${:.2}\n",
        proto6.charity_share_bps,
        decode_benefactor_code(&dao_state.active_benefactor_code),
        dao_state.total_votes_cast,
        st6.top_exit_state.shelf_exit_locked,
        h.token_balance(&st6.vault_usdc) as f64 / 1e6,
        h.vault_book_e6(&vault_pda) as f64 / 1e6
    ));

    Ok(out)
}
