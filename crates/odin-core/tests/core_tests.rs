use odin_core::base58::{decode_pubkey, encode_pubkey};
use odin_core::defense::{
    auto_max_vol_bps, blend_fee_level_e12, check_churn_brake, daily_vol_bps, decide_live,
    observed_fee_level_e12, push_bar, record_recenter, regime, update_trend, vol_gate,
    BrakeReason, DownPolicy, LiveDecision, PriceBar, Regime, TrendState, BAR_SECS,
    DEFAULT_GATE_MARGIN_BPS, MAX_BARS, MAX_RECENTERS_PER_DAY, MIN_RECENTER_GAP_SECS,
    PSI_HALF_LIFE_SECS, PSI_MAX_E12, PSI_MIN_E12, PSI_PRIOR_E12, TREND_BAND_BPS, WARMUP_SECS,
};
use odin_core::ed25519::{pubkey_from_seed, sign, verify};
use odin_core::pda::{
    associated_token_address, oracle_signal_pda, protocol_config_pda, vault_pda,
    whirlpool_oracle_address, whirlpool_tick_array_address,
};
use odin_core::risk::{
    book_usd_e6, capped_deposit_raw, effective_cap_e6, goal_adjusted_cap,
    plan_sell_20_80_swap_e6, rebalance_swap_e6, should_halt, split_protocol_fee,
    spot_split_swap_e6, DEFAULT_CARVEOUT_USD_E6, DEFAULT_GOAL_USD_E6, DEFAULT_PROTOCOL_FEE_BPS,
    HALT_FRACTION_BPS, HARD_CAP_USD_E6, MAX_PROTOCOL_FEE_BPS,
};
use odin_core::top_exit::{
    step_top_exit, TopExitAction, TopExitPolicy, TopExitState, TopExitTriggerReason,
};
use odin_core::whirlpool_math::{
    get_initializable_tick_index, get_tick_array_start_tick_index, liquidity_for_amounts,
    position_amounts, position_ratio_bps, price_e6_to_sqrt_price, price_e6_to_tick_index,
    solve_tick_range_for_ratio, sqrt_price_to_price_e6, sqrt_price_to_tick_index,
    tick_index_to_sqrt_price,
};
use odin_core::{
    Pubkey, DEFAULT_ODIN_VAULT_PROGRAM_ID, LIVE_WALLET, MAINNET_WHIRLPOOL, SPL_TOKEN_PROGRAM_ID,
    SYSTEM_PROGRAM_ID, USDC_MINT, WHIRLPOOL_PROGRAM_ID, WSOL_MINT,
};

#[test]
fn base58_roundtrip_canonical_pubkeys() {
    let cases = [
        (LIVE_WALLET, "EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v"),
        (
            MAINNET_WHIRLPOOL,
            "Czfq3xZZDmsdGdUyrNLtRhGc47cXcZtLG4crryfu44zE",
        ),
        (WSOL_MINT, "So11111111111111111111111111111111111111112"),
        (USDC_MINT, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
        (
            WHIRLPOOL_PROGRAM_ID,
            "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
        ),
        (
            SPL_TOKEN_PROGRAM_ID,
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        ),
        (SYSTEM_PROGRAM_ID, "11111111111111111111111111111111"),
    ];
    for (pk, expected) in cases {
        let mut buf = [0u8; 44];
        assert_eq!(encode_pubkey(&pk.0, &mut buf), expected);
        assert_eq!(decode_pubkey(expected).unwrap(), pk.0);
    }

    let mut leading_zero = [0u8; 32];
    leading_zero[2] = 0xab;
    leading_zero[31] = 0xcd;
    let mut buf = [0u8; 44];
    let s = encode_pubkey(&leading_zero, &mut buf);
    assert!(s.starts_with("11"));
    assert_eq!(decode_pubkey(s).unwrap(), leading_zero);

    let max_pk = [0xffu8; 32];
    let max_s = encode_pubkey(&max_pk, &mut buf);
    assert_eq!(decode_pubkey(max_s).unwrap(), max_pk);

    assert!(decode_pubkey("").is_err());
    assert!(decode_pubkey("0OIl").is_err());
    assert!(decode_pubkey("1").is_err());
}

fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn ed25519_rfc8032_test_vectors() {
    let sk1: [u8; 32] =
        hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk1: [u8; 32] =
        hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let expected_sig1: [u8; 64] = hex_to_bytes(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert_eq!(pubkey_from_seed(&sk1), pk1);
    let sig1 = sign(&sk1, b"");
    assert_eq!(sig1, expected_sig1);
    assert!(verify(&pk1, b"", &sig1));
    assert!(!verify(&pk1, b"x", &sig1));

    let sk2: [u8; 32] =
        hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let pk2: [u8; 32] =
        hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let expected_sig2: [u8; 64] = hex_to_bytes(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    assert_eq!(pubkey_from_seed(&sk2), pk2);
    let sig2 = sign(&sk2, &[0x72]);
    assert_eq!(sig2, expected_sig2);
    assert!(verify(&pk2, &[0x72], &sig2));

    let mut bad_sig = sig2;
    bad_sig[63] ^= 1;
    assert!(!verify(&pk2, &[0x72], &bad_sig));
}

#[test]
fn solana_pda_golden_vectors_match_mainnet() {
    let (ata, ata_bump) = associated_token_address(&LIVE_WALLET, &USDC_MINT).unwrap();
    assert_eq!(
        ata,
        Pubkey::from_base58("945zsrz9cSmdVWZ5dqCCyWrTXEErcuUGUTVEuC8mQ2LV").unwrap()
    );
    assert_eq!(ata_bump, 255);

    let (oracle, oracle_bump) =
        whirlpool_oracle_address(&WHIRLPOOL_PROGRAM_ID, &MAINNET_WHIRLPOOL).unwrap();
    assert_eq!(
        oracle,
        Pubkey::from_base58("FoKYKtRpD25TKzBMndysKpgPqbj8AdLXjfpYHXn9PGTX").unwrap()
    );
    assert_eq!(oracle_bump, 255);

    let (ta, ta_bump) =
        whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, &MAINNET_WHIRLPOOL, -19008).unwrap();
    assert_eq!(
        ta,
        Pubkey::from_base58("76W6gGZiGiNvZa2jKyEq3GvLcVukDCusKQYzJQS95htJ").unwrap()
    );
    assert_eq!(ta_bump, 252);
    assert!(whirlpool_tick_array_address(&WHIRLPOOL_PROGRAM_ID, &MAINNET_WHIRLPOOL, 0).is_ok());

    // Program PDAs derive cleanly
    assert!(vault_pda(&DEFAULT_ODIN_VAULT_PROGRAM_ID, &LIVE_WALLET).is_ok());
    assert!(protocol_config_pda(&DEFAULT_ODIN_VAULT_PROGRAM_ID).is_ok());
    assert!(oracle_signal_pda(&DEFAULT_ODIN_VAULT_PROGRAM_ID, &LIVE_WALLET).is_ok());
}

#[test]
fn whirlpool_tick_and_sqrt_price_match_orca() {
    let golden = [
        (-23025, 5_833_956_648_645_966_976u128),
        (-23001, 5_840_961_248_319_489_533u128),
        (-23000, 5_841_253_289_081_068_984u128),
        (-5, 18_442_133_194_615_137_336u128),
        (-4, 18_443_055_278_223_354_162u128),
        (-1, 18_445_821_805_675_392_311u128),
        (0, 18_446_744_073_709_551_616u128),
        (1, 18_447_666_387_855_959_850u128),
        (4, 18_450_433_606_991_734_263u128),
        (5, 18_451_356_105_610_194_921u128),
    ];
    for (tick, expected_sp) in golden {
        let got = tick_index_to_sqrt_price(tick).unwrap();
        assert!(
            got.abs_diff(expected_sp) <= 16,
            "tick {tick}: got {got}, expected {expected_sp}"
        );
        assert_eq!(sqrt_price_to_tick_index(got).unwrap(), tick);
    }

    assert_eq!(get_initializable_tick_index(-5, 4, Some(false)), -8);
    assert_eq!(get_initializable_tick_index(-5, 4, Some(true)), -4);
    assert_eq!(get_initializable_tick_index(-5, 4, None), -4);
    assert_eq!(get_initializable_tick_index(1, 4, None), 0);
    assert_eq!(get_tick_array_start_tick_index(-1, 4), -352);
    assert_eq!(get_tick_array_start_tick_index(-23000, 4), -23232);

    for p in [65_000_000u64, 80_000_000, 150_000_000, 250_000_000] {
        let sp = price_e6_to_sqrt_price(p);
        let back = sqrt_price_to_price_e6(sp);
        assert!(back.abs_diff(p) <= 1, "price {p} -> {back}");
    }

    let sp_150 = price_e6_to_sqrt_price(150_000_000);
    let lower =
        get_initializable_tick_index(price_e6_to_tick_index(135_000_000).unwrap(), 4, Some(false));
    let upper =
        get_initializable_tick_index(price_e6_to_tick_index(165_000_000).unwrap(), 4, Some(true));
    let (ra, rb) = position_ratio_bps(sp_150, lower, upper).unwrap();
    assert!((ra as i32 - 4758).abs() <= 5, "ra={ra}");
    assert_eq!(ra + rb, 10_000);

    let liq = liquidity_for_amounts(sp_150, lower, upper, 1_000_000_000, 150_000_000).unwrap();
    let (a_out, b_out) = position_amounts(liq, sp_150, lower, upper).unwrap();
    assert!(a_out <= 1_000_000_000 && b_out <= 150_000_000);
    assert!(a_out > 800_000_000 && b_out > 130_000_000);
}

#[test]
fn analytical_range_solver_produces_80_20_and_50_50() {
    let sp = price_e6_to_sqrt_price(80_000_000);
    let spot_tick = sqrt_price_to_tick_index(sp).unwrap();

    let (l80, u80) = solve_tick_range_for_ratio(sp, 4, 800, 8_000).unwrap();
    assert!(l80 < spot_tick && spot_tick < u80);
    assert!((u80 - spot_tick) > (spot_tick - l80) * 2);
    let (ra80, rb80) = position_ratio_bps(sp, l80, u80).unwrap();
    assert!((ra80 as i32 - 8000).abs() <= 50, "80/20 got {ra80}/{rb80}");

    let (l50, u50) = solve_tick_range_for_ratio(sp, 4, 800, 5_000).unwrap();
    assert!(l50 < spot_tick && spot_tick < u50);
    let (ra50, rb50) = position_ratio_bps(sp, l50, u50).unwrap();
    assert!((ra50 as i32 - 5000).abs() <= 50, "50/50 got {ra50}/{rb50}");
}

#[test]
fn shelf_8h_top_exit_detector_catches_rollover_and_flat_plateau() {
    let entry = 80_000_000;
    let pol = TopExitPolicy {
        arm_gain_bps: 250,
        arm_price_e6: 0,
        trail_bps: 100,
        min_trail_bps: 35,
        shelf_duration_secs: 28_800,
        hard_tp_price_e6: 90_000_000,
    };

    let s1 = step_top_exit(TopExitState::default(), 81_500_000, entry, 1_000, pol);
    assert_eq!(s1.action, TopExitAction::Idle);

    let s2 = step_top_exit(s1.state, 82_200_000, entry, 2_000, pol);
    assert!(matches!(
        s2.action,
        TopExitAction::Armed {
            effective_trail_bps: 100,
            ..
        }
    ));
    let s3 = step_top_exit(s2.state, 84_000_000, entry, 3_000, pol);
    assert_eq!(s3.state.peak_price_e6, 84_000_000);

    // Early chop (-0.50%) stays armed without shaking out
    let s4 = step_top_exit(s3.state, 83_580_000, entry, 4_000, pol);
    assert!(matches!(s4.action, TopExitAction::Armed { .. }));

    // Across 8h plateau, trail tightens to 35 bps ($83.706 stop) -> triggers clean top exit!
    let s5 = step_top_exit(s4.state, 83_580_000, entry, 30_800, pol);
    assert_eq!(
        s5.action,
        TopExitAction::Sell(TopExitTriggerReason::ShelfTrailingStop)
    );

    let mut locked = s5.state;
    locked.shelf_exit_locked = true;
    locked.triggered = false;
    locked.sold_price_e6 = 83_580_000;
    locked.sold_ts = 30_800;
    let s6 = step_top_exit(locked, 65_000_000, entry, 40_000, pol);
    assert_eq!(s6.action, TopExitAction::Locked);

    let tp = step_top_exit(TopExitState::default(), 90_000_000, entry, 50_000, pol);
    assert_eq!(
        tp.action,
        TopExitAction::Sell(TopExitTriggerReason::HardTakeProfit)
    );
}

#[test]
fn risk_hard_cap_cat_nft_carveout_halt_and_50_50_fee_split() {
    assert_eq!(HARD_CAP_USD_E6, 250_000_000);
    assert_eq!(effective_cap_e6(0), HARD_CAP_USD_E6);
    assert_eq!(effective_cap_e6(175_000_000), 175_000_000);
    assert_eq!(effective_cap_e6(1_000_000_000), HARD_CAP_USD_E6);

    // 50/50 charity/founder fee split ONLY on positive profit
    assert_eq!(split_protocol_fee(0, DEFAULT_PROTOCOL_FEE_BPS), (0, 0, 0));
    assert_eq!(
        split_protocol_fee(10_000_000, DEFAULT_PROTOCOL_FEE_BPS),
        (1_000_000, 500_000, 500_000)
    );
    // Odd micro-USDC rounds charity floor, remainder to founder, exact sum == total_fee
    assert_eq!(split_protocol_fee(1_005, 1_000), (100, 50, 50));
    assert_eq!(split_protocol_fee(1_015, 1_000), (101, 50, 51));
    // Hard cap on fee bps at MAX_PROTOCOL_FEE_BPS (20%)
    assert_eq!(
        split_protocol_fee(10_000, 9_999),
        split_protocol_fee(10_000, MAX_PROTOCOL_FEE_BPS)
    );

    let a = goal_adjusted_cap(
        250_000_000,
        175_500_000,
        DEFAULT_GOAL_USD_E6,
        DEFAULT_CARVEOUT_USD_E6,
        false,
    );
    assert_eq!(a, (250_000_000, false));
    let b = goal_adjusted_cap(
        250_000_000,
        250_010_000,
        DEFAULT_GOAL_USD_E6,
        DEFAULT_CARVEOUT_USD_E6,
        false,
    );
    assert_eq!(b, (200_000_000, true));
    let c = goal_adjusted_cap(
        250_000_000,
        248_500_000,
        DEFAULT_GOAL_USD_E6,
        DEFAULT_CARVEOUT_USD_E6,
        b.1,
    );
    assert_eq!(c, (200_000_000, true));

    assert!(!should_halt(151_000_000, 200_000_000, HALT_FRACTION_BPS));
    assert!(should_halt(149_000_000, 200_000_000, HALT_FRACTION_BPS));

    assert_eq!(
        rebalance_swap_e6(45_000_000, 135_000_000, 5_000, 200_000_000, 10_000),
        45_000_000
    );
    assert_eq!(
        rebalance_swap_e6(0, 1_000_000_000, 5_000, 200_000_000, 10_000),
        100_000_000
    );
    assert_eq!(
        plan_sell_20_80_swap_e6(160_000_000, 90_000_000, 250_000_000),
        -110_000_000
    );
    let dep = capped_deposit_raw(
        625_000_000,
        200_000_000,
        80_000_000,
        100_000_000,
        10_000,
        Some(5_000),
    );
    assert_eq!(dep, (625_000_000, 50_000_000));

    assert_eq!(
        book_usd_e6(1_000_000_000, 50_000_000, 80_000_000),
        130_000_000
    );
    assert_eq!(
        spot_split_swap_e6(100_000_000, 20_000_000, 0, 0, 250_000_000),
        -20_000_000
    );
}

#[test]
fn defense_trend_psi_vol_gate_and_churn_brake() {
    let mut tr = TrendState::default();
    let mut p = 100_000_000u64;
    for i in 0..72 {
        tr = update_trend(tr, p, i * 3_600);
        p = p * 995 / 1000;
    }
    assert_eq!(regime(&tr, TREND_BAND_BPS, WARMUP_SECS), Regime::Down);

    let half = blend_fee_level_e12(
        PSI_PRIOR_E12,
        Some(PSI_PRIOR_E12 * 3 / 2),
        PSI_HALF_LIFE_SECS,
    );
    assert!((half as i64 - (PSI_PRIOR_E12 * 5 / 4) as i64).abs() <= 2);
    assert_eq!(
        blend_fee_level_e12(PSI_PRIOR_E12, Some(10_000_000_000), 100_000_000),
        PSI_MAX_E12
    );
    assert_eq!(
        blend_fee_level_e12(PSI_PRIOR_E12, Some(0), 100_000_000),
        PSI_MIN_E12
    );

    let obs = observed_fee_level_e12(600_000, 2_000_000_000, 86_400).unwrap();
    assert!((obs as i64 - 300_000_000).abs() <= 10);

    let gate = auto_max_vol_bps(PSI_PRIOR_E12, DEFAULT_GATE_MARGIN_BPS);
    assert!((320..=332).contains(&gate), "gate={gate}");
    assert!(!vol_gate(Some(320), false, gate, 0));
    assert!(vol_gate(Some(340), false, gate, 0));
    assert!(vol_gate(Some(310), true, gate, 0));
    assert!(!vol_gate(Some(280), true, gate, 0));

    let mut rec = [0i64; MAX_RECENTERS_PER_DAY];
    assert_eq!(check_churn_brake(&rec, 10_000), None);
    record_recenter(&mut rec, 10_000);
    assert_eq!(
        check_churn_brake(&rec, 10_000 + MIN_RECENTER_GAP_SECS - 1),
        Some(BrakeReason::MinRecenterGap)
    );
    assert_eq!(
        check_churn_brake(&rec, 10_000 + MIN_RECENTER_GAP_SECS),
        None
    );
    record_recenter(&mut rec, 15_000);
    record_recenter(&mut rec, 20_000);
    record_recenter(&mut rec, 25_000);
    assert_eq!(
        check_churn_brake(&rec, 30_000),
        Some(BrakeReason::DailyRecenterLimit)
    );

    assert_eq!(
        decide_live(
            true,
            None,
            None,
            true,
            true,
            true,
            false,
            Regime::Down,
            DownPolicy::Aside
        ),
        LiveDecision::Park { derisk: true }
    );

    let mut bars = [PriceBar::default(); MAX_BARS];
    let mut len = 0usize;
    for i in 0..49 {
        let px = if i % 2 == 0 { 100_500_000 } else { 99_500_000 };
        push_bar(&mut bars, &mut len, px, i * BAR_SECS);
    }
    let dv = daily_vol_bps(&bars[..len]).unwrap();
    assert!((440..=540).contains(&dv), "daily_vol_bps={dv}");
}
