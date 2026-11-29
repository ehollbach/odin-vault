use odin_core::defense::DownPolicy;
use odin_core::pda::{oracle_signal_pda, protocol_config_pda, vault_pda};
use odin_core::risk::HARD_CAP_USD_E6;
use odin_core::sha256::sha256;
use odin_core::whirlpool_math::{position_ratio_bps, sqrt_price_to_price_e6};
use odin_core::Pubkey;
use odin_vault::error::VaultError;
use odin_vault::harness::HostSvmHarness;
use odin_vault::instructions::{ix_update_protocol, ix_withdraw};
use odin_vault::sbf::{parse_raw_sbf_buffer_for_test, MAX_PERMITTED_DATA_INCREASE};
use odin_vault::state::{
    AllocationMode, OracleSignal, ProtocolConfig, VaultConfig, VaultState, ORACLE_SIGNAL_LEN,
    PROTOCOL_CONFIG_LEN, VAULT_STATE_LEN,
};

fn sol(amount: f64) -> u64 {
    (amount * 1e9) as u64
}

fn usdc(amount: f64) -> u64 {
    (amount * 1e6) as u64
}

#[test]
fn state_protocol_oracle_and_raw_sbf_input_roundtrip() {
    let cfg = VaultConfig {
        cap_usd_e6: 999_000_000,
        ..Default::default()
    };
    let clamped = cfg.validate_and_clamp().unwrap();
    assert_eq!(clamped.cap_usd_e6, HARD_CAP_USD_E6);

    let proto = ProtocolConfig {
        bump: 255,
        admin: Pubkey::new_from_array([1; 32]),
        charity_treasury: Pubkey::new_from_array([2; 32]),
        founder_treasury: Pubkey::new_from_array([3; 32]),
        protocol_fee_bps: 1_000,
        total_charity_paid_wsol: 111,
        total_charity_paid_usdc: 222,
        total_founder_paid_wsol: 333,
        total_founder_paid_usdc: 444,
        total_charity_paid_usd_e6: 555,
        total_founder_paid_usd_e6: 666,
        total_protocol_fees_usd_e6: 1_221,
        charity_share_bps: 5_000,
        total_gambia_carveout_usd_e6: 25_000_000,
    };
    let mut pbuf = vec![0u8; PROTOCOL_CONFIG_LEN];
    proto.serialize(&mut pbuf).unwrap();
    assert_eq!(ProtocolConfig::deserialize(&pbuf).unwrap(), proto);

    let sig = OracleSignal {
        bump: 254,
        oracle_authority: Pubkey::new_from_array([7; 32]),
        regime: AllocationMode::Sell20_80,
        confidence_bps: 8_750,
        headline_hash: sha256(b"headline-repricing-cycle"),
        shelf_hours: 8,
        published_ts: 1_700_000_000,
        seq: 42,
    };
    let mut obuf = vec![0u8; ORACLE_SIGNAL_LEN];
    sig.serialize(&mut obuf).unwrap();
    assert_eq!(OracleSignal::deserialize(&obuf).unwrap(), sig);

    let st = VaultState {
        bump: 254,
        owner: Pubkey::new_from_array([1; 32]),
        signal_authority: Pubkey::new_from_array([2; 32]),
        whirlpool: Pubkey::new_from_array([3; 32]),
        vault_wsol: Pubkey::new_from_array([4; 32]),
        vault_usdc: Pubkey::new_from_array([5; 32]),
        position_mint: Pubkey::new_from_array([6; 32]),
        has_position: true,
        pos_tick_lower: -23000,
        pos_tick_upper: -21000,
        pos_liquidity: 123_456_789_012,
        pos_opened_ts: 1_700_000_000,
        pos_entry_price_e6: 80_000_000,
        allocation: AllocationMode::Buy80_20,
        last_oracle_seq: 9,
        config: clamped,
        top_exit_state: Default::default(),
        risk_state: Default::default(),
        trend_state: Default::default(),
        fee_tracking: Default::default(),
        recenters: [10, 20, 30, 40],
        total_enters: 3,
        total_recenters: 4,
        total_swaps: 5,
        total_top_exits: 1,
        last_crank_ts: 1_700_005_000,
        staked_jitosol_amount: 1_000_000_000,
        staked_wsol_principal_lamports: 1_000_000_000,
        total_jito_yield_lamports: 50_000_000,
        gambia_carveout_paid_usd_e6: 25_000_000,
        last_voted_dao_epoch: 1,
    };
    let mut buf = vec![0u8; VAULT_STATE_LEN];
    st.serialize(&mut buf).unwrap();
    assert_eq!(VaultState::deserialize(&buf).unwrap(), st);

    let mut sbf_buf = Vec::new();
    sbf_buf.extend_from_slice(&2u64.to_le_bytes());
    sbf_buf.push(0xff);
    sbf_buf.push(1);
    sbf_buf.push(1);
    sbf_buf.push(0);
    sbf_buf.extend_from_slice(&[0u8; 4]);
    sbf_buf.extend_from_slice(&[0xAA; 32]);
    sbf_buf.extend_from_slice(&[0xBB; 32]);
    sbf_buf.extend_from_slice(&42u64.to_le_bytes());
    sbf_buf.extend_from_slice(&5u64.to_le_bytes());
    sbf_buf.extend_from_slice(b"hello");
    sbf_buf.extend_from_slice(&vec![0u8; MAX_PERMITTED_DATA_INCREASE]);
    sbf_buf.extend_from_slice(&[0u8; 3]);
    sbf_buf.extend_from_slice(&0u64.to_le_bytes());
    sbf_buf.push(0);
    sbf_buf.extend_from_slice(&[0u8; 7]);
    let ix = [5u8, 1u8];
    sbf_buf.extend_from_slice(&(ix.len() as u64).to_le_bytes());
    sbf_buf.extend_from_slice(&ix);
    let prog = [0xCC; 32];
    sbf_buf.extend_from_slice(&prog);

    let parsed = parse_raw_sbf_buffer_for_test(&sbf_buf).unwrap();
    assert_eq!(parsed.num_accounts, 2);
    assert_eq!(parsed.ix_data, &ix);
    assert_eq!(parsed.program_id, Pubkey(prog));
}

#[test]
fn security_signal_authority_and_treasury_guards() {
    let mut h = HostSvmHarness::new(usdc(100.0), 4, 1_700_000_000);
    let (owner, owner_wsol, owner_usdc) = h.create_wallet(sol(5.0), usdc(500.0));
    let (signal, sig_wsol, sig_usdc) = h.create_wallet(sol(1.0), usdc(10.0));
    let (attacker, _, att_usdc) = h.create_wallet(sol(1.0), usdc(0.0));

    let vault_pda = h.init_vault(owner, signal, VaultConfig::default()).unwrap();
    h.deposit(owner, owner_wsol, owner_usdc, sol(1.0), usdc(100.0))
        .unwrap();

    // Signal authority signing as slot 0 is strictly rejected with UnauthorizedOwner
    assert_eq!(
        h.withdraw(owner, signal, owner_wsol, owner_usdc, 0, usdc(10.0), false),
        Err(VaultError::UnauthorizedOwner)
    );
    assert_eq!(
        h.withdraw(owner, signal, sig_wsol, sig_usdc, 0, usdc(10.0), false),
        Err(VaultError::UnauthorizedOwner)
    );
    assert_eq!(
        h.rotate_signal(owner, signal, attacker),
        Err(VaultError::UnauthorizedOwner)
    );
    assert_eq!(
        h.set_oracle_subscription(owner, signal, attacker, 5_000),
        Err(VaultError::UnauthorizedOwner)
    );
    assert_eq!(
        h.reset_halt(owner, signal),
        Err(VaultError::UnauthorizedOwner)
    );

    // Owner passing attacker's token account as withdraw destination is strictly rejected
    let (_att_wsol, _) = (attacker, att_usdc);
    let (att_wsol_ata, _, _) = {
        let (a, w, u) = h.create_wallet(0, 0);
        (w, u, a)
    };
    assert_eq!(
        h.withdraw(owner, owner, att_wsol_ata, att_usdc, 0, usdc(10.0), false),
        Err(VaultError::InvalidTokenAccount)
    );

    // Anonymous attacker cannot call bottom or pass vol on crank
    assert_eq!(
        h.call_bottom(owner, attacker, AllocationMode::Buy80_20),
        Err(VaultError::UnauthorizedSignal)
    );
    assert_eq!(
        h.crank(owner, attacker, true, Some(450)),
        Err(VaultError::UnauthorizedSignal)
    );

    // Protocol fee ceiling (20% max) cannot be bypassed by admin
    let admin = h.admin;
    let bad_proto_ix =
        ix_update_protocol(h.program_id, admin, h.charity_treasury, h.founder_treasury, 5_000)
            .unwrap();
    assert_eq!(
        h.execute_ix(&bad_proto_ix, &[&admin]),
        Err(VaultError::InvalidProtocolConfig)
    );
    let unauth_proto_ix =
        ix_update_protocol(h.program_id, attacker, attacker, attacker, 1_000).unwrap();
    assert_eq!(
        h.execute_ix(&unauth_proto_ix, &[&attacker]),
        Err(VaultError::UnauthorizedOwner)
    );

    // Owner rotates signal key -> old rejected, new works
    let (new_sig, _, _) = h.create_wallet(sol(1.0), 0);
    h.rotate_signal(owner, owner, new_sig).unwrap();
    assert_eq!(
        h.call_bottom(owner, signal, AllocationMode::Buy80_20),
        Err(VaultError::UnauthorizedSignal)
    );
    h.call_bottom(owner, new_sig, AllocationMode::Buy80_20)
        .unwrap();
    assert_eq!(h.read_vault(&vault_pda).signal_authority, new_sig);

    // Withdraw with close_lp rejects fake charity treasury
    let st = h.read_vault(&vault_pda);
    let (ta0, _, ta2) = h.tick_arrays_for_whirlpool();
    let bad_withdraw = ix_withdraw(
        h.program_id,
        owner,
        owner,
        st.vault_wsol,
        st.vault_usdc,
        owner_wsol,
        owner_usdc,
        h.whirlpool,
        u64::MAX,
        u64::MAX,
        true,
        Some((
            attacker, // spoofed charity treasury!
            h.founder_treasury,
            h.pool_vault_a,
            h.pool_vault_b,
            st.position_mint,
            ta0,
            ta2,
        )),
    )
    .unwrap();
    assert_eq!(
        h.execute_ix(&bad_withdraw, &[&owner]),
        Err(VaultError::InvalidFeeTreasury)
    );

    h.withdraw(owner, owner, owner_wsol, owner_usdc, u64::MAX, u64::MAX, true)
        .unwrap();
    assert!(!h.read_vault(&vault_pda).has_position);
}

#[test]
fn shelf_8h_top_exit_sells_into_20_80_protects_60pct_and_splits_fees_50_50() {
    let mut h = HostSvmHarness::new(usdc(80.0), 4, 1_700_000_000);
    let (owner, owner_wsol, owner_usdc) = h.create_wallet(sol(5.0), usdc(500.0));
    let (signal, _, _) = h.create_wallet(sol(2.0), 0);

    let cfg = VaultConfig {
        cap_usd_e6: HARD_CAP_USD_E6,
        top_arm_gain_bps: 250,
        top_trail_bps: 100,
        top_min_trail_bps: 35,
        top_shelf_duration_secs: 28_800,
        halt_fraction_bps: 5_000,
        ..Default::default()
    };

    let vault_pda = h.init_vault(owner, signal, cfg).unwrap();
    h.deposit(owner, owner_wsol, owner_usdc, sol(1.5625), usdc(125.0))
        .unwrap(); // $250

    // 1. Signal calls bottom in Buy80_20 at $80.00
    h.call_bottom(owner, signal, AllocationMode::Buy80_20)
        .unwrap();
    let st = h.read_vault(&vault_pda);
    assert!(st.has_position);
    assert_eq!(st.allocation, AllocationMode::Buy80_20);
    let wp = h.read_whirlpool();
    let (ra, rb) = position_ratio_bps(wp.sqrt_price, st.pos_tick_lower, st.pos_tick_upper).unwrap();
    assert!((ra as i32 - 8000).abs() <= 100, "Buy80_20 ratio={ra}/{rb}");

    // Accrue $4.00 of AMM LP fees while riding rally
    h.accrue_lp_fees(&st.position_mint, 0, usdc(4.0));

    // 2. Price bids up to $82.20 (+2.75% -> arms shelf top detector!) then peaks at $84.00
    h.advance_clock(1_800);
    h.set_market_price_e6(usdc(82.20));
    let (anon, _, _) = h.create_wallet(sol(1.0), 0);
    h.crank(owner, anon, false, None).unwrap();
    assert!(h.read_vault(&vault_pda).top_exit_state.armed);

    h.advance_clock(1_800);
    h.set_market_price_e6(usdc(84.00));
    h.crank(owner, anon, false, None).unwrap();
    assert!(
        h.read_vault(&vault_pda)
            .top_exit_state
            .peak_price_e6
            .abs_diff(usdc(84.00))
            <= 2
    );

    // 3. Early chop (-0.50% to $83.58) stays armed while trail = 100 bps
    h.advance_clock(600);
    h.set_market_price_e6(usdc(83.58));
    h.crank(owner, anon, false, None).unwrap();
    assert!(!h.read_vault(&vault_pda).top_exit_state.shelf_exit_locked);

    // 4. Advance 8h across flat plateau -> trail decays 100 bps -> 35 bps ($83.706 stop) -> captures top!
    h.advance_clock(28_800);
    h.crank(owner, anon, false, None).unwrap();

    let st_sold = h.read_vault(&vault_pda);
    assert!(st_sold.top_exit_state.shelf_exit_locked);
    assert_eq!(st_sold.allocation, AllocationMode::Sell20_80);
    assert_eq!(st_sold.total_top_exits, 1);
    assert!(st_sold.has_position);

    // Verify 50/50 charity & founder fee split paid on harvested LP fees + positive alpha!
    let proto = h.read_protocol();
    let charity_usdc_bal = h.token_balance(&h.charity_usdc);
    let founder_usdc_bal = h.token_balance(&h.founder_usdc);
    assert!(charity_usdc_bal > 0 && founder_usdc_bal > 0);
    assert_eq!(charity_usdc_bal, proto.total_charity_paid_usdc);
    assert_eq!(founder_usdc_bal, proto.total_founder_paid_usdc);
    assert!(
        (founder_usdc_bal as i64 - charity_usdc_bal as i64).abs() <= 2,
        "50/50 split must match: charity={charity_usdc_bal}, founder={founder_usdc_bal}"
    );
    assert_eq!(
        st_sold.fee_tracking.total_charity_paid_usd_e6,
        proto.total_charity_paid_usd_e6
    );
    assert_eq!(
        st_sold.fee_tracking.total_founder_paid_usd_e6,
        proto.total_founder_paid_usd_e6
    );

    // Verify >= 58% pure protected USDC sits idle in vault_usdc and ~0 idle wSOL
    let idle_usdc = h.token_balance(&st_sold.vault_usdc);
    let idle_wsol = h.token_balance(&st_sold.vault_wsol);
    let book_at_top = h.vault_book_e6(&vault_pda);
    assert!(
        idle_usdc * 100 >= book_at_top * 58,
        "expected >=58% pure idle USDC, got {} / {}",
        idle_usdc,
        book_at_top
    );
    assert!(idle_wsol < sol(0.02));

    // 5. Crash to $65.00! Subsequent cranks stay locked and never buy back into the dump
    h.advance_clock(3_600);
    h.set_market_price_e6(usdc(72.00));
    h.crank(owner, anon, false, None).unwrap();
    h.advance_clock(3_600);
    h.set_market_price_e6(usdc(65.00));
    h.crank(owner, anon, false, None).unwrap();

    let st_crash = h.read_vault(&vault_pda);
    assert!(st_crash.top_exit_state.shelf_exit_locked);
    assert_eq!(st_crash.position_mint, st_sold.position_mint);
    let book_at_65 = h.vault_book_e6(&vault_pda);
    assert!(
        book_at_65 > usdc(235.0),
        "protected 20/80 should preserve >$235 at $65 crash, got ${:.2}",
        book_at_65 as f64 / 1e6
    );

    // 6. Next bottom call clears shelf lock and enters 50/50 LP
    h.call_bottom(owner, signal, AllocationMode::Hodl50_50)
        .unwrap();
    let st_bottom = h.read_vault(&vault_pda);
    assert!(!st_bottom.top_exit_state.shelf_exit_locked);
    assert_eq!(st_bottom.allocation, AllocationMode::Hodl50_50);
}

#[test]
fn cat_nft_carveout_250_to_200_and_hard_cap_enforced() {
    let mut h = HostSvmHarness::new(usdc(100.0), 4, 1_700_000_000);
    let (owner, owner_wsol, owner_usdc) = h.create_wallet(sol(10.0), usdc(1_000.0));
    let (signal, _, _) = h.create_wallet(sol(2.0), 0);

    let cfg = VaultConfig {
        cap_usd_e6: 900_000_000,
        top_arm_gain_bps: 0,
        ..Default::default()
    };

    let vault_pda = h.init_vault(owner, signal, cfg).unwrap();
    assert_eq!(h.read_vault(&vault_pda).config.cap_usd_e6, HARD_CAP_USD_E6);

    // Deposit $245 (1.225 SOL + $122.50 USDC)
    h.deposit(owner, owner_wsol, owner_usdc, sol(1.225), usdc(122.5))
        .unwrap();
    h.call_bottom(owner, signal, AllocationMode::Hodl50_50)
        .unwrap();

    // Accrue $12 LP fees so net post-10%-fee book crosses $250 (~$255.80)
    let pos_mint = h.read_vault(&vault_pda).position_mint;
    h.accrue_lp_fees(&pos_mint, 0, usdc(12.0));
    h.advance_clock(3_600);
    h.crank(owner, signal, true, None).unwrap();

    let st = h.read_vault(&vault_pda);
    assert!(st.risk_state.goal_reached);

    // Re-enter -> LP cap reduces to $200 and $50 pure USDC is carved out idle for Minimal Cat NFT!
    h.call_bottom(owner, signal, AllocationMode::Hodl50_50)
        .unwrap();
    let st2 = h.read_vault(&vault_pda);
    let wp = h.read_whirlpool();
    let pos = h.read_position(&st2.position_mint).unwrap();
    let (pa, pb) = odin_core::whirlpool_math::position_amounts(
        pos.liquidity,
        wp.sqrt_price,
        pos.tick_lower_index,
        pos.tick_upper_index,
    )
    .unwrap();
    let lp_val = odin_core::risk::book_usd_e6(pa, pb, sqrt_price_to_price_e6(wp.sqrt_price));
    assert!(lp_val <= usdc(200.5), "LP cap must be $200, got ${:.2}", lp_val as f64 / 1e6);

    let free_usdc = h.token_balance(&st2.vault_usdc);
    assert!(
        free_usdc >= usdc(49.5),
        "at least $50 USDC carved out idle for Minimal Cat NFT, got ${:.2}",
        free_usdc as f64 / 1e6
    );
}

#[test]
fn loss_halt_charges_zero_protocol_fee_sweeps_usdc_and_requires_owner_reset() {
    let mut h = HostSvmHarness::new(usdc(100.0), 4, 1_700_000_000);
    let (owner, owner_wsol, owner_usdc) = h.create_wallet(sol(5.0), usdc(500.0));
    let (signal, _, _) = h.create_wallet(sol(2.0), 0);

    let cfg = VaultConfig {
        cap_usd_e6: usdc(200.0),
        halt_fraction_bps: 7_500,
        halt_to_usdc: true,
        top_arm_gain_bps: 0,
        ..Default::default()
    };

    let vault_pda = h.init_vault(owner, signal, cfg).unwrap();
    h.deposit(owner, owner_wsol, owner_usdc, sol(1.0), usdc(100.0))
        .unwrap();
    h.call_bottom(owner, signal, AllocationMode::Buy80_20)
        .unwrap();

    // Crash to $60 -> <75% floor -> halt fires, zero fees charged on losses!
    h.advance_clock(3_600);
    h.set_market_price_e6(usdc(60.0));
    h.crank(owner, signal, true, None).unwrap();

    let st = h.read_vault(&vault_pda);
    let proto = h.read_protocol();
    assert!(st.risk_state.halted);
    assert!(!st.has_position);
    assert_eq!(h.token_balance(&st.vault_wsol), 0, "halt_to_usdc leaves 0 dust lamports");
    assert_eq!(proto.total_protocol_fees_usd_e6, 0, "zero protocol fee when unprofitable");
    assert_eq!(proto.total_charity_paid_usd_e6, 0);
    assert_eq!(proto.total_founder_paid_usd_e6, 0);

    assert_eq!(
        h.crank(owner, signal, true, None),
        Err(VaultError::VaultHalted)
    );
    assert_eq!(
        h.call_bottom(owner, signal, AllocationMode::Hodl50_50),
        Err(VaultError::VaultHalted)
    );

    assert_eq!(h.reset_halt(owner, signal), Err(VaultError::UnauthorizedOwner));
    h.reset_halt(owner, owner).unwrap();
    assert!(!h.read_vault(&vault_pda).risk_state.halted);
    h.call_bottom(owner, signal, AllocationMode::Hodl50_50)
        .unwrap();
    assert!(h.read_vault(&vault_pda).has_position);
}

#[test]
fn odin_oracle_signal_drives_subscribed_multi_tenant_vaults() {
    let mut h = HostSvmHarness::new(usdc(85.0), 4, 1_700_000_000);
    let (oracle_auth, _, _) = h.create_wallet(sol(2.0), 0);
    let (oracle_pda, _) = oracle_signal_pda(&h.program_id, &oracle_auth).unwrap();

    let (alice, a_wsol, a_usdc) = h.create_wallet(sol(5.0), usdc(500.0));
    let (bob, b_wsol, b_usdc) = h.create_wallet(sol(5.0), usdc(500.0));
    let (sig_a, _, _) = h.create_wallet(sol(2.0), 0);
    let (sig_b, _, _) = h.create_wallet(sol(2.0), 0);

    // Alice subscribes to Odin headline OracleSignal; Bob stays standalone (subscribed_oracle = ZERO)
    let cfg_a = VaultConfig {
        subscribed_oracle: oracle_pda,
        min_oracle_confidence_bps: 7_000,
        top_arm_gain_bps: 0,
        ..Default::default()
    };

    let cfg_b = VaultConfig {
        top_arm_gain_bps: 0,
        ..Default::default()
    };

    let va = h.init_vault(alice, sig_a, cfg_a).unwrap();
    let vb = h.init_vault(bob, sig_b, cfg_b).unwrap();

    h.deposit(alice, a_wsol, a_usdc, sol(1.5), usdc(120.0)).unwrap();
    h.deposit(bob, b_wsol, b_usdc, sol(1.5), usdc(120.0)).unwrap();

    // 1. Low confidence headline signal (5000 < 7000 threshold) is ignored by Alice's vault
    let hash1 = sha256(b"uncertain macro rumor");
    h.publish_oracle_signal(oracle_auth, AllocationMode::Buy80_20, 5_000, hash1, 8)
        .unwrap();
    let (anon, _, _) = h.create_wallet(sol(1.0), 0);
    h.crank(alice, anon, false, None).unwrap();
    assert_eq!(h.read_vault(&va).allocation, AllocationMode::Flat);
    assert!(!h.read_vault(&va).has_position);

    // 2. High confidence Odin headline signal (8500 >= 7000) calls Buy80_20 -> Alice enters automatically!
    let hash2 = sha256(b"cpi-soft-etf-inflow-bottom");
    h.publish_oracle_signal(oracle_auth, AllocationMode::Buy80_20, 8_500, hash2, 6)
        .unwrap();
    h.crank(alice, anon, false, None).unwrap();
    let st_a = h.read_vault(&va);
    assert!(st_a.has_position);
    assert_eq!(st_a.allocation, AllocationMode::Buy80_20);
    assert_eq!(st_a.last_oracle_seq, 2);
    assert_eq!(st_a.config.top_shelf_duration_secs, 6 * 3_600);
    // Bob remains independent & untouched
    assert_eq!(h.read_vault(&vb).allocation, AllocationMode::Flat);

    // 3. SOL rallies to $92 (+8.2%), Odin publishes Sell20_80 headline top signal!
    h.advance_clock(3_600);
    h.set_market_price_e6(usdc(92.0));
    let hash3 = sha256(b"euphoria-exhaustion-top");
    h.publish_oracle_signal(oracle_auth, AllocationMode::Sell20_80, 9_200, hash3, 8)
        .unwrap();
    h.crank(alice, anon, false, None).unwrap();

    let st_a2 = h.read_vault(&va);
    assert_eq!(st_a2.allocation, AllocationMode::Sell20_80);
    assert!(st_a2.top_exit_state.shelf_exit_locked);
    assert_eq!(st_a2.total_top_exits, 1);
    let proto = h.read_protocol();
    assert!(
        proto.total_charity_paid_usd_e6 > 0 && proto.total_founder_paid_usd_e6 > 0,
        "positive top-capture alpha splits 50/50 charity/founder"
    );

    // 4. Staker can still call their own bottom independently via signal_authority!
    h.set_market_price_e6(usdc(74.0));
    h.call_bottom(alice, sig_a, AllocationMode::Hodl50_50)
        .unwrap();
    assert!(!h.read_vault(&va).top_exit_state.shelf_exit_locked);
    assert_eq!(h.read_vault(&va).allocation, AllocationMode::Hodl50_50);
}

#[test]
fn multi_tenant_isolation_and_churn_brake() {
    let mut h = HostSvmHarness::new(usdc(100.0), 4, 1_700_000_000);
    let (alice, a_wsol, a_usdc) = h.create_wallet(sol(5.0), usdc(500.0));
    let (bob, b_wsol, b_usdc) = h.create_wallet(sol(5.0), usdc(500.0));
    let (sig_a, _, _) = h.create_wallet(sol(2.0), 0);
    let (sig_b, _, _) = h.create_wallet(sol(2.0), 0);

    let cfg = VaultConfig {
        half_width_bps: 400,
        top_arm_gain_bps: 0,
        down_policy: DownPolicy::Off,
        ..Default::default()
    };

    let va = h.init_vault(alice, sig_a, cfg).unwrap();
    let vb = h.init_vault(bob, sig_b, cfg).unwrap();
    assert_ne!(va, vb);
    assert_eq!(vault_pda(&h.program_id, &alice).unwrap().0, va);
    assert!(protocol_config_pda(&h.program_id).is_ok());

    h.deposit(alice, a_wsol, a_usdc, sol(1.0), usdc(100.0)).unwrap();
    h.deposit(bob, b_wsol, b_usdc, sol(1.5), usdc(50.0)).unwrap();

    assert_eq!(
        h.call_bottom(bob, sig_a, AllocationMode::Hodl50_50),
        Err(VaultError::UnauthorizedSignal)
    );

    h.call_bottom(alice, sig_a, AllocationMode::Hodl50_50)
        .unwrap();

    h.set_market_price_e6(usdc(110.0));
    h.advance_clock(100);
    let pos_before = h.read_vault(&va).position_mint;
    h.crank(alice, sig_a, true, None).unwrap();
    let pos_after_1 = h.read_vault(&va).position_mint;
    assert_ne!(pos_before, pos_after_1);

    h.set_market_price_e6(usdc(125.0));
    h.advance_clock(100);
    h.crank(alice, sig_a, true, None).unwrap();
    assert_eq!(h.read_vault(&va).position_mint, pos_after_1);

    for i in 2..=4 {
        h.advance_clock(3_600);
        let next_px = 125.0 + (i as f64) * 15.0;
        h.set_market_price_e6(usdc(next_px));
        h.crank(alice, sig_a, true, None).unwrap();
        assert_eq!(h.read_vault(&va).total_recenters, i);
    }

    h.advance_clock(3_600);
    h.set_market_price_e6(usdc(220.0));
    let pos_4 = h.read_vault(&va).position_mint;
    h.crank(alice, sig_a, true, None).unwrap();
    assert_eq!(h.read_vault(&va).position_mint, pos_4);
}
