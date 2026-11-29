//! Pure `no_std` hard risk limits, `$250 -> $200` Cat-NFT goal carve-out, swap/deposit sizing,
//! 80/20 incoming-capital profit split (80% originating wallet / 20% DAO tip-out), and charity/founder fee split math.

use crate::whirlpool_math::SOL_DECIMALS;

/// Compile-time $250 micro-USDC hard cap ceiling (user cap can only lower this, never raise it).
pub const HARD_CAP_USD_E6: u64 = 250_000_000;
/// Starting reference book for the `$175 -> $250` fun-money POC journey (`$175.00`).
pub const POC_START_BOOK_USD_E6: u64 = 175_000_000;
/// 75.00% loss-halt circuit breaker threshold (`7_500` bps).
pub const HALT_FRACTION_BPS: u16 = 7_500;
pub const DEFAULT_GOAL_USD_E6: u64 = 250_000_000;
pub const DEFAULT_CARVEOUT_USD_E6: u64 = 50_000_000;
/// `$25.00` (`25_000_000` micro-USDC) sent to The Gambia charity treasury upon completing the
/// `$175 -> $250` POC journey (50% of the `$50` `$250 -> $200` goal carve-out).
pub const GAMBIA_POC_PAYOUT_USD_E6: u64 = 25_000_000;
pub const MIN_SWAP_USD_E6: u64 = 1_000_000;

/// Default 10% (`1_000` bps) performance fee ONLY on realized profits during the `$175 -> $250` fun-money POC.
pub const DEFAULT_PROTOCOL_FEE_BPS: u16 = 1_000;
/// Compile-time ceiling on protocol performance fee (`2_000` bps = 20%).
pub const MAX_PROTOCOL_FEE_BPS: u16 = 2_000;
/// 80% (`8_000` bps) of incoming capital profits go back to the originating wallet.
pub const ORIGINATING_WALLET_PROFIT_SHARE_BPS: u16 = 8_000;
/// 20% (`2_000` bps) of incoming capital profits tip out to the DAO so the DAO always gets tipped out.
pub const DAO_PROFIT_TIP_BPS: u16 = 2_000;
/// 50/50 charity/founder fee split (`5_000` bps = 50% to charity, `5_000` bps = 50% to founder) for the fun-money POC.
pub const FUN_MONEY_CHARITY_SHARE_BPS: u16 = 5_000;
/// 80/20 real-launch split with actual capital (`8_000` bps = 80% of fees to charitable off-chain locations,
/// `2_000` bps = 20% to founder/operations).
pub const REAL_LAUNCH_CHARITY_SHARE_BPS: u16 = 8_000;

/// Fibonacci denominator `89` ($F_{11} = 89$, where $1/89 = 0.011235955056179775\dots$ encodes the Fibonacci sequence).
pub const DAO_FIBONACCI_DENOMINATOR: u64 = 89;
/// Numerator `10^8` (`100_000_000`) for initial DAO token supply: $\frac{1}{89} \times 10^8 \approx 1,123,595.505618$ tokens.
pub const DAO_INITIAL_SUPPLY_NUMERATOR_TOKENS: u64 = 100_000_000;
/// Founder initial token allocation (`1_000_000` whole tokens = exactly $89.000000\%$ of $\frac{1}{89} \times 10^8$).
pub const DAO_FOUNDER_INITIAL_TOKENS: u64 = 1_000_000;
/// Default SPL Token decimals for the Charity Benefactor DAO governance token (`6` decimals).
pub const DAO_TOKEN_DECIMALS: u8 = 6;

/// Returns `(total_supply_raw, founder_raw, dao_reserve_raw)` scaled to `decimals` (`<= 9`):
/// - `total_supply_raw` = $\lfloor \frac{10^8 \times 10^{\text{decimals}}}{89} \rfloor$
/// - `founder_raw`      = $1\_000\_000 \times 10^{\text{decimals}}$ (`89.0%` of total supply)
/// - `dao_reserve_raw`  = `total_supply_raw - founder_raw` (`11.0%` of total supply for the Charity DAO reserve)
pub const fn dao_initial_token_allocation_raw(decimals: u8) -> (u64, u64, u64) {
    let d = if decimals > 9 { 9 } else { decimals };
    let scale = 10u128.pow(d as u32);
    let total = ((DAO_INITIAL_SUPPLY_NUMERATOR_TOKENS as u128) * scale
        / (DAO_FIBONACCI_DENOMINATOR as u128)) as u64;
    let founder = ((DAO_FOUNDER_INITIAL_TOKENS as u128) * scale) as u64;
    let reserve = total.saturating_sub(founder);
    (total, founder, reserve)
}

const LAMPORTS_PER_SOL: u128 = 10u128.pow(SOL_DECIMALS as u32);

/// Normalizes `charity_share_bps`: `0` defaults to `FUN_MONEY_CHARITY_SHARE_BPS` (`5_000` = 50/50),
/// and values above `10_000` are clamped to `10_000`.
pub const fn effective_charity_share_bps(charity_share_bps: u16) -> u16 {
    if charity_share_bps == 0 {
        FUN_MONEY_CHARITY_SHARE_BPS
    } else if charity_share_bps > 10_000 {
        10_000
    } else {
        charity_share_bps
    }
}

/// Splits `profit_amount` by `fee_bps` (`<= MAX_PROTOCOL_FEE_BPS`), then atomically splits
/// between `charity_treasury` and `founder_treasury` according to `charity_share_bps`
/// (`5_000` = 50/50 for fun-money POC; `2_000` = 80/20 founder/charity for real launch).
/// Returns `(total_fee, charity_share, founder_share)`. Zero fee when `profit_amount == 0`.
pub const fn split_protocol_fee_with_share(
    profit_amount: u64,
    fee_bps: u16,
    charity_share_bps: u16,
) -> (u64, u64, u64) {
    if profit_amount == 0 || fee_bps == 0 {
        return (0, 0, 0);
    }
    let clamped = if fee_bps > MAX_PROTOCOL_FEE_BPS {
        MAX_PROTOCOL_FEE_BPS
    } else {
        fee_bps
    };
    let share = effective_charity_share_bps(charity_share_bps) as u128;
    let total_fee = ((profit_amount as u128) * (clamped as u128) / 10_000) as u64;
    let charity = ((total_fee as u128) * share / 10_000) as u64;
    let founder = total_fee - charity;
    (total_fee, charity, founder)
}

/// Splits `profit_amount` by `fee_bps` (`<= MAX_PROTOCOL_FEE_BPS`), then atomically splits
/// 50% charity (`charity = total_fee / 2`) and 50% founder (`founder = total_fee - charity`).
/// Returns `(total_fee, charity_share, founder_share)`. Zero fee when `profit_amount == 0`.
pub const fn split_protocol_fee(profit_amount: u64, fee_bps: u16) -> (u64, u64, u64) {
    split_protocol_fee_with_share(profit_amount, fee_bps, FUN_MONEY_CHARITY_SHARE_BPS)
}

/// Splits incoming capital realized `profit_amount` 80/20 between the originating wallet (`80%` = `8_000` bps)
/// and the DAO tip-out (`20%` = `2_000` bps = `DAO_PROFIT_TIP_BPS`) so the DAO always gets tipped out.
/// Returns `(originating_wallet_profit, dao_tip_amount)`.
pub const fn split_incoming_capital_profit(profit_amount: u64) -> (u64, u64) {
    if profit_amount == 0 {
        return (0, 0);
    }
    let dao_tip = ((profit_amount as u128) * (DAO_PROFIT_TIP_BPS as u128) / 10_000) as u64;
    let originating_wallet = profit_amount.saturating_sub(dao_tip);
    (originating_wallet, dao_tip)
}

/// Computes the one-time `$25` Gambia charity disbursement from `carveout_e6` when the `$175 -> $250`
/// POC goal is reached (`50%` of `carveout_e6` in fun-money 50/50 mode, capped at `GAMBIA_POC_PAYOUT_USD_E6`
/// and available idle USDC).
pub const fn gambia_poc_carveout_payout_e6(
    carveout_e6: u64,
    charity_share_bps: u16,
    available_usdc_e6: u64,
) -> u64 {
    let share = effective_charity_share_bps(charity_share_bps) as u128;
    let target = ((carveout_e6 as u128) * share / 10_000) as u64;
    let capped = if target > GAMBIA_POC_PAYOUT_USD_E6 {
        GAMBIA_POC_PAYOUT_USD_E6
    } else {
        target
    };
    if capped > available_usdc_e6 {
        available_usdc_e6
    } else {
        capped
    }
}

/// Converts wrapped SOL `wsol_lamports` deposited into Jito's stake pool into minted `JitoSOL`
/// pool tokens at `(pool_total_lamports, pool_token_supply)`.
pub const fn jitosol_for_deposit_lamports(
    wsol_lamports: u64,
    pool_total_lamports: u64,
    pool_token_supply: u64,
) -> u64 {
    if wsol_lamports == 0 {
        return 0;
    }
    if pool_total_lamports == 0 || pool_token_supply == 0 {
        return wsol_lamports;
    }
    ((wsol_lamports as u128) * (pool_token_supply as u128) / (pool_total_lamports as u128)) as u64
}

/// Values `jitosol_amount` in underlying SOL lamports using the Jito Stake Pool exchange rate
/// `(pool_total_lamports, pool_token_supply)`.
pub const fn lamports_for_jitosol(
    jitosol_amount: u64,
    pool_total_lamports: u64,
    pool_token_supply: u64,
) -> u64 {
    if jitosol_amount == 0 {
        return 0;
    }
    if pool_total_lamports == 0 || pool_token_supply == 0 {
        return jitosol_amount;
    }
    ((jitosol_amount as u128) * (pool_total_lamports as u128) / (pool_token_supply as u128)) as u64
}

/// Computes accrued Jito validator + MEV staking yield in lamports above `principal_lamports`.
pub const fn jito_accrued_yield_lamports(
    jitosol_amount: u64,
    principal_lamports: u64,
    pool_total_lamports: u64,
    pool_token_supply: u64,
) -> u64 {
    let current_lamports =
        lamports_for_jitosol(jitosol_amount, pool_total_lamports, pool_token_supply);
    current_lamports.saturating_sub(principal_lamports)
}

/// Effective cap in micro-USDC: clamps requested cap to `(0, HARD_CAP_USD_E6]`; `0` defaults to `HARD_CAP_USD_E6`.
pub const fn effective_cap_e6(requested_e6: u64) -> u64 {
    if requested_e6 == 0 || requested_e6 > HARD_CAP_USD_E6 {
        HARD_CAP_USD_E6
    } else {
        requested_e6
    }
}

/// Goal carve-out: compounds at `cap_e6` until `book_e6 >= goal_e6` (latched once reached),
/// then permanently reduces active deployment cap by `carveout_e6` (`$250 -> $200`, keeping
/// `$50 USDC` free in vault for the Minimal Cat NFT while compounding the remaining `$200`).
pub const fn goal_adjusted_cap(
    cap_e6: u64,
    book_e6: u64,
    goal_e6: u64,
    carveout_e6: u64,
    already_reached: bool,
) -> (u64, bool) {
    if goal_e6 == 0 {
        return (cap_e6, false);
    }
    let reached = already_reached || book_e6 >= goal_e6;
    let active = if reached {
        cap_e6.saturating_sub(carveout_e6)
    } else {
        cap_e6
    };
    (active, reached)
}

/// Clamps deployment fraction in bps to `(0, 10_000]`, defaulting `0` to `10_000` (100%).
pub const fn clamp_deploy_frac_bps(deploy_frac_bps: u16) -> u16 {
    if deploy_frac_bps == 0 || deploy_frac_bps > 10_000 {
        10_000
    } else {
        deploy_frac_bps
    }
}

/// Values `(wsol_lamports, usdc_micros)` in micro-USDC at `price_e6` (`$1` = `1_000_000`).
pub fn book_usd_e6(wsol_lamports: u64, usdc_micros: u64, price_e6: u64) -> u64 {
    let sol_usd = (wsol_lamports as u128) * (price_e6 as u128) / LAMPORTS_PER_SOL;
    (sol_usd + usdc_micros as u128).min(u64::MAX as u128) as u64
}

/// Rebalance swap in micro-USDC (`> 0` buys SOL with USDC, `< 0` sells SOL for USDC)
/// to fund `min(total_usd * deploy_frac, cap_e6)` at `ratio_a_bps`.
/// Only the deficit is traded; surplus above target deployment is left untouched.
pub fn rebalance_swap_e6(
    sol_usd_e6: u64,
    usdc_e6: u64,
    ratio_a_bps: u16,
    cap_e6: u64,
    deploy_frac_bps: u16,
) -> i64 {
    let frac = clamp_deploy_frac_bps(deploy_frac_bps) as u128;
    let r = ratio_a_bps.min(10_000) as u128;
    let total = sol_usd_e6 as u128 + usdc_e6 as u128;
    let deploy = (total * frac / 10_000).min(cap_e6 as u128);
    let need_sol = deploy * r / 10_000;
    let need_usdc = deploy - need_sol;

    let sol_u = sol_usd_e6 as u128;
    let usdc_u = usdc_e6 as u128;
    let cap_u = cap_e6 as u128;

    if sol_u < need_sol {
        let swap = (need_sol - sol_u).min(usdc_u).min(cap_u);
        return swap.min(i64::MAX as u128) as i64;
    }
    if usdc_u < need_usdc {
        let swap = (need_usdc - usdc_u).min(sol_u).min(cap_u);
        return -(swap.min(i64::MAX as u128) as i64);
    }
    0
}

/// Swap plan for `Sell20_80` defensive posture:
/// 40% of `min(book, active_cap_e6)` in symmetric 50/50 Whirlpool LP (`20% SOL + 20% USDC`),
/// and 60% held pure idle USDC in `vault_usdc` (zero excess idle SOL exposed to downside retrace).
pub fn plan_sell_20_80_swap_e6(sol_usd_e6: u64, usdc_e6: u64, active_cap_e6: u64) -> i64 {
    let total = sol_usd_e6 as u128 + usdc_e6 as u128;
    let lp_deploy = total.min(active_cap_e6 as u128) * 4_000 / 10_000;
    let need_sol = lp_deploy / 2;
    let sol_u = sol_usd_e6 as u128;
    let usdc_u = usdc_e6 as u128;

    if sol_u < need_sol {
        let swap = (need_sol - sol_u).min(usdc_u).min(active_cap_e6 as u128);
        return swap.min(i64::MAX as u128) as i64;
    }
    if sol_u > need_sol {
        let swap = (sol_u - need_sol).min(HARD_CAP_USD_E6 as u128);
        return -(swap.min(i64::MAX as u128) as i64);
    }
    0
}

/// Token maxima `(wsol_lamports, usdc_micros)` for opening a Whirlpool LP capped at
/// `min(book_usd * deploy_frac, cap_e6)`, scaled to target `ratio_a_bps` when provided.
pub fn capped_deposit_raw(
    wsol_lamports: u64,
    usdc_micros: u64,
    price_e6: u64,
    cap_e6: u64,
    deploy_frac_bps: u16,
    ratio_a_bps: Option<u16>,
) -> (u64, u64) {
    let frac = clamp_deploy_frac_bps(deploy_frac_bps) as u128;
    let sol_usd = (wsol_lamports as u128) * (price_e6 as u128) / LAMPORTS_PER_SOL;
    let value = sol_usd + usdc_micros as u128;
    if value == 0 {
        return (wsol_lamports, usdc_micros);
    }
    let deploy = (value * frac / 10_000).min(cap_e6 as u128);

    if let Some(ra) = ratio_a_bps {
        if price_e6 > 0 {
            let r = ra.min(10_000) as u128;
            let max_sol_usd = deploy * r / 10_000;
            let max_lamports = (max_sol_usd * LAMPORTS_PER_SOL / (price_e6 as u128))
                .min(wsol_lamports as u128) as u64;
            let max_usdc = (deploy - max_sol_usd).min(usdc_micros as u128) as u64;
            return (max_lamports, max_usdc);
        }
    }

    if value <= deploy {
        return (wsol_lamports, usdc_micros);
    }
    let out_sol = ((wsol_lamports as u128) * deploy / value) as u64;
    let out_usdc = ((usdc_micros as u128) * deploy / value) as u64;
    (out_sol, out_usdc)
}

/// True when the book has fallen strictly below `halt_fraction_bps` (default 75%) of `start_book_e6`.
pub const fn should_halt(book_e6: u64, start_book_e6: u64, halt_fraction_bps: u16) -> bool {
    let h = if halt_fraction_bps == 0 {
        HALT_FRACTION_BPS
    } else {
        halt_fraction_bps
    };
    start_book_e6 > 0 && (book_e6 as u128) * 10_000 < (start_book_e6 as u128) * (h as u128)
}

/// One-shot spot split swap in micro-USDC (`> 0` buys SOL, `< 0` sells SOL) to align core book
/// (`total_sol_usd + usdc`) to `sol_frac_bps`, never selling past `spendable_sol_usd` or `cap_e6`.
pub fn spot_split_swap_e6(
    total_sol_usd_e6: u64,
    spendable_sol_usd_e6: u64,
    usdc_e6: u64,
    sol_frac_bps: u16,
    cap_e6: u64,
) -> i64 {
    let core = total_sol_usd_e6 as u128 + usdc_e6 as u128;
    if core == 0 {
        return 0;
    }
    let r = sol_frac_bps.min(10_000) as u128;
    let target_sol = (core * r / 10_000) as i128;
    let diff = target_sol - (total_sol_usd_e6 as i128);
    let cap = cap_e6 as i128;
    if diff > 0 {
        diff.min(usdc_e6 as i128).min(cap) as i64
    } else if diff < 0 {
        -((-diff).min(spendable_sol_usd_e6 as i128).min(cap) as i64)
    } else {
        0
    }
}

/// Caps a de-risk SOL sale at `cap_e6` USD worth of spendable lamports.
pub fn derisk_sell_lamports(spendable_lamports: u64, price_e6: u64, cap_e6: u64) -> u64 {
    if spendable_lamports == 0 || price_e6 == 0 {
        return 0;
    }
    let cap_lamports = (cap_e6 as u128) * LAMPORTS_PER_SOL / (price_e6 as u128);
    (spendable_lamports as u128).min(cap_lamports) as u64
}
