//! Pure `no_std` Orca Whirlpool Q64.64 fixed-point math and analytical tick-range solver.

use crate::u256::{isqrt_u128, mul_div_ceil, mul_div_floor, U256};
use crate::CoreError;

pub const SOL_DECIMALS: u8 = 9;
pub const USDC_DECIMALS: u8 = 6;
/// `10^(SOL_DECIMALS - USDC_DECIMALS) * 10^USDC_DECIMALS = 10^9`:
/// `price_e6 = raw_price * 10^9 = (sqrt_price_x64 / 2^64)^2 * 10^9`.
pub const PRICE_RAW_TO_E6: u128 = 1_000_000_000;

pub const MIN_TICK_INDEX: i32 = -443_636;
pub const MAX_TICK_INDEX: i32 = 443_636;
pub const TICK_ARRAY_SIZE: i32 = 88;
pub const MIN_SQRT_PRICE_X64: u128 = 4_295_048_016;
pub const MAX_SQRT_PRICE_X64: u128 = 79_226_673_515_401_279_992_447_579_055;

const Q64: u128 = 1u128 << 64;

/// Converts a Whirlpool Q64.64 `sqrt_price_x64` into SOL price in micro-USDC (`$150.00` = `150_000_000`).
pub fn sqrt_price_to_price_e6(sqrt_price_x64: u128) -> u64 {
    if sqrt_price_x64 == 0 {
        return 0;
    }
    let sq = U256::mul_u128(sqrt_price_x64, sqrt_price_x64);
    if let Some(sq_u128) = sq.to_u128() {
        let scaled = U256::mul_u128(sq_u128, PRICE_RAW_TO_E6);
        scaled.shr(128).to_u128().unwrap_or(u64::MAX as u128).min(u64::MAX as u128) as u64
    } else {
        // sqrt_price >= 2^64 (raw_price >= 1): shift by 64 first, multiply, shift by 64.
        let hi = sq.shr(64).to_u128().unwrap_or(u128::MAX);
        let scaled = U256::mul_u128(hi, PRICE_RAW_TO_E6);
        scaled.shr(64).to_u128().unwrap_or(u64::MAX as u128).min(u64::MAX as u128) as u64
    }
}

/// Converts SOL price in micro-USDC (`price_e6`) into Whirlpool Q64.64 `sqrt_price_x64`.
pub fn price_e6_to_sqrt_price(price_e6: u64) -> u128 {
    if price_e6 == 0 {
        return 0;
    }
    let num = U256::from_u128(price_e6 as u128).shl(128);
    let (raw_x128, _) = num
        .div_rem(U256::from_u128(PRICE_RAW_TO_E6))
        .unwrap_or((U256::ZERO, U256::ZERO));
    raw_x128.isqrt().clamp(MIN_SQRT_PRICE_X64, MAX_SQRT_PRICE_X64)
}

const TICK_NEG_MULTS: [(u32, u128); 19] = [
    (0x1, 0xfffcb933bd6fad37aa2d162d1a594001),
    (0x2, 0xfff97272373d413259a46990580e213a),
    (0x4, 0xfff2e50f5f656932ef12357cf3c7fdcc),
    (0x8, 0xffe5caca7e10e4e61c3624eaa0941cd0),
    (0x10, 0xffcb9843d60f6159c9db58835c926644),
    (0x20, 0xff973b41fa98c081472e6896dfb254c0),
    (0x40, 0xff2ea16466c96a3843ec78b326b52861),
    (0x80, 0xfe5dee046a99a2a811c461f1969c3053),
    (0x100, 0xfcbe86c7900a88aedcffc83b479aa3a4),
    (0x200, 0xf987a7253ac413176f2b074cf7815e54),
    (0x400, 0xf3392b0822b70005940c7a398e4b70f3),
    (0x800, 0xe7159475a2c29b7443b29c7fa6e889d9),
    (0x1000, 0xd097f3bdfd2022b8845ad8f792aa5825),
    (0x2000, 0xa9f746462d870fdf8a65dc1f90e061e5),
    (0x4000, 0x70d869a156d2a1b890bb3df62baf32f7),
    (0x8000, 0x31be135f97d08fd981231505542fcfa6),
    (0x10000, 0x09aa508b5b7a84e1c677de54f3e99bc9),
    (0x20000, 0x005d6af8dedb81196699c329225ee604),
    (0x40000, 0x00002216e584f5fa1ea926041bedfe98),
];

/// Computes Orca Whirlpool Q64.64 `sqrt_price` at `tick_index`.
/// Uses the exact Uniswap v3 / Orca 19-bit Q128 exponential table.
pub fn tick_index_to_sqrt_price(tick_index: i32) -> Result<u128, CoreError> {
    if !(MIN_TICK_INDEX..=MAX_TICK_INDEX).contains(&tick_index) {
        return Err(CoreError::TickOutOfBounds);
    }
    let abs_tick = tick_index.unsigned_abs();
    let mut r = if (abs_tick & 0x1) != 0 {
        U256::from_u128(TICK_NEG_MULTS[0].1)
    } else {
        U256::ONE.shl(128)
    };
    for &(mask, mult) in &TICK_NEG_MULTS[1..] {
        if (abs_tick & mask) != 0 {
            let m = U256::from_u128(mult);
            r = if let Some(ru) = r.to_u128() {
                U256::mul_u128(ru, mult).shr(128)
            } else {
                m
            };
        }
    }
    if tick_index > 0 {
        // Reciprocal in Q128: (2^256 - 1) / r
        let max_u256 = U256([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);
        let (inv, _) = max_u256.div_rem(r).ok_or(CoreError::MathOverflow)?;
        r = inv;
    }
    let q64 = r.shr(64).to_u128().ok_or(CoreError::MathOverflow)?;
    Ok(q64.clamp(MIN_SQRT_PRICE_X64, MAX_SQRT_PRICE_X64))
}

/// Computes largest `tick_index` in `[MIN_TICK_INDEX, MAX_TICK_INDEX]` with
/// `tick_index_to_sqrt_price(tick_index) <= sqrt_price_x64`.
pub fn sqrt_price_to_tick_index(sqrt_price_x64: u128) -> Result<i32, CoreError> {
    if !(MIN_SQRT_PRICE_X64..=MAX_SQRT_PRICE_X64).contains(&sqrt_price_x64) {
        return Err(CoreError::SqrtPriceOutOfBounds);
    }
    let mut lo = MIN_TICK_INDEX;
    let mut hi = MAX_TICK_INDEX;
    let mut best = MIN_TICK_INDEX;
    while lo <= hi {
        let mid = lo + ((hi - lo) >> 1);
        let mid_sp = tick_index_to_sqrt_price(mid)?;
        if mid_sp <= sqrt_price_x64 {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    Ok(best)
}

/// Converts SOL price in micro-USDC (`price_e6`) into the closest tick index `<= price`.
pub fn price_e6_to_tick_index(price_e6: u64) -> Result<i32, CoreError> {
    let sp = price_e6_to_sqrt_price(price_e6);
    sqrt_price_to_tick_index(sp)
}

/// Converts a tick index into SOL price in micro-USDC (`price_e6`).
pub fn tick_index_to_price_e6(tick_index: i32) -> Result<u64, CoreError> {
    let sp = tick_index_to_sqrt_price(tick_index)?;
    Ok(sqrt_price_to_price_e6(sp))
}

/// Snaps `tick_index` to a multiple of `tick_spacing` matching Orca `getInitializableTickIndex`.
pub fn get_initializable_tick_index(
    tick_index: i32,
    tick_spacing: u16,
    round_up: Option<bool>,
) -> i32 {
    let ts = (tick_spacing as i32).max(1);
    let rem = tick_index.rem_euclid(ts);
    if rem == 0 {
        return tick_index.clamp(MIN_TICK_INDEX, MAX_TICK_INDEX);
    }
    let floor = tick_index - rem;
    let ceil = floor + ts;
    let snapped = match round_up {
        Some(false) => floor,
        Some(true) => ceil,
        None => {
            if rem * 2 >= ts {
                ceil
            } else {
                floor
            }
        }
    };
    if snapped < MIN_TICK_INDEX {
        floor + ts
    } else if snapped > MAX_TICK_INDEX {
        floor
    } else {
        snapped
    }
}

/// First tick index in the Orca TickArray containing `tick_index`.
pub fn get_tick_array_start_tick_index(tick_index: i32, tick_spacing: u16) -> i32 {
    let ticks_in_array = TICK_ARRAY_SIZE * (tick_spacing as i32).max(1);
    tick_index.div_euclid(ticks_in_array) * ticks_in_array
}

/// Token A (lamports) delta between two Q64.64 sqrt prices for concentrated liquidity `L`.
pub fn get_amount_delta_a(
    sqrt_price_0: u128,
    sqrt_price_1: u128,
    liquidity: u128,
    round_up: bool,
) -> Result<u64, CoreError> {
    let (lo, hi) = if sqrt_price_0 < sqrt_price_1 {
        (sqrt_price_0, sqrt_price_1)
    } else {
        (sqrt_price_1, sqrt_price_0)
    };
    if lo == 0 {
        return Err(CoreError::SqrtPriceOutOfBounds);
    }
    let diff = hi - lo;
    if diff == 0 || liquidity == 0 {
        return Ok(0);
    }
    // amount_a = L * (hi - lo) * 2^64 / (hi * lo)
    let numerator1 = U256::from_u128(liquidity).shl(64);
    let _ = numerator1;
    // Compute step by step without overflow:
    // First term: tmp = mul_div(liquidity, diff, hi) -> then * 2^64 / lo, or full U256?
    // Since L <= 2^128 and diff < 2^97, wait: for pool positions L <= 2^96 typically,
    // mul_div(liquidity, diff << 64? wait diff << 64 might exceed u128).
    // Even cleaner: compute `num = (L * diff)` as U256, `den = (lo * hi)` as U256?
    // Wait: (L * diff * 2^64) / (lo * hi) = (L * diff / hi) * 2^64 / lo + remainder!
    // Exact U256 formula:
    // q1 = mul_div(liquidity, diff, hi), r1 = (liquidity * diff) % hi
    // Or simpler: scale via U256 `(L * diff)`? If L < 2^96 and diff < 2^96, `L * diff < 2^192`, `<< 64` fits in 256 bits!
    let prod = U256::mul_u128(liquidity, diff);
    let den = U256::mul_u128(lo, hi);
    if prod.bits() <= 192 {
        let num = prod.shl(64);
        let (q, r) = num.div_rem(den).ok_or(CoreError::MathOverflow)?;
        let mut ans = q.to_u128().ok_or(CoreError::MathOverflow)?;
        if round_up && !r.is_zero() {
            ans = ans.checked_add(1).ok_or(CoreError::MathOverflow)?;
        }
        return u64::try_from(ans).map_err(|_| CoreError::MathOverflow);
    }
    // Fallback for extreme u128 L: split as `(prod / hi)` then `* 2^64 / lo`.
    let (q1, _) = prod.div_rem(U256::from_u128(hi)).ok_or(CoreError::MathOverflow)?;
    let q1_u128 = q1.to_u128().ok_or(CoreError::MathOverflow)?;
    let ans = if round_up {
        mul_div_ceil(q1_u128, Q64, lo)
    } else {
        mul_div_floor(q1_u128, Q64, lo)
    }
    .ok_or(CoreError::MathOverflow)?;
    u64::try_from(ans).map_err(|_| CoreError::MathOverflow)
}

/// Token B (micro-USDC) delta between two Q64.64 sqrt prices for concentrated liquidity `L`.
pub fn get_amount_delta_b(
    sqrt_price_0: u128,
    sqrt_price_1: u128,
    liquidity: u128,
    round_up: bool,
) -> Result<u64, CoreError> {
    let (lo, hi) = if sqrt_price_0 < sqrt_price_1 {
        (sqrt_price_0, sqrt_price_1)
    } else {
        (sqrt_price_1, sqrt_price_0)
    };
    let diff = hi - lo;
    if diff == 0 || liquidity == 0 {
        return Ok(0);
    }
    let prod = U256::mul_u128(liquidity, diff);
    let q = prod.shr(64).to_u128().ok_or(CoreError::MathOverflow)?;
    let has_rem = (prod.0[0]) != 0;
    let ans = if round_up && has_rem {
        q.checked_add(1).ok_or(CoreError::MathOverflow)?
    } else {
        q
    };
    u64::try_from(ans).map_err(|_| CoreError::MathOverflow)
}

/// Token amounts `(amount_a_lamports, amount_b_micros)` held by concentrated liquidity `L` in `[tick_lower, tick_upper]`.
pub fn position_amounts(
    liquidity: u128,
    sqrt_price_x64: u128,
    tick_lower: i32,
    tick_upper: i32,
) -> Result<(u64, u64), CoreError> {
    if tick_lower >= tick_upper {
        return Err(CoreError::InvalidTickRange);
    }
    let sa = tick_index_to_sqrt_price(tick_lower)?;
    let sb = tick_index_to_sqrt_price(tick_upper)?;
    position_amounts_sqrt(liquidity, sqrt_price_x64, sa, sb)
}

pub fn position_amounts_sqrt(
    liquidity: u128,
    sp: u128,
    sa: u128,
    sb: u128,
) -> Result<(u64, u64), CoreError> {
    if sa >= sb {
        return Err(CoreError::InvalidTickRange);
    }
    if liquidity == 0 {
        return Ok((0, 0));
    }
    if sp <= sa {
        Ok((get_amount_delta_a(sa, sb, liquidity, false)?, 0))
    } else if sp >= sb {
        Ok((0, get_amount_delta_b(sa, sb, liquidity, false)?))
    } else {
        let a = get_amount_delta_a(sp, sb, liquidity, false)?;
        let b = get_amount_delta_b(sa, sp, liquidity, false)?;
        Ok((a, b))
    }
}

/// Concentrated liquidity `L` from `amount_a` across `[sqrt_a, sqrt_b]`.
pub fn liquidity_from_a(sqrt_a: u128, sqrt_b: u128, amount_a: u64) -> Result<u128, CoreError> {
    let (lo, hi) = if sqrt_a < sqrt_b {
        (sqrt_a, sqrt_b)
    } else {
        (sqrt_b, sqrt_a)
    };
    let diff = hi - lo;
    if diff == 0 || amount_a == 0 {
        return Ok(0);
    }
    // L = amount_a * lo * hi / ((hi - lo) * 2^64)
    let intermediate = mul_div_floor(lo, hi, Q64).ok_or(CoreError::MathOverflow)?;
    mul_div_floor(amount_a as u128, intermediate, diff).ok_or(CoreError::MathOverflow)
}

/// Concentrated liquidity `L` from `amount_b` across `[sqrt_a, sqrt_b]`.
pub fn liquidity_from_b(sqrt_a: u128, sqrt_b: u128, amount_b: u64) -> Result<u128, CoreError> {
    let (lo, hi) = if sqrt_a < sqrt_b {
        (sqrt_a, sqrt_b)
    } else {
        (sqrt_b, sqrt_a)
    };
    let diff = hi - lo;
    if diff == 0 || amount_b == 0 {
        return Ok(0);
    }
    mul_div_floor(amount_b as u128, Q64, diff).ok_or(CoreError::MathOverflow)
}

/// Maximum liquidity `L` mintable with `(amount_a_max, amount_b_max)` in `[tick_lower, tick_upper]`.
pub fn liquidity_for_amounts(
    sqrt_price_x64: u128,
    tick_lower: i32,
    tick_upper: i32,
    amount_a_max: u64,
    amount_b_max: u64,
) -> Result<u128, CoreError> {
    if tick_lower >= tick_upper {
        return Err(CoreError::InvalidTickRange);
    }
    let sa = tick_index_to_sqrt_price(tick_lower)?;
    let sb = tick_index_to_sqrt_price(tick_upper)?;
    if sqrt_price_x64 <= sa {
        liquidity_from_a(sa, sb, amount_a_max)
    } else if sqrt_price_x64 >= sb {
        liquidity_from_b(sa, sb, amount_b_max)
    } else {
        let la = liquidity_from_a(sqrt_price_x64, sb, amount_a_max)?;
        let lb = liquidity_from_b(sa, sqrt_price_x64, amount_b_max)?;
        Ok(la.min(lb))
    }
}

/// Exact token ratio `(ratio_a_bps, ratio_b_bps)` where `ratio_a_bps + ratio_b_bps == 10_000`.
/// Matches Orca's `positionRatio(sqrt_price, tick_lower, tick_upper)`.
pub fn position_ratio_bps(
    sqrt_price_x64: u128,
    tick_lower: i32,
    tick_upper: i32,
) -> Result<(u16, u16), CoreError> {
    if tick_lower >= tick_upper {
        return Err(CoreError::InvalidTickRange);
    }
    let sa = tick_index_to_sqrt_price(tick_lower)?;
    let sb = tick_index_to_sqrt_price(tick_upper)?;
    position_ratio_bps_sqrt(sqrt_price_x64, sa, sb)
}

pub fn position_ratio_bps_sqrt(
    sp: u128,
    sa: u128,
    sb: u128,
) -> Result<(u16, u16), CoreError> {
    if sa >= sb {
        return Err(CoreError::InvalidTickRange);
    }
    if sp <= sa {
        return Ok((10_000, 0));
    }
    if sp >= sb {
        return Ok((0, 10_000));
    }
    // Per unit liquidity L = 1 (in raw quote B):
    // val_A = sp * (1 - sp / sb) = sp * (sb - sp) / sb
    // val_B = sp - sa
    // Notice common factor `sp` or exact Q64 quantities:
    // term_a_q64 = (sp * (sb - sp)) / sb  [using mul_div_floor]
    // term_b_q64 = sp - sa
    let term_a = mul_div_floor(sp, sb - sp, sb).ok_or(CoreError::MathOverflow)?;
    let term_b = sp - sa;
    let total = term_a.saturating_add(term_b);
    if total == 0 {
        return Ok((5_000, 5_000));
    }
    // Round to nearest bps cleanly.
    let ratio_a = ((U256::mul_u128(term_a, 10_000)
        .checked_add(U256::from_u128(total >> 1))
        .ok_or(CoreError::MathOverflow)?)
    .div_rem(U256::from_u128(total))
    .ok_or(CoreError::MathOverflow)?
    .0
    .to_u128()
    .unwrap_or(10_000)) as u16;
    let ratio_a = ratio_a.min(10_000);
    Ok((ratio_a, 10_000 - ratio_a))
}

/// Analytical closed-form tick-range solver for any target SOL ratio `target_ratio_a_bps` in `(0, 10_000)`.
///
/// For symmetric `50/50` (`target_ratio_a_bps == 5_000`), produces `[P / K, P * K]` where `K = 1 + half_width_bps / 10_000`.
/// For `80/20` (`target_ratio_a_bps == 8_000`), solves the exact concentrated-liquidity quadratic:
/// `(1 - r) * d^2 + K * (2r - 1) * d - r * K = 0`, where `d = sp / sa`, `u = sb / sp`, `d * u = K`,
/// producing an upward-skewed range around spot whose deposit ratio is ~80% SOL / 20% USDC.
pub fn solve_tick_range_for_ratio(
    sqrt_price_x64: u128,
    tick_spacing: u16,
    half_width_bps: u16,
    target_ratio_a_bps: u16,
) -> Result<(i32, i32), CoreError> {
    if !(MIN_SQRT_PRICE_X64..=MAX_SQRT_PRICE_X64).contains(&sqrt_price_x64) {
        return Err(CoreError::SqrtPriceOutOfBounds);
    }
    if target_ratio_a_bps == 0 || target_ratio_a_bps >= 10_000 || half_width_bps < 10 {
        return Err(CoreError::InvalidTickRange);
    }

    // Use Q32 fixed point (`SCALE = 1 << 32`) for dimensionless multipliers K, d, u.
    const SCALE: u128 = 1u128 << 32;
    let k_q32: u128 = SCALE * (10_000 + half_width_bps as u128) / 10_000;
    let r_bps = target_ratio_a_bps as i128;
    let one_minus_r_bps = 10_000 - r_bps; // > 0

    // Solve in Q32:
    // (1 - r) * d^2 + K * (2r - 1) * d - r * K = 0
    // Multiply all coefficients by 10_000 so r_bps / 10_000 is exact integer:
    // A = one_minus_r_bps
    // B_signed = k_q32 * (2 * r_bps - 10_000) / 10_000  [in Q32]
    // Wait: keep B_scaled = (k_q32 as i128) * (2 * r_bps - 10_000)  [in Q32 * 10_000]
    // Discriminant (in Q64 * 10_000^2):
    // B^2 + 4 * A * r_bps * K * SCALE * 10_000?
    // Let's keep units crystal clear with D = d_q32 (`d = D / SCALE`):
    // (one_minus_r) * D^2 + (2*r - 10_000) * k_q32 * D - r * 10_000? NO, K * SCALE!
    // Check: divide (1-r) D^2 / SCALE^2 + K_real (2r-1) D / SCALE - r K_real = 0 by SCALE^-2:
    // a = one_minus_r_bps
    // b_q32 = k_q32 * (2 * r_bps - 10_000)   (note: 10_000 factor kept inside a, b, c)
    // c_q64 = - r_bps * 10_000 * k_q32 * SCALE
    // Disc = b_q32^2 - 4 * a * c_q64
    //      = (k_q32 * (2*r - 10_000))^2 + 4 * one_minus_r_bps * r_bps * 10_000 * k_q32 * SCALE
    // Let's check bit width: k_q32 ~ 1.08 * 2^32 (~4.6e9), 10_000 * 2^32 ~ 4.3e13.
    // b_q32^2 ~ (4.6e9 * 10_000)^2 ~ 2.1e27 (< 2^92!).
    // 4 * a * r * 10_000 * k * SCALE ~ 4 * 5000 * 5000 * 10000 * 4.6e9 * 4.3e9 ~ 2e31 (< 2^105!).
    // FITS COMPLETELY INSIDE `u128` (`3.4e38`) WITH ZERO OVERFLOW!
    let b_signed: i128 = (k_q32 as i128) * (2 * r_bps - 10_000);
    let b_sq: u128 = (b_signed * b_signed) as u128;
    let four_ac: u128 = 4u128
        * (one_minus_r_bps as u128)
        * (r_bps as u128)
        * k_q32
        * SCALE;
    let sqrt_disc: i128 = isqrt_u128(b_sq + four_ac) as i128;
    let d_q32: u128 = ((sqrt_disc - b_signed) / (2 * one_minus_r_bps)) as u128;
    let u_q32: u128 = (k_q32 * SCALE) / d_q32.max(1);

    let sa_target = mul_div_floor(sqrt_price_x64, SCALE, d_q32.max(1))
        .ok_or(CoreError::MathOverflow)?
        .clamp(MIN_SQRT_PRICE_X64, MAX_SQRT_PRICE_X64);
    let sb_target = mul_div_floor(sqrt_price_x64, u_q32.max(1), SCALE)
        .ok_or(CoreError::MathOverflow)?
        .clamp(MIN_SQRT_PRICE_X64, MAX_SQRT_PRICE_X64);

    let spot_tick = sqrt_price_to_tick_index(sqrt_price_x64)?;
    let raw_lower = sqrt_price_to_tick_index(sa_target)?;
    let raw_upper = sqrt_price_to_tick_index(sb_target)?;

    let ts = (tick_spacing as i32).max(1);
    let mut tick_lower = get_initializable_tick_index(raw_lower, tick_spacing, Some(false));
    let mut tick_upper = get_initializable_tick_index(raw_upper, tick_spacing, Some(true));

    // Ensure spot sits strictly inside (tick_lower, tick_upper) where possible.
    if tick_lower >= spot_tick {
        tick_lower = get_initializable_tick_index(spot_tick - ts, tick_spacing, Some(false));
    }
    if tick_upper <= spot_tick {
        tick_upper = get_initializable_tick_index(spot_tick + ts, tick_spacing, Some(true));
    }
    if tick_lower >= tick_upper {
        tick_upper = (tick_lower + ts).min(MAX_TICK_INDEX);
    }

    // 1-step polish over neighboring initializable ticks so quantized ratio matches target_ratio_a_bps tightly.
    let mut best = (tick_lower, tick_upper);
    let (init_ra, _) = position_ratio_bps(sqrt_price_x64, tick_lower, tick_upper)?;
    let mut best_err = init_ra.abs_diff(target_ratio_a_bps);
    for dl in [-ts, 0, ts] {
        for du in [-ts, 0, ts] {
            let nl = tick_lower + dl;
            let nu = tick_upper + du;
            if nl < MIN_TICK_INDEX || nu > MAX_TICK_INDEX || nl >= nu {
                continue;
            }
            let sa_n = tick_index_to_sqrt_price(nl)?;
            let sb_n = tick_index_to_sqrt_price(nu)?;
            if !(sa_n < sqrt_price_x64 && sqrt_price_x64 < sb_n) {
                continue;
            }
            let (ra, _) = position_ratio_bps_sqrt(sqrt_price_x64, sa_n, sb_n)?;
            let err = ra.abs_diff(target_ratio_a_bps);
            if err < best_err {
                best_err = err;
                best = (nl, nu);
            }
        }
    }

    Ok(best)
}

/// Computes asymmetric skew range matching `defense.ts` `down = "skew"`:
/// shifts log-width `ln(k)` upward by fraction `skew_bps / 10_000` (`down = k^(1 - s)`, `up = k^(1 + s)`).
pub fn solve_skewed_range(
    sqrt_price_x64: u128,
    tick_spacing: u16,
    half_width_bps: u16,
    skew_bps: u16,
) -> Result<(i32, i32), CoreError> {
    // Convert `skew_bps` (default 7_500 = 0.75) in log-width space:
    // total tick width ≈ 2 * half_width_bps / ln(1.0001) ticks;
    // below spot: width * (1 - s) / 2, above spot: width * (1 + s) / 2.
    let spot_tick = sqrt_price_to_tick_index(sqrt_price_x64)?;
    // Symmetric tick offset for half_width_bps:
    // ln(1 + hw) ≈ hw - hw^2/2, tick = ln(1+hw) / 0.000099995 ≈ hw_bps (nearly 1:1 in bps!).
    // Use exact price -> tick conversion on symmetric bounds first to avoid small-angle approximation error.
    let (sym_l, sym_u) = solve_tick_range_for_ratio(sqrt_price_x64, tick_spacing, half_width_bps, 5_000)?;
    let half_ticks = ((sym_u - sym_l) / 2).max(tick_spacing as i32);
    let s = skew_bps.min(9_500) as i32;
    let below_ticks = ((half_ticks as i64 * (10_000 - s) as i64) / 10_000) as i32;
    let above_ticks = ((half_ticks as i64 * (10_000 + s) as i64) / 10_000) as i32;

    let ts = (tick_spacing as i32).max(1);
    let lower = get_initializable_tick_index(spot_tick - below_ticks.max(ts), tick_spacing, Some(false));
    let mut upper = get_initializable_tick_index(spot_tick + above_ticks.max(ts), tick_spacing, Some(true));
    if lower >= upper {
        upper = (lower + ts).min(MAX_TICK_INDEX);
    }
    Ok((lower, upper))
}

/// Range edge status (`Ok`, `Edge`, or `Out`) matching `strategy.ts::rangeStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeStatus {
    Ok,
    Edge,
    Out,
}

pub fn range_status(
    tick_current: i32,
    tick_lower: i32,
    tick_upper: i32,
    edge_frac_bps: u16,
) -> RangeStatus {
    if tick_current <= tick_lower || tick_current >= tick_upper {
        return RangeStatus::Out;
    }
    let span = (tick_upper - tick_lower) as i64;
    if span <= 0 {
        return RangeStatus::Out;
    }
    let pos_bps = ((tick_current - tick_lower) as i64 * 10_000) / span;
    let edge = edge_frac_bps as i64;
    if pos_bps < edge || pos_bps > 10_000 - edge {
        RangeStatus::Edge
    } else {
        RangeStatus::Ok
    }
}
