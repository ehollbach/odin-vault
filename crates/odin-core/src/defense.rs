//! Pure `no_std` downside defenses, time-weighted fast/slow EMAs, fee `psi` EMA, auto vol gate, and churn brake.

use crate::u256::isqrt_u128;
use crate::whirlpool_math::RangeStatus;

pub const FAST_HALF_LIFE_SECS: i64 = 6 * 3_600; // 21_600s
pub const SLOW_HALF_LIFE_SECS: i64 = 48 * 3_600; // 172_800s
pub const WARMUP_SECS: i64 = 24 * 3_600; // 86_400s
pub const TREND_BAND_BPS: u16 = 100; // 1.0%

pub const MIN_RECENTER_GAP_SECS: i64 = 3_600;
pub const MAX_RECENTERS_PER_DAY: usize = 4;

/// `PSI_PRIOR = 0.000295` scaled by `10^12`.
pub const PSI_PRIOR_E12: u64 = 295_000_000;
pub const PSI_MIN_E12: u64 = PSI_PRIOR_E12 / 4; // 0.25 * PSI_PRIOR
pub const PSI_MAX_E12: u64 = PSI_PRIOR_E12 * 2; // 2.00 * PSI_PRIOR
pub const PSI_HALF_LIFE_SECS: i64 = 3 * 86_400; // 259_200s
pub const DEFAULT_GATE_MARGIN_BPS: u16 = 9_500; // 0.95

const Q32: u128 = 1u128 << 32;
/// `ln(2)` in Q32: `0.6931471805599453 * 2^32 = 2_977_044_471`.
const LN2_Q32: u128 = 2_977_044_471;

/// Computes `alpha = 1 - 2^(-dt / half_life)` in Q32 fixed-point using 8-term Taylor series for `e^(-y)`.
/// Pure integer math (`no_std`, deterministic across host and Solana EDH).
pub fn ema_alpha_q32(dt_secs: i64, half_life_secs: i64) -> u64 {
    if dt_secs <= 0 || half_life_secs <= 0 {
        return 0;
    }
    let dt = dt_secs as u128;
    let hl = half_life_secs as u128;
    let k = dt / hl;
    if k >= 32 {
        return Q32 as u64;
    }
    let frac_q32 = ((dt % hl) * Q32) / hl;
    let y = (frac_q32 * LN2_Q32) >> 32; // y in [0, ln(2)), Q32

    // e^(-y) = 1 - y + y^2/2! - y^3/3! + ... - y^7/7! + y^8/8!
    let mut exp_neg: i128 = Q32 as i128;
    let mut term: i128 = Q32 as i128;
    for i in 1i128..=8 {
        term = (term * (y as i128)) >> 32;
        term /= i;
        if i % 2 == 1 {
            exp_neg -= term;
        } else {
            exp_neg += term;
        }
    }
    let decay = ((exp_neg.max(0) as u128) >> k).min(Q32);
    (Q32 - decay) as u64
}

fn ema_step(prev: u64, obs: u64, alpha_q32: u64) -> u64 {
    let a = alpha_q32 as i128;
    let delta = ((obs as i128 - prev as i128) * a) >> 32;
    (prev as i128 + delta).max(0) as u64
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Regime {
    Up,
    Flat,
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DownPolicy {
    Off = 0,
    Skew = 1,
    Aside = 2,
}

impl DownPolicy {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::Skew),
            2 => Some(Self::Aside),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrendState {
    pub fast_e6: u64,
    pub slow_e6: u64,
    pub last_ts: i64,
    pub since_ts: i64,
}

/// Time-weighted fast (6h) / slow (48h) EMA update. Ignores out-of-order timestamps.
pub fn update_trend(prev: TrendState, price_e6: u64, now_ts: i64) -> TrendState {
    if price_e6 == 0 {
        return prev;
    }
    if prev.fast_e6 == 0 {
        return TrendState {
            fast_e6: price_e6,
            slow_e6: price_e6,
            last_ts: now_ts,
            since_ts: now_ts,
        };
    }
    if now_ts <= prev.last_ts {
        return prev;
    }
    let dt = now_ts - prev.last_ts;
    let af = ema_alpha_q32(dt, FAST_HALF_LIFE_SECS);
    let as_ = ema_alpha_q32(dt, SLOW_HALF_LIFE_SECS);
    TrendState {
        fast_e6: ema_step(prev.fast_e6, price_e6, af),
        slow_e6: ema_step(prev.slow_e6, price_e6, as_),
        last_ts: now_ts,
        since_ts: prev.since_ts,
    }
}

pub fn regime(tr: &TrendState, band_bps: u16, warmup_secs: i64) -> Regime {
    if tr.fast_e6 == 0 || tr.last_ts - tr.since_ts < warmup_secs {
        return Regime::Flat;
    }
    let fast = tr.fast_e6 as u128 * 10_000;
    let slow = tr.slow_e6 as u128;
    if fast < slow * (10_000 - band_bps as u128) {
        Regime::Down
    } else if fast > slow * (10_000 + band_bps as u128) {
        Regime::Up
    } else {
        Regime::Flat
    }
}

/// Time-weighted EMA of fee level `psi` (scaled by `10^12`), clamped to `[0.25 * PSI_PRIOR, 2 * PSI_PRIOR]`.
pub fn blend_fee_level_e12(psi_e12: u64, observed_e12: Option<u64>, dt_secs: i64) -> u64 {
    let cur = if psi_e12 == 0 { PSI_PRIOR_E12 } else { psi_e12 };
    let Some(obs) = observed_e12 else {
        return cur;
    };
    if dt_secs <= 0 {
        return cur;
    }
    let alpha = ema_alpha_q32(dt_secs, PSI_HALF_LIFE_SECS);
    ema_step(cur, obs, alpha).clamp(PSI_MIN_E12, PSI_MAX_E12)
}

/// Computes observed fee level `psi_e12 = d_fees / (L * sqrt_p * dt_days) * 10^12`.
pub fn observed_fee_level_e12(
    d_fees_e6: u64,
    l_sqrt_p_e6: u64,
    dt_secs: i64,
) -> Option<u64> {
    if l_sqrt_p_e6 == 0 || dt_secs <= 0 {
        return None;
    }
    let num = (d_fees_e6 as u128) * 86_400u128 * 1_000_000_000_000u128;
    let den = (l_sqrt_p_e6 as u128) * (dt_secs as u128);
    if den == 0 {
        return None;
    }
    Some((num / den).min(u64::MAX as u128) as u64)
}

/// Auto volatility gate threshold in bps: `margin * sqrt(4 * psi)`.
/// At `PSI_PRIOR = 0.000295` and `margin = 9_500` bps (`0.95`), returns ~`326` bps (`3.26%/day`).
pub fn auto_max_vol_bps(psi_e12: u64, margin_bps: u16) -> u32 {
    let p = if psi_e12 == 0 { PSI_PRIOR_E12 } else { psi_e12 };
    let m = if margin_bps == 0 {
        DEFAULT_GATE_MARGIN_BPS
    } else {
        margin_bps
    };
    // vol_e6 = isqrt(4 * psi_e12)  [since sqrt(psi_e12) = sqrt(psi) * 10^6]
    let breakeven_e6 = isqrt_u128(4u128 * (p as u128));
    let gate_e6 = breakeven_e6 * (m as u128) / 10_000;
    (gate_e6 / 100) as u32
}

/// Volatility gate with hysteresis (`true` = stay parked out of the pool).
pub fn vol_gate(
    vol_bps: Option<u32>,
    parked: bool,
    max_vol_bps: u32,
    resume_vol_bps: u32,
) -> bool {
    if max_vol_bps == 0 {
        return false;
    }
    let Some(v) = vol_bps else {
        return false;
    };
    let resume = if resume_vol_bps == 0 {
        max_vol_bps * 9 / 10
    } else {
        resume_vol_bps
    };
    if parked {
        v > resume
    } else {
        v > max_vol_bps
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrakeReason {
    MinRecenterGap,
    DailyRecenterLimit,
}

/// Checks churn brake against recent recenter timestamps (`MIN_RECENTER_GAP_SECS = 3600`, `MAX_RECENTERS_PER_DAY = 4`).
pub fn check_churn_brake(recenters: &[i64; MAX_RECENTERS_PER_DAY], now_ts: i64) -> Option<BrakeReason> {
    let mut last_ts = 0i64;
    let mut count_24h = 0usize;
    for &t in recenters {
        if t > 0 {
            if t > last_ts {
                last_ts = t;
            }
            if now_ts - t < 86_400 {
                count_24h += 1;
            }
        }
    }
    if count_24h >= MAX_RECENTERS_PER_DAY {
        return Some(BrakeReason::DailyRecenterLimit);
    }
    if last_ts > 0 && now_ts - last_ts < MIN_RECENTER_GAP_SECS {
        return Some(BrakeReason::MinRecenterGap);
    }
    None
}

/// Records a recenter timestamp into the fixed-size 4-slot recenter log (overwriting oldest slot).
pub fn record_recenter(recenters: &mut [i64; MAX_RECENTERS_PER_DAY], now_ts: i64) {
    let mut min_idx = 0usize;
    let mut min_ts = i64::MAX;
    for (i, &t) in recenters.iter().enumerate() {
        if t <= 0 {
            recenters[i] = now_ts;
            return;
        }
        if t < min_ts {
            min_ts = t;
            min_idx = i;
        }
    }
    recenters[min_idx] = now_ts;
}

/// Volatility-adaptive half-width in bps (clamped to `[min_hw, max_hw]`).
pub fn adaptive_half_width_bps(
    base_hw_bps: u16,
    vol_mult_bps: u16,
    min_hw_bps: u16,
    max_hw_bps: u16,
    vol_bps: Option<u32>,
) -> u16 {
    if vol_mult_bps == 0 {
        return base_hw_bps;
    }
    let Some(v) = vol_bps else {
        return base_hw_bps;
    };
    let scaled = ((vol_mult_bps as u64) * (v as u64) / 10_000) as u16;
    let lo = if min_hw_bps == 0 { 400 } else { min_hw_bps };
    let hi = if max_hw_bps == 0 { 2_000 } else { max_hw_bps.max(lo) };
    scaled.clamp(lo, hi)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PriceBar {
    pub ts: i64,
    pub price_e6: u64,
}

pub const BAR_SECS: i64 = 3_600;
pub const MAX_BARS: usize = 96;

/// Appends an hourly bar if at least `BAR_SECS` elapsed since the last bar, maintaining up to `MAX_BARS`.
pub fn push_bar(bars: &mut [PriceBar; MAX_BARS], len: &mut usize, price_e6: u64, ts: i64) -> bool {
    if price_e6 == 0 {
        return false;
    }
    if *len > 0 && ts - bars[*len - 1].ts < BAR_SECS {
        return false;
    }
    if *len < MAX_BARS {
        bars[*len] = PriceBar { ts, price_e6 };
        *len += 1;
    } else {
        for i in 1..MAX_BARS {
            bars[i - 1] = bars[i];
        }
        bars[MAX_BARS - 1] = PriceBar { ts, price_e6 };
    }
    true
}

/// Computes `ln(num / den)` in signed Q24 fixed-point (`1.0 == 1 << 24`).
pub fn ln_ratio_q24(num: u64, den: u64) -> i64 {
    if num == 0 || den == 0 || num == den {
        return 0;
    }
    let mut n = num as u128;
    let mut d = den as u128;
    let mut k: i64 = 0;
    while n >= d.saturating_mul(2) {
        d <<= 1;
        k += 1;
    }
    while n < d {
        n <<= 1;
        k -= 1;
    }
    // Now d <= n < 2*d, so m_q32 = (n << 32) / d is strictly in [Q32, 2*Q32).
    let m_q32 = (n << 32) / d;
    let u_q32 = ((m_q32 - Q32) << 32) / (m_q32 + Q32);
    let u2_q32 = (u_q32 * u_q32) >> 32;

    let mut term = u_q32;
    let mut sum = term;
    for denom in [3u128, 5, 7, 9] {
        term = (term * u2_q32) >> 32;
        sum += term / denom;
    }
    let ln_m_q32 = (sum * 2) as i128;
    let ln_x_q32 = (k as i128) * (LN2_Q32 as i128) + ln_m_q32;
    (ln_x_q32 >> 8) as i64
}

/// Realized daily volatility (bps) from hourly `PriceBar`s (`None` if fewer than 12 bars).
pub fn daily_vol_bps(bars: &[PriceBar]) -> Option<u32> {
    if bars.len() < 12 {
        return None;
    }
    let mut r_q24 = [0i64; MAX_BARS];
    let mut count = 0usize;
    let limit = bars.len().min(MAX_BARS);
    for i in 1..limit {
        let dt = bars[i].ts - bars[i - 1].ts;
        if dt > 0 && bars[i].price_e6 > 0 && bars[i - 1].price_e6 > 0 {
            let ln_q24 = ln_ratio_q24(bars[i].price_e6, bars[i - 1].price_e6);
            // Divide by sqrt(hours) where hours_q16 = dt * 65536 / 3600
            let hours_q16 = ((dt as u128) << 16) / (BAR_SECS as u128);
            let sqrt_h_q8 = isqrt_u128(hours_q16).max(1);
            r_q24[count] = (((ln_q24 as i128) << 8) / (sqrt_h_q8 as i128)) as i64;
            count += 1;
        }
    }
    if count < 11 {
        return None;
    }
    let sum: i128 = r_q24[..count].iter().map(|&x| x as i128).sum();
    let mean = sum / (count as i128);
    let var_sum_q48: u128 = r_q24[..count]
        .iter()
        .map(|&x| {
            let d = (x as i128) - mean;
            (d * d) as u128
        })
        .sum();
    let var_q48 = var_sum_q48 / ((count - 1) as u128);
    let daily_std_q24 = isqrt_u128(var_q48.saturating_mul(24));
    Some(((daily_std_q24 * 10_000) >> 24) as u32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveDecision {
    Enter,
    Hold,
    Recenter,
    Park { derisk: bool },
    Derisk,
    Wait,
}

#[allow(clippy::too_many_arguments)]
pub fn decide_live(
    has_position: bool,
    range: Option<RangeStatus>,
    brake: Option<BrakeReason>,
    gate_on: bool,
    gated: bool,
    vol_fresh: bool,
    aside: bool,
    reg: Regime,
    down: DownPolicy,
) -> LiveDecision {
    let downtrend = down == DownPolicy::Aside && reg == Regime::Down;
    if has_position {
        if gate_on && gated {
            return LiveDecision::Park { derisk: downtrend };
        }
        if range == Some(RangeStatus::Ok) {
            return LiveDecision::Hold;
        }
        if brake.is_some() {
            return LiveDecision::Hold;
        }
        if gate_on && !vol_fresh {
            return LiveDecision::Park { derisk: downtrend };
        }
        return LiveDecision::Recenter;
    }
    if gate_on && gated {
        if downtrend && !aside {
            return LiveDecision::Derisk;
        }
        return LiveDecision::Wait;
    }
    if gate_on && !vol_fresh {
        return LiveDecision::Wait;
    }
    if aside && reg == Regime::Down {
        return LiveDecision::Wait;
    }
    LiveDecision::Enter
}
