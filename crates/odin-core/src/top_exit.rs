//! Pure `no_std` Cyclical 8-Hour Shelf Top-Exit Detector (`step_top_exit`).
//!
//! Arms when spot SOL reaches `entry * (1 + arm_gain_bps)` (or explicit `arm_price_e6`),
//! tracks running `peak_price_e6`, triggers immediately on `hard_tp_price_e6`, and linearly
//! decays the trailing pullback threshold from `trail_bps` (default 100 bps = 1.0%) down to
//! `min_trail_bps` (default 35 bps = 0.35%) across `shelf_duration_secs` (default 28_800s = 8h)
//! so both sharp right-shoulder rollovers AND stale 8-hour flat plateaus are captured before
//! the vertical retrace. Once sold, latches `shelf_exit_locked = true` until the next bottom call.

pub const DEFAULT_TOP_ARM_GAIN_BPS: u16 = 250; // +2.5%
pub const DEFAULT_TOP_TRAIL_BPS: u16 = 100; // 1.00%
pub const DEFAULT_TOP_MIN_TRAIL_BPS: u16 = 35; // 0.35%
pub const DEFAULT_TOP_SHELF_SECS: u32 = 8 * 3_600; // 28_800s = 8h

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopExitPolicy {
    /// Relative gain above `entry_price_e6` to arm (bps, e.g. 250 = +2.5%). Ignored if `arm_price_e6 > 0`.
    pub arm_gain_bps: u16,
    /// Optional explicit arm price in micro-USDC (`0` = compute from `entry_price_e6 * (1 + arm_gain_bps)`).
    pub arm_price_e6: u64,
    /// Initial trailing pullback threshold from peak when newly armed (bps, e.g. 100 = 1.0%).
    pub trail_bps: u16,
    /// Tightened trailing pullback threshold after `shelf_duration_secs` (bps, e.g. 35 = 0.35%).
    pub min_trail_bps: u16,
    /// Duration over which `trail_bps` linearly decays to `min_trail_bps` (seconds, default 28_800).
    pub shelf_duration_secs: u32,
    /// Optional immediate take-profit price in micro-USDC (`0` = disabled).
    pub hard_tp_price_e6: u64,
}

impl Default for TopExitPolicy {
    fn default() -> Self {
        Self {
            arm_gain_bps: DEFAULT_TOP_ARM_GAIN_BPS,
            arm_price_e6: 0,
            trail_bps: DEFAULT_TOP_TRAIL_BPS,
            min_trail_bps: DEFAULT_TOP_MIN_TRAIL_BPS,
            shelf_duration_secs: DEFAULT_TOP_SHELF_SECS,
            hard_tp_price_e6: 0,
        }
    }
}

impl TopExitPolicy {
    pub fn effective_arm_price_e6(&self, entry_price_e6: u64) -> Option<u64> {
        if self.arm_price_e6 > 0 {
            Some(self.arm_price_e6)
        } else if self.arm_gain_bps > 0 && entry_price_e6 > 0 {
            let v = (entry_price_e6 as u128) * (10_000 + self.arm_gain_bps as u128) / 10_000;
            Some(v.min(u64::MAX as u128) as u64)
        } else {
            None
        }
    }

    /// Computes time-decayed trailing pullback bps at `now_ts` once armed at `armed_ts`.
    pub fn effective_trail_bps(&self, armed_ts: i64, now_ts: i64) -> u16 {
        let min_t = self.min_trail_bps.min(self.trail_bps);
        if self.shelf_duration_secs == 0 || now_ts <= armed_ts {
            return self.trail_bps;
        }
        let elapsed = (now_ts - armed_ts) as u128;
        let dur = self.shelf_duration_secs as u128;
        if elapsed >= dur {
            return min_t;
        }
        let span = (self.trail_bps - min_t) as u128;
        let decay = (span * elapsed) / dur;
        self.trail_bps.saturating_sub(decay as u16).max(min_t)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TopExitState {
    pub armed: bool,
    pub triggered: bool,
    pub shelf_exit_locked: bool,
    pub armed_ts: i64,
    pub peak_price_e6: u64,
    pub peak_ts: i64,
    pub sold_price_e6: u64,
    pub sold_ts: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopExitTriggerReason {
    HardTakeProfit,
    ShelfTrailingStop,
    PendingRetry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopExitAction {
    Idle,
    Armed {
        effective_trail_bps: u16,
        stop_price_e6: u64,
    },
    Sell(TopExitTriggerReason),
    Locked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopExitStep {
    pub state: TopExitState,
    pub action: TopExitAction,
}

/// Evaluates one step of the 8-Hour Shelf Top-Exit Detector.
pub fn step_top_exit(
    prev: TopExitState,
    price_e6: u64,
    entry_price_e6: u64,
    now_ts: i64,
    policy: TopExitPolicy,
) -> TopExitStep {
    let mut st = prev;
    if st.shelf_exit_locked {
        return TopExitStep {
            state: st,
            action: TopExitAction::Locked,
        };
    }
    if price_e6 == 0 {
        return TopExitStep {
            state: st,
            action: TopExitAction::Idle,
        };
    }
    if st.triggered {
        return TopExitStep {
            state: st,
            action: TopExitAction::Sell(TopExitTriggerReason::PendingRetry),
        };
    }

    if policy.hard_tp_price_e6 > 0 && price_e6 >= policy.hard_tp_price_e6 {
        if !st.armed {
            st.armed = true;
            st.armed_ts = now_ts;
        }
        if price_e6 >= st.peak_price_e6 {
            st.peak_price_e6 = price_e6;
            st.peak_ts = now_ts;
        }
        st.triggered = true;
        return TopExitStep {
            state: st,
            action: TopExitAction::Sell(TopExitTriggerReason::HardTakeProfit),
        };
    }

    let Some(arm_price) = policy.effective_arm_price_e6(entry_price_e6) else {
        return TopExitStep {
            state: st,
            action: TopExitAction::Idle,
        };
    };

    if st.armed || price_e6 >= arm_price {
        if !st.armed {
            st.armed = true;
            st.armed_ts = now_ts;
        }
        if price_e6 >= st.peak_price_e6 {
            st.peak_price_e6 = price_e6;
            st.peak_ts = now_ts;
        }
        let effective_trail_bps = policy.effective_trail_bps(st.armed_ts, now_ts);
        let stop_price_e6 =
            ((st.peak_price_e6 as u128) * (10_000 - effective_trail_bps as u128) / 10_000) as u64;
        if price_e6 <= stop_price_e6 {
            st.triggered = true;
            return TopExitStep {
                state: st,
                action: TopExitAction::Sell(TopExitTriggerReason::ShelfTrailingStop),
            };
        }
        return TopExitStep {
            state: st,
            action: TopExitAction::Armed {
                effective_trail_bps,
                stop_price_e6,
            },
        };
    }

    TopExitStep {
        state: st,
        action: TopExitAction::Idle,
    }
}
