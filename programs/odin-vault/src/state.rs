//! Versioned binary state accounts:
//! - `ProtocolConfig` (`CFG_V001`, global 50/50 charity & founder treasury configuration + cumulative counters)
//! - `OracleSignal` (`ORC_V001`, Odin headline / macro inference oracle PDA)
//! - `VaultState` (`VLT_V001`, isolated per-owner cyclical AMM LP + 8h shelf top-exit vault)

use odin_core::defense::{
    DownPolicy, TrendState, DEFAULT_GATE_MARGIN_BPS, MAX_RECENTERS_PER_DAY, PSI_PRIOR_E12,
};
use odin_core::risk::{
    effective_cap_e6, effective_charity_share_bps, DEFAULT_CARVEOUT_USD_E6, DEFAULT_GOAL_USD_E6,
    FUN_MONEY_CHARITY_SHARE_BPS, HALT_FRACTION_BPS, HARD_CAP_USD_E6, MAX_PROTOCOL_FEE_BPS,
};
use odin_core::top_exit::{
    TopExitPolicy, TopExitState, DEFAULT_TOP_ARM_GAIN_BPS, DEFAULT_TOP_MIN_TRAIL_BPS,
    DEFAULT_TOP_SHELF_SECS, DEFAULT_TOP_TRAIL_BPS,
};
use odin_core::Pubkey;

use crate::error::VaultError;

pub const PROTOCOL_DISCRIMINATOR: [u8; 8] = *b"CFG_V001";
pub const PROTOCOL_VERSION: u8 = 1;
pub const PROTOCOL_CONFIG_LEN: usize = 176;

pub const ORACLE_DISCRIMINATOR: [u8; 8] = *b"ORC_V001";
pub const ORACLE_VERSION: u8 = 1;
pub const ORACLE_SIGNAL_LEN: usize = 112;

pub const VAULT_DISCRIMINATOR: [u8; 8] = *b"VLT_V001";
pub const VAULT_VERSION: u8 = 1;
pub const VAULT_STATE_LEN: usize = 640;

pub const CHARITY_DAO_DISCRIMINATOR: [u8; 8] = *b"DAO_V001";
pub const CHARITY_DAO_VERSION: u8 = 1;
pub const CHARITY_DAO_LEN: usize = 384;
pub const MAX_DAO_CANDIDATES: usize = 4;
/// Genesis #1 active effective charity in The Gambia: UN World Food Programme Home-Grown School Feeding (`"WFP_GAMBIA_MEALS"`).
pub const GENESIS_BENEFACTOR_GAMBIA: [u8; 16] = *b"WFP_GAMBIA_MEALS";
/// Genesis #2 proposed effective charity in The Gambia: United Purpose / Self Help Africa Bio-Fortified Food (`"UP_GAMBIA_FOOD"`).
pub const GENESIS_BENEFACTOR_UP_GAMBIA_FOOD: [u8; 16] = *b"UP_GAMBIA_FOOD\0\0";
/// Genesis #3 proposed effective charity in The Gambia: Gambia Red Cross Society Direct Nutrition Relief (`"GRCS_NUTRITION"`).
pub const GENESIS_BENEFACTOR_GRCS_NUTRITION: [u8; 16] = *b"GRCS_NUTRITION\0\0";
/// All three Genesis vetted, secular, direct-food charities in The Gambia (zero Sendwave personal wire DMs).
pub const GENESIS_GAMBIA_EFFECTIVE_CHARITIES: [[u8; 16]; 3] = [
    GENESIS_BENEFACTOR_GAMBIA,
    GENESIS_BENEFACTOR_UP_GAMBIA_FOOD,
    GENESIS_BENEFACTOR_GRCS_NUTRITION,
];

pub fn encode_benefactor_code(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = name.trim().as_bytes();
    let len = bytes.len().min(16);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

pub fn decode_benefactor_code(code: &[u8; 16]) -> &str {
    let end = code.iter().position(|&b| b == 0).unwrap_or(16);
    core::str::from_utf8(&code[..end]).unwrap_or("UNKNOWN")
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BenefactorCandidate {
    pub code: [u8; 16],
    pub treasury: Pubkey,
    pub votes_weight: u64,
    pub total_distributed_usd_e6: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CharityDaoState {
    pub bump: u8,
    pub epoch: u32,
    pub candidate_count: u8,
    pub active_benefactor_code: [u8; 16],
    pub active_benefactor_treasury: Pubkey,
    pub total_votes_cast: u64,
    pub candidates: [BenefactorCandidate; MAX_DAO_CANDIDATES],
}

impl CharityDaoState {
    pub fn serialize(&self, out: &mut [u8]) -> Result<(), VaultError> {
        if out.len() < CHARITY_DAO_LEN {
            return Err(VaultError::InvalidAccountData);
        }
        let mut w = CursorMut::new(out);
        w.write_bytes(&CHARITY_DAO_DISCRIMINATOR);
        w.write_u8(CHARITY_DAO_VERSION);
        w.write_u8(self.bump);
        w.write_u32(self.epoch);
        w.write_u8(self.candidate_count);
        w.write_bytes(&self.active_benefactor_code);
        w.write_pubkey(&self.active_benefactor_treasury);
        w.write_u64(self.total_votes_cast);
        for c in &self.candidates {
            w.write_bytes(&c.code);
            w.write_pubkey(&c.treasury);
            w.write_u64(c.votes_weight);
            w.write_u64(c.total_distributed_usd_e6);
        }
        while w.pos < CHARITY_DAO_LEN {
            w.write_u8(0);
        }
        Ok(())
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < CHARITY_DAO_LEN || data[0..8] != CHARITY_DAO_DISCRIMINATOR {
            return Err(VaultError::InvalidAccountData);
        }
        let mut r = CursorRef::new(&data[8..]);
        if r.read_u8()? != CHARITY_DAO_VERSION {
            return Err(VaultError::InvalidAccountData);
        }
        let bump = r.read_u8()?;
        let epoch = r.read_u32()?;
        let candidate_count = r.read_u8()?;
        if usize::from(candidate_count) > MAX_DAO_CANDIDATES {
            return Err(VaultError::InvalidAccountData);
        }
        let active_benefactor_code = r.read_bytes16()?;
        let active_benefactor_treasury = r.read_pubkey()?;
        let total_votes_cast = r.read_u64()?;
        let mut candidates = [BenefactorCandidate::default(); MAX_DAO_CANDIDATES];
        for slot in &mut candidates {
            *slot = BenefactorCandidate {
                code: r.read_bytes16()?,
                treasury: r.read_pubkey()?,
                votes_weight: r.read_u64()?,
                total_distributed_usd_e6: r.read_u64()?,
            };
        }
        Ok(Self {
            bump,
            epoch,
            candidate_count,
            active_benefactor_code,
            active_benefactor_treasury,
            total_votes_cast,
            candidates,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum AllocationMode {
    #[default]
    Flat = 0,
    Buy80_20 = 1,
    Hodl50_50 = 2,
    Sell20_80 = 3,
}

impl AllocationMode {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Flat),
            1 => Some(Self::Buy80_20),
            2 => Some(Self::Hodl50_50),
            3 => Some(Self::Sell20_80),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolConfig {
    pub bump: u8,
    pub admin: Pubkey,
    pub charity_treasury: Pubkey,
    pub founder_treasury: Pubkey,
    pub protocol_fee_bps: u16,
    pub total_charity_paid_wsol: u64,
    pub total_charity_paid_usdc: u64,
    pub total_founder_paid_wsol: u64,
    pub total_founder_paid_usdc: u64,
    pub total_charity_paid_usd_e6: u64,
    pub total_founder_paid_usd_e6: u64,
    pub total_protocol_fees_usd_e6: u64,
    /// Charity share of protocol fees in bps (`5_000` = 50/50 fun-money POC; `2_000` = 80/20 real launch).
    pub charity_share_bps: u16,
    /// Cumulative `$25` Gambia POC goal carve-out disbursements in micro-USDC.
    pub total_gambia_carveout_usd_e6: u64,
}

impl ProtocolConfig {
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.protocol_fee_bps > MAX_PROTOCOL_FEE_BPS {
            return Err(VaultError::InvalidProtocolConfig);
        }
        if self.charity_share_bps > 10_000 {
            return Err(VaultError::InvalidProtocolConfig);
        }
        if self.charity_treasury == Pubkey::ZERO || self.founder_treasury == Pubkey::ZERO {
            return Err(VaultError::InvalidProtocolConfig);
        }
        Ok(())
    }

    pub fn serialize(&self, out: &mut [u8]) -> Result<(), VaultError> {
        if out.len() < PROTOCOL_CONFIG_LEN {
            return Err(VaultError::InvalidAccountData);
        }
        let mut w = CursorMut::new(out);
        w.write_bytes(&PROTOCOL_DISCRIMINATOR);
        w.write_u8(PROTOCOL_VERSION);
        w.write_u8(self.bump);
        w.write_pubkey(&self.admin);
        w.write_pubkey(&self.charity_treasury);
        w.write_pubkey(&self.founder_treasury);
        w.write_u16(self.protocol_fee_bps);
        w.write_u64(self.total_charity_paid_wsol);
        w.write_u64(self.total_charity_paid_usdc);
        w.write_u64(self.total_founder_paid_wsol);
        w.write_u64(self.total_founder_paid_usdc);
        w.write_u64(self.total_charity_paid_usd_e6);
        w.write_u64(self.total_founder_paid_usd_e6);
        w.write_u64(self.total_protocol_fees_usd_e6);
        w.write_u16(effective_charity_share_bps(self.charity_share_bps));
        w.write_u64(self.total_gambia_carveout_usd_e6);
        while w.pos < PROTOCOL_CONFIG_LEN {
            w.write_u8(0);
        }
        Ok(())
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < PROTOCOL_CONFIG_LEN || data[0..8] != PROTOCOL_DISCRIMINATOR {
            return Err(VaultError::InvalidProtocolConfig);
        }
        let mut r = CursorRef::new(&data[8..]);
        if r.read_u8()? != PROTOCOL_VERSION {
            return Err(VaultError::InvalidProtocolConfig);
        }
        let bump = r.read_u8()?;
        let admin = r.read_pubkey()?;
        let charity_treasury = r.read_pubkey()?;
        let founder_treasury = r.read_pubkey()?;
        let protocol_fee_bps = r.read_u16()?;
        let total_charity_paid_wsol = r.read_u64()?;
        let total_charity_paid_usdc = r.read_u64()?;
        let total_founder_paid_wsol = r.read_u64()?;
        let total_founder_paid_usdc = r.read_u64()?;
        let total_charity_paid_usd_e6 = r.read_u64()?;
        let total_founder_paid_usd_e6 = r.read_u64()?;
        let total_protocol_fees_usd_e6 = r.read_u64()?;
        let raw_share = r.read_u16().unwrap_or(FUN_MONEY_CHARITY_SHARE_BPS);
        let total_gambia_carveout_usd_e6 = r.read_u64().unwrap_or(0);
        Ok(Self {
            bump,
            admin,
            charity_treasury,
            founder_treasury,
            protocol_fee_bps,
            total_charity_paid_wsol,
            total_charity_paid_usdc,
            total_founder_paid_wsol,
            total_founder_paid_usdc,
            total_charity_paid_usd_e6,
            total_founder_paid_usd_e6,
            total_protocol_fees_usd_e6,
            charity_share_bps: effective_charity_share_bps(raw_share),
            total_gambia_carveout_usd_e6,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleSignal {
    pub bump: u8,
    pub oracle_authority: Pubkey,
    pub regime: AllocationMode,
    pub confidence_bps: u16,
    pub headline_hash: [u8; 32],
    pub shelf_hours: u8,
    pub published_ts: i64,
    pub seq: u64,
}

impl OracleSignal {
    pub fn serialize(&self, out: &mut [u8]) -> Result<(), VaultError> {
        if out.len() < ORACLE_SIGNAL_LEN {
            return Err(VaultError::InvalidAccountData);
        }
        let mut w = CursorMut::new(out);
        w.write_bytes(&ORACLE_DISCRIMINATOR);
        w.write_u8(ORACLE_VERSION);
        w.write_u8(self.bump);
        w.write_pubkey(&self.oracle_authority);
        w.write_u8(self.regime as u8);
        w.write_u16(self.confidence_bps);
        w.write_bytes(&self.headline_hash);
        w.write_u8(self.shelf_hours);
        w.write_i64(self.published_ts);
        w.write_u64(self.seq);
        while w.pos < ORACLE_SIGNAL_LEN {
            w.write_u8(0);
        }
        Ok(())
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < ORACLE_SIGNAL_LEN || data[0..8] != ORACLE_DISCRIMINATOR {
            return Err(VaultError::InvalidOracleSignal);
        }
        let mut r = CursorRef::new(&data[8..]);
        if r.read_u8()? != ORACLE_VERSION {
            return Err(VaultError::InvalidOracleSignal);
        }
        let bump = r.read_u8()?;
        let oracle_authority = r.read_pubkey()?;
        let regime =
            AllocationMode::from_u8(r.read_u8()?).ok_or(VaultError::InvalidOracleSignal)?;
        let confidence_bps = r.read_u16()?;
        let headline_hash = r.read_bytes32()?;
        let shelf_hours = r.read_u8()?;
        let published_ts = r.read_i64()?;
        let seq = r.read_u64()?;
        Ok(Self {
            bump,
            oracle_authority,
            regime,
            confidence_bps,
            headline_hash,
            shelf_hours,
            published_ts,
            seq,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultConfig {
    pub cap_usd_e6: u64,
    pub goal_usd_e6: u64,
    pub carveout_usd_e6: u64,
    pub halt_fraction_bps: u16,
    pub halt_to_usdc: bool,
    pub half_width_bps: u16,
    pub min_half_width_bps: u16,
    pub max_half_width_bps: u16,
    pub vol_mult_bps: u16,
    pub edge_frac_bps: u16,
    pub slippage_bps: u16,
    pub down_policy: DownPolicy,
    pub skew_bps: u16,
    pub max_vol_bps: u16,
    pub resume_vol_bps: u16,
    pub gate_margin_bps: u16,
    pub auto_vol_gate: bool,
    pub top_arm_gain_bps: u16,
    pub top_arm_price_e6: u64,
    pub top_trail_bps: u16,
    pub top_min_trail_bps: u16,
    pub top_shelf_duration_secs: u32,
    pub top_hard_tp_price_e6: u64,
    pub subscribed_oracle: Pubkey,
    pub min_oracle_confidence_bps: u16,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            cap_usd_e6: HARD_CAP_USD_E6,
            goal_usd_e6: DEFAULT_GOAL_USD_E6,
            carveout_usd_e6: DEFAULT_CARVEOUT_USD_E6,
            halt_fraction_bps: HALT_FRACTION_BPS,
            halt_to_usdc: true,
            half_width_bps: 800,
            min_half_width_bps: 500,
            max_half_width_bps: 1_500,
            vol_mult_bps: 0,
            edge_frac_bps: 1_500,
            slippage_bps: 100,
            down_policy: DownPolicy::Skew,
            skew_bps: 7_500,
            max_vol_bps: 0,
            resume_vol_bps: 0,
            gate_margin_bps: DEFAULT_GATE_MARGIN_BPS,
            auto_vol_gate: false,
            top_arm_gain_bps: DEFAULT_TOP_ARM_GAIN_BPS,
            top_arm_price_e6: 0,
            top_trail_bps: DEFAULT_TOP_TRAIL_BPS,
            top_min_trail_bps: DEFAULT_TOP_MIN_TRAIL_BPS,
            top_shelf_duration_secs: DEFAULT_TOP_SHELF_SECS,
            top_hard_tp_price_e6: 0,
            subscribed_oracle: Pubkey::ZERO,
            min_oracle_confidence_bps: 6_000,
        }
    }
}

impl VaultConfig {
    pub fn validate_and_clamp(mut self) -> Result<Self, VaultError> {
        self.cap_usd_e6 = effective_cap_e6(self.cap_usd_e6);
        if self.half_width_bps < 100 {
            return Err(VaultError::InvalidConfig);
        }
        if self.min_half_width_bps < 100 || self.max_half_width_bps < self.min_half_width_bps {
            return Err(VaultError::InvalidConfig);
        }
        if self.halt_fraction_bps > 10_000
            || self.edge_frac_bps >= 5_000
            || self.slippage_bps > 2_000
        {
            return Err(VaultError::InvalidConfig);
        }
        if self.top_trail_bps == 0
            || self.top_trail_bps >= 5_000
            || self.top_min_trail_bps > self.top_trail_bps
        {
            return Err(VaultError::InvalidConfig);
        }
        if self.gate_margin_bps == 0 || self.gate_margin_bps > 10_000 {
            return Err(VaultError::InvalidConfig);
        }
        if self.min_oracle_confidence_bps > 10_000 {
            return Err(VaultError::InvalidConfig);
        }
        Ok(self)
    }

    pub fn top_exit_policy(&self) -> TopExitPolicy {
        TopExitPolicy {
            arm_gain_bps: self.top_arm_gain_bps,
            arm_price_e6: self.top_arm_price_e6,
            trail_bps: self.top_trail_bps,
            min_trail_bps: self.top_min_trail_bps,
            shelf_duration_secs: self.top_shelf_duration_secs,
            hard_tp_price_e6: self.top_hard_tp_price_e6,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RiskState {
    pub initial_book_usd_e6: u64,
    pub cycle_entry_book_usd_e6: u64,
    pub goal_reached: bool,
    pub goal_reached_ts: i64,
    pub halted: bool,
    pub halted_ts: i64,
    pub aside: bool,
    pub parked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeTracking {
    pub psi_e12: u64,
    pub last_fee_obs_ts: i64,
    pub last_fee_owed_a: u64,
    pub last_fee_owed_b: u64,
    pub fees_collected_usd_e6: u64,
    pub total_charity_paid_usd_e6: u64,
    pub total_founder_paid_usd_e6: u64,
    pub last_observed_vol_bps: u32,
    pub last_vol_ts: i64,
}

impl Default for FeeTracking {
    fn default() -> Self {
        Self {
            psi_e12: PSI_PRIOR_E12,
            last_fee_obs_ts: 0,
            last_fee_owed_a: 0,
            last_fee_owed_b: 0,
            fees_collected_usd_e6: 0,
            total_charity_paid_usd_e6: 0,
            total_founder_paid_usd_e6: 0,
            last_observed_vol_bps: 0,
            last_vol_ts: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultState {
    pub bump: u8,
    pub owner: Pubkey,
    pub signal_authority: Pubkey,
    pub whirlpool: Pubkey,
    pub vault_wsol: Pubkey,
    pub vault_usdc: Pubkey,
    pub position_mint: Pubkey,
    pub has_position: bool,
    pub pos_tick_lower: i32,
    pub pos_tick_upper: i32,
    pub pos_liquidity: u128,
    pub pos_opened_ts: i64,
    pub pos_entry_price_e6: u64,
    pub allocation: AllocationMode,
    pub last_oracle_seq: u64,
    pub config: VaultConfig,
    pub top_exit_state: TopExitState,
    pub risk_state: RiskState,
    pub trend_state: TrendState,
    pub fee_tracking: FeeTracking,
    pub recenters: [i64; MAX_RECENTERS_PER_DAY],
    pub total_enters: u32,
    pub total_recenters: u32,
    pub total_swaps: u32,
    pub total_top_exits: u32,
    pub last_crank_ts: i64,
    /// Program-custodied `JitoSOL` staked with Jito's validator pool on behalf of this vault.
    pub staked_jitosol_amount: u64,
    /// Underlying wrapped SOL principal lamports currently staked into Jito's validator pool.
    pub staked_wsol_principal_lamports: u64,
    /// Cumulative Jito validator + MEV staking yield harvested in lamports.
    pub total_jito_yield_lamports: u64,
    /// One-time `$25.00` Gambia POC carve-out paid in micro-USDC upon reaching the `$250` goal.
    pub gambia_carveout_paid_usd_e6: u64,
    /// Last Charity Benefactor DAO epoch in which this vault owner cast a TVL-weighted vote.
    pub last_voted_dao_epoch: u32,
}

impl VaultState {
    pub fn serialize(&self, out: &mut [u8]) -> Result<(), VaultError> {
        if out.len() < VAULT_STATE_LEN {
            return Err(VaultError::InvalidAccountData);
        }
        let mut w = CursorMut::new(out);
        w.write_bytes(&VAULT_DISCRIMINATOR);
        w.write_u8(VAULT_VERSION);
        w.write_u8(self.bump);
        w.write_pubkey(&self.owner);
        w.write_pubkey(&self.signal_authority);
        w.write_pubkey(&self.whirlpool);
        w.write_pubkey(&self.vault_wsol);
        w.write_pubkey(&self.vault_usdc);
        w.write_pubkey(&self.position_mint);
        w.write_bool(self.has_position);
        w.write_i32(self.pos_tick_lower);
        w.write_i32(self.pos_tick_upper);
        w.write_u128(self.pos_liquidity);
        w.write_i64(self.pos_opened_ts);
        w.write_u64(self.pos_entry_price_e6);
        w.write_u8(self.allocation as u8);
        w.write_u64(self.last_oracle_seq);

        w.write_u64(self.config.cap_usd_e6);
        w.write_u64(self.config.goal_usd_e6);
        w.write_u64(self.config.carveout_usd_e6);
        w.write_u16(self.config.halt_fraction_bps);
        w.write_bool(self.config.halt_to_usdc);
        w.write_u16(self.config.half_width_bps);
        w.write_u16(self.config.min_half_width_bps);
        w.write_u16(self.config.max_half_width_bps);
        w.write_u16(self.config.vol_mult_bps);
        w.write_u16(self.config.edge_frac_bps);
        w.write_u16(self.config.slippage_bps);
        w.write_u8(self.config.down_policy as u8);
        w.write_u16(self.config.skew_bps);
        w.write_u16(self.config.max_vol_bps);
        w.write_u16(self.config.resume_vol_bps);
        w.write_u16(self.config.gate_margin_bps);
        w.write_bool(self.config.auto_vol_gate);
        w.write_u16(self.config.top_arm_gain_bps);
        w.write_u64(self.config.top_arm_price_e6);
        w.write_u16(self.config.top_trail_bps);
        w.write_u16(self.config.top_min_trail_bps);
        w.write_u32(self.config.top_shelf_duration_secs);
        w.write_u64(self.config.top_hard_tp_price_e6);
        w.write_pubkey(&self.config.subscribed_oracle);
        w.write_u16(self.config.min_oracle_confidence_bps);

        w.write_bool(self.top_exit_state.armed);
        w.write_bool(self.top_exit_state.triggered);
        w.write_bool(self.top_exit_state.shelf_exit_locked);
        w.write_i64(self.top_exit_state.armed_ts);
        w.write_u64(self.top_exit_state.peak_price_e6);
        w.write_i64(self.top_exit_state.peak_ts);
        w.write_u64(self.top_exit_state.sold_price_e6);
        w.write_i64(self.top_exit_state.sold_ts);

        w.write_u64(self.risk_state.initial_book_usd_e6);
        w.write_u64(self.risk_state.cycle_entry_book_usd_e6);
        w.write_bool(self.risk_state.goal_reached);
        w.write_i64(self.risk_state.goal_reached_ts);
        w.write_bool(self.risk_state.halted);
        w.write_i64(self.risk_state.halted_ts);
        w.write_bool(self.risk_state.aside);
        w.write_bool(self.risk_state.parked);

        w.write_u64(self.trend_state.fast_e6);
        w.write_u64(self.trend_state.slow_e6);
        w.write_i64(self.trend_state.last_ts);
        w.write_i64(self.trend_state.since_ts);

        w.write_u64(self.fee_tracking.psi_e12);
        w.write_i64(self.fee_tracking.last_fee_obs_ts);
        w.write_u64(self.fee_tracking.last_fee_owed_a);
        w.write_u64(self.fee_tracking.last_fee_owed_b);
        w.write_u64(self.fee_tracking.fees_collected_usd_e6);
        w.write_u64(self.fee_tracking.total_charity_paid_usd_e6);
        w.write_u64(self.fee_tracking.total_founder_paid_usd_e6);
        w.write_u32(self.fee_tracking.last_observed_vol_bps);
        w.write_i64(self.fee_tracking.last_vol_ts);

        for &t in &self.recenters {
            w.write_i64(t);
        }
        w.write_u32(self.total_enters);
        w.write_u32(self.total_recenters);
        w.write_u32(self.total_swaps);
        w.write_u32(self.total_top_exits);
        w.write_i64(self.last_crank_ts);
        w.write_u64(self.staked_jitosol_amount);
        w.write_u64(self.staked_wsol_principal_lamports);
        w.write_u64(self.total_jito_yield_lamports);
        w.write_u64(self.gambia_carveout_paid_usd_e6);
        w.write_u32(self.last_voted_dao_epoch);

        while w.pos < VAULT_STATE_LEN {
            w.write_u8(0);
        }
        Ok(())
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, VaultError> {
        if data.len() < VAULT_STATE_LEN || data[0..8] != VAULT_DISCRIMINATOR {
            return Err(VaultError::InvalidAccountData);
        }
        let mut r = CursorRef::new(&data[8..]);
        if r.read_u8()? != VAULT_VERSION {
            return Err(VaultError::InvalidAccountData);
        }
        let bump = r.read_u8()?;
        let owner = r.read_pubkey()?;
        let signal_authority = r.read_pubkey()?;
        let whirlpool = r.read_pubkey()?;
        let vault_wsol = r.read_pubkey()?;
        let vault_usdc = r.read_pubkey()?;
        let position_mint = r.read_pubkey()?;
        let has_position = r.read_bool()?;
        let pos_tick_lower = r.read_i32()?;
        let pos_tick_upper = r.read_i32()?;
        let pos_liquidity = r.read_u128()?;
        let pos_opened_ts = r.read_i64()?;
        let pos_entry_price_e6 = r.read_u64()?;
        let allocation =
            AllocationMode::from_u8(r.read_u8()?).ok_or(VaultError::InvalidAccountData)?;
        let last_oracle_seq = r.read_u64()?;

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
            down_policy: DownPolicy::from_u8(r.read_u8()?).ok_or(VaultError::InvalidAccountData)?,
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

        let top_exit_state = TopExitState {
            armed: r.read_bool()?,
            triggered: r.read_bool()?,
            shelf_exit_locked: r.read_bool()?,
            armed_ts: r.read_i64()?,
            peak_price_e6: r.read_u64()?,
            peak_ts: r.read_i64()?,
            sold_price_e6: r.read_u64()?,
            sold_ts: r.read_i64()?,
        };

        let risk_state = RiskState {
            initial_book_usd_e6: r.read_u64()?,
            cycle_entry_book_usd_e6: r.read_u64()?,
            goal_reached: r.read_bool()?,
            goal_reached_ts: r.read_i64()?,
            halted: r.read_bool()?,
            halted_ts: r.read_i64()?,
            aside: r.read_bool()?,
            parked: r.read_bool()?,
        };

        let trend_state = TrendState {
            fast_e6: r.read_u64()?,
            slow_e6: r.read_u64()?,
            last_ts: r.read_i64()?,
            since_ts: r.read_i64()?,
        };

        let fee_tracking = FeeTracking {
            psi_e12: r.read_u64()?,
            last_fee_obs_ts: r.read_i64()?,
            last_fee_owed_a: r.read_u64()?,
            last_fee_owed_b: r.read_u64()?,
            fees_collected_usd_e6: r.read_u64()?,
            total_charity_paid_usd_e6: r.read_u64()?,
            total_founder_paid_usd_e6: r.read_u64()?,
            last_observed_vol_bps: r.read_u32()?,
            last_vol_ts: r.read_i64()?,
        };

        let mut recenters = [0i64; MAX_RECENTERS_PER_DAY];
        for slot in &mut recenters {
            *slot = r.read_i64()?;
        }

        Ok(Self {
            bump,
            owner,
            signal_authority,
            whirlpool,
            vault_wsol,
            vault_usdc,
            position_mint,
            has_position,
            pos_tick_lower,
            pos_tick_upper,
            pos_liquidity,
            pos_opened_ts,
            pos_entry_price_e6,
            allocation,
            last_oracle_seq,
            config,
            top_exit_state,
            risk_state,
            trend_state,
            fee_tracking,
            recenters,
            total_enters: r.read_u32()?,
            total_recenters: r.read_u32()?,
            total_swaps: r.read_u32()?,
            total_top_exits: r.read_u32()?,
            last_crank_ts: r.read_i64()?,
            staked_jitosol_amount: r.read_u64().unwrap_or(0),
            staked_wsol_principal_lamports: r.read_u64().unwrap_or(0),
            total_jito_yield_lamports: r.read_u64().unwrap_or(0),
            gambia_carveout_paid_usd_e6: r.read_u64().unwrap_or(0),
            last_voted_dao_epoch: r.read_u32().unwrap_or(0),
        })
    }
}

pub(crate) struct CursorMut<'a> {
    buf: &'a mut [u8],
    pub pos: usize,
}

impl<'a> CursorMut<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
    }
    pub fn write_u8(&mut self, v: u8) {
        self.buf[self.pos] = v;
        self.pos += 1;
    }
    pub fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }
    pub fn write_u16(&mut self, v: u16) {
        self.write_bytes(&v.to_le_bytes());
    }
    pub fn write_u32(&mut self, v: u32) {
        self.write_bytes(&v.to_le_bytes());
    }
    pub fn write_i32(&mut self, v: i32) {
        self.write_bytes(&v.to_le_bytes());
    }
    pub fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }
    pub fn write_i64(&mut self, v: i64) {
        self.write_bytes(&v.to_le_bytes());
    }
    pub fn write_u128(&mut self, v: u128) {
        self.write_bytes(&v.to_le_bytes());
    }
    pub fn write_pubkey(&mut self, pk: &Pubkey) {
        self.write_bytes(&pk.0);
    }
}

pub(crate) struct CursorRef<'a> {
    buf: &'a [u8],
    pub pos: usize,
}

impl<'a> CursorRef<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        if self.pos + n > self.buf.len() {
            return Err(VaultError::InvalidInstruction);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn read_u8(&mut self) -> Result<u8, VaultError> {
        Ok(self.take(1)?[0])
    }
    pub fn read_bool(&mut self) -> Result<bool, VaultError> {
        Ok(self.read_u8()? != 0)
    }
    pub fn read_u16(&mut self) -> Result<u16, VaultError> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    pub fn read_u32(&mut self) -> Result<u32, VaultError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub fn read_i32(&mut self) -> Result<i32, VaultError> {
        let s = self.take(4)?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub fn read_u64(&mut self) -> Result<u64, VaultError> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
    pub fn read_i64(&mut self) -> Result<i64, VaultError> {
        let s = self.take(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
    pub fn read_u128(&mut self) -> Result<u128, VaultError> {
        let s = self.take(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(s);
        Ok(u128::from_le_bytes(arr))
    }
    pub fn read_pubkey(&mut self) -> Result<Pubkey, VaultError> {
        let s = self.take(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(s);
        Ok(Pubkey(arr))
    }
    pub fn read_bytes32(&mut self) -> Result<[u8; 32], VaultError> {
        let s = self.take(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(s);
        Ok(arr)
    }
    pub fn read_bytes16(&mut self) -> Result<[u8; 16], VaultError> {
        let s = self.take(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(s);
        Ok(arr)
    }
}
