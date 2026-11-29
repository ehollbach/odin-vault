# `odin-vault` — Open Multi-Tenant Solana EDH Cyclical AMM LP & Shelf Top-Exit Vault

Zero-dependency, `no_std`-capable Solana EDH smart contract (`programs/odin-vault`), pure fixed-point math library (`crates/odin-core`), and off-chain signal/keeper/oracle CLI (`crates/odin-cli`) for concentrated-liquidity Orca Whirlpool (`SOL/USDC`) vaults.

---

## Genesis Mission — Direct Food & Nutrition in The Gambia (`DAO_V001`)

![Genesis Benefactors — Direct Nutrition in The Gambia](assets/gambia-genesis.jpg)

> **Disbursement Policy (Food in Stomachs, Not Sendwave Wire Hustles):**
> Charitable fee flows (`50%` during the `$175 → $250` fun-money POC + `$25.00` Gambia POC carve-out, and **`80%` of protocol fees** in real-launch `80/20` mode) are routed exclusively to **audited, secular, direct-nutrition and food-security programs operating on the ground in The Gambia** — never to religious proselytizing or unverified personal Sendwave wire requests.

### Genesis Epoch 1 Proposed Effective Charities (`GENESIS_GAMBIA_EFFECTIVE_CHARITIES`)

| DAO Candidate Index | On-Chain Code (`[u8; 16]`) | Organization & Direct-Food Program in The Gambia | Verification & Impact Model |
| :---: | :--- | :--- | :--- |
| **`#0` (Genesis Active)** | `WFP_GAMBIA_MEALS` | **UN World Food Programme (WFP) The Gambia — Home-Grown School Feeding (HGSF) & ShareTheMeal** | Buys rice, cowpeas, groundnuts, and vegetables directly from Gambian smallholder farmers to serve daily hot mid-morning meals in Gambian public schools (evaluated via WFP + World Bank DIME randomized controlled trials). |
| **`#1` (Genesis Proposed)** | `UP_GAMBIA_FOOD` | **United Purpose / Self Help Africa — The Gambia Bio-Fortified Food & Community Gardens** | Secular grassroots NGO operating women-led community gardens, iron/vitamin-A bio-fortified crops, and village grain banks across rural Gambian districts. |
| **`#2` (Genesis Proposed)** | `GRCS_NUTRITION` | **Gambia Red Cross Society (IFRC) — Direct Emergency Food & Maternal/Child Nutrition Relief** | Neutral, non-sectarian Red Cross chapter delivering direct bulk food rations (rice, fortify oil, pulses) and acute malnutrition screening across all 7 regions of The Gambia. |

---

## Architecture

| Crate / Program | Role | Dependencies |
|---|---|---|
| [`crates/odin-core`](crates/odin-core/Cargo.toml) | `#![no_std]` Q64.64 Whirlpool math, analytical tick-range solver (`Buy80_20` / `Hodl50_50`), 8h shelf top-exit detector, `$250` hard cap, `$250 → $200` Cat-NFT carve-out, `75%` loss-halt circuit breaker, 6h/48h EMAs, `psi` fee EMA & auto vol gate, churn brake, 50/50 charity/founder fee split, Base58, SHA-256/512, RFC 8032 Ed25519, Solana PDA | **Zero** (`core` only) |
| [`programs/odin-vault`](programs/odin-vault/Cargo.toml) | Native Solana EDH program (`cdylib` + `rlib`) with Pinocchio-style zero-copy ABI (`entrypoint`, `sol_invoke_signed_c`, `sol_try_find_program_address`, `sol_get_clock_sysvar`), `ProtocolConfig` (`CFG_V001`), `OracleSignal` (`ORC_V001`), per-owner `VaultState` (`VLT_V001`), Orca Whirlpool + SPL Token CPIs, and in-memory SVM simulator | `odin-core` only |
| [`crates/odin-cli`](crates/odin-cli/Cargo.toml) | Std-only CLI for deriving PDAs, publishing Odin headline inference signals, initializing vaults, calling bottoms, cranking, withdrawing, and running `simulate-cycle` | `odin-core`, `odin-vault` |

---

## Key Mechanics & Security Invariants

1. **Cold Custody Owner vs Hot Signal Authority (`VaultState`, seeds = `[b"vault", owner]`):**
   - `InitializeVault`, `Deposit`, `RotateSignalAuthority`, `SetOracleSubscription`, `ResetHalt`, and `Withdraw` strictly require `owner` to sign.
   - `Withdraw` enforces destination SPL token accounts belong to `vault.owner` and `signal_authority` is strictly forbidden.
   - `CallBottom` (`Buy80_20` | `Hodl50_50` | `Sell20_80`) may be signed by either `owner` or `signal_authority`.
   - `Crank` is permissionless when using strictly on-chain Whirlpool price, `Clock`, and subscribed `OracleSignal` accounts (passing external `observed_daily_vol_bps` requires `signal_authority` or `owner`).

2. **Cyclical Postures & 8-Hour Shelf Top-Exit (`step_top_exit`):**
   - **`Buy80_20`**: Analytical closed-form upward-skewed range around spot whose active Whirlpool LP deposit is ~80% SOL / 20% USDC.
   - **`Hodl50_50`**: Symmetric `±half_width_bps` range at ~50% SOL / 50% USDC.
   - **`Sell20_80`**: **40% of `active_cap_usd` in symmetric 50/50 Whirlpool LP (`20% SOL + 20% USDC`) + 60% pure protected USDC idle in `vault_usdc` PDA.**
   - **8-Hour Shelf Time-Decay**: Once price reaches `entry * (1 + arm_gain_bps)` (or `hard_tp_price_e6`), trailing pullback tightens linearly from `trail_bps` (`100 bps`) down to `min_trail_bps` (`35 bps`) over `28_800s` (8h), capturing both sharp right-shoulder rollovers and stale plateaus before the dump cliff, then latching `shelf_exit_locked = true` until the next bottom call.

3. **80/20 Incoming-Capital Profit Split, On-Chain Charity & Founder Performance Fee Split (`50/50` POC vs `80/20` Real Launch) & `$25` Gambia POC Disbursement:**
   - **Incoming Capital Profits Split `80/20` (`ORIGINATING_WALLET_PROFIT_SHARE_BPS = 8_000` / `DAO_PROFIT_TIP_BPS = 2_000`)**: Across harvested AMM LP fees, 8h shelf top-capture alpha, Jito validator staking yield, and direct `Withdraw(close_lp = true)` settlements, **`80%` of realized profits return to the originating wallet** and **`20%` tip out to the DAO/protocol** so the DAO always gets tipped out — **zero management fee on principal, zero fee when unprofitable**.
   - **Two Split Tiers (`ProtocolConfig.charity_share_bps`)**:
     - **`50/50` (`FUN_MONEY_CHARITY_SHARE_BPS = 5_000`)**: Used for the `$175 → $250` fun-money POC (`10%` fee split `50%` to `charity_treasury` / `50%` to `founder_treasury`).
     - **`80/20` (`REAL_LAUNCH_CHARITY_SHARE_BPS = 8_000`)**: Used for the real launch with actual capital (**`80%` of fees to charitable off-chain locations** / `20%` to founder/oracle operations, with `protocol_fee_bps` automatically set to `DAO_PROFIT_TIP_BPS = 2_000` via `SetProtocolSplit` / `odin-cli set-protocol-split --split 80-20`).
   - **`$25.00` to The Gambia at `$250` POC Goal (`GAMBIA_POC_PAYOUT_USD_E6 = 25_000_000`)**: When the `$175 → $250` POC latches `goal_reached = true` at `$250` and carves out `$50` (`$250 → $200` active cap), `DisburseGambiaCarveout` (`odin-cli disburse-gambia`) transfers **`$25.00` USDC** (50% of that `$50` carve-out) directly from `vault_usdc` to `charity_treasury` (**The Gambia**, genesis benefactor #1) while the remaining `$25.00` stays reserved in the vault and `$200.00` continues compounding.
   - **On-Chain Charity Benefactor DAO (`CharityDaoState`, `DAO_V001`, seeds = `[b"charity_dao"]`, PDA `CTPMwtvwrfr3WsDncTWWifZUVLwYD2ZxC1HZtznmcXG8`)**:
     - Genesis Epoch 1 initializes with the 3 vetted, secular direct-nutrition charities in The Gambia (`WFP_GAMBIA_MEALS` active `#0`, `UP_GAMBIA_FOOD` `#1`, `GRCS_NUTRITION` `#2`).
     - Vault owners vote once per epoch via `VoteCharityBenefactor` (`odin-cli vote-benefactor`), weighted by their on-chain vault TVL + program-custodied `JitoSOL`, to elect or rotate active charitable off-chain locations (`ProposeCharityBenefactor` / `FinalizeCharityEpoch`).
     - **Live Mainnet-Beta Fibonacci $\frac{1}{89} \times 10^8$ DAO Governance Token (`97P71oBpjVNG8jLHhiKhX3dEBbfcm6XSGWRWkbtmvRGR`)**: Initial supply of $\lfloor \frac{10^8}{89} \rfloor = 1,123,595.505617$ tokens (`6` decimals), allocating **`1,000,000` tokens (`89.00%`)** to the founder (`EMS8UGeJn6b36WEgyZ7SsppMXGQLqsX4ATxApCmCjH1v`, ATA `3LsjELGLMnXgJfqmswxu3rUgRdiFJSpkm9w8X57FE7Cy`) and **`123,595.505617` tokens (`11.00%`)** to the Charity DAO reserve (`CTPMwtvwrfr3WsDncTWWifZUVLwYD2ZxC1HZtznmcXG8`, ATA `92AZESJdyvCc5h1rin9UC9Jeum98vQjgkiyRyv9Y6tkW`).

4. **Program-Custodied Wrapped SOL Staked with Jito's Validator Pool (`JitoSOL` CPI):**
   - Program-custodied wrapped SOL in `vault_wsol` can be staked directly into **Jito's liquid staking pool** (`Jito4APyf642JPZPx3hGc6WWJ8zPKtRbRs4P815Awbb`, SPL Stake Pool program `SPoo1Ku8WFXoNDMHPsrGSTSG1Y47rzgn41SLUNakuHy`) via `StakeJito` (`odin-cli stake-jito`), minting `JitoSOL` (`J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn`) into the vault PDA's `vault_jitosol` ATA.
   - `UnstakeJito` (`odin-cli unstake-jito`) redeems `JitoSOL` back into `vault_wsol` and splits harvested Jito validator + MEV staking yield above `staked_wsol_principal_lamports` according to `charity_share_bps` (`50/50` in POC mode or `80/20` in real-launch mode).

4. **Odin Headline Inference Oracle (`OracleSignal`, seeds = `[b"oracle", oracle_authority]`):**
   - Off-chain Odin headline inference publishes cyclical repricing signals once on-chain via `PublishOracleSignal { regime, confidence_bps, headline_hash, shelf_hours }`.
   - Any subscribed user vault (`subscribed_oracle` + `min_oracle_confidence_bps`) permissionlessly cranks against the published `OracleSignal` PDA, while individual stakers can still call their own bottoms anytime via `signal_authority`.

5. **Risk Guardrails & `$250 → $200` Cat-NFT Carve-Out:**
   - Compile-time `HARD_CAP_USD_E6 = 250_000_000` ($250).
   - Once `book_usd >= $250`, permanently latches `goal_reached = true` and reduces `active_cap_usd` to `$200`, keeping `$50` USDC idle for the Minimal Cat NFT while compounding the remaining `$200`.
   - `75%` loss-halt circuit breaker closes LP, sweeps SOL → USDC (`halt_to_usdc`), and pauses until `owner` calls `ResetHalt`.

---

## Quickstart

### Run All Tests, Clippy & End-to-End Cycle Simulation (100% Offline)

```bash
CARGO_HOME=/tmp/cargo-odin cargo test --workspace
CARGO_HOME=/tmp/cargo-odin cargo clippy --workspace --all-targets -- -D warnings
CARGO_HOME=/tmp/cargo-odin cargo run -p odin-cli -- simulate-cycle
```

### Multi-Tenant CLI Workflow

```bash
# 1. Derive vault & token ATAs for any Solana wallet
OWNER=$(solana address)
cargo run -p odin-cli -- derive-vault --owner "$OWNER"

# 2. Initialize vault with a separate hot signal_authority and optional Odin Oracle subscription
cargo run -p odin-cli -- init \
  --owner "$OWNER" \
  --signal <HOT_SIGNAL_PUBKEY> \
  --cap-usd 250 --half-width-bps 800 --arm-bps 250 --shelf-hours 8 \
  --dry-run

# 3. Call bottom into 80/20 SOL/USDC LP (preview analytical ticks at spot $80)
cargo run -p odin-cli -- call-bottom \
  --owner "$OWNER" --mode 80-20 --spot-price 80 --dry-run

# 4. Permissionless / keeper crank (monitors 8h shelf exit, loss halt, $250 carve-out, and Odin oracle)
cargo run -p odin-cli -- crank --owner "$OWNER" --dry-run

# 5. Automated public off-chain oracle -> multi-tenant on-chain repricing + Jito idle-wSOL sweep
cargo run -p odin-cli -- auto-reprice \
  --authority "$OWNER" \
  --owners "$OWNER" \
  --headline "Macro bottom inflow discount available" \
  --auto-stake-jito --dry-run

# 6. Cold-owner-only withdrawal
cargo run -p odin-cli -- withdraw --owner "$OWNER" --close-lp --dry-run
```

### Build Solana EDH Program (`.so`)

```bash
cargo build-sbf --manifest-path programs/odin-vault/Cargo.toml
```

---

## License

Released under the [MIT License](LICENSE). The on-chain Solana EDH program (`programs/odin-vault`), fixed-point math library (`crates/odin-core`), and permissionless keeper/crank CLI (`crates/odin-cli`) are open source; external off-chain inference oracles connect via the public `PublishOracleSignal` instruction interface.
