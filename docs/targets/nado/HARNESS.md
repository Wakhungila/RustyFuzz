# Nado Foundry harness — phase 1 and first lead tests

Location: `targets/nado/` (Foundry project; `contracts/` is a copy of
`nadohq/nado-contracts@f96c3e6` `core/contracts/`).

## Build

```
cd targets/nado
export PATH="$HOME/.foundry/bin:$PATH"
forge build
forge test
```

- solc `0.8.13`, optimizer runs `800`; `Endpoint.sol` and `Clearinghouse.sol`
  use runs `50` through `compilation_restrictions` (same as
  `core/hardhat.config.ts`).
- `dynamic_test_linking = false` must stay in `[profile.default]` (not in
  `[profile.default.invariant]`). It embeds creation bytecode in the test
  artifacts so the Rust runner does not see `vm.deployCode`, which it does not
  support.
- Artifact sizes (runs 50): `Endpoint` 15,467 bytes, `Clearinghouse` 23,883
  bytes. Both are under the 24,576 byte limit.
- Dependencies: OpenZeppelin `4.8.0` (`package.json`), `forge-std` in `lib/`.
  `out/`, `cache/`, `lib/`, `node_modules/` are git-ignored.

### DirectDepositV1 bytecode hash (open item)

`ContractOwner.createDirectDepositV1` requires
`keccak256(type(DirectDepositV1).creationCode) == 0x7974df41...707874e7`.
The Foundry build gives a different hash (`0x7bb9...`/`0x5cd4...`) because
Forge always puts its remapping list into the Solidity metadata, while
Hardhat passes no remappings. The runtime code is the same. So
`createDirectDepositV1` reverts in the harness. Do not test that path until
the harness builds `DirectDepositV1` with Hardhat (or with empty remappings).

## What the harness deploys

`test/NadoTestBase.t.sol`

- ERC1967 proxies (no admin) for SpotEngine, PerpEngine, OffchainExchange,
  Clearinghouse, Endpoint, Verifier, WithdrawPool; ClearinghouseLiq and
  EndpointTx are plain implementations (delegatecall targets).
- The test contract is the owner/admin. `ContractOwner`, `ContractOwnerExt`,
  `ProxyManager`, `Airdrop` are not deployed.
- Verifier has 1 Schnorr pubkey and 1 ECDSA signer (fixed test keys). The
  base contract signs real Schnorr batches in Solidity (`_schnorrSign`) and
  real EIP-712 user transactions, orders, compact signatures and fast
  withdrawal signatures.
- Products: quote (6 decimals), spot WETH-like product 1 (18 decimals,
  $2000), perp product 2 ($2000, size increment 0.01, min size $10), NLP
  product 11 ($1). Risk weights are local test values (long 0.90/0.95,
  short 1.10/1.05; NLP 1.0). They are not the live Ink values.
- Deposits use the real path: `depositCollateralWithReferral`, then a 3-day
  warp and `executeSlowModeTransaction`. Slow-mode user transactions go
  through `submitSlowModeTransaction` and the same warp/execute path.
- Because `block.chainid == 31337`, the slow-mode execution calls
  `processSlowModeTransaction` directly (no try/catch), so a failing
  slow-mode entry reverts the test instead of being silently skipped.

## Test files

- `test/HarnessSmoke.t.sol`: deposit + signed withdraw, spot order match,
  linked signer through slow mode. 3 tests, all pass.
- `test/NadoLeads.t.sol`: first lead tests, all pass.

## Lead results (as observed in the harness)

| Lead | Test | Observed |
|---|---|---|
| 2 | `test_lead2_socialize_zero_open_interest_reverts_finalize` | Confirmed. After two users open and close a perp at a loss, `openInterest == 0` and the underwater account has `amount == 0`, `vQuoteBalance < 0`. Finalizing it reverts in `PerpEngine.socializeSubaccount` (division by `openInterest == 0`). The bad debt cannot be socialized; finalization is blocked. |
| 3 | `test_lead3_zero_fill_charges_taker_min_fee` | Confirmed. Orders of 0.5 with size increment 1 truncate the taker delta to 0. The fill is zero, `filledAmounts` stays 0, positions do not move, but the taker pays the minSize flat fee (0.002e18) and market `collectedFees` gets it. |
| 4 | `test_lead4_fast_withdraw_idx_collides_with_next_withdrawal` | Confirmed mechanics. A fast withdrawal at `idx == nSubmissions` marks the index. A later slow-mode `WithdrawCollateral` executed at the same `idx` has its tokens sent from Clearinghouse to the pool, then `submitWithdrawal` returns early on `markedIdxs[idx]`. The user's balance is debited and the tokens stay in the pool. Caveat: fast withdrawal signatures come from the Verifier ECDSA signers, so the collision needs a signer-approved index. |
| 5 | `test_lead5_nlp_zero_price_reverts_negative_price_mints_debt` | Confirmed. `oraclePriceX18 == 0` reverts (div by zero). `oraclePriceX18 == -1e18` succeeds: the user gets a negative NLP balance, N_ACCOUNT the opposite balance, quote is debited, initial health is still >= 0 because the negative price makes the negative NLP balance count as a positive asset. The oracle price is not in the signed digest (sequencer-supplied). |
| 6 | `test_lead6_venue_operator_nonce_sharing` | Confirmed. A venue transfer signed by the operator increments `nonces[operator]`. A user transaction from the operator's own subaccount with the old nonce reverts; the next nonce works. This is the documented shared per-address counter, not a separate bug by itself. |
| 7 | `test_lead7_tier_128_wraps_mask_custom_rates_ignored` | Confirmed. `updateTierFeeRates(tier = 128, ...)` stores rates but `uint128(1) << 128 == 0`, so the mask bit is never set. A user in tier 128 gets default rates (0 maker, 2 bps taker); tier 127 custom rates apply. Needs owner (trusted) action to call `updateTierFeeRates`. |
| 8 | `test_lead8_spot_interest_accrual` | Baseline passes. One day of interest: borrower debt grows, depositor earns, 20% fee goes to FEES_ACCOUNT, `totalBorrowsNormalized` is unchanged, `assertUtilization` holds. No rounding failure seen in this setup. |
| 1 | `test_lead1_globalLastLiquidationFeesChangesFinalization` (fork, `test/ForkPocLead1.t.sol`) | Confirmed mechanics. Global `lastLiquidationFees` (last writer wins) changes another account's finalization. Perp product 66, real Ink params: Alice (20M long) and Bob (40M long) are liquidated against Carol (short maker). Run 1: liquidate Alice, finalize Alice -> insurance after = feeAlice (5.43025e22). Run 2: liquidate Alice, liquidate Bob (feeBob = 2 * feeAlice), finalize Alice -> insurance after = feeBob (1.08605e23), and cumulative long funding is lower by feeAlice / openInterest (4.5252e14 x18). The code comment at `ClearinghouseLiq.sol:596-601` already acknowledges the global variable. |

## Triage notes on these results

- Lead 2 is the strongest candidate so far: blocked finalization / socialisation
  when open interest is zero. Check impact against the program scope (loss of
  funds vs. DoS of liquidation).
- Lead 3 is a user-visible fee on a zero fill, but the taker signed the dust
  order and the sequencer chose the match. Low severity.
- Lead 4 needs signer co-signing of a future index. Check whether the
  fast-withdrawal signer flow can produce `idx == nSubmissions` by accident.
- Lead 5: the missing positivity check is real, but the oracle price is
  sequencer-controlled and not signed by the user. Triage as trusted-input
  validation unless a user-reachable path supplies the price.
- Lead 7: owner-only input; likely out of scope (trusted owner).
- Lead 6: documented design choice.
- Lead 8: no issue found in the baseline case.

## Invariant suite (phase 3, partial)

`test/NadoInvariant.t.sol` has a bounded stateful handler (`NadoHandler`:
depositQuote, depositSpot, withdrawQuote, spotTick, setPrices, matchSpot,
matchPerp) and 5 invariants (16 runs × 30 depth). `NadoHandler.setUp` is
guarded with a one-time `initialized` flag: Foundry treats every external
function of the handler as a fuzz action, and an unguarded second `setUp()`
redeployed the system and reset the ghost counters while the test contract
still read the first system's addresses. That mismatch produced the old
`invariant_spotBaseConserved` failure (2.01e18 balance vs 2e18 ghost); it was
a harness bug, not protocol behavior. `forge test --match-contract
NadoInvariantTest` now passes. The invariants are:

- `invariant_spotBaseConserved`: tracked spot base balances + FEES_ACCOUNT
  equal all deposits, within 1e6 wei rounding. (It failed before FEES_ACCOUNT
  was included, because interest fees are credited in the base product.)
- `invariant_perpOpenInterestMatchesBalances`: sum of amounts == 0 and
  `openInterest == sum |amount|`.
- `invariant_healthNonNegative`: all three actors keep INITIAL health >= 0
  after the bounded actions.
- `invariant_filledAmountsBounded`: |filled| <= |signed| and same sign.
- `invariant_countersMonotonic`: placeholder counter check.

Two invariants fired during development (spot conservation, quote unit
granularity), so the checks do fail when the property is broken. Still
missing from plan §4: quote/token custody, insurance/lastLiquidationFees
(no public getters), liquidation invariants, NLP, isolated, venue, slow-mode
and access-control invariants.

## Finding status and HackenProof scope

Program page (snapshot 16 Dec 2026): in-scope asset is only
`github.com/nadohq/nado-contracts`; in-scope bugs are loss of funds,
unauthorized transactions, transaction manipulation, logic attacks,
reentrancy, reordering, over/underflow; PoC is required; theoretical bugs,
imported-contract bugs, best practice, gas and front-run-only bugs are
rejected.

| Lead | Runnable test | Real (not theory) | Scope verdict |
|---|---|---|---|
| 2 | yes | yes; trace shows `Revert DBZ` in `PerpEngine.socializeSubaccount` | In-scope asset and a logic/accounting failure (finalization blocked, bad debt stuck). Judge may call it DoS; program rules say not to exploit DoS. Report only with a clear loss/socialization impact. |
| 3 | yes | yes; taker loses the minSize fee on a zero fill | In-scope logic/fee bug. Low severity. Real sizeIncrement/minSize on Ink must be checked on a fork. |
| 4 | yes (mechanics) | yes (mechanism) | Not a valid finding yet: needs trusted fast-withdrawal signers to sign a future idx. |
| 5 | yes | yes | Likely out of scope: the oracle price comes from the trusted sequencer and is not signed by the user. |
| 6 | yes | yes | Documented shared nonce design, no impact. Not a finding. |
| 7 | yes | yes | Needs the owner to call `updateTierFeeRates` (trusted). Not a finding. |

Leads 2 and 3 now have standalone Ink mainnet fork PoCs (see next section).
The other tests run on the local harness deployment (test contract is owner,
1-of-1 test signer keys, local risk and market parameters).

## Ink mainnet fork PoCs (leads 2 and 3)

Files: `test/ForkPocBase.t.sol`, `test/ForkPocLead2.t.sol`,
`test/ForkPocLead3.t.sol`. Run with:

```bash
cd targets/nado
forge test --match-path 'test/ForkPocLead*.t.sol' -vv
```

Fork RPC: the test uses `INK_RPC_URL` if set. Else it tries `ETH_RPC_URL`
and uses it only when its chain id is 57073 (Ink). In this workspace
`ETH_RPC_URL` is Ethereum mainnet (chain id 1), so the test logs that and
falls back to the public Ink RPC `https://rpc-gel.inkonchain.com`, pinned at
block 64217668. Set `INK_RPC_URL` (or `ETH_RPC_URL`) to an Ink RPC to use
your own node.

Real Ink deployment used (chain id 57073):

| Contract | Proxy address | Implementation |
|---|---|---|
| Endpoint | `0x05ec92D78ED421f3D3Ada77FFdE167106565974E` | `0xa9ae624861c7bd054529c6f34b6a59d5492ae3bd` |
| Clearinghouse | `0xD218103918C19D0A10cf35300E4CfAfbD444c5fE` | `0x2ecc7ff83a3c22fb932eb0935129f837f8429a15` |
| PerpEngine | `0xF8599D58d1137fC56EcDd9C16ee139C8BDf96da1` | `0x16565a4ea356d60598c51f12bfd52918e1ec19c2` |
| SpotEngine | `0xFcD94770B95fd9Cc67143132BB172EB17A0907fE` | `0x14474aa474489227553ee1c5ab9122ed080a976d` |
| OffchainExchange | `0x8373C3Aa04153aBc0cfD28901c3c971a946994ab` | `0x2e1c4831951116767fb37c2c0e9d6a46483babec` |
| Verifier | `0x9aCdC66459A323Fbb6eB77C5AA96a30234feCf17` | `0x7febec82561ad1a296806e6f802dd21569449f41` |
| ClearinghouseLiq | `0xD92791052f119cC3BE2704A2d2D86b7D47E1C07b` | (impl slot not set at this address) |
| WithdrawPool | `0x09fb495AA7859635f755E827d64c4C9A2e5b9651` | `0x7640d7f667b420c05391105ceccd5a4fa2310f8c` |

Roles: sequencer `0xA875966f05d2b4149CD889aAB7D93Fe8252C633A`, owner
`0x8e57461DFF61215643aCf28Ef1888EcC7443AD17`. Quote token is USD₮0
`0x0200C29006150606B650577BBE7B6248F58470c1` (6 decimals). The deployed
Endpoint uses a different storage layout from the repo copy (state starts at
slot 153; verifier at slot 175), so the deployed implementation may not be
byte-identical to repo commit `f96c3e6`.

How the PoC works:
- Test users are generated keys. Sequencer batches are sent by
  `vm.prank(sequencer)` with `vm.mockCall` on the real Verifier proxy for
  `requireValidSignature`, because the PoC does not hold the sequencer
  Schnorr key. User transactions and order signatures are real EIP-712
  signatures (chain id 57073, Endpoint as verifying contract).
- Quote funds are given with forge-std `deal` on USD₮0 (test funds), then
  deposited through the real path: `depositCollateralWithReferral`, 3 day
  slow-mode delay, `executeSlowModeTransaction`.

Lead 2 result (PASS): perp product 66 at block 64217668 has openInterest 0,
price 0.543025, sizeIncrement 1e18, minSize 1e20 x18, longWeightInitial 0.8,
shortWeightInitial 1.2. Alice (taker) opens long 20,000,000 units against Bob
(maker) at 0.543025, the price is updated to 0.2715125 (-50%), both close.
openInterest is 0 again, Alice has amount 0 and vQuote -5.435953093377e24
(about -$5.436M), maintenance health -3.135953093377e24, quote balance
+2.3M. The liquidator finalizes Alice. `socializeSubaccount` gets
insurance 1.407975160563367e24 (insurance minus lastLiquidationFees) and
reverts `DBZ` (ERR_DIV_BY_ZERO) because `openInterest == 0`. Trace confirms
`PerpEngine.socializeSubaccount` -> `Revert DBZ`.

Lead 3 result (PASS): spot product 1 (kBTC) at block 64217668 has
sizeIncrement 5e13 x18, minSize 1e20 x18, price 47180.98, default tier 0
taker rate 3.5e14 (3.5 bps). Bob (taker) sends a buy order for 2.5e13
(half of sizeIncrement) at a crossing price; Alice (maker) sells the same.
filledAmounts stays 0, both base balances stay 0, collectedFees grows by
3.5e16 x18 and Bob quote drops by 3.5e16 + 1 wei (quote balance
normalization rounding).

Limits of these PoCs (say this in any report):
- Lead 2 needs a market whose openInterest is 0. On Ink only empty markets
  (44, 60, 62, 66, 70, 84 at the fork block) allow it; the big markets all
  have open positions, so finalization there would socialize instead of
  reverting.
- The -50% price move and the 2.3M deposits are PoC inputs, not live
  market facts. Without `deal` funds, the loss must still exceed the ~$1.4M
  insurance fund for the div-by-zero to be reached.
- Lead 3 is low impact: at most minSize * taker rate (about $0.035 per
  zero-fill order) per taker order, and the order must be below the real
  sizeIncrement.

## RustyFuzz campaign and synthetic state

Run the campaign with:

```bash
target/release/rusty-fuzz fuzz \
  --foundry-project targets/nado \
  --foundry-test NadoInvariantTest \
  --rpc-url https://rpc-gel.inkonchain.com \
  --fork-block 64217668 \
  --duration-secs 30 --max-execs 2000 \
  --single-process --deterministic --rng-seed 1
```

The run directory needs a `config.toml` (see `src/config.rs`). The runner
still reports `fork_setup_status=synthetic` for this project. The reason is in
the code, not in the RPC:

1. `fuzz_engine.rs` handles `config.foundry_bootstrap` before any RPC branch.
   It always calls `create_in_memory_fork_db_from_fixture(&bootstrap.state)`
   (a `CacheDB` over `ForkDb::empty()`) and sets `synthetic_fork_mode = true`.
   It never reads `config.rpc_url` or `config.fork_block`.
2. `foundry_project::bootstrap` builds its database from only the Foundry
   default sender and the cheatcode address, then runs the test constructor
   and `setUp()` against that local in-memory database. It takes no RPC URL or
   fork block argument.
3. The RPC fork path (`create_fork_db`) now has an Ink profile (chain id
   57073), so it no longer refuses Ink. It still needs fork-backed
   `--foundry-project` state and fork cheatcode support to run the harness on
   archive state. The manifest provenance probe uses `ForkDb::new` directly and
   can still record Ink block 64217668 hash.
4. `NadoInvariantTest` deploys a complete local system with `MockToken`, a
   test owner, test signer keys and local product parameters in `setUp()`. It
   does not read anything from the Ink deployment at block 64217668, so backing
   the database with archive state would not change its behavior. The fork
   PoCs (`test/ForkPocLead*.t.sol`) use `vm.createSelectFork`, `vm.envOr` and
   `vm.mockCall`, which the Foundry runner does not support.

Rerun result (2026-12-22, release binary built after the judge and Foundry
runner changes): exit 0, `total_executions=1998`,
`initial_corpus_inputs=396`, `coverage_edges=2489`, `total_artifacts=0`,
`confirmed_findings=0`, `fork_setup_status=synthetic`. Two inputs were
rejected by transaction validation because their sender had deployed code;
the rest completed. There are no judge-confirmed findings.

The campaign tests the local harness only. It is not an archive-state or
live-deployment campaign, and its 0 artifacts/findings are not evidence about
the live Ink deployment.

## Not yet done

- Phase 3 invariant suite (conservation, health, orders, isolated, NLP,
  venue, endpoint/slow mode, access) from the audit plan section 4.
- Compare deployed Ink bytecode with repo commit `f96c3e6` (storage layout
  already differs for Endpoint).
- Run a fork campaign against the deployed Ink system once the runner has an
  Ink chain profile, fork-backed `--foundry-project` state, and the fork
  cheatcodes (`createSelectFork`, `envOr`, `mockCall`).
