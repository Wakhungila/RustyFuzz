# RustyFuzz audit plan — Nado

Goal: use RustyFuzz to audit `nadohq/nado-contracts` (Hardhat/Solidity, Ink L2 chain 57073) and produce Foundry PoCs that pass on a fork. The repo has no tests and no deploy scripts, so the first job is a test harness. This plan maps each step to what RustyFuzz has today and what must be built for this target.

## 1. Why Nado fits RustyFuzz

- One EVM domain, Solidity only, ABIs already in `core/abi/`.
- No cross-chain PoC needed. A normal fork Foundry PoC satisfies HackenProof.
- Core logic is reachable through plain contract calls with fixed roles. No zero-knowledge or custom VM.
- Risk math, fee math, isolated accounts, liquidation and slow mode are stateful and fit invariant fuzzing well.

## 2. Main blockers

1. **No Foundry project.** Hardhat only, no tests. RustyFuzz `--foundry-project` needs `out/` from `forge build`.
2. **Signed inputs.** The sequencer posts batches with Schnorr signatures; users sign EIP-712 transactions and orders. The fuzzer cannot get through validator and signature checks with raw ABI fuzzing alone. The harness must supply valid signatures and roles.
3. **Trust assumptions.** Sequencer-controlled actions (prices, ticks, matches, liquidation) and owner actions are not bugs. The harness must separate "user-reachable" actions from "trusted role" actions, and invariant checks should not count trusted-role misuse as a finding.
4. **Fork on Ink.** Needs an Ink archive RPC and a pinned block. No RPC secret is saved yet.
5. **Out-of-scope filter.** Program excludes theory, best practice, imported contracts, gas, and front-running only. Every finding needs a PoC and an impact.
6. **Tool gaps** (from the roadmap): harness generation, invariant library, signed-input seeds, soundness differential on real bytecode, and PoC generation for stateful flows.

## 3. Harness design

### 3.1 Build setup
- Clone the repo at the target commit (done locally: `nado-contracts/`, commit `f96c3e6`).
- Add a sibling Foundry project `nado-harness/` with `foundry.toml`:
  - `src = "src"`, `test = "test"`, `libs = ["lib"]`;
  - remappings to `nado-contracts/core/node_modules/@openzeppelin/...` (Yarn install first);
  - solc 0.8.13 with optimizer runs 800, and runs 50 for `Endpoint.sol` and `Clearinghouse.sol` (same as `hardhat.config.ts`; Endpoint is near the 24 KB code-size limit);
  - `fs_permissions` for reading ABIs if needed.
- Copy or symlink `core/contracts` into the harness as a subdirectory so `forge build` compiles Nado contracts unchanged.
- Verify `DirectDepositV1` creation bytecode hash still matches `0x7974...` (hardcoded in `ContractOwner.createDirectDepositV1`).

### 3.2 Deployment in `setUp()`
Deploy the full system without proxies first (simple, fast):
- quote token + spot tokens (mock ERC20, 6/8/18 decimals);
- `Verifier` (initialize with 8 test pubkeys and ECDSA signers where needed);
- `Endpoint`, `SpotEngine`, `PerpEngine`, `Clearinghouse`, `OffchainExchange`, `ClearinghouseLiq`, `ContractOwner`, `ContractOwnerExt`, `WithdrawPool` (use a minimal local concrete implementation because the real one is not in the repo; mark anything found there as a harness limitation);
- wire roles: endpoint/clearinghouse/offchainExchange as `canApplyDeltas`; owners as test admin; sequencer as test address;
- register products: quote (0), one 18-decimal spot product (e.g. 1), one perp product (even id, e.g. 2), NLP product (11), set risk weights and prices (`setInitialPrice`, `UpdatePrice` via sequencer path), market minSize/sizeIncrement, fee tiers, spreads;
- fund accounts: deposit quote and spot tokens for user A, user B, maker M, liquidator L, venue operator, NLP pool owner.

Optional second profile: fork Ink mainnet at a pinned block and use real proxies/addresses. Needed only to confirm a finding on live state and to check deployment roles (`Endpoint.owner()`, `ProxyAdmin.owner()`, `nSequencer`, etc.).

### 3.3 Actors and actions (handler contract)
Create `test/NadoHandler.t.sol` as a stateful fuzz handler. Each action is a small function that RustyFuzz can call with random args. Use `vm.prank` for roles.

User actions (sign with test keys via EIP-712 helpers in the harness):
- `depositCollateral(name, productId, amount)` and `depositCollateralWithReferral` (real token transfer, then queue credit);
- `executeSlowModeTransaction()` after time warp (use `vm.warp` only for queue delay; Nado's oracle time comes from `SpotTick`/`PerpTick`, not `block.timestamp`);
- signed `WithdrawCollateral`, `WithdrawCollateralV2`, `TransferQuote`, `TransferQuoteV2`, `MintNlp`, `BurnNlp`, `LinkSigner`, `AddOrderSigner`, `DeleteOrderSigner`, `ClaimBuilderFee`, `VenueDeposit`, `VenueTransfer`;
- `CreateIsolatedSubaccount`, `CloseIsolatedSubaccount`;
- `submitFastWithdrawal` (fast pool path) with valid ECDSA signer signatures.

Sequencer actions (prank as sequencer and sign the batch digest; or call the `Endpoint` dispatch through a helper that mimics `processTransactionImpl`):
- `UpdatePrice`, `SpotTick`, `PerpTick`, `SettlePnl`, `UpdateFeeTier`, `UpdateTierFeeRates` (owner path), `Deleverage`, `ManualAssert`;
- `MatchOrders`, `MatchOrdersWithAmount`, `MatchOrdersV2` with signed maker/taker orders (fixed keys, random price/amount/expiration/nonce/appendix/control flags);
- `LiquidateSubaccount` with signed liquidator actions, including finalization (`productId = uint32.max`);
- `UpdateVenue`, `Add/Update/DeleteNlpPool` (owner-queued path).

Owner/trusted actions: keep them in separate fuzz selectors and do not treat their direct misuse as findings. Example: `addEngine`, `registerProduct`, `setSpreads`, `setWithdrawPool`, `updateSanctions`, `assignPubKey`, `upgrade*`.

### 3.4 Signature helpers
- EIP-712 for orders: domain `("Nado","0.0.1",chainid, address(uint160(productId)))`, struct `Order(bytes32 sender,int128 priceX18,int128 amount,uint64 expiration,uint64 nonce,uint128 appendix)`.
- EIP-712 for `Endpoint` signed txs: domain `("Nado","0.0.1",chainid, address(endpoint))`, struct hash from `Verifier.computeDigest` wrapped by `_hashTypedDataV4`; use the same type strings as `Verifier.sol`.
- Batch submission: either compute a valid Schnorr signature with test keys in Solidity/Python, or deploy a test signer setup and use the real `requireValidSignature`; simpler for fuzzing: prank as `sequencer` and use a helper contract that calls `EndpointTx.processTransactionImpl` through `Endpoint`'s self-call pattern, or use `submitTransactionsChecked` with valid test signatures generated off-chain. For slow-mode paths no Schnorr signature is needed: any caller can queue and execute after the delay.
- Fast withdrawals need ECDSA signatures from every configured signer over `(tx, idx)`; generate them in the harness with `vm.sign` for the test signer keys.

## 4. Invariants to check after every action

Implement as `invariant_*` functions in the Foundry test so both `forge test --invariant` and RustyFuzz `fuzz --foundry-project` check them.

**Conservation**
- `sum(spotBalance[p][s]) == 0` over all tracked subaccounts for each product `p` (excluding external deposits/withdraws; update expected totals in the handler on those actions).
- `token.balanceOf(clearinghouse) >= tracked liabilities + pending withdrawals`; `WithdrawPool` balance covers `markedIdxs` queued withdrawals; no token created or destroyed by internal calls.
- `insurance >= 0`; `lastLiquidationFees <= insurance` after every action that touches liquidation.
- `PerpEngine` `openInterest == sum |amount|`; total perp base changes only through matching/transfer/settlement/deleverage/delist.
- `SpotEngine` `totalDepositsNormalized * depositMultiplier >= totalBorrowsNormalized * borrowMultiplier` for each product after withdraw/transfer (utilization).

**Health and liquidation**
- After any user action that checks health: `getHealth(sender, INITIAL) >= 0`.
- `liquidateSubaccount`: liquidatee was under maintenance at start; if not finalize then `isAboveInitial(liquidatee) == false`; liquidator is not under initial unless `N_ACCOUNT`; amount does not flip sign or exceed position; negative spot/spread liquidation only when no positive spot assets and perp outside spreads is zero.
- `_finalizeSubaccount` never reverts on a validly reachable underwater state; `lastLiquidationFees` bookkeeping cannot underflow or mis-set `canLiquidateMore`; `socializeSubaccount` never divides by zero (openInterest check).
- `deleverage`: opposite signs, `|amount| <= min(|both|)`, no sign flip.

**Orders and fees**
- `filledAmounts[digest]` moves in the same sign as the order and `|filled| <= |original amount|`; no fill after expiry; maker-only/taker-only/reduce-only rules hold; crossing price holds; executed amount is a multiple of `sizeIncrement`; `takerAmountDelta` only for TWAP.
- Fee conservation: sum of all balance deltas + `collectedFees` + builder fees is constant across match; if `takerAmountDelta == 0` no fee is charged (check minSize floor path); `keepRate` is in valid range and division never panics for allowed fee tiers; collected builder fees claimable exactly once and only by builder owner.

**Isolated / NLP / venue**
- At most 10 isolated subaccounts per address; created subaccount has parent and product; margin moved exactly; close requires zero perp amount and moves all quote/vQuote to parent; mask bit and mappings cleared.
- NLP mint/burn: positive oracle price; unlocked balance never negative; lock queue totals match NLP balance; burn fee >= 1; pool rebalance sums and health checks hold.
- Venue: vault cannot be a normal sender; operator active in one venue only; retired operator never returns; fee < amount and fee <= withdraw fee; nonce increments once.

**Endpoint / slow mode / access**
- `nSubmissions` increments once per processed tx; batch reverts as a unit when an inner tx fails.
- Slow-mode: queue head advances on every execute attempt; under-gassed call reverts without consuming entry; `executableAt = now + 3 days` for permissionless execution (unless `ExecuteSlowMode` from sequencer); retired types and owner-only types rejected for non-owner; non-owner payload <= 256 bytes.
- Nonce replay impossible across all signed paths (same per-address counter for user and venue operator).
- Role gates: only sequencer submits batches, only endpoint calls clearinghouse/offchainExchange/engines delta functions, only ProxyManagerHelper upgrades impls, only deployer initializes proxies.

## 5. RustyFuzz campaign settings

- Build release binary with `--features smt` (z3) if concolic is used.
- Run `rusty-fuzz fuzz --foundry-project nado-harness --foundry-test test/NadoHandler.t.sol --invariants <file> --rng-seed <n> --duration-secs <t>` (or use RustyFuzz's Foundry harness path).
- Use `--auto-symseed-budget-secs` only after `symseed.py` can produce valid signed sequences for Nado. Out of the box, symbolically executing signature checks (ECDSA) is not supported, so symbolic seeding must target unsigned paths (slow mode, math) and the harness signs inputs after the solver picks values.
- Add `--seed-inputs` with hand-written signed sequences: deposit+match, withdraw slow/fast, isolated open+close, NLP mint+burn, liquidate+finalize, venue deposit+transfer.
- Soundness differential: run the new `fuzz_differential.py` on compiled Nado pure logic (`MathSD21x18`, `RiskHelper`, order fee code) where the bytecode can be executed standalone. Do not expect symexec to cover ECDSA/Schnorr paths; mark them "out of symbolic scope".
- Every candidate finding must be re-run through `replay-judge`-style pristine replay and turned into a standalone Foundry PoC (no harness mocks beyond fixed actors/signers).

## 6. Work order and gates

| Phase | Work | Exit condition |
|---|---|---|
| 0 | Clone repo, get Ink archive RPC + block, record deployed addresses/roles | RPC works, pinned block, role table saved |
| 1 | Build Foundry harness with compile settings fixed | `forge build` succeeds; Endpoint/ Clearinghouse under code size; DirectDeposit hash matches |
| 2 | Deploy full system in `setUp()`, fund actors, add signature helpers | `forge test` smoke: deposit, match, withdraw slow mode, liquidate |
| 3 | Write invariant tests from section 4 | All invariants pass on smoke; deliberately break one to prove the check fires |
| 4 | Feed to RustyFuzz and run with signed seeds + time warps | Campaign runs to budget; no crashes; candidate findings stored with traces |
| 5 | Test the high-value leads from `NOTES.md` §4 first | Each lead confirmed or rejected with a test |
| 6 | PoC + triage against program out-of-scope list | PoC passes on clean fork; report has impact, steps, affected addresses |

## 7. First tests to write (cheap, high value)

1. `test_finalize_lastLiquidationFees_cross_account`: liquidate A with a large fee, then set up B's finalization with small insurance; check for underflow/DoS or wrong `canLiquidateMore`.
2. `test_socialize_zero_open_interest`: create negative `vQuoteBalance` with `openInterest == 0` and insufficient insurance; call finalize; check for division-by-zero revert.
3. `test_zero_fill_fee_floor`: match orders whose taker delta truncates to 0 (small amounts / sizeIncrement); assert no fee is charged and balances unchanged.
4. `test_fast_withdraw_idx_collision`: submit `submitFastWithdrawal` with a future `idx`, then process a regular withdrawal at that `idx`; check `markedIdxs` early return and stuck tokens in pool.
5. `test_nlp_price_zero_negative`: mint/burn with oracle price 0, negative, INT128_MAX; check revert/physics and health.
6. `test_venue_operator_nonce_sharing`: same address as venue operator and subaccount owner; check nonce stream collision.
7. `test_fee_tier_bounds`: tier >= 128, fee rate extremes, builder bounds low > high; check mask wrap and fee outcomes.
8. `test_spot_interest_rounding`: small deposits/borrows over tick intervals; check multiplier rounding and utilization division.

## 8. Out-of-scope reminders for triage

- Do not report sequencer/owner privilege misuse, off-chain matching logic, oracle accuracy, missing events, gas, code style, imported OZ code, or front-running-only paths.
- Do not report `isHealthy()` no-op as a bug by itself: it is a documented design assumption. It only matters if an untrusted caller can reach a state-changing path without the sequencer or owner role.
- The concrete `WithdrawPool` is not in the repo; any finding that requires its implementation is not a repo-scope finding unless the repo code causes it.
- Every report must include: affected contract/function, preconditions, step-by-step tx sequence, Foundry PoC that passes on a clean fork, and impact (loss of funds, unauthorized action, logic break, reentrancy, etc.).
