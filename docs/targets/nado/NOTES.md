# Nado contracts — deep notes

Source: `github.com/nadohq/nado-contracts`, commit `f96c3e6f1b6b4c64405677c1191a28e0d0d6379f`.
Local read-only clone used for this review: `nado-contracts/` (remove before commit).
Scope: `core/contracts/**` (10,269 Solidity lines), Hardhat config, package metadata, ABIs in `core/abi/`.

Status legend: `[read]` = read line by line; `[gap]` = not in public repo.

---

## 0. Repository facts

- Solidity `0.8.13`, optimizer on (800 runs; `Endpoint.sol` and `Clearinghouse.sol` at 50 runs).
- Hardhat only. **No tests, no deploy scripts, no fork tests in the public repo** `[gap]`.
- ABIs and deploy artifacts are exported to `core/abi/*.json` (30 files).
- Networks in `hardhat.config.ts`: localhost, Ink Sepolia (763373), Ink mainnet (57073).
- OpenZeppelin `4.8.0-rc.2` (upgradeable proxies, Ownable, EIP-712, ECDSA, MerkleProof).
- README/VERIFICATION mention real deployed addresses (e.g. `0xD218103918C19D0A10cf35300E4CfAfbD444c5fE` Clearinghouse on Ink mainnet) and Blockscout verification with ERC1967 proxy detection.
- Code contains audit-response comments (`audit #006` in Verifier, socialisation liveness, slow-mode queue size cap, etc.). Expect a reviewed codebase; shallow bugs are likely already fixed.
- The concrete `WithdrawPool` implementation is **not in the repo** (`BaseWithdrawPool` is abstract) `[gap]`. ABI `WithdrawPool.json` exists.

## 1. System model in one page

Nado is an off-chain orderbook DEX with on-chain settlement, an on-chain risk engine, and a sequencer that posts signed batches.

```
Users / market makers / venues
        |  (signed orders + signed account txs, sent off-chain)
        v
  Sequencer (trusted role)
        |  submitTransactionsChecked(idx, txs[], e, s, signerBitmask)
        v
  Endpoint (proxy --delegatecall--> EndpointTx)   [tx dispatcher + slow-mode queue]
        |  onlyEndpoint
        +--> Clearinghouse (proxy) --delegatecall--> ClearinghouseLiq
        |        |--> SpotEngine (proxy)   [token balances, interest, NLP locks]
        |        |--> PerpEngine (proxy)   [perp balances, funding, settlement, socialization]
        |        +--> WithdrawPool (proxy, implementation [gap])
        +--> OffchainExchange (proxy)       [order validation, matching, fees, builders, isolated accounts]
        +--> Verifier (proxy)               [8-signer Schnorr batch sigs + ECDSA signer list]
```

Other roles: `ContractOwner` (proxy) + `ContractOwnerExt` (delegatecall fallback); `ProxyManager` + `ProxyManagerHelper` (upgrade controller); `Airdrop`, `DirectDepositV1`, `venues`.

### 1.1 Trust assumptions (matter for judging findings)
- **Sequencer is trusted** to order transactions, set oracle prices (`UpdatePrice`), supply tick times/dt and average price diffs, submit matches, and set `oraclePriceX18` / `nlpPoolRebalanceX18` for NLP mint/burn (these fields are NOT in the signed digest).
- **Batch verification**: `Endpoint.submitTransactionsChecked` requires `msg.sender == sequencer` and `idx == nSubmissions`, then `Verifier.requireValidSignature` over an EIP-712 digest of `(idx, keccak-chain of txs)`. Quorum = strictly more than half of `nSigner` Schnorr public-key slots (8 slots; aggregate key by point addition; Schnorr check via `ecrecover` trick).
- **Health is enforced off-chain on the hot path**: `OffchainExchange.isHealthy()` intentionally returns `true`; only `Endpoint` / `Clearinghouse` entry points check `getHealth`.
- **Slow mode** lets a user queue a tx without sequencer inclusion; it runs after 3 days from the queue head and is executed permissionlessly. Owner-only types are also queued but bypass the delay when the sequencer executes `ExecuteSlowMode`.
- **Upgrades** are controlled by owner: `ProxyManager` tracks impls and code hashes (CBOR metadata stripped), `ProxyManagerHelper` calls restricted upgrade setters (`upgradeEndpointTx`, `upgradeClearinghouseLiq`, `upgradeContractOwnerExt`), and proxies are standard ERC1967 transparent proxies.
- **Deployer guard**: initializers require `tx.origin == deployer` derived from the ERC1967 admin slot (`ProxyAdmin.owner()` if admin is a contract). No-op when admin is zero (local test / simulated engine).

### 1.2 Accounts and identifiers
- Subaccount = `bytes32`: regular = `address(20 bytes) || name(12 bytes)` from `depositCollateral`; arbitrary `bytes32` accepted by `depositCollateralWithReferral` (only address prefix must be the funding user? Actually sender is `address(bytes20(subaccount))` for the ledger; `msg.sender` transfers tokens, so anyone can top up any regular subaccount).
- Special accounts:
  - `FEES_ACCOUNT = 0` (interest fees, fee accrual),
  - `X_ACCOUNT = 1` (protocol trading/fee passthrough, PnL health type),
  - `N_ACCOUNT = 2` (NLP counterparty, can have subaccount id),
  - NLP pools start at `0x...0100000000`, pool 0 = `N_ACCOUNT`, `nlpSigners[pool.subaccount] = owner`,
  - isolated subaccount = `(address << 96) | (productId << 32) | (id << 24) | 6910831`; max 10 per address; parent tracked in `parentSubaccounts`; only perp product ids (`getIsolatedProductId`).
  - venue vault = `(3 << 32) | venueId`; venue operator nonce stream keyed by operator address.
- Nonces: `EndpointStorage.nonces[address]` — one counter per address, shared by all subaccounts and role actions of that address, also used for venue operator transfers. `validateNonce` requires exact next value and increments (reverts roll back).
- Linked signers: `linkedSigners[subaccount].linkedSigner` (1) and `orderSigners[15]`; isolated subaccounts resolve linked signer from parent; `nlpSigners` used when linked signer is absent.
- Order signing: digest is EIP-712 with **domain verifyingContract = address(uint160(productId))**; order fields `(sender, priceX18, amount, expiration, nonce, appendix)`. Accepted signers: sender address, linked signer, or an order signer registered for the sender (keyed by parent, not isolated id). `N_ACCOUNT` orders need no signature. `X_ACCOUNT` orders validate as true early.

## 2. Contract-by-contract notes

### 2.1 `Endpoint.sol` (611 lines) + `EndpointTx.sol` (862) + `EndpointStorage.sol`
- `Endpoint` holds storage; all user transactions are executed via `EndpointTx` delegatecall selectors (`processTransactionImpl`, `submitSlowModeTransactionImpl`, `processSlowModeTransactionImpl`). `Endpoint` itself exposes deposit, slow-mode submission/execution, batch submission, order-signer management (`onlySelf`), NLP pool management (`onlySelf`), sanctions, proxy-related setters.
- `depositCollateral` builds subaccount from `msg.sender + bytes12 name`, checks minimum first deposit ($5) vs later ($0.1), calls `depositCollateralWithReferral`.
- `depositCollateralWithReferral`:
  - rejects isolated subaccounts; checks sanctions on `msg.sender` and subaccount owner;
  - skips (returns, no revert) if amount below min — to not block batch deposits;
  - transferFrom user -> Endpoint -> Clearinghouse immediately;
  - queues a `DepositCollateral` slow-mode entry at `executableAt = now + 3 days` with `sender = subaccount owner address`. `DepositCollateral` cannot be submitted again through `submitSlowModeTransaction`.
- `submitSlowModeTransaction` delegates to `EndpointTx.submitSlowModeTransactionImpl`:
  - bounds non-owner payloads to `MAX_USER_SLOW_MODE_TX_BYTES = 256` (guard against ungassable queue head);
  - rejects retired/forced types (`DepositCollateral`, `DumpFees`, `DeleteNlpPool`);
  - `DepositInsurance`: requires amount >= fee, transfers quote tokens from sender to Endpoint;
  - owner-only types: `WithdrawInsurance`, `DelistProduct`, `DumpFeesV2`, `RebalanceXWithdraw`, `UpdateTierFeeRates`, `AddNlpPool`, `UpdateNlpPool`, `ForceRebalanceNlpPool`, `NlpProfitShare`, `UpdateBuilder`, `UpdateVenue`;
  - all other types: `chargeSlowModeFee` pulls quote fee to Endpoint and increments `slowModeFees`;
  - sanctions check; append `SlowModeTx`; `slowModeConfig.txCount++`.
- `executeSlowModeTransaction` (permissionless) and `processTransaction` for `ExecuteSlowMode` (sequencer) both consume `slowModeTxs[txUpTo]`, delete it, check delay (bypassed for sequencer), demand gas `SLOW_MODE_GAS_BUDGET + budget/63 + buffer` on chain (except chainid 31337 debug path), then self-call `processSlowModeTransaction{gas: 8_000_000}` in try/catch so a broken entry is skipped and the queue advances. Increments `nSubmissions` for the permissionless path.
- `processSlowModeTransactionImpl` dispatch (sender param validated against `txn.sender` address unless sender == address(this)):
  - `DepositCollateral` -> Clearinghouse credit (already transferred);
  - `WithdrawCollateral` (V1 only) -> Clearinghouse withdraw (slow, 3 days);
  - `DepositInsurance`, `WithdrawInsurance`, `DelistProduct`, `DumpFees`/`DumpFeesV2` (calls `OffchainExchange.dumpFees`, then `claimSequencerFees`), `RebalanceXWithdraw`, `UpdateTierFeeRates`, `Add/Update/DeleteNlpPool` (self-calls), `ForceRebalanceNlpPool`, `NlpProfitShare` (owner of pool must match recipient address), `UpdateBuilder`, `ClaimBuilderFee`, `UpdateVenue`;
  - `LinkSigner` updates `linkedSigners[sender].linkedSigner` with only sender-address validation (no signature needed because queue entry sender must equal subaccount owner).
- `processTransactionImpl` (sequencer-only path via `submitTransactionsChecked`) dispatch:
  - Signed user transactions: LiquidateSubaccount (N_ACCOUNT exempt from signature/fee), WithdrawCollateral (V1: fee = config.withdrawFee; V2: signed `feeX18 <= currentFee`, `sendTo` requires signature only when `sendTo == 0` else linked signer not allowed), MintNlp/BurnNlp (fee $1; oracle price + pool rebalances not signed), TransferQuote/V2 (recipient recorded, fee = $1 or $0.1 for isolated, V2 fee capped and signed), LinkSigner/Add/DeleteOrderSigner (shared ABI layout, distinct EIP-712 type), VenueDeposit/VenueTransfer, ClaimBuilderFee, Create/CloseIsolatedSubaccount;
  - Unsigned sequencer transactions: Deleverage, SpotTick, PerpTick (dt computed as `txn.time - lastTime`, dt < 7 days enforced in engines), UpdatePrice (price > 0, unknown product silently ignored), SettlePnl, MatchOrders/WithAmount/V2 (V2 raw 11-word codec in `MatchOrdersV2Helper`; unknown control flag bits revert; only `MATCH_FLAG_OTC` allowed), ManualAssert, AssertCode, AssertProduct, UpdateFeeTier, Merchant? (UpdateFeeTier is `clearinghouse.updateFeeTier`), AddOrderSigner, UpdateBuilder, etc. Unknown tx type reverts.
- `submitTransactionsChecked` iterates txs; each increments `nSubmissions`. No rollback isolation per tx inside a batch: a reverting tx reverts the whole batch (the code comment calls this sequencer error-state TODO).
- `submitTransactionsCheckedWithGasLimit` is a gas probe; mirrors work but skips signature check and uses `SIG_VERIFICATION_GAS_ESTIMATE = 60k`.
- `upgradeEndpointTx` only ProxyManagerHelper (`admin slot` contract). `updateSanctions` onlyOwner requires code.
- `isOrderSigner`/`_findOrderSigner` linear scan over 15 slots. `addOrderSigner`/`deleteOrderSigner` onlySelf.
- `addNlpPool`: records new subaccount, pushes pool, sets signer. `deleteNlpPool` clears positions via Clearinghouse (owner slow mode) and zeroes owner/weight.
- `priceX18`: initialized only by SpotEngine/PerpEngine (`setInitialPrice` once), updated by `UpdatePrice`; `priceX18[0] = ONE` at init. `getPriceX18` reverts when 0.
- `getTime` returns max(spotTime, perpTime), reverts if 0. Time is sequencer-supplied tick time, not `block.timestamp` (expiration uses this oracle time).

### 2.2 `Verifier.sol` (570)
- State: `pubkeys[8]`, `aggregatePubkey[256]`, `isAggregatePubkeyLatest[256]`, `nSigner`, `ecdsaSigners[8]`.
- Batch Schnorr: `checkQuorum` counts set bits in mask whose pubkey exists, requires `nSigned * 2 > nSigner`; `getAggregatePubkey` recursively adds points (cache invalidated on key change); `verify` does Schnorr verification with `ecrecover` on secp256k1 (`Q`, `_P` constants), parity from `pubkey.y` parity, returns `e == keccak256(abi.encodePacked(r, parity, px, message))`. `require(sp != 0)`, `ecrecover` must not be zero.
- `assignPubKey` onlyOwner (increments `nSigner` if slot was empty; marks all masks containing bit stale); `deletePubkey` onlyOwner decrements/deletes both pubkey and ecdsa signer; `assignEcdsaSigner` requires non-zero.
- `initialize` sets initial 8 pubkeys + ECDSA signers where pubkey non-none. `initializeV2` reinitializer(2), requires `owner() != 0`, re-inits EIP-712 domain (constants).
- `requireValidTxSignatures(txn, idx, signatures[])`: fast-withdrawal path; `signatures.length <= 256`; digest `txSignatureDigest` over `(idx, keccak(txn))`; counts non-empty signatures; each non-empty must `ECDSA.recover` to `ecdsaSigners[i]`; requires `nSignatures == nSigner`. Because only `nSigner` valid ECDSA keys exist and index is unique, all signers must sign (unless an index points to a deleted signer, which fails). Note `uint8(i)` truncation is guarded by length check.
- Transaction signature validation: `validateSignature` (65-byte ECDSA) and `validateCompactSignature` (r, vs) require recovered non-zero and equal to `address(uint160(bytes20(sender)))` OR `linkedSigner`. `computeDigest` builds type-specific keccak struct hashes for: Liquidate, Withdraw V1/V2, MintNlp, BurnNlp, LinkSigner, TransferQuote/V2 (V2 uses V1 type string), VenueDeposit, VenueTransfer, Add/DeleteOrderSigner; else revert. Note the digest excludes `feeX18`, `oraclePriceX18`, `nlpPoolRebalanceX18`, `appendix` is included where listed. The `_hashTypedDataV4` wrapper (Nado, 0.0.1 domain) is applied by `EndpointTx` before calling ECDSA. `computeDigest` does not include tx type for V2? It switches on txType and selects the right struct string; for Withdraw V2 uses its own string.

### 2.3 `OffchainExchange.sol` (1248)
- Storage: market info (minSize/sizeIncrement stored int64 scaled 1e9, collectedFees, quoteIds), `filledAmounts[digest]`, fee tiers/rates (`nonDefaultFeeTierMask` + default maker 0 / taker 2 bps), builder registry/fees, isolated subaccount maps (`isolatedSubaccountsMask[address]`, `parentSubaccounts`, `isolatedSubaccounts[parent][id]`, `digestToSubaccount`, `digestToMargin`).
- `matchOrders(MatchOrdersWithSigner)` onlyEndpoint:
  - rejects isolated subaccounts as order sender (`ERR_INVALID_TAKER/MAKER`);
  - builds order digests; remaps sender via `digestToSubaccount` if set;
  - `_validateOrder`: appendix low byte must equal `orderVersion() == 1`; `sender == X_ACCOUNT` bypasses all checks; maker-only/taker-only flags; subtracts `filledAmounts[digest]`; reduce-only clamps to opposite position; requires price > 0 (or TWAP trigger), signature valid (order info sender) or `N_ACCOUNT`, non-zero amount, not expired (`expiration <= getOracleTime()`);
  - `takerAmountDelta` (TWAP only): must match sign; clamps both order amounts to exact delta; crossing check; maker price execution; truncates taker amount delta down modulo `market.sizeIncrement`; quote deltas at maker price; updates remaining order amounts for fee accounting;
  - taker fee via `applyFee` with `alreadyMatched = -maker.price * filledAmounts[taker.digest]`; maker fee: special path `makerAccruesTakerFee` when maker sender is address(0) (not X_ACCOUNT) and default tier maker rate <= -3 bps, else normal `applyFee`;
  - `updateCollectedFees` adds fees to `market.collectedFees` (not balances yet);
  - `_updateBalances` on taker & maker (spot or perp; spot with quoteId != 0 updates two spot products);
  - health check is no-op; `filledAmounts` accumulates signed `amountDelta` for non-X accounts; emits `FillOrder`.
  - Appendix layout: bits 0-7 version, 8 isolated flag, 9-10 order type (0 normal,1/2 taker-only,3 maker-only), 11 reduce-only, 12-13 trigger/TWAP, 38-47 builder fee rate (0.1 bps units), 48-63 builder id, 64-127 isolated margin * 1e12, remaining 64 bits unused/reserved.
  - `applyFee`: X_ACCOUNT skipped; taker meters `minSize` on first fill and only applies fee on portion above `minSize`; maker meters full `quoteDelta`; fee rate from tier (≥ builder default tier) and builder fee validated against builder bounds; OTC sets protocol fee rate 0 but builder fee stays; fee computed with `keepRate` mul/div; quoteDelta reduced by fee and builder fee; builder fee credited to `collectedBuilderFee[quoteId][builderId]`.
  - `_isTWAP` trigger >= 2; `takerAmountDelta` can only be nonzero for TWAP taker.
- `createIsolatedSubaccount`: requires order sender not isolated, appendix isolated flag, signature valid; if digest already mapped returns existing; finds existing isolated id with same productId for sender, else requires not reduce-only, mask not full (10 bits), picks lowest free id, constructs subaccount, sets mappings, calls `_onCreateIsolatedSubaccount` (no-op); records `digestToSubaccount`; if margin > 0 moves quote from sender to new subaccount, records `digestToMargin`. Max 10 isolated per address. `CloseIsolatedSubaccount` flow: `tryCloseIsolatedSubaccount` (endpoint or clearinghouse only) closes only if perp `amount == 0`; moves `vQuoteBalance` and quote balance to parent, clears mask/mappings, emits event.
- `claimBuilderFee` onlyEndpoint: sender must equal builder owner and not isolated; **loops over spot product IDs** and credits `collectedBuilderFee[productId][builderId]` to sender via `spotEngine.updateBalance(productId, sender, fee)`, clears it. Note perp matched fees are keyed by `market.quoteId` (usually 0), so the loop covers it only through quote product 0 (spot id list includes 0). Flag for fuzz if quoteId is not in spot product list.
- `dumpFees(spotIds, perpIds)` onlyEndpoint: moves collected market fees from market to X_ACCOUNT (`spot quoteIds[productId]` for spot; perp vQuote delta for perps), clears. Called by slow-mode `DumpFees`/`DumpFeesV2`; the endpoint then calls `Clearinghouse.claimSequencerFees` with `sequencerFee[spotId]` and `feeBalance` of FEES_ACCOUNT. Note known limitation: a market whose collectedFees never gets dumped can be skipped if not listed.
- `updateTierFeeRates`: onlyEndpoint; if productId == QUOTE_PRODUCT_ID applies to all spot (except quote) and perp products; sets `nonDefaultFeeTierMask |= 1 << tier` (tier >= 128 would overflow uint128 shift; review).
- `updateBuilder(bytes)` onlyEndpoint; `updateFeeTier` only clearinghouse; `assertProduct` compares on-chain market config + risk weights (owner-engine check) against expected hash; `getDigest` uses productId in domain.
- `updateMarket` only engines; stores minSize/sizeIncrement divided by 1e9 into int64.

### 2.4 `Clearinghouse.sol` (830) + `ClearinghouseLiq.sol` (735) + storage
- `getHealth(subaccount, healthType)`: sum spot health contribution + perp health contribution (unless `-INF` sentinel from weight == 2*ONE) + spread adjustments via `spreads` bitmask: each pair `(spotId low byte, perpId next byte)`; opposite signs create basis amount with average existing weight vs spread weight capped at 0.99 / 0.994. Products with `weight == 2*ONE` and non-zero amount make health `-INF`.
- `registerProduct` only callable by the registered engine of its type; `addEngine` onlyOwner (pushes engine, initializes with quote/endpoint/owner); spot engine registers product 0 at init.
- `depositCollateral` onlyEndpoint: rejects isolated; amount <= INT128_MAX; decimals <= 18; scales by `10^(18-decimals)`; credits spot balance. Token custody already held by Clearinghouse from Endpoint deposit transfer path.
- `transferQuote` onlyEndpoint: sender/recipient must have same 20-byte address prefix (prevents linked signer transferring to another owner); isolated rules: from isolated only to parent, to isolated only active isolated of same sender; updates balances; requires sender initial health >= 0 after; fee charged by Endpoint before.
- `withdrawInsurance` onlyEndpoint: amount <= insurance, decrements, transfers via `handleWithdrawTransfer(token, sendTo, amount, idx)`; `depositInsurance` adds insurance from decoded tx.
- `delistProduct` onlyEndpoint: only perp; txn.price must equal oracle price; iterates listed subaccounts, closes position at oracle price (`baseDelta = -amount`, `quoteDelta = -baseDelta * price`), closes isolated account if applicable. Owner-queued only. Note unbounded subaccounts size in a single slow-mode entry (comment says owner must chunk under gas budget).
- `handleWithdrawTransfer`: `token.safeTransfer(withdrawPool, amount)` then `WithdrawPool.submitWithdrawal(token, to, amount, idx)` — **tokens leave Clearinghouse before pool handles failures**; failed transfer in pool emits event and keeps tokens in pool.
- `withdrawCollateral` onlyEndpoint: rejects isolated; amount <= INT128_MAX; `sendTo` defaults to subaccount owner; transfers via pool; deducts balance scaled by decimals; `spotEngine.assertUtilization(productId)`; health check (PNL for X_ACCOUNT else INITIAL) >= 0.
- NLP: `mintNlp` requires not isolated; updates NLP oracle price to given value (no positivity check in this function); `nlpAmount = quoteAmount / oraclePrice`; `_validateNlpRebalance` requires array length equals pools and sum == quoteAmount; requires all rebalances >= 0; mints NLP to sender and debits N_ACCOUNT; debits quote sender; distributes rebalances to pools; health INITIAL >= 0. `burnNlp`: `nlpAmount <= unlocked NLP balance`; `quoteAmount = nlpAmount * oraclePrice`; burn fee `max(1, quote/1000)`; rebalance sum == -quoteAmount, entries <= 0; returns quote; requires remaining NLP >= 0 and MAINTENANCE health >= 0. `forceRebalanceNlpPool`: sum == 0, applies, checks INITIAL health for pools i>=1 (pool 0 = N_ACCOUNT not checked). `nlpProfitShare`: only endpoint, amount <= INT128_MAX, moves quote pool -> recipient, requires pool INITIAL health >= 0. `getNlpUnlockedBalance` in SpotEngine unlocks queue items with `unlockedAt <= oracle time`; N_ACCOUNT always unlocked; NLP lock period 4 days.
- Sequencer fee claim: `claimSequencerFees(spotIds, perpIds, spotFees)` onlyEndpoint: moves `spotFees[i] + FEES_ACCOUNT spot balance` to X_ACCOUNT; FEES_ACCOUNT zeroed; for perps moves FEES_ACCOUNT `(amount, vQuote)` to X_ACCOUNT. Called from slow-mode DumpFees path.
- `liquidateSubaccount`/`deleverage` onlyEndpoint, delegatecall to `clearinghouseLiq` (`ClearinghouseLiq` shares storage layout by inheritance):
  - `liquidateSubaccountImpl`: sender not isolated; sender != liquidatee; liquidatee under maintenance; not X/N; product != QUOTE; `_finalizeSubaccount` when `productId == uint32.max`; else amount assertions per spot/perp/spread.
  - `_assertCanLiquidateLiability` (short/negative spot/basis liquidation): require no positive spot balances; require perp/spot spread constraints; checks all spot products (except quote) balance <= 0 (skips risk-weight-zero products); all perps outside spread must have amount == 0.
  - `_assertLiquidationAmount`: validates amount non-zero; finds spread pair; for spot negative amount caps at quote+insurance max buy; requires longWeightInitial != 0 for spot; perp/spread requires amount multiple of perp sizeIncrement; direction/size checks.
  - `_handleLiquidationPayment`: updates spot/perp balances at liquidation price (penalty min 0.25% / 0.5% non-spread; spread price depends on sign), fees = (oracle - liqPrice)*50% * amount; for negative amount calls `updateQuoteFromInsurance` (spot engine tops up negative quote from insurance before socialization); requires `!isAboveInitial(liquidatee)` (can't over-liquidate beyond initial health 0) and liquidator not under initial (unless N_ACCOUNT); adds liquidation fees to insurance; sets global `lastLiquidationFees = v.liquidationFees`; emits Liquidation.
  - `_finalizeSubaccount`: requires productId max; all non-quote spot assets <= 0 (risk weight nonzero); all perp amounts == 0; settles positive perp PnL against liquidator; settles negative PnL while quote > 0; computes `canLiquidateMore = (quoteBalance + (insurance - lastLiquidationFees)) > 0`; if canLiquidateMore requires all risk-weighted spot balances == 0; `perpEngine.socializeSubaccount(liquidatee, insurance)` returns remaining insurance; covers negative quote from insurance; if insurance <= 0 calls spotEngine.socializeSubaccount(liquidatee); adds `lastLiquidationFees` back; returns true.
  - `deleverageImpl`: perp only; requires subaccount/counterparty opposite positions; amount bounds; payment at supplied priceX18; moves base and vQuote; no health check.
- Other: `updateFeeTier` onlyEndpoint -> OffchainExchange; `updatePrice` onlyEndpoint -> engine if product exists (returns (0,0) otherwise); `setWithdrawPool`, `setSpreads` onlyOwner; `clearNlpPoolPosition` onlyEndpoint (legacy DeleteNlpPool path).

### 2.5 `SpotEngine.sol` (294) + `SpotEngineState.sol` (307)
- Normalized balances: `BalanceNormalized.amountNormalized = amount / multiplier` (deposit or borrow multiplier depending on sign). `_updateBalanceNormalized` removes old normalized contribution from totals, converts old balance with proper multiplier, applies delta, re-normalizes with new multiplier, updates totals. `balanceNormalizedToBalance` uses deposit multiplier when >0 else borrow multiplier.
- Interest: `updateStates(dt)` onlyEndpoint, dt < 7 days; skips products with totalDepositsNormalized == 0 and NLP product; `_updateState` computes utilization = totalBorrows / totalDeposits (div requires deposits != 0; caller skips only if totalDepositsNormalized == 0; if totalDeposits could be 0 due to rounding? fuzz), borrower rate curve (floor, inflection util, small/large caps), per-second power, borrow multiplier, realized deposit rate = 80% of total deposit rate, 20% fee to FEES_ACCOUNT via `_updateBalanceNormalized`; optional min deposit rate applies to both multipliers.
- `assertUtilization`: totalDeposits >= totalBorrows (quote product X_ACCOUNT state) on withdraw.
- `updateBalance(productId, subaccount, amountDelta[, quoteDelta])` internal only (`canApplyDeltas` = endpoint, clearinghouse, offchainExchange); requires productId != QUOTE for 4-arg version; NLP product updates locked queue: positive delta adds to queue batch with same unlockedAt = now + 4 days else new entry; negative delta reduces `unlockedBalanceSum` (can go negative? checked? no check in SpotEngine — relies on callers: burn checks unlocked balance >= amount; other paths? note).
- `tryUnlockNlpBalance`: public; unlocks entries with unlockedAt <= oracle time, adds to `unlockedBalanceSum`, deletes entries.
- `socializeSubaccount` only clearinghouse: for each product with negative balance, reduces deposit multiplier by `(totalDeposited + balance) / totalDepositsNormalized`, adds debt to totalBorrowsNormalized, zeroes balance. Requires new deposit multiplier > 0.
- `updateQuoteFromInsurance`: internal callers only (`_assertInternal`); tops up negative quote balance from insurance, returns remaining insurance.
- `manualAssert` compares hashes of states by productIds array index; `getToken`.
- Product risk config: `_addOrUpdateProduct` (BaseEngine) validates weight ordering and ranges; new product registers in clearinghouse, sets initial price in endpoint; existing product preserves price. Product list sorted ascending; gap-filling ids supported.

### 2.6 `PerpEngine.sol` (197) + `PerpEngineState.sol` (145)
- Perp `Balance`: `amount`, `vQuoteBalance`, `lastCumulativeFundingX18`; `State`: cumulative funding long/short, availableSettle, openInterest.
- `_updateBalance`: removes old `abs(amount)` from openInterest, computes funding diff using long/short cumulative based on old amount sign, `deltaQuote = vQuoteDelta - diff * amount`; applies delta; updates openInterest; sets lastCumulativeFunding. Read functions (`getStateAndBalance`, `getBalance`) apply `_updateBalance(state, balance, 0, 0)` virtually so callers see accrued funding.
- `settlePnl(subaccount, productIdsBitmask)`: internal only; loops 32-bit chunks; only productId even (= perp); settles `min(positionPnl, state.availableSettle)`: reduces state.availableSettle and balance.vQuoteBalance, returns total; adds to spot quote via Clearinghouse.
- `getSettlementState`: availableSettle = min(positionPnl, state.availableSettle).
- `socializeSubaccount` only clearinghouse: iterates products in ascending id; if `vQuoteBalance < 0`: uses insurance first, increases `availableSettle` by coverage, remaining debt socialized across openInterest: `fundingPerShare = -balance.vQuoteBalance / state.openInterest`; adds to long cumulative and subtracts from short; sets balance vQuote = 0. (Division by zero if openInterest == 0 and negative vQuote -> revert; comment acknowledges insurance ordering skew.)
- `updateStates(dt, avgPriceDiffs)` onlyEndpoint: requires dt < 7 days per product with openInterest; requires `avgPriceDiffs.length == productIds.length` implicitly via indexing (OOB revert); caps priceDiff at 2% daily * index price; payment = priceDiff * dt / 1 day; adds same payment to both long and short cumulative (funding paid by one side / received by other implied through sign of position); emits FundingPayment; updates oracle product price in risk storage? no, uses risk price.
- `PositionPnl = price*amount + vQuoteBalance`; `getPositionPnl` external view-like (non-view due to PriceQuery event/risk read).
- Perp health contribution: quoteAmount = vQuoteBalance, amount weighted by risk weights * price (in BaseEngine).

### 2.7 `BaseEngine.sol` (300)
- `_initialize`: sets endpoint, ownership transfer to admin, clearinghouse; allows endpoint, clearinghouse, offchainExchange to apply deltas (`canApplyDeltas`).
- `getHealthContribution`: loops nonZeroBalances bitmap chunks per 256 products; `_calculateProductHealth`: health = quoteAmount + amount * weight * price; weight == 2*ONE sends `-INF` and returns; risk weight multiply checks in MathSD21x18.
- `getCoreRisk` returns `(amount, price, weight)` used by spreads.
- Product registry + risk storage at `keccak256("nado.protocol.risk")` (diamond storage). `updatePrice` only clearinghouse.
- Security notes: any can call `getHealth` / read views; engines are proxies owned by admin; `setEndpoint` onlyOwner.

### 2.8 `ClearinghouseStorage`, `EndpointStorage`, `ContractOwnerStorage`
- Storage-layout contracts shared by implementation/delegatecall targets (Clearinghouse <-> ClearinghouseLiq; ContractOwner <-> ContractOwnerExt; Endpoint <-> EndpointTx). Append-only compatibility is critical. `EndpointStorage` contains deprecated `referralCodes`; `ContractOwnerStorage` has deprecated arrays and venue operator state, feeCollector.
- `ContractOwnerStorage` `_submitSlowModeTransaction` calls `endpoint.submitSlowModeTransaction` directly as ContractOwner (so msg.sender in EndpointTx is ContractOwner, owner-only checks: `sender == owner()` where owner = ContractOwner address? Wait: ContractOwner is the owner of Clearinghouse/engines; `Endpoint.submitSlowModeTransaction` sees msg.sender = ContractOwner proxy address, and `owner()` in EndpointTx = Endpoint owner? Endpoint Ownable owner is set at initialize (deployer) then transfer? In Endpoint.initialize it never transferOwnership; owner is deployer EOA unless transferred via proxy admin → maybe Endpoint owner == ContractOwner? Need deployment tx check. `submitSlowModeTransactionImpl` checks `sender == owner()` where `sender = msg.sender`; if Endpoint owner is not ContractOwner (e.g. deployer/multisig), owner-queued types from ContractOwner would fail. In production Endpoint owner is likely ContractOwner or same multisig; verify on-chain.)

### 2.9 `ContractOwner.sol` (483) + `ContractOwnerExt.sol` (238)
- `ContractOwner` uses OZ Ownable + EIP712; `fallback()` delegatecalls `contractOwnerExt` for all unknown selectors. It owns engines/clearinghouse/verifier (as admin) and holds config setters.
- Direct functions: `setFeeCollector` (onlyOwner), `upgradeContractOwnerExt` (ProxyManagerHelper only), product submission/add (`onlyDeployer` stages `rawSpot/PerpAddOrUpdateProductCalls`, `onlyOwner` applies with id list match), `updateVenue` (onlyOwner; unique active operator per venue; retires old operator mapping permanently with `RETIRED_VENUE_OPERATOR`, submits slow-mode UpdateVenue), `addEngine`, `assignPubKey/deletePubkey/assignEcdsaSigner`, `setWithdrawPool`, `setSpreads`, `removeWithdrawPoolLiquidity`, `createDirectDepositV1` (CREATE2 salt 1, checks compiled bytecode hash `0x7974...`), `creditDepositV1`, `wrapVaultAsset` (wraps ERC4626 asset held by DDA), `isWrapVaultAssetReady`, `isDirectDepositV1Ready`, `replaceUsdcEWithUsdc` (chainid 573? 57073), `withdrawFromDirectDepositV1` onlyOwner.
- `ContractOwnerExt` (runs via delegatecall): `updateSanctions` onlyDeployer, `withdrawInsurance`, `depositInsurance` (approves Endpoint, enqueues slow mode), `updateBuilders`, `addNlpPool`, `updateNlpPool`, `forceRebalanceNlpPool`, `nlpProfitShare`, `delistProduct` onlyDeployer, `dumpFees` (batched slices of spot/perp product ids), `rebalanceXWithdraw`, `updateTierFeeRates`. All call `_submitSlowModeTransaction` on Endpoint.
  - Note `ContractOwnerExt.depositInsurance` approves Endpoint then calls `submitSlowModeTransaction` from ContractOwner; Endpoint's `submitSlowModeTransactionImpl` does `handleDepositTransfer(_getQuote(), sender, amount)` transferring from ContractOwner to Endpoint -> Clearinghouse, then queues DepositInsurance. Needs allowance; approve is set to exact amount each time (if stale allowance ok).
  - Note `withdrawInsurance` queues WithdrawInsurance; executed by anyone after 3 days (or sequencer), owner-only submission check inside EndpointTx uses `sender == owner()` (ContractOwner). If Endpoint owner is owner multisig rather than ContractOwner, this path could be blocked; test deployment ownership.

### 2.10 `ProxyManager.sol` (83) + `BaseProxyManager.sol` (413)
- ProxyManager is ownable; `submitter` can submit impls for known names (`pendingImpls[name] != 0`), storing code hash (CBOR metadata stripped). `refreshCodeHash` recomputes current impl hash for a name (`ClearinghouseLiq`, `EndpointTx`, `ContractOwnerExt` fetched via helper; others via proxy `implementation()` selector `5c60da1b`).
- `registerRegularProxy` onlyOwner: requires unregistered name, gets impl from proxy, registers, sets pending impl/hash and adds special companion names (Clearinghouse -> liq impl via helper; Endpoint -> endpointTx; ContractOwner -> contractOwnerExt).
- `migrateAll(NewImpl[])` onlyOwner: upgrades each proxy to `pendingImpls[name]` after validating current impl differs and matches pending; require `!hasPending()` at end. `forceMigrateSelf` upgrades this proxy itself to new impl. `refreshProxyManagerHelper` onlyOwner. `bootstrapEndpointTx` reinitializer(2) onlyOwner checks code hash & not already set; `bootstrapContractOwnerExt` reinitializer(3) with helper refresh & hash check.
- `ProxyManagerHelper` forwards upgrade calls to Clearinghouse/Endpoint/ContractOwner (only callable by ProxyManager since its constructor sets `proxyManager = msg.sender`).
- Code hash validation uses length 2 + CBOR length; if last 2 bytes decode to larger than code length, require fails. `_getImpl` calls proxy `implementation()` via staticcall.

### 2.11 `BaseWithdrawPool.sol` (244) — implementation [gap]
- Abstract contract: EIP-712/Ownable/DeployerGuard; `markedIdxs`, `fees[productId]`, `minIdx`.
- `submitFastWithdrawal(idx, transaction, signatures)`: requires `!markedIdxs[idx]`, `idx > minIdx`, marks; calls `Verifier.requireValidTxSignatures(transaction, idx, signatures)` (all ECDSA signers); resolves tx (`WithdrawCollateral` or `V2`) into product, sendTo, sender, amount; fee = max(0.1% * amountX18, 5 * withdrawFee) scaled; if caller is sendTo or sender, fee deducted from amount (requires amount > fee), else caller pays fee via transferFrom; `fees[productId] += fee`; sends tokens from pool to sendTo. If pool has insufficient liquidity, transfer reverts.
- `submitWithdrawal` only clearinghouse: if `markedIdxs[idx]` returns (no transfer); marks, sets `minIdx = idx`; if `sendTo == address(token)` returns (odd edge); call token.transfer, on failure emits `WithdrawalTransferFailed` without revert; tokens remain in pool.
- `removeLiquidity` onlyOwner; view helpers `checkMarkedIdxs`, `checkProductBalances`, `fastWithdrawalFeeAmount`.

### 2.12 Others
- `Airdrop.sol`: Merkle claims per week; owner registers roots with `week == ++pastWeeks`; leaf `keccak256(bytes.concat(keccak256(abi.encode(sender,totalAmount))))`; sanctions check; `claimed[week][sender]` set before transfer. No max week bound in `claim` for unregistered root (requires root != 0).
- `DirectDepositV1.sol`: CREATE2-deployed per subaccount by ContractOwner; wraps native to wrappedNative on receive/constructor; `creditDeposit()` loops all spot products, approves Endpoint and calls `depositCollateralWithReferral(subaccount, productId, uint128(balance), "-1")` (skipped by Endpoint if below min deposit); `withdraw`/`withdrawNative` onlyOwner (owner = ContractOwner).
- `util/Mock*.sol`: test mocks only (MockERC20 mint limited <100 ether; MockNadoLp disables mint; MockERC20Helper hardcoded caller `0x3c06e307BA6Ab81E8Ff6661c1559ce8027744AE5`; not production).
- `GasInfo.sol`: stub returning zeros (Arbitrum/Optimism gas oracle compatibility).

## 3. Core invariants to test

### A. Ledger conservation
1. For every spot product p: `sum(balances[p][s]) == 0` over all subaccounts (including FEES_ACCOUNT, X_ACCOUNT, N_ACCOUNT, venue vaults, NLP pools), since only relative moves exist except external deposit/withdraw. (Check actual representation: deposit credits a subaccount without debiting another, so include external token custody: `token.balanceOf(clearinghouse) + withdrawPool locked` vs sum positive balances + insurance/pending.) More precise: every `updateBalance` changes two sides or is matched by a token transfer at Endpoint.
2. For perps: sum of `amount` across subaccounts is preserved by all internal updates (matches, liquidations, settlements, deleverage, close/delist) except socialisation? `vQuoteBalance` totals change only via funding/settlement/fees. Check `state.openInterest` equals sum |amount| and is non-negative.
3. Insurance `insurance >= 0`; `lastLiquidationFees <= insurance` after every operation; fees and sequencerFee never negative (unless rebates are intentional; check sign conventions).
4. `SpotEngine.assertUtilization` holds for quote product after withdraws/transfers.
5. Insurance cover top-ups (`updateQuoteFromInsurance`) never increase insurance or over-top-up.

### B. Health and liquidation
1. Any successful user action that checks health leaves `getHealth(sender, INITIAL) >= 0` (withdraw, transfer, venue deposit, NLP mint/burn, liquidation liquidator `!isUnderInitial`, etc.).
2. `liquidateSubaccount` only for under-maintenance account; `!isAboveInitial(liquidatee)` after (except finalize path); cannot liquidate X/N; cannot liquidate quote; amounts must not cross zero and respect size increments; negative spot/spread liquidation requires no positive spot/assets (liability check) and enough quote+insurance; perp assets not in spread must be zero for liability liquidation.
3. `_finalizeSubaccount`: only with all perp amount 0 and all risk-weighted spot balances <= 0; cannot finalize when `canLiquidateMore` with nonzero spot; socialisation must not revert (division by zero is an immediate red flag); `insurance` must not underflow on `v.insurance -= lastLiquidationFees` when another account's liquidation set a bigger `lastLiquidationFees`.
4. Deleverage only between opposite positions, partial <= both amounts, no sign flip; price can be arbitrary (sequencer-controlled) but amounts unchanged in sum.
5. `MathSD21x18` never returns values outside int128 min/max; rounding in mul/div/mulDiv stays within one unit; `abs(MIN)` reverts; `pow` with huge exponent bounded.

### C. Order matching
1. `matchOrders` only via Endpoint; order sender not isolated; signature valid for sender/linked/order signer; expired orders rejected (oracle time); version low byte == 1; maker-only/taker-only flags respected; reduce-only never increases position absolute size; non-crossing orders revert; maker price execution; taker delta truncation by `sizeIncrement` never yields |fill| > both order sizes.
2. Filled amounts: `filledAmounts[digest]` accumulates with the same sign as order amount; fill never exceeds original order size; filled order cannot fill again.
3. Fee accounting: sum of `quoteDelta` transfers + `collectedFees` + builder fees stays conserved; taker/maker fees are in allowed ranges; zero/partial fills do not charge fees when `takerAmountDelta == 0` (test the minSize floor path); `applyFee` division by `keepRate` (fee rate could be >= 1? validate fee tiers/builder rates bounded; test `keepRate == 0` or negative).
4. Builder fee claim credits exactly what was collected (spot + perp quote ids), zeroes bucket, only to builder owner, not isolated, idempotent.
5. `takerAmountDelta` only for TWAP; crossing and bounds checks; partial amounts.
6. Isolated accounts: max 10 active; reset reuses lowest free id; margin transfer exact; closing only when perp amount 0; quote and vQuote moved to parent; mask bit cleared; no orphan mapping; isolation in `transferQuote` and `depositCollateral`; linked signer resolution from parent.

### D. Endpoint / slow mode
1. `submitTransactionsChecked` only sequencer, idx == nSubmissions, invalid idx/mask reverts; successful batch increments nSubmissions once per tx; failed inner tx reverts whole batch.
2. Slow mode: queue index monotonic; delay = 3 days (except sequencer ExecuteSlowMode); permissionless execution consumes entry and increments nSubmissions; under-gassed call reverts before entry is touched; entry failing inside budget is skipped; non-owner entry size <= 256; owner-only types rejected for non-owner; retired types rejected; `DepositCollateral` only via direct deposit path, fee charged exactly once (deposit path doesn't charge slow-mode fee; other user types do), sanctions checked on submission and deposit.
3. Signed tx nonces increment exactly once per action; wrong nonce rejects; replay across linked signer/order signer/venue operator nonce streams is impossible; `WithdrawCollateralV2` with sendTo != 0 disallows linked signer; fee bounds.
4. `processSlowModeTransactionImpl` sender validation: txn sender address must equal queue sender unless queue sender is address(this) (see if any external caller can become address(this)).
5. `WithdrawCollateral` via slow mode uses `idx = nSubmissions` (current value when executed) — duplicate idx with fast-withdrawal index space can cause the pool to mark an index early; test the `markedIdxs` / `minIdx` interaction between `submitFastWithdrawal` and `Clearinghouse.handleWithdrawTransfer`.
6. Tick paths: dt < 7 days enforced; time monotonic? `dt = txn.time - last` can underflow/revert if earlier time supplied (sequencer trusted, but guard check); Expirations use oracle time, not block.timestamp.
7. Deposit: minimum deposit thresholds first/subsequent; decimals <= 18; amount <= INT128_MAX; token transfer happens before queue; failed execution leaves tokens in Clearinghouse (consider stuck-funds invariant path).

### E. NLP / venues / airdrop / direct deposit
1. NLP mint/burn: oracle price > 0 (test 0, negative, INT128_MAX), `quoteAmount`/`nlpAmount` conversions, burn fee min 1, unlocked amount (4-day lock) and queue merging, pool rebalance sums and health checks (pool 0 excluded from forceRebalance), `nlpProfitShare` owner check, `deleteNlpPool` positions cleared, no pool > max.
2. Venue: operator uniqueness/retirement; venue vault cannot deposit/transfer as sender; venue deposit signature by sender and fee bounds; venue transfer only from registered venue to id 0 (v1 gate) or registered id; fee taken from recipient after transfer and strictly less than amount; nonce keyed by operator address cannot collide with user subaccount nonce of same address (by design shares per-address nonce, check user/operator same address).
3. Airdrop: double-claim blocked, week registration order, Merkle leaf format, sanctioned blocked; no overflow in amounts.
4. DirectDepositV1: constructor/creation bytecode hash constant matches current compiled code (a mismatch bricks creation); `creditDeposit` loops products and skips zero/too-small; only owner withdraw; native receive wraps; `wrapVaultAsset` ERC4626 deposit behavior; `replaceUsdcEWithUsdc` only chain 57073 and removes balance safely.

### F. Access control / upgrade
1. Only owner can call owner-only functions across contracts; only endpoint on Endpoint-gated; only clearinghouse/spot/perp/offchain per function; only ProxyManagerHelper upgrade setters; only ProxyManager owner/submitter on ProxyManager; only deployer on `DeployerGuard` initializers and `onlyDeployer` functions; `ContractOwnerExt` direct calls revert (owner/deployer zero).
2. `DeployerGuard` admin-slot logic: zero admin returns ok; non-zero admin with EOA vs contract owner; `tx.origin` check can brick init or be phished only if deployer calls attacker? (deployed state not relevant).
3. Proxy storage layout: Endpoint/EndpointTx, Clearinghouse/ClearinghouseLiq, ContractOwner/ContractOwnerExt share slots; no slot collision from upgrades (check appended fields).
4. `initialize` cannot run twice (initializer); `initializeV2` requires owner set and reinitializer(2); `bootstrap*` one-time with code hash check.

## 4. High-value leads to test first (unverified)

These are hypotheses from reading the code. They are not confirmed bugs. Test each with a targeted harness/sequence.

1. **`_finalizeSubaccount` arithmetic underflow / cross-account `lastLiquidationFees`** (`ClearinghouseLiq.sol` ~330-400): `v.insurance -= lastLiquidationFees` uses a **global** "last writer wins" value. If account A's liquidation sets a large `lastLiquidationFees`, then account B is liquidated/finalized when `insurance < lastLiquidationFees`, the subtraction can underflow (Solidity 0.8 checked arithmetic → revert) and block B's finalization. Also the `v.insurance > 0` logic could mis-classify `canLiquidateMore`. Test: create two underwater accounts, liquidate A with large fee, finalize B with small insurance. The code comment admits the global variable can transiently delay finalization; check if it can revert (DoS) and whether an attacker can time it or grief.
2. **`PerpEngine.socializeSubaccount` divide-by-zero** (`PerpEngine.sol` ~160): when `vQuoteBalance < 0`, `openInterest == 0`, and insurance is not enough, `-balance.vQuoteBalance.div(state.openInterest)` divides by zero → revert. If reachable in finalization, an insolvent account with zero open interest blocks liquidation finalization (DoS / stuck liquidation). Need state where vQuote < 0 and openInterest == 0 (e.g. position was closed but vQuote remains negative after settlement cap?) Test with delist/settle/socialize orderings.
3. **NLP oracle price not validated / unsigned fields** (`Clearinghouse.mintNlp`, `burnNlp`; `EndpointTx`: `oraclePriceX18`, `nlpPoolRebalanceX18` are not in `Verifier.computeDigest`): test oraclePrice = 0 (div revert), negative (mint negative NLP? health?), INT128 bounds; arbitrary `nlpPoolRebalanceX18` sums to quoteAmount but can shift value among pools with health checks only on pools >= 1 for forceRebalance; check whether sequencer-compromise is in trust model, and whether a user can influence via signed fields.
4. **`mintNlp` health/price direction**: `nlpAmount = quoteAmount / oraclePriceX18`; check negative price/zero and rounding; `burnNlp` uses `getNlpUnlockedBalance` before burning; test lock queue: `handleNlpLockedBalance` merges only if last entry's `unlockedAt == now + period`; negative delta decrements `unlockedBalanceSum` without floor check — can a burn reduce unlocked below zero or make locked accounting diverge from balance? Test NLP mint/burn sequences around lock/unlock boundaries (time is oracle time via SpotTick; check tick time advancing 4+ days).
5. **Fee math on zero/minimal fills** (`OffchainExchange.applyFee`): with `takerAmountDelta == 0` (order amounts smaller than sizeIncrement or after truncation) the minSize floor can produce non-zero `meteredQuote` and fee even though no base moved; also `keepRate = ONE - feeRate` if fee rate reaches 1e18 (division/multiplication edge), negative fee rates, builder fee rate max (10 bits * 1e13 = ~1e16 = 1%), builder bounds not validating `lowest <= highest` in `updateBuilder` (only owner/sequencer sets). Test zero fills and fee-tier extremes for conservation / user loss.
6. **`submitFastWithdrawal` index space collision with `Clearinghouse.handleWithdrawTransfer`**: fast path only requires `idx > minIdx`, no upper bound related to `nSubmissions`; `Clearinghouse.submitWithdrawal` returns early if `markedIdxs[idx]` is already true (after Clearinghouse already transferred tokens to the pool). If a fast withdrawal uses a future `idx` (requires all ECDSA signers' signatures over that tx and idx), a later regular withdrawal with the same `idx` can be silently skipped after the token transfer to the pool, leaving funds in the pool and the user unpaid. Check what `idx` values ECDSA signers sign in practice and whether replay/forced sequence can cause a mismatch. Also check `minIdx` updates.
7. **Venue operator nonce shares user nonce stream** (`EndpointTx.validateNonce` keyed by address; `executeVenueTransfer` passes `bytes32(bytes20(venue.operator))`): if an operator address is also a subaccount owner, their nonce streams collide (consuming operator transfer nonces increments the user's nonce and vice versa). Test whether a user can deliberately cause a venue operator's signed slow-mode/user tx nonce to be consumed/desynced. Out-of-scope or design?
8. **Cross-function owner mismatch in slow-mode owner checks**: `ContractOwnerExt` submits owner-only slow txs as `msg.sender = ContractOwner`, while `EndpointTx` checks `sender == owner()` of Endpoint. Verify on deployed chain (or deployment assumptions) that Endpoint's owner is ContractOwner/multisig; if not, all ContractOwnerExt queued actions revert (DoS). This is a deployment-config invariant to check, not a code bug.
9. **`updateTierFeeRates` tier shift overflow**: `nonDefaultFeeTierMask |= uint128(1) << txn.tier`; with tier >= 128, shift in uint128 yields 0 (does it revert? test), and `getTierFeeRateX18` `1 << tier` safe; setting tier large then `feeRates[tier][...]` may fall back default unexpectedly. Check with fee tier fuzzing. Also `getTierFeeRateX18` for `tier` with nonDefault mask bit reads `feeRates[tier][productId]`, which may be zero for products not updated by quote-wide update (skip quote product only).
10. **Rounding exploit in spot interest**: normalized balance conversions cross zero with truncation; `_updateState` deposit/borrow multiplier updates; `totalDeposits` can round to zero? `_updateState` skipped only when `totalDepositsNormalized == 0`, not when `totalDeposits (normalized * multiplier)` is 0; `utilizationRatio = totalBorrows.div(totalDeposits)` reverts if deposits 0. Test tiny balances/interest accumulation for user-favorable rounding and DoS.
11. **`assertUtilization` check on X_ACCOUNT** (`SpotEngine.assertUtilization` checks state of X_ACCOUNT? It calls `getStateAndBalance(productId, X_ACCOUNT)` for deposit/borrow totals — those totals are global state, not per-account balances! Wait: `states[productId]` is global; `getStateAndBalance` returns same state regardless of subaccount. So assertUtilization uses global state. Good—verify no per-account assumption).
12. **`_assertCanLiquidateLiability` and `spreads` parsing**: `spreads` bitmask 2 bytes per pair: spotId 8 bits, perpId 8 bits (products >255 not representable but spreads only for small ids). If configured spread has spotId 0 or perpId 0, checks may pass/revert weirdly. Owner-controlled but fuzz `setSpreads` + liquidation.
13. **`delistProduct` / `clearNlpPoolPosition` / `forceRebalance` unbounded loops and health**: owner-only; DoS/gas not in scope unless funds locked; check `delistProduct` with isolated subaccounts calls `tryCloseIsolatedSubaccount`, health invariants.
14. **`getHealth` spread double count / INF sentinel**: `health == -INF` check only after spot contribution; if perp contribution overflows/underflows or spread math pushes below min; `_getWeightX18` returns ONE for PNL; check health values at int128 bounds.
15. **`DeployerGuard` and `ProxyAdmin` ownership**: test initializers on a fresh proxy with a contract admin/owner; verify no uninitialized proxy can be taken over by a non-deployer (tx.origin check bypass via deployer-called contract? only if deployer EOA calls attacker contract; typical admin risk, likely out of scope).
16. **`OffchainExchange.getDigest` domain uses `address(uint160(productId))`**: ensure no cross-product signature replay or digest collision with EIP-712 domain (productId <= uint160). Test order signature accepted under wrong productId? Domain includes productId; `verify` hash includes verifyingContract; no collision expected. Check `matchOrders` `productId` vs order fields and `getDigest` in `_validateOrder` uses callState.productId.
17. **`isHealthy` no-op**: main trust assumption; check if any direct EntryPoint bypass lets a user call `OffchainExchange.matchOrders` or engine balances onlyEndpoint/onlyInternal; verify role graph so an attacker cannot reach it without sequencer.
18. **Slow-mode queue liveness**: non-owner entry size check is on `transaction.length` of the payload passed to `Endpoint.submitSlowModeTransaction` (1+payload), owner exempt; gas `SLOW_MODE_GAS_BUDGET` 8M vs EIP-7825 cap comment; check if an entry can be crafted to consume budget and revert after partially mutating storage (revert undoes all), or to advance queue while leaving slow-mode fee accounting wrong.
19. **`_recordSubaccount` in TransferQuote and `requireSubaccount`**: an unsigned/zero-value transfer can register arbitrary subaccount ids without deposit; check `requireSubaccount` bypass for X_ACCOUNT/N_ACCOUNT/isolation, and `subaccountIds[subaccount] == 0` sentinel vs id 0 (numSubaccounts starts 0, ++ → first id 1; good).
20. **EIP-712 domain after chain fork / chainid**: EIP712 `_EIP712_init` caches domain separator? OpenZeppelin draft-EIP712Upgradeable stores `_domainSeparatorV4` maybe with chainId at init; check Nado deployment (Ink chain) and if contracts are ever forked/tested at different chain ids (engine verifies code hashes and re-simulation). Probably fine on-chain.

## 5. Out-of-scope / trust items (do not report as bugs)
- Off-chain matching, sequencer behaviour, oracle price accuracy, off-chain risk checks (`isHealthy` no-op is by design and documented).
- Owner / multisig privileged actions (owner can set products, prices via sequencer, upgrade via ProxyManager, withdraw insurance, etc.).
- Sequencer-only actions and Schnorr signer key compromise.
- Theoretical issues, missing events, gas optimizations, code style, imported OZ contracts, front-running-only (program rules).
- Already documented trade-offs in comments (socialisation insurance order, global lastLiquidationFees, slow-mode queue limits).
- `Mock*` and `GasInfo` are test/stub contracts.

## 6. Hardhat → Foundry compile notes (for harness)
- `core/node_modules` is not committed; `yarn install` needed (Yarn classic `yarn.lock`, patch-package for hardhat-etherscan).
- Forge can compile a Hardhat project if remappings point to `node_modules/@openzeppelin/...`; solc 0.8.13 required (optimizer 800; overrides for Endpoint.sol/Clearinghouse.sol runs 50 — reproduce in foundry.toml `[profile.default.optimizer_details]` or per-file overrides not supported natively; compile all with runs=50/800 carefully — Endpoint and Clearinghouse are near EIP-170 limit, so optimizer runs matter!).
- `Endpoint.sol` is close to 24,576-byte code size limit (comment in MatchOrdersV2Helper: "sits just under the EIP-170 limit"). With wrong optimizer runs, forge build may fail EIP-170; can disable size check for tests or use matching settings.
- `DirectDepositV1` creation bytecode hash is hardcoded in `ContractOwner.createDirectDepositV1` (`0x7974...`). If compiled with different metadata/settings, creation reverts — use exact solc 0.8.13 + optimizer settings.
- Proxies: use `TransparentUpgradeableProxy`/`ProxyAdmin` (OZ) or just deploy implementations directly for fuzzing and `vm.prank` as endpoint; for realistic upgrade tests use ERC1967 proxy with ProxyAdmin/ProxyManager wiring.

## 7. Open questions for deployment (need Ink RPC / explorer)
- Actual deployed addresses of proxies/implementations on Ink mainnet (repo only has ABIs; README/VERIFICATION mentions one Clearinghouse example).
- `Endpoint.owner()`, `Clearinghouse.owner()`, engine owners, `ProxyAdmin` owner (EOA vs multisig vs ContractOwner), `sequencer` address, `verifier` addresses, key set / nSigner, ECDSA signer list.
- `spreads` config (which spot/perp pairs), listed products/risk weights/fee tiers/builders, `withdrawPool` implementation code (not public).
- Whether Endpoint owner == ContractOwner (matters for owner-only slow-mode submissions from ContractOwnerExt).
- Whether deployed contracts match this commit or have later changes (agent repo is untested deployment code; production verified source may differ).
