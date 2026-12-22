# Nado — Taker fee is charged on `minSize` when a matched order fills zero (amount below `sizeIncrement`)

| Field | Value |
|---|---|
| Program | Nado (HackenProof) |
| Asset | `https://github.com/nadohq/nado-contracts` (Smart Contract) |
| Category | Business Logic (attacks on logic / fee accounting) |
| Suggested severity | Low |
| Component | `OffchainExchange.sol` (`applyFee`) |
| Network | Ink mainnet, chain id 57073, fork block 64217668 |

## Summary

`OffchainExchange.applyFee` adds `market.minSize` to the fee base whenever `taker && alreadyMatched == 0`, even when the taker's `quoteDelta` is `0`. In `matchOrders`, the taker `amountDelta` is truncated to a multiple of `sizeIncrement`. A taker order smaller than one increment therefore fills zero, but the taker still pays a fee on `minSize`.

On Ink spot product 1 (kBTC), the fee per such match is `3.5e16` x18 (about $0.035) at the real default taker tier.

## Description

Nado applies a flat minimum taker fee. When a taker order meets a maker order and the taker was not already matched, the fee base starts at `market.minSize` and the fee is `minSize * takerRate`. Above `minSize`, an extra fee applies to the part of the executed quote above `minSize`.

The matching logic truncates `amountDelta` for the taker to a multiple of `sizeIncrement`. If the order amount is below `sizeIncrement`, the truncated `amountDelta` is `0`, so `matchQuote` is `0` and no base or quote is exchanged. `applyFee` still sees `taker == true` and `alreadyMatched == 0`, so it meters `market.minSize` and charges the fee. The fee is taken from the taker's quote balance and added to `collectedFees`. `filledAmounts` for the order stays `0`.

The PoC below shows this on the real Ink deployment with real product settings.

## Root cause

`OffchainExchange.applyFee` (`contracts/OffchainExchange.sol:520-545`):

```solidity
int128 matchQuote = orderInfo.quoteDelta;
int128 meteredQuote = 0;
if (taker) {
    // flat minimum fee
    if (alreadyMatched == 0) {
        meteredQuote += market.minSize;
        if (matchQuote < 0) {
            meteredQuote = -meteredQuote;
        }
    }
    ...
```

The minimum-fee branch does not check that the order filled positive volume (`matchQuote != 0`). With a zero fill, `alreadyMatched` is `0` and `matchQuote` is `0`, so the taker is charged on `minSize` although nothing was matched.

## Impact (logic / loss of funds)

- The taker's quote balance decreases by the fee (in the PoC: `-35000000000000001` x18, with 1 wei from quote balance normalization rounding). `filledAmounts[digest]` stays `0`. Base balances of taker and maker do not move.
- `collectedFees` for the market grows by `3.5e16` x18.
- A fee is charged with zero executed volume. The fee accounting does not match the trade outcome.

Impact per order is small: `minSize * takerRate`, about $0.035 at the real settings. It is repeatable for every order below one `sizeIncrement` that the sequencer matches.

## Steps to reproduce (real Ink settings)

**Environment**

- Chain id 57073, fork block 64217668. RPC: public Ink RPC `https://rpc-gel.inkonchain.com` (or `INK_RPC_URL`).
- Foundry `forge` 1.10.1, `solc` 0.8.13.
- Run:

```sh
export PATH="$HOME/.foundry/bin:$PATH"
cd targets/nado
forge test --match-path 'test/ForkPocLead3.t.sol' -vv
```

**Real deployed contracts used**

| Contract | Address |
|---|---|
| Endpoint | `0x05ec92D78ED421f3D3Ada77FFdE167106565974E` |
| Clearinghouse | `0xD218103918C19D0A10cf35300E4CfAfbD444c5fE` |
| SpotEngine | `0xFcD94770B95fd9Cc67143132BB172EB17A0907fE` |
| OffchainExchange | `0x8373C3Aa04153aBc0cfD28901c3c971a946994ab` |
| Verifier | `0x9aCdC66459A323Fbb6eB77C5AA96a30234feCf17` |
| Sequencer | `0xA875966f05d2b4149CD889aAB7D93Fe8252C633A` |
| Quote token (USD₮0, 6 decimals) | `0x0200C29006150606B650577BBE7B6248F58470c1` |

**Real product settings (spot product 1, kBTC, 8 decimals)**

- `sizeIncrement`: `50000000000000` x18 (`0.00005` kBTC).
- `minSize`: `1e20` x18.
- `priceX18`: `47180977500000000477536` (about `47180.9775`).
- Default fee tier (tier 0) taker rate: `350000000000000` x18 (3.5 bps).
- `quoteId` is the quote product.

**Accounts**

Two generated test keys (Alice = maker, Bob = taker), subaccount id `bytes32(abi.encodePacked(user, bytes12(uint96(1))))`. Quote is set on the fork with forge-std `deal` (test funds only), then deposited through the real path: `depositCollateralWithReferral` → wait `SLOW_MODE_TX_DELAY` → `executeSlowModeTransaction`. Orders are signed with real EIP-712 signatures (domain chain id 57073, verifying contract = Endpoint). The match is sent from the real sequencer address. Only the batch Schnorr signature check on the Verifier proxy (`requireValidSignature(bytes32,bytes32,bytes32,uint8)`) is stubbed with `vm.mockCall`, because the PoC does not hold the sequencer Schnorr key.

**Sequence**

1. Alice and Bob each deposit `10_000e6` USD₮0.
2. Bob (taker) signs a buy order for `2.5e13` x18 (half of `sizeIncrement`) at the current oracle price. Alice (maker) signs a crossing sell order for the same amount.
3. A sequencer `MatchOrders` transaction submits both real signed orders.

**Observed result:** the match succeeds with zero fill, but `collectedFees` rises by the taker fee and the taker quote balance drops by the same amount.

## Proof of concept

Files: `targets/nado/test/ForkPocBase.t.sol`, `targets/nado/test/ForkPocLead3.t.sol`.

### `test/ForkPocBase.t.sol`

```solidity
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "forge-std/Test.sol";

import "contracts/common/Constants.sol";
import "contracts/Endpoint.sol";
import "contracts/interfaces/IEndpoint.sol";
import "contracts/interfaces/IOffchainExchange.sol";
import "contracts/interfaces/clearinghouse/IClearinghouse.sol";
import "contracts/interfaces/engine/IProductEngine.sol";
import "contracts/interfaces/engine/IPerpEngine.sol";
import "contracts/interfaces/engine/ISpotEngine.sol";
import "contracts/libraries/RiskHelper.sol";

interface IERC20Like {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
}

/// @notice Base for standalone PoCs that fork Ink mainnet (chain id 57073).
/// It uses the real deployed Nado addresses, roles and product settings.
///
/// Fork RPC selection:
/// - `INK_RPC_URL` if set (recommended);
/// - else `ETH_RPC_URL` if it points to Ink (chain id 57073);
/// - else the public Ink RPC `https://rpc-gel.inkonchain.com` (pinned block).
///
/// Sequencer batches are submitted as the real sequencer EOA. The on-chain
/// Schnorr check on the batch digest is bypassed with vm.mockCall on the real
/// Verifier proxy, because the PoC does not hold the sequencer's Schnorr key.
/// User transactions and orders are signed for real with generated test keys.
abstract contract ForkPocBase is Test {
    // --- real Ink mainnet deployment (chain id 57073) -------------------
    address internal constant ENDPOINT =
        0x05ec92D78ED421f3D3Ada77FFdE167106565974E;
    address internal constant CLEARINGHOUSE =
        0xD218103918C19D0A10cf35300E4CfAfbD444c5fE;
    address internal constant SPOT_ENGINE =
        0xFcD94770B95fd9Cc67143132BB172EB17A0907fE;
    address internal constant PERP_ENGINE =
        0xF8599D58d1137fC56EcDd9C16ee139C8BDf96da1;
    address internal constant OFFCHAIN_EXCHANGE =
        0x8373C3Aa04153aBc0cfD28901c3c971a946994ab;
    address internal constant VERIFIER =
        0x9aCdC66459A323Fbb6eB77C5AA96a30234feCf17;
    address internal constant QUOTE_TOKEN =
        0x0200C29006150606B650577BBE7B6248F58470c1; // USD₮0, 6 decimals
    address internal constant SEQUENCER =
        0xA875966f05d2b4149CD889aAB7D93Fe8252C633A;

    uint256 internal constant FORK_BLOCK = 64217668;

    // --- test keys (not real users) ------------------------------------
    uint256 internal alicePk = uint256(keccak256("nado.fork.alice"));
    uint256 internal bobPk = uint256(keccak256("nado.fork.bob"));
    uint256 internal liqPk = uint256(keccak256("nado.fork.liquidator"));

    address internal alice;
    address internal bob;
    address internal liq;

    function _forkInk() internal {
        alice = vm.addr(alicePk);
        bob = vm.addr(bobPk);
        liq = vm.addr(liqPk);

        string memory rpc = vm.envOr("INK_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            string memory eth = vm.envOr("ETH_RPC_URL", string(""));
            if (bytes(eth).length > 0) {
                vm.createSelectFork(eth);
                if (block.chainid == 57073) {
                    emit log_named_uint(
                        "fork: ETH_RPC_URL is Ink, block",
                        block.number
                    );
                    return;
                }
                emit log_named_uint(
                    "fork: ETH_RPC_URL chain id is not Ink, falling back to public Ink RPC",
                    block.chainid
                );
            }
            rpc = "https://rpc-gel.inkonchain.com";
        }
        vm.createSelectFork(rpc, FORK_BLOCK);
        require(block.chainid == 57073, "fork is not Ink mainnet (57073)");
        emit log_named_uint("fork: Ink block", block.number);
    }

    // --- contracts ------------------------------------------------------
    function _ep() internal pure returns (Endpoint) {
        return Endpoint(ENDPOINT);
    }

    function _oe() internal pure returns (IOffchainExchange) {
        return IOffchainExchange(OFFCHAIN_EXCHANGE);
    }

    function _ch() internal pure returns (IClearinghouse) {
        return IClearinghouse(CLEARINGHOUSE);
    }

    function _perp() internal pure returns (IPerpEngine) {
        return IPerpEngine(PERP_ENGINE);
    }

    function _spot() internal pure returns (ISpotEngine) {
        return ISpotEngine(SPOT_ENGINE);
    }

    // --- subaccounts / funding -----------------------------------------

    function _sub(address user) internal pure returns (bytes32) {
        return bytes32(abi.encodePacked(user, bytes12(uint96(1))));
    }

    /// @dev Give a test address quote tokens on the fork. These are test
    /// funds, not real deposits.
    function _fundQuote(address user, uint256 amount6) internal {
        deal(QUOTE_TOKEN, user, amount6);
        require(
            IERC20Like(QUOTE_TOKEN).balanceOf(user) == amount6,
            "deal failed"
        );
    }

    /// @dev Real deposit path: depositCollateralWithReferral -> 3 day slow
    /// mode delay -> executeSlowModeTransaction.
    function _deposit(address user, uint256 amount6) internal {
        vm.startPrank(user);
        IERC20Like(QUOTE_TOKEN).approve(ENDPOINT, type(uint256).max);
        _ep().depositCollateralWithReferral(
            _sub(user),
            QUOTE_PRODUCT_ID,
            uint128(amount6),
            "-1"
        );
        vm.stopPrank();
        vm.warp(block.timestamp + SLOW_MODE_TX_DELAY + 1);
        _ep().executeSlowModeTransaction();
    }

    // --- sequencer batch submission -------------------------------------

    function _submitAsSequencer(bytes memory transaction) internal {
        bytes[] memory txs = new bytes[](1);
        txs[0] = transaction;
        uint64 idx = _ep().nSubmissions();
        vm.mockCall(
            VERIFIER,
            abi.encodeWithSignature(
                "requireValidSignature(bytes32,bytes32,bytes32,uint8)"
            ),
            ""
        );
        vm.prank(SEQUENCER);
        _ep().submitTransactionsChecked(idx, txs, bytes32(0), bytes32(0), 1);
    }

    function _submitAsSequencerExpectRevert(
        bytes memory transaction,
        bytes memory expectedRevertData
    ) internal {
        bytes[] memory txs = new bytes[](1);
        txs[0] = transaction;
        uint64 idx = _ep().nSubmissions();
        vm.mockCall(
            VERIFIER,
            abi.encodeWithSignature(
                "requireValidSignature(bytes32,bytes32,bytes32,uint8)"
            ),
            ""
        );
        vm.prank(SEQUENCER);
        vm.expectRevert(expectedRevertData);
        _ep().submitTransactionsChecked(idx, txs, bytes32(0), bytes32(0), 1);
    }

    // --- EIP-712 / signatures -------------------------------------------

    function _domainSeparator() internal view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    keccak256(
                        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                    ),
                    keccak256("Nado"),
                    keccak256("0.0.1"),
                    block.chainid,
                    ENDPOINT
                )
            );
    }

    function _eip712Hash(bytes32 structHash)
        internal
        view
        returns (bytes32)
    {
        return
            keccak256(abi.encodePacked("\x19\x01", _domainSeparator(), structHash));
    }

    function _userDigest(IEndpoint.TransactionType t, bytes memory body)
        internal
        view
        returns (bytes32)
    {
        return _eip712Hash(IVerifierLike(VERIFIER).computeDigest(t, body));
    }

    function _userSig(
        IEndpoint.TransactionType t,
        bytes memory body,
        uint256 pk
    ) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _userDigest(t, body));
        return abi.encodePacked(r, s, v);
    }

    function _signedOrderFor(
        uint32 productId,
        bytes32 sender,
        int128 priceX18,
        int128 amount,
        uint64 expiration,
        uint64 nonce,
        uint128 appendix,
        uint256 pk
    ) internal view returns (IEndpoint.SignedOrder memory so) {
        so.order = IEndpoint.Order({
            sender: sender,
            priceX18: priceX18,
            amount: amount,
            expiration: expiration,
            nonce: nonce,
            appendix: appendix
        });
        bytes32 digest = _oe().getDigest(productId, so.order);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        so.signature = abi.encodePacked(r, s, v);
    }

    // --- transaction builders -------------------------------------------

    function _txUpdatePrice(uint32 productId, int128 price)
        internal
        pure
        returns (bytes memory)
    {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.UpdatePrice),
                abi.encode(IEndpoint.UpdatePrice(productId, price))
            );
    }

    function _txMatchOrders(
        uint32 productId,
        IEndpoint.SignedOrder memory taker,
        IEndpoint.SignedOrder memory maker
    ) internal pure returns (bytes memory) {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.MatchOrders),
                abi.encode(IEndpoint.MatchOrders(productId, taker, maker))
            );
    }

    function _txLiquidate(
        bytes32 sender,
        bytes32 liquidatee,
        uint32 productId,
        bool isEncodedSpread,
        int128 amount,
        uint64 nonce,
        uint256 pk
    ) internal view returns (bytes memory) {
        IEndpoint.LiquidateSubaccount memory t = IEndpoint.LiquidateSubaccount(
            sender,
            liquidatee,
            productId,
            isEncodedSpread,
            amount,
            nonce
        );
        bytes memory body0 = abi.encode(
            IEndpoint.SignedLiquidateSubaccount(t, bytes(""))
        );
        bytes memory sig = _userSig(
            IEndpoint.TransactionType.LiquidateSubaccount,
            body0,
            pk
        );
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.LiquidateSubaccount),
                abi.encode(IEndpoint.SignedLiquidateSubaccount(t, sig))
            );
    }

    function _nonce(address user) internal view returns (uint64) {
        return _ep().getNonce(user);
    }

    function _expiry() internal view returns (uint64) {
        return uint64(_ep().getTime() + 1000);
    }
}

interface IVerifierLike {
    function computeDigest(
        IEndpoint.TransactionType txType,
        bytes calldata transactionBody
    ) external view returns (bytes32);
}
```

### `test/ForkPocLead3.t.sol`

```solidity
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./ForkPocBase.t.sol";

/// @notice Standalone fork PoC for lead 3 on Ink mainnet.
///
/// Lead 3: a taker order whose amount is below the market sizeIncrement
/// truncates to a zero fill, but OffchainExchange.applyFee still meters the
/// taker on the flat `market.minSize` and charges the taker fee. The taker
/// loses quote, filledAmounts stays 0 and the fee is booked in collectedFees.
///
/// Real Ink settings used: spot product 1 (kBTC, 8 decimals) with
/// minSize 1e20 x18 ($100) and sizeIncrement 5e13 x18 (0.00005 kBTC).
contract ForkPocLead3Test is ForkPocBase {
    uint32 internal constant SPOT_ID = 1;

    struct Vars {
        int128 price;
        int128 amount;
        int128 expectedFee;
        int128 bobQuoteBefore;
        int128 aliceQuoteBefore;
        int128 bobSpotBefore;
        int128 aliceSpotBefore;
        int128 collectedFeesBefore;
        bytes32 digest;
    }

    function setUp() public {
        _forkInk();
    }

    function test_lead3_zeroFillChargesTakerFee_realParams() public {
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);

        _fundQuote(alice, 10_000e6);
        _fundQuote(bob, 10_000e6);
        _deposit(alice, 10_000e6);
        _deposit(bob, 10_000e6);

        Vars memory v;
        {
            IOffchainExchange.MarketInfo memory mi = _oe().getMarketInfo(
                SPOT_ID
            );
            require(mi.quoteId == QUOTE_PRODUCT_ID, "unexpected quote id");
            require(mi.sizeIncrement > 0, "no size increment");
            require(mi.minSize > 0, "no min size");

            v.price = _ep().getPriceX18(SPOT_ID);
            // Half of the real size increment: the taker amount delta after
            // truncation is zero, so nothing is filled.
            v.amount = mi.sizeIncrement / 2;
            v.collectedFeesBefore = mi.collectedFees;

            IOffchainExchange.FeeRates memory rates = IFeeRatesView(
                OFFCHAIN_EXCHANGE
            ).getTierFeeRateX18(0, SPOT_ID);
            // applyFee with alreadyMatched = 0 and matchQuote = 0 meters minSize.
            int256 newMetered = (int256(mi.minSize) *
                (1e18 - int256(rates.takerRateX18))) / 1e18;
            v.expectedFee = mi.minSize - int128(newMetered);

            emit log_named_int("spot productId", int32(SPOT_ID));
            emit log_named_int("priceX18", v.price);
            emit log_named_int("sizeIncrement", mi.sizeIncrement);
            emit log_named_int("minSize", mi.minSize);
            emit log_named_int("order amount (0.5 * sizeIncrement)", v.amount);
            emit log_named_int("default takerRateX18", rates.takerRateX18);
            emit log_named_int("expected zero-fill fee", v.expectedFee);
        }

        v.bobQuoteBefore = _spot().getBalance(QUOTE_PRODUCT_ID, b).amount;
        v.aliceQuoteBefore = _spot().getBalance(QUOTE_PRODUCT_ID, a).amount;
        v.bobSpotBefore = _spot().getBalance(SPOT_ID, b).amount;
        v.aliceSpotBefore = _spot().getBalance(SPOT_ID, a).amount;

        {
            uint64 exp = _expiry();
            IEndpoint.SignedOrder memory taker = _signedOrderFor(
                SPOT_ID,
                b,
                v.price,
                v.amount,
                exp,
                0,
                1,
                bobPk
            );
            IEndpoint.SignedOrder memory maker = _signedOrderFor(
                SPOT_ID,
                a,
                v.price,
                -v.amount,
                exp,
                0,
                1,
                alicePk
            );
            v.digest = _oe().getDigest(SPOT_ID, taker.order);
            _submitAsSequencer(_txMatchOrders(SPOT_ID, taker, maker));
        }

        int128 bobQuoteAfter = _spot().getBalance(QUOTE_PRODUCT_ID, b).amount;
        int128 collectedFeesAfter = _oe().getMarketInfo(SPOT_ID).collectedFees;

        emit log_named_int(
            "filledAmounts[digest]",
            IFeeRatesView(OFFCHAIN_EXCHANGE).filledAmounts(v.digest)
        );
        emit log_named_int(
            "taker quote delta",
            bobQuoteAfter - v.bobQuoteBefore
        );
        emit log_named_int(
            "collectedFees delta",
            collectedFeesAfter - v.collectedFeesBefore
        );

        // Zero fill: nothing traded, no position moved.
        assertEq(
            IFeeRatesView(OFFCHAIN_EXCHANGE).filledAmounts(v.digest),
            0,
            "filledAmounts must stay 0"
        );
        assertEq(
            _spot().getBalance(SPOT_ID, b).amount,
            v.bobSpotBefore,
            "taker base"
        );
        assertEq(
            _spot().getBalance(SPOT_ID, a).amount,
            v.aliceSpotBefore,
            "maker base"
        );

        // The taker still paid the fee and the market booked it. Quote spot
        // balances are normalized, so allow 1 wei of rounding on the balance.
        assertApproxEqAbs(
            v.bobQuoteBefore - bobQuoteAfter,
            v.expectedFee,
            1,
            "taker quote must drop by the fee"
        );
        assertApproxEqAbs(
            _spot().getBalance(QUOTE_PRODUCT_ID, a).amount,
            v.aliceQuoteBefore,
            1,
            "maker quote must be unchanged (rounding only)"
        );
        assertEq(
            collectedFeesAfter,
            v.collectedFeesBefore + v.expectedFee,
            "collectedFees must grow by the fee"
        );
    }
}

interface IFeeRatesView {
    function getTierFeeRateX18(uint32 tier, uint32 productId)
        external
        view
        returns (IOffchainExchange.FeeRates memory);

    function filledAmounts(bytes32 digest) external view returns (int128);
}
```

## Observed output

Command: `forge test --match-path 'test/ForkPocLead3.t.sol' -vv`

```
Ran 1 test for test/ForkPocLead3.t.sol:ForkPocLead3Test
[PASS] test_lead3_zeroFillChargesTakerFee_realParams() (gas: 1810423)
Logs:
  fork: ETH_RPC_URL chain id is not Ink, falling back to public Ink RPC: 1
  fork: Ink block: 64217668
  spot productId: 1
  priceX18: 47180977500000000477536
  sizeIncrement: 50000000000000
  minSize: 100000000000000000000
  order amount (0.5 * sizeIncrement): 25000000000000
  default takerRateX18: 350000000000000
  expected zero-fill fee: 35000000000000000
  filledAmounts[digest]: 0
  taker quote delta: -35000000000000001
  collectedFees delta: 35000000000000000
Suite result: ok. 1 passed; 0 failed; 0 skipped
```

The test asserts: `filledAmounts[digest] == 0`, taker and maker base balances unchanged, taker quote drops by the fee (within 1 wei rounding), maker quote unchanged (within 1 wei rounding), `collectedFees` grows by exactly `3.5e16`.

The local harness test `test_lead3_zero_fill_charges_taker_min_fee` in `test/NadoLeads.t.sol` reproduces the same behavior on the repo source.

## Honest limits

- Impact is small. The fee per zero-fill order is at most `minSize * takerRate`, about $0.035 at current real settings. Only orders below one `sizeIncrement` are affected.
- The order must be matched by the sequencer, as every trade on Nado must. The bug is in the matching contract logic and needs no privileged key beyond the normal sequencer flow.
- The taker quote changes by `-35000000000000001` while the fee is `35000000000000000`; the 1 wei difference comes from quote balance normalization. The test allows 1 wei on quote changes.
- The bug exists in the in-scope repo source (`OffchainExchange.sol:538-539`). The deployed Ink Endpoint storage layout differs from the repo copy, so byte-for-byte equality with the audited commit was not proven. The behavior was reproduced on both repo source (local test) and the deployed Ink fork (this PoC).
- No market state was damaged in testing; all actions run on a local fork with test accounts.

## Recommended fix

Apply the flat minimum fee only when the taker fills volume:

```solidity
if (taker) {
    // flat minimum fee
    if (alreadyMatched == 0 && matchQuote != 0) {
        meteredQuote += market.minSize;
        if (matchQuote < 0) {
            meteredQuote = -meteredQuote;
        }
    }
    ...
```

Add a test that matches an amount below `sizeIncrement` and asserts that no fee is charged, `collectedFees` does not change, and `filledAmounts` stays `0`.
