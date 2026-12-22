# Nado — Perp finalization reverts with `DBZ` when market open interest is zero, leaving bad debt unsocialized

| Field | Value |
|---|---|
| Program | Nado (HackenProof) |
| Asset | `https://github.com/nadohq/nado-contracts` (Smart Contract) |
| Category | Business Logic (attacks on logic / accounting) |
| Suggested severity | Medium |
| Component | `PerpEngine.sol` (`socializeSubaccount`), reached from `ClearinghouseLiq.sol` (`_finalizeSubaccount`) |
| Network | Ink mainnet, chain id 57073, fork block 64217668 |

## Summary

`ClearinghouseLiq._finalizeSubaccount` passes the remaining insurance to `PerpEngine.socializeSubaccount`. If the liquidatee still has a negative `vQuoteBalance` after the insurance cover, and the product `openInterest` is `0`, the engine computes:So

```solidity
int128 fundingPerShare = -balance.vQuoteBalance.div(state.openInterest);
```

`MathSD21x18.div` requires a non-zero divisor, so the whole transaction reverts with `DBZ` (`ERR_DIV_BY_ZERO`). The perp ledger never records the loss: the subaccount keeps `amount == 0` and a negative `vQuoteBalance`, `cumulativeFundingLongX18` / `cumulativeFundingShortX18` stay unchanged, and no socialization entry is written.

## Description

In a perp product, each account holds an `amount` and a `vQuoteBalance`. Perp PnL is tracked as `vQuote` balances: when a trader closes a losing position, its `vQuoteBalance` becomes negative and equals the gain on the winning side. The losing balance is cleared by three sources, in order:

1. The account's own quote (done during liquidation settlement).
2. The insurance fund, through `ClearinghouseLiq._finalizeSubaccount` → `PerpEngine.socializeSubaccount`.
3. Socialization over the remaining open interest, via `cumulativeFundingLongX18` / `cumulativeFundingShortX18`.

`PerpEngine.socializeSubaccount` handles cases 2 and 3 in one function. It computes `insuranceCover = min(insurance, -vQuoteBalance)`. If `vQuoteBalance` is still negative after that cover, it assumes there is open interest to spread the remainder onto, and divides by `state.openInterest`.

When the liquidatee was the last trader in the market, closing the position drives `openInterest` back to `0` (on Nado, `openInterest` is the sum of absolute long and short size). If the remaining negative `vQuoteBalance` is larger than the usable insurance (`insurance - lastLiquidationFees`), the division runs with `y == 0` and reverts with `DBZ`.

The PoC below shows the full sequence on a real, listed Ink market with real product settings: a position is opened, the mark price falls, both sides close so `openInterest` returns to `0`, and the liquidator finalizes the underwater account.

## Root cause

`PerpEngine.socializeSubaccount` (`contracts/PerpEngine.sol:142-183`) does not handle `state.openInterest == 0`:

```solidity
if (balance.vQuoteBalance < 0) {
    // socialize across all other participants
    int128 fundingPerShare = -balance.vQuoteBalance.div(
        state.openInterest
    );
    state.cumulativeFundingLongX18 += fundingPerShare;
    state.cumulativeFundingShortX18 -= fundingPerShare;
    balance.vQuoteBalance = 0;
}
```

`MathSD21x18.div` (`contracts/libraries/MathSD21x18.sol:62-69`) requires `y != 0`:

```solidity
function div(int128 x, int128 y) internal pure returns (int128) {
    unchecked {
        require(y != 0, ERR_DIV_BY_ZERO);
        ...
```

The call path is `ClearinghouseLiq._finalizeSubaccount` → `perpEngine.socializeSubaccount(subaccount, insurance - lastLiquidationFees)` (`contracts/ClearinghouseLiq.sol:374, 391`). Any product that reaches finalization with `openInterest == 0` after the insurance cover hits the division by zero.

## Impact (logic / accounting)

This is a logic and accounting failure in the insolvency/socialization path:

- A finalized account with `amount == 0` keeps a permanent negative `vQuoteBalance`. The loss is never applied to `cumulativeFundingLongX18` / `cumulativeFundingShortX18`.
- The insurance fund is not consumed for this account, and the product's loss distribution never runs.
- The perp ledger ends in an inconsistent state: a closed position with an unbooked negative `vQuoteBalance`, plus an unbooked profit claim on the winning side. No settlement path clears this residual.

It is not a direct theft of funds. It is incorrect behavior of the liquidation accounting compared with the business description (insurance cover, then socialization of the remainder).

## Steps to reproduce (real Ink settings)

**Environment**

- Chain id 57073, fork block 64217668. RPC: public Ink RPC `https://rpc-gel.inkonchain.com` (or `INK_RPC_URL`).
- Foundry `forge` 1.10.1, `solc` 0.8.13.
- Run:

```sh
export PATH="$HOME/.foundry/bin:$PATH"
cd targets/nado
forge test --match-path 'test/ForkPocLead2.t.sol' -vvvv
```

**Real deployed contracts used**

| Contract | Address |
|---|---|
| Endpoint | `0x05ec92D78ED421f3D3Ada77FFdE167106565974E` |
| Clearinghouse | `0xD218103918C19D0A10cf35300E4CfAfbD444c5fE` |
| PerpEngine | `0xF8599D58d1137fC56EcDd9C16ee139C8BDf96da1` |
| SpotEngine | `0xFcD94770B95fd9Cc67143132BB172EB17A0907fE` |
| OffchainExchange | `0x8373C3Aa04153aBc0cfD28901c3c971a946994ab` |
| Verifier | `0x9aCdC66459A323Fbb6eB77C5AA96a30234feCf17` |
| Sequencer | `0xA875966f05d2b4149CD889aAB7D93Fe8252C633A` |
| Quote token (USD₮0, 6 decimals) | `0x0200C29006150606B650577BBE7B6248F58470c1` |

**Real product settings (perp product 66)**

- Listed perp market, `openInterest == 0` at fork block 64217668.
- `sizeIncrement`: `1e18` x18, `minSize`: `1e20` x18.
- `priceX18`: `543024999999999998` (0.543025), `longWeightInitialX18`: `8e17` (0.8), `shortWeightInitialX18`: `1.2e18` (1.2).

**Accounts**

Three generated test keys (Alice, Bob, liquidator), subaccount ids `bytes32(abi.encodePacked(user, bytes12(uint96(1))))`. Quote is set on the fork with forge-std `deal` (test funds only) and then deposited through the real path: `depositCollateralWithReferral` → wait `SLOW_MODE_TX_DELAY` → `executeSlowModeTransaction`. Orders, `LiquidateSubaccount` are signed with real EIP-712 signatures (domain chain id 57073, verifying contract = Endpoint). Sequencer transactions are sent from the real sequencer address. Only the batch Schnorr signature check on the Verifier proxy (`requireValidSignature(bytes32,bytes32,bytes32,uint8)`) is stubbed with `vm.mockCall`, because the PoC does not hold the sequencer Schnorr key.

**Sequence**

1. Alice (taker) opens long `20_000_000e18` against Bob (maker, short) at `priceX18 = 543024999999999998`, matched by a sequencer `MatchOrders` with real signed orders. `openInterest` becomes `40_000_000e18`. Alice's initial health is positive.
2. A sequencer `UpdatePrice` sets price to `271512499999999999` (-50%).
3. Alice (taker) sells `20_000_000e18` and Bob (maker) buys `20_000_000e18` at the new price. `openInterest` returns to `0`, Alice `amount == 0`, `vQuoteBalance == -5435953093377056949918473`, maintenance health `-3135953093377056949918474`, quote balance `2299999999999999999999999`.
4. Liquidator submits `LiquidateSubaccount` with `productId = type(uint32).max`, `isEncodedSpread = false`, `amount = 0` (finalize).

**Expected / observed result:** the finalize transaction reverts with `Error("DBZ")`.

## Proof of concept

Files: `targets/nado/test/ForkPocBase.t.sol`, `targets/nado/test/ForkPocLead2.t.sol`.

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

### `test/ForkPocLead2.t.sol`

```solidity
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./ForkPocBase.t.sol";

/// @notice Standalone fork PoC for lead 2 on Ink mainnet.
///
/// Lead 2: when a subaccount is finalized after its perp position is closed at
/// a loss, PerpEngine.socializeSubaccount divides the remaining negative
/// vQuote balance by the product openInterest. If openInterest is 0 (the
/// liquidatee was the last trader in that market), the division reverts with
/// "DBZ" and the account can never be finalized.
///
/// Real Ink settings used: perp product 66, a listed perp market with
/// openInterest == 0 at the fork block, sizeIncrement 1e18, minSize 1e20 x18,
/// price ~0.5455 x18, longWeightInitial 0.8 / shortWeightInitial 1.2.
/// The negative vQuote must be larger than the remaining insurance fund
/// minus lastLiquidationFees, so the position size is ~$10.9M notional.
contract ForkPocLead2Test is ForkPocBase {
    uint32 internal constant PERP_ID = 66;

    struct Vars {
        int128 p0;
        int128 p1;
        int128 amount;
    }

    function setUp() public {
        _forkInk();
    }

    function test_lead2_finalizeWithZeroOpenInterestReverts_realParams()
        public
    {
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);
        bytes32 l = _sub(liq);

        Vars memory v;
        {
            (IPerpEngine.State memory st0, ) = _perp().getStateAndBalance(
                PERP_ID,
                a
            );
            require(st0.openInterest == 0, "perp market not empty at fork block");
            emit log_named_int("perp productId", int32(PERP_ID));
            emit log_named_int("openInterest before", st0.openInterest);

            RiskHelper.Risk memory risk = _perp().getRisk(PERP_ID);
            v.p0 = risk.priceX18;
            require(v.p0 > 0, "no price");
            require(
                risk.longWeightInitialX18 == 8e17,
                "unexpected risk config"
            );
            v.p1 = v.p0 / 2;

            IOffchainExchange.MarketInfo memory mi = _oe().getMarketInfo(
                PERP_ID
            );
            require(mi.sizeIncrement > 0, "no size increment");
            // 20,000,000 units at ~$0.5455 = ~$10.9M notional. The loss after
            // a 50% price drop must exceed alice's quote plus usable insurance.
            v.amount = 20_000_000e18;
            require(v.amount % mi.sizeIncrement == 0, "amount % increment");

            emit log_named_int("priceX18 at open", v.p0);
            emit log_named_int("sizeIncrement", mi.sizeIncrement);
            emit log_named_int("minSize", mi.minSize);
            emit log_named_int("amount", v.amount);
            emit log_named_int("insurance before", _ch().getInsurance());
        }

        // Alice posts 2.3M (initial margin = 20% of notional), Bob posts 2.3M,
        // liquidator posts 10.
        _fundQuote(alice, 2_300_000e6);
        _fundQuote(bob, 2_300_000e6);
        _fundQuote(liq, 10e6);
        _deposit(alice, 2_300_000e6);
        _deposit(bob, 2_300_000e6);
        _deposit(liq, 10e6);

        // 1) Open: Alice long amount (taker), Bob short amount (maker) at p0.
        {
            uint64 exp = _expiry();
            IEndpoint.SignedOrder memory taker = _signedOrderFor(
                PERP_ID,
                a,
                v.p0,
                v.amount,
                exp,
                0,
                1,
                alicePk
            );
            IEndpoint.SignedOrder memory maker = _signedOrderFor(
                PERP_ID,
                b,
                v.p0,
                -v.amount,
                exp,
                0,
                1,
                bobPk
            );
            _submitAsSequencer(_txMatchOrders(PERP_ID, taker, maker));
        }

        {
            (
                IPerpEngine.State memory st1,
                IPerpEngine.Balance memory bal1
            ) = _perp().getStateAndBalance(PERP_ID, a);
            int128 healthInitA = _ch().getHealth(
                a,
                IProductEngine.HealthType.INITIAL
            );
            emit log_named_int("openInterest after open", st1.openInterest);
            emit log_named_int(
                "alice quote",
                _spot().getBalance(QUOTE_PRODUCT_ID, a).amount
            );
            emit log_named_int("alice perp vQuote after open", bal1.vQuoteBalance);
            emit log_named_int("alice initial health after open", healthInitA);
            // openInterest is the sum of absolute long and short size.
            assertEq(st1.openInterest, 2 * v.amount, "openInterest after open");
            assertGe(healthInitA, 0, "alice must be healthy after open");
        }

        // 2) Mark price falls 50%.
        _submitAsSequencer(_txUpdatePrice(PERP_ID, v.p1));
        emit log_named_int("priceX18 after drop", v.p1);

        // 3) Close both at p1: Alice sells (taker), Bob buys (maker).
        {
            uint64 exp = _expiry();
            IEndpoint.SignedOrder memory taker = _signedOrderFor(
                PERP_ID,
                a,
                v.p1,
                -v.amount,
                exp,
                1,
                1,
                alicePk
            );
            IEndpoint.SignedOrder memory maker = _signedOrderFor(
                PERP_ID,
                b,
                v.p1,
                v.amount,
                exp,
                1,
                1,
                bobPk
            );
            _submitAsSequencer(_txMatchOrders(PERP_ID, taker, maker));
        }

        {
            (
                IPerpEngine.State memory st2,
                IPerpEngine.Balance memory bal2
            ) = _perp().getStateAndBalance(PERP_ID, a);
            int128 healthMaintA = _ch().getHealth(
                a,
                IProductEngine.HealthType.MAINTENANCE
            );
            emit log_named_int("openInterest after close", st2.openInterest);
            emit log_named_int("alice perp amount after close", bal2.amount);
            emit log_named_int(
                "alice perp vQuote after close",
                bal2.vQuoteBalance
            );
            emit log_named_int(
                "alice maintenance health after close",
                healthMaintA
            );
            emit log_named_int(
                "alice quote after close",
                _spot().getBalance(QUOTE_PRODUCT_ID, a).amount
            );
            emit log_named_int("insurance before finalize", _ch().getInsurance());

            assertEq(st2.openInterest, 0, "openInterest must be 0 after close");
            assertEq(bal2.amount, 0, "alice perp amount must be 0");
            assertLt(bal2.vQuoteBalance, 0, "alice must owe vQuote");
            assertLt(healthMaintA, 0, "alice must be under maintenance");
        }

        // 4) Liquidator finalizes Alice (productId == type(uint32).max).
        // The negative vQuote exceeds the usable insurance, so
        // socializeSubaccount tries to divide by openInterest == 0 -> DBZ.
        bytes memory fin = _txLiquidate(
            l,
            a,
            type(uint32).max,
            false,
            0,
            _nonce(liq),
            liqPk
        );
        _submitAsSequencerExpectRevert(
            fin,
            abi.encodeWithSignature("Error(string)", "DBZ")
        );
    }
}
```

## Observed output

Command: `forge test --match-path 'test/ForkPocLead2.t.sol' -vvvv`

```
Ran 1 test for test/ForkPocLead2.t.sol:ForkPocLead2Test
[PASS] test_lead2_finalizeWithZeroOpenInterestReverts_realParams() (gas: 6943913)
Logs:
  fork: ETH_RPC_URL chain id is not Ink, falling back to public Ink RPC: 1
  fork: Ink block: 64217668
  perp productId: 66
  openInterest before: 0
  priceX18 at open: 543024999999999998
  sizeIncrement: 1000000000000000000
  minSize: 100000000000000000000
  amount: 20000000000000000000000000
  insurance before: 1408078608969617141646840
  openInterest after open: 40000000000000000000000000
  alice quote: 0
  alice perp vQuote after open: -10864302505877056929925473
  alice initial health after open: 124097494122943038074526
  priceX18 after drop: 271512499999999999
  openInterest after close: 0
  alice perp amount after close: 0
  alice perp vQuote after close: -5435953093377056949918473
  alice maintenance health after close: -3135953093377056949918474
  alice quote after close: 2299999999999999999999999
  insurance before finalize: 1408078608969617141646840
Suite result: ok. 1 passed; 0 failed; 0 skipped
```

Trace excerpt for step 4 (`-vvvv`):

```
0xF8599D58d1137fC56EcDd9C16ee139C8BDf96da1::socializeSubaccount(
    0x74b3e488...,
    1407975160563367141656426
)
  -> 0x16565A4EA356d60598C51F12BFd52918E1eC19C2::socializeSubaccount(...)
    <- [Revert] DBZ
```

The second argument is `insurance - lastLiquidationFees`:
`1408078608969617141646840 - 103448406250000414 = 1407975160563367141656426`.
It is smaller than Alice's remaining negative `vQuoteBalance` after the quote settlement, so the code reaches `div(state.openInterest)` with `openInterest == 0` and reverts with `DBZ`.

The local harness shows the same revert on the repo source: test `test_lead2_socialize_zero_open_interest_reverts_finalize` in `test/NadoLeads.t.sol`.

## Honest limits

- Reachable only on a perp market whose `openInterest` is `0` when the last position closes. On Ink at block 64217668 the empty markets are 44, 60, 62, 66, 70, 84. Markets with other open positions enter the normal socialization path instead of reverting.
- The residual debt must exceed the liquidatee's quote balance plus usable insurance (`insurance - lastLiquidationFees`). At the fork block, total insurance is about $1.408M and usable insurance about $1.407975M. The PoC therefore uses a notional of about $10.9M and a -50% price update. Those inputs are PoC choices, not live market facts.
- The sequence uses normal sequencer transactions (order matching, price update, liquidation), as all Nado trades do. Only the batch Schnorr check is mocked. User and order signatures are real.
- The bug is in the in-scope repo source (`PerpEngine.sol`, `ClearinghouseLiq.sol`). The deployed Ink Endpoint storage layout differs from the repo copy, so byte-for-byte equality with the audited commit was not proven. The behavior was reproduced on both repo source (local test) and the deployed Ink fork (this PoC).
- No direct theft. The impact is the accounting failure described above.

## Recommended fix

Handle `state.openInterest == 0` explicitly in `PerpEngine.socializeSubaccount` instead of dividing:

```solidity
if (balance.vQuoteBalance < 0) {
    // socialize across all other participants
    int128 fundingPerShare;
    if (state.openInterest == 0) {
        // No open interest to spread the remaining loss onto. Book it
        // explicitly (e.g. a protocol bad-debt accumulator charged to
        // insurance or protocol equity) so the ledger stays consistent
        // instead of reverting.
        state.badDebtX18 += -balance.vQuoteBalance;
    } else {
        fundingPerShare = -balance.vQuoteBalance.div(state.openInterest);
        state.cumulativeFundingLongX18 += fundingPerShare;
        state.cumulativeFundingShortX18 -= fundingPerShare;
    }
    balance.vQuoteBalance = 0;
}
```

The exact booking for the zero-open-interest deficit is a protocol accounting decision (bad-debt accumulator, equity account, or extra insurance charge). Add a test where the last position in a product closes at a loss larger than quote plus insurance and finalization succeeds with consistent cumulative funding and ledger sums.
