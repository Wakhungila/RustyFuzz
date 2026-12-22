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
