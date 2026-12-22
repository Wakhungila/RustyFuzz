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
