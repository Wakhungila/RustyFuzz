// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./NadoTestBase.t.sol";

/// @notice First lead tests from docs/targets/nado/RUSTYFUZZ_AUDIT_PLAN.md §7.
/// Each test states the lead and records the observed behavior.
contract NadoLeadsTest is NadoTestBase {
    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    function _unsignedWithdraw(
        bytes32 sender,
        uint32 productId,
        uint128 amount,
        uint64 nonce
    ) internal pure returns (bytes memory) {
        // Slow mode decodes the bare WithdrawCollateral struct (no signature).
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.WithdrawCollateral),
                abi.encode(
                    IEndpoint.WithdrawCollateral(
                        sender,
                        productId,
                        amount,
                        nonce
                    )
                )
            );
    }

    function _fastWithdrawSigs(bytes memory txn, uint64 idx)
        internal
        view
        returns (bytes[] memory sigs)
    {
        sigs = new bytes[](1);
        bytes32 digest = verifier.txSignatureDigest(txn, idx);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_PK, digest);
        sigs[0] = abi.encodePacked(r, s, v);
    }

    // ------------------------------------------------------------------
    // Lead 1: lastLiquidationFees is global; check finalize accounting
    // across accounts.
    // ------------------------------------------------------------------
    // see test_lead1_* below

    // ------------------------------------------------------------------
    // Lead 2: socializeSubaccount divides by openInterest (div by zero)
    // ------------------------------------------------------------------
    function test_lead2_socialize_zero_open_interest_reverts_finalize()
        public
    {
        _deposit(alice, QUOTE_PRODUCT_ID, 1000e6);
        _deposit(bob, QUOTE_PRODUCT_ID, 3000e6);
        _deposit(liq, QUOTE_PRODUCT_ID, 100e6);

        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);
        bytes32 l = _sub(liq);
        uint64 exp = _expiry();

        // Open: Alice long 1 perp @ 2000 (taker), Bob short 1 perp @ 2000 (maker).
        {
            IEndpoint.SignedOrder memory taker = _signedOrderFor(
                PERP_ID,
                a,
                2000e18,
                1e18,
                exp,
                0,
                1,
                alicePk
            );
            IEndpoint.SignedOrder memory maker = _signedOrderFor(
                PERP_ID,
                b,
                2000e18,
                -1e18,
                exp,
                0,
                1,
                bobPk
            );
            _submitAsSequencer(
                _single(_txMatchOrders(PERP_ID, taker, maker))
            );
        }

        // Mark price drops to 1000.
        _submitAsSequencer(_single(_txUpdatePrice(PERP_ID, 1000e18)));

        // Close both at 1000: Alice sells (taker), Bob buys (maker).
        {
            IEndpoint.SignedOrder memory taker = _signedOrderFor(
                PERP_ID,
                a,
                1000e18,
                -1e18,
                exp,
                1,
                1,
                alicePk
            );
            IEndpoint.SignedOrder memory maker = _signedOrderFor(
                PERP_ID,
                b,
                1000e18,
                1e18,
                exp,
                1,
                1,
                bobPk
            );
            _submitAsSequencer(
                _single(_txMatchOrders(PERP_ID, taker, maker))
            );
        }

        IPerpEngine.Balance memory alicePerp = perp.getBalance(PERP_ID, a);
        assertEq(alicePerp.amount, 0);
        // vQuote is slightly below -1000e18 because of the two taker fees.
        assertLt(alicePerp.vQuoteBalance, -1000e18);
        (IPerpEngine.State memory st, ) = perp.getStateAndBalance(
            PERP_ID,
            a
        );
        assertEq(st.openInterest, 0);
        assertLt(ch.getHealth(a, IProductEngine.HealthType.MAINTENANCE), 0);

        // Finalize the underwater account: must revert inside
        // PerpEngine.socializeSubaccount (division by zero on openInterest).
        bytes memory fin = _txLiquidate(
            l,
            a,
            type(uint32).max,
            false,
            0,
            _nonce(liq),
            liqPk
        );
        _submitAsSequencerExpectRevert(_single(fin));
    }

    // ------------------------------------------------------------------
    // Lead 3: zero fill below sizeIncrement still charges the taker fee
    // ------------------------------------------------------------------
    function test_lead3_zero_fill_charges_taker_min_fee() public {
        _deposit(alice, QUOTE_PRODUCT_ID, 5000e6);
        _deposit(bob, QUOTE_PRODUCT_ID, 5000e6);

        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);
        uint64 exp = _expiry();

        // sizeIncrement for SPOT_ID is 1e18. Use 0.5e18 so the taker amount
        // delta truncates to zero.
        IEndpoint.SignedOrder memory taker = _signedOrderFor(
            SPOT_ID,
            b,
            2000e18,
            5e17,
            exp,
            0,
            1,
            bobPk
        );
        IEndpoint.SignedOrder memory maker = _signedOrderFor(
            SPOT_ID,
            a,
            2000e18,
            -5e17,
            exp,
            0,
            1,
            alicePk
        );
        bytes32 digest = oe.getDigest(SPOT_ID, taker.order);

        int128 bobQuoteBefore = spot.getBalance(QUOTE_PRODUCT_ID, b).amount;
        int128 aliceQuoteBefore = spot.getBalance(QUOTE_PRODUCT_ID, a).amount;
        int128 aliceSpotBefore = spot.getBalance(SPOT_ID, a).amount;

        _submitAsSequencer(_single(_txMatchOrders(SPOT_ID, taker, maker)));

        // Nothing filled, no position moved, but the taker paid the
        // minSize flat fee (2 bps of 10e18 = 0.002e18) and it was never
        // metered against filledAmounts.
        assertEq(oe.filledAmounts(digest), 0);
        assertEq(spot.getBalance(SPOT_ID, b).amount, 0);
        assertEq(spot.getBalance(SPOT_ID, a).amount, aliceSpotBefore);
        assertEq(
            spot.getBalance(QUOTE_PRODUCT_ID, b).amount,
            bobQuoteBefore - 2_000_000_000_000_000
        );
        assertEq(
            spot.getBalance(QUOTE_PRODUCT_ID, a).amount,
            aliceQuoteBefore - 2_000_000_000_000_000 * 0
        );
        // Market collected fees hold the taker fee even though fill == 0.
        IOffchainExchange.MarketInfo memory mi = oe.getMarketInfo(SPOT_ID);
        assertEq(mi.quoteId, QUOTE_PRODUCT_ID);
        assertEq(mi.collectedFees, 2_000_000_000_000_000);
    }

    // ------------------------------------------------------------------
    // Lead 4: fast withdrawal idx consumes a future nSubmissions slot,
    // so a later WithdrawCollateral at that idx gets stuck in the pool.
    // ------------------------------------------------------------------
    function test_lead4_fast_withdraw_idx_collides_with_next_withdrawal()
        public
    {
        _deposit(alice, QUOTE_PRODUCT_ID, 1000e6);
        _deposit(bob, QUOTE_PRODUCT_ID, 1000e6);
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);

        // Seed the withdraw pool with quote tokens.
        quoteToken.mint(address(pool), 1000e6);

        uint64 idx = endpoint.nSubmissions();
        // Alice prepares a signed withdrawal of 100 USDC at idx == nSubmissions.
        bytes memory tx1 = _txWithdraw(
            a,
            QUOTE_PRODUCT_ID,
            100e6,
            _nonce(alice),
            alicePk
        );
        bytes[] memory sigs = _fastWithdrawSigs(tx1, idx);

        uint256 aliceBefore = quoteToken.balanceOf(alice);
        vm.prank(alice);
        pool.submitFastWithdrawal(idx, tx1, sigs);
        // Fast withdrawal pays 100 - max(0.1%, 5 * $1) = 95 USDC.
        assertEq(quoteToken.balanceOf(alice), aliceBefore + 95e6);
        assertTrue(pool.markedIdxs(idx));

        // Bob's slow-mode withdrawal executes while nSubmissions == idx.
        _approveSlowMode(bob);
        uint256 bobBefore = quoteToken.balanceOf(bob);
        uint256 poolBefore = quoteToken.balanceOf(address(pool));
        _slowMode(
            bob,
            _unsignedWithdraw(b, QUOTE_PRODUCT_ID, 200e6, _nonce(bob))
        );

        // Bob's balance was debited, the clearinghouse sent tokens to the
        // pool, but the pool returned early on markedIdxs[idx].
        assertEq(spot.getBalance(QUOTE_PRODUCT_ID, b).amount, 800e18);
        // Bob only paid the $1 slow-mode fee (1e6 quote units), not the payout.
        assertEq(quoteToken.balanceOf(bob), bobBefore - 1e6);
        assertEq(quoteToken.balanceOf(address(pool)), poolBefore + 200e6);
        // Note: the fast-withdrawal signatures are produced by the Verifier
        // ECDSA signers, so causing the collision needs a signed idx.
    }

    // ------------------------------------------------------------------
    // Lead 6: venue operator nonce shares the per-address counter with
    // the operator's own subaccount
    // ------------------------------------------------------------------
    function test_lead6_venue_operator_nonce_sharing() public {
        _deposit(alice, QUOTE_PRODUCT_ID, 2000e6);
        _deposit(bob, QUOTE_PRODUCT_ID, 100e6);
        _deposit(venueOp, QUOTE_PRODUCT_ID, 100e6);
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);
        bytes32 op = _sub(venueOp);

        // Owner registers venue 1 with venueOp as operator.
        _slowMode(address(this), _txUpdateVenue(1, venueOp));
        assertEq(endpoint.getVenueOperator(1), venueOp);

        // Alice deposits 500 quote into venue 1.
        _submitAsSequencer(
            _single(_txVenueDeposit(a, 1, a, 500e18, _nonce(alice), alicePk, 0))
        );

        // venueOp (operator) sends 10 quote from the venue vault to Bob.
        assertEq(_nonce(venueOp), 0);
        _submitAsSequencer(
            _single(_txVenueTransfer(1, 0, b, 10e18, 0, venueOpPk, 0))
        );
        assertEq(spot.getBalance(QUOTE_PRODUCT_ID, b).amount, 110e18);
        assertEq(_nonce(venueOp), 1);

        // The same counter is now spent for venueOp's own subaccount:
        // nonce 0 is rejected, nonce 1 works.
        bytes memory stale = _txWithdraw(
            op,
            QUOTE_PRODUCT_ID,
            10e6,
            0,
            venueOpPk
        );
        _submitAsSequencerExpectRevert(_single(stale));

        bytes memory fresh = _txWithdraw(
            op,
            QUOTE_PRODUCT_ID,
            10e6,
            1,
            venueOpPk
        );
        _submitAsSequencer(_single(fresh));
        assertEq(_nonce(venueOp), 2);
        assertEq(spot.getBalance(QUOTE_PRODUCT_ID, op).amount, 89e18);
    }

    // ------------------------------------------------------------------
    // Lead 7: fee tier bounds (tier >= 128 wraps the mask bit)
    // ------------------------------------------------------------------
    function test_lead7_tier_128_wraps_mask_custom_rates_ignored() public {
        _deposit(alice, QUOTE_PRODUCT_ID, 5000e6);
        _deposit(bob, QUOTE_PRODUCT_ID, 5000e6);
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);

        // Tier 127: maker rebate -10 bps, taker 100 bps.
        _slowMode(
            address(this),
            _txUpdateTierFeeRates(127, SPOT_ID, -1e15, 1e16)
        );
        // Tier 128: taker 500 bps (would be 5%).
        _slowMode(
            address(this),
            _txUpdateTierFeeRates(128, SPOT_ID, 0, 5e16)
        );

        IOffchainExchange.FeeRates memory r127 = oe.getTierFeeRateX18(
            127,
            SPOT_ID
        );
        assertEq(r127.makerRateX18, -1e15);
        assertEq(r127.takerRateX18, 1e16);
        // tier 128: 1 << 128 == 0 for uint128, so the mask bit is never set
        // and the default rates (0 maker, 2 bps taker) are returned.
        IOffchainExchange.FeeRates memory r128 = oe.getTierFeeRateX18(
            128,
            SPOT_ID
        );
        assertEq(r128.makerRateX18, 0);
        assertEq(r128.takerRateX18, 2e14);

        _submitAsSequencer(_single(_txUpdateFeeTier(alice, 127)));
        _submitAsSequencer(_single(_txUpdateFeeTier(bob, 128)));

        uint64 exp = _expiry();
        IEndpoint.SignedOrder memory taker = _signedOrderFor(
            SPOT_ID,
            b,
            1000e18,
            1e18,
            exp,
            0,
            1,
            bobPk
        );
        IEndpoint.SignedOrder memory maker = _signedOrderFor(
            SPOT_ID,
            a,
            1000e18,
            -1e18,
            exp,
            0,
            1,
            alicePk
        );
        _submitAsSequencer(_single(_txMatchOrders(SPOT_ID, taker, maker)));

        // Bob (tier 128) pays the default 2 bps fee, not the 5% custom rate:
        // fee = 1000e18 - floor(1000e18 / 0.9998) = 200040008001600320.
        assertEq(
            spot.getBalance(QUOTE_PRODUCT_ID, b).amount,
            5000e18 - 1000e18 - 200040008001600320,
            "taker tier 128"
        );
        // Alice (tier 127) gets the -10 bps maker rebate: +1 quote.
        assertEq(
            spot.getBalance(QUOTE_PRODUCT_ID, a).amount,
            5000e18 + 1001e18,
            "maker tier 127"
        );
    }

    // ------------------------------------------------------------------
    // Lead 5: NLP oracle price has no positivity check
    // ------------------------------------------------------------------
    function test_lead5_nlp_zero_price_reverts_negative_price_mints_debt()
        public
    {
        _deposit(alice, QUOTE_PRODUCT_ID, 1000e6);
        bytes32 a = _sub(alice);

        // price = 0: division by zero.
        int128[] memory reb = new int128[](1);
        reb[0] = 100e18;
        bytes memory txZero = _txMintNlp(
            a,
            100e18,
            _nonce(alice),
            alicePk,
            0,
            reb
        );
        _submitAsSequencerExpectRevert(_single(txZero));

        // price = -1: mint succeeds and gives Alice a negative NLP balance
        // (and credits N_ACCOUNT with the opposite balance) while her
        // initial health is unchanged because price is negative.
        int128[] memory rebNeg = new int128[](1);
        rebNeg[0] = 100e18;
        bytes memory txNeg = _txMintNlp(
            a,
            100e18,
            _nonce(alice),
            alicePk,
            -1e18,
            rebNeg
        );
        _submitAsSequencer(_single(txNeg));
        assertEq(spot.getBalance(NLP_PRODUCT_ID, a).amount, -100e18);
        assertEq(spot.getBalance(NLP_PRODUCT_ID, N_ACCOUNT).amount, 100e18);
        // 100 quoteAmount + 1 healthcheck fee.
        assertEq(spot.getBalance(QUOTE_PRODUCT_ID, a).amount, 899e18);
        assertGe(
            ch.getHealth(a, IProductEngine.HealthType.INITIAL),
            0
        );
    }

    // ------------------------------------------------------------------
    // Lead 8: spot interest path (state update, fee accrual, rounding)
    // ------------------------------------------------------------------
    function test_lead8_spot_interest_accrual() public {
        _deposit(alice, QUOTE_PRODUCT_ID, 2000e6);
        _deposit(bob, SPOT_ID, 1e18);
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);

        // Bob borrows 1000 USDC against 1 WETH.
        bytes memory w = _txWithdraw(
            b,
            QUOTE_PRODUCT_ID,
            1000e6,
            _nonce(bob),
            bobPk
        );
        _submitAsSequencer(_single(w));
        assertLt(spot.getBalance(QUOTE_PRODUCT_ID, b).amount, 0, "bob borrows");

        (ISpotEngine.State memory stBefore, ) = spot.getStateAndBalance(
            QUOTE_PRODUCT_ID,
            a
        );
        int128 aliceBefore = spot.getBalance(QUOTE_PRODUCT_ID, a).amount;
        int128 bobBefore = spot.getBalance(QUOTE_PRODUCT_ID, b).amount;
        int128 feesBefore = spot
            .getBalance(QUOTE_PRODUCT_ID, FEES_ACCOUNT)
            .amount;
        assertEq(feesBefore, 0);

        // One day of interest.
        oracleTime = oracleTime + 86400;
        _submitAsSequencer(_single(_txSpotTick(oracleTime)));

        (ISpotEngine.State memory stAfter, ) = spot.getStateAndBalance(
            QUOTE_PRODUCT_ID,
            a
        );
        int128 aliceAfter = spot.getBalance(QUOTE_PRODUCT_ID, a).amount;
        int128 bobAfter = spot.getBalance(QUOTE_PRODUCT_ID, b).amount;
        int128 feesAfter = spot
            .getBalance(QUOTE_PRODUCT_ID, FEES_ACCOUNT)
            .amount;

        emit log_named_int("aliceBefore", aliceBefore);
        emit log_named_int("aliceAfter", aliceAfter);
        emit log_named_int("bobBefore", bobBefore);
        emit log_named_int("bobAfter", bobAfter);
        emit log_named_int("feesAfter", feesAfter);
        emit log_named_int(
            "depositMultBefore",
            stBefore.cumulativeDepositsMultiplierX18
        );
        emit log_named_int(
            "depositMultAfter",
            stAfter.cumulativeDepositsMultiplierX18
        );
        emit log_named_int(
            "borrowMultBefore",
            stBefore.cumulativeBorrowsMultiplierX18
        );
        emit log_named_int(
            "borrowMultAfter",
            stAfter.cumulativeBorrowsMultiplierX18
        );

        // Interest accrues: borrowers owe more, depositors earn the rest,
        // 20% goes to the fee account. Normalized totals do not change.
        assertLe(bobAfter, bobBefore);
        assertGe(aliceAfter, aliceBefore);
        assertGt(feesAfter, 0);
        // Fee share is credited as a deposit balance to FEES_ACCOUNT, so
        // totalDepositsNormalized grows with it; borrows are unchanged.
        assertGe(
            stAfter.totalDepositsNormalized,
            stBefore.totalDepositsNormalized
        );
        assertEq(
            stAfter.totalBorrowsNormalized,
            stBefore.totalBorrowsNormalized
        );
        assertGe(
            stAfter.cumulativeDepositsMultiplierX18,
            stBefore.cumulativeDepositsMultiplierX18
        );
        assertGe(
            stAfter.cumulativeBorrowsMultiplierX18,
            stBefore.cumulativeBorrowsMultiplierX18
        );
        // Utilization stays valid after the tick.
        spot.assertUtilization(QUOTE_PRODUCT_ID);
    }
}
