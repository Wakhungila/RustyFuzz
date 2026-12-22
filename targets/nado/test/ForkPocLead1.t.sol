// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./ForkPocBase.t.sol";
import "contracts/libraries/MathSD21x18.sol";

/// @notice Standalone fork PoC for lead 1 on Ink mainnet.
///
/// Lead 1: ClearinghouseLiq.lastLiquidationFees is a single global value
/// (last writer wins). Finalization of an account subtracts it from the
/// insurance fund before covering the deficit:
///     v.insurance = insurance - lastLiquidationFees;
///     v.canLiquidateMore = (quoteBalance.amount + v.insurance) > 0;
/// and adds it back at the end:
///     v.insurance += lastLiquidationFees;
///
/// If another account B is liquidated between account A's liquidation and
/// A's finalization, lastLiquidationFees is overwritten with B's fee. A's
/// finalization then excludes B's fee instead of A's own fee. The test runs
/// the same fork state twice with snapshot/revert:
///   run 1: liquidate A, finalize A
///   run 2: liquidate A, liquidate B, finalize A
/// and shows that run 2 restores B's fee to the insurance fund instead of
/// A's fee, and socializes a different amount of A's deficit onto open
/// interest.
///
/// Real Ink settings used: perp product 66 at block 64217668,
/// sizeIncrement 1e18, price 0.543025 (halved to 0.2715125).
contract ForkPocLead1Test is ForkPocBase {
    using MathSD21x18 for int128;

    uint32 internal constant PERP_ID = 66;
    int128 internal constant ALICE_SIZE = 20_000_000e18;
    int128 internal constant BOB_SIZE = 40_000_000e18;

    uint256 internal carolPk = uint256(keccak256("nado.fork.carol"));
    address internal carol;

    struct Vars {
        int128 p0;
        int128 p1;
        int128 feeAlice;
        int128 feeBob;
        int128 insuranceRun2;
        int128 cumLongRun2;
        uint256 snap;
    }

    function setUp() public {
        _forkInk();
        carol = vm.addr(carolPk);
    }

    function _cumLong() internal view returns (int128 cumLong) {
        (IPerpEngine.State memory st, ) = _perp().getStateAndBalance(
            PERP_ID,
            _sub(alice)
        );
        cumLong = st.cumulativeFundingLongX18;
    }

    function _openLosingPosition(
        bytes32 takerSub,
        bytes32 makerSub,
        int128 amount,
        uint64 makerNonce,
        uint256 takerPk,
        uint256 makerPk
    ) internal {
        uint64 exp = _expiry();
        _submitAsSequencer(
            _txMatchOrders(
                PERP_ID,
                _signedOrderFor(PERP_ID, takerSub, _v.p0, amount, exp, 0, 1, takerPk),
                _signedOrderFor(PERP_ID, makerSub, _v.p0, -amount, exp, makerNonce, 1, makerPk)
            )
        );
    }

    Vars internal _v;

    function test_lead1_globalLastLiquidationFeesChangesFinalization() public {
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);
        bytes32 c = _sub(carol);
        bytes32 l = _sub(liq);

        {
            RiskHelper.Risk memory risk = _perp().getRisk(PERP_ID);
            _v.p0 = risk.priceX18;
            _v.p1 = _v.p0 / 2;
            require(_v.p0 > 0, "no price");
            require(
                risk.longWeightInitialX18 == 8e17,
                "unexpected risk config"
            );
        }

        emit log_named_int("perp productId", int32(PERP_ID));
        emit log_named_int("priceX18 start", _v.p0);
        emit log_named_int("priceX18 after drop", _v.p1);
        emit log_named_int("insurance at fork block", _ch().getInsurance());

        // Alice 2.3M, Bob 4.5M (40M units at ~20% initial margin), Carol 10M
        // (short maker for both), liquidator 10M.
        _fundQuote(alice, 2_300_000e6);
        _fundQuote(bob, 4_500_000e6);
        _fundQuote(carol, 10_000_000e6);
        _fundQuote(liq, 10_000_000e6);
        _deposit(alice, 2_300_000e6);
        _deposit(bob, 4_500_000e6);
        _deposit(carol, 10_000_000e6);
        _deposit(liq, 10_000_000e6);

        // 1) Open two losing long positions for Alice and Bob against Carol.
        _openLosingPosition(a, c, ALICE_SIZE, 0, alicePk, carolPk);
        _openLosingPosition(b, c, BOB_SIZE, 1, bobPk, carolPk);

        {
            (IPerpEngine.State memory st, ) = _perp().getStateAndBalance(
                PERP_ID,
                a
            );
            emit log_named_int("openInterest after open", st.openInterest);
            assertEq(
                st.openInterest,
                2 * (ALICE_SIZE + BOB_SIZE),
                "openInterest after open"
            );
            assertGe(
                _ch().getHealth(a, IProductEngine.HealthType.INITIAL),
                0,
                "alice healthy after open"
            );
            assertGe(
                _ch().getHealth(b, IProductEngine.HealthType.INITIAL),
                0,
                "bob healthy after open"
            );
            assertGe(
                _ch().getHealth(c, IProductEngine.HealthType.INITIAL),
                0,
                "carol healthy after open"
            );
        }

        // 2) Price drops 50%: Alice and Bob are under maintenance.
        _submitAsSequencer(_txUpdatePrice(PERP_ID, _v.p1));
        assertLt(
            _ch().getHealth(a, IProductEngine.HealthType.MAINTENANCE),
            0,
            "alice under maintenance"
        );
        assertLt(
            _ch().getHealth(b, IProductEngine.HealthType.MAINTENANCE),
            0,
            "bob under maintenance"
        );

        // 3) Liquidate Alice's full long position. This sets
        // lastLiquidationFees = feeAlice and credits feeAlice to insurance.
        {
            int128 insuranceBefore = _ch().getInsurance();
            _submitAsSequencer(
                _txLiquidate(
                    l,
                    a,
                    PERP_ID,
                    false,
                    ALICE_SIZE,
                    _nonce(liq),
                    liqPk
                )
            );
            _v.feeAlice = _ch().getInsurance() - insuranceBefore;
        }
        emit log_named_int("feeAlice", _v.feeAlice);
        emit log_named_int("insurance after alice liq", _ch().getInsurance());
        assertGt(_v.feeAlice, 0, "alice liquidation fee must be positive");
        assertEq(
            _perp().getBalance(PERP_ID, a).amount,
            0,
            "alice perp position closed"
        );
        assertLt(
            _perp().getBalance(PERP_ID, a).vQuoteBalance,
            0,
            "alice has negative vQuote"
        );

        // Both runs start from this exact state.
        _v.snap = vm.snapshotState();

        // --- Run 1: finalize Alice right after her liquidation ----------
        _submitAsSequencer(
            _txLiquidate(l, a, type(uint32).max, false, 0, _nonce(liq), liqPk)
        );
        // Keep run 1 results as locals: vm.revertToState also restores the
        // test contract storage, so struct fields written after the snapshot
        // would be reset.
        int128 insuranceRun1 = _ch().getInsurance();
        int128 cumLongRun1 = _cumLong();
        emit log_named_int("run1 insurance after finalize A", insuranceRun1);
        emit log_named_int("run1 cumulativeFundingLong", cumLongRun1);

        assertEq(
            _perp().getBalance(PERP_ID, a).vQuoteBalance,
            0,
            "run1: alice vQuote cleared"
        );
        // All usable insurance was consumed by Alice's deficit, so only
        // Alice's excluded fee is restored to the fund.
        assertEq(
            insuranceRun1,
            _v.feeAlice,
            "run1 insurance after finalize equals alice fee"
        );

        // --- Run 2: liquidate Bob, then finalize Alice ------------------
        require(vm.revertToState(_v.snap), "revert to snapshot failed");

        // 4) Liquidate Bob's full long position. This overwrites the global
        // lastLiquidationFees with feeBob (feeBob = 2 * feeAlice here).
        {
            int128 insuranceBefore = _ch().getInsurance();
            _submitAsSequencer(
                _txLiquidate(
                    l,
                    b,
                    PERP_ID,
                    false,
                    BOB_SIZE,
                    _nonce(liq),
                    liqPk
                )
            );
            _v.feeBob = _ch().getInsurance() - insuranceBefore;
        }
        emit log_named_int("feeBob", _v.feeBob);
        assertGt(_v.feeBob, _v.feeAlice, "bob fee is larger than alice fee");

        _submitAsSequencer(
            _txLiquidate(l, a, type(uint32).max, false, 0, _nonce(liq), liqPk)
        );
        _v.insuranceRun2 = _ch().getInsurance();
        _v.cumLongRun2 = _cumLong();
        emit log_named_int("run2 insurance after finalize A", _v.insuranceRun2);
        emit log_named_int("run2 cumulativeFundingLong", _v.cumLongRun2);

        assertEq(
            _perp().getBalance(PERP_ID, a).vQuoteBalance,
            0,
            "run2: alice vQuote cleared"
        );

        // Run 2 restores Bob's fee (the last writer) to the insurance fund
        // instead of Alice's fee. This is wrong: Bob's liquidation is
        // unrelated to Alice's finalization.
        assertEq(
            _v.insuranceRun2,
            _v.feeBob,
            "run2 insurance after finalize equals bob fee, not alice fee"
        );

        // The extra insurance kept in run 2 is taken from the socialization
        // of Alice's deficit onto open interest. The cumulative long funding
        // differs by feeAlice / openInterest.
        {
            (IPerpEngine.State memory st, ) = _perp().getStateAndBalance(
                PERP_ID,
                a
            );
            int128 socializedDiff = cumLongRun1 - _v.cumLongRun2;
            int128 expectedDiff = _v.feeAlice.div(st.openInterest);
            emit log_named_int("socialized funding diff", socializedDiff);
            emit log_named_int("expected feeAlice / openInterest", expectedDiff);
            assertGt(socializedDiff, 0, "run1 socializes more than run2");
            assertApproxEqAbs(
                socializedDiff,
                expectedDiff,
                2,
                "socialization shifted by alice fee"
            );
        }
    }
}
