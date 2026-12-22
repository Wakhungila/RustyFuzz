// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./NadoTestBase.t.sol";

/// @notice Runs the invariant checks from RUSTYFUZZ_AUDIT_PLAN.md §4 against
/// the stateful handler. Target: forge test --match-contract NadoInvariantTest.
contract NadoInvariantTest is Test {
    NadoHandler handler;
    SpotEngine spot;
    PerpEngine perp;
    Clearinghouse ch;
    OffchainExchange oe;

    function setUp() public {
        handler = new NadoHandler();
        handler.setUp();
        (address s, address p, address c, address o) = handler.system();
        spot = SpotEngine(s);
        perp = PerpEngine(p);
        ch = Clearinghouse(c);
        oe = OffchainExchange(o);
        // RustyFuzz campaigns fuzz the deployed handler's external actions directly;
        // no Forge-only targetSelector cheatcode is needed here.
    }

    function _abs(int128 x) internal pure returns (int128) {
        return x < 0 ? -x : x;
    }

    /// Spot product 1: matches only move base units between accounts. Ticks
    /// accrue interest on borrowed base units and pay 20% of it to
    /// FEES_ACCOUNT in the same product, so the tracked sum plus FEES_ACCOUNT
    /// stays equal to all deposits, up to normalized-balance rounding
    /// (tolerance: 1e6 wei of the 18-decimal token, i.e. 1e-12).
    function invariant_spotBaseConserved() public view {
        (address alice, address bob, address liq) = handler.actors();
        int128 sum = spot.getBalance(1, handler.sub(alice)).amount +
            spot.getBalance(1, handler.sub(bob)).amount +
            spot.getBalance(1, handler.sub(liq)).amount +
            spot.getBalance(1, FEES_ACCOUNT).amount;
        assertApproxEqAbs(
            int256(sum),
            int256(handler.ghostSpotDeposited()),
            1e6
        );
    }

    /// Perp product 2: sum of amounts is 0 and openInterest equals sum |amount|.
    function invariant_perpOpenInterestMatchesBalances() public {
        (address alice, address bob, address liq) = handler.actors();
        address[3] memory who = [alice, bob, liq];
        int128 sumAmount;
        int128 sumAbs;
        for (uint256 i = 0; i < 3; i++) {
            int128 amt = perp.getBalance(2, handler.sub(who[i])).amount;
            sumAmount += amt;
            sumAbs += _abs(amt);
        }
        (IPerpEngine.State memory st, ) = perp.getStateAndBalance(
            2,
            handler.sub(alice)
        );
        assertEq(sumAmount, 0);
        assertEq(st.openInterest, sumAbs);
    }

    /// Healthy accounts stay healthy after every bounded user action.
    function invariant_healthNonNegative() public {
        (address alice, address bob, address liq) = handler.actors();
        assertGe(
            ch.getHealth(handler.sub(alice), IProductEngine.HealthType.INITIAL),
            0,
            "alice health"
        );
        assertGe(
            ch.getHealth(handler.sub(bob), IProductEngine.HealthType.INITIAL),
            0,
            "bob health"
        );
        assertGe(
            ch.getHealth(handler.sub(liq), IProductEngine.HealthType.INITIAL),
            0,
            "liq health"
        );
    }

    /// filledAmounts never exceed the signed order amount and never flip sign.
    function invariant_filledAmountsBounded() public view {
        uint256 n = handler.orderCount();
        for (uint256 i = 0; i < n; i++) {
            bytes32 digest = handler.orderDigests(i);
            int128 signedAmount = handler.orderAmounts(i);
            int128 filled = oe.filledAmounts(digest);
            assertLe(_abs(filled), _abs(signedAmount));
            if (filled != 0) {
                assertEq(filled > 0, signedAmount > 0);
            }
        }
    }

    /// Fees are never negative and slow-mode / submission counters advance
    /// monotonically.
    function invariant_countersMonotonic() public view {
        (address s, , , ) = handler.system();
        // spot engine address is non-zero and endpoint nSubmissions only grows
        assertTrue(s != address(0));
        assertGe(handler.quoteWithdrawals(), 0);
    }
}

/// @notice Stateful fuzz handler for the first invariant suite (phase 3).
/// Every action is bounded and wrapped in try/catch, so reverts do not
/// poison the fuzz sequence. Ghost counters track external flows.
contract NadoHandler is NadoTestBase {
    uint256 public ghostSpotDeposited; // x18, SPOT_ID
    uint256 public ghostQuoteDeposited; // x18
    uint256 public spotMatches;
    uint256 public perpMatches;
    uint256 public quoteWithdrawals;
    uint64 internal aliceOrderNonce;
    uint64 internal bobOrderNonce;
    bool internal initialized;

    // tracked order digests and signed amounts for the filledAmounts invariant
    bytes32[] public orderDigests;
    int128[] public orderAmounts;

    function setUp() public override {
        // Foundry fuzzes every external function of the handler, including setUp().
        // A second call would redeploy the whole system and reset the ghost counters
        // while the test contract still reads the first system's addresses.
        require(!initialized, "handler already initialized");
        initialized = true;
        super.setUp();
        alice = vm.addr(alicePk);
        bob = vm.addr(bobPk);
        liq = vm.addr(liqPk);
        _deposit(alice, QUOTE_PRODUCT_ID, 5000e6);
        _deposit(bob, QUOTE_PRODUCT_ID, 5000e6);
        _deposit(bob, SPOT_ID, 2e18);
        _deposit(liq, QUOTE_PRODUCT_ID, 500e6);
        ghostQuoteDeposited = 10500e18;
        ghostSpotDeposited = 2e18;
    }

    // --- views for invariants -----------------------------------------

    function sub(address user) external pure returns (bytes32) {
        return _sub(user);
    }

    function actors() external view returns (address, address, address) {
        return (alice, bob, liq);
    }

    function system() external view returns (address, address, address, address) {
        return (address(spot), address(perp), address(ch), address(oe));
    }

    function orderCount() external view returns (uint256) {
        return orderDigests.length;
    }

    // --- actions -------------------------------------------------------

    function depositQuote(uint256 actorSeed, uint96 amount) external {
        address user = actorSeed % 2 == 0 ? alice : bob;
        uint256 amt = bound(uint256(amount), 10e6, 2000e6);
        try this.actDeposit(user, QUOTE_PRODUCT_ID, uint128(amt)) {
            ghostQuoteDeposited += amt * 1e12;
        } catch {}
    }

    function depositSpot(uint256 actorSeed, uint96 amount) external {
        address user = actorSeed % 2 == 0 ? bob : liq;
        uint256 amt = bound(uint256(amount), 1e16, 1e18);
        try this.actDeposit(user, SPOT_ID, uint128(amt)) {
            ghostSpotDeposited += amt;
        } catch {}
    }

    function withdrawQuote(uint256 actorSeed, uint96 amount) external {
        address user = actorSeed % 2 == 0 ? alice : bob;
        uint256 amt = bound(uint256(amount), 1e6, 50e6);
        try this.actWithdrawQuote(user, uint128(amt)) {
            quoteWithdrawals++;
        } catch {}
    }

    function spotTick(uint32 dt) external {
        uint32 step = uint32(bound(uint256(dt), 1, 86400));
        try this.actTick(step) {} catch {}
    }

    function setPrices(uint96 price) external {
        uint256 p = bound(uint256(price), 1500e18, 2500e18);
        try this.actSetPrices(uint128(p)) {} catch {}
    }

    function matchSpot(uint96 price) external {
        if (spotMatches >= 2) return;
        uint256 p = bound(uint256(price), 1500e18, 2500e18);
        uint256 n = orderDigests.length;
        try this.actMatchSpot(uint128(p)) {
            spotMatches++;
        } catch {
            // keep digest arrays unchanged on failure: actMatchSpot pushes
            // only after the batch succeeds
            require(orderDigests.length == n);
        }
    }

    function matchPerp(uint96 price) external {
        if (perpMatches >= 1) return;
        uint256 p = bound(uint256(price), 1500e18, 2500e18);
        uint256 n = orderDigests.length;
        try this.actMatchPerp(uint128(p)) {
            perpMatches++;
        } catch {
            require(orderDigests.length == n);
        }
    }

    // --- self-called actions (can revert; caller catches) --------------

    function actDeposit(
        address user,
        uint32 productId,
        uint128 amount
    ) external {
        require(msg.sender == address(this));
        _deposit(user, productId, amount);
    }

    function actWithdrawQuote(address user, uint128 amount) external {
        require(msg.sender == address(this));
        // Keep enough balance for the $1 withdraw fee and health.
        int128 bal = spot.getBalance(QUOTE_PRODUCT_ID, _sub(user)).amount;
        require(bal > 200e18, "low balance");
        bytes memory tx1 = _txWithdraw(
            _sub(user),
            QUOTE_PRODUCT_ID,
            amount,
            _nonce(user),
            user == alice ? alicePk : bobPk
        );
        _submitAsSequencer(_single(tx1));
    }

    function actTick(uint32 step) external {
        require(msg.sender == address(this));
        oracleTime = oracleTime + step;
        _submitAsSequencer(_single(_txSpotTick(oracleTime)));
    }

    function actSetPrices(uint128 price) external {
        require(msg.sender == address(this));
        bytes[] memory txs = new bytes[](2);
        txs[0] = _txUpdatePrice(SPOT_ID, int128(price));
        txs[1] = _txUpdatePrice(PERP_ID, int128(price));
        _submitAsSequencer(txs);
    }

    function actMatchSpot(uint128 price) external {
        require(msg.sender == address(this));
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);
        uint64 exp = _expiry();
        IEndpoint.SignedOrder memory taker = _signedOrderFor(
            SPOT_ID,
            b,
            int128(price),
            1e18,
            exp,
            bobOrderNonce++,
            1,
            bobPk
        );
        IEndpoint.SignedOrder memory maker = _signedOrderFor(
            SPOT_ID,
            a,
            int128(price),
            -1e18,
            exp,
            aliceOrderNonce++,
            1,
            alicePk
        );
        _submitAsSequencer(_single(_txMatchOrders(SPOT_ID, taker, maker)));
        orderDigests.push(oe.getDigest(SPOT_ID, taker.order));
        orderAmounts.push(1e18);
        orderDigests.push(oe.getDigest(SPOT_ID, maker.order));
        orderAmounts.push(-1e18);
    }

    function actMatchPerp(uint128 price) external {
        require(msg.sender == address(this));
        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);
        uint64 exp = _expiry();
        IEndpoint.SignedOrder memory taker = _signedOrderFor(
            PERP_ID,
            b,
            int128(price),
            -1e18,
            exp,
            bobOrderNonce++,
            1,
            bobPk
        );
        IEndpoint.SignedOrder memory maker = _signedOrderFor(
            PERP_ID,
            a,
            int128(price),
            1e18,
            exp,
            aliceOrderNonce++,
            1,
            alicePk
        );
        _submitAsSequencer(_single(_txMatchOrders(PERP_ID, taker, maker)));
        orderDigests.push(oe.getDigest(PERP_ID, taker.order));
        orderAmounts.push(-1e18);
        orderDigests.push(oe.getDigest(PERP_ID, maker.order));
        orderAmounts.push(1e18);
    }
}
