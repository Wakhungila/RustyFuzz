// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "./NadoTestBase.t.sol";

contract HarnessSmokeTest is NadoTestBase {
    function test_smoke_depositAndWithdraw() public {
        _deposit(alice, QUOTE_PRODUCT_ID, 1000e6);
        bytes32 a = _sub(alice);
        assertEq(spot.getBalance(QUOTE_PRODUCT_ID, a).amount, 1000e18);

        // Withdraw 100 USDC through the signed sequencer path.
        // Withdraw fee is $1 (withdrawFeeX18 = 1e18 on the quote product).
        bytes memory tx1 = _txWithdraw(
            a,
            QUOTE_PRODUCT_ID,
            100e6,
            _nonce(alice),
            alicePk
        );
        _submitAsSequencer(_single(tx1));

        assertEq(spot.getBalance(QUOTE_PRODUCT_ID, a).amount, 899e18);
        assertEq(quoteToken.balanceOf(alice), 100e6);
    }

    function test_smoke_matchSpotOrders() public {
        _deposit(alice, QUOTE_PRODUCT_ID, 5000e6);
        _deposit(bob, QUOTE_PRODUCT_ID, 5000e6);
        _deposit(bob, SPOT_ID, 2e18);

        bytes32 a = _sub(alice);
        bytes32 b = _sub(bob);
        uint64 exp = _expiry();

        // Alice sells 1 WETH at 2000; Bob buys 1 WETH at 2000.
        IEndpoint.SignedOrder memory taker = _signedOrderFor(
            SPOT_ID,
            b,
            2000e18,
            1e18,
            exp,
            0,
            1,
            bobPk
        );
        IEndpoint.SignedOrder memory maker = _signedOrderFor(
            SPOT_ID,
            a,
            2000e18,
            -1e18,
            exp,
            0,
            1,
            alicePk
        );
        _submitAsSequencer(_single(_txMatchOrders(SPOT_ID, taker, maker)));

        assertEq(spot.getBalance(SPOT_ID, b).amount, 3e18);
        assertEq(spot.getBalance(SPOT_ID, a).amount, -1e18);
        // Maker (Alice) gets 2000 quote at 0 maker fee.
        assertEq(
            spot.getBalance(QUOTE_PRODUCT_ID, a).amount,
            5000e18 + 2000e18
        );
        // Taker (Bob) pays 2000 quote + taker fee at 2 bps:
        // fee = 2000e18 - floor(2000e18 * 0.9998) = 400080016003200640.
        assertEq(
            spot.getBalance(QUOTE_PRODUCT_ID, b).amount,
            5000e18 - 2000400080016003200640
        );
    }

    function test_smoke_linkedSignerViaSlowMode() public {
        _deposit(alice, QUOTE_PRODUCT_ID, 1000e6);
        bytes32 a = _sub(alice);

        IEndpoint.LinkSigner memory t = IEndpoint.LinkSigner(
            a,
            bytes32(bytes20(carol)),
            0
        );
        _slowMode(
            alice,
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.LinkSigner),
                abi.encode(t)
            )
        );

        // Carol now signs a withdrawal for Alice's subaccount (linked signer).
        uint256 balBefore = quoteToken.balanceOf(alice);
        bytes memory tx1 = _txWithdraw(
            a,
            QUOTE_PRODUCT_ID,
            10e6,
            _nonce(alice),
            carolPk
        );
        _submitAsSequencer(_single(tx1));
        assertEq(spot.getBalance(QUOTE_PRODUCT_ID, a).amount, 989e18);
        assertEq(quoteToken.balanceOf(alice), balBefore + 10e6);
    }
}
