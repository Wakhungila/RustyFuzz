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
