// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import "forge-std/Test.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

import "contracts/common/Constants.sol";
import "contracts/Endpoint.sol";
import "contracts/EndpointTx.sol";
import "contracts/Clearinghouse.sol";
import "contracts/ClearinghouseLiq.sol";
import "contracts/OffchainExchange.sol";
import "contracts/SpotEngine.sol";
import "contracts/PerpEngine.sol";
import "contracts/Verifier.sol";
import "contracts/WithdrawPool.sol";
import "contracts/interfaces/IEndpoint.sol";
import "contracts/interfaces/engine/IProductEngine.sol";
import "contracts/interfaces/engine/ISpotEngine.sol";
import "contracts/interfaces/engine/IPerpEngine.sol";
import "contracts/libraries/RiskHelper.sol";

contract MockToken is ERC20 {
    uint8 private immutable _dec;

    constructor(string memory n, string memory s, uint8 d) ERC20(n, s) {
        _dec = d;
    }

    function decimals() public view override returns (uint8) {
        return _dec;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract MockSanctions {
    function isSanctioned(address) external pure returns (bool) {
        return false;
    }
}

/// @notice Base harness for Nado. Deploys the full system behind ERC1967
/// proxies (no admin), registers two products and one NLP product, sets
/// prices/time through the real sequencer path, and exposes transaction
/// builders with real EIP-712 signatures and a real Schnorr batch signature.
///
/// Simplifications versus production (documented on purpose):
/// - test contract is owner/admin; ContractOwner, ProxyManager, Airdrop are not deployed;
/// - Verifier has 1 Schnorr pubkey and 1 ECDSA signer (test keys);
/// - product risk configs are local test values, not live Ink values.
abstract contract NadoTestBase is Test {
    // --- test keys -----------------------------------------------------
    uint256 internal constant SCHNORR_KEY =
        0xbdd83828efadccd2e64cbfed3113ac8f72debf91ebe76ba2553f101bf1879845;
    uint256 internal constant SCHNORR_PX =
        0x1fca2253935790d087f7f9e3f0816fc7798ce4e9a0d3932c8666bbe076b54006;
    uint256 internal constant SCHNORR_PY =
        0xb28c194681f13f1d14bfcb11af97f23865b8c706934f8567fb5597db4a483d20;
    uint8 internal constant SCHNORR_PARITY = 27;
    uint256 internal constant CURVE_Q =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 internal constant ECDSA_PK =
        0x608889111650bd13fc65e9eba0981b1b431e8e2e3e310f85835b0ca38d04e0ea;

    uint256 internal alicePk = uint256(keccak256("nado.alice"));
    uint256 internal bobPk = uint256(keccak256("nado.bob"));
    uint256 internal liqPk = uint256(keccak256("nado.liquidator"));
    uint256 internal carolPk = uint256(keccak256("nado.carol"));
    uint256 internal venueOpPk = uint256(keccak256("nado.venueOp"));

    address internal alice;
    address internal bob;
    address internal liq;
    address internal carol;
    address internal venueOp;
    address internal sequencer = address(0x5E0);

    // --- system --------------------------------------------------------
    MockToken internal quoteToken;
    MockToken internal wethToken;
    MockSanctions internal sanctions;

    ClearinghouseLiq internal chLiqImpl;
    EndpointTx internal endpointTxImpl;

    SpotEngine internal spot;
    PerpEngine internal perp;
    Clearinghouse internal ch;
    OffchainExchange internal oe;
    Endpoint internal endpoint;
    Verifier internal verifier;
    WithdrawPool internal pool;

    uint32 internal constant SPOT_ID = 1;
    uint32 internal constant PERP_ID = 2;
    uint128 internal oracleTime = 1_000_000;

    mapping(address => bool) internal approved;

    // --- setup ---------------------------------------------------------

    function setUp() public virtual {
        // Chain id is only used in the EIP-712 domain; any id works for the
        // local in-memory harness, including an archive fork's chain id.
        vm.warp(1_000_000);

        alice = vm.addr(alicePk);
        bob = vm.addr(bobPk);
        liq = vm.addr(liqPk);
        carol = vm.addr(carolPk);
        venueOp = vm.addr(venueOpPk);

        quoteToken = new MockToken("USD", "USD", 6);
        wethToken = new MockToken("Wrapped Ether", "WETH", 18);
        sanctions = new MockSanctions();

        _deploySystem();
        _registerProducts();
        _initOracle();
    }

    function _deploySystem() internal {
        SpotEngine spotImpl = new SpotEngine();
        PerpEngine perpImpl = new PerpEngine();
        OffchainExchange oeImpl = new OffchainExchange();
        Clearinghouse chImpl = new Clearinghouse();
        Endpoint endpointImpl = new Endpoint();
        Verifier verifierImpl = new Verifier();
        WithdrawPool poolImpl = new WithdrawPool();
        chLiqImpl = new ClearinghouseLiq();
        endpointTxImpl = new EndpointTx();

        spot = SpotEngine(address(new ERC1967Proxy(address(spotImpl), "")));
        perp = PerpEngine(address(new ERC1967Proxy(address(perpImpl), "")));
        oe = OffchainExchange(address(new ERC1967Proxy(address(oeImpl), "")));
        ch = Clearinghouse(address(new ERC1967Proxy(address(chImpl), "")));
        endpoint = Endpoint(address(new ERC1967Proxy(address(endpointImpl), "")));
        verifier = Verifier(address(new ERC1967Proxy(address(verifierImpl), "")));
        pool = WithdrawPool(address(new ERC1967Proxy(address(poolImpl), "")));

        ch.initialize(
            address(endpoint),
            address(quoteToken),
            address(chLiqImpl),
            0,
            address(pool)
        );
        ch.addEngine(
            address(spot),
            address(oe),
            IProductEngine.EngineType.SPOT
        );
        ch.addEngine(
            address(perp),
            address(oe),
            IProductEngine.EngineType.PERP
        );

        Verifier.Point[8] memory points;
        address[8] memory ecdsaSigners;
        points[0] = Verifier.Point(SCHNORR_PX, SCHNORR_PY);
        ecdsaSigners[0] = vm.addr(ECDSA_PK);
        verifier.initialize(points, ecdsaSigners);

        endpoint.initialize(
            address(sanctions),
            sequencer,
            address(oe),
            IClearinghouse(address(ch)),
            address(verifier),
            address(endpointTxImpl)
        );
        oe.initialize(address(ch), address(endpoint));
        pool.initialize(address(ch), address(verifier));
    }

    function _risk(int32 longInit, int32 shortInit, int32 longMaint, int32 shortMaint, int128 price)
        internal
        pure
        returns (RiskHelper.RiskStore memory)
    {
        return
            RiskHelper.RiskStore({
                longWeightInitial: longInit,
                shortWeightInitial: shortInit,
                longWeightMaintenance: longMaint,
                shortWeightMaintenance: shortMaint,
                priceX18: price
            });
    }

    function _registerProducts() internal {
        // 18-decimal spot token (WETH-like), $2000.
        ISpotEngine.Config memory spotCfg = ISpotEngine.Config({
            token: address(wethToken),
            interestInflectionUtilX18: 8e17,
            interestFloorX18: 1e16,
            interestSmallCapX18: 4e16,
            interestLargeCapX18: 1e18,
            withdrawFeeX18: 1e18,
            minDepositRateX18: 0
        });
        spot.addOrUpdateProduct(
            SPOT_ID,
            QUOTE_PRODUCT_ID,
            1e18,
            10e18,
            spotCfg,
            _risk(900000000, 1100000000, 950000000, 1050000000, 2000e18)
        );

        // Perp on the same underlying, $2000, size increment 0.01, min size 10 USD.
        perp.addOrUpdateProduct(
            PERP_ID,
            1e16,
            10e18,
            _risk(900000000, 1100000000, 950000000, 1050000000, 2000e18)
        );

        // NLP product, weights 1.0 (test-only values).
        ISpotEngine.Config memory nlpCfg = ISpotEngine.Config({
            token: address(0),
            interestInflectionUtilX18: 8e17,
            interestFloorX18: 1e16,
            interestSmallCapX18: 4e16,
            interestLargeCapX18: 1e18,
            withdrawFeeX18: 1e18,
            minDepositRateX18: 0
        });
        spot.addOrUpdateProduct(
            NLP_PRODUCT_ID,
            QUOTE_PRODUCT_ID,
            1e18,
            10e18,
            nlpCfg,
            _risk(1000000000, 1000000000, 1000000000, 1000000000, 1e18)
        );
    }

    function _initOracle() internal {
        _submitAsSequencer(_single(_txUpdatePrice(SPOT_ID, 2000e18)));
        _submitAsSequencer(_single(_txUpdatePrice(PERP_ID, 2000e18)));
        _submitAsSequencer(_single(_txUpdatePrice(NLP_PRODUCT_ID, 1e18)));
        _submitAsSequencer(_single(_txSpotTick(oracleTime)));
        int128[] memory diffs = new int128[](1);
        _submitAsSequencer(_single(_txPerpTick(oracleTime, diffs)));
    }

    // --- subaccounts ---------------------------------------------------

    function _sub(address user) internal pure returns (bytes32) {
        return bytes32(abi.encodePacked(user, bytes12(uint96(1))));
    }

    function _deposit(address user, uint32 productId, uint256 amount) internal {
        MockToken token = MockToken(address(spot.getToken(productId)));
        token.mint(user, amount);
        vm.startPrank(user);
        token.approve(address(endpoint), amount);
        endpoint.depositCollateralWithReferral(
            _sub(user),
            productId,
            uint128(amount),
            "-1"
        );
        vm.stopPrank();
        vm.warp(block.timestamp + SLOW_MODE_TX_DELAY + 1);
        endpoint.executeSlowModeTransaction();
    }

    function _approveSlowMode(address user) internal {
        if (approved[user]) return;
        approved[user] = true;
        vm.prank(user);
        quoteToken.approve(address(endpoint), type(uint256).max);
        // Fund slow-mode fees (charged in quote tokens, $1 each).
        quoteToken.mint(user, 1000e6);
    }

    /// @notice Queue a slow-mode tx from `caller` and execute it after the delay.
    function _slowMode(address caller, bytes memory transaction) internal {
        _approveSlowMode(caller);
        vm.prank(caller);
        endpoint.submitSlowModeTransaction(transaction);
        vm.warp(block.timestamp + SLOW_MODE_TX_DELAY + 1);
        endpoint.executeSlowModeTransaction();
    }

    // --- EIP-712 / signatures ------------------------------------------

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
                    address(endpoint)
                )
            );
    }

    function _eip712Hash(bytes32 structHash) internal view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked("\x19\x01", _domainSeparator(), structHash)
            );
    }

    function _powMod(
        uint256 a,
        uint256 e,
        uint256 m
    ) internal pure returns (uint256 r) {
        r = 1;
        while (e > 0) {
            if (e & 1 == 1) r = mulmod(r, a, m);
            a = mulmod(a, a, m);
            e >>= 1;
        }
    }

    function _modInv(uint256 a, uint256 m) internal pure returns (uint256) {
        return _powMod(a, m - 2, m);
    }

    /// @dev Nado Schnorr signature for the single configured signer.
    /// Verifier.verify calls ecrecover(m = -s*px, parity, r = px, s = -e*px).
    /// The recovered point is (ep*P - sp*G)/px = s*G - e*P, where P = d*G.
    /// Setting s = k + e*d mod Q makes it k*G, so the check passes when
    /// e = keccak(address(k*G), parity, px, message).
    function _schnorrSign(bytes32 message)
        internal
        returns (bytes32 e, bytes32 s)
    {
        uint256 k = uint256(
            keccak256(abi.encodePacked(message, SCHNORR_KEY))
        ) % CURVE_Q;
        require(k != 0, "bad nonce");
        address rAddr = vm.addr(k);
        uint256 ev = uint256(
            keccak256(
                abi.encodePacked(
                    rAddr,
                    uint8(SCHNORR_PARITY),
                    bytes32(SCHNORR_PX),
                    message
                )
            )
        );
        e = bytes32(ev);
        uint256 sv = addmod(
            k,
            mulmod(ev % CURVE_Q, SCHNORR_KEY, CURVE_Q),
            CURVE_Q
        );
        s = bytes32(sv);
    }

    function _submitAsSequencer(bytes[] memory txs) internal {
        uint64 idx = endpoint.nSubmissions();
        bytes32 transactionsHash = keccak256(abi.encode(idx));
        for (uint256 i = 0; i < txs.length; i++) {
            transactionsHash = keccak256(
                abi.encodePacked(transactionsHash, txs[i])
            );
        }
        bytes32 digest = _eip712Hash(
            keccak256(
                abi.encode(
                    keccak256(
                        "SubmitTransactions(uint64 idx,bytes32 transactionsHash)"
                    ),
                    idx,
                    transactionsHash
                )
            )
        );
        (bytes32 e, bytes32 s) = _schnorrSign(digest);
        vm.prank(sequencer);
        endpoint.submitTransactionsChecked(idx, txs, e, s, 1);
    }

    /// @dev Same as _submitAsSequencer but expects a revert (order matters:
    /// prank first, then expectRevert, then the reverting call).
    function _submitAsSequencerExpectRevert(bytes[] memory txs) internal {
        uint64 idx = endpoint.nSubmissions();
        bytes32 transactionsHash = keccak256(abi.encode(idx));
        for (uint256 i = 0; i < txs.length; i++) {
            transactionsHash = keccak256(
                abi.encodePacked(transactionsHash, txs[i])
            );
        }
        bytes32 digest = _eip712Hash(
            keccak256(
                abi.encode(
                    keccak256(
                        "SubmitTransactions(uint64 idx,bytes32 transactionsHash)"
                    ),
                    idx,
                    transactionsHash
                )
            )
        );
        (bytes32 e, bytes32 s) = _schnorrSign(digest);
        vm.prank(sequencer);
        vm.expectRevert();
        endpoint.submitTransactionsChecked(idx, txs, e, s, 1);
    }

    function _single(bytes memory a) internal pure returns (bytes[] memory arr) {
        arr = new bytes[](1);
        arr[0] = a;
    }

    /// @dev EIP-712 digest of a signed user transaction body (without type byte).
    function _userDigest(IEndpoint.TransactionType t, bytes memory body)
        internal
        view
        returns (bytes32)
    {
        return _eip712Hash(verifier.computeDigest(t, body));
    }

    function _userSig(
        IEndpoint.TransactionType t,
        bytes memory body,
        uint256 pk
    ) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _userDigest(t, body));
        return abi.encodePacked(r, s, v);
    }

    function _compactSig(uint256 pk, bytes32 digest)
        internal
        pure
        returns (IEndpoint.CompactSignature memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return
            IEndpoint.CompactSignature(
                r,
                bytes32(uint256(s) | (uint256(v - 27) << 255))
            );
    }

    function _signOrder(
        uint32 productId,
        IEndpoint.Order memory order,
        uint256 pk
    ) internal view returns (bytes memory) {
        bytes32 digest = oe.getDigest(productId, order);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _nonce(address user) internal view returns (uint64) {
        return endpoint.getNonce(user);
    }

    // --- transaction builders ------------------------------------------

    function _txUpdateVenue(uint32 venueId, address operator)
        internal
        pure
        returns (bytes memory)
    {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.UpdateVenue),
                abi.encode(IEndpoint.UpdateVenue(venueId, operator))
            );
    }

    function _txUpdateTierFeeRates(
        uint32 tier,
        uint32 productId,
        int128 makerRateX18,
        int128 takerRateX18
    ) internal pure returns (bytes memory) {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.UpdateTierFeeRates),
                abi.encode(
                    IEndpoint.UpdateTierFeeRates(
                        tier,
                        productId,
                        makerRateX18,
                        takerRateX18
                    )
                )
            );
    }

    function _txUpdateFeeTier(address user, uint32 newTier)
        internal
        pure
        returns (bytes memory)
    {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.UpdateFeeTier),
                abi.encode(IEndpoint.UpdateFeeTier(user, newTier))
            );
    }

    function _txVenueDeposit(
        bytes32 sender,
        uint32 venueId,
        bytes32 recipient,
        uint128 amount,
        uint64 nonce,
        uint256 pk,
        int128 feeX18
    ) internal view returns (bytes memory) {
        IEndpoint.VenueDeposit memory t = IEndpoint.VenueDeposit(
            sender,
            venueId,
            recipient,
            QUOTE_PRODUCT_ID,
            amount,
            nonce,
            0
        );
        IEndpoint.CompactSignature memory emptySig;
        bytes memory body0 = abi.encode(
            IEndpoint.SignedVenueDeposit(t, emptySig, feeX18)
        );
        IEndpoint.CompactSignature memory sig = _compactSig(
            pk,
            _userDigest(IEndpoint.TransactionType.VenueDeposit, body0)
        );
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.VenueDeposit),
                abi.encode(IEndpoint.SignedVenueDeposit(t, sig, feeX18))
            );
    }

    function _txVenueTransfer(
        uint32 fromVenueId,
        uint32 toVenueId,
        bytes32 recipient,
        uint128 amount,
        uint64 nonce,
        uint256 pk,
        int128 feeX18
    ) internal view returns (bytes memory) {
        IEndpoint.VenueTransfer memory t = IEndpoint.VenueTransfer(
            fromVenueId,
            toVenueId,
            recipient,
            QUOTE_PRODUCT_ID,
            amount,
            nonce,
            0
        );
        IEndpoint.CompactSignature memory emptySig;
        bytes memory body0 = abi.encode(
            IEndpoint.SignedVenueTransfer(t, emptySig, feeX18)
        );
        IEndpoint.CompactSignature memory sig = _compactSig(
            pk,
            _userDigest(IEndpoint.TransactionType.VenueTransfer, body0)
        );
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.VenueTransfer),
                abi.encode(IEndpoint.SignedVenueTransfer(t, sig, feeX18))
            );
    }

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

    function _txSpotTick(uint128 t) internal pure returns (bytes memory) {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.SpotTick),
                abi.encode(IEndpoint.SpotTick(t))
            );
    }

    function _txPerpTick(uint128 t, int128[] memory diffs)
        internal
        pure
        returns (bytes memory)
    {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.PerpTick),
                abi.encode(IEndpoint.PerpTick(t, diffs))
            );
    }

    function _txMatchOrders(uint32 productId, IEndpoint.SignedOrder memory taker, IEndpoint.SignedOrder memory maker)
        internal
        pure
        returns (bytes memory)
    {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.MatchOrders),
                abi.encode(IEndpoint.MatchOrders(productId, taker, maker))
            );
    }

    function _txMatchOrdersWithAmount(
        uint32 productId,
        IEndpoint.SignedOrder memory taker,
        IEndpoint.SignedOrder memory maker,
        int128 takerAmountDelta
    ) internal pure returns (bytes memory) {
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.MatchOrdersWithAmount),
                abi.encode(
                    IEndpoint.MatchOrdersWithAmount(
                        IEndpoint.MatchOrders(productId, taker, maker),
                        takerAmountDelta
                    )
                )
            );
    }

    function _txWithdraw(
        bytes32 sender,
        uint32 productId,
        uint128 amount,
        uint64 nonce,
        uint256 pk
    ) internal view returns (bytes memory) {
        IEndpoint.WithdrawCollateral memory t = IEndpoint.WithdrawCollateral(
            sender,
            productId,
            amount,
            nonce
        );
        bytes memory body0 = abi.encode(
            IEndpoint.SignedWithdrawCollateral(t, bytes(""))
        );
        bytes memory sig = _userSig(
            IEndpoint.TransactionType.WithdrawCollateral,
            body0,
            pk
        );
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.WithdrawCollateral),
                abi.encode(IEndpoint.SignedWithdrawCollateral(t, sig))
            );
    }

    function _txTransferQuote(
        bytes32 sender,
        bytes32 recipient,
        uint128 amount,
        uint64 nonce,
        uint256 pk
    ) internal view returns (bytes memory) {
        IEndpoint.TransferQuote memory t = IEndpoint.TransferQuote(
            sender,
            recipient,
            amount,
            nonce
        );
        bytes memory body0 = abi.encode(
            IEndpoint.SignedTransferQuote(t, bytes(""))
        );
        bytes memory sig = _userSig(
            IEndpoint.TransactionType.TransferQuote,
            body0,
            pk
        );
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.TransferQuote),
                abi.encode(IEndpoint.SignedTransferQuote(t, sig))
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

    function _txMintNlp(
        bytes32 sender,
        uint128 quoteAmount,
        uint64 nonce,
        uint256 pk,
        int128 oraclePriceX18,
        int128[] memory rebalance
    ) internal view returns (bytes memory) {
        IEndpoint.MintNlp memory t = IEndpoint.MintNlp(
            sender,
            quoteAmount,
            nonce
        );
        bytes memory body0 = abi.encode(
            IEndpoint.SignedMintNlp(t, bytes(""), 0, new int128[](0))
        );
        bytes memory sig = _userSig(
            IEndpoint.TransactionType.MintNlp,
            body0,
            pk
        );
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.MintNlp),
                abi.encode(
                    IEndpoint.SignedMintNlp(t, sig, oraclePriceX18, rebalance)
                )
            );
    }

    function _txBurnNlp(
        bytes32 sender,
        uint128 nlpAmount,
        uint64 nonce,
        uint256 pk,
        int128 oraclePriceX18,
        int128[] memory rebalance
    ) internal view returns (bytes memory) {
        IEndpoint.BurnNlp memory t = IEndpoint.BurnNlp(
            sender,
            nlpAmount,
            nonce
        );
        bytes memory body0 = abi.encode(
            IEndpoint.SignedBurnNlp(t, bytes(""), 0, new int128[](0))
        );
        bytes memory sig = _userSig(
            IEndpoint.TransactionType.BurnNlp,
            body0,
            pk
        );
        return
            abi.encodePacked(
                uint8(IEndpoint.TransactionType.BurnNlp),
                abi.encode(
                    IEndpoint.SignedBurnNlp(t, sig, oraclePriceX18, rebalance)
                )
            );
    }

    function _signedOrder(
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
        so.signature = sender == N_ACCOUNT
            ? bytes("")
            : _signOrder(uint32(0), so.order, pk);
    }

    /// @dev Sign an order for the given product (the EIP-712 domain uses productId).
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
        so.signature = _signOrder(productId, so.order, pk);
    }

    function _expiry() internal view returns (uint64) {
        return uint64(endpoint.getTime() + 1000);
    }
}
