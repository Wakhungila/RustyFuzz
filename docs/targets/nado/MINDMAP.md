# Nado — mindmap

```mermaid
mindmap
  root((Nado contracts<br/>commit f96c3e6))
    Off-chain layer (trusted)
      Sequencer
        Orders + signed account txs
        submitTransactionsChecked(idx, txs, e, s, mask)
        UpdatePrice / ticks / matches / NLP price
      Off-chain matching + risk checks
        isHealthy() = true on-chain
        Signing services re-simulate
    Endpoint (proxy)
      EndpointTx (delegatecall impl)
        processTransactionImpl (42 tx types)
        submitSlowModeTransactionImpl
        processSlowModeTransactionImpl
      Slow-mode queue
        3-day delay, permissionless execute
        8M gas budget, try/catch skip
        256-byte non-owner cap
      Deposits
        depositCollateral (name)
        depositCollateralWithReferral
        token -> Clearinghouse, queue credit 3d
      Order signers (15) / linked signer
      NLP pools / venues / sanctions
      priceX18 + oracle time (max spot/perp tick)
    Verifier
      Batch Schnorr 8 slots / quorum > half
      Aggregate pubkey cache
      ECDSA signer list (fast withdrawals)
      Signed tx digests (EIP-712 Nado/0.0.1)
    Clearinghouse (proxy)
      getHealth: spot + perp + spreads
      deposit / transferQuote / withdraw flow
      insurance fund
      delegatecall -> ClearinghouseLiq
        liquidateSubaccount
          finalize (productId max)
          socializeSubaccount
          assertLiquidationAmount
          lastLiquidationFees (global)
        deleverage
      NLP mint / burn / rebalance / profit share
      sequencer fee claim from FEES_ACCOUNT -> X_ACCOUNT
      product registry / addEngine
      withdraw -> WithdrawPool
      delistProduct (perp, owner queued)
    Engines (both proxy)
      SpotEngine
        normalized balances + interest multipliers
        18-decimal scaling, token configs
        assertUtilization
        NLP locked balance queue (4 days)
        socializeSubaccount / updateQuoteFromInsurance
        health contribution
      PerpEngine
        amount + vQuoteBalance + lastFunding
        funding (dt, avgPriceDiffs, 2% daily cap)
        settlePnl / availableSettle
        socializeSubaccount (divide by openInterest)
        delist at oracle price
      BaseEngine
        risk storage (diamond slot)
        nonZeroBalances bitmaps
        canApplyDeltas role gate
        product ids sorted
    OffchainExchange (proxy)
      matchOrders
        order version / flags / expiration
        signature: sender, linked, order signers
        maker price, sizeIncrement truncation
        fees: taker minSize floor, maker, OTC
        builders (id + rate + fee bucket)
        filledAmounts per digest
        no post-trade health check
      fee tiers / custom fee addresses
      updateMarket (engines only)
      isolated subaccounts (max 10)
        create / tryClose / masks / parent
        digest -> subaccount + margin
      dumpFees -> X_ACCOUNT
      claimBuilderFee (loops spot product ids)
      assertProduct / updateTierFeeRates
    WithdrawPool (Base abstract, impl not in repo)
      submitWithdrawal (clearinghouse only)
      submitFastWithdrawal (all ECDSA sigs, fee)
      markedIdxs / minIdx / fees
      failed transfer event (tokens stay in pool)
    Governance / upgrade
      ProxyManager + Helper
        impl code hash (strip CBOR)
        pending impl -> migrateAll
      DeployerGuard (tx.origin == ProxyAdmin owner)
      ContractOwner (proxy) + ContractOwnerExt delegatecall
        owner / deployer / feeCollector
        product staging, venues, builders, NLP pools
        DirectDepositV1 (CREATE2, bytecode hash lock)
        bundle of owner-queued slow-mode actions
    Other
      Airdrop (weekly Merkle)
      DirectDepositV1 (wraps native, credits all tokens)
      MockERC20 / MockNadoLp / MockWrappedNative (tests)
      GasInfo (zero stubs)
    Accounting identities
      Spot ledger nets to zero per product
      Token custody covers balances + pending withdraw
      Perp openInterest = sum |amount|
      Insurance >= 0, fees >= 0
      Filled amounts monotonic, no overfill
      NFT/isolated closing exact
    Risk surfaces
      Liquidation finalize math
      Socialisation div-by-zero
      NLP price / rebalance validation
      Fee math edges (minSize, zero fill, tiers)
      Withdraw index markedIdxs collision
      Venue operator nonce sharing
      Slow-mode queue / owner checks
      Proxy/storage layout + initializers
```

## Text outline (if Mermaid is not rendered)

- **Nado contracts** (Solidity 0.8.13, Hardhat, Ink chain 57073)
  - **Trusted off-chain layer**: sequencer (batch + prices + ticks + matching), signing services (risk checks, re-simulation); `isHealthy()` no-op on-chain.
  - **Endpoint** (proxy, delegatecall to `EndpointTx`): 42 transaction types, slow-mode queue, deposits, linked/order signers, NLP pools, venues, oracle time.
  - **Verifier**: 8-slot Schnorr batch signature + quorum, ECDSA signers for fast withdrawals, EIP-712 digests.
  - **Clearinghouse** (proxy, delegatecall to `ClearinghouseLiq`): health (spot + perp + spreads), deposits, transfers, withdrawals, insurance, NLP mint/burn, sequencer fees, product registry, liquidation/deleverage.
  - **Engines**: SpotEngine (normalized interest balances, NFT locks, socialisation), PerpEngine (funding, settlement, openInterest, socialisation), BaseEngine (risk storage, bitmaps, role gates, product list).
  - **OffchainExchange**: order validation/matching, fees/rebates/builders, isolated subaccounts, filled amounts, fee tiers, market config, `dumpFees`/`claimBuilderFee`.
  - **WithdrawPool**: base abstract contract in repo; concrete implementation missing from public repo; slow/fast withdrawals with `markedIdxs`/`minIdx`.
  - **Governance/upgrade**: `ProxyManager` + helper, `DeployerGuard` (`tx.origin` + ERC1967 admin slot), `ContractOwner` + delegatecall `ContractOwnerExt`, `DirectDepositV1` (CREATE2 + hardcoded bytecode hash).
  - **Other**: Airdrop (Merkle), mocks, GasInfo.
  - **Invariants** (what to test): ledger conservation, token custody, health/liquidation bounds, fill monotonicity, fee conservation, NLP/isolated/venue accounting, access control, slow-mode queue.
  - **High-value leads**: finalize `lastLiquidationFees` underflow, socialisation division by zero, NLP oracle validation, zero-fill fee floor, fast/regular withdrawal index collision, venue/user nonce sharing, tier shift/bounds, interest rounding.
