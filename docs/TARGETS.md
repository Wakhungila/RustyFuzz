# Authorized target candidates (2026-12-21)

Scope: EVM DeFi protocols with public source, a forkable deployment, and a public
bug bounty or audit program whose scope explicitly authorizes testing. Testing
must stay inside the program's scope and rules (local fork PoC first, no live
state attacks, no privileged-role assumptions). This file is a proposal for a
first authorized test; none of these tests has been run yet.

Checked on 2026-12-21 from the program pages and public docs. Program scope and
status change; re-read the program page before any test.

| # | Protocol | Program | Max payout / status | Public source | Chain(s) | Notes |
|---|---|---|---|---|---|---|
| 1 | Nado | HackenProof — Nado Smart Contracts (https://hackenproof.com/programs/nado-smart-contracts) | $500,000; active | github.com/nadohq/nado-contracts | Ink L2 (Ink mainnet + Ink Sepolia addresses published) | Only repo is in scope; PoC required; 100 HackenProof reputation points required; KYC not stated. Needs Ink archive RPC. Harness plan exists in `docs/targets/nado/`. Signed sequencer/user inputs need test keys. |
| 2 | Relay | Self-hosted program at docs.relay.link; no HackenProof/Cantina/Immunefi listing found | Old cap $100,000; **paused, not accepting new reports** | github.com/relayprotocol/relay-settlement, relay-protocol-oracle | Ethereum, Optimism, BNB, Gnosis, Unichain, Polygon, Sonic, Monad, zkSync Era, etc. | Do not report until it reopens. Relay Vaults were out of scope; KYC was required. Useful as a later target; not authorized for submission now. |
| 3 | Aave | Immunefi — AAVE (https://immunefi.com/bug-bounty/aave/information) | $1,000,000; active | github.com/aave-dao/aave-v3-origin | Ethereum, Polygon, Avalanche, Optimism, Arbitrum, Base, Gnosis, BNB, Scroll, zkSync Era, Linea | PoC required; KYC flagged, program text says not for Medium/Low. Scope is listed assets/active pools, not the whole repo. |
| 4 | Compound | Immunefi — Compound Finance (https://immunefi.com/bug-bounty/compoundfinance/information) | $1,000,000; active | github.com/compound-finance/compound-protocol | Ethereum mainnet | KYC + PoC required. Scope is address-specific (Comet contracts). |
| 5 | GMX | Immunefi — GMX (https://immunefi.com/bug-bounty/gmx/information) | $5,000,000; active | github.com/gmx-io/gmx-contracts, gmx-synthetics | Arbitrum, Avalanche | No KYC; PoC required. Admin-key exploits and exchange price manipulation are excluded. |
| 6 | Lido | Immunefi — Lido (https://immunefi.com/bug-bounty/lido/information) | $2,000,000; active | github.com/lidofinance/core and listed repos | Ethereum + listed L2 repos | No KYC; PoC required. Only deployed contracts are in scope. |
| 7 | Origin Protocol | Immunefi — Origin Protocol (https://immunefi.com/bug-bounty/originprotocol/information) | $1,000,000; active | github.com/OriginProtocol/origin-dollar, arm-oeth, ousd-governance | Ethereum, Base, Arbitrum | No KYC; PoC required. PoC must run on a mainnet fork near the submission block; only listed address/chain assets are in scope. |
| 8 | Metric | Immunefi — Metric (https://immunefi.com/bug-bounty/metric/information) | $500,000; active | github.com/Metricxyz/pool-contracts and listed repos | Ethereum, BNB Smart Chain | No KYC; runnable PoC required. In scope: listed repos + Primacy of Impact. |
| 9 | Silo Finance | Immunefi — Silo Finance (https://immunefi.com/bug-bounty/silofinance-v2/information) | $100,000; active | github.com/silo-finance/silo-contracts-v3 | Sonic (payouts in USDC on Ethereum) | KYC + PoC required. Scope is specific deployed contracts and three listed source files. |
| 10 | Synthetix | Immunefi — Synthetix (https://immunefi.com/bug-bounty/synthetix/information) | $100,000; active | github.com/Synthetixio/synthetix-v3 | Ethereum | No KYC; PoC required. Narrow scope: 3 custody contracts + 3 websites; not a full repo audit. |

## Suggested order for a first test

1. **Nado** — active HackenProof program, single repo, harness plan already
   drafted (`docs/targets/nado/`). Needs an Ink archive RPC, solc 0.8.13 with the
   project's optimizer settings, and a harness that supplies valid signatures
   and roles (see the plan's blockers).
2. **GMX or Origin** — active, no KYC, large scope, public repos, mainnet/Arbitrum
   archive state that can be forked locally. Good for a second test after the
   template-invariant and multi-contract work.
3. **Compound or Aave** — address-scoped, well known, but KYC is flagged and
   scope is narrow.

## What we need before running

- A pinned commit of the target repo whose bytecode matches the deployed
  contracts, and a storage layout from solc (needed for template invariants).
- A test-only RPC key with archive access for the target chain, kept in the
  environment (never in the repo).
- A harness that respects the program's trust model: exclude owner/sequencer
  actions from "user-reachable" findings, and supply valid signatures where the
  real protocol requires them.
- For any submission: a Foundry PoC on a fork near the reported block, and
  confirmation from `replay-judge` for RustyFuzz findings where possible.
