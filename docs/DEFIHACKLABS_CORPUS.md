# DeFiHackLabs corpus integration

**Status: scoping + pilot tooling (this doc), not a CI gate.** This is the real-world-scale
successor to `scripts/validate_autonomous_discovery.py`'s 5 hand-written
`benchmarks/historical/known_vulnerable` fixtures. Those 5 prove RustyFuzz can rediscover bugs it
was shaped around; this corpus is meant to prove it on incidents it wasn't shaped around.

## Why not just add it to the existing CI gate

The existing gate's 5 fixtures are **self-contained offline bytecode** — no RPC dependency, fully
deterministic, free to run on every CI build. [SunWeb3Sec/DeFiHackLabs](
https://github.com/SunWeb3Sec/DeFiHackLabs) is the opposite: ~900 Foundry exploit tests, each
forking a **real chain at a real historical block** (`vm.createSelectFork(...)`) and replaying a
**real attack** against a **real deployed contract**. Rediscovering these for real means forking
real historical chain state, which needs an **archive-capable RPC per chain**. That's a genuine
cost/access constraint:

- Free public RPCs are almost never archive nodes (recent state only).
- The corpus spans 12+ chains (BSC and Ethereum mainnet dominate: see counts below).
- Running ~400 resolved incidents' worth of archive-node calls on every PR would be expensive and
  make CI hostage to third-party archive-node uptime, entirely outside this repo's control.

So this is split into two pieces, mirroring the shape of a human pentest schedule rather than a
per-PR check:

1. **Offline, zero-RPC manifest extraction** (`scripts/defihacklabs_manifest.py`) — safe to run
   anywhere, anytime, no dependencies beyond a local DeFiHackLabs checkout.
2. **Manual/periodic execution** (`scripts/validate_defihacklabs_rediscovery.py`) — run by a human
   with their own provisioned archive RPC URLs, not wired into `ci.yml`.

## 1. Building the manifest

```bash
git clone https://github.com/SunWeb3Sec/DeFiHackLabs.git
python3 scripts/defihacklabs_manifest.py /path/to/DeFiHackLabs
```

Parses every `src/test/<YYYY-MM>/*_exp.sol` file's `@KeyInfo` header comment and its
`vm.createSelectFork(...)` call to extract `{chain, fork_block, vulnerable_contract, attacker,
attack_tx, loss_usd}`, writing `benchmarks/defihacklabs/manifest.json`.

**Current state (as of this scoping pass): 910 incident files, 401 resolved (44%).** The other 509
are deliberately left `"resolved": false` with a `"reason"` rather than guessed — a wrong block or
contract address would make a "rediscovery" result meaningless (it could "succeed" against the
wrong state entirely), so under-resolving is the correct failure mode here. The two biggest
unresolved buckets, for whoever picks up raising the resolution rate next:

- No `vulnerable_contract` address found in the header (neither an explorer URL nor a bare `0x...`
  on the "Vulnerable Contract"/"Vulnerable Contract Code" lines) — a genuine metadata-completeness
  gap in parts of the corpus itself, not purely a parser limitation.
- Fork chain/block expressed in a form this conservative parser doesn't resolve (e.g. a block
  number computed via a multi-step expression, or a chain selected through a mechanism other than
  a literal alias or `vm.envString("<CHAIN>_RPC_URL")`).

By-chain breakdown of the 401 resolved (the two that matter for archive-RPC provisioning
priority): **BSC: 167, Ethereum mainnet: 157**, then Base (29), Arbitrum (19), Polygon (13),
Optimism (5), Avalanche (5), Blast (2), plus single incidents on Ethereum/Gnosis/Sei/Linea aliases.
Provisioning archive access for just BSC + Ethereum mainnet covers 324/401 (81%) of what's
currently resolvable.

## 2. Running the sweep

```bash
export RUSTYFUZZ_RPC_URL_BSC="https://your-archive-node/bsc"
export RUSTYFUZZ_RPC_URL_MAINNET="https://your-archive-node/eth"   # or RUSTYFUZZ_RPC_URL_ETHEREUM
python3 scripts/validate_defihacklabs_rediscovery.py --limit 10
```

A chain with no `RUSTYFUZZ_RPC_URL_<CHAIN>` set is **skipped**, not failed. There is deliberately
**no pass/fail rediscovery-rate threshold** (unlike the 5-fixture gate's `--min-rediscovered`):
real incidents have no curated ABI or invariants file narrowing the search the way the hand-built
fixtures do, so a low rate is the informative starting baseline this corpus exists to measure and
improve against — not a bar to clear before merging unrelated work. It only exits nonzero if the
binary itself errors on every single campaign (a crash/invocation problem, not a rediscovery-rate
judgment).

## What this is for

Per the prioritized roadmap this scoping work came out of:

1. **Measure real rediscovery rate** at corpus scale, replacing "proven on 5 fixtures I wrote" with
   "proven on N real incidents I didn't."
2. **Surface detector blindness systematically.** Run `satori ingest` against each incident's
   source (where available) alongside the dynamic sweep, and check `detected_protocol_hints`
   against the incident's actual category — this is how to find every case like the
   `nado-contracts`/`known_vulnerable` "Unknown" gap at scale instead of one codebase at a time.
3. **Stress-test symbolic depth / multi-step sequences** against incidents that are known (from
   writeups) to need more than 2-3 transactions, rather than guessing which depth is "enough."

## Next steps (not done in this pass)

- Raise manifest resolution above 44% (see unresolved-reason breakdown above).
- Provision archive RPC for BSC + Ethereum mainnet and run a first real sweep (needs a human with
  paid archive access — not something to run unattended in this sandbox).
- Tag each resolved incident with a bug-class category (oracle manipulation, reentrancy, access
  control, governance, bridge, etc.) — DeFiHackLabs doesn't label this structurally, so it likely
  needs either a keyword heuristic over the PoC source or an LLM pass — to turn a flat rediscovery
  rate into a per-bug-class breakdown.
- Consider periodic (e.g. weekly, not per-PR) scheduled execution once RPC access exists, with
  results tracked over time rather than gating any single PR.

## First pilot run (2026-12-21)

Archive RPC was available for Ethereum mainnet and BSC (an Alchemy key already in
the environment; no key is stored in the repo). The sweep runner did not write a
`config.toml` in each campaign's working directory, so every `rusty-fuzz fuzz`
call failed at once with "No such file or directory"; the runner now writes one,
like `validate_autonomous_discovery.py` does.

Pilot command (one chain at a time, same env vars as above):

```
python3 scripts/validate_defihacklabs_rediscovery.py --chain mainnet --limit 5 \
  --duration-secs 30 --max-execs 2500 --auto-symseed-budget-secs 0 \
  --output benchmarks/results/defihacklabs-rediscovery/mainnet
python3 scripts/validate_defihacklabs_rediscovery.py --chain bsc --limit 5 \
  --duration-secs 30 --max-execs 2500 --auto-symseed-budget-secs 0 \
  --output benchmarks/results/defihacklabs-rediscovery/bsc
```

Result: 10 incidents run (5 mainnet, 5 BSC), all 10 campaigns exited 0, 0
findings. These are the first five resolved incidents per chain in manifest
order (mainnet: SmartMesh, SpankChain, bzx, Yearn yDAI, Popsicle; BSC: five BSC
incidents in manifest order). The budget was deliberately small (30 s, 2,500
executions, no ABI, no invariants, no symbolic seeding; `--auto-symseed` needs
an invariant file to watch, so it was off). This is a tooling baseline, not a
rediscovery rate. The full 401-incident sweep was not run: at the script's
default 180 s per incident it is about 20 hours, and the other chains (Base,
Arbitrum, Polygon, etc.) still have no archive RPC configured.

## Wider sweep (2026-12-22)

Ran 25 resolved incidents per chain on Ethereum mainnet and BSC (the first 25 in
manifest order), same archive RPC setup, with a larger budget:

```
python3 scripts/validate_defihacklabs_rediscovery.py --chain mainnet --limit 25 \
  --duration-secs 45 --max-execs 5000 --auto-symseed-budget-secs 0 \
  --output benchmarks/results/defihacklabs-rediscovery/mainnet-25
python3 scripts/validate_defihacklabs_rediscovery.py --chain bsc --limit 25 \
  --duration-secs 45 --max-execs 5000 --auto-symseed-budget-secs 0 \
  --output benchmarks/results/defihacklabs-rediscovery/bsc-25
```

| chain | incidents | exit 0 | duration-limit exit (55) | runner timeout | incidents with a target-matched oracle finding record |
|---|---|---|---|---|---|
| Ethereum mainnet | 25 | 21 | 3 | 1 | 6 |
| BSC | 25 | 25 | 0 | 0 | 0 |

Mainnet target-matched records: JAY (2 UnintendedPanic), TINU (24 Reentrancy),
Pawnfi (1 UnintendedPanic), Conic02 (1 PriceManipulation), Conic (1 Reentrancy),
Balancer (12 Reentrancy). "Target-matched" means the finding record's target
equals the incident's `vulnerable_contract`. These records are the fuzzer's own
oracle output: they were not replayed with a judge and were not compared with
the historical exploit transaction. Exit 55 is the LibAFL duration-limit signal
(`Timeout in fuzz run`), not a crash; those campaigns ran the full 45 s. The
single runner timeout is `MEVbot_0x28d9_exp` (`mainnet@16157842`), killed at the
runner's 165 s subprocess timeout with 0 recorded findings. BSC campaigns all
finished by the 5,000-execution cap (173 s total across 25 cases, max 14.3 s).

Budget and limits: 45 s / 5,000 execs per incident, `--attacker-harness`,
`--compact-fork-state`, `--deterministic --rng-seed 1`, no ABI, no invariants,
no symbolic seeding. This sweep does not cover the other 351 resolved incidents
or the non-mainnet/BSC chains. Results are in the git-ignored
`benchmarks/results/defihacklabs-rediscovery/{mainnet-25,bsc-25}/measurement.json`;
no RPC key is stored in the repo.
