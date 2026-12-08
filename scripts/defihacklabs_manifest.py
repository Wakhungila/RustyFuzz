#!/usr/bin/env python3
"""Extracts a machine-readable incident manifest from SunWeb3Sec/DeFiHackLabs' real-world
exploit PoC corpus (https://github.com/SunWeb3Sec/DeFiHackLabs), for use as a `rusty-fuzz fuzz
--rpc-url ... --fork-block ... --contract ...` rediscovery benchmark -- the real-world-scale
successor to `scripts/validate_autonomous_discovery.py`'s 5 hand-written known_vulnerable
fixtures (see handoff.md's "DeFiHackLabs corpus integration" scoping item).

Each incident in the corpus is a Foundry test (`src/test/<YYYY-MM>/<Name>_exp.sol`) that forks
the real chain at the real pre-exploit block (`vm.createSelectFork("<chain>", <block>)`) and
replays the real attack against the real deployed (vulnerable) contract. That's a LIVE-FORK
format, not the self-contained offline bytecode format `benchmarks/historical/known_vulnerable`
uses -- and that's a deliberate, unavoidable difference, not a shortcut: these are real incidents
on real chains, so rediscovering them for real means forking real historical chain state, which
needs an archive-capable RPC per chain. That is a real operational/cost constraint (archive RPC
access isn't free or always available, especially at the scale of ~900 incidents across a dozen+
chains), not something this script works around -- see the companion runner script's docstring
for how that constraint shapes execution (a curated, manually-run subset, not a CI gate).

This script does the purely-offline, zero-RPC part: parse every `_exp.sol` file's structured
`@KeyInfo` header comment and its `vm.createSelectFork(...)` call to build a JSON manifest of
{chain, fork_block, vulnerable_contract, attacker, attack_tx, source_file, loss_usd}. Extraction
is conservative: a file whose fork block is a variable this script can't resolve to a literal in
the same file (rather than inline, e.g. `vm.createSelectFork("base", 30_210_273)` or
`vm.createSelectFork("base", someVar - 1)` where `someVar = <literal>;` appears in the same
file), or whose header has no explorer-URL vulnerable-contract address, is recorded as
`"resolved": false` with a `reason`, rather than guessed -- a wrong block or address would make
the "rediscovery" gate meaningless (it could "succeed" against the wrong contract/state
entirely), so under-resolving is the safe failure mode here, not over-resolving.
"""
import argparse
import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

HEADER_RE = {
    "loss_usd": re.compile(r"@KeyInfo\s*-\s*Total Lost\s*:\s*(.+)"),
    "attacker": re.compile(r"//\s*Attacker\s*:\s*(\S+)"),
    "attack_contract": re.compile(r"//\s*Attack Contract\s*:\s*(\S+)"),
    "vulnerable_contract_line": re.compile(r"//\s*Vulnerable Contract\s*:\s*(.+)"),
    "vulnerable_contract_code_line": re.compile(r"//\s*Vulnerable Contract Code\s*:\s*(.+)"),
    "attack_tx": re.compile(r"//\s*Attack Tx\s*:\s*(\S+)"),
}
# An explorer /address/0x... or /tx/0x... URL names both the chain (by domain) and the
# address/hash -- the corpus's own convention for naming what's in scope.
EXPLORER_RE = re.compile(r"https?://([a-z0-9.-]+)/(?:address|tx)/(0x[0-9a-fA-F]{40,64})")
BARE_ADDR_RE = re.compile(r"\b(0x[0-9a-fA-F]{40})\b")
# First arg is either a literal chain alias ("base") or `vm.envString("SOME_VAR")` -- an older
# convention (e.g. pre-2020 incidents) where the chain is implicit in the env var's own name
# (ETH_RPC_URL, BSC_RPC_URL, ...) rather than a literal, and must be cross-checked against the
# header's own explorer-domain URLs rather than assumed.
FORK_CALL_RE = re.compile(
    r'vm\.createSelectFork\(\s*(?:"([a-zA-Z0-9_]+)"|vm\.envString\(\s*"([A-Za-z0-9_]+)"\s*\))'
    r'\s*,\s*([^)]+?)\s*\)'
)
ENV_VAR_TO_CHAIN = {
    "ETH_RPC_URL": "ethereum", "MAINNET_RPC_URL": "ethereum", "BSC_RPC_URL": "bsc",
    "POLYGON_RPC_URL": "polygon", "ARBITRUM_RPC_URL": "arbitrum", "OPTIMISM_RPC_URL": "optimism",
    "BASE_RPC_URL": "base", "AVALANCHE_RPC_URL": "avalanche", "FANTOM_RPC_URL": "fantom",
}
# A fork-block expression this script will resolve inline, without needing a variable lookup:
# an integer literal (with optional `_` digit separators) optionally followed by `- <int>`.
INLINE_BLOCK_RE = re.compile(r"^([0-9_]+)\s*(?:-\s*([0-9_]+))?$")

EXPLORER_TO_CHAIN = {
    "etherscan.io": "ethereum", "bscscan.com": "bsc", "polygonscan.com": "polygon",
    "arbiscan.io": "arbitrum", "optimistic.etherscan.io": "optimism", "basescan.org": "base",
    "snowtrace.io": "avalanche", "ftmscan.com": "fantom", "cronoscan.com": "cronos",
    "lineascan.build": "linea", "scrollscan.com": "scroll", "zkevm.polygonscan.com": "polygon_zkevm",
    "blastscan.io": "blast", "mantlescan.xyz": "mantle",
}


def resolve_block_expr(expr, file_text):
    """expr: the raw text between the commas in vm.createSelectFork(chain, EXPR). Returns an int
    block number, or None if EXPR isn't an inline literal (optionally minus a literal) and isn't a
    same-file `name = <literal>;` variable this script can confidently resolve."""
    expr = expr.strip()
    m = INLINE_BLOCK_RE.match(expr)
    if m:
        base = int(m.group(1).replace("_", ""))
        return base - int(m.group(2).replace("_", "")) if m.group(2) else base
    # Variable form: look for `uint... <expr> = <literal>;` (or `<expr> - <literal>`) earlier in
    # the same file. Only handles a bare identifier on the left of `expr`, not an arithmetic
    # expression referencing a variable (e.g. `someVar - 1` where someVar is itself a variable) --
    # conservatively unresolved rather than guessed.
    ident_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?:-\s*([0-9_]+))?$", expr)
    if not ident_m:
        return None
    ident, minus = ident_m.group(1), ident_m.group(2)
    assign_m = re.search(
        rf"\b{re.escape(ident)}\s*=\s*([0-9_]+)\s*(?:-\s*([0-9_]+))?\s*;", file_text
    )
    if not assign_m:
        return None
    base = int(assign_m.group(1).replace("_", "")) - (
        int(assign_m.group(2).replace("_", "")) if assign_m.group(2) else 0
    )
    return base - int(minus.replace("_", "")) if minus else base


def parse_one(path):
    text = path.read_text(errors="replace")
    header = {}
    for key, pattern in HEADER_RE.items():
        m = pattern.search(text)
        if m:
            header[key] = m.group(1).strip()

    chain_from_vuln, vuln_addr = None, None
    for line_key in ("vulnerable_contract_line", "vulnerable_contract_code_line"):
        line = header.get(line_key, "")
        if not line or line.upper() == "N/A":
            continue
        m = EXPLORER_RE.search(line)
        if m:
            chain_from_vuln = chain_from_vuln or EXPLORER_TO_CHAIN.get(m.group(1))
            vuln_addr = vuln_addr or ("0x" + m.group(2)[2:].lower() if len(m.group(2)) == 42 else None)
            continue
        m = BARE_ADDR_RE.search(line)
        if m and not vuln_addr:
            vuln_addr = m.group(1).lower()
    # Fall back to any explorer URL anywhere in the header (e.g. the Attack Tx line) to at least
    # pin down the chain, even when the vulnerable-contract line itself gives no address.
    if not chain_from_vuln:
        any_m = EXPLORER_RE.search(text[: text.find("contract ")] if "contract " in text else text)
        if any_m:
            chain_from_vuln = EXPLORER_TO_CHAIN.get(any_m.group(1))

    fork_m = FORK_CALL_RE.search(text)
    if not fork_m:
        return {
            "source_file": str(path.relative_to(path.parents[2])),
            "resolved": False,
            "reason": "no vm.createSelectFork(...) call found",
        }
    literal_chain, env_var, block_expr = fork_m.group(1), fork_m.group(2), fork_m.group(3)
    chain = literal_chain or ENV_VAR_TO_CHAIN.get(env_var) or chain_from_vuln or (
        f"unresolved-env:{env_var}" if env_var else None
    )
    block = resolve_block_expr(block_expr, text)

    record = {
        "source_file": str(path.relative_to(path.parents[2])),
        "chain": chain,
        "fork_block": block,
        "vulnerable_contract": vuln_addr,
        "attacker": header.get("attacker") or None,
        "attack_tx": header.get("attack_tx") or None,
        "loss_usd": header.get("loss_usd") or None,
    }
    if chain_from_vuln and chain and chain_from_vuln != chain:
        record["chain_mismatch_warning"] = f"fork chain={chain!r} vs explorer domain chain={chain_from_vuln!r}"
    if not chain or chain.startswith("unresolved-env:"):
        record["resolved"] = False
        record["reason"] = f"could not resolve chain (fork env var {env_var!r} not in ENV_VAR_TO_CHAIN and no explorer URL in header)"
    elif block is None:
        record["resolved"] = False
        record["reason"] = f"could not resolve fork block expression {block_expr!r} to a literal"
    elif not vuln_addr:
        record["resolved"] = False
        record["reason"] = "no vulnerable-contract address (explorer URL or bare 0x...) found in header"
    else:
        record["resolved"] = True
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("corpus_dir", type=Path, help="path to a DeFiHackLabs checkout")
    parser.add_argument("--output", type=Path,
                         default=REPO_ROOT / "benchmarks/defihacklabs/manifest.json")
    args = parser.parse_args()

    files = sorted((args.corpus_dir / "src" / "test").glob("*/*_exp.sol"))
    records = [parse_one(f) for f in files]

    resolved = [r for r in records if r.get("resolved")]
    by_chain = {}
    for r in resolved:
        by_chain[r["chain"]] = by_chain.get(r["chain"], 0) + 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({
        "source": "https://github.com/SunWeb3Sec/DeFiHackLabs",
        "total_files": len(files),
        "resolved": len(resolved),
        "unresolved": len(files) - len(resolved),
        "by_chain": dict(sorted(by_chain.items(), key=lambda kv: -kv[1])),
        "incidents": records,
    }, indent=2) + "\n")

    print(f"{len(files)} exploit files found, {len(resolved)} resolved to a "
          f"(chain, fork_block, vulnerable_contract) triple, {len(files) - len(resolved)} unresolved.")
    print(f"By chain (resolved only): {dict(sorted(by_chain.items(), key=lambda kv: -kv[1]))}")
    print(f"Manifest written to {args.output}")


if __name__ == "__main__":
    main()
