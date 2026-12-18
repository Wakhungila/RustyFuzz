#!/usr/bin/env bash
# Run the README live-target smoke proof against a local Anvil deployment.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${RUSTYFUZZ_BIN:-$ROOT/target/release/rusty-fuzz}"
export PATH="$HOME/.foundry/bin:$PATH"

if [[ ! -x "$BIN" ]]; then
  echo "Missing RustyFuzz binary: $BIN" >&2
  echo "Build it first: cargo build --release --bin rusty-fuzz" >&2
  exit 1
fi

for tool in anvil forge cast python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Missing required tool: $tool" >&2
    exit 1
  fi
done

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/rustyfuzz-live-smoke.XXXXXX")"
ANVIL_PID=""

cleanup() {
  if [[ -n "$ANVIL_PID" ]] && kill -0 "$ANVIL_PID" 2>/dev/null; then
    kill "$ANVIL_PID" 2>/dev/null || true
    wait "$ANVIL_PID" 2>/dev/null || true
  fi
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

PORT="$(python3 - <<'PY'
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
)"
RPC_URL="http://127.0.0.1:${PORT}"
DEPLOYER="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

mkdir -p "$WORKDIR/src" "$WORKDIR/abi"
cat >"$WORKDIR/foundry.toml" <<'TOML'
[profile.default]
src = "src"
out = "out"
libs = ["lib"]
solc_version = "0.8.20"
evm_version = "cancun"
TOML

cat >"$WORKDIR/src/SmokeTarget.sol" <<'SOL'
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SmokeTarget {
    uint256 public value;
    mapping(address => uint256) public balances;

    event ValueSet(uint256 value);

    function setValue(uint256 newValue) external {
        value = newValue;
        emit ValueSet(newValue);
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "balance");
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
SOL

anvil --host 127.0.0.1 --port "$PORT" --chain-id 31337 >"$WORKDIR/anvil.log" 2>&1 &
ANVIL_PID=$!

ready=0
for _ in $(seq 1 60); do
  if cast block-number --rpc-url "$RPC_URL" >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$ANVIL_PID" 2>/dev/null; then
    break
  fi
  sleep 0.5
done
if [[ "$ready" -ne 1 ]]; then
  echo "Anvil did not start" >&2
  cat "$WORKDIR/anvil.log" >&2 || true
  exit 1
fi

echo "Local Anvil is ready at $RPC_URL"

(
  cd "$WORKDIR"
  forge create src/SmokeTarget.sol:SmokeTarget \
    --rpc-url "$RPC_URL" \
    --from "$DEPLOYER" \
    --unlocked \
    --broadcast
) | tee "$WORKDIR/deploy.log"

ADDRESS="$(awk -F': ' '/Deployed to:/ {print $2}' "$WORKDIR/deploy.log" | tail -n 1 | tr -d '\r')"
if [[ -z "$ADDRESS" ]]; then
  echo "Could not read deployed contract address" >&2
  exit 1
fi

python3 - "$WORKDIR/out/SmokeTarget.sol/SmokeTarget.json" "$WORKDIR/abi/Target.json" <<'PY'
import json
import sys

artifact = json.load(open(sys.argv[1], encoding="utf-8"))
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    json.dump(artifact["abi"], handle, indent=2)
    handle.write("\n")
PY

FORK_BLOCK="$(cast block-number --rpc-url "$RPC_URL")"

cat >"$WORKDIR/config.toml" <<TOML
chain = "evm"
rpc_url = "$RPC_URL"
fork_block = $FORK_BLOCK
timeout_secs = 3600
target_contract = "$ADDRESS"
corpus_dir = "corpus"
report_dir = "reports"
foundry_project = "."
target_abi = "abi/Target.json"
abi_cache_dir = "corpus/abi"
llm_enabled = false
require_rpc_fork = true
allow_synthetic_fallback = false

[hardened_defi]
enabled = true
enable_actor_model = true
enable_economic_delta = true
enable_protocol_invariants = true
enable_exploit_templates = true
TOML

echo "Deployed SmokeTarget at $ADDRESS (block $FORK_BLOCK)"

if ! (
  cd "$WORKDIR"
  RUST_LOG=info \
  RUSTYFUZZ_REQUIRE_RPC_FORK=1 \
  RUSTYFUZZ_TEST_ALLOW_LOOPBACK=1 \
  "$BIN" fuzz \
    --chain evm \
    --contract "$ADDRESS" \
    --campaign-id local-smoke \
    --max-execs 1 \
    --wall-timeout-secs 120 \
    --artifact-limit 4 \
    --require-rpc-fork \
    --no-synthetic-fallback \
    --abi abi/Target.json \
    >smoke.log 2>&1
); then
  echo "Smoke campaign failed. Log:" >&2
  cat "$WORKDIR/smoke.log" >&2 || true
  exit 1
fi

grep -q "Fork setup complete: status=rpc" "$WORKDIR/smoke.log"
grep -q "Target bytecode loading complete: loaded=true" "$WORKDIR/smoke.log"

SUMMARY="$WORKDIR/.rustyfuzz/runs/local-smoke/reports/campaign_summary.json"
if [[ ! -f "$SUMMARY" ]]; then
  echo "Missing campaign summary: $SUMMARY" >&2
  cat "$WORKDIR/smoke.log" >&2 || true
  exit 1
fi

python3 - "$SUMMARY" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    summary = json.load(handle)

checks = {
    "execution_status": summary.get("execution_status") == "executed",
    "total_executions": summary.get("total_executions") == 1,
    "fork_setup_status": summary.get("fork_setup_status") == "rpc",
    "target_bytecode_loaded": summary.get("target_bytecode_loaded") is True,
    "synthetic_non_production_findings": summary.get("synthetic_non_production_findings") == 0,
    "replay_failure_count": summary.get("replay_failure_count") == 0,
}
failed = [name for name, passed in checks.items() if not passed]
if failed:
    raise SystemExit(f"campaign summary checks failed: {', '.join(failed)}")

print(
    "Campaign summary OK: "
    f"execution_status={summary['execution_status']}, "
    f"total_executions={summary['total_executions']}, "
    f"fork_setup_status={summary['fork_setup_status']}, "
    f"target_bytecode_loaded={summary['target_bytecode_loaded']}, "
    f"coverage_edges={summary.get('coverage_edges')}"
)
PY

echo "Smoke proof passed. Summary: $SUMMARY"
