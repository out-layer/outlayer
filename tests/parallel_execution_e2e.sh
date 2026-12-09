#!/usr/bin/env bash
#
# Requests from the chain, many at once: several signers send at the same time,
# and every request is judged on its own completion event.
#
# The requests go in ROUNDS: in each round every signer sends one request and
# all of them are in flight at once; the next round starts when they are all
# answered (one access key cannot sign two transactions at once without a
# nonce clash).
# A request is the echo example run by its URL with an input of its own; the
# worker compares every task with the contract's request before it claims it,
# so a request that is dropped or mixed up with another ends at the contract's
# timeout or carries the wrong text back.
#
# What each request pins:
#   P1  its completion event arrives, with success=true
#   P2  the event names its signer as sender_id
#   P3  the echo carries back exactly this request's input and signer
#
# Needs: SIGNERS, a comma list of accounts with keys in the legacy keychain
# (~0.1 NEAR attached per request, 0.001 charged).
#
# Run:
#   SIGNERS=a.testnet,b.testnet,c.testnet ./tests/parallel_execution_e2e.sh --apply
#   ROUNDS=3 …                                                    # requests per signer (default 2)

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/hos_common.sh"

SIGNERS="${SIGNERS:-}"
ROUNDS="${ROUNDS:-2}"
ECHO_HASH="${ECHO_HASH:-a42ad9cac53669204ab431a52ba1d7314ca8909301106f7cbe64f91e4bf8da1e}"
ECHO_URL="${ECHO_URL:-https://wasmhub.testnet.fastfs.io/fastfs.testnet/$ECHO_HASH.wasm}"

[[ "${1:-}" == "--apply" ]] || { sed -n '3,25p' "$0" >&2; echo "  Pass --apply to run." >&2; exit 0; }
[[ -n "$SIGNERS" ]] || { echo "✗ set SIGNERS (a comma list of accounts)" >&2; exit 1; }
[[ "$ROUNDS" =~ ^[1-9][0-9]*$ ]] || { echo "✗ ROUNDS must be a positive number" >&2; exit 1; }

WORK=$(mktemp -d -t parallel_exec.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
note "RPC: $(rpc_url_public); contract $CONTRACT_ID; echo $ECHO_HASH"

# send <signer> <input> <file> — one request; the CLI's transcript into <file>.
send() {
  local args
  args=$(jq -nc --arg u "$ECHO_URL" --arg h "$ECHO_HASH" --arg i "$2" \
    '{source:{WasmUrl:{url:$u, hash:$h, build_target:"wasm32-wasip1"}}, input_data:$i, response_format:"Text",
      resource_limits:{max_instructions:1000000000,max_memory_mb:128,max_execution_seconds:30}}')
  near contract call-function as-transaction "$CONTRACT_ID" request_execution json-args "$args" \
    prepaid-gas '300.0 Tgas' attached-deposit '0.1 NEAR' \
    sign-as "$1" network-config "$NETWORK" sign-with-legacy-keychain send >"$3" 2>&1
}

IFS=, read -ra ACCOUNTS <<<"$SIGNERS"
log "$ROUNDS rounds of ${#ACCOUNTS[@]} requests at once"
for r in $(seq 1 "$ROUNDS"); do
  pids=()
  for a in "${ACCOUNTS[@]}"; do
    mkdir -p "$WORK/$a"
    printf 'par-%s-%s-%s' "${a%%.*}" "$r" "$(openssl rand -hex 4)" >"$WORK/$a/$r.input"
    send "$a" "$(cat "$WORK/$a/$r.input")" "$WORK/$a/$r.out" </dev/null &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p"; done
done

for a in "${ACCOUNTS[@]}"; do
  for r in $(seq 1 "$ROUNDS"); do
    id="$a #$r"; input=$(cat "$WORK/$a/$r.input"); out="$WORK/$a/$r.out"
    ev=$(grep -o 'EVENT_JSON:.*execution_completed.*' "$out" | sed 's/^EVENT_JSON://' | head -1)
    if [[ -z "$ev" ]]; then
      fail "P1 $id: no completion event — $(near_why "$(cat "$out")")"
      continue
    fi
    ok=$(jq -r '.data[0].success | tostring' <<<"$ev" 2>/dev/null)
    sender=$(jq -r '.data[0].sender_id // ""' <<<"$ev" 2>/dev/null)
    [[ "$ok" == true ]] && pass "P1 $id: completed" \
      || { fail "P1 $id: success=$ok — $(jq -r '.data[0].error_message // ""' <<<"$ev" | head -c 200)"; continue; }
    [[ "$sender" == "$a" ]] && pass "P2 $id: sender_id is the signer" || fail "P2 $id: sender_id '$sender'"
    answer=$(awk '/Function execution return value/{f=1; next} f && /^The "/{exit} f{print}' "$out" \
      | jq -r 'select(. != null) | if type=="string" then . else tostring end' 2>/dev/null)
    if [[ "$answer" == "$a said \"$input\" at block "* ]]; then
      pass "P3 $id: the echo carries this request's input"
    else
      fail "P3 $id: the echo reads '$(head -c 160 <<<"$answer")'"
    fi
  done
done

verdict "parallel execution"
