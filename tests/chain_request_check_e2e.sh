#!/usr/bin/env bash
#
# A request from the chain, held to what the contract holds: the two paths the
# worker's check before a claim (`event_monitor::chain_task_mismatch`) and the
# coordinator's report of a failed preparation meet that no other suite drives.
#
# The worker compares every task from the chain with `get_request` at the final
# block and drops one that differs, unclaimed; a dropped task is a request that
# ends at the contract's timeout. So each row here is judged by the completion
# event arriving, with the outcome the row expects, within the wait — never by
# the absence of an error.
#
#   L1  an input over the event's limit (INPUT_DATA_EVENT_THRESHOLD, 10 000
#       bytes): the contract keeps it in its state and the event carries none;
#       the relaying worker reads it from the request, the executing worker
#       compares it with the request. The echo returns the exact input
#   L2  the control just under the limit, carried by the event: the same echo
#   F1  a wasm URL that serves nothing: the preparation fails, and the request
#       is closed with success=false and a reason, from the request the
#       coordinator stored — not left to its timeout
#   F2  a URL that serves the echo's bytes under another build's hash: closed
#       with success=false, the reason naming the hash
#
# Needs: PARENT (signs; key in the keychain). The echo example is the published
# wasm32-wasip2 build on the testnet FastFS (ECHO_HASH, ECHO_URL).
#
# Money: four runs at 0.5 NEAR attached (the input's and the output's storage
# are held and returned; 0.001 is charged).
#
# Run:
#   PARENT=you.testnet ./tests/chain_request_check_e2e.sh --apply
#   ONLY=L1,F1 … --apply

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/hos_common.sh"

PARENT="${PARENT:-}"
ECHO_HASH="${ECHO_HASH:-8477a97944ef3c8d97513584761baadf2e436190e762edbf0c3ce4c288a22fdb}"
ECHO_URL="${ECHO_URL:-https://wasmhub.testnet.fastfs.io/fastfs.testnet/$ECHO_HASH.wasm}"
EVENT_LIMIT=10000
DEPOSIT='0.5 NEAR'
WAIT_POLLS="${WAIT_POLLS:-30}"   # × 6 s: three minutes for a completion event

[[ "${1:-}" == "--apply" ]] || { sed -n '3,33p' "$0" >&2; echo "  Pass --apply to run." >&2; exit 0; }
[[ -n "$PARENT" ]] || { echo "✗ set PARENT" >&2; exit 1; }
hos_require

want() { [[ -z "${ONLY:-}" ]] || [[ ",$ONLY," == *",$1,"* ]]; }

# ── one request, signed by PARENT ────────────────────────────────────────────
#
# request <url> <hash> <input> — sends `request_execution` for a WasmUrl source
# and polls the transaction for the completion event. Sets RUN_OK (true /
# false / absent), RUN_ERR, RUN_OUT (the decoded return value) and RUN_TX.
RUN_OK=""; RUN_ERR=""; RUN_OUT=""; RUN_TX=""
request() {
  local url=$1 hash=$2 input=$3 args out raw="" logs="" ev i
  RUN_OK=absent; RUN_ERR=""; RUN_OUT=""; RUN_TX=""
  args=$(jq -nc --arg u "$url" --arg h "$hash" --arg i "$input" \
    '{source:{WasmUrl:{url:$u, hash:$h, build_target:"wasm32-wasip2"}}, input_data:$i, response_format:"Text",
      resource_limits:{max_instructions:10000000000,max_memory_mb:128,max_execution_seconds:60}}')
  # The send is not waited on: the transaction's last receipt is the yield's
  # callback, and the event is read from the transaction by its id below.
  out=$(near contract call-function as-transaction "$CONTRACT_ID" request_execution \
    json-args "$args" prepaid-gas '300.0 Tgas' attached-deposit "$DEPOSIT" \
    sign-as "$PARENT" network-config "$NETWORK" sign-with-keychain send 2>&1)
  RUN_TX=$(grep -oE 'Transaction ID: *[1-9A-HJ-NP-Za-km-z]{40,50}' <<<"$out" | grep -oE '[1-9A-HJ-NP-Za-km-z]{40,50}' | head -1)
  if [[ -z "$RUN_TX" ]]; then
    note "the request never landed: $(near_why "$out")"
    return 0
  fi
  for i in $(seq 1 "$WAIT_POLLS"); do
    raw=$(curl -sS --max-time 45 "$RPC_URL" -X POST -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg t "$RUN_TX" --arg s "$PARENT" \
        '{jsonrpc:"2.0",id:1,method:"EXPERIMENTAL_tx_status",params:{tx_hash:$t,sender_account_id:$s,wait_until:"FINAL"}}')")
    logs=$(jq -r '[.result.receipts_outcome[]?.outcome.logs[]?] | join("\n")' <<<"$raw" 2>/dev/null)
    grep -q "execution_completed" <<<"$logs" && break
    sleep 6
  done
  ev=$(grep -o 'EVENT_JSON:.*execution_completed.*' <<<"$logs" | sed 's/^EVENT_JSON://' | head -1)
  if [[ -z "$ev" ]]; then
    note "no completion event in $RUN_TX after $((WAIT_POLLS * 6)) s"
    return 0
  fi
  RUN_OK=$(jq -r '.data[0] | if has("success") then (.success|tostring) else "absent" end' <<<"$ev" 2>/dev/null)
  RUN_ERR=$(jq -r '.data[0].error_message // ""' <<<"$ev" 2>/dev/null)
  RUN_OUT=$(jq -r '.result.status.SuccessValue // empty' <<<"$raw" | base64 --decode 2>/dev/null \
    | jq -r 'if type=="string" then . else tostring end' 2>/dev/null)
}

# echo_row <row> <bytes> — the echo of a random input of that many bytes.
echo_row() {
  local row=$1 n=$2 input
  input=$(openssl rand -hex $(( (n + 1) / 2 )) | head -c "$n")
  request "$ECHO_URL" "$ECHO_HASH" "$input"
  if [[ "$RUN_OK" == "absent" ]]; then
    fail "$row ${n}-byte input: no completion event (tx ${RUN_TX:-none}) — a task dropped before its claim ends here"
  elif [[ "$RUN_OK" != "true" ]]; then
    fail "$row ${n}-byte input: the run failed: $(head -c 300 <<<"$RUN_ERR")"
  elif [[ "$RUN_OUT" == "$PARENT said \"$input\" at block "* ]]; then
    pass "$row ${n}-byte input: the echo returned it exactly (tx $RUN_TX)"
  else
    fail "$row ${n}-byte input: the echo does not carry the input (${#RUN_OUT} bytes back): $(head -c 120 <<<"$RUN_OUT")"
  fi
}

# expect_closed <row> <what> <reason-regex> — the request was closed with a
# failure, and the reason says why.
expect_closed() {
  if [[ "$RUN_OK" == "absent" ]]; then
    fail "$1 $2: no completion event (tx ${RUN_TX:-none}) — the request was left to its timeout"
  elif [[ "$RUN_OK" == "true" ]]; then
    fail "$1 $2: the run SUCCEEDED: $(head -c 200 <<<"$RUN_OUT")"
  elif grep -qiE "$3" <<<"$RUN_ERR"; then
    pass "$1 $2: closed with success=false — $(head -c 160 <<<"$RUN_ERR")"
  else
    fail "$1 $2: closed with success=false, but the reason does not say '$3': $(head -c 200 <<<"$RUN_ERR")"
  fi
}

log "requests signed by $PARENT on $CONTRACT_ID; echo $ECHO_HASH"

if want L1; then
  log "L1 an input over the event's limit is read from the request"
  echo_row L1 $((EVENT_LIMIT + 2000))
fi

if want L2; then
  log "L2 the control: an input under the limit travels in the event"
  echo_row L2 $((EVENT_LIMIT - 1000))
fi

if want F1; then
  log "F1 a wasm URL that serves nothing"
  MISSING_HASH=$(openssl rand -hex 32)
  request "${ECHO_URL%/*}/$MISSING_HASH.wasm" "$MISSING_HASH" "f1"
  expect_closed F1 "a URL that serves nothing" "download|fetch|404|not found|unreachable|failed"
fi

if want F2; then
  log "F2 the echo's bytes under another build's hash"
  request "$ECHO_URL" "$(openssl rand -hex 32)" "f2"
  expect_closed F2 "bytes that hash otherwise" "hash"
fi

verdict "chain request check"
