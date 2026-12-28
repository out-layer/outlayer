#!/usr/bin/env bash
#
# Needs the release v0.2.26-1 or later on the network under test.
#
# A run's guest HTTP and its entry point are held to the worker's per-run
# limits, and a guest that pushes against one ends its own run, never the
# worker. Against the DEPLOYED worker and contract, through tests/limits-probe
# (a wasm32-wasip2 component) and tests/limits-probe/p1-start-wait.wat (a
# wasm32-wasip1 module), both from FastFS URLs, each run requested on chain at
# the exact estimate.
#
#   W1  a body gets 16 × 4096-byte blocking-write-and-flush BEFORE `handle`
#       → the writes finish and the run succeeds (16 flushed writes fit a body
#       before `handle`)
#   W2  W1's POST to httpbin.org/post is answered 200 with the 65 536 bytes
#       echoed (skipped when httpbin.org itself does not answer)
#   W3  `fields.from-list` of 32 768 distinct names → the run FAILS with the
#       neutral "a host call made by the guest could not be completed", and
#       nothing of the panic's own text
#   W4  W3 is billed what it consumed: fewer instructions than its limit, the
#       charge the formula on them, the rest refunded (no penalty)
#   W5  a normal run right after W3 succeeds; with PSQL_CMD, on the worker
#       that ran W3
#   W6  a request to a 300-byte host → refused "over the 253-byte limit";
#       a 253-byte host is not refused by that rule
#   W7  2 000 requests to 4 invented 300-byte hosts → every one refused, none
#       answered, and the run finishes and succeeds
#   W8  (ADMIN_TOKEN) the egress audit holds ONE entry per W7 host, refused,
#       `count` 500, `dropped_records` 0, all of one job; W6's host one entry
#       of `count` 1
#   W9  hosts that resolve to fec0::1, 2002:a9fe:a9fe::1 and
#       ::ffff:0:a9fe:a9fe (sslip.io names), and 169.254.169.254 → each refused
#       as a private destination
#   W10 the same three as IPv6 literals (`http://[fec0::1]/`) → each refused,
#       none answered; a refusal that is not the private-destination one is a
#       FINDING (the literal never reached the address check)
#   W11 a wasip1 module whose START function waits 600 s in `poll_oneoff`,
#       max_execution_seconds 5 → ends as the timeout penalty: the message
#       says so, time_ms 5–10 s, instructions = max_instructions, charge the
#       formula on them
#   W12 200 outgoing bodies never handed to `handle`, each written as far as
#       `check-write` permits (one 16 MiB guest buffer), all kept alive → the
#       run finishes; the first bodies are granted 1 MiB writes while their
#       shares (19 MiB + 408 KiB each) fit the run's 64 MiB budget, the rest
#       4 KiB; the bytes accepted are at most the budget plus 200 × 17 × 4 KiB,
#       never 200 × 17 × 1 MiB; then a normal run succeeds
#   W13 `resources 1100`: 1 100 `fields` kept alive → the run traps on the
#       table's bound of 1 000 resources (fewer than 1 000 held, from its
#       stderr), a failure that names no worker internals; then a normal run
#       succeeds
#   W14 one `fields` grown past 64 KiB by 1 KiB appends → the run traps at the
#       append that would pass 65 536 counted bytes; 60 such appends (63 877
#       counted) succeed; then a normal run succeeds
#   W15 a wasip1 module whose START function burns ~250 M instructions then
#       executes `unreachable` → a failure billed what it consumed: no
#       "(penalty)", instructions ≈ 250 M (not max_instructions, as W11's
#       penalty), the charge the formula on them; then a normal run succeeds
#   W16 one 16 MiB upload, handed to `handle` first, then written in the
#       grants `check-write` gives → every grant is 1 MiB (a body within the
#       run's budget), all 16 777 216 bytes go out, and ptsv3.com, which reads
#       a body whole before it answers, answers 200
#   W17 the worst a run holds at once: 960 MiB of its own memory touched, then
#       200 unsent bodies on top → the run finishes, the bodies held to the
#       budget as in W12, and a normal run succeeds on the same worker. Only
#       with WORST_CASE=1: on a worker CVM smaller than the run's memory plus
#       what its HTTP holds (2 GiB for 1024 MB a run) it ends the worker
#   W18 tests/limits-probe/p1-three-memories.wat: a wasip1 module with three
#       linear memories, each grown until refused and filled whole → the run
#       succeeds and prints `bounded` (their pages add up to at most the run's
#       1024 MiB); then a normal run succeeds on the same worker. Only with
#       WORST_CASE=1, as W17
#   After each of W12–W15, W17 and W18 a normal run succeeds; with PSQL_CMD, on the worker
#   that ran the probe (up to three runs, the queue picks either executor)
#
# Run (testnet; spends up to three FastFS uploads, up to nineteen runs at the
# estimate of 1e9 instructions and 30 s — W11 at 5 s — and their gas, from
# OWNER; W1 sends 64 KiB to httpbin.org and W16 16 MiB to ptsv3.com from the
# worker):
#   ./tests/worker_limits_e2e.sh                     # the plan, nothing sent
#   set -a; source scripts/.env; set +a; ADMIN_TOKEN="$ADMIN_BEARER_TOKEN_TESTNET" \
#     ./tests/worker_limits_e2e.sh --apply
#   OWNER=…      the signer (default outlayer-alice.testnet; legacy keychain)
#   BUDGET_MB    the bodies' budget W12 expects (default 64: the worker's
#                OUTGOING_BODIES_BUDGET_BYTES, whatever the run's memory limit)
#   ADMIN_TOKEN  the coordinator's admin bearer, for W8 (skipped without it)
#   PSQL_CMD     one-statement SQL on the coordinator's host, for the worker
#                of W5 and of the run after each of W12–W15
#   ONLY=W1,W3   a subset (ids of the runs: W1 runs W1–W2, W3 runs W3–W5,
#                W6, W7 runs W7–W8, W9, W10, W11, W12, W13, W14, W15, W16, W17)
#   WORST_CASE=1 runs W17 and W18 as well (not part of the default set)

set -uo pipefail

APPLY=false
[[ "${1:-}" == "--apply" ]] && APPLY=true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/hos_common.sh"   # NETWORK, CONTRACT_ID, COORDINATOR_URL, keyed RPC_URL, pass/fail/skip/finding/verdict, fastfs_upload, sql
source "$SCRIPT_DIR/lib/near_sign.sh"    # near_why

[[ "$NETWORK" == testnet ]] || { echo "✗ this suite runs on testnet only (NETWORK=$NETWORK)" >&2; exit 1; }

OWNER="${OWNER:-outlayer-alice.testnet}"
ADMIN_TOKEN="${ADMIN_TOKEN:-}"
ONLY="${ONLY:-}"
PROBE_DIR="$SCRIPT_DIR/limits-probe"
PROBE_WASM="$PROBE_DIR/target/wasm32-wasip2/release/limits-probe.wasm"
P1_WAT="$PROBE_DIR/p1-start-wait.wat"
P1_BURN_WAT="$PROBE_DIR/p1-start-burn.wat"
P1_MEMS_WAT="$PROBE_DIR/p1-three-memories.wat"
BUDGET_MB="${BUDGET_MB:-64}"
CREDS_DIR="$HOME/.near-credentials/$NETWORK"
ECHO_URL="https://httpbin.org/post"
NONCE="lp$(date +%s)$RANDOM"

# The private destinations of W9 (names that resolve to them) and W10 (literals).
PRIVATE_NAMES=(fec0--1.sslip.io 2002-a9fe-a9fe--1.sslip.io 0--ffff-0-a9fe-a9fe.sslip.io)
PRIVATE_ADDRS=(fec0::1 2002:a9fe:a9fe::1 ::ffff:0:a9fe:a9fe)

HOST_PANIC_REASON="a host call made by the guest could not be completed"

if [[ "$APPLY" != true ]]; then
  cat >&2 <<PLAN
  (dry-run) contract $CONTRACT_ID on $NETWORK, coordinator $COORDINATOR_URL, RPC $(rpc_url_public), signer $OWNER
  ADMIN_TOKEN $([[ -n "$ADMIN_TOKEN" ]] && echo "present (W8 runs)" || echo "absent (W8 skips)"), PSQL_CMD $([[ -n "${PSQL_CMD:-}" ]] && echo present || echo "absent (W5 does not compare workers)")
  W1  16 × 4096-byte blocking-write-and-flush before handle → writes finish, run succeeds
  W2  W1's POST to $ECHO_URL answered 200 with 65536 bytes echoed
  W3  fields.from-list of 32768 distinct names → run fails, neutral host-call error
  W4  W3 billed what it consumed, no penalty
  W5  a normal run right after W3 succeeds (same worker, with PSQL_CMD)
  W6  300-byte host refused over the 253-byte limit; 253-byte host not refused by it
  W7  2000 requests over 4 invented 300-byte hosts → all refused, run finishes
  W8  egress audit: one entry per host, count 500, dropped_records 0, one job
  W9  ${PRIVATE_NAMES[*]} and 169.254.169.254 → refused as private
  W10 [${PRIVATE_ADDRS[0]}] [${PRIVATE_ADDRS[1]}] [${PRIVATE_ADDRS[2]}] literals → refused
  W11 wasip1 start function waits in poll_oneoff, max_execution_seconds 5 → timeout penalty
  W12 200 unsent bodies written to check-write's grant → run finishes, accepted ≤ ${BUDGET_MB} MiB + 200×17×4 KiB
  W13 1100 live fields → run traps on the 1000-resource bound
  W14 a fields past 64 KiB → traps; one of 60 × 1 KiB values succeeds
  W15 wasip1 start function burns ~250M instructions then traps → billed what it consumed, no penalty
  W16 one 16 MiB upload → 1 MiB grants, all 16777216 bytes sent, ptsv3.com answers 200
  W17 960 MiB touched + 200 unsent bodies → run finishes, worker alive (only with WORST_CASE=1)
  W18 three memories grown until refused and filled → 'bounded', worker alive (only with WORST_CASE=1)
  Pass --apply to run them.
PLAN
  [[ "$(rpc_url_public)" == *"(keyed)"* ]] || { echo "✗ the RPC is not keyed: set FASTNEAR_API_KEY or near-cli's keyed rpc_url" >&2; exit 1; }
  exit 0
fi

# A keyed RPC or nothing: the unkeyed host's timeouts read like product failures.
[[ "$(rpc_url_public)" == *"(keyed)"* ]] || { echo "✗ the RPC is not keyed: set FASTNEAR_API_KEY or near-cli's keyed rpc_url" >&2; exit 1; }
note "RPC: $(rpc_url_public)"
for tool in near jq curl outlayer cargo shasum python3 wasm-tools; do command -v "$tool" >/dev/null || { echo "✗ missing $tool" >&2; exit 1; }; done
[[ -f "$CREDS_DIR/$OWNER.json" ]] || { echo "✗ creds missing: $CREDS_DIR/$OWNER.json" >&2; exit 1; }

OL_HOME=$(mktemp -d -t worker_limits_ol.XXXXXX)
trap 'rm -rf "$OL_HOME"' EXIT

wanted() { [[ -z "$ONLY" ]] || [[ ",$ONLY," == *",$1,"* ]]; }

# ── helpers ──────────────────────────────────────────────────────────────────

# The keyed RPC URL reaches curl on stdin, never on a command line.
rpc_post() { # rpc_post <json-body>
  printf 'url = "%s"\n' "$RPC_URL" | curl -sS --max-time 60 -K - -X POST \
    -H 'Content-Type: application/json' --data-binary "$1" 2>/dev/null
}
view() { # view <method> <args-json> — the decoded result, or empty
  rpc_post "$(jq -nc --arg a "$CONTRACT_ID" --arg m "$1" --arg g "$(printf '%s' "$2" | base64 | tr -d '\n')" \
    '{jsonrpc:"2.0",id:1,method:"query",params:{request_type:"call_function",finality:"final",account_id:$a,method_name:$m,args_base64:$g}}')" \
    | jq -r 'if .result.result then (.result.result | implode) else empty end' 2>/dev/null
}
call() { # call <method> <args-json> <deposit-yocto> — the whole transcript, never printed
  local out i
  for i in 1 2 3; do
    out=$(near contract call-function as-transaction "$CONTRACT_ID" "$1" json-args "$2" \
      prepaid-gas '300.0 Tgas' attached-deposit "$3 yoctoNEAR" sign-as "$OWNER" network-config "$NETWORK" \
      sign-with-legacy-keychain send 2>&1)
    grep -qE 'Transaction nonce .* must be|InvalidNonce|Transaction has expired' <<<"$out" || break
    sleep $((i * 3))
  done
  printf '%s\n' "$out"
}
tx_of() { grep -oE 'Transaction ID: *[1-9A-HJ-NP-Za-km-z]{40,50}' <<<"$1" | grep -oE '[1-9A-HJ-NP-Za-km-z]{40,50}' | head -1; }
# The reason a CLI call failed, safe to print (lib/near_sign.sh): never the raw output.
why_of() { near_why "$1"; }
py() { python3 -c "$@"; }

limits() { # limits <max_execution_seconds>
  jq -nc --argjson t "$1" '{max_instructions:1000000000, max_memory_mb:128, max_execution_seconds:$t}'
}

# run <source-json> <max_execution_seconds> <input> — admits one request at the
# exact estimate and waits for its settlement. Sets PAY, LIMITS, TX, ADMIT_ERR
# (a refused admission), EV (the execution_completed data), OUT (the guest's
# text), BACK (the transfer to OWNER in the admission tx's receipts), RID (the
# request id).
run() {
  local out res i args
  LIMITS=$(limits "$2")
  PAY=$(view estimate_execution_cost "$(jq -nc --argjson l "$LIMITS" '{resource_limits:$l}')" | tr -d '"')
  EV=""; OUT=""; BACK=""; ADMIT_ERR=""; RID=""; res=""
  [[ "$PAY" =~ ^[0-9]+$ ]] || { ADMIT_ERR="estimate_execution_cost answered '${PAY:0:80}'"; return 0; }
  args=$(jq -nc --argjson s "$1" --argjson l "$LIMITS" --arg i "$3" \
    '{source:$s, resource_limits:$l, input_data:$i, response_format:"Text"}')
  out=$(call request_execution "$args" "$PAY")
  TX=$(tx_of "$out")
  if [[ -z "$TX" ]] || ! grep -q 'execution_requested' <<<"$out"; then
    ADMIT_ERR=$(why_of "$out")
    return 0
  fi
  # Bounded by the clock, not only by the polls: a tx whose run never settles
  # (its worker died mid-run) holds each FINAL poll until the RPC's own timeout.
  local deadline=$((SECONDS + 420))
  for i in $(seq 1 40); do
    (( SECONDS > deadline )) && break
    res=$(rpc_post "$(jq -nc --arg t "$TX" --arg s "$OWNER" \
      '{jsonrpc:"2.0",id:1,method:"EXPERIMENTAL_tx_status",params:{tx_hash:$t,sender_account_id:$s,wait_until:"FINAL"}}')")
    EV=$(jq -c '[.result.receipts_outcome[]?.outcome.logs[]? | select(startswith("EVENT_JSON:")) | ltrimstr("EVENT_JSON:")
                 | (try fromjson catch empty) | select(.event == "execution_completed") | .data[0]] | first // empty' <<<"$res" 2>/dev/null)
    [[ -n "$EV" ]] && break
    (( i % 6 == 0 )) && note "still waiting for the run… ~$((i*10))s"
    sleep 10
  done
  RID=$(jq -r '[.result.receipts_outcome[]?.outcome.logs[]? | select(startswith("EVENT_JSON:")) | ltrimstr("EVENT_JSON:")
               | (try fromjson catch empty) | select(.event == "execution_requested") | .data[0].request_data
               | (try fromjson catch empty) | .request_id] | first // empty' <<<"$res" 2>/dev/null)
  OUT=$(jq -r '.result.status.SuccessValue // empty | @base64d' <<<"$res" 2>/dev/null | jq -r 'if type=="string" then . else tostring end' 2>/dev/null)
  BACK=$(jq -r --arg c "$CONTRACT_ID" --arg o "$OWNER" '[.result.receipts[]? | select(.predecessor_id == $c and .receiver_id == $o)
           | .receipt.Action.actions[]? | select(.Transfer) | .Transfer.deposit] | first // empty' <<<"$res" 2>/dev/null)
}
ev() { jq -r "$1 | if . == null then \"\" else tostring end" <<<"${EV:-null}"; }
out_field() { grep -oE "(^| )$1=[^ ]*" <<<"$OUT" | head -1 | sed -E "s/^ ?$1=//"; }
out_line() { grep -E "^$1 " <<<"$OUT" | head -1 | cut -d' ' -f2-; }
admitted() { # admitted <label> — false (and a FAIL) when the request never ran
  if [[ -n "$ADMIT_ERR" ]]; then fail "$1 not admitted: $ADMIT_ERR"; return 1; fi
  if [[ -z "$EV" ]]; then
    fail "$1 never settled in 7 min (tx $TX): a run whose worker died mid-run settles only at the contract's timeout"
    return 1
  fi
  return 0
}

# The charge the contract applies: base + ⌊instructions / 1M⌋ × per-M +
# time_ms × per-ms + compile_ms × per-compile-ms, capped at the payment.
expected_charge() {
  py 'import json,sys
p=json.loads(sys.argv[1]); r=json.loads(sys.argv[2]); pay=int(sys.argv[3])
c=int(p[0])+(int(r["instructions"])//1000000)*int(p[1])+int(r["time_ms"])*int(p[2])+int(r.get("compile_time_ms") or 0)*int(p[3])
print(min(c,pay))' "$PRICING" "$(ev .resources_used)" "$PAY"
}
check_charge() { # check_charge <label> — charge = the formula on what was reported, the rest refunded
  local want rest
  want=$(expected_charge)
  [[ "$(ev .payment_charged)" == "$want" ]] && pass "$1 charged $want = the formula on what it reported" \
    || fail "$1 charged $(ev .payment_charged), the formula gives $want ($(ev .resources_used))"
  rest=$(py 'import sys; print(int(sys.argv[1])-int(sys.argv[2]))' "$PAY" "$want")
  if [[ "$rest" == "0" ]]; then
    [[ -z "$BACK" ]] && pass "$1 nothing to refund" || fail "$1 refunded $BACK with nothing left"
  else
    [[ "$BACK" == "$rest" && "$(ev .payment_refunded)" == "$rest" ]] && pass "$1 refunded $rest = payment − charge" \
      || fail "$1 refunded ${BACK:-nothing} (event $(ev .payment_refunded)), expected $rest"
  fi
}
worker_of() { # worker_of <request id> — the executor that ran it, from the jobs table
  sql_row "SELECT worker_id FROM jobs WHERE request_id = $1 AND job_type = 'execute' ORDER BY job_id DESC LIMIT 1"
}
# alive <label> — a normal run right after a probe that pushed the worker
# succeeds; with PSQL_CMD, on the worker that ran the probe (request PROBE_RID):
# up to three runs, as the queue gives a job to either executor.
alive() {
  local wp wa k
  wp=""
  [[ -n "${PSQL_CMD:-}" && -n "${PROBE_RID:-}" ]] && sql_alive && wp=$(worker_of "$PROBE_RID")
  for k in 1 2 3; do
    log "$1 a normal run right after (try $k)"
    run "$SOURCE" 30 "ping"
    admitted "$1" && succeeded "$1" || return 0
    [[ "$OUT" == *pong* ]] || { fail "$1 succeeded but answered '${OUT:0:120}'"; return 0; }
    if [[ -z "$wp" ]]; then
      pass "$1 the next run answered '${OUT:0:20}'"
      note "$1 which worker ran each is not compared (needs PSQL_CMD and the probe's request id)"
      return 0
    fi
    wa=$(worker_of "$RID")
    if [[ "$wa" == "$wp" ]]; then
      pass "$1 the next run answered '${OUT:0:20}' on the worker that ran the probe (${wp: -12})"
      return 0
    fi
    note "$1 the ping ran on ${wa: -12}, the probe on ${wp: -12}"
  done
  skip "$1 three pings ran on another worker than the probe's (${wp: -12}): that worker is not shown alive"
}
# A failure that carries worker internals: a panic's text or a source path.
leaks_internals() { grep -qiE 'panicked|\.rs:[0-9]|HeaderMap|capacity overflow' <<<"$1"; }
succeeded() { # succeeded <label> — the run succeeded; FAIL with its error otherwise
  [[ "$(ev .success)" == "true" ]] && return 0
  fail "$1 success=$(ev .success) err='$(ev .error_message | head -c 200)'"; return 1
}

# The host the probe names for <len> bytes, `<nonce>-h<k>-` then labels of at
# most 60 bytes then `.example` — the probe's own `long_host`, byte for byte.
long_host() { # long_host <len> <k>
  py 'import sys
n, nonce, k = int(sys.argv[1]), sys.argv[2], sys.argv[3]
host = f"{nonce}-h{k}-"; fill = max(0, n - (len(host) + 8)); label = len(host)
for _ in range(fill):
    if label >= 60: host += "."; label = 0
    else: host += "a"; label += 1
if host.endswith("."): host = host[:-1] + "a"
print(host + ".example")' "$1" "$NONCE" "$2"
}

# The admin bearer reaches curl on stdin, never on a command line.
admin_get() { # admin_get <path-and-query>
  printf 'header = "Authorization: Bearer %s"\n' "$ADMIN_TOKEN" | curl -sS --max-time 30 -K - "$COORDINATOR_URL$1" 2>/dev/null
}

# ── setup: build, upload ─────────────────────────────────────────────────────

log "setup: limits-probe (wasm32-wasip2) and p1-start-wait (wasm32-wasip1), uploaded as $OWNER; nonce $NONCE"
(cd "$PROBE_DIR" && CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo build --release --target wasm32-wasip2 --quiet) \
  || { echo "✗ limits-probe build failed" >&2; exit 1; }
P1_WASM="$OL_HOME/p1-start-wait.wasm"
wasm-tools parse "$P1_WAT" -o "$P1_WASM" && wasm-tools validate "$P1_WASM" || { echo "✗ p1-start-wait did not assemble" >&2; exit 1; }
P1_BURN_WASM="$OL_HOME/p1-start-burn.wasm"
wasm-tools parse "$P1_BURN_WAT" -o "$P1_BURN_WASM" && wasm-tools validate "$P1_BURN_WASM" || { echo "✗ p1-start-burn did not assemble" >&2; exit 1; }
P1_MEMS_WASM="$OL_HOME/p1-three-memories.wasm"
wasm-tools parse "$P1_MEMS_WAT" -o "$P1_MEMS_WASM" && wasm-tools validate "$P1_MEMS_WASM" || { echo "✗ p1-three-memories did not assemble" >&2; exit 1; }
HASH=$(shasum -a 256 "$PROBE_WASM" | cut -d' ' -f1)
P1_HASH=$(shasum -a 256 "$P1_WASM" | cut -d' ' -f1)
mkdir -p "$OL_HOME/$NETWORK" && chmod 700 "$OL_HOME"
( umask 077; jq --arg c "$CONTRACT_ID" --arg a "$OWNER" '{account_id:$a, public_key, private_key, contract_id:$c, auth_type:"near_key"}' \
    "$CREDS_DIR/$OWNER.json" > "$OL_HOME/$NETWORK/credentials.json" )
export OUTLAYER_HOME="$OL_HOME"
URL=$(fastfs_upload "$PROBE_WASM" "$HASH") || { echo "✗ limits-probe never served its bytes from FastFS" >&2; exit 1; }
note "limits-probe $HASH at $URL"
SOURCE=$(jq -nc --arg u "$URL" --arg h "$HASH" '{WasmUrl:{url:$u, hash:$h, build_target:"wasm32-wasip2"}}')
if wanted W11; then
  P1_URL=$(fastfs_upload "$P1_WASM" "$P1_HASH") || { echo "✗ p1-start-wait never served its bytes from FastFS" >&2; exit 1; }
  note "p1-start-wait $P1_HASH at $P1_URL"
  P1_SOURCE=$(jq -nc --arg u "$P1_URL" --arg h "$P1_HASH" '{WasmUrl:{url:$u, hash:$h, build_target:"wasm32-wasip1"}}')
fi
if wanted W15; then
  P1_BURN_HASH=$(shasum -a 256 "$P1_BURN_WASM" | cut -d' ' -f1)
  P1_BURN_URL=$(fastfs_upload "$P1_BURN_WASM" "$P1_BURN_HASH") || { echo "✗ p1-start-burn never served its bytes from FastFS" >&2; exit 1; }
  note "p1-start-burn $P1_BURN_HASH at $P1_BURN_URL"
  P1_BURN_SOURCE=$(jq -nc --arg u "$P1_BURN_URL" --arg h "$P1_BURN_HASH" '{WasmUrl:{url:$u, hash:$h, build_target:"wasm32-wasip1"}}')
fi
if [[ "${WORST_CASE:-}" == 1 ]] && wanted W18; then
  P1_MEMS_HASH=$(shasum -a 256 "$P1_MEMS_WASM" | cut -d' ' -f1)
  P1_MEMS_URL=$(fastfs_upload "$P1_MEMS_WASM" "$P1_MEMS_HASH") || { echo "✗ p1-three-memories never served its bytes from FastFS" >&2; exit 1; }
  note "p1-three-memories $P1_MEMS_HASH at $P1_MEMS_URL"
  P1_MEMS_SOURCE=$(jq -nc --arg u "$P1_MEMS_URL" --arg h "$P1_MEMS_HASH" '{WasmUrl:{url:$u, hash:$h, build_target:"wasm32-wasip1"}}')
fi
PRICING=$(view get_pricing '{}')
[[ -n "$PRICING" ]] || { echo "✗ get_pricing answered nothing" >&2; exit 1; }
note "pricing $PRICING"

# ── W1–W2: a body written before `handle` ────────────────────────────────────

if wanted W1; then
  log "W1 16 × 4096-byte blocking-write-and-flush before handle, then POST $ECHO_URL"
  run "$SOURCE" 30 "body16 $ECHO_URL"
  if admitted W1 && succeeded W1; then
    if [[ "$(out_field write_phase)" == done && "$(out_field writes)" == 16 ]]; then
      pass "W1 the 16 flushed writes finished before handle and the run succeeded"
    else
      fail "W1 the write phase: '${OUT:0:200}'"
    fi
    PST=$(out_field post_status); PERR=$(grep -oE 'post_error=.*' <<<"$OUT" | head -1)
    if [[ "$PST" == 200 && "$(out_field echoed)" == 65536 ]]; then
      pass "W2 httpbin.org answered 200 with the 65536 bytes echoed"
    elif [[ "$PST" == 200 ]]; then
      fail "W2 httpbin.org answered 200 but echoed $(out_field echoed) bytes of 'a', not 65536: the body did not arrive whole"
    elif [[ "$PST" =~ ^5[0-9][0-9]$ ]] || grep -qiE 'dns|ConnectionRefused|ConnectionTimeout|ConnectionReadTimeout|TlsProtocol|ConnectionTerminated' <<<"$PERR"; then
      skip "W2 httpbin.org did not answer (status ${PST:-none}, ${PERR:-no error}) — the network half judged nothing"
    else
      fail "W2 the POST: status ${PST:-none}, ${PERR:-no error}"
    fi
  else
    skip "W2 W1 did not run"
  fi
fi

# ── W3–W5: a host call that panics ends the run, not the worker ──────────────

if wanted W3; then
  log "W3 fields.from-list of 32768 distinct names"
  run "$SOURCE" 30 "fields 32768"
  if admitted W3; then
    ERR=$(ev .error_message)
    if [[ "$(ev .success)" == "false" && "$ERR" == *"$HOST_PANIC_REASON"* ]]; then
      pass "W3 failed with the neutral reason: $(head -c 160 <<<"$ERR")"
    else
      fail "W3 success=$(ev .success) out='${OUT:0:120}' err='$(head -c 200 <<<"$ERR")', expected a failure naming '$HOST_PANIC_REASON'"
    fi
    if grep -qiE 'capacity|HeaderMap|panicked|\.rs:[0-9]' <<<"$ERR"; then
      fail "W3 the caller's error carries the panic's own text: $(head -c 200 <<<"$ERR")"
    else
      pass "W3 the caller's error carries nothing of the panic's text"
    fi
    INSTR=$(ev .resources_used.instructions)
    if [[ "$INSTR" =~ ^[0-9]+$ ]] && (( INSTR > 0 && INSTR < 1000000000 )); then
      pass "W4 billed what it consumed: $INSTR instructions, under the 1e9 limit (no penalty)"
    else
      fail "W4 reports '${INSTR:-nothing}' instructions; a panic is billed what it consumed, never the limit"
    fi
    check_charge W4
    W3_RID="$RID"

    log "W5 a normal run right after W3"
    run "$SOURCE" 30 "ping"
    if admitted W5 && succeeded W5; then
      [[ "$OUT" == *pong* ]] && pass "W5 the next run succeeded: '${OUT:0:40}'" || fail "W5 succeeded but answered '${OUT:0:120}'"
      if [[ -n "${PSQL_CMD:-}" && -n "$W3_RID" && -n "$RID" ]] && sql_alive; then
        WK3=$(sql_row "SELECT worker_id FROM jobs WHERE request_id = $W3_RID AND job_type = 'execute' ORDER BY job_id DESC LIMIT 1")
        WK5=$(sql_row "SELECT worker_id FROM jobs WHERE request_id = $RID AND job_type = 'execute' ORDER BY job_id DESC LIMIT 1")
        if [[ -n "$WK3" && "$WK3" == "$WK5" ]]; then pass "W5 on the worker that ran W3 ($WK3)"
        elif [[ -n "$WK3" && -n "$WK5" ]]; then skip "W5 ran on $WK5, W3 on $WK3: the same worker is not shown alive this time — run W3 again"
        else fail "W5 the jobs of requests $W3_RID / $RID have no worker_id"; fi
      else
        note "W5 which worker ran each is not compared (needs PSQL_CMD and both request ids)"
      fi
    fi
  fi
fi

# ── W6–W8: hosts past a DNS name's length, and the audit of many refusals ────

if wanted W6; then
  log "W6 a 300-byte host and a 253-byte host"
  run "$SOURCE" 30 "host $NONCE 300 253"
  if admitted W6 && succeeded W6; then
    R300=$(grep -oE '^H300 .*' <<<"$OUT" | head -1); R253=$(grep -oE '^H253 .*' <<<"$OUT" | head -1)
    [[ "$R300" == *"refused="*"over the 253-byte limit"* ]] && pass "W6 the 300-byte host is refused: ${R300:0:140}" \
      || fail "W6 the 300-byte host: '${R300:-no line}'"
    if [[ "$R253" == *"refused="* && "$R253" != *"-byte limit"* ]]; then pass "W6 the 253-byte host passes the length rule (refused later: ${R253:0:120})"
    elif [[ "$R253" == *"status="* ]]; then pass "W6 the 253-byte host passes the length rule (answered)"
    else fail "W6 the 253-byte host: '${R253:-no line}'"; fi
  fi
fi

if wanted W7; then
  log "W7 2000 requests over 4 invented 300-byte hosts"
  run "$SOURCE" 60 "flood 2000 4 $NONCE"
  W7_DONE=false
  if admitted W7 && succeeded W7; then
    FIRST=$(grep -oE 'first=.*' <<<"$OUT" | head -1)
    if [[ "$(out_field requests)" == 2000 && "$(out_field refused)" == 2000 && "$(out_field answered)" == 0 \
          && "$FIRST" == *"over the 253-byte limit"* ]]; then
      pass "W7 2000 refused, none answered, the run finished in $(ev .resources_used.time_ms) ms: ${FIRST:6:100}"
      W7_DONE=true
    else
      fail "W7 '${OUT:0:200}'"
    fi
  fi

  if [[ -z "$ADMIN_TOKEN" ]]; then
    skip "W8 the egress audit — set ADMIN_TOKEN"
  elif [[ "$W7_DONE" != true ]]; then
    skip "W8 W7 did not finish"
  else
    log "W8 the egress audit of W7 (and W6)"
    JOBS=()
    for k in 0 1 2 3; do
      H=$(long_host 300 "$k" | head -c 253)
      A=""
      for _ in 1 2 3 4 5 6; do
        A=$(admin_get "/admin/egress-audit?host=$H&limit=50")
        [[ "$(jq -r '.total // 0' <<<"$A" 2>/dev/null)" -gt 0 ]] 2>/dev/null && break
        sleep 5
      done
      if ! jq -e '.attempts' <<<"$A" >/dev/null 2>&1; then
        fail "W8 host $k: /admin/egress-audit answered '$(head -c 120 <<<"$A")'"; continue
      fi
      ROW=$(jq -c '[.total, (.attempts[0] | .allowed, .count, .dropped_records, .job_id)]' <<<"$A")
      if [[ "$ROW" == "[1,false,500,0,"* ]]; then pass "W8 host $k: one entry, refused, count 500, dropped_records 0"
      else fail "W8 host $k: [total, allowed, count, dropped_records, job] = $ROW, expected [1,false,500,0,…]"; fi
      JOBS+=("$(jq -r '.attempts[0].job_id // empty' <<<"$A")")
    done
    if (( ${#JOBS[@]} == 4 )) && [[ -n "${JOBS[0]}" && "${JOBS[0]}" == "${JOBS[1]}" && "${JOBS[0]}" == "${JOBS[2]}" && "${JOBS[0]}" == "${JOBS[3]}" ]]; then
      pass "W8 the four entries are one job's (${JOBS[0]}): 2000 requests in 4 entries"
    else
      fail "W8 the entries' jobs: ${JOBS[*]:-none}"
    fi
    if wanted W6; then
      A=$(admin_get "/admin/egress-audit?host=$(long_host 300 300 | head -c 253)&limit=50")
      ROW=$(jq -c '[.total, (.attempts[0] | .allowed, .count)]' <<<"$A" 2>/dev/null)
      [[ "$ROW" == "[1,false,1]" ]] && pass "W8 W6's 300-byte host: one refused entry of count 1" \
        || fail "W8 W6's 300-byte host: [total, allowed, count] = ${ROW:-unreadable}, expected [1,false,1]"
    fi
  fi
fi

# ── W9–W10: private destinations ─────────────────────────────────────────────

if wanted W9; then
  log "W9 names that resolve to private IPv6 forms, and the metadata address"
  URLS=""; for n in "${PRIVATE_NAMES[@]}"; do URLS+=" http://$n/"; done
  run "$SOURCE" 30 "fetch$URLS http://169.254.169.254/latest/meta-data/"
  if admitted W9 && succeeded W9; then
    i=0
    for target in "${PRIVATE_ADDRS[@]}" 169.254.169.254; do
      R=$(out_line "R$i"); i=$((i+1))
      if [[ "$R" == *"destination blocked: internal/private/link-local address"* ]]; then
        pass "W9 $target refused as a private destination"
      elif [[ "$R" == *"dns resolution failed"* && "$target" != 169.254.169.254 ]]; then
        skip "W9 $target: its sslip.io name did not resolve from the worker (${R:0:100}) — judged nothing"
      else
        fail "W9 $target: '${R:-no line}', expected 'destination blocked: internal/private/link-local address'"
      fi
    done
  fi
fi

if wanted W10; then
  log "W10 the same addresses as IPv6 literals"
  URLS=""; for a in "${PRIVATE_ADDRS[@]}"; do URLS+=" http://[$a]/"; done
  run "$SOURCE" 30 "fetch$URLS"
  if admitted W10 && succeeded W10; then
    i=0
    for target in "${PRIVATE_ADDRS[@]}"; do
      R=$(out_line "R$i"); i=$((i+1))
      if [[ "$R" == *"destination blocked: internal/private/link-local address"* ]]; then
        pass "W10 [$target] refused as a private destination"
      elif [[ "$R" == refused=* ]]; then
        pass "W10 [$target] refused, never answered"
        finding "W10 [$target] is refused before the address check, not as private: ${R:0:120}"
      else
        fail "W10 [$target]: '${R:-no line}', expected a refusal"
      fi
    done
  fi
fi

# ── W11: a start function that waits ─────────────────────────────────────────

if wanted W11; then
  log "W11 a wasip1 start function waits 600 s in poll_oneoff, max_execution_seconds 5"
  run "$P1_SOURCE" 5 ""
  if admitted W11; then
    ERR=$(ev .error_message); T=$(ev .resources_used.time_ms); INSTR=$(ev .resources_used.instructions)
    if [[ "$(ev .success)" == "false" && "$ERR" == *"timed out after 5 seconds (penalty)"* ]]; then
      pass "W11 ended as the timeout penalty: $(head -c 120 <<<"$ERR")"
    else
      fail "W11 success=$(ev .success) err='$(head -c 200 <<<"$ERR")', expected 'timed out after 5 seconds (penalty)'"
    fi
    if [[ "$T" =~ ^[0-9]+$ ]] && (( T >= 5000 && T <= 10000 )); then pass "W11 ended after $T ms (the 5 s limit, its wall-clock bound at 7 s)"
    else fail "W11 time_ms '${T:-none}', expected 5000–10000"; fi
    [[ "$INSTR" == "$(jq -r .max_instructions <<<"$LIMITS")" ]] && pass "W11 charged as the whole compute limit: instructions = $INSTR" \
      || fail "W11 instructions '${INSTR:-none}', a timeout penalty reports max_instructions $(jq -r .max_instructions <<<"$LIMITS")"
    check_charge W11
  fi
fi

# ── W12: unsent bodies held to the run's bodies budget ──────────────────────

if wanted W12; then
  log "W12 200 bodies never handed to handle, each written to check-write's grant, all kept"
  run "$SOURCE" 60 "unsent 200"
  PROBE_RID="$RID"
  if admitted W12; then
    # The crate's channel holds 16 + 1 writes; a share is (16 + 1 + 2) × 1 MiB
    # plus hyper's 8192 + 4096 × 100 (worker/src/executor/wasi_p2.rs).
    SHARE=$(( 19 * 1048576 + 8192 + 4096 * 100 )); BUDGET=$(( BUDGET_MB * 1048576 ))
    BOUND=$(( BUDGET + 200 * 17 * 4096 )); UNGATED=$(( 200 * 17 * 1048576 ))
    WANT_FULL=$(( BUDGET / SHARE ))
    if [[ "$(ev .success)" == "true" ]]; then
      ACC=$(out_field accepted); FULL=$(out_field full); SMALL=$(out_field small)
      note "W12 '${OUT:0:300}' in $(ev .resources_used.time_ms) ms"
      if [[ "$(out_field bodies)" == 200 && "$ACC" =~ ^[0-9]+$ ]]; then
        if (( ACC <= BOUND )); then
          pass "W12 accepted $ACC bytes over 200 unsent bodies ≤ budget $BUDGET + 200×17×4096 = $BOUND (ungated 1 MiB grants: $UNGATED; 17 × 16 MiB each: $(( 200 * 17 * 16777216 )))"
        else
          fail "W12 accepted $ACC bytes, past the bound $BOUND (budget $BUDGET_MB MiB)"
        fi
        [[ "$(out_field grant_first)" == 1048576 && "$(out_field grant_last)" == 4096 && "$(out_field per_body_max)" == $(( 17 * 1048576 )) ]] \
          && pass "W12 the first body was granted 1 MiB writes (17 MiB held), the last 4 KiB" \
          || fail "W12 grants: first $(out_field grant_first), last $(out_field grant_last), per-body max $(out_field per_body_max)"
        if [[ "$FULL" == "$WANT_FULL" && "$SMALL" == $(( 200 - WANT_FULL )) ]]; then
          pass "W12 $FULL bodies granted 1 MiB = ⌊budget / share⌋ = ⌊${BUDGET} / ${SHARE}⌋, $SMALL granted 4 KiB"
        elif [[ "$FULL" =~ ^[0-9]+$ ]]; then
          finding "W12 $FULL bodies granted 1 MiB, $WANT_FULL expected for a $BUDGET_MB MiB budget: the run's budget is $(( FULL * SHARE / 1048576 ))–$(( (FULL + 1) * SHARE / 1048576 )) MiB (set BUDGET_MB)"
        else
          fail "W12 full '$FULL' small '$SMALL'"
        fi
      else
        fail "W12 the probe's report: '${OUT:0:200}'"
      fi
    else
      ERR=$(ev .error_message)
      if leaks_internals "$ERR"; then fail "W12 failed with worker internals: $(head -c 200 <<<"$ERR")"
      else pass "W12 the run failed cleanly: $(head -c 200 <<<"$ERR")"; fi
    fi
    alive W12
  fi
fi

# ── W13: the run's resource table ────────────────────────────────────────────

if wanted W13; then
  log "W13 1100 fields resources kept alive"
  run "$SOURCE" 30 "resources 1100"
  PROBE_RID="$RID"
  if admitted W13; then
    ERR=$(ev .error_message)
    # The probe's stderr comes first in the message: "950 951 … <held> ", then the trap.
    HELD=$(head -1 <<<"$ERR" | awk '{print $NF}')
    if [[ "$(ev .success)" == "false" && "$OUT" != *resources_ok* ]]; then
      if [[ "$HELD" =~ ^9[5-9][0-9]$ ]]; then
        pass "W13 the run trapped holding $HELD of the 1100 it asked for (the table's bound is 1000 entries, the run's own streams among them): $(tr '\n' ' ' <<<"$ERR" | sed -E 's/^([0-9]+ )+//' | head -c 160)"
      else
        fail "W13 failed, but its stderr does not show it held 950–999: '$(head -c 240 <<<"$ERR")'"
      fi
      leaks_internals "$ERR" && fail "W13 the error carries worker internals: $(head -c 200 <<<"$ERR")" \
        || pass "W13 the error names no worker internals"
      INSTR=$(ev .resources_used.instructions)
      [[ "$INSTR" =~ ^[0-9]+$ ]] && (( INSTR > 0 && INSTR < 1000000000 )) && pass "W13 billed $INSTR instructions, no penalty" \
        || fail "W13 instructions '${INSTR:-none}'"
      check_charge W13
    else
      fail "W13 success=$(ev .success) out='${OUT:0:120}': 1100 resources were held, the bound is missing"
    fi
    alive W13
  fi
fi

# ── W14: one fields resource's size ─────────────────────────────────────────

if wanted W14; then
  log "W14 one fields of 60 × 1 KiB values (63 877 counted bytes)"
  run "$SOURCE" 30 "header 60 1024"
  if admitted W14 && succeeded W14; then
    [[ "$(out_field values)" == 60 && "$(out_field counted)" == 63877 ]] && pass "W14 60 values held, 63877 counted bytes ≤ 65536: '${OUT:0:80}'" \
      || fail "W14 the 60-value fields: '${OUT:0:160}'"
  fi
  log "W14 one fields grown by 64 × 1 KiB appends (the 62nd would count 66 005 bytes)"
  run "$SOURCE" 30 "header 64 1024"
  PROBE_RID="$RID"
  if admitted W14; then
    ERR=$(ev .error_message)
    LAST=$(grep -oE 'appended=[0-9]+' <<<"$ERR" | tail -1 | cut -d= -f2)
    if [[ "$(ev .success)" == "false" && "$OUT" != *header_ok* && "$LAST" == 61 ]]; then
      pass "W14 the run trapped after 61 appends (64941 counted), at the 62nd (66005 > 65536): $(tr '\n' ' ' <<<"$ERR" | sed -E 's/^(appended=[0-9]+ )+//' | head -c 160)"
    else
      fail "W14 success=$(ev .success) last append ${LAST:-none} out='${OUT:0:120}' err='$(head -c 240 <<<"$ERR")'"
    fi
    [[ "$ERR" == *"Field size limit 65536 exceeded: 66005"* ]] && pass "W14 the error is the field size limit: 65536 exceeded at 66005" \
      || note "W14 the error does not quote the field limit: '$(head -c 200 <<<"$ERR")'"
    leaks_internals "$ERR" && fail "W14 the error carries worker internals" || pass "W14 the error names no worker internals"
    alive W14
  fi
fi

# ── W15: a start function that traps ────────────────────────────────────────

if wanted W15; then
  log "W15 a wasip1 start function burns ~250M instructions, then unreachable"
  run "$P1_BURN_SOURCE" 30 ""
  PROBE_RID="$RID"
  if admitted W15; then
    ERR=$(ev .error_message); T=$(ev .resources_used.time_ms); INSTR=$(ev .resources_used.instructions)
    # The message is the trap's outermost context: the wasm backtrace, whose
    # frame names the start function (`$burn` in p1-start-burn.wat).
    if [[ "$(ev .success)" == "false" && "$ERR" == "WASM execution failed:"*"!burn"* && "$ERR" != *penalty* ]]; then
      pass "W15 failed in its start function, no penalty: $(tr '\n' ' ' <<<"$ERR" | head -c 140)"
    else
      fail "W15 success=$(ev .success) err='$(head -c 200 <<<"$ERR")', expected a trap in 'burn' without '(penalty)'"
    fi
    # wasmtime meters the loop at five operators an iteration: 50M × 5.
    if [[ "$INSTR" =~ ^[0-9]+$ ]] && (( INSTR >= 249990000 && INSTR <= 250010000 )); then
      pass "W15 billed by what it consumed: $INSTR instructions (≈ 250 000 000), not max_instructions $(jq -r .max_instructions <<<"$LIMITS") as W11's penalty; $T ms"
    else
      fail "W15 instructions '${INSTR:-none}', expected ≈ 250000000 (the start function's own), time $T ms"
    fi
    check_charge W15
    alive W15
  fi
fi

# ── W16: one large upload within the bodies' budget ─────────────────────────

if wanted W16; then
  UP_BYTES=16777216
  UP_URL="https://ptsv3.com/t/ol-w16-$(date +%s)-$RANDOM/post"
  log "W16 one $UP_BYTES-byte upload, written in check-write's grants after handle, to ptsv3.com"
  run "$SOURCE" 60 "upload $UP_URL $UP_BYTES"
  if admitted W16 && succeeded W16; then
    note "W16 '${OUT:0:300}' in $(ev .resources_used.time_ms) ms"
    UERR=$(grep -oE 'upload_error=.*' <<<"$OUT" | head -1)
    if [[ -z "$UERR" && "$(out_field sent)" == "$UP_BYTES" ]]; then
      [[ "$(out_field grant_max)" == 1048576 ]] \
        && pass "W16 all $UP_BYTES bytes written in $(out_field writes) writes, grants of 1 MiB" \
        || fail "W16 the largest grant was $(out_field grant_max), not 1048576: a body within the budget was granted the small write"
      if [[ "$(out_field status)" == 200 ]]; then
        pass "W16 ptsv3.com answered 200 after reading the $UP_BYTES-byte body"
      elif [[ "$(out_field status)" =~ ^5[0-9][0-9]$ ]]; then
        skip "W16 ptsv3.com answered $(out_field status) — the receiving half judged nothing"
      else
        fail "W16 ptsv3.com answered $(out_field status) to the whole body"
      fi
    elif grep -qiE 'dns|ConnectionRefused|ConnectionTimeout|ConnectionReadTimeout|TlsProtocol|ConnectionTerminated' <<<"$UERR"; then
      skip "W16 ptsv3.com did not take the upload (${UERR:0:160}) — judged nothing"
    else
      fail "W16 the upload: '${OUT:0:200}'"
    fi
  fi
fi

# ── W17: the run's own memory and its bodies at once ────────────────────────

if [[ "${WORST_CASE:-}" == 1 ]] && wanted W17; then
  log "W17 960 MiB of the run's memory touched, then 200 unsent bodies, kept to the end"
  run "$SOURCE" 60 "worst 960 200"
  PROBE_RID="$RID"
  if admitted W17 && succeeded W17; then
    note "W17 '${OUT:0:300}' in $(ev .resources_used.time_ms) ms"
    TOUCHED=$(out_line worst | grep -oE 'touched_mib=[0-9]+' | cut -d= -f2)
    ACC=$(out_field accepted)
    BOUND=$(( BUDGET_MB * 1048576 + 200 * 17 * 4096 ))
    [[ "$TOUCHED" == 960 ]] && pass "W17 the run held 960 MiB of its own memory" \
      || fail "W17 the run held '${TOUCHED:-none}' MiB, not 960: '${OUT:0:200}'"
    if [[ "$ACC" =~ ^[0-9]+$ ]] && (( ACC <= BOUND )); then
      pass "W17 its bodies accepted $ACC bytes ≤ $BOUND beside it"
    else
      fail "W17 its bodies accepted '${ACC:-none}' bytes, bound $BOUND"
    fi
  fi
  alive W17
elif wanted W17 && [[ -n "$ONLY" ]]; then
  skip "W17 needs WORST_CASE=1 (it ends a worker whose CVM is smaller than the run's memory plus its HTTP)"
fi

# ── W18: a run's memories share its bound ───────────────────────────────────

if [[ "${WORST_CASE:-}" == 1 ]] && wanted W18; then
  log "W18 three linear memories, each grown until refused and filled whole"
  run "$P1_MEMS_SOURCE" 60 ""
  PROBE_RID="$RID"
  if admitted W18 && succeeded W18; then
    note "W18 '${OUT:0:120}' in $(ev .resources_used.time_ms) ms"
    if [[ "$OUT" == bounded* ]]; then
      pass "W18 the three memories together held at most the run's 1024 MiB"
    else
      fail "W18 the memories went past the run's bound: '${OUT:0:120}'"
    fi
  fi
  alive W18
elif wanted W18 && [[ -n "$ONLY" ]]; then
  skip "W18 needs WORST_CASE=1 (on a worker that bounds each memory alone it ends the worker)"
fi

verdict "worker_limits_e2e"
