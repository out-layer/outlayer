#!/usr/bin/env bash
#
# A secret read by a bare WebAssembly run that a CONTRACT relays, for a signer
# who is not the row's owner: the way mainnet uses secrets most, live.
#
# The shape, as the busiest mainnet callers run it: a bot account (the signer)
# calls its own contract (the relay), which calls `request_execution` with a
# `WasmUrl` source and a `secrets_ref` naming a row of a THIRD account (the
# owner). The row is keyed by the bytes' hash (`WasmHash` accessor), and its
# condition names the signer, the relay, the build, or several of them. Here:
#   owner   $PARENT                 holds the row
#   signer  reporter.$PARENT        signs every relayed run; owns both relays
#   relay   app.$PARENT             a deputy (tests/deputy-stub) owned by the signer
#   relay2  app2.$PARENT            the same artefact on a second account
#   stranger xpat.$PARENT           signs a direct run the row does not name
#
# The source is the test-secrets project's version built without a manifest
# (NOMANIFEST_HASH), run by its URL, so no author row stands in the way; the
# canary is USER_SECRET, which the guest reports back.
#
# What each row pins — every ADMIT checks that the canary VALUE reached the
# guest, every REFUSE that `success` is false, that no canary came back, and
# what the refusal states; a run that never answered is a failure:
#   R0  Whitelist[signer] — the row names the account that signs, not the one
#       that calls: through the relay admitted, the completion event naming
#       the signer as `sender_id`; the signer's direct run admitted; a
#       stranger's direct run refused
#   R1  Predecessor{Whitelist[relay]} — the relay alone decides: through it
#       admitted; through relay2 refused stating relay2; the signer's direct
#       run refused stating the signer
#   R2  And[Predecessor{Whitelist[relay]}, WasmHash{these bytes}] — the relay
#       and the build: through the relay admitted
#   R3  And[WasmHash{another build}, Predecessor{Whitelist[relay]}] — the
#       right relay, the wrong build: refused
#   R4  And[Whitelist[signer], Predecessor{Whitelist[relay]}] — this signer
#       through this relay: admitted; through relay2 refused; direct refused
#   R5  AllowAll — through the relay admitted; a stranger's direct run admitted
#   R6  the same composition on a PROJECT row (`Project` accessor), the source
#       a project version pinned by its hash: And[Predecessor{Whitelist[relay]},
#       WasmHash{that version}] through the relay admitted, through relay2
#       refused
#
# Needs: PARENT (owns the row, funds the fixtures), the deputy artefact
# (cd tests/deputy-stub && cargo near build non-reproducible-wasm), and the
# project $PARENT/test-secrets with a published version NOMANIFEST_HASH (see
# wasi-examples/test-secrets-example/tests/03_project_model.sh).
#
# Money: ~16 runs at 0.1 NEAR attached (0.001 charged, the rest refunded),
# two storage rows, and on the FIRST run only: reporter.$PARENT (2 NEAR),
# app.$PARENT and app2.$PARENT (3 NEAR each, the relays' deposits come from
# their balance) and xpat.$PARENT (1 NEAR), kept as fixtures.
#
# Run:
#   PARENT=you.testnet ./tests/secret_relay_hash_e2e.sh                     # the plan
#   PARENT=you.testnet ./tests/secret_relay_hash_e2e.sh --apply
#   ONLY=R1,R4 … --apply                                                    # a subset

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/hos_common.sh"

PARENT="${PARENT:-}"
PROJECT="${SECRETS_PROJECT:-${PARENT:-}/test-secrets}"
NOMANIFEST_HASH="${NOMANIFEST_HASH:-d39dfee85c0085604e516d37f83032ed98abba4a43322ed4b5c455b33c13c8f7}"
PROFILE="${PROFILE:-relayhash}"
PROJECT_PROFILE="${PROJECT_PROFILE:-relayproj}"
DEPUTY_WASM="${DEPUTY_WASM:-$SCRIPT_DIR/deputy-stub/target/near/deputy_stub.wasm}"
DEPOSIT='0.1 NEAR'
CANARY="relay-canary-$(openssl rand -hex 6)"
OTHER_BUILD="$(openssl rand -hex 32)"

[[ "${1:-}" == "--apply" ]] || { sed -n '3,55p' "$0" >&2; echo "  Pass --apply to run." >&2; exit 0; }
[[ -n "$PARENT" ]] || { echo "✗ set PARENT" >&2; exit 1; }
[[ -f "$DEPUTY_WASM" ]] || { echo "✗ no deputy artefact at $DEPUTY_WASM — build it: (cd tests/deputy-stub && cargo near build non-reproducible-wasm)" >&2; exit 1; }
hos_require
source "$SCRIPT_DIR/lib/secrets_common.sh"

SIGNER="reporter.$PARENT"
RELAY="app.$PARENT"
RELAY2="app2.$PARENT"
STRANGER="xpat.$PARENT"
ROW="hash:$NOMANIFEST_HASH"

want() { [[ -z "${ONLY:-}" ]] || [[ ",$ONLY," == *",$1,"* ]]; }

via()      { jq -nc --argjson c "$1" '{Predecessor:{condition:$c}}'; }
and_of()   { jq -nc --argjson a "$1" --argjson b "$2" '{Logic:{operator:"And",conditions:[$a,$b]}}'; }
build_leaf() { jq -nc --arg h "$1" '{WasmHash:{hash:$h}}'; }

# ── the source: the version's own URL, as the contract lists it ──────────────
VERSIONS=$(near_view "$CONTRACT_ID" list_versions "$(jq -nc --arg p "$PROJECT" '{project_id:$p, from_index:0, limit:50}')")
SOURCE=$(jq -c --arg h "$NOMANIFEST_HASH" '[.[]? | select(.wasm_hash == $h) | .source][0] // empty' <<<"$VERSIONS" 2>/dev/null)
if [[ -z "$SOURCE" || "$(jq -r '.WasmUrl.hash // ""' <<<"$SOURCE")" != "$NOMANIFEST_HASH" ]]; then
  skip "$PROJECT has no published version $NOMANIFEST_HASH with a WasmUrl source — publish the no-manifest build (03_project_model.sh) or set NOMANIFEST_HASH"
  verdict "secret relay hash"; exit $?
fi
PINNED_SOURCE=$(jq -nc --arg p "$PROJECT" --arg v "$NOMANIFEST_HASH" '{Project:{project_id:$p, version_key:$v}}')
note "source: $(jq -r '.WasmUrl.url' <<<"$SOURCE")"

# ── the fixtures: a signer, two relays it owns, a stranger ───────────────────

deputy_wasm_hash() {
  python3 - "$DEPUTY_WASM" <<'PY'
import hashlib, sys
d = hashlib.sha256(open(sys.argv[1], 'rb').read()).digest()
A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
n = int.from_bytes(d, 'big'); s = ''
while n:
    n, r = divmod(n, 58); s = A[r] + s
print('1' * (len(d) - len(d.lstrip(b'\0'))) + s)
PY
}
WANT_HASH=$(deputy_wasm_hash)
[[ "$WANT_HASH" =~ ^[1-9A-HJ-NP-Za-km-z]{43,44}$ ]] || { echo "✗ could not hash the deputy artefact (python3? $DEPUTY_WASM?) — got '$WANT_HASH'" >&2; exit 1; }

if ! account_exists "$SIGNER"; then
  create_subaccount "$SIGNER" 2 || { echo "✗ could not create $SIGNER" >&2; exit 1; }
  note "created $SIGNER with 2 NEAR"
fi

# ensure_relay <account> — created, and (re)deployed whenever the code on it is
# not this artefact or its owner is not the signer: only the owner may relay.
ensure_relay() {
  local acc=$1 out
  if ! account_exists "$acc"; then
    create_subaccount "$acc" 3 || { echo "✗ could not create $acc" >&2; exit 1; }
    note "created $acc with 3 NEAR"
  fi
  if [[ "$(account_field "$acc" code_hash)" != "$WANT_HASH" ]] \
     || [[ "$(near_view "$acc" owner '{}' | tr -d '"')" != "$SIGNER" ]]; then
    out=$(near --quiet contract deploy "$acc" use-file "$DEPUTY_WASM" \
      with-init-call new json-args "$(jq -nc --arg o "$SIGNER" '{owner:$o}')" prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
      network-config "$NETWORK" sign-with-keychain send 2>&1) \
      || { echo "✗ the relay did not deploy to $acc: $(near_why "$out")" >&2; exit 1; }
    sleep 3
  fi
  [[ "$(near_view "$acc" owner '{}' | tr -d '"')" == "$SIGNER" ]] || { echo "✗ $acc does not name $SIGNER as its owner" >&2; exit 1; }
  note "$acc holds code $(account_field "$acc" code_hash | head -c 12)… owned by $SIGNER"
}
ensure_relay "$RELAY"
ensure_relay "$RELAY2"
make_account "$STRANGER" "$PARENT" '1 NEAR'

# The key each signer is held under: the accounts this suite and hos_common
# create sit in the keychain, make_account's in the legacy keychain.
sign_flag() { case "$1" in "$PARENT"|"$SIGNER") echo sign-with-keychain ;; *) echo sign-with-legacy-keychain ;; esac; }

# ── one run, relayed: the signer signs to a relay ────────────────────────────
#
# Sets RUN_OK / RUN_ERR / RUN_SENDER from the completion event in the
# transaction's receipts, and RUN_OUT from the transaction's return value —
# the guest's answer, which the relay's caller sees.
RUN_SENDER=""
relay_via() { # relay_via <relay> <source-json> <owner/profile>
  local relay=$1 source=$2 ref=$3 args out tx logs ev raw="" i
  RUN_OK=absent; RUN_ERR=""; RUN_OUT=""; RUN_SENDER=""
  args=$(jq -nc --arg c "$CONTRACT_ID" --argjson s "$source" --arg o "${ref%%/*}" --arg pr "${ref#*/}" \
    '{outlayer:$c, source:$s, secrets_ref:{account_id:$o, profile:$pr}, deposit:"100000000000000000000000"}')
  out=$(near contract call-function as-transaction "$relay" relay json-args "$args" \
    prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' \
    sign-as "$SIGNER" network-config "$NETWORK" sign-with-keychain send 2>&1)
  tx=$(grep -oE 'Transaction ID: *[1-9A-HJ-NP-Za-km-z]{40,50}' <<<"$out" | grep -oE '[1-9A-HJ-NP-Za-km-z]{40,50}' | head -1)
  if [[ -z "$tx" ]]; then
    note "the relay through $relay never landed: $(near_why "$out")"
    return 0
  fi
  for i in $(seq 1 20); do
    raw=$(curl -sS --max-time 45 "$RPC_URL" -X POST -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg t "$tx" --arg s "$SIGNER" \
        '{jsonrpc:"2.0",id:1,method:"tx",params:{tx_hash:$t,sender_account_id:$s,wait_until:"FINAL"}}')")
    logs=$(jq -r '[.result.receipts_outcome[]?.outcome.logs[]?] | join("\n")' <<<"$raw" 2>/dev/null)
    grep -q "execution_completed" <<<"$logs" && break
    sleep 6
  done
  ev=$(grep -o 'EVENT_JSON:.*execution_completed.*' <<<"$logs" | sed 's/^EVENT_JSON://' | head -1)
  if [[ -z "$ev" ]]; then
    note "no completion event in $tx after two minutes — the relayed run did not finish"
    return 0
  fi
  RUN_OK=$(jq -r '.data[0] | if has("success") then (.success|tostring) else "absent" end' <<<"$ev" 2>/dev/null)
  RUN_ERR=$(jq -r '.data[0].error_message // ""' <<<"$ev" 2>/dev/null)
  RUN_SENDER=$(jq -r '.data[0].sender_id // ""' <<<"$ev" 2>/dev/null)
  RUN_OUT=$(jq -r '.result.status.SuccessValue // empty' <<<"$raw" | base64 --decode 2>/dev/null \
    | jq -c 'if type=="string" then fromjson else . end' 2>/dev/null)
}

# ── one run, direct: `request_execution` signed by <signer> ──────────────────
direct_as() { # direct_as <signer> <source-json> <owner/profile>
  local signer=$1 source=$2 ref=$3 args out ev
  RUN_OK=absent; RUN_ERR=""; RUN_OUT=""; RUN_SENDER=""
  args=$(jq -nc --argjson s "$source" --arg o "${ref%%/*}" --arg pr "${ref#*/}" \
    '{source:$s, input_data:"{\"message\":\"direct\"}", secrets_ref:{account_id:$o, profile:$pr},
      resource_limits:{max_instructions:1000000000,max_memory_mb:128,max_execution_seconds:30}}')
  out=$(near contract call-function as-transaction "$CONTRACT_ID" request_execution \
    json-args "$args" prepaid-gas '300.0 Tgas' attached-deposit "$DEPOSIT" \
    sign-as "$signer" network-config "$NETWORK" "$(sign_flag "$signer")" send 2>&1)
  ev=$(grep -o 'EVENT_JSON:.*execution_completed.*' <<<"$out" | sed 's/^EVENT_JSON://' | head -1)
  if [[ -z "$ev" ]]; then
    note "no completion event from $signer: $(near_why "$out")"
    return 0
  fi
  RUN_OK=$(jq -r '.data[0] | if has("success") then (.success|tostring) else "absent" end' <<<"$ev" 2>/dev/null)
  RUN_ERR=$(jq -r '.data[0].error_message // ""' <<<"$ev" 2>/dev/null)
  RUN_SENDER=$(jq -r '.data[0].sender_id // ""' <<<"$ev" 2>/dev/null)
  RUN_OUT=$(awk '/Function execution return value/{f=1; next} f && /^The "/{exit} f{print}' <<<"$out" \
    | jq -c 'select(. != null) | if type=="string" then fromjson else . end' 2>/dev/null)
}

secret_arrived() { [[ "$(secret_value USER_SECRET)" == "$CANARY" ]]; }

expect_admitted() { # expect_admitted <row> <how>
  if [[ "$RUN_OK" == "true" ]] && secret_arrived; then
    pass "$1 $2: admitted, and the canary reached the guest"
  elif [[ "$RUN_OK" == "absent" ]]; then
    fail "$1 $2: nothing answered — a run that never finished is not an admission"
  elif [[ "$RUN_OK" == "true" ]]; then
    fail "$1 $2: the run completed but the canary did not reach the guest: $(head -c 200 <<<"$RUN_OUT")"
  else
    fail "$1 $2: REFUSED where it should have been admitted: $(head -c 300 <<<"$RUN_ERR")"
  fi
}

# expect_refused <row> <how> [must-say-regex] — a verdict the keystore reached
# about the condition, never an error it could not judge past.
expect_refused() {
  local must=${3:-}
  if secret_arrived; then
    fail "$1 $2: the canary came back — the condition did NOT hold"
  elif [[ "$RUN_OK" == "absent" ]]; then
    fail "$1 $2: nothing answered — a timeout is not a refusal"
  elif [[ "$RUN_OK" == "true" ]]; then
    fail "$1 $2: the run completed without the secret instead of being refused: $(head -c 200 <<<"$RUN_OUT")"
  elif grep -qiE "validation failed|reports none|parse access condition|unknown variant|job.ticket|ticket" <<<"$RUN_ERR"; then
    fail "$1 $2: refused for the DEPLOYMENT, not the condition: $(head -c 300 <<<"$RUN_ERR")"
  elif ! grep -qiE "denied" <<<"$RUN_ERR"; then
    fail "$1 $2: failed, but not as an access refusal: $(head -c 300 <<<"$RUN_ERR")"
  elif [[ -n "$must" ]] && ! grep -qE "$must" <<<"$RUN_ERR"; then
    fail "$1 $2: refused, but the reason does not say '$must': $(head -c 300 <<<"$RUN_ERR")"
  else
    pass "$1 $2: refused — $(grep -oE 'Access denied by access condition.*' <<<"$RUN_ERR" | head -c 160)"
  fi
}

ME="$PARENT/$PROFILE"

# ── R0 the row names the signer ──────────────────────────────────────────────
log "R0 Whitelist[$SIGNER] on a WasmHash row of $PARENT — the account that signs, not the one that calls"
store "$ROW" "$PROFILE" "$(jq -nc --arg v "$CANARY" '{USER_SECRET:$v}')" "whitelist:$SIGNER"
relay_via "$RELAY" "$SOURCE" "$ME"
if ! { [[ "$RUN_OK" == "true" ]] && secret_arrived; }; then
  fail "R0 through $RELAY: the control run did not read the row (success=$RUN_OK, '$(head -c 300 <<<"$RUN_ERR")') — nothing below would mean anything"
  delete_row "$ROW" "$PROFILE"
  verdict "secret relay hash"; exit $?
fi
pass "R0 through $RELAY: admitted, and the canary reached the guest"
if [[ "$RUN_SENDER" == "$SIGNER" ]]; then
  pass "R0 the completion event names the signer $SIGNER as sender_id, not the relay"
else
  fail "R0 the completion event names sender_id '$RUN_SENDER', expected the signer $SIGNER"
fi
direct_as "$SIGNER" "$SOURCE" "$ME"
expect_admitted R0 "$SIGNER direct"
direct_as "$STRANGER" "$SOURCE" "$ME"
# A condition with no `Predecessor` is refused in one sentence: the signer and
# the calling account are stated only where a leaf judges the calling account.
expect_refused R0 "$STRANGER direct"

# ── R1 the relay alone decides ───────────────────────────────────────────────
if want R1; then
  log "R1 Predecessor{Whitelist[$RELAY]} — whoever signs, only through this relay"
  set_access "$ROW" "$PROFILE" "$(via "$(whitelist "$RELAY")")"
  relay_via "$RELAY" "$SOURCE" "$ME"
  expect_admitted R1 "through $RELAY"
  relay_via "$RELAY2" "$SOURCE" "$ME"
  expect_refused R1 "through $RELAY2" "called from $RELAY2"
  direct_as "$SIGNER" "$SOURCE" "$ME"
  expect_refused R1 "$SIGNER direct" "called from $SIGNER"
fi

# ── R2 the relay and the build ───────────────────────────────────────────────
if want R2; then
  log "R2 And[Predecessor{Whitelist[$RELAY]}, WasmHash{these bytes}]"
  set_access "$ROW" "$PROFILE" "$(and_of "$(via "$(whitelist "$RELAY")")" "$(build_leaf "$NOMANIFEST_HASH")")"
  relay_via "$RELAY" "$SOURCE" "$ME"
  expect_admitted R2 "through $RELAY"
fi

# ── R3 the right relay, the wrong build ──────────────────────────────────────
if want R3; then
  log "R3 And[WasmHash{another build}, Predecessor{Whitelist[$RELAY]}]"
  set_access "$ROW" "$PROFILE" "$(and_of "$(build_leaf "$OTHER_BUILD")" "$(via "$(whitelist "$RELAY")")")"
  relay_via "$RELAY" "$SOURCE" "$ME"
  expect_refused R3 "through $RELAY"
fi

# ── R4 this signer through this relay ────────────────────────────────────────
if want R4; then
  log "R4 And[Whitelist[$SIGNER], Predecessor{Whitelist[$RELAY]}]"
  set_access "$ROW" "$PROFILE" "$(and_of "$(whitelist "$SIGNER")" "$(via "$(whitelist "$RELAY")")")"
  relay_via "$RELAY" "$SOURCE" "$ME"
  expect_admitted R4 "through $RELAY"
  relay_via "$RELAY2" "$SOURCE" "$ME"
  expect_refused R4 "through $RELAY2" "called from $RELAY2"
  direct_as "$SIGNER" "$SOURCE" "$ME"
  expect_refused R4 "$SIGNER direct" "called from $SIGNER"
fi

# ── R5 open to anyone ────────────────────────────────────────────────────────
if want R5; then
  log "R5 AllowAll — through the relay, and a stranger directly"
  set_access "$ROW" "$PROFILE" '"AllowAll"'
  relay_via "$RELAY" "$SOURCE" "$ME"
  expect_admitted R5 "through $RELAY"
  direct_as "$STRANGER" "$SOURCE" "$ME"
  expect_admitted R5 "$STRANGER direct"
fi

log "cleanup of the WasmHash row"
delete_row "$ROW" "$PROFILE"

# ── R6 a project row, the version pinned ─────────────────────────────────────
if want R6; then
  log "R6 And[Predecessor{Whitelist[$RELAY]}, WasmHash{$NOMANIFEST_HASH}] on a Project row, the version pinned"
  store "$PROJECT" "$PROJECT_PROFILE" "$(jq -nc --arg v "$CANARY" '{USER_SECRET:$v}')" "whitelist:$SIGNER"
  set_access "$PROJECT" "$PROJECT_PROFILE" "$(and_of "$(via "$(whitelist "$RELAY")")" "$(build_leaf "$NOMANIFEST_HASH")")"
  relay_via "$RELAY" "$PINNED_SOURCE" "$PARENT/$PROJECT_PROFILE"
  expect_admitted R6 "through $RELAY"
  relay_via "$RELAY2" "$PINNED_SOURCE" "$PARENT/$PROJECT_PROFILE"
  expect_refused R6 "through $RELAY2" "called from $RELAY2"
  delete_row "$PROJECT" "$PROJECT_PROFILE"
fi

verdict "secret relay hash"
