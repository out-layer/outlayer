#!/usr/bin/env bash
#
# Needs the release v0.2.26-1 or later on the network under test.
#
# What a secret row costs, and whose its deposit is.
#
# A row is priced by `estimate_storage_cost`: attaching exactly that is enough
# and one yoctoNEAR less is not, and the row then holds exactly that. A Repo
# accessor is at most 256 bytes, refused alike by the store and by the
# estimate. An agent secret's deposit belongs to the row and so to its owner,
# the agent's implicit account: a delete sends all of it there whoever sends
# the delete, and an overwrite sends the surplus there, never to the payer who
# wrote over the row. Every transfer is read EXACTLY from the transaction's own
# receipts (what the contract sent, by receiver and yoctoNEAR), so gas never
# blurs it.
#
#   SP1  store_secrets (WasmHash accessor, owner PARENT) attaching exactly
#        estimate_storage_cost succeeds; the contract sends nothing back; the
#        row's storage_deposit equals the estimate; the estimate for the row
#        that now exists is the same full price; delete_secrets sends exactly
#        the held deposit to PARENT
#   SP2  the same store attaching the estimate minus 1 yoctoNEAR is refused
#        ("Insufficient storage deposit. Required: <estimate> yoctoNEAR") and
#        leaves no row
#   SP3  a Repo accessor of 256 bytes: the estimate answers, a store attaching
#        exactly it succeeds and the row holds it (deleted again, exact refund);
#        257 bytes: estimate_storage_cost AND store_secrets both refuse with
#        "Repository too long: 257 bytes, at most 256", and no row exists
#
#   One minted agent wallet (POST /register), funded with 0.3 NEAR by PARENT,
#   a random wasm hash as the accessor (no project needed). Its ciphertexts are
#   made by `outlayer secrets set-for-agent --agent-pays`, which owns the ECIES
#   format, and read back off the chain:
#   SP5a a wallet-paid store (POST /wallet/v1/agent-secret, the agent's own
#        transaction) over the row: the one transfer is attached + held − price
#        back to the agent; the row holds exactly its estimate
#   SP5b a third payer (STRANGER) writes a SMALLER ciphertext over it through
#        /wallet/v1/agent-secret/prepare attaching 0: the call succeeds, the one
#        transfer is held − new price to the AGENT, nothing to the third payer;
#        the row holds exactly the new estimate and the new bytes
#   SP5c the third payer writes a LARGER ciphertext attaching 0: refused
#        ("Insufficient deposit for update"); the row is unchanged
#   SP5d delete_agent_secret prepared for and sent by PARENT after the third
#        payer's write: the one transfer is the held deposit to the AGENT; the
#        agent's balance grows by exactly that; the row is gone
#   SP4a an author-paid store through /wallet/v1/agent-secret/prepare, sent by
#        PARENT with the prepared deposit: the one transfer is deposit −
#        estimate back to PARENT; the row (owner = the agent) holds exactly the
#        estimate; PARENT owns no such row
#   SP4b delete_agent_secret prepared for and sent by PARENT (the author): the
#        one transfer is the held deposit to the AGENT's implicit account, none
#        to PARENT; the agent's balance grows by exactly that; the row is gone
#
# Cleanup: the rows it created are deleted (also on an abort), and the agent
# wallet is swept back to PARENT with POST /wallet/v1/delete. The wallet's wk_
# is held in memory only and is never written or printed: a sweep that fails
# leaves the wallet's testnet NEAR (0.3 at most) behind.
#
# Spends (testnet): gas for ~14 transactions (~0.03 NEAR, PARENT and STRANGER);
# every storage deposit comes back; 0.3 NEAR goes to the agent and returns with
# the sweep less the agent's own gas (~0.01 NEAR).
#
# Run:
#   ./tests/storage_pricing_e2e.sh                       # the plan; sends nothing
#   PARENT=outlayer-alice.testnet STRANGER=outlayer-carol.testnet \
#     ./tests/storage_pricing_e2e.sh --apply
#   ONLY=SP1,SP2,SP3 ./tests/storage_pricing_e2e.sh --apply   # contract rows only, no wallet
#   ONLY=SP4 …  /  ONLY=SP5 …                                  # the agent rows (one wallet)
#
# Needs: near-cli with PARENT's and STRANGER's keys in ~/.near-credentials/testnet;
# the `outlayer` CLI (OUTLAYER_BIN) for the agent rows; a keyed FastNEAR RPC
# (FASTNEAR_API_KEY or near-cli's config) — the suite stops without one.

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/hos_common.sh"

APPLY=false; [[ "${1:-}" == "--apply" ]] && APPLY=true
PARENT="${PARENT:-outlayer-alice.testnet}"
STRANGER="${STRANGER:-outlayer-carol.testnet}"
OUTLAYER_BIN="${OUTLAYER_BIN:-outlayer}"
ONLY="${ONLY:-}"
want() { [[ -z "$ONLY" ]] || [[ ",$ONLY," == *",$1,"* ]]; }
AGENT_ROWS=false; { want SP4 || want SP5; } && AGENT_ROWS=true

cat >&2 <<EOF
storage pricing and agent-secret refunds — $CONTRACT_ID via $COORDINATOR_URL
  SP1  exact estimate stores; nothing back; row holds the estimate; delete refunds it exactly
  SP2  estimate − 1 yoctoNEAR refused, no row
  SP3  Repo 256 bytes stores at its estimate; 257 refused by estimate and store
  SP5a wallet-paid store: attached + held − price back to the agent; row = estimate
  SP5b third payer, smaller bytes, 0 attached: surplus to the AGENT, nothing to the payer
  SP5c third payer, larger bytes, 0 attached: refused, row unchanged
  SP5d delete by PARENT after the third payer: deposit to the agent, exactly
  SP4a author-paid store via /prepare: deposit − estimate back to PARENT; row = estimate
  SP4b delete by the author: deposit to the agent, none to PARENT, exactly
  rows: ${ONLY:-all}   PARENT=$PARENT   STRANGER=$STRANGER
EOF
$APPLY || { warn "Dry run: nothing sent. Pass --apply to run the rows above."; exit 0; }

# ── preflight ────────────────────────────────────────────────────────────────
[[ "$NETWORK" == testnet ]] || { echo "✗ testnet only (NETWORK=$NETWORK)" >&2; exit 1; }
for a in "$PARENT" "$STRANGER"; do
  [[ "$a" == zavodil* ]] && { echo "✗ $a: suites run as outlayer-alice/bob/carol, never zavodil*" >&2; exit 1; }
  [[ -f "$HOME/.near-credentials/testnet/$a.json" ]] || { echo "✗ no key for $a in ~/.near-credentials/testnet" >&2; exit 1; }
done
[[ "$PARENT" != "$STRANGER" ]] || { echo "✗ STRANGER must be a third account, not PARENT" >&2; exit 1; }
for t in jq curl near python3 openssl base64; do command -v "$t" >/dev/null || { echo "✗ missing $t" >&2; exit 1; }; done
note "RPC: $(rpc_url_public)"
rpc_url_public | grep -q '(keyed)' || { echo "✗ no FastNEAR API key: an unkeyed RPC reads as product failures. Set FASTNEAR_API_KEY." >&2; exit 1; }
if $AGENT_ROWS; then
  command -v "$OUTLAYER_BIN" >/dev/null || { echo "✗ the outlayer CLI ($OUTLAYER_BIN) is needed for the agent rows" >&2; exit 1; }
  # The CLI talks to its own network's API; the suite reads the same one.
  [[ "$COORDINATOR_URL" == https://testnet-api.outlayer.ai ]] \
    || { echo "✗ the agent rows run against https://testnet-api.outlayer.ai (the CLI's testnet API), not $COORDINATOR_URL" >&2; exit 1; }
fi

RUN_TMP=$(mktemp -d -t storage_pricing.XXXXXX); chmod 700 "$RUN_TMP"
TAG="$(date +%s)$(openssl rand -hex 2)"

# ── arithmetic, views, transactions ──────────────────────────────────────────
sub() { python3 -c 'import sys; print(int(sys.argv[1]) - int(sys.argv[2]))' "$1" "$2"; }
add() { python3 -c 'import sys; print(sum(int(a) for a in sys.argv[1:]))' "$@"; }
is_uint() { [[ "${1:-}" =~ ^[0-9]+$ ]]; }

# view_raw <method> <args-json> — the RPC's whole answer; a view's panic is in it.
# The keyed URL goes to curl on stdin, never its command line.
view_raw() {
  printf 'url = "%s"\n' "$RPC_URL" | curl -s -K - -X POST -H 'Content-Type: application/json' --max-time 30 \
    -d "$(jq -nc --arg a "$CONTRACT_ID" --arg m "$1" --arg g "$(printf '%s' "$2" | base64 | tr -d '\n')" \
      '{jsonrpc:"2.0",id:1,method:"query",params:{request_type:"call_function",finality:"final",account_id:$a,method_name:$m,args_base64:$g}}')" 2>/dev/null
}
# view <method> <args-json> — the decoded result, or ERR.
view() { view_raw "$1" "$2" | jq -r 'if .result.result then (.result.result | implode) else "ERR" end' 2>/dev/null || echo ERR; }

# estimate <accessor-json> <profile> <owner> <ciphertext> [vault-json] — yoctoNEAR, or ERR.
estimate_args() {
  jq -nc --argjson acc "$1" --arg p "$2" --arg o "$3" --arg c "$4" --argjson v "${5:-null}" \
    '{accessor:$acc, profile:$p, owner:$o, encrypted_secrets_base64:$c, access:"AllowAll", vault_id:$v}'
}
estimate() { local r; r=$(view estimate_storage_cost "$(estimate_args "$@")"); jq -r . <<<"$r" 2>/dev/null || echo ERR; }

# row <accessor-json> <profile> <owner> — get_secrets as JSON ("null" when absent).
row() { view get_secrets "$(jq -nc --argjson acc "$1" --arg p "$2" --arg o "$3" '{accessor:$acc, profile:$p, owner:$o}')"; }
held_of() { jq -r 'if . == null then "absent" else (.storage_deposit // "absent") end' <<<"$1" 2>/dev/null || echo absent; }
ct_of()   { jq -r 'if . == null then "" else (.encrypted_secrets // "") end' <<<"$1" 2>/dev/null; }

# balance <account> — yoctoNEAR at final, or "null".
balance() { account_field "$1" amount; }

# tx <signer> <method> <args-json> <deposit> — sets OUT, RC, TXH, WHY. OUT is never printed.
tx() {
  OUT=$(near contract call-function as-transaction "$CONTRACT_ID" "$2" json-args "$3" \
    prepaid-gas '100.0 Tgas' attached-deposit "$4" sign-as "$1" network-config "$NETWORK" \
    sign-with-keychain send 2>&1); RC=$?
  TXH=$(grep -aoE 'Transaction ID: [1-9A-HJ-NP-Za-km-z]{43,44}' <<<"$OUT" | head -1 | awk '{print $3}')
  WHY=$(near_why "$OUT")
}

# tx_status <hash> <sender> — the outcome with every receipt, once all are final.
tx_status() {
  printf 'url = "%s"\n' "$RPC_URL" | curl -s -K - -X POST -H 'Content-Type: application/json' --max-time 90 \
    -d "$(jq -nc --arg h "$1" --arg s "$2" '{jsonrpc:"2.0",id:1,method:"EXPERIMENTAL_tx_status",params:{tx_hash:$h,sender_account_id:$s,wait_until:"FINAL"}}')" 2>/dev/null
}
# transfers_of <tx-status-json> — "receiver amount" for every transfer the contract made.
transfers_of() {
  jq -r --arg c "$CONTRACT_ID" '.result.receipts[]? | select(.predecessor_id == $c)
      | .receiver_id as $r | .receipt.Action.actions[]? | select(.Transfer) | "\($r) \(.Transfer.deposit)"' <<<"$1" 2>/dev/null
}
# attached_of <tx-status-json> — the deposit the transaction's function call attached.
attached_of() {
  jq -r '[.result.transaction.actions[]? | .FunctionCall? // empty | .deposit] | first // "null"' <<<"$1" 2>/dev/null
}

# expect_transfers <case> <sender> <want "receiver amount" lines, or empty> — uses TXH.
expect_transfers() {
  local st got want
  st=$(tx_status "$TXH" "$2")
  got=$(transfers_of "$st" | sort); want=$(printf '%s' "$3" | sort)
  if [[ "$got" == "$want" ]]; then pass "$1 transfers: ${want:-none}"
  else fail "$1 transfers: got [${got//$'\n'/; }], want [${want//$'\n'/; }]"; fi
}
ok_tx() { [[ $RC -eq 0 && -n "$TXH" ]] && return 0; fail "$1 failed: $WHY"; return 1; }
refused() { # refused <case> <fixed text the panic must carry>
  if [[ $RC -ne 0 ]] && grep -qiF "$2" <<<"$WHY"; then pass "$1 refused: $(head -c 140 <<<"$WHY")"
  else fail "$1 expected a refusal naming '$2', got rc=$RC: $WHY"; fi
}

# ── cleanup ──────────────────────────────────────────────────────────────────
OWN_ROWS=()          # "accessor-json|profile" rows owned by PARENT still on chain
AGENT_WK=""; AGENT=""; AGENT_H=""; AGENT_FUNDED=false
CLEANED=false
cleanup() {
  $CLEANED && return 0; CLEANED=true
  local r acc prof
  for r in ${OWN_ROWS[@]+"${OWN_ROWS[@]}"}; do
    acc=${r%%|*}; prof=${r#*|}
    [[ "$(row "$acc" "$prof" "$PARENT")" == null ]] && continue
    tx "$PARENT" delete_secrets "$(jq -nc --argjson acc "$acc" --arg p "$prof" '{accessor:$acc, profile:$p}')" "0 NEAR"
    [[ $RC -eq 0 ]] && note "cleanup: deleted $prof" || warn "cleanup: delete_secrets $prof: $WHY"
  done
  if [[ -n "$AGENT" && -n "$AGENT_H" ]] && [[ "$(row "$(jq -nc --arg h "$AGENT_H" '{WasmHash:{hash:$h}}')" "$AGENT" "$AGENT")" != null ]]; then
    agent_delete && note "cleanup: the agent row deleted" || warn "cleanup: the agent row is still on chain: $WHY"
  fi
  if $AGENT_FUNDED; then
    api_wk "$AGENT_WK" POST /wallet/v1/delete "$(jq -nc --arg b "$PARENT" '{beneficiary:$b, chain:"near"}')" >/dev/null
    if [[ "$HTTP" == 200 ]]; then note "cleanup: agent ${AGENT:0:12}… swept to $PARENT ($(jq -r '.status // "?"' <<<"$BODY"))"
    else warn "cleanup: the sweep of ${AGENT:0:12}… answered $HTTP: $(msg_of) — its testnet NEAR stays with it"; fi
  fi
  rm -rf "$RUN_TMP"
}
trap cleanup EXIT

# ── SP1 / SP2: a WasmHash row at its estimate ────────────────────────────────
if want SP1 || want SP2; then
  log "SP1/SP2 a WasmHash row owned by $PARENT, priced by estimate_storage_cost"
  ACC1=$(jq -nc --arg h "$(openssl rand -hex 32)" '{WasmHash:{hash:$h}}')
  P1="sp1-$TAG"
  CT1=$(openssl rand -base64 300 | tr -d '\n')   # the contract stores opaque bytes; nothing decrypts this row
  EST1=$(estimate "$ACC1" "$P1" "$PARENT" "$CT1")
  ARGS1=$(jq -nc --argjson acc "$ACC1" --arg p "$P1" --arg c "$CT1" \
    '{accessor:$acc, profile:$p, encrypted_secrets_base64:$c, access:"AllowAll", vault_id:null}')
  if ! is_uint "$EST1" || [[ "$EST1" == 0 ]]; then
    fail "SP1 estimate_storage_cost answered '$EST1'"
  else
    note "SP1 estimate: $EST1 yoctoNEAR"
    if want SP2; then
      tx "$PARENT" store_secrets "$ARGS1" "$(sub "$EST1" 1) yoctoNEAR"
      refused SP2 "Insufficient storage deposit. Required: $EST1 yoctoNEAR"
      [[ "$(row "$ACC1" "$P1" "$PARENT")" == null ]] && pass "SP2 no row is left" || fail "SP2 a row exists after the refused store"
    fi
    if want SP1; then
      tx "$PARENT" store_secrets "$ARGS1" "$EST1 yoctoNEAR"
      if ok_tx SP1; then
        OWN_ROWS+=("$ACC1|$P1")
        expect_transfers SP1 "$PARENT" ""
        H1=$(held_of "$(row "$ACC1" "$P1" "$PARENT")")
        [[ "$H1" == "$EST1" ]] && pass "SP1 the row holds the estimate ($H1)" || fail "SP1 the row holds $H1, the estimate was $EST1"
        AGAIN=$(estimate "$ACC1" "$P1" "$PARENT" "$CT1")
        [[ "$AGAIN" == "$EST1" ]] && pass "SP1 the estimate for the existing row is the same full price" \
          || fail "SP1 the estimate for the existing row is $AGAIN, was $EST1"
        tx "$PARENT" delete_secrets "$(jq -nc --argjson acc "$ACC1" --arg p "$P1" '{accessor:$acc, profile:$p}')" "0 NEAR"
        if ok_tx "SP1 delete"; then
          expect_transfers "SP1 delete" "$PARENT" "$PARENT $H1"
          [[ "$(row "$ACC1" "$P1" "$PARENT")" == null ]] && pass "SP1 the row is gone" || fail "SP1 the row is still there after delete_secrets"
        fi
      fi
    fi
  fi
fi

# ── SP3: the Repo accessor's length ──────────────────────────────────────────
if want SP3; then
  log "SP3 a Repo accessor at 256 and at 257 bytes"
  R256=$(python3 -c 'import sys; b = sys.argv[1]; print(b + "r" * (256 - len(b)))' "github.com/outlayer-e2e/sp3-$TAG-")
  R257="${R256}x"
  [[ ${#R256} -eq 256 && ${#R257} -eq 257 ]] || { fail "SP3 could not build the repositories (${#R256}/${#R257})"; }
  P3="sp3-$TAG"
  CT3=$(openssl rand -base64 48 | tr -d '\n')
  ACC256=$(jq -nc --arg r "$R256" '{Repo:{repo:$r, branch:null}}')
  ACC257=$(jq -nc --arg r "$R257" '{Repo:{repo:$r, branch:null}}')
  TOO_LONG="Repository too long: 257 bytes, at most 256"

  EST256=$(estimate "$ACC256" "$P3" "$PARENT" "$CT3")
  if is_uint "$EST256"; then
    pass "SP3 256 bytes: the estimate answers ($EST256)"
    tx "$PARENT" store_secrets "$(jq -nc --argjson acc "$ACC256" --arg p "$P3" --arg c "$CT3" \
      '{accessor:$acc, profile:$p, encrypted_secrets_base64:$c, access:"AllowAll", vault_id:null}')" "$EST256 yoctoNEAR"
    if ok_tx "SP3 256-byte store"; then
      OWN_ROWS+=("$ACC256|$P3")
      H3=$(held_of "$(row "$ACC256" "$P3" "$PARENT")")
      [[ "$H3" == "$EST256" ]] && pass "SP3 the 256-byte row holds its estimate" || fail "SP3 the 256-byte row holds $H3, estimate $EST256"
      tx "$PARENT" delete_secrets "$(jq -nc --argjson acc "$ACC256" --arg p "$P3" '{accessor:$acc, profile:$p}')" "0 NEAR"
      ok_tx "SP3 delete" && expect_transfers "SP3 delete" "$PARENT" "$PARENT $H3"
    fi
  else
    fail "SP3 256 bytes: the estimate answered '$EST256'"
  fi

  RAW=$(view_raw estimate_storage_cost "$(estimate_args "$ACC257" "$P3" "$PARENT" "$CT3")")
  if grep -qF "$TOO_LONG" <<<"$RAW"; then pass "SP3 257 bytes: estimate_storage_cost refuses ($TOO_LONG)"
  else fail "SP3 257 bytes: the estimate did not refuse: $(near_why "$RAW")"; fi
  tx "$PARENT" store_secrets "$(jq -nc --argjson acc "$ACC257" --arg p "$P3" --arg c "$CT3" \
    '{accessor:$acc, profile:$p, encrypted_secrets_base64:$c, access:"AllowAll", vault_id:null}')" "0.1 NEAR"
  refused "SP3 257 bytes store_secrets" "$TOO_LONG"
  [[ "$RC" -eq 0 ]] && OWN_ROWS+=("$ACC257|$P3")
  [[ "$(row "$ACC257" "$P3" "$PARENT")" == null ]] && pass "SP3 no 257-byte row exists" || fail "SP3 a 257-byte row is on chain"
fi

# ── the agent rows ───────────────────────────────────────────────────────────

# agent_prepare <payer> <ciphertext> — the signed store_agent_secret call. Sets PREP_ARGS, PREP_DEP.
agent_prepare() {
  PREP_ARGS=""; PREP_DEP=""
  api_wk "$AGENT_WK" POST /wallet/v1/agent-secret/prepare \
    "$(jq -nc --arg h "$AGENT_H" --arg c "$2" --arg p "$1" '{wasm_hash:$h, encrypted_secrets_base64:$c, payer:$p}')" >/dev/null
  [[ "$HTTP" == 200 ]] || { WHY="prepare answered $HTTP: $(msg_of)"; return 1; }
  PREP_ARGS=$(jq -c '.args // empty' <<<"$BODY"); PREP_DEP=$(jq -r '.deposit // empty' <<<"$BODY")
  [[ "$(jq -r '.method_name // empty' <<<"$BODY")" == store_agent_secret && -n "$PREP_ARGS" ]] \
    || { WHY="prepare returned no store_agent_secret call"; return 1; }
}
# agent_delete — prepared for PARENT and sent by PARENT. Sets RC, TXH, WHY.
agent_delete() {
  RC=1; TXH=""
  api_wk "$AGENT_WK" POST /wallet/v1/agent-secret/delete/prepare \
    "$(jq -nc --arg h "$AGENT_H" --arg p "$PARENT" '{wasm_hash:$h, payer:$p}')" >/dev/null
  [[ "$HTTP" == 200 ]] || { WHY="delete/prepare answered $HTTP: $(msg_of)"; return 1; }
  local args; args=$(jq -c '.args // empty' <<<"$BODY")
  [[ -n "$args" ]] || { WHY="delete/prepare returned no call"; return 1; }
  tx "$PARENT" delete_agent_secret "$args" "0 NEAR"
  [[ $RC -eq 0 && -n "$TXH" ]]
}
# cli_write <plaintext-json> — the wallet stores a secret it sealed itself (agent pays).
# The CLI's output stays in a file; only `near_why` of it is ever printed.
cli_write() {
  OUTLAYER_NETWORK="$NETWORK" OUTLAYER_WALLET_KEY="$AGENT_WK" OUTLAYER_RPC_URL="$RPC_URL" \
    "$OUTLAYER_BIN" secrets set-for-agent "$1" --wasm-hash "$AGENT_H" --agent-pays >"$RUN_TMP/cli" 2>&1
}
# ct_after <previous> — the row's ciphertext once it differs from <previous> (final lags a write).
ct_after() {
  local i got=""
  for i in $(seq 1 15); do
    got=$(ct_of "$(row "$AGENT_ACC" "$AGENT" "$AGENT")")
    [[ -n "$got" && "$got" != "$1" ]] && { printf '%s' "$got"; return 0; }
    sleep 2
  done
  return 1
}
agent_row()   { row "$AGENT_ACC" "$AGENT" "$AGENT"; }
agent_vault() { local v; v=$(view get_secret_vault "$(jq -nc --argjson acc "$AGENT_ACC" --arg a "$AGENT" '{accessor:$acc, profile:$a, owner:$a}')"); jq -c . <<<"$v" 2>/dev/null || echo null; }
# agent_est <ciphertext> [vault-json] — the vault defaults to the binding the row has now.
agent_est()   { estimate "$AGENT_ACC" "$AGENT" "$AGENT" "$1" "${2:-$(agent_vault)}"; }

if $AGENT_ROWS; then
  log "agent wallet: mint, fund 0.3 NEAR, seal two ciphertexts"
  throttle
  REG_FILE="$RUN_TMP/reg"
  curl -sS --max-time 60 -X POST "$COORDINATOR_URL/register" -H 'Content-Type: application/json' -d '{}' -o "$REG_FILE" 2>/dev/null
  AGENT_WK=$(jq -r '.api_key // empty' "$REG_FILE" 2>/dev/null); AGENT=$(jq -r '.near_account_id // empty' "$REG_FILE" 2>/dev/null)
  if [[ "$AGENT_WK" != wk_* || ! "$AGENT" =~ ^[0-9a-f]{64}$ ]]; then
    fail "agent: /register minted no wallet: $(jq -c 'del(.api_key, .handoff_url)' "$REG_FILE" 2>/dev/null | head -c 200)"
    rm -f "$REG_FILE"
    cleanup; verdict "storage pricing"; exit $?
  fi
  rm -f "$REG_FILE"
  AGENT_H=$(openssl rand -hex 32)
  AGENT_ACC=$(jq -nc --arg h "$AGENT_H" '{WasmHash:{hash:$h}}')
  note "agent ${AGENT:0:12}…, accessor WasmHash ${AGENT_H:0:12}…"

  FUND_OUT=$(near --quiet tokens "$PARENT" send-near "$AGENT" "0.3 NEAR" network-config "$NETWORK" sign-with-keychain send 2>&1) \
    && AGENT_FUNDED=true || fail "agent: funding failed: $(near_why "$FUND_OUT")"
  for _ in $(seq 1 10); do account_exists "$AGENT" && break; sleep 2; done
  account_exists "$AGENT" || { fail "agent: ${AGENT:0:12}… is not on chain after funding"; cleanup; verdict "storage pricing"; exit $?; }

  C_BIG=""; C_SMALL=""
  if cli_write "$(jq -nc --arg v "$(openssl rand -hex 200)" '{SP_BIG:$v}')" && C_BIG=$(ct_after ""); then
    note "sealed the large ciphertext (${#C_BIG} bytes)"
  else fail "agent: set-for-agent (large) did not land: $(near_why < "$RUN_TMP/cli")"; fi
  if [[ -n "$C_BIG" ]] && want SP5; then
    if cli_write '{"SP_SMALL":"s"}' && C_SMALL=$(ct_after "$C_BIG"); then
      note "sealed the small ciphertext (${#C_SMALL} bytes)"
      (( ${#C_SMALL} < ${#C_BIG} )) || { fail "agent: the small ciphertext is not smaller (${#C_SMALL} ≥ ${#C_BIG})"; C_SMALL=""; }
    else fail "agent: set-for-agent (small) did not land: $(near_why < "$RUN_TMP/cli")"; fi
  fi

  # ── SP5: the wallet pays, then a third payer writes over the row ───────────
  if want SP5 && [[ -n "$C_SMALL" ]]; then
    log "SP5a a wallet-paid store over the row (POST /wallet/v1/agent-secret)"
    HELD_SMALL=$(held_of "$(agent_row)"); EST_BIG=$(agent_est "$C_BIG"); EST_SMALL=$(agent_est "$C_SMALL")
    if ! is_uint "$HELD_SMALL" || ! is_uint "$EST_BIG" || ! is_uint "$EST_SMALL"; then
      fail "SP5 cannot price the row: held '$HELD_SMALL', estimates '$EST_BIG' / '$EST_SMALL'"
    else
      api_wk "$AGENT_WK" POST /wallet/v1/agent-secret \
        "$(jq -nc --arg h "$AGENT_H" --arg c "$C_BIG" '{wasm_hash:$h, encrypted_secrets_base64:$c}')" >/dev/null
      TXH=$(jq -r '.tx_hash // empty' <<<"$BODY" 2>/dev/null)
      if [[ "$HTTP" == 200 && -n "$TXH" ]]; then
        ST=$(tx_status "$TXH" "$AGENT"); ATT=$(attached_of "$ST")
        if is_uint "$ATT"; then
          GOT=$(transfers_of "$ST" | sort); WANT="$AGENT $(sub "$(add "$ATT" "$HELD_SMALL")" "$EST_BIG")"
          [[ "$GOT" == "$WANT" ]] && pass "SP5a transfers: $WANT (attached $ATT + held $HELD_SMALL − price $EST_BIG)" \
            || fail "SP5a transfers: got [${GOT//$'\n'/; }], want [$WANT]"
        else fail "SP5a the transaction's attached deposit is unreadable ('$ATT')"; fi
        HB=$(held_of "$(agent_row)")
        [[ "$HB" == "$EST_BIG" ]] && pass "SP5a the row holds its estimate ($HB)" || fail "SP5a the row holds $HB, estimate $EST_BIG"
      else
        fail "SP5a POST /wallet/v1/agent-secret answered $HTTP: $(msg_of)"
      fi

      log "SP5b $STRANGER writes the smaller ciphertext over it, attaching 0"
      HELD=$(held_of "$(agent_row)")
      if ! is_uint "$HELD"; then fail "SP5b the row holds nothing readable ('$HELD')"
      elif agent_prepare "$STRANGER" "$C_SMALL"; then
        tx "$STRANGER" store_agent_secret "$PREP_ARGS" "0 NEAR"
        if ok_tx SP5b; then
          expect_transfers SP5b "$STRANGER" "$AGENT $(sub "$HELD" "$EST_SMALL")"
          R=$(agent_row)
          [[ "$(held_of "$R")" == "$EST_SMALL" ]] && pass "SP5b the row holds the new estimate ($EST_SMALL)" \
            || fail "SP5b the row holds $(held_of "$R"), estimate $EST_SMALL"
          [[ "$(ct_of "$R")" == "$C_SMALL" ]] && pass "SP5b the row carries the third payer's bytes" || fail "SP5b the row's bytes are not the ones written"
        fi
      else fail "SP5b $WHY"; fi

      log "SP5c $STRANGER writes the larger ciphertext, attaching 0"
      BEFORE=$(agent_row)
      if agent_prepare "$STRANGER" "$C_BIG"; then
        tx "$STRANGER" store_agent_secret "$PREP_ARGS" "0 NEAR"
        refused SP5c "Insufficient deposit for update"
        [[ "$(agent_row)" == "$BEFORE" ]] && pass "SP5c the row is unchanged" || fail "SP5c the row changed after a refused write"
      else fail "SP5c $WHY"; fi

      log "SP5d $PARENT deletes the row the third payer wrote"
      HELD=$(held_of "$(agent_row)"); B0=$(balance "$AGENT")
      if agent_delete; then
        expect_transfers SP5d "$PARENT" "$AGENT $HELD"
        B1=$(balance "$AGENT")
        if is_uint "$B0" && is_uint "$B1" && [[ "$(sub "$B1" "$B0")" == "$HELD" ]]; then pass "SP5d the agent's balance grew by exactly $HELD"
        else fail "SP5d the agent's balance went $B0 → $B1, the row held $HELD"; fi
        [[ "$(agent_row)" == null ]] && pass "SP5d the row is gone" || fail "SP5d the row is still there"
      else fail "SP5d delete: $WHY"; fi
    fi
  fi

  # ── SP4: the author pays, then the author deletes ──────────────────────────
  if want SP4 && [[ -n "$C_BIG" ]]; then
    if [[ "$(agent_row)" != null ]]; then
      agent_delete || fail "SP4 setup: the wallet's row could not be deleted first: $WHY"
    fi
    log "SP4a $PARENT stores the agent's secret through /wallet/v1/agent-secret/prepare"
    EST=""
    if [[ "$(agent_row)" != null ]]; then fail "SP4a the row is not absent before the store"
    elif ! agent_prepare "$PARENT" "$C_BIG"; then fail "SP4a $WHY"
    # priced with the vault the prepared call will bind
    elif EST=$(agent_est "$C_BIG" "$(jq -c '.vault_id // null' <<<"$PREP_ARGS")") && ! is_uint "$EST"; then
      fail "SP4a the estimate answered '$EST'"
    elif ! is_uint "$PREP_DEP" || [[ "$(python3 -c 'import sys; print(int(sys.argv[1]) >= int(sys.argv[2]))' "$PREP_DEP" "$EST")" != True ]]; then
      fail "SP4a the prepared deposit '$PREP_DEP' does not cover the estimate $EST"
    else
      tx "$PARENT" store_agent_secret "$PREP_ARGS" "$PREP_DEP yoctoNEAR"
      if ok_tx SP4a; then
        expect_transfers SP4a "$PARENT" "$PARENT $(sub "$PREP_DEP" "$EST")"
        HA=$(held_of "$(agent_row)")
        [[ "$HA" == "$EST" ]] && pass "SP4a the agent's row holds the estimate ($EST)" || fail "SP4a the row holds $HA, estimate $EST"
        [[ "$(row "$AGENT_ACC" "$AGENT" "$PARENT")" == null ]] && pass "SP4a $PARENT owns no such row: the owner is the agent" \
          || fail "SP4a a row is filed under $PARENT"

        log "SP4b $PARENT, the author, deletes it"
        B0=$(balance "$AGENT")
        if agent_delete; then
          expect_transfers SP4b "$PARENT" "$AGENT $HA"
          B1=$(balance "$AGENT")
          if is_uint "$B0" && is_uint "$B1" && [[ "$(sub "$B1" "$B0")" == "$HA" ]]; then pass "SP4b the agent's balance grew by exactly $HA"
          else fail "SP4b the agent's balance went $B0 → $B1, the row held $HA"; fi
          [[ "$(agent_row)" == null ]] && pass "SP4b the row is gone" || fail "SP4b the row is still there"
        else fail "SP4b delete: $WHY"; fi
      fi
    fi
  fi
fi

cleanup
trap - EXIT
verdict "storage pricing"
