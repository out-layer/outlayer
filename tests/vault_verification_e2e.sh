#!/usr/bin/env bash
# Vault verification and the vault's exit, on a test network.
#
# What `unified_vault_e2e.sh` cannot reach, because the CLI always deploys a
# well-formed vault of the newest version:
#
#   C  the CANONICAL build (the hash committed in vault-contract/res, the one a
#      mainnet approval names) deployed, verified, served and read by the CLI;
#      it has no way to add a TEE key, and its exit waits out the window
#   R  vaults the keystore must NOT verify — another key on the account, another
#      key in `new`, none in `new`, a lowering of the exit window pending — and
#      what the exit of each of them does
#   O  a vault of an EARLIER version, the one with `propose_tee_key`: it is
#      verified and served as before, a key added to it changes nothing it
#      serves, the CLI names that key, and its exit removes every TEE key;
#      and a vault that was verified long ago still gets the same master
#      (tests/vault_continuity.sh)
#
# Every vault here is deployed by hand (`near contract deploy … use-global-hash`),
# so that each row chooses the key in `new` and the key on the account.
#
# Run:  PARENT=<account with ~4 NEAR> ./tests/vault_verification_e2e.sh --apply
#       ONLY=C,R1 …        a subset (C, R1, R2, R3, R4, O)
#       OLD_VERSION_HASH   the earlier version O deploys (default: testnet's `v2-test-timing`)
# Without --apply it prints the rows and deploys nothing.
#
# Leaves behind: the C vault (locked, an exit pending for its two-day window,
# 1 NEAR) and the R2 vault (its exit cannot complete — that is the row).
# A row skipped for want of a build or a CLI is counted and named at the end.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APPLY=false; [[ "${1:-}" == "--apply" ]] && APPLY=true
NETWORK="${NETWORK:-testnet}"
[[ "$NETWORK" == testnet ]] || { echo "this suite deploys throwaway vaults: testnet only" >&2; exit 2; }
export OUTLAYER_NETWORK="$NETWORK"
source "$SCRIPT_DIR/lib/rpc.sh"

PARENT="${PARENT:-}"
COORDINATOR_URL="${COORDINATOR_URL:-https://testnet-api.outlayer.ai}"
KEYSTORE_DAO_ID="${KEYSTORE_DAO_ID:-dao.outlayer.$NETWORK}"
MPC_CONTRACT_ID="${MPC_CONTRACT_ID:-v1.signer-prod.testnet}"
OUTLAYER_BIN="${OUTLAYER_BIN:-$(command -v outlayer || true)}"
CREDS="$HOME/.near-credentials/$NETWORK"
STAMP="$(date +%s)"
ONLY="${ONLY:-C,R1,R2,R3,R4,O}"
OLD_VERSION_HASH="${OLD_VERSION_HASH:-4RNBF8dFqvJ4RycFsqUeALLrPveFWQkkkjPV7JRAYhbR}"
DAY=86400

log()  { printf '\n\033[36m▶ %s\033[0m\n' "$*" >&2; }
pass() { printf '\033[32m✓ %s\033[0m\n' "$*" >&2; PASS=$((PASS+1)); }
fail() { printf '\033[31m✗ %s\033[0m\n' "$*" >&2; FAILED=$((FAILED+1)); }
note() { printf '\033[35m• %s\033[0m\n' "$*" >&2; }
skip() { printf '\033[33m• SKIPPED %s\033[0m\n' "$*" >&2; SKIPPED=$((SKIPPED+1)); }
PASS=0; FAILED=0; SKIPPED=0
wanted() { [[ ",$ONLY," == *",$1,"* ]]; }
for _g in ${ONLY//,/ }; do
  case "$_g" in C|R1|R2|R3|R4|O) ;; *) echo "✗ ONLY names '$_g': the row groups are C, R1, R2, R3, R4, O" >&2; exit 2 ;; esac
done
# check <description> <command…>: a row that passes when the command succeeds
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

if [[ "$APPLY" != true ]]; then
  cat >&2 <<EOF
Dry run. With --apply, as PARENT=${PARENT:-<unset>} on $NETWORK:
  C   canonical build: deploy → verified → CLI status/verify → a wallet → no propose_tee_key → exit waits its window
  R1  another key on the account and in new    → not verified; the exit completes
  R2  the keystore's key on the account, another in new → not verified; the exit cannot complete
  R3  the keystore's key on the account, none in new    → not verified; the exit leaves the TEE key on
  R4  a lowering of the exit window pending    → not verified until it is in force, then verified
  O   an earlier version, with propose_tee_key  → verified, served, a key added changes nothing, the exit removes every key;
      vault.\$PARENT, verified long ago         → one derivation path and one key through its whole history
EOF
  exit 0
fi
[[ -n "$PARENT" ]] || { echo "USAGE: PARENT=<account> $0 --apply" >&2; exit 1; }
[[ -f "$CREDS/$PARENT.json" ]] || { echo "no key for $PARENT in $CREDS" >&2; exit 1; }
echo "RPC: $(rpc_url_public)   coordinator: $COORDINATOR_URL   parent: $PARENT" >&2

# ── chain reads ────────────────────────────────────────────────────────────
rpc() { curl -sS --max-time 30 "$RPC_URL" -H 'Content-Type: application/json' -d "$1"; }
# view <account> <method> [args-json] → the call's JSON, or nothing when it fails
view() {
  local args=${3:-}; [[ -n "$args" ]] || args='{}'
  args=$(printf '%s' "$args" | base64 | tr -d '\n')
  rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"query\",\"params\":{\"request_type\":\"call_function\",\"finality\":\"final\",\"account_id\":\"$1\",\"method_name\":\"$2\",\"args_base64\":\"$args\"}}" \
    | python3 -I -c 'import sys,json
r=json.load(sys.stdin).get("result",{})
if "result" in r: print(bytes(r["result"]).decode())'
}
# view_error <account> <method> → the reason a view failed, or nothing when it answered
view_error() {
  rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"query\",\"params\":{\"request_type\":\"call_function\",\"finality\":\"final\",\"account_id\":\"$1\",\"method_name\":\"$2\",\"args_base64\":\"e30=\"}}" \
    | jq -r '.result.error // .error.data // .error.message // empty' 2>/dev/null | head -c 300
}
state()      { view "$1" get_state; }
state_get()  { state "$1" | jq -r "$2"; }
# await_state <vault> <jq filter>: a transaction's effect reaches the final block a few seconds after it executed
await_state() { local n; for n in 1 2 3 4 5 6 7 8; do [[ "$(state_get "$1" "$2" 2>/dev/null)" == true ]] && return 0; sleep 3; done; return 1; }
# await_keys <vault> <expected, as `keys` prints>: the same for the account's key list
await_keys() { local n; for n in 1 2 3 4 5 6 7 8; do [[ "$(keys "$1")" == "$2" ]] && return 0; sleep 3; done; return 1; }
verified()   { [[ "$(view "$KEYSTORE_DAO_ID" is_vault_verified "{\"vault_id\":\"$1\"}")" == true ]]; }
not_verified() { [[ "$(view "$KEYSTORE_DAO_ID" is_vault_verified "{\"vault_id\":\"$1\"}")" == false ]]; }
# keys <account> → "<public_key> <FullAccess|method,method>" per line, sorted
keys() {
  rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"query\",\"params\":{\"request_type\":\"view_access_key_list\",\"finality\":\"final\",\"account_id\":\"$1\"}}" \
    | jq -r '.result.keys[] | "\(.public_key) \(if .access_key.permission == "FullAccess" then "FullAccess" else (.access_key.permission.FunctionCall.method_names | join(",")) end)"' | sort
}
code_hash() {
  rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"query\",\"params\":{\"request_type\":\"view_account\",\"finality\":\"final\",\"account_id\":\"$1\"}}" \
    | jq -r '.result.global_contract_hash // .result.code_hash'
}
block_ts() { rpc '{"jsonrpc":"2.0","id":1,"method":"block","params":{"finality":"final"}}' | jq -r '.result.header.timestamp'; }
# wait_until <block timestamp, ns>: the chain's own clock, not this machine's
wait_until() {
  local target=$1 now n=0
  [[ "$target" =~ ^[0-9]+$ ]] || { fail "no timestamp to wait for"; return 1; }
  while now=$(block_ts); [[ "$now" =~ ^[0-9]+$ ]] || now=0; [[ "$now" -lt "$target" ]]; do
    n=$((n+1)); [[ $n -gt 60 ]] && { fail "the chain did not reach timestamp $target in 5 min"; return 1; }
    sleep 5
  done
}

# ── transactions ───────────────────────────────────────────────────────────
# tx <signer> <contract> <method> <args-json> [gas]: rc 0 when the transaction succeeded
tx() {
  near contract call-function as-transaction "$2" "$3" json-args "$4" prepaid-gas "${5:-100} Tgas" attached-deposit '0 NEAR' \
    sign-as "$1" network-config "$NETWORK" sign-with-keychain send >"$TX_LOG" 2>&1
}
TX_LOG="$(mktemp -t vault_verification.XXXXXX)"; trap 'rm -f "$TX_LOG"' EXIT
# The reason of the last `near` call, as tests/lib/near_sign.sh reads it: never its raw output.
why() { near_why "$(cat "$TX_LOG")"; }

b58() { python3 -I -c 'import sys
a="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"; b=bytes.fromhex(sys.argv[1]); n=int.from_bytes(b,"big"); s=""
while n: n,r=divmod(n,58); s=a[r]+s
print("1"*(len(b)-len(b.lstrip(b"\0")))+s)' "$1"; }
# A public key nobody holds: the private half is never written anywhere.
fresh_pubkey() {
  local hex; hex=$(openssl genpkey -algorithm ed25519 -outform DER 2>/dev/null | openssl pkey -inform DER -pubout -outform DER 2>/dev/null | tail -c 32 | xxd -p -c 64)
  [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || { echo "openssl cannot make an ed25519 key here" >&2; exit 1; }
  echo "ed25519:$(b58 "$hex")"
}
derived_key() {
  curl -sS --max-time 30 -X POST "$COORDINATOR_URL/customer/derive-tee-key" -H 'Content-Type: application/json' \
    -d "{\"vault_account_id\":\"$1\"}" 2>/dev/null | jq -r '.public_key // empty' 2>/dev/null || true
}
# verify <vault> → sets VERIFY_HTTP and VERIFY_BODY
verify() {
  local raw; raw=$(curl -sS --max-time 120 -w '\nHTTP:%{http_code}' -X POST "$COORDINATOR_URL/customer/sign-verification" \
    -H 'Content-Type: application/json' -d "{\"vault_account_id\":\"$1\"}" 2>/dev/null || echo $'\nHTTP:000')
  VERIFY_HTTP="${raw##*HTTP:}"; VERIFY_BODY="${raw%$'\n'HTTP:*}"
}
refused_naming() { [[ "$VERIFY_HTTP" == 400 && "$VERIFY_BODY" == *"$1"* ]]; }
already_verified() { [[ "$VERIFY_HTTP" == 200 && "$(jq -r '.already_verified // empty' <<<"$VERIFY_BODY" 2>/dev/null)" == true ]]; }
# register <vault> → sets WK (never printed) and ADDR; rc 0 when both came back
register() {
  local resp; resp=$(curl -sS --max-time 120 -X POST "$COORDINATOR_URL/register" -H 'Content-Type: application/json' -d "{\"vault_id\":\"$1\"}" 2>/dev/null || true)
  WK=$(jq -r '.api_key // empty' <<<"$resp" 2>/dev/null || true); ADDR=$(jq -r '.near_account_id // empty' <<<"$resp" 2>/dev/null || true)
  REGISTER_SAID=$(jq -c '{error, message}' <<<"$resp" 2>/dev/null | cut -c1-200 || true)
  [[ "$WK" == wk_* && "$ADDR" =~ ^[0-9a-f]{64}$ ]]
}
# address → "<address> <vault_id>" as the wallet of $WK reads it
address() { curl -sS --max-time 60 -H @<(printf '%s\n' "Authorization: Bearer $WK") "$COORDINATOR_URL/wallet/v1/address?chain=near" 2>/dev/null | jq -r '"\(.address // empty) \(.vault_id // empty)"' 2>/dev/null || true; }

# deploy <vault> <code hash> <key in new: a public key or null> <key on the account> <exit window, s> <NEAR>
# The vault ends with the one function-call key and no key of its own; the
# bootstrap key stays in $CREDS/<vault>.json for the exit to install again.
deploy() {
  local vault=$1 hash=$2 in_new=$3 on_account=$4 window=$5 near_amount=$6 new_key=null
  [[ "$in_new" != null ]] && new_key="\"$in_new\""
  near account create-account fund-myself "$vault" "$near_amount NEAR" autogenerate-new-keypair save-to-legacy-keychain \
    sign-as "$PARENT" network-config "$NETWORK" sign-with-keychain send >"$TX_LOG" 2>&1 || { fail "create $vault: $(why)"; return 1; }
  BOOT_KEY=$(jq -r .public_key "$CREDS/$vault.json")
  near contract deploy "$vault" use-global-hash "$hash" with-init-call new \
    json-args "{\"parent\":\"$PARENT\",\"keystore_dao\":\"$KEYSTORE_DAO_ID\",\"mpc_contract\":\"$MPC_CONTRACT_ID\",\"initial_tee_pubkey\":$new_key,\"initial_exit_window\":$window}" \
    prepaid-gas '30 Tgas' attached-deposit '0 NEAR' network-config "$NETWORK" sign-with-keychain send >"$TX_LOG" 2>&1 || { fail "deploy $vault: $(why)"; return 1; }
  near account add-key "$vault" grant-function-call-access --allowance unlimited --contract-account-id "$vault" --function-names request_master \
    use-manually-provided-public-key "$on_account" network-config "$NETWORK" sign-with-keychain send >"$TX_LOG" 2>&1 || { fail "add the TEE key to $vault: $(why)"; return 1; }
  near account delete-keys "$vault" public-keys "$BOOT_KEY" network-config "$NETWORK" sign-with-keychain send >"$TX_LOG" 2>&1 || { fail "drop the bootstrap key of $vault: $(why)"; return 1; }
  await_keys "$vault" "$on_account request_master" || { fail "$vault does not hold exactly the one request_master key"; return 1; }
}
# exit_vault <vault>: the parent's unilateral exit to the bootstrap key. rc 0 when the vault is
# unlocked. EXIT_ENDED says how far it got — `unlocked`, `swap_failed` (finalize ran and the
# contract logged that its key swap failed), or the step that did not happen — and
# EXIT_WINDOW the seconds the contract set between the start and the earliest finalize.
exit_vault() {
  local vault=$1 after
  EXIT_ENDED="initiate refused"; EXIT_WINDOW=""
  tx "$PARENT" "$vault" unilateral_initiate_recovery '{}' 30 || { note "initiate on $vault: $(why)"; return 1; }
  EXIT_ENDED="no recovery recorded"
  await_state "$vault" '.recovery != null' || return 1
  after=$(state_get "$vault" '.recovery.finalize_after')
  EXIT_WINDOW=$(state_get "$vault" '(.recovery.finalize_after - .recovery.initiated_at) / 1000000000 | round')
  EXIT_ENDED="window not reached"
  wait_until "$after" || return 1
  EXIT_ENDED="finalize refused"
  tx "$PARENT" "$vault" finalize_recovery "{\"new_parent_pubkey\":\"$(jq -r .public_key "$CREDS/$vault.json")\"}" 150 || { note "finalize on $vault: $(why)"; return 1; }
  if grep -q 'recovery_finalize_swap_failed' "$TX_LOG"; then EXIT_ENDED="swap_failed"; return 1; fi
  EXIT_ENDED="not unlocked"
  await_state "$vault" '.unlocked' || return 1
  EXIT_ENDED="unlocked"
}
# reclaim <vault>: an unlocked vault's balance goes back to the parent
reclaim() {
  near account delete-account "$1" beneficiary "$PARENT" network-config "$NETWORK" sign-with-keychain send >"$TX_LOG" 2>&1 \
    && rm -f "$CREDS/$1.json" || note "$1 not deleted: $(why)"
}

# ── the two builds ─────────────────────────────────────────────────────────
VERSIONS=$(view "$KEYSTORE_DAO_ID" list_approved_vault_versions)
CANONICAL=$(b58 "$(shasum -a 256 "$SCRIPT_DIR/../vault-contract/res/vault_contract.wasm" | cut -d' ' -f1)")
NEWEST=$(jq -r '[.[] | select(.[1].deprecated | not)] | max_by(.[1].approved_at | tonumber) | .[0]' <<<"$VERSIONS")
jq -e --arg h "$CANONICAL" 'any(.[]; .[0] == $h and (.[1].deprecated | not))' <<<"$VERSIONS" >/dev/null \
  || { echo "the committed build $CANONICAL is not an approved, non-deprecated version on $KEYSTORE_DAO_ID" >&2; exit 1; }
SHORT=""; [[ "$NEWEST" != "$CANONICAL" ]] && SHORT="$NEWEST"
note "canonical build $CANONICAL; build with test windows ${SHORT:-none approved}"

# ═══ C: the canonical build ════════════════════════════════════════════════
if wanted C; then
  V="vc$STAMP.$PARENT"
  log "C canonical build as $V"
  K=$(derived_key "$V"); [[ "$K" == ed25519:* ]] || { fail "C no derived key for $V"; K=""; }
  if [[ -n "$K" ]] && deploy "$V" "$CANONICAL" "$K" "$K" "$DAY" 1; then
    check "C1 the account runs the committed build" test "$(code_hash "$V")" = "$CANONICAL"
    verify "$V"
    check "C2 the keystore verifies it (HTTP $VERIFY_HTTP)" test "$VERIFY_HTTP" = 200
    check "C2 the DAO holds it verified" verified "$V"
    verify "$V"
    check "C3 a second verification answers 200 and names it already verified" already_verified

    if [[ -n "$OUTLAYER_BIN" ]]; then
      OUT=$("$OUTLAYER_BIN" vault status "$V" 2>&1) && pass "C4 \`outlayer vault status\` reads it" || fail "C4 \`outlayer vault status\` exits $?"
      OUT=$("$OUTLAYER_BIN" vault verify "$V" 2>&1) || true
      check "C4 \`outlayer vault verify\` passes it, TEE key included" grep -q 'Result: PASS' <<<"$OUT"
      check "C4 and it compared the TEE key" grep -q "TEE key is the keystore's .*OK" <<<"$OUT"
    else
      skip "C4 — no outlayer CLI on PATH (OUTLAYER_BIN)"
    fi

    if register "$V"; then
      pass "C5 a wallet under it gets an address: the keystore derived the vault's master"
      check "C5 the wallet reads the same address back, in this vault" test "$(address)" = "$ADDR $V"
    else
      fail "C5 /register under $V: $REGISTER_SAID"
    fi

    tx "$PARENT" "$V" propose_tee_key "{\"public_key\":\"$(fresh_pubkey)\"}" 100 && fail "C6 propose_tee_key succeeded" \
      || check "C6 the build has no propose_tee_key" grep -q 'MethodNotFound\|MethodResolveError' "$TX_LOG"
    check "C6 the account still holds the one key" await_keys "$V" "$K request_master"
    check "C7 get_state names no registered key" test "$(state_get "$V" '.registered_tee_keys | length')" = 0
    check "C7 there is no get_registered_keys view" grep -q 'MethodNotFound\|MethodResolveError' <<<"$(view_error "$V" get_registered_keys)"

    tx "$PARENT" "$V" set_exit_window "{\"new_window_secs\":$((2*DAY))}" 30 || note "raise the window: $(why)"
    check "C8 raising the exit window applies at once" await_state "$V" ".unilateral_exit_window_secs == $((2*DAY)) and .pending_exit_window == null"
    tx "$PARENT" "$V" set_exit_window "{\"new_window_secs\":$DAY}" 30 || note "lower the window: $(why)"
    check "C8 lowering it waits: the window in force stays, the lowering is pending" \
      await_state "$V" ".unilateral_exit_window_secs == $((2*DAY)) and .pending_exit_window.secs == $DAY"

    if [[ -n "$OUTLAYER_BIN" ]] && "$OUTLAYER_BIN" vault initiate-unilateral-recovery "$V" >"$TX_LOG" 2>&1; then :
    else tx "$PARENT" "$V" unilateral_initiate_recovery '{}' 30 || true; fi
    await_state "$V" '.recovery != null' || true
    WAIT=$(state_get "$V" 'if .recovery then ((.recovery.finalize_after - .recovery.initiated_at) / 1000000000 | round) else -1 end' || true)
    check "C9 the exit is pending for the window in force ($WAIT s)" test "$(state_get "$V" '.recovery.trigger'):$WAIT" = "Unilateral:$((2*DAY))"
    tx "$PARENT" "$V" finalize_recovery "{\"new_parent_pubkey\":\"$(jq -r .public_key "$CREDS/$V.json")\"}" 150 && fail "C9 finalize went through inside the window" \
      || check "C9 finalize inside the window is refused" grep -q 'recovery delay not yet elapsed' "$TX_LOG"
    check "C9 the vault is still locked under the one key" test "$(state_get "$V" '.unlocked') $(keys "$V")" = "false $K request_master"
    note "C leaves $V locked with an exit pending; its bootstrap key is $CREDS/$V.json"
  fi
fi

# ═══ R: what the keystore does not verify ══════════════════════════════════
if [[ -z "$SHORT" ]]; then
  for row in R1 R2 R3 R4; do wanted "$row" && skip "$row — no build with test windows is approved on $KEYSTORE_DAO_ID"; done
else
  if wanted R1; then
    V="vr1$STAMP.$PARENT"; log "R1 another key on the account and in new — $V"
    OTHER=$(fresh_pubkey)
    if deploy "$V" "$SHORT" "$OTHER" "$OTHER" 60 0.3; then
      verify "$V"
      check "R1 refused, naming the access key (HTTP $VERIFY_HTTP)" refused_naming "vault's access key is"
      check "R1 the DAO does not hold it verified" not_verified "$V"
      if exit_vault "$V"; then
        pass "R1 the parent's exit completes"
        check "R1 after it the parent's key is the only one" test "$(keys "$V")" = "$(jq -r .public_key "$CREDS/$V.json") FullAccess"
        reclaim "$V"
      else fail "R1 the parent's exit did not complete (ended: $EXIT_ENDED)"; fi
    fi
  fi

  if wanted R2; then
    V="vr2$STAMP.$PARENT"; log "R2 the keystore's key on the account, another in new — $V"
    K=$(derived_key "$V"); OTHER=$(fresh_pubkey)
    if [[ "$K" != ed25519:* ]]; then fail "R2 no derived key for $V"
    elif deploy "$V" "$SHORT" "$OTHER" "$K" 60 0.3; then
      verify "$V"
      check "R2 refused, naming initial_tee_key (HTTP $VERIFY_HTTP)" refused_naming "vault's initial_tee_key is"
      check "R2 the DAO does not hold it verified" not_verified "$V"
      if exit_vault "$V"; then fail "R2 the exit completed: the swap deleted a key that is not on the account"
      else
        check "R2 the exit cannot complete: finalize ran and its key swap failed (ended: $EXIT_ENDED)" test "$EXIT_ENDED" = swap_failed
        check "R2 the vault stays locked, its exit still pending, under the keystore's key" \
          test "$(state_get "$V" '"\(.unlocked) \(.recovery != null)"') $(keys "$V")" = "false true $K request_master"
      fi
      rm -f "$CREDS/$V.json"
    fi
  fi

  if wanted R3; then
    V="vr3$STAMP.$PARENT"; log "R3 the keystore's key on the account, none in new — $V"
    K=$(derived_key "$V")
    if [[ "$K" != ed25519:* ]]; then fail "R3 no derived key for $V"
    elif deploy "$V" "$SHORT" null "$K" 60 0.3; then
      verify "$V"
      check "R3 refused, naming initial_tee_key (HTTP $VERIFY_HTTP)" refused_naming "vault's initial_tee_key is absent"
      check "R3 the DAO does not hold it verified" not_verified "$V"
      if exit_vault "$V"; then
        pass "R3 the parent's exit completes"
        check "R3 and leaves the TEE key on the account beside the parent's" \
          test "$(keys "$V")" = "$(printf '%s\n' "$K request_master" "$(jq -r .public_key "$CREDS/$V.json") FullAccess" | sort)"
        reclaim "$V"
      else fail "R3 the parent's exit did not complete (ended: $EXIT_ENDED)"; fi
    fi
  fi

  if wanted R4; then
    V="vr4$STAMP.$PARENT"; log "R4 a lowering of the exit window pending — $V"
    K=$(derived_key "$V")
    if [[ "$K" != ed25519:* ]]; then fail "R4 no derived key for $V"
    elif deploy "$V" "$SHORT" "$K" "$K" 120 0.6; then
      tx "$PARENT" "$V" set_exit_window '{"new_window_secs":60}' 30 || note "lower the window: $(why)"
      check "R4 the lowering is pending" await_state "$V" '.pending_exit_window.secs == 60'
      EFFECTIVE=$(state_get "$V" '.pending_exit_window.effective_at // empty' || true)
      verify "$V"
      check "R4 refused while it is pending (HTTP $VERIFY_HTTP)" refused_naming "lowering of the exit window is pending"
      check "R4 the DAO does not hold it verified" not_verified "$V"
      if wait_until "$EFFECTIVE"; then
        sleep 6
        verify "$V"
        check "R4 verified once the lowering is in force (HTTP $VERIFY_HTTP)" test "$VERIFY_HTTP" = 200
        check "R4 the DAO holds it verified" verified "$V"
      fi
      if exit_vault "$V"; then
        pass "R4 the parent's exit completes"
        check "R4 it waited the lowered window ($EXIT_WINDOW s)" test "$EXIT_WINDOW" = 60
        check "R4 after it the parent's key is the only one" test "$(keys "$V")" = "$(jq -r .public_key "$CREDS/$V.json") FullAccess"
        reclaim "$V"
      else fail "R4 the parent's exit did not complete (ended: $EXIT_ENDED)"; fi
    fi
  fi
fi

# ═══ O: a vault of an earlier version ══════════════════════════════════════
if wanted O; then
  if ! jq -e --arg h "$OLD_VERSION_HASH" 'any(.[]; .[0] == $h)' <<<"$VERSIONS" >/dev/null; then
    skip "O1–O6 — $OLD_VERSION_HASH is not an approved version on $KEYSTORE_DAO_ID"
  else
    V="vo$STAMP.$PARENT"; log "O an earlier version, with propose_tee_key — $V"
    K=$(derived_key "$V")
    if [[ "$K" != ed25519:* ]]; then fail "O no derived key for $V"
    elif deploy "$V" "$OLD_VERSION_HASH" "$K" "$K" 60 1; then
      verify "$V"
      check "O1 the keystore verifies a vault of the earlier version (HTTP $VERIFY_HTTP)" test "$VERIFY_HTTP" = 200
      check "O1 the DAO holds it verified" verified "$V"
      if register "$V"; then pass "O2 a wallet under it gets an address"; else fail "O2 /register under $V: $REGISTER_SAID"; fi

      # A keystore key the DAO approves today, added by anyone: this version allows it.
      ADDED=$(view "$KEYSTORE_DAO_ID" get_approved_keystores '{"from_index":0,"limit":500}' | jq -r '[.[] | select(startswith("ed25519:"))] | last // empty' 2>/dev/null || true)
      if [[ -z "$ADDED" ]]; then
        fail "O3 the DAO lists no ed25519 keystore key to add"
      elif tx "$PARENT" "$V" propose_tee_key "{\"public_key\":\"$ADDED\"}" 100; then
        check "O3 propose_tee_key adds a second request_master key" \
          await_keys "$V" "$(printf '%s\n' "$K request_master" "$ADDED request_master" | sort)"
        check "O4 the wallet is served as before: the same address, in this vault" test "$(address)" = "$ADDR $V"
        if [[ -n "$OUTLAYER_BIN" ]]; then
          OUT=$("$OUTLAYER_BIN" vault verify "$V" 2>&1) || true
          check "O5 \`outlayer vault verify\` counts two request_master keys" grep -q 'holds 2 request_master keys' <<<"$OUT"
          check "O5 and names the added one" grep -qF "request_master key $ADDED" <<<"$OUT"
          check "O5 and says it is not safe" grep -q 'Result: NOT SAFE' <<<"$OUT"
        else skip "O5 — no outlayer CLI on PATH (OUTLAYER_BIN)"; fi
      else
        fail "O3 propose_tee_key with an approved keystore key: $(why)"
      fi
      if exit_vault "$V"; then
        pass "O6 the parent's exit completes"
        check "O6 after it the parent's key is the only one" test "$(keys "$V")" = "$(jq -r .public_key "$CREDS/$V.json") FullAccess"
        reclaim "$V"
      else fail "O6 the parent's exit did not complete (ended: $EXIT_ENDED)"; fi
    fi
  fi

  OLD="vault.$PARENT"
  if [[ -n "$(state "$OLD")" ]] && verified "$OLD"; then
    log "O7 $OLD, verified long ago: its whole history of derivations"
    if OUT=$(NETWORK="$NETWORK" COORDINATOR_URL="$COORDINATOR_URL" bash "$SCRIPT_DIR/vault_continuity.sh" "$OLD" 2>&1); then
      pass "O7 $OLD: $(grep -E '✓' <<<"$OUT" | sed 's/^ *✓ *//' | head -1)"
    else fail "O7 $OLD is not continuous: $(grep '✗' <<<"$OUT" | head -3 | tr '\n' ' ')"; fi
    verify "$OLD"
    check "O7 verifying it again changes nothing (HTTP $VERIFY_HTTP, already verified)" already_verified
  else
    skip "O7 — $OLD is not a verified vault on $NETWORK"
  fi
fi

echo >&2
[[ $((PASS + FAILED)) -gt 0 ]] || { printf '\033[31m✗ no row ran: %s skipped\033[0m\n' "$SKIPPED" >&2; exit 1; }
[[ $SKIPPED -eq 0 ]] || printf '\033[33m• skipped: %s\033[0m\n' "$SKIPPED" >&2
if [[ $FAILED -eq 0 ]]; then printf '\033[32m✓ passed: %s\033[0m\n' "$PASS" >&2
else printf '\033[32m✓ passed: %s\033[0m\n\033[31m✗ FAILED: %s\033[0m\n' "$PASS" "$FAILED" >&2; exit 1; fi
