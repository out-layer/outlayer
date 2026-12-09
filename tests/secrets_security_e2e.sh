#!/usr/bin/env bash
#
# The adversarial rows of the secrets catalogue: what a hostile or careless
# caller can do to the one secret model, against a PUBLISHED test-secrets
# project. `03_project_model.sh` in the example's tests is the happy path and
# the delegation rows; this is everything that should be REFUSED, and how.
#
# Every refusal here is judged on three things at once: the verdict, the
# STATUS (a 4xx, or a finished call — never a 5xx) and the TIME (an answer, not
# a hang). A refusal that hangs is a refused run the worker never settled;
# such a case is reported as a FINDING with the call id rather than as a pass.
#
#   N1  a condition nested 200 deep never sits on chain: the contract refuses it
#   N2  a condition nested 60 deep is stored, evaluated within the call's own
#       timeout, and still decides correctly (owner in, stranger out)
#   M1–M8  a hostile secrets_ref over HTTPS — an account that does not exist,
#       an empty one, 300 characters, unicode, a colon; a profile with a slash,
#       whitespace, 10 KB — is answered, never with a 5xx, never with the secret
#   B1–B4  a malformed secrets_ref SHAPE — no profile, a number for the
#       account, extra fields, a megabyte — is refused at the door, never a 5xx
#   R1  a non-owner's update_access changes nothing: the contract refuses and
#       the row is byte-identical
#   R2  the owner's own empty whitelist refuses the owner's own run; the
#       author's row is untouched, so the project still runs for a caller who
#       names nothing
#   Y1  async:true with a secrets_ref sees the same environment as sync, read
#       back through /calls/{id}
#   S1  a wallet the row does not name is refused, with and without
#       use_bound_identity — a binding moves the name a guest acts as, not
#       access
#   P1  header AND body on a connector: the body's row wins [AGENT_SECRET_MODE;
#       RUN_CONNECTOR_BODY=0 skips it on a coordinator too old to honour a body
#       secrets_ref on the connector path]
#   D3  a wallet with an ACTIVE personal binding names the owner's row and sets
#       use_bound_identity → the secret arrives, `sender` becomes the BOUND
#       account, and `payer` stays the wallet. The third is the point: a binding
#       moves the name a guest acts as, never whose money or whose access
#   D2  the same grant on the ON-CHAIN door: the wallet signs
#       `request_execution` itself and the secret arrives, judged by the
#       transaction's own receipt tree rather than by the send being accepted
#   D9  a wallet with an ACTIVE binding, asking for a row that does not name
#       it, is refused — even though the name it wears is a subaccount of the
#       owner's own account. The control call runs first, so the refusal is
#       known to come from the condition and not from a dead binding
#   C6  the first call after a new version is activated, carrying a secrets_ref
#       → the re-queue path still passes the reference through
#   C8  two agents firing at once, each naming its OWN row: neither ever sees the
#       other's secret. The one thing a single-threaded test cannot show
#   C9  a connector call naming secrets but NO operation → refused for the
#       operation, not for the secrets: nothing is decrypted for a call that
#       will not run. Live, the COORDINATOR's door refuses before the worker
#       is reached; the worker's own ordering guard is pinned by a unit test
#   D7  the binding is revoked and the grant stands: the wallet keeps reading
#       the secret until the OWNER edits the row. Destructive — it ends the
#       binding D3 and D9 need, so it runs last and only with
#       D7_DESTROY_BINDING=1
#   X1  the on-chain door judges the transaction's SIGNER: `user_account_id`
#       is `signer_id`. A contract the owner signs one transaction to
#       (tests/deputy-stub) is the predecessor and the payer when it relays
#       request_execution naming the owner's own row; judged by the signer,
#       the owner's own whitelist admits it — the run completes and the event
#       names the owner. That is what judging the signer means: any contract
#       the owner signs to can drive the owner's credentialed app with input
#       of its own. A door that also judged the predecessor would flip this row
#   D12 the body claims another sender_id on a key owned by the owner → the
#       guest sees the payer and the row is judged against the key's owner
#   U10b a 10 KB profile on the ON-CHAIN door → not-found or a clean refusal
#   U12b an AccountPattern that is not a regex → the owner's own run refused
#       with a parse message; a caller naming no row unaffected
#   N3  the chain-read bound: a sixth leaf that can only be answered by asking
#       the chain is refused by the contract and the row is unchanged; five are
#       stored, admit the owner, refuse the stranger, and leave others alone
#   E1  a planted value reaches the GUEST and nowhere else: not in the call's
#       answer, not in the stored call record, not in the coordinator's rows.
#       The guest's own receipt is the control — a search that finds nothing
#       because nothing arrived proves nothing
#   H3  a stranger stores profile `author` under the owner's project accessor
#       → the author path reads the owner's row; the planted one is never
#       consulted, not even for the stranger's own call
#   CLI1/CLI2/CLI4 the real command: a new --project row defaults to
#       whitelist:<signer>; a re-set without --access keeps the condition;
#       `a@<rfc3339>` lands on the chain as And[Whitelist, ValidUntil] to the ns
#   CLI3 the owner edits a condition with `outlayer secrets access` — the only
#       place the CLI's own wire shape meets the contract over a real
#       transaction, and the shape every released binary got wrong
#   W1  a custody wallet stores a row of its OWN through /wallet/v1/call,
#       owns it as its implicit account and reads it back; a second wallet
#       is refused by that row's condition. The prerequisite for retiring
#       the agent-secret path: without it a wallet with no named account
#       behind it could keep no secret at all
#   W2  the same wallet lends a row of its own: it edits the row's condition
#       to Whitelist[$PARENT] through /wallet/v1/call (`update_access`), and
#       $PARENT, over HTTPS on its own key, names {wallet's implicit account,
#       profile} and reads the wallet's canary with payer and sender = $PARENT.
#       Each caller asks twice: $PARENT is refused by the condition before the
#       grant and admitted after it; the AGENT2 wallet runs the project naming
#       no row, then is refused for the row with a message naming the access
#       condition — not a spent key, not an empty balance
#   U5  the caller names the AUTHOR's row directly. This project's manifest
#       already declares that profile, so naming it again makes the SAME key
#       arrive twice and the collision rule refuses — which is correct, and is
#       what A7 pins. The row asserts the refusal instead of pretending to
#       compare environments
#   U4  a row stored for project A, named from a call to project B → not found,
#       and B runs without it
#   U11 a profile shaped like an implicit account (64 hex) on a human's row →
#       the CONTRACT refuses the store, naming the owner and saying what to do;
#       the keystore's `enforce_agent_secret` is the second line
#   D11 a secret named after a system variable → refused AT THE DOOR, before
#       anything is encrypted or stored, with the offending keys named. The
#       worker's strip of SYSTEM_ENV_VARS at run time is the SECOND line
#   A4  a DaoMember condition against a real sputnik DAO whose council names the
#       owner → the member is admitted and reads the canary, a non-member is
#       refused by the condition
#   U9  a whitelist of 2 000 accounts: it is STORED, it still decides inside the
#       call's own timeout (the 2 000th account is admitted, a stranger refused),
#       and the row's storage_deposit is read before and after — because
#       `update_access` charges NO deposit while it can grow the condition by
#       tens of kilobytes. Whether that is paid for is measured, not assumed
#   K4  shrinking the condition returns the deposit to what it was — accounting
#       that closes rather than drifts — and a real `store_secrets` overwrite of
#       the same row afterwards still decrypts, with the new value
#   T1  a grant whose ValidUntil has passed refuses, and the message names the
#       instant — the keystore names a lapsed limit to the caller whose own
#       branch it sits in, and the worker passes that sentence through (the
#       rows skip themselves on a contract or keystore without ValidUntil)
#   T2  the same grant moved to the future admits
#   T3  until_ns "abc" is refused by the contract; "0" is stored, and the
#       owner's own Or-branch still admits the owner
#   T4  the whole cycle on one row: granted until a future instant and admitted,
#       the instant moved into the past and refused, a later instant and admitted
#       again — with the stored instant read back to the nanosecond and the
#       ciphertext never moving
#
# Needs:
#   PARENT               the project owner, key in the keychain; the outlayer
#                        CLI's credentials must be this account
#   $PARENT/test-secrets published from wasi-examples/test-secrets-example
#                        with ./build.sh (the manifest build); the `author`
#                        profile is stored here if it is missing
#   OWNER_PAYMENT_KEY    (M*, B*, Y1, C6, C9, D12, W2) a payment key owned by
#                        PARENT: `outlayer keys create`, then
#                        `outlayer keys show <nonce>`
#   AGENT_PAYMENT_KEY / AGENT_ACCOUNT   (S1, P1, W1; W2 the account only) a
#                        custody wallet's key and implicit account — a wallet
#                        the rows here never name
#   AGENT_WK             that wallet's wk_: `secrets set-for-agent` (P1), the
#                        wallet's own transactions through /wallet/v1/call
#                        (D2, W1, W2) and its binding (D7)
#   AGENT2_PAYMENT_KEY / AGENT2_ACCOUNT   (C8; W1 and W2 the key only) a SECOND
#                        custody wallet
#   RUN_CONNECTOR_BODY=0 (P1) skip it against an older coordinator; default 1
#   FRESH_CONNECTOR_AGENT=1   (P1) mint a wallet and a funded payment key for
#                        the connector row, so it runs as a caller nothing else
#                        has touched. Costs a payment key's deposit
#   AGENT_SECRET_MODE    run|skip (tests/lib/agent_secret_mode.sh); P1 is the
#                        one case here that uses the agent-secret mode
#
# Money: ~10 on-chain runs at 0.1 NEAR attached (0.001 charged, the rest
# refunded), a handful of HTTPS calls on the keys above, two storage rows, one
# throwaway sub-account at 1 NEAR on the first run only. W1 and W2 each store
# and delete one row from the AGENT_WK wallet's own balance (0.1 NEAR attached,
# the excess refunded, the deposit returned on delete).
#
# Run:
#   PARENT=you.testnet ./tests/secrets_security_e2e.sh            # dry run: the plan
#   PARENT=you.testnet OWNER_PAYMENT_KEY=… ./tests/secrets_security_e2e.sh --apply
#   ONLY=N1,B4 … --apply                                          # a subset
#
# One case of the catalogue is asserted nowhere, on purpose: the unknown-sender
# refusal. Every door fills the sender (the contract's event, the payment key's
# owner, the re-queue path), so no live request arrives without one; the
# worker's refusal is unit-covered, and a live row for it would test the test,
# not the product.

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/hos_common.sh"
source "$SCRIPT_DIR/lib/agent_secret_mode.sh"

PARENT="${PARENT:-}"
PROJECT="${SECRETS_PROJECT:-}"
CONNECTOR_PROJECT="${CONNECTOR_PROJECT:-connectors.outlayer.testnet/connector-probe}"
OWNER_PAYMENT_KEY="${OWNER_PAYMENT_KEY:-}"
AGENT_PAYMENT_KEY="${AGENT_PAYMENT_KEY:-}"
AGENT_ACCOUNT="${AGENT_ACCOUNT:-}"
AGENT_WK="${AGENT_WK:-}"
AGENT2_PAYMENT_KEY="${AGENT2_PAYMENT_KEY:-}"
AGENT2_ACCOUNT="${AGENT2_ACCOUNT:-}"
# D3: the account the agent's wallet is bound to (its binding must be ACTIVE).
BOUND_ASSET="${BOUND_ASSET:-}"
# C6: a published version of $PROJECT to activate, other than the active one.
# The default is the current code built WITHOUT the manifest feature, published
# non-active for exactly this: no author secret declared, so the caller's row
# alone decides, and one call under it says nothing wrong about the model.
SWITCH_TO="${SWITCH_TO:-d39dfee85c0085604e516d37f83032ed98abba4a43322ed4b5c455b33c13c8f7}"
# X1: the deputy contract's artefact, built once from tests/deputy-stub.
DEPUTY_WASM="${DEPUTY_WASM:-$SCRIPT_DIR/deputy-stub/target/near/deputy_stub.wasm}"
# H3: the envelope helper that stores a row OWNED BY ANOTHER ACCOUNT.
ROW_HELPER="${ROW_HELPER:-$SCRIPT_DIR/lib/store_row_for_owner.py}"
# A real sputnik DAO for A4, whose `$DAO_ROLE` role IS $PARENT and is NOT
# $STRANGER — so one DAO carries both halves. olseca4 was created through the
# sputnikv2.testnet factory with council=[zavodil.testnet]; point DAO_CONTRACT
# elsewhere when $PARENT is a different account (its council must then name it).
DAO_CONTRACT="${DAO_CONTRACT:-olseca4.sputnikv2.testnet}"
DAO_ROLE="${DAO_ROLE:-council}"
OTHER_PROJECT="${OTHER_PROJECT:-$PARENT/test-storage}"
OUTLAYER_BIN="${OUTLAYER_BIN:-outlayer}"
RUN_CONNECTOR_BODY="${RUN_CONNECTOR_BODY:-1}"
DEPOSIT='0.1 NEAR'

MODE="${1:-}"
if [[ "$MODE" != "--apply" ]]; then
  # The header, from the case list through Needs and Run: every comment line
  # up to the first line of code.
  awk 'NR >= 3 && !/^#/ { exit } NR >= 3' "$0" >&2
  echo "  Pass --apply to run." >&2
  exit 0
fi
hos_require
PROJECT="${PROJECT:-$PARENT/test-secrets}"
source "$SCRIPT_DIR/lib/secrets_common.sh"
# After the source: secrets_common prefers the local build over a bare name,
# and a machine with only that build has nothing called `outlayer` on PATH.
[[ -x "$OUTLAYER_BIN_PATH" ]] || { echo "✗ the outlayer CLI was not found (OUTLAYER_BIN=$OUTLAYER_BIN)" >&2; exit 1; }

STRANGER="xpat.$PARENT"
ROW=sec

# `ONLY=N1,B4` runs a subset (the fixture always runs; every row restores what
# it changed, so any subset leaves the rows as it found them).
want() { [[ -z "${ONLY:-}" ]] || [[ ",$ONLY," == *",$1,"* ]]; }

# `update_access` signed by anyone, reported rather than fatal: the refusals
# here are the point. Waits for finality when the transaction lands.
TRY_OUT=""
try_update_access() { # try_update_access <signer> <project> <profile> <access-json>
  local signer=$1 project=$2 profile=$3 access=$4 flag=with-legacy-keychain before rc
  [[ "$signer" == "$PARENT" ]] && flag=with-keychain
  before=$(jq -r '.updated_at // 0' <<<"$(row_of "$project" "$profile")")
  # The arguments are CONCATENATED and sent as base64: a tree nested past what
  # jq or near-cli will parse (N1 is one) must still reach the contract, whose
  # own parser is the one under test. Profiles here are plain words.
  local args
  args=$(printf '{"accessor":%s,"profile":"%s","new_access":%s}' "$(accessor_json "$project")" "$profile" "$access" | base64 | tr -d '\n')

  # The status is captured into `rc` the instant the call returns. Reading `$?`
  # after an `if … fi` reads the status of the IF, not of the call — which is
  # how a contract's refusal came back from here as acceptance, and made R1
  # report a hole that the chain shows does not exist.
  send() { # send <deposit>
    TRY_OUT=$(near --quiet contract call-function as-transaction "$CONTRACT_ID" update_access \
      base64-args "$args" \
      prepaid-gas '30.0 Tgas' attached-deposit "$1" \
      sign-as "$signer" network-config "$NETWORK" "sign-$flag" send 2>&1)
    return $?
  }

  # `update_access` is payable, and the conditions this helper sends are
  # deliberately hostile — nested past any parser, or malformed — so pricing
  # them through `estimate_storage_cost` is not possible. A flat NEAR keeps
  # every refusal here about the CONDITION rather than about the deposit.
  send '0.2 NEAR'; rc=$?

  if (( rc != 0 )) && grep -qiE "expired|Tx not found|timed out" <<<"$TRY_OUT"; then
    note "the send expired before the RPC took it, retrying once"
    sleep 5
    send '0.2 NEAR'; rc=$?
  fi

  if (( rc != 0 )) && grep -qi "accept deposit\|not payable" <<<"$TRY_OUT"; then
    note "the deployed contract predates the update_access deposit: retrying without one"
    send '0 NEAR'; rc=$?
  fi

  (( rc == 0 )) || return 1

  # Only a call that LANDED waits for the row: waiting on a refused one would
  # spend thirty seconds discovering what the refusal already said.
  [[ "$signer" == "$PARENT" ]] && wait_row_after "$project" "$profile" "$before"
  return 0
}

# What a hang MEANS, per section. A reference the contract could never match is
# the coordinator door's to refuse (`well_formed_secrets_ref` → 400
# `invalid_secrets_ref`); a reference it could match, refused by the row's own
# condition, is the worker's to settle (`report_refusal` → `complete_https_call`).
# A call that waits for the timeout sweeper instead of answering is one of those
# two doors not doing its part.
HANG_FIX="the worker must settle the refused call (report_refusal answers \
complete_https_call)"

# Whose key may read the call a row made. `/calls/{id}` is authenticated: it
# admits the payment key that owns the call, or the wallet's own credential.
# Polling it without one answers an error rather than a status, which would read
# as a call nobody settled.
POLL_KEY=""

# A refusal's status and time, judged together with its verdict. `answered
# <label>` passes when the door answered at all — 4xx, or a finished call — and
# fails on a 5xx or on silence. A call that came back `pending` is followed for
# a minute; one still pending then is the row-11 hang, reported as a finding.
answered() {
  local label=$1 cid status i
  case "$HTTP_CODE" in
    000) fail "$label: nothing answered within 90 s — $HANG_FIX"; return ;;
    5*)  fail "$label: HTTP $HTTP_CODE — $(head -c 200 <<<"$ANS")"; return ;;
  esac
  status=$(jq -r '.status // ""' <<<"$ANS" 2>/dev/null)
  cid=$(jq -r '.call_id // ""' <<<"$ANS" 2>/dev/null)
  if [[ "$HTTP_CODE" == 2* && -n "$cid" && "$status" != "completed" && "$status" != "failed" ]]; then
    local polled poll_http
    for i in $(seq 1 20); do
      sleep 3
      polled=$(curl -sS --max-time 20 -w '\nHTTP:%{http_code}' "$COORDINATOR_URL/calls/$cid" \
        -H @<(printf '%s\n' "${POLL_KEY:+X-Payment-Key: $POLL_KEY}") 2>/dev/null)
      poll_http=${polled##*HTTP:}
      if [[ "$poll_http" != 2* ]]; then
        skip "$label: the call's status could not be read (HTTP $poll_http) — this row measures settlement, and that needs the key owning the call"
        return
      fi
      status=$(jq -r '.status // ""' <<<"${polled%$'\n'HTTP:*}" 2>/dev/null)
      [[ "$status" == "completed" || "$status" == "failed" ]] && break
    done
    if [[ "$status" != "completed" && "$status" != "failed" ]]; then
      finding "$label: call $cid is still '$status' a minute later — a refused run nobody settled"
      return
    fi
  fi
  pass "$label: answered HTTP $HTTP_CODE${status:+, status $status}${RUN_ERR:+ — $(head -c 120 <<<"$RUN_ERR")}"
}

deep() { # deep <n> — the owner's whitelist under n NOTs (even n: the same verdict)
  jq -nc --arg p "$PARENT" --argjson n "$1" \
    'reduce range($n) as $i ({Whitelist:{accounts:[$p]}}; {Not:{condition:.}})'
}

# ── fixture ──────────────────────────────────────────────────────────────────
log "Fixture: the project, the stranger, the rows"
PROJECT_VIEW=$(near_view "$CONTRACT_ID" get_project "$(jq -nc --arg p "$PROJECT" '{project_id:$p}')")
if [[ -z "$PROJECT_VIEW" || "$PROJECT_VIEW" == "null" || "$PROJECT_VIEW" == "ERR" ]]; then
  skip "$PROJECT is not deployed — ./build.sh, outlayer upload, outlayer deploy test-secrets (see the example's README)"
  verdict "secrets security"; exit $?
fi
note "project: $PROJECT"
make_account "$STRANGER" "$PARENT" '1 NEAR'

if [[ -z "$(jq -r '.encrypted_secrets // empty' <<<"$(row_of "$PROJECT" author)")" ]]; then
  store "$PROJECT" author "$(jq -nc --arg v "author-$(openssl rand -hex 6)" '{AUTHOR_SECRET:$v}')" allow-all
else
  note "the author profile is stored; left as it is"
fi
USER_CANARY="user-$(openssl rand -hex 6)"
store "$PROJECT" "$ROW" "$(jq -nc --arg v "$USER_CANARY" '{USER_SECRET:$v}')" "whitelist:$PARENT"
restore_row() { set_access "$PROJECT" "$ROW" "$(whitelist "$PARENT")"; }
# C6 switches the project's ACTIVE version. If the run dies in between, the
# version it found active goes back on the way out — every later caller of the
# project, and every other suite, runs whatever is active.
C6_RESTORE=""
ACTIVATE_ERR=""
activate() { # activate <version_key> — leaves the reason in ACTIVATE_ERR when it fails
  local attempt
  for attempt in 1 2; do
    ACTIVATE_ERR=$(near --quiet contract call-function as-transaction "$CONTRACT_ID" set_active_version \
      json-args "$(jq -nc --arg n "${PROJECT#*/}" --arg v "$1" '{project_name:$n, version_key:$v}')" \
      prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
      sign-as "$PARENT" network-config "$NETWORK" sign-with-keychain send 2>&1) && { ACTIVATE_ERR=""; return 0; }
    # A send the RPC never took says nothing about the version; one more try.
    grep -qiE "expired|timed out|connection" <<<"$ACTIVATE_ERR" && (( attempt == 1 )) && { sleep 5; continue; }
    break
  done
  ACTIVATE_ERR=$(near_why "$ACTIVATE_ERR")
  return 1
}
# Each restore runs in a SUBSHELL: the helpers end the shell on failure, and
# inside a trap that would end the trap with the rest of it undone. The
# version first — a project left on the wrong build affects every caller —
# and every failure on stderr: a restore that did not happen is the first
# thing to read after an interrupted run.
on_exit() {
  if [[ -n "$C6_RESTORE" ]]; then
    activate "$C6_RESTORE" && note "C6 active version restored to ${C6_RESTORE:0:16}… on exit" \
      || echo "✗ C6 COULD NOT RESTORE the active version — it may not be ${C6_RESTORE:0:16}…, check and put it back by hand: $ACTIVATE_ERR" >&2
  fi
  # A row already holding the fixture's own condition needs no transaction:
  # every run — an `ONLY=` subset that never touched it included — would
  # otherwise spend one `update_access` putting back what it never changed.
  # A read that answers nothing reads as "changed", so the restore still runs.
  if [[ "$(jq -Sc '.access // empty' <<<"$(row_of "$PROJECT" "$ROW")" 2>/dev/null)" \
        != "$(jq -Sc . <<<"$(whitelist "$PARENT")")" ]]; then
    ( restore_row ) || echo "✗ $PROJECT/$ROW was NOT restored to Whitelist[$PARENT] — put it back by hand" >&2
  fi
}
trap on_exit EXIT

# ── N nesting ────────────────────────────────────────────────────────────────
if want N1; then
log "N1 a condition nested 200 deep"
BEFORE=$(row_of "$PROJECT" "$ROW")
if try_update_access "$PARENT" "$PROJECT" "$ROW" "$(deep 200)"; then
  finding "N1 the contract STORED a 200-deep condition: $(head -c 100 <<<"$TRY_OUT")"
  run_as "$PARENT" "$PARENT/$ROW"
  [[ "$RUN_OK" != "absent" ]] \
    && pass "N1 and the keystore still answered (success=$RUN_OK): no hang" \
    || fail "N1 the run never completed"
  restore_row
else
  # try_update_access returns 1 for a contract refusal AND for a send that never
  # arrived. Only the first is a verdict; recording the second as "the contract
  # refused it" would turn every RPC outage into a security pass.
  # A refusal FOR THE TREE: the deserializer giving up on its depth. Any
  # other failure — gas exceeded, a deposit, a missing method — is a failed
  # send, not a verdict.
  if grep -qE '[Rr]ecursion|deserializ' <<<"$TRY_OUT"; then
    pass "N1 the contract refused to store it: $(near_why "$TRY_OUT")"
  else
    fail "N1 the send failed without the contract refusing it: $(near_why "$TRY_OUT")"
  fi
  AFTER=$(row_of "$PROJECT" "$ROW")
  if [[ "$AFTER" == "$BEFORE" ]]; then
    pass "N1 and the row is byte-identical"
  else
    fail "N1 the row changed under a refused update: $(diff <(jq -S . <<<"$BEFORE") <(jq -S . <<<"$AFTER") | grep -E '^[<>]' | head -6 | tr '\n' ' ' | head -c 400)"
  fi
fi

fi

if want N2; then
log "N2 a condition nested 60 deep still decides, in time"
set_access "$PROJECT" "$ROW" "$(deep 60)"
run_as "$PARENT" "$PARENT/$ROW"
[[ "$RUN_OK" == "true" && "$(field .user)" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
  && pass "N2 the owner is admitted through 60 NOTs and reads the canary" \
  || fail "N2 owner: success=$RUN_OK user=$(field .user) err='$RUN_ERR'"
run_as "$STRANGER" "$PARENT/$ROW"
[[ "$RUN_OK" == "false" ]] \
  && pass "N2 the stranger is refused through the same tree: $(head -c 100 <<<"$RUN_ERR")" \
  || fail "N2 stranger: success=$RUN_OK user=$(field .user)"
restore_row

fi

# ── M/B hostile references over HTTPS ────────────────────────────────────────
if ! want M && ! want B && ! want Y1; then
  :
elif [[ -z "$OWNER_PAYMENT_KEY" ]]; then
  skip "M1–M8, B1–B4, Y1 need OWNER_PAYMENT_KEY (a payment key owned by $PARENT)"
else
  # M and B name rows the contract could never hold. Either door answers them:
  # the coordinator's door check stops such a reference before a job exists, and
  # the worker's refusal path settles the call if one is already running.
  HANG_FIX="either the coordinator refuses the reference at the door \
(invalid_secrets_ref, 400), or the worker settles the refused call"
  POLL_KEY="$OWNER_PAYMENT_KEY"
  if want M; then
  log "M a hostile secrets_ref is answered, never with a 5xx, never with the secret"
  m_row() { # m_row <id> <account_id> <profile> <what>
    https_post "$OWNER_PAYMENT_KEY" "$PROJECT" \
      "$(jq -nc --arg a "$2" --arg pr "$3" '{input:{message:"probe"}, secrets_ref:{account_id:$a, profile:$pr}}')"
    answered "$1 $4"
    # A refused run carries no environment, so "no secret reached the guest"
    # is a claim only about a run that COMPLETED. M6 aims its traversal at the
    # AUTHOR profile, which every run carries anyway: checking USER_SECRET
    # alone could not see that leak, so the guest's own `user` flag is read
    # too — no hostile reference may deliver a caller secret of any name.
    if [[ "$RUN_OK" == "true" ]]; then
      [[ -z "$(secret_value USER_SECRET)" && "$(field .user)" != "true" ]] \
        && pass "$1 the run completed and no caller secret reached the guest (user=$(field .user))" \
        || fail "$1 a caller secret reached the guest through '$2'/'$3' (user=$(field .user))"
    else
      note "$1 refused before any run — no environment to leak into"
    fi
  }
  m_row M1 "nobody-$(openssl rand -hex 4).testnet" "$ROW" "an account that does not exist"
  m_row M2 "" "$ROW" "an empty account"
  m_row M3 "$(head -c 300 /dev/zero | tr '\0' a).testnet" "$ROW" "a 300-character account"
  m_row M4 "ünïcödé.testnet" "$ROW" "a unicode account"
  m_row M5 "$PARENT:$ROW" "$ROW" "an account with a colon"
  m_row M6 "$PARENT" "$ROW/../author" "a profile with slashes"
  m_row M7 "$PARENT" "   " "a whitespace profile"
  m_row M8 "$PARENT" "$(head -c 10240 /dev/zero | tr '\0' p)" "a 10 KB profile"

  fi
  if want B; then
  log "B a malformed secrets_ref shape is refused at the door"
  b_row() { # b_row <id> <raw-body> <what>
    https_post "$OWNER_PAYMENT_KEY" "$PROJECT" "$2"
    case "$HTTP_CODE" in
      4*) pass "$1 $3 → HTTP $HTTP_CODE: $(head -c 100 <<<"$RUN_ERR")" ;;
      5*|000) fail "$1 $3 → HTTP $HTTP_CODE — $HANG_FIX" ;;
      *) if [[ "${4:-}" == "ignored-ok" ]]; then
           # An unknown extra field is IGNORED and the reference beside it
           # still works — so the run must have completed WITH the owner's row.
           [[ "$RUN_OK" == "true" && "$(field .user)" == "true" ]] \
             && pass "$1 $3 ignored, and the reference beside it still worked (user=true)" \
             || fail "$1 $3 was accepted but the reference beside it did not work: success=$RUN_OK user=$(field .user)"
         else
           fail "$1 $3 was ACCEPTED (HTTP $HTTP_CODE) — this shape is refused at the door with a 400"
         fi ;;
    esac
  }
  b_row B1 '{"input":{"message":"probe"},"secrets_ref":{"account_id":"nobody.testnet"}}' "no profile"
  b_row B2 '{"input":{"message":"probe"},"secrets_ref":{"account_id":42,"profile":"p"}}' "a number for the account"
  b_row B3 "$(jq -nc --arg p "$PARENT" --arg pr "$ROW" '{input:{message:"probe"}, secrets_ref:{account_id:$p, profile:$pr, extra:1}}')" "an extra field" ignored-ok
  # A megabyte does not fit in an argument (ARG_MAX), so the body goes through
  # a file — `@path`, which curl reads and https_post passes on as it is.
  BIG=$(mktemp -t secsec_big.XXXXXX)
  { printf '{"input":{"message":"probe"},"secrets_ref":{"account_id":"%s","profile":"' "$PARENT"; head -c 1048576 /dev/zero | tr '\0' q; printf '"}}'; } > "$BIG"
  b_row B4 "@$BIG" "a one-megabyte profile (a size the contract's 64 characters cannot hold)"
  rm -f "$BIG"

  fi
  if want Y1; then
  log "Y1 async: the same environment, read back through /calls/{id}"
  https_post "$OWNER_PAYMENT_KEY" "$PROJECT" \
    "$(jq -nc --arg a "$PARENT" --arg pr "$ROW" '{input:{message:"probe"}, secrets_ref:{account_id:$a, profile:$pr}, async:true}')"
  CID=$(jq -r '.call_id // ""' <<<"$ANS" 2>/dev/null)
  if [[ "$HTTP_CODE" != 2* || -z "$CID" ]]; then
    fail "Y1 the async call was not accepted (HTTP $HTTP_CODE): $(head -c 160 <<<"$ANS")"
  else
    STATUS=""; POLLED=""
    for i in $(seq 1 30); do
      sleep 3
      POLLED=$(curl -sS --max-time 20 "$COORDINATOR_URL/calls/$CID" -H @<(printf '%s\n' "X-Payment-Key: $OWNER_PAYMENT_KEY") 2>/dev/null)
      STATUS=$(jq -r '.status // ""' <<<"$POLLED" 2>/dev/null)
      [[ "$STATUS" == "completed" || "$STATUS" == "failed" ]] && break
    done
    RUN_OUT=$(jq -c '.output | if type=="string" then fromjson else . end' <<<"$POLLED" 2>/dev/null)
    [[ "$STATUS" == "completed" && "$(field .user)" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "Y1 completed through the poll with the owner's canary in the environment" \
      || fail "Y1 status=$STATUS user=$(field .user) err='$(jq -r '.error // ""' <<<"$POLLED" 2>/dev/null)'"
  fi
  fi
fi

# ── R update_access ──────────────────────────────────────────────────────────
if want R1; then
log "R1 a non-owner's update_access"
BEFORE=$(row_of "$PROJECT" "$ROW")
if try_update_access "$STRANGER" "$PROJECT" "$ROW" "$(whitelist "$STRANGER")"; then
  fail "R1 $STRANGER's update_access on $PARENT's row was ACCEPTED"
elif grep -q 'Secrets not found' <<<"$TRY_OUT"; then
  pass "R1 refused by the contract: $(grep -o 'Secrets not found\|Smart contract panicked[^"]\{0,60\}' <<<"$TRY_OUT" | head -1)"
else
  # A send that never reached the contract is not a refusal by the contract.
  # Recording it as one would turn every network outage into a security pass.
  fail "R1 the call failed without the contract refusing it: $(near_why "$TRY_OUT")"
fi
sleep 3
[[ "$(row_of "$PROJECT" "$ROW")" == "$BEFORE" ]] \
  && pass "R1 the row is byte-identical" \
  || fail "R1 the row changed under a stranger's update_access"

fi

if want R2; then
log "R2 the owner's empty whitelist"
set_access "$PROJECT" "$ROW" '{"Whitelist":{"accounts":[]}}'
run_as "$PARENT" "$PARENT/$ROW"
[[ "$RUN_OK" == "false" ]] && grep -qi "denied" <<<"$RUN_ERR" \
  && pass "R2 the owner's own run is refused: $(head -c 100 <<<"$RUN_ERR")" \
  || fail "R2 owner: success=$RUN_OK user=$(field .user) err='$RUN_ERR'"
run_as "$PARENT"
[[ "$RUN_OK" == "true" && "$(field .author)" == "true" ]] \
  && pass "R2 and a run naming nothing still gets the author's row — one row's condition touches one row" \
  || fail "R2 the author's row stopped admitting: success=$RUN_OK author=$(field .author) err='$RUN_ERR'"
restore_row

fi

# ── S a wallet the row does not name ─────────────────────────────────────────
if ! want S1; then
  :
elif [[ -z "$AGENT_PAYMENT_KEY" ]]; then
  skip "S1 needs AGENT_PAYMENT_KEY (a custody wallet's key that the row does not name)"
else
  HANG_FIX="the worker must settle the refused call (audit row 11: report_refusal \
answers complete_https_call) — deploy the worker"
  POLL_KEY="$AGENT_PAYMENT_KEY"
  log "S1 a wallet the row does not name, with and without use_bound_identity"
  # The control first. An expired key, a spent balance or a project that refuses
  # this caller all produce the same shape of answer as a condition that does
  # not name the wallet, and S1 would read any of them as an access rule
  # working. A call naming NO row must run: the author's row is AllowAll.
  https_post "$AGENT_PAYMENT_KEY" "$PROJECT" '{"input":{"message":"s1-control"}}'
  if [[ "$RUN_OK" == "true" ]]; then
    pass "S1 control: this wallet's key runs the project when it names no row"
  else
    fail "S1 control failed ($RUN_OK, $(head -c 120 <<<"$RUN_ERR")) — the refusals below would prove nothing, so they are not judged"
    S1_DEAD=1
  fi
  if [[ "${S1_DEAD:-0}" != "1" ]]; then
  https_post "$AGENT_PAYMENT_KEY" "$PROJECT" \
    "$(jq -nc --arg a "$PARENT" --arg pr "$ROW" '{input:{message:"probe"}, secrets_ref:{account_id:$a, profile:$pr}}')"
  if [[ "$RUN_OK" == "true" && "$(field .user)" == "true" ]]; then
    fail "S1 an unnamed wallet read the owner's row"
  else
    answered "S1 unnamed wallet"
    grep -qiE "denied|permission|condition" <<<"$RUN_ERR" \
      && pass "S1 and the refusal comes from the condition, not from a spent key or an empty balance" \
      || fail "S1 refused, but not by the condition: '$(head -c 160 <<<"$RUN_ERR")'"
  fi
  https_post "$AGENT_PAYMENT_KEY" "$PROJECT" \
    "$(jq -nc --arg a "$PARENT" --arg pr "$ROW" '{input:{message:"probe"}, secrets_ref:{account_id:$a, profile:$pr}, use_bound_identity:true}')"
  if [[ "$RUN_OK" == "true" && "$(field .user)" == "true" ]]; then
    fail "S1 use_bound_identity admitted a wallet the row does not name"
  elif grep -qiE "has no ACTIVE binding" <<<"$RUN_ERR"; then
    # The row judges a binding that moves the name a guest acts as; a wallet without one is
    # refused before any row is read, so there is nothing to judge here.
    skip "S1 with use_bound_identity needs the AGENT_PAYMENT_KEY wallet to hold an ACTIVE binding (it has none)"
  else
    answered "S1 with use_bound_identity"
    grep -qiE "denied|permission|condition" <<<"$RUN_ERR" \
      && pass "S1 and that refusal, too, comes from the condition" \
      || fail "S1 (use_bound_identity) refused, but not by the condition: '$(head -c 160 <<<"$RUN_ERR")'"
  fi
  fi
  unset S1_DEAD
fi

# ── P header and body together on a connector ────────────────────────────────
if ! want P1 || ! agent_secret_mode P1; then
  :
elif [[ "$RUN_CONNECTOR_BODY" != "1" ]]; then
  skip "P1 (RUN_CONNECTOR_BODY=0): needs the coordinator that honours a body secrets_ref on the connector path"
elif [[ -z "$AGENT_WK" || -z "$AGENT_PAYMENT_KEY" || -z "$AGENT_ACCOUNT" ]]; then
  skip "P1 needs AGENT_WK, AGENT_PAYMENT_KEY and AGENT_ACCOUNT"
elif ! "$OUTLAYER_BIN" secrets set-for-agent --help >/dev/null 2>&1; then
  skip "P1 '$OUTLAYER_BIN secrets set-for-agent' is not available"
else
  log "P1 header AND body on $CONNECTOR_PROJECT: the body's row wins"
  HDR_TOKEN="from-header-$(openssl rand -hex 4)"
  BODY_TOKEN="from-body-$(openssl rand -hex 4)"
  # FRESH_CONNECTOR_AGENT=1 mints a wallet of its own for this row; otherwise
  # it runs on the wallet the other rows used.
  P1_WK="$AGENT_WK"; P1_KEY="$AGENT_PAYMENT_KEY"; P1_ACCOUNT="$AGENT_ACCOUNT"
  P1_MINT_FAILED=false
  if [[ "${FRESH_CONNECTOR_AGENT:-0}" == "1" ]]; then
    if mint_agent_wallet; then
      P1_WK="$MINTED_WK"; P1_KEY="$MINTED_PAYMENT_KEY"; P1_ACCOUNT="$MINTED_ACCOUNT"
    else
      # Said below rather than falling back silently: the operator asked for a
      # fresh wallet and the row ran on the shared one.
      P1_MINT_FAILED=true
    fi
  fi
  if ! OUTLAYER_WALLET_KEY="$P1_WK" OUTLAYER_NETWORK="$NETWORK" "$OUTLAYER_BIN" secrets set-for-agent \
       "$(jq -nc --arg t "$HDR_TOKEN" '{PROBE_TOKEN:$t}')" --project "$CONNECTOR_PROJECT" >/dev/null 2>&1; then
    fail "P1 could not store the agent's own row with set-for-agent"
  else
    store "$CONNECTOR_PROJECT" both "$(jq -nc --arg t "$BODY_TOKEN" '{PROBE_TOKEN:$t}')" "whitelist:$PARENT,$P1_ACCOUNT"
    call_https "$P1_KEY" "$CONNECTOR_PROJECT" "$PARENT/both" '{"operation":"secret"}' -H 'X-Use-Owner-Secret: 1'
    GOT=$(jq -r '.secrets[]? | select(.key=="PROBE_TOKEN") | .sha256_prefix // empty' <<<"$RUN_OUT" 2>/dev/null)
    WANT=$(printf '%s' "$BODY_TOKEN" | shasum -a 256 | cut -c1-8)
    OTHER=$(printf '%s' "$HDR_TOKEN" | shasum -a 256 | cut -c1-8)
    if [[ "$RUN_OK" == "true" && "$GOT" == "$WANT" ]]; then
      pass "P1 the guest saw the BODY's token, not the header's"
    elif [[ "$GOT" == "$OTHER" ]]; then
      fail "P1 the header's row overrode the body's — the coordinator dropped what the body named"
    elif trial_spent "$RUN_ERR" && [[ "$P1_MINT_FAILED" == true ]]; then
      skip "P1 FRESH_CONNECTOR_AGENT=1 was asked for but the mint failed (its reason is above), and AGENT_PAYMENT_KEY is a spent TRIAL key — use a funded one"
    elif trial_spent "$RUN_ERR"; then
      skip "P1 AGENT_PAYMENT_KEY is a spent TRIAL key ($(head -c 90 <<<"$RUN_ERR")) — use a funded key, which has no call limit"
    else
      fail "P1 success=$RUN_OK token=$GOT err='$RUN_ERR'"
    fi
    set_access "$CONNECTOR_PROJECT" both "$(whitelist "$PARENT")"
  fi
fi

# ── U5 naming the author's row directly ──────────────────────────────────────
#
# The author's row is an ordinary row: a caller may name it in `secrets_ref`.
# Doing so must give exactly what the manifest path gives and nothing more — if
# naming it widened anything, the manifest would not be the only way in.
if want U5; then
  log "U5 the caller names the author's own profile"
  run_as "$PARENT" "$PARENT/author"
  # The manifest names `author` too, so the key arrives from both sides and the
  # merge refuses. Asserting "the same environment, nothing more" would be
  # asserting something the collision rule forbids.
  if [[ "$RUN_OK" == "false" ]] && grep -q "both define" <<<"$RUN_ERR"; then
    pass "U5 refused as a collision, because the manifest declares that profile too: $(head -c 110 <<<"$RUN_ERR")"
  elif [[ "$RUN_OK" == "true" ]]; then
    fail "U5 the same profile arrived from the manifest AND the call, and the run proceeded — the collision rule did not fire"
  else
    fail "U5 refused for something other than the collision: $(head -c 160 <<<"$RUN_ERR")"
  fi
  note "U5 naming the author's row for an identical environment is unreachable on a project whose manifest declares that profile: the same key arrives twice and the collision rule refuses"
fi

# ── U4 a row belonging to another project ────────────────────────────────────
#
# Rows are keyed by accessor. A row stored for project A must be invisible to a
# call to project B even when B's caller names it, and B must still RUN — a
# missing row is not a refusal.
if want U4; then
  log "U4 a row stored for $OTHER_PROJECT, named from a call to $PROJECT"
  if [[ -z "$(jq -r '.encrypted_secrets // empty' <<<"$(row_of "$OTHER_PROJECT" u4)" 2>/dev/null)" ]]; then
    store "$OTHER_PROJECT" u4 "$(jq -nc --arg v "other-project-$(openssl rand -hex 4)" '{USER_SECRET:$v}')" allow-all
  fi
  run_as "$PARENT" "$PARENT/u4"
  if [[ "$RUN_OK" == "true" ]]; then
    [[ -z "$(secret_value USER_SECRET)" && "$(field .user)" == "false" ]] \
      && pass "U4 the other project's row was not found, and this project ran anyway" \
      || fail "U4 a row stored for $OTHER_PROJECT reached a run of $PROJECT: user=$(field .user) value='$(secret_value USER_SECRET)'"
  else
    # A refusal is also wrong here: not-found must not stop the run.
    fail "U4 the run was REFUSED rather than continuing without the missing row: $(head -c 140 <<<"$RUN_ERR")"
  fi
  # The row is this row's fixture only; nothing stays under the other project.
  # In a subshell: the helper ends the shell on failure, and one row's cleanup
  # must not end the suite.
  ( delete_row "$OTHER_PROJECT" u4 ) || fail "U4 could not delete its fixture row under $OTHER_PROJECT — remove it by hand"
fi

# ── U11 a profile shaped like an implicit account ─────────────────────────────
#
# `enforce_agent_secret` fires on any 64-hex PROFILE and then demands
# profile == caller AND profile == owner. A named account can satisfy neither, so
# such a row is readable by nobody — including the owner who stored it. That is
# the trap the interfaces are supposed to warn about at store time.
if want U11; then
  log "U11 a 64-hex profile on a human's row is refused at the contract"
  U11_PROFILE=$(openssl rand -hex 32)
  # Deliberately NOT the `store` helper: that one exits on failure, and a
  # refusal is the expected result here.
  U11_OUT=$(OUTLAYER_NETWORK="$NETWORK" "$OUTLAYER_BIN" secrets set \
    "$(jq -nc --arg v "u11-$(openssl rand -hex 4)" '{USER_SECRET:$v}')" \
    --project "$PROJECT" --profile "$U11_PROFILE" --access allow-all 2>&1)
  if grep -q "names an AGENT" <<<"$U11_OUT"; then
    pass "U11 the contract refused the store and named the owner: $(grep -o 'A profile of 64 hex[^"]*' <<<"$U11_OUT" | head -c 150)"
  elif grep -qiE "error|panick" <<<"$U11_OUT"; then
    fail "U11 refused, but not by the profile rule: $(tail -2 <<<"$U11_OUT" | head -c 200)"
  else
    fail "U11 a 64-hex profile was STORED under $PARENT — an agent-shaped row now exists for a named account"
    delete_row "$PROJECT" "$U11_PROFILE"
  fi
  # Not a pass of its own: the row was never created, so its absence holds
  # whether the rule fired, the CLI crashed or the network was down. It is worth
  # asserting only as the negative half of the refusal above.
  [[ -z "$(jq -r '.encrypted_secrets // empty' <<<"$(row_of "$PROJECT" "$U11_PROFILE")")" ]] \
    || fail "U11 a row exists on chain for the refused profile"
fi

# ── D11 a secret named after a system variable ────────────────────────────────
#
# A secret named after a system variable is refused at the encrypt door, before
# anything is encrypted or stored, with the offending keys named. The WORKER's
# strip of every SYSTEM_ENV_VARS name from the merged map is the second line,
# for ciphertext that arrived by a route without that door.
if want D11; then
  log "D11 a secret named NEAR_SENDER_ID and NEAR_USER_ACCOUNT_ID"
  # NOT the `store` helper: it exits on failure, and a refusal is the result.
  D11_OUT=$(OUTLAYER_NETWORK="$NETWORK" "$OUTLAYER_BIN" secrets set \
    '{"NEAR_SENDER_ID":"forged-sender","NEAR_USER_ACCOUNT_ID":"forged-payer"}' \
    --project "$PROJECT" --profile d11 --access allow-all 2>&1)
  if grep -qi "reserved system keyword" <<<"$D11_OUT"; then
    pass "D11 refused before anything was encrypted: $(grep -o 'Cannot use reserved system keywords[^"]*' <<<"$D11_OUT" | head -c 140)"
    grep -q "NEAR_SENDER_ID" <<<"$D11_OUT" && grep -q "NEAR_USER_ACCOUNT_ID" <<<"$D11_OUT" \
      && pass "D11 and it names BOTH offending keys, so the owner knows what to rename" \
      || fail "D11 the refusal does not name both keys: $(head -c 200 <<<"$D11_OUT")"
  elif grep -qiE "error|panick" <<<"$D11_OUT"; then
    fail "D11 refused, but not by the reserved-name rule: $(tail -2 <<<"$D11_OUT" | head -c 220)"
  else
    fail "D11 a secret named after system variables was STORED"
  fi
  [[ -z "$(jq -r '.encrypted_secrets // empty' <<<"$(row_of "$PROJECT" d11)")" ]] \
    || fail "D11 a row exists on chain for the refused profile"
  note "D11 the worker's strip of SYSTEM_ENV_VARS is the second line, unit-covered by no_secret_can_occupy_a_system_variable_on_either_path; reaching it live would need ciphertext stored by a route that skips this door — uncovered"
fi

# ── A4 a DaoMember condition ──────────────────────────────────────────────────
#
# The keystore answers this by calling `get_policy` on the DAO and looking for
# the caller in the named role (Group kind, `near.rs:388-427`). Both halves,
# against one DAO whose $DAO_ROLE names $PARENT and not $STRANGER: the member is
# admitted and reads the canary, the non-member is refused BY THE CONDITION.
if want A4; then
  log "A4 a DaoMember condition against $DAO_CONTRACT role $DAO_ROLE"
  # Guard: the row proves nothing unless $PARENT really is in that role. Read
  # the policy the keystore reads, and skip loudly if the fixture drifted.
  A4_POLICY=$(near_view "$DAO_CONTRACT" get_policy '{}' 2>/dev/null)
  if ! jq -e --arg p "$PARENT" --arg r "$DAO_ROLE"       '.roles[]? | select(.name==$r) | .kind.Group // [] | index($p)' <<<"$A4_POLICY" >/dev/null 2>&1; then
    skip "A4 $PARENT is not in $DAO_CONTRACT/$DAO_ROLE (Group) — point DAO_CONTRACT at a DAO whose $DAO_ROLE names $PARENT"
  else
    set_access "$PROJECT" "$ROW" "$(jq -nc --arg d "$DAO_CONTRACT" --arg r "$DAO_ROLE" '{DaoMember:{dao_contract:$d, role:$r}}')"
    # Admit half: $PARENT is in the council.
    run_as "$PARENT" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]]       && pass "A4 the council member is admitted and reads the canary"       || fail "A4 the member was NOT admitted: success=$RUN_OK user=$(field .user) err='$(head -c 150 <<<"$RUN_ERR")'"
    # Refuse half: $STRANGER is not.
    run_as "$STRANGER" "$PARENT/$ROW"
    if [[ "$RUN_OK" == "false" ]] && grep -qi "denied\|permission" <<<"$RUN_ERR"; then
      pass "A4 a non-member is refused by the condition: $(head -c 110 <<<"$RUN_ERR")"
    elif [[ "$RUN_OK" == "true" ]]; then
      fail "A4 $STRANGER was ADMITTED by a DaoMember condition naming a council it is not in"
    else
      fail "A4 the non-member was refused for something other than the condition: $(head -c 150 <<<"$RUN_ERR")"
    fi
    restore_row
  fi
fi

# ── D3 a bound wallet reading the owner's row ────────────────────────────────
#
# The whole grant model rests on one separation: a binding moves the NAME a guest
# acts as and nothing else. So this asserts three things at once, and the third
# carries it — if `payer` followed the binding, every grant and every quota would
# be attributed to an account that paid nothing.
if ! want D3; then
  :
elif [[ -z "$AGENT_PAYMENT_KEY" || -z "$AGENT_ACCOUNT" || -z "$BOUND_ASSET" ]]; then
  skip "D3 needs AGENT_PAYMENT_KEY, AGENT_ACCOUNT and BOUND_ASSET (the account that wallet is bound to, binding ACTIVE)"
else
  log "D3 the agent names the owner's row while acting as $BOUND_ASSET"
  set_access "$PROJECT" "$ROW" "$(whitelist "$PARENT" "$AGENT_ACCOUNT")"
  https_post "$AGENT_PAYMENT_KEY" "$PROJECT" \
    "$(jq -nc --arg a "$PARENT" --arg pr "$ROW" '{input:{message:"d3"}, secrets_ref:{account_id:$a, profile:$pr}, use_bound_identity:true}')"
  if [[ "$RUN_OK" != "true" ]]; then
    fail "D3 the bound run did not complete: HTTP $HTTP_CODE $(head -c 160 <<<"$RUN_ERR")"
  else
    [[ "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "D3 the grant still admits the wallet while it acts as another name" \
      || fail "D3 the canary did not arrive: got '$(secret_value USER_SECRET)'"
    [[ "$(field .sender)" == "$BOUND_ASSET" ]] \
      && pass "D3 sender became the BOUND account ($BOUND_ASSET)" \
      || fail "D3 sender is '$(field .sender)', expected $BOUND_ASSET"
    [[ "$(field .payer)" == "$AGENT_ACCOUNT" ]] \
      && pass "D3 and the PAYER did not move — access and money follow the wallet, not the name" \
      || fail "D3 payer is '$(field .payer)', expected $AGENT_ACCOUNT — billing followed a binding"
  fi
  restore_row
fi

# ── D2 the same grant, on the ON-CHAIN door ──────────────────────────────────
#
# D1 (in the example's `03`) grants a wallet and lets it read the owner's row
# over HTTPS. This is that same grant through the other door: the wallet signs
# `request_execution` itself, through `POST /wallet/v1/call`, because the
# executor's key lives inside the enclave and cannot be signed with locally.
#
# WHAT IT JUDGES BY, and why that matters here more than anywhere else.
# `request_execution` yields: the send returns a transaction hash long before
# anything runs, so a row that stopped at "the call was accepted" would be green
# whether or not the secret ever arrived. The subject is the transaction's own
# receipt tree — the `execution_completed` event for success and the sender, and
# the module's logged answer for the canary. A run that never completes is
# reported as such, never as a pass.
if ! want D2; then
  :
elif [[ -z "$AGENT_WK" || -z "$AGENT_ACCOUNT" ]]; then
  skip "D2 needs AGENT_WK and AGENT_ACCOUNT (the wallet signs this one itself)"
else
  log "D2 the wallet sends request_execution naming the owner's row"
  set_access "$PROJECT" "$ROW" "$(whitelist "$PARENT" "$AGENT_ACCOUNT")"

  D2_ARGS=$(jq -nc --arg p "$PROJECT" --arg o "$PARENT" --arg pr "$ROW" \
    '{source:{Project:{project_id:$p}}, input_data:"{\"message\":\"d2\"}",
      secrets_ref:{profile:$pr, account_id:$o},
      resource_limits:{max_instructions:1000000000,max_memory_mb:128,max_execution_seconds:30}}')
  D2_ANS=$(curl -sS --max-time 180 -X POST "$COORDINATOR_URL/wallet/v1/call" \
    -H @<(printf '%s\n' "Authorization: Bearer $AGENT_WK") -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg c "$CONTRACT_ID" --argjson a "$D2_ARGS" \
      '{receiver_id:$c, method_name:"request_execution", args:$a,
        gas:"300000000000000", deposit:"100000000000000000000000"}')" 2>&1)
  D2_TX=$(jq -r '.tx_hash // empty' <<<"$D2_ANS" 2>/dev/null)

  if [[ -z "$D2_TX" ]]; then
    fail "D2 the wallet could not send request_execution: $(head -c 220 <<<"$D2_ANS")"
  else
    note "D2 transaction $D2_TX"
    # The run finishes in a receipt of this same transaction, but not at once.
    # Polling the tree is the only way to judge the RUN rather than the send.
    D2_LOGS=""
    for _ in $(seq 1 20); do
      D2_LOGS=$(curl -sS --max-time 45 "$RPC_URL" -X POST -H 'Content-Type: application/json' \
        -d "$(jq -nc --arg t "$D2_TX" --arg s "$AGENT_ACCOUNT" \
          '{jsonrpc:"2.0",id:1,method:"tx",params:{tx_hash:$t,sender_account_id:$s,wait_until:"FINAL"}}')" \
        | jq -r '[.result.receipts_outcome[]?.outcome.logs[]?] | join("\n")' 2>/dev/null)
      grep -q "execution_completed" <<<"$D2_LOGS" && break
      sleep 6
    done

    if ! grep -q "execution_completed" <<<"$D2_LOGS"; then
      fail "D2 no completion event in $D2_TX after two minutes — the run did not finish, so nothing here is a verdict about secrets"
    else
      D2_EV=$(grep -o 'EVENT_JSON:.*execution_completed.*' <<<"$D2_LOGS" | sed 's/^EVENT_JSON://' | head -1)
      # `// "absent"` treats a genuine success:false exactly like a missing
      # field, so a refusal would be reported as a lost event.
      D2_OK=$(jq -r '.data[0] | if has("success") then (.success|tostring) else "absent" end' <<<"$D2_EV" 2>/dev/null)
      D2_SENDER=$(jq -r '.data[0].sender_id // ""' <<<"$D2_EV" 2>/dev/null)
      [[ "$D2_OK" == "true" ]] \
        && pass "D2 the on-chain run completed" \
        || fail "D2 the on-chain run failed: $(jq -r '.data[0].error_message // ""' <<<"$D2_EV" | head -c 200)"
      [[ "$D2_SENDER" == "$AGENT_ACCOUNT" ]] \
        && pass "D2 the sender on chain is the wallet itself ($AGENT_ACCOUNT)" \
        || fail "D2 the event names sender '$D2_SENDER', expected $AGENT_ACCOUNT"
      # The module's answer is the transaction's RETURN VALUE, not its logs: the
      # contract logs a preview truncated at 100 characters, which cuts off
      # before the interesting keys and would report a secret that arrived as
      # missing.
      D2_OUT=$(curl -sS --max-time 45 "$RPC_URL" -X POST -H 'Content-Type: application/json' \
        -d "$(jq -nc --arg t "$D2_TX" --arg s "$AGENT_ACCOUNT" \
          '{jsonrpc:"2.0",id:1,method:"tx",params:{tx_hash:$t,sender_account_id:$s,wait_until:"FINAL"}}')" \
        | jq -r '.result.status.SuccessValue // empty' | base64 --decode 2>/dev/null \
        | jq -r 'if type=="string" then fromjson else . end' 2>/dev/null)
      D2_VALUE=$(jq -r '.secrets[]? | select(.key=="USER_SECRET") | .value // empty' <<<"$D2_OUT" 2>/dev/null)
      if [[ "$D2_VALUE" == "$USER_CANARY" ]]; then
        pass "D2 the owner's secret reached the guest through the on-chain door"
      else
        fail "D2 the run completed but USER_SECRET came back as '$D2_VALUE', expected the canary — the grant did not carry across the doors"
      fi
      [[ "$(jq -r '.payer // ""' <<<"$D2_OUT")" == "$AGENT_ACCOUNT" ]] \
        && pass "D2 and the payer in the module's own answer is the wallet" \
        || fail "D2 the module saw payer '$(jq -r '.payer // ""' <<<"$D2_OUT")', expected $AGENT_ACCOUNT"
    fi
  fi
  restore_row
fi

# ── D9 a BOUND wallet the row does not name ──────────────────────────────────
#
# The catalogue words this as a stranger's wallet bound to the stranger's own
# account. This runs it in a sharper form: the wallet is bound to a subaccount
# of the OWNER's own name, so the bound identity is as close to the owner as a
# binding can put it, and it still buys nothing. Access is judged on the payer.
#
# Two calls, in this order, because the second means nothing without the first.
# A refusal proves the condition gated the run only if the very same call was
# admitted a moment earlier — otherwise a suspended binding, an expired key or
# a typo in the profile would read exactly like a working access rule.
if ! want D9; then
  :
elif [[ -z "$AGENT_PAYMENT_KEY" || -z "$AGENT_ACCOUNT" || -z "$BOUND_ASSET" ]]; then
  skip "D9 needs AGENT_PAYMENT_KEY, AGENT_ACCOUNT and BOUND_ASSET (that wallet's binding ACTIVE)"
else
  log "D9 the same bound call, once named by the row and once not"
  D9_BODY=$(jq -nc --arg a "$PARENT" --arg pr "$ROW" \
    '{input:{message:"d9"}, secrets_ref:{account_id:$a, profile:$pr}, use_bound_identity:true}')

  set_access "$PROJECT" "$ROW" "$(whitelist "$PARENT" "$AGENT_ACCOUNT")"
  POLL_KEY="$AGENT_PAYMENT_KEY"
  https_post "$AGENT_PAYMENT_KEY" "$PROJECT" "$D9_BODY"
  if [[ "$RUN_OK" == "true" && "$(field .sender)" == "$BOUND_ASSET" ]]; then
    pass "D9 the binding is live: the guest acts as $BOUND_ASSET and the grant admits it"
  else
    fail "D9 the control call did not run bound — success=$RUN_OK sender='$(field .sender)' err='$(head -c 140 <<<"$RUN_ERR")'. Nothing below would mean anything, so the refusal half is not judged"
    D9_SKIP=1
  fi

  if [[ "${D9_SKIP:-0}" != "1" ]]; then
    set_access "$PROJECT" "$ROW" "$(whitelist "$PARENT")"
    https_post "$AGENT_PAYMENT_KEY" "$PROJECT" "$D9_BODY"
    if [[ "$(secret_value USER_SECRET)" == "$USER_CANARY" ]]; then
      fail "D9 the secret arrived at a wallet the row does not name — a binding widened access"
    elif [[ "$RUN_OK" == "false" ]] && grep -qi "denied\|permission" <<<"$RUN_ERR"; then
      pass "D9 refused once the row stopped naming the wallet, though the name it wears is the owner's own subaccount"
    else
      fail "D9 neither admitted nor clearly refused: success=$RUN_OK err='$(head -c 160 <<<"$RUN_ERR")'"
    fi
  fi
  unset D9_SKIP
  restore_row
fi

# ── C6 the first call after a version switch ──────────────────────────────────
#
# Activating a version means the next call finds its wasm not cached yet, so the
# coordinator queues the download and RE-QUEUES the execute task. A reference dropped on
# that path would strand exactly the first caller after every publish.
if ! want C6; then
  :
elif [[ -z "$OWNER_PAYMENT_KEY" || -z "$SWITCH_TO" ]]; then
  skip "C6 needs OWNER_PAYMENT_KEY and SWITCH_TO (a published version of $PROJECT to activate)"
else
  log "C6 activating $SWITCH_TO, then the first call with a secrets_ref"
  WAS_ACTIVE=$(near_view "$CONTRACT_ID" get_project "$(jq -nc --arg p "$PROJECT" '{project_id:$p}')" | jq -r '.active_version // empty')
  [[ -n "$WAS_ACTIVE" ]] || { fail "C6 could not read the current active version"; WAS_ACTIVE=""; }
  # Flagged BEFORE the switch: a switch that landed while its send timed out
  # must still be undone on the way out (restoring is idempotent).
  [[ -n "$WAS_ACTIVE" ]] && C6_RESTORE="$WAS_ACTIVE"
  if [[ -n "$WAS_ACTIVE" ]] && activate "$SWITCH_TO"; then
    https_post "$OWNER_PAYMENT_KEY" "$PROJECT" \
      "$(jq -nc --arg a "$PARENT" --arg pr "$ROW" '{input:{message:"c6"}, secrets_ref:{account_id:$a, profile:$pr}}')"
    if [[ "$RUN_OK" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]]; then
      pass "C6 the first call after the switch carried its reference through the re-queue"
    else
      fail "C6 first call after the switch: success=$RUN_OK user=$(field .user) value='$(secret_value USER_SECRET)' err='$(head -c 140 <<<"$RUN_ERR")'"
    fi
    activate "$WAS_ACTIVE" && { C6_RESTORE=""; note "C6 active version restored to ${WAS_ACTIVE:0:16}…"; } \
      || fail "C6 COULD NOT RESTORE the active version — it is still $SWITCH_TO, put it back by hand"
  else
    fail "C6 could not activate $SWITCH_TO: ${ACTIVATE_ERR:-no active version could be read}"
    # A refusal BY THE CONTRACT means nothing moved; a lost send may have.
    grep -qiE "not found|Only project owner" <<<"$ACTIVATE_ERR" && C6_RESTORE=""
  fi
fi

# ── C8 two agents at once, no cross-talk ─────────────────────────────────────
#
# Each agent names ITS OWN row, and the rows hold different canaries. Fired one
# at a time this proves nothing: the interesting failure is a guest that reads
# the secret decrypted for a call running beside it, and that only appears under
# load. Judged on the VALUES, not on "a secret arrived".
if ! want C8; then
  :
elif [[ -z "$AGENT_PAYMENT_KEY" || -z "$AGENT_ACCOUNT" || -z "$AGENT2_PAYMENT_KEY" || -z "$AGENT2_ACCOUNT" ]]; then
  skip "C8 needs two custody wallets: AGENT_PAYMENT_KEY/AGENT_ACCOUNT and AGENT2_PAYMENT_KEY/AGENT2_ACCOUNT"
else
  log "C8 two agents firing at once, each naming its own row"
  C8_A=$(openssl rand -hex 6); C8_B=$(openssl rand -hex 6)
  store "$PROJECT" c8a "$(jq -nc --arg v "canary-a-$C8_A" '{USER_SECRET:$v}')" "whitelist:$PARENT,$AGENT_ACCOUNT"
  store "$PROJECT" c8b "$(jq -nc --arg v "canary-b-$C8_B" '{USER_SECRET:$v}')" "whitelist:$PARENT,$AGENT2_ACCOUNT"
  C8_DIR=$(mktemp -d)
  C8_N="${C8_N:-8}"
  for i in $(seq 1 "$C8_N"); do
    curl -sS --max-time 90 -X POST "$COORDINATOR_URL/call/$PROJECT" \
      -H @<(printf '%s\n' "X-Payment-Key: $AGENT_PAYMENT_KEY") -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg o "$PARENT" '{input:{message:"c8"}, secrets_ref:{profile:"c8a", account_id:$o}}')" \
      > "$C8_DIR/a.$i" 2>&1 &
    curl -sS --max-time 90 -X POST "$COORDINATOR_URL/call/$PROJECT" \
      -H @<(printf '%s\n' "X-Payment-Key: $AGENT2_PAYMENT_KEY") -H 'Content-Type: application/json' \
      -d "$(jq -nc --arg o "$PARENT" '{input:{message:"c8"}, secrets_ref:{profile:"c8b", account_id:$o}}')" \
      > "$C8_DIR/b.$i" 2>&1 &
  done
  wait
  value_of() { jq -r '.output | if type=="string" then fromjson else . end | .secrets[]? | select(.key=="USER_SECRET") | .value // empty' < "$1" 2>/dev/null | head -1; }
  A_OWN=0; A_FOREIGN=0; B_OWN=0; B_FOREIGN=0; UNREAD=0
  for i in $(seq 1 "$C8_N"); do
    va=$(value_of "$C8_DIR/a.$i"); vb=$(value_of "$C8_DIR/b.$i")
    case "$va" in "canary-a-$C8_A") A_OWN=$((A_OWN+1)) ;; "canary-b-$C8_B") A_FOREIGN=$((A_FOREIGN+1)) ;; "") UNREAD=$((UNREAD+1)) ;; esac
    case "$vb" in "canary-b-$C8_B") B_OWN=$((B_OWN+1)) ;; "canary-a-$C8_A") B_FOREIGN=$((B_FOREIGN+1)) ;; "") UNREAD=$((UNREAD+1)) ;; esac
  done
  echo "        agent1 own=$A_OWN foreign=$A_FOREIGN | agent2 own=$B_OWN foreign=$B_FOREIGN | no value=$UNREAD" >&2
  [[ "$A_FOREIGN" -eq 0 && "$B_FOREIGN" -eq 0 ]] \
    && pass "C8 no guest saw the other agent's canary in $((C8_N*2)) calls at once" \
    || fail "C8 CROSS-TALK: agent1 saw the other's secret $A_FOREIGN time(s), agent2 $B_FOREIGN"
  # A run of refusals would make the line above vacuous, so the positive half is
  # asserted too: both agents really did read their own secret.
  [[ "$A_OWN" -ge 1 && "$B_OWN" -ge 1 ]] \
    && pass "C8 and both agents did read their own ($A_OWN and $B_OWN)" \
    || fail "C8 nothing was read at all (own: $A_OWN and $B_OWN) — the no-cross-talk result above means nothing"
  rm -rf "$C8_DIR"
  set_access "$PROJECT" c8a "$(whitelist "$PARENT")"
  set_access "$PROJECT" c8b "$(whitelist "$PARENT")"
fi

# ── C9 a connector call that names secrets but no operation ───────────────────
#
# Such a call must die for the OPERATION, with nothing decrypted for it. From
# outside, the evidence is which refusal comes back: a secrets message would
# mean the lookup happened first. Uses the owner's key.
if ! want C9; then
  :
elif [[ -z "$OWNER_PAYMENT_KEY" ]]; then
  skip "C9 needs OWNER_PAYMENT_KEY"
else
  log "C9 a connector call naming a secret but no operation"
  https_post "$OWNER_PAYMENT_KEY" "$CONNECTOR_PROJECT" \
    "$(jq -nc --arg o "$PARENT" '{input:{}, secrets_ref:{profile:"sec", account_id:$o}}')"
  if [[ "$RUN_OK" == "true" ]]; then
    fail "C9 a connector call with no operation RAN"
  elif grep -qiE 'missing "operation"|unknown operation|priced per operation|operation is required' <<<"$RUN_ERR"; then
    pass "C9 refused for the operation, not for the secrets: $(head -c 120 <<<"$RUN_ERR")"
  elif grep -qiE "access to secrets denied|access condition|permission to use these secrets|decrypt" <<<"$RUN_ERR"; then
    # Both tests name a SENTENCE, not a word. A bare "operation" appears in the
    # quota refusal, and a bare "secret" appears in this connector's own list of
    # known operations (`author_secret`) — each read the other's refusal as its
    # own.
    fail "C9 refused over the SECRETS ('$(head -c 120 <<<"$RUN_ERR")') — the lookup ran for a call that was never going to"
  else
    fail "C9 refused for something else: HTTP $HTTP_CODE '$(head -c 160 <<<"$RUN_ERR")'"
  fi
fi

# ── U9 / K4 a whitelist of two thousand accounts ─────────────────────────────
#
# Two questions at this size, and they are different. Does the condition still
# DECIDE — a tree the keystore cannot evaluate inside the call's timeout would
# fail open or hang, and neither is acceptable. And is the storage PAID for —
# a condition grown by tens of kilobytes is tens of kilobytes somebody has to
# fund, and `update_access` prices the row exactly as a store prices it. The
# deposit must MOVE with the size; a row that grew for free is storage funded
# by every other account on the contract.
if ! want U9; then
  :
else
  log "U9 a whitelist of ${U9_SIZE:-2000} accounts on $PROJECT/$ROW"
  U9_SIZE="${U9_SIZE:-2000}"
  DEPOSIT_BEFORE=$(jq -r '.storage_deposit // "0"' <<<"$(row_of "$PROJECT" "$ROW")")
  # The real account goes LAST, so admitting it means the whole list was walked.
  U9_COND=$(jq -nc --arg me "$PARENT" --argjson n "$U9_SIZE" \
    '{Whitelist:{accounts:([range($n-1) | "filler-\(.).u9.testnet"] + [$me])}}')
  echo "        condition is $(printf '%s' "$U9_COND" | wc -c | tr -d ' ') bytes" >&2
  # A subshell: set_access exits on refusal, and a refusal here is a legitimate
  # outcome (the contract may cap the condition's size). Called directly in this
  # condition it would take the whole suite with it — T1-T4, CLI3, W1 and D7
  # would never run — and the else branch below would be unreachable.
  if ( set_access "$PROJECT" "$ROW" "$U9_COND" ); then
    pass "U9 the contract stored a ${U9_SIZE}-account whitelist"
    DEPOSIT_AFTER=$(jq -r '.storage_deposit // "0"' <<<"$(row_of "$PROJECT" "$ROW")")
    echo "        storage_deposit before=$DEPOSIT_BEFORE after=$DEPOSIT_AFTER" >&2
    if [[ "$DEPOSIT_AFTER" == "$DEPOSIT_BEFORE" ]]; then
      fail "U9 the row grew by tens of kilobytes and storage_deposit did not move ($DEPOSIT_AFTER) — storage funded by nobody. If the note above said the deployed contract predates the update_access deposit, deploy it and run this row again"
    elif python3 -c "import sys; sys.exit(0 if int(sys.argv[1]) > int(sys.argv[2]) else 1)" "$DEPOSIT_AFTER" "$DEPOSIT_BEFORE"; then
      pass "U9 and the deposit grew with the condition ($DEPOSIT_BEFORE → $DEPOSIT_AFTER)"
    else
      fail "U9 the condition grew but the deposit SHRANK ($DEPOSIT_BEFORE → $DEPOSIT_AFTER)"
    fi
    # Does it still decide, and inside the call's own timeout?
    run_as "$PARENT" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "U9 the ${U9_SIZE}th account is admitted — the whole list was walked in time" \
      || fail "U9 the owner was not admitted: success=$RUN_OK err='$(head -c 150 <<<"$RUN_ERR")'"
    run_as "$STRANGER" "$PARENT/$ROW"
    [[ "$RUN_OK" == "false" ]] \
      && pass "U9 and an account absent from all ${U9_SIZE} is refused" \
      || fail "U9 a stranger was admitted by a ${U9_SIZE}-account whitelist it is not in"

    # K4: the row still overwrites, and the deposit comes back.
    log "K4 overwrite the same row, then check the deposit closes"
    restore_row
    DEPOSIT_RESTORED=$(jq -r '.storage_deposit // "0"' <<<"$(row_of "$PROJECT" "$ROW")")
    echo "        storage_deposit restored=$DEPOSIT_RESTORED (was $DEPOSIT_BEFORE)" >&2
    [[ "$DEPOSIT_RESTORED" == "$DEPOSIT_BEFORE" ]] \
      && pass "K4 shrinking the condition returned the deposit to where it started" \
      || finding "K4 storage_deposit did not return: started $DEPOSIT_BEFORE, ended $DEPOSIT_RESTORED"
    # A real overwrite: store_secrets on the existing row, a new value, the
    # fixture's condition. Every later row reads this canary.
    K4_CANARY="user-$(openssl rand -hex 6)"
    store "$PROJECT" "$ROW" "$(jq -nc --arg v "$K4_CANARY" '{USER_SECRET:$v}')" "whitelist:$PARENT"
    USER_CANARY="$K4_CANARY"
    run_as "$PARENT" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "K4 and a store_secrets overwrite of the same row still decrypts, with the new value" \
      || fail "K4 the row stopped working after the overwrite: success=$RUN_OK value='$(secret_value USER_SECRET)' err='$(head -c 150 <<<"$RUN_ERR")'"
  else
    # A 2 000-account whitelist STORES, and the deposit scales with it. A
    # refusal is a divergence, not a defensible cap.
    fail "U9 the contract refused a ${U9_SIZE}-account whitelist — it must store, with the deposit scaling"
    note "U9 nothing was changed; the row keeps the condition it had"
  fi
fi

# ── T time limits ────────────────────────────────────────────────────────────
NOW_NS=$(( $(date +%s) * 1000000000 ))
grant_until() { # grant_until <until_ns> — the owner always; the stranger until the instant
  jq -nc --arg p "$PARENT" --arg s "$STRANGER" --arg u "$1" \
    '{Logic:{operator:"Or",conditions:[{Whitelist:{accounts:[$p]}},
      {Logic:{operator:"And",conditions:[{Whitelist:{accounts:[$s]}},{ValidUntil:{until_ns:$u}}]}}]}}'
}
if want T; then
log "T1 a grant whose time limit has passed"
if ! try_update_access "$PARENT" "$PROJECT" "$ROW" "$(grant_until 1)"; then
  if grep -qi "unknown variant" <<<"$TRY_OUT"; then
    skip "T1–T3: the contract does not know ValidUntil ($(grep -o 'unknown variant[^"]\{0,60\}' <<<"$TRY_OUT" | head -1)) — deploy the contract that carries it"
  else
    # Skipping on ANY failure blamed an undeployed contract for expired
    # transactions and short deposits alike, and the whole ValidUntil block
    # disappeared from the tally without anyone reading a reason.
    fail "T1 the time-limited grant could not be stored, and not because the contract lacks ValidUntil: $(near_why "$TRY_OUT")"
  fi
else
  run_as "$STRANGER" "$PARENT/$ROW"
  if [[ "$RUN_OK" == "false" ]] && grep -qi "unknown variant\|ValidUntil" <<<"$RUN_ERR"; then
    skip "T1–T3: the keystore does not know ValidUntil yet ($(head -c 100 <<<"$RUN_ERR")) — deploy the keystore that carries it"
    restore_row
    # Skipping the T rows must not end the suite: W1 and D7 come after them,
    # and neither has anything to do with time-limited grants.
    T_UNSUPPORTED=1
  elif [[ "$RUN_OK" == "false" ]] && grep -qi "denied" <<<"$RUN_ERR"; then
    # The VERDICT and the REASON are two claims, and only the first is the
    # product's behaviour. A lapsed grant must refuse; naming the instant it
    # lapsed at is the keystore's `denial_message_for` — the date sits in the
    # branch that names THIS caller — and the worker passing that sentence
    # through (`access_denied_message`).
    pass "T1 the lapsed grant refuses the stranger: $(head -c 100 <<<"$RUN_ERR")"
    if grep -q "time limit passed at 1970-01-01T00:00:00Z" <<<"$RUN_ERR"; then
      pass "T1 and the message names the instant it lapsed at"
    else
      finding "T1 the refusal does not name the instant — the keystore under test does not name the caller's own lapsed grant (denial_message_for); deploy the one that does"
    fi
  else
    fail "T1 stranger: success=$RUN_OK user=$(field .user) err='$RUN_ERR' (expected a refusal)"
  fi

  # Everything below re-uses the time-limited grant. When the keystore does
  # not know the variant, those rows have no subject — running them would
  # record refusals that say nothing about time limits at all.
  if [[ "${T_UNSUPPORTED:-0}" != "1" ]]; then
    run_as "$PARENT" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(field .user)" == "true" ]] \
      && pass "T1 the owner's own branch has no limit and still admits" \
      || fail "T1 owner: success=$RUN_OK user=$(field .user) err='$RUN_ERR'"

    log "T2 the same grant, one hour into the future"
    set_access "$PROJECT" "$ROW" "$(grant_until $(( NOW_NS + 3600 * 1000000000 )))"
    run_as "$STRANGER" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(field .user)" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "T2 admitted before the instant, and reads the canary" \
      || fail "T2 stranger: success=$RUN_OK user=$(field .user) err='$RUN_ERR'"

    log "T3 raw until_ns values"
    if try_update_access "$PARENT" "$PROJECT" "$ROW" "$(grant_until abc)"; then
      fail "T3 the contract stored until_ns \"abc\""
    elif grep -qE 'deserializ|invalid type|invalid digit' <<<"$TRY_OUT"; then
      pass "T3 until_ns \"abc\" is refused by the contract"
    else
      fail "T3 the send failed without the contract refusing it: $(near_why "$TRY_OUT")"
    fi
    set_access "$PROJECT" "$ROW" "$(grant_until 0)"
    run_as "$PARENT" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(field .user)" == "true" ]] \
      && pass "T3 until_ns \"0\" is stored and the owner's branch admits the owner" \
      || fail "T3 owner under until_ns 0: success=$RUN_OK user=$(field .user) err='$RUN_ERR'"
    run_as "$STRANGER" "$PARENT/$ROW"
    [[ "$RUN_OK" == "false" ]] && grep -qi "denied" <<<"$RUN_ERR" \
      && pass "T3 and the stranger's lapsed branch refuses" \
      || fail "T3 stranger under until_ns 0: success=$RUN_OK err='$(head -c 120 <<<"$RUN_ERR")' (expected a refusal by the condition)"

    # ── T4 the whole cycle, on one row, with the value never re-stored ──────────
    #
    # What an owner actually does: grant until a date, watch it lapse, grant
    # again. Nobody waits an hour for the lapse — moving the instant into the past
    # is the same thing to the keystore, and it is the same `update_access` the
    # owner would use to shorten a grant.
    log "T4 granted, lapsed, granted again"
    BLOB_T4=$(jq -r '.encrypted_secrets' <<<"$(row_of "$PROJECT" "$ROW")")
    FUTURE=$(( NOW_NS + 3600 * 1000000000 ))
    set_access "$PROJECT" "$ROW" "$(grant_until "$FUTURE")"
    # Stored is stored: the instant must come back as it went in, to the
    # nanosecond. A `U64` that lost precision or a string that became a number
    # would still look like a date here and admit at the wrong moment.
    STORED_UNTIL=$(jq -r '.. | objects | select(has("ValidUntil")) | .ValidUntil.until_ns' \
      <<<"$(row_of "$PROJECT" "$ROW")" 2>/dev/null | head -1)
    [[ "$STORED_UNTIL" == "$FUTURE" ]] \
      && pass "T4 the chain stored the exact instant it was given ($FUTURE)" \
      || fail "T4 the chain stored until_ns '$STORED_UNTIL', expected '$FUTURE'"
    run_as "$STRANGER" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(field .user)" == "true" ]] \
      && pass "T4 granted until an hour from now: the stranger reads it" \
      || fail "T4 granted: success=$RUN_OK user=$(field .user) err='$RUN_ERR'"

    set_access "$PROJECT" "$ROW" "$(grant_until 1)"
    run_as "$STRANGER" "$PARENT/$ROW"
    [[ "$RUN_OK" == "false" ]] && grep -qi "denied" <<<"$RUN_ERR" \
      && pass "T4 the instant moved into the past: the same caller is refused" \
      || fail "T4 lapsed: success=$RUN_OK user=$(field .user) err='$RUN_ERR'"

    set_access "$PROJECT" "$ROW" "$(grant_until "$FUTURE")"
    run_as "$STRANGER" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(field .user)" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "T4 a later instant brings it back, and the canary is the same secret" \
      || fail "T4 re-dated: success=$RUN_OK user=$(field .user) err='$RUN_ERR'"
    [[ -n "$BLOB_T4" && "$(jq -r '.encrypted_secrets' <<<"$(row_of "$PROJECT" "$ROW")")" == "$BLOB_T4" ]] \
      && pass "T4 and the ciphertext never moved: only the date was ever edited" \
      || fail "T4 the ciphertext changed while only the date was edited"
    restore_row
  fi
  unset T_UNSUPPORTED
fi
fi

# ── CLI3 the CLI's own `secrets access` ──────────────────────────────────────
#
# Everything else in this suite edits a condition with `near contract
# call-function`. That leaves the command an owner actually types completely
# unexercised — and it is the same code path whose wire shape was wrong in
# every released binary until this branch: the contract has always wanted
# `Whitelist{accounts}` and the CLI sent a bare array, so `--access whitelist:…`
# failed on chain for everyone who tried it. Unit tests pin the JSON on both
# sides now; this is the only place the two meet over a real transaction.
if ! want CLI3; then
  :
elif [[ ! -x "$OUTLAYER_BIN" ]] && ! command -v "$OUTLAYER_BIN" >/dev/null 2>&1; then
  skip "CLI3 needs OUTLAYER_BIN (a built outlayer binary)"
else
  log "CLI3 the owner changes a condition with the CLI, not with near-cli"
  CLI3_BEFORE=$(jq -r '.updated_at // 0' <<<"$(row_of "$PROJECT" "$ROW")")
  CLI3_BLOB=$(jq -r '.encrypted_secrets // ""' <<<"$(row_of "$PROJECT" "$ROW")")
  if CLI3_OUT=$(OUTLAYER_NETWORK="$NETWORK" "$OUTLAYER_BIN" secrets access \
        --project "$PROJECT" --profile "$ROW" \
        --access "whitelist:$PARENT,$STRANGER" 2>&1); then
    wait_row_after "$PROJECT" "$ROW" "$CLI3_BEFORE" \
      || note "CLI3 the row did not change within 30 s of the command"
    CLI3_ROW=$(row_of "$PROJECT" "$ROW")
    CLI3_ACCESS=$(jq -c '.access // empty' <<<"$CLI3_ROW")
    # The shape the contract stores, not merely "something changed": a bare
    # array under the variant name is a shape the contract refuses.
    if jq -e --arg a "$PARENT" --arg b "$STRANGER" \
         '.access.Whitelist.accounts as $l | ($l | index($a)) and ($l | index($b))' \
         <<<"$CLI3_ROW" >/dev/null 2>&1; then
      pass "CLI3 the command wrote a whitelist the contract accepted, naming both accounts"
    else
      fail "CLI3 the stored condition is '$CLI3_ACCESS', not a Whitelist naming $PARENT and $STRANGER"
    fi
    [[ -n "$CLI3_BLOB" && "$(jq -r '.encrypted_secrets' <<<"$CLI3_ROW")" == "$CLI3_BLOB" ]] \
      && pass "CLI3 and the ciphertext never moved — the command edits the condition only" \
      || fail "CLI3 the ciphertext changed under a command that only edits access"
    # It is a real grant, not just a stored shape: the account it names runs.
    run_as "$STRANGER" "$PARENT/$ROW"
    [[ "$RUN_OK" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "CLI3 and the account the CLI granted reads the secret" \
      || fail "CLI3 the CLI's grant did not admit $STRANGER: success=$RUN_OK err='$(head -c 140 <<<"$RUN_ERR")'"
  else
    fail "CLI3 the command failed: $(grep -viE '^\s*$' <<<"$CLI3_OUT" | tail -3 | head -c 250)"
  fi
  restore_row
fi

# ── the wallet lane: the AGENT_WK wallet signs on the contract itself ────────
#
# The wallet's key lives in the enclave, so nothing here can sign for it: every
# transaction it makes goes through `/wallet/v1/call`, and the rows it stores
# it owns as its implicit account. `wallet_call <method> <args-json> <gas>
# <deposit>` sends one call and leaves WCALL_ANS (the answer) and WCALL_TX (the
# transaction hash, empty when nothing was sent); it fails without a hash.
WCALL_ANS=""; WCALL_TX=""
wallet_call() {
  WCALL_ANS=$(curl -sS --max-time 120 -X POST "$COORDINATOR_URL/wallet/v1/call" \
    -H @<(printf '%s\n' "Authorization: Bearer $AGENT_WK") -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg c "$CONTRACT_ID" --arg m "$1" --argjson a "$2" --arg g "$3" --arg d "$4" \
      '{receiver_id:$c, method_name:$m, args:$a, gas:$g, deposit:$d}')" 2>&1)
  WCALL_TX=$(jq -r '.tx_hash // empty' <<<"$WCALL_ANS" 2>/dev/null)
  [[ -n "$WCALL_TX" ]]
}
# `wallet_seal <profile> <secrets-json>` prints the envelope for a row the
# wallet owns, sealed to the keystore's key for that owner, or nothing.
wallet_seal() {
  "$ROW_HELPER" "$PROJECT" "$1" "$AGENT_ACCOUNT" "$2" 2>/dev/null \
    | grep -o '"encrypted_secrets_base64": "[^"]*"' | head -1 | cut -d'"' -f4
}
# `wallet_store_own <profile> <envelope>` — the row under the wallet's own name,
# whitelisting only the wallet. Overwrites a row of that profile, condition too.
wallet_store_own() {
  wallet_call store_secrets \
    "$(jq -nc --arg pj "$PROJECT" --arg pr "$1" --arg b "$2" --arg a "$AGENT_ACCOUNT" \
      '{accessor:{Project:{project_id:$pj}}, profile:$pr,
        encrypted_secrets_base64:$b, access:{Whitelist:{accounts:[$a]}}}')" \
    100000000000000 100000000000000000000000
}
wallet_delete_own() { # wallet_delete_own <profile>
  wallet_call delete_secrets \
    "$(jq -nc --arg pj "$PROJECT" --arg pr "$1" '{accessor:{Project:{project_id:$pj}}, profile:$pr}')" \
    100000000000000 0
}

# ── W1: the wallet lane — a wallet keeps a secret of its own ─────────────────
#
# The Phase 5 prerequisite. If the agent-secret machinery is to be retired, a
# custody wallet with no human-held named account must still be able to keep a
# secret: it signs `store_secrets` through `/wallet/v1/call`, owns the row as
# its own implicit account, and names `{implicit, profile}` like any caller.
#
# The refusal half is not decoration. A row whose condition is `Whitelist[self]`
# read back BY self proves nothing alone — an ungated row answers identically.
# A second wallet has to be refused for the first read to carry any weight.
if want W1; then
if [[ -z "$AGENT_WK" || -z "$AGENT_PAYMENT_KEY" || -z "$AGENT_ACCOUNT" ]]; then
  skip "W1 needs AGENT_WK, AGENT_PAYMENT_KEY and AGENT_ACCOUNT (one custody wallet's own credentials)"
elif [[ -z "$AGENT2_PAYMENT_KEY" ]]; then
  skip "W1 needs AGENT2_PAYMENT_KEY — without a second wallet the refusal half cannot run, and a self-whitelist read by self would prove nothing"
elif [[ ! -x "$ROW_HELPER" ]]; then
  skip "W1 needs $ROW_HELPER — it seals an envelope for an owner the CLI cannot sign as"
else
  log "W1 a custody wallet stores its OWN row through /wallet/v1/call and reads it back"
  W1_PROFILE="wallet-own"
  W1_CANARY="w1-$(openssl rand -hex 6)"
  W1_BEFORE=$(jq -r '.updated_at // 0' <<<"$(row_of_owner "$PROJECT" "$W1_PROFILE" "$AGENT_ACCOUNT")")
  W1_BLOB=$(wallet_seal "$W1_PROFILE" "$(jq -nc --arg v "$W1_CANARY" '{USER_SECRET:$v}')")
  if [[ -z "$W1_BLOB" ]]; then
    fail "W1 no envelope could be sealed for owner=$AGENT_ACCOUNT — the keystore's pubkey for that owner is what the row needs"
  else
    if ! wallet_store_own "$W1_PROFILE" "$W1_BLOB"; then
      fail "W1 the wallet could not store its own row: $(head -c 220 <<<"$WCALL_ANS")"
    else
      pass "W1 the wallet signed its own store_secrets (tx $WCALL_TX)"
      # `/wallet/v1/call` answers once the transaction is IN; a FINAL view read
      # can still miss the row for a second or two. Polling here rather than
      # asserting at once is the difference between reading the chain and
      # reading the clock — an eager read reports a row that exists as absent.
      wait_row_after "$PROJECT" "$W1_PROFILE" "$W1_BEFORE" "$AGENT_ACCOUNT" \
        || note "W1 the row did not appear within 30 s of the store"
      W1_ACCESS=$(jq -c '.access // empty' <<<"$(row_of_owner "$PROJECT" "$W1_PROFILE" "$AGENT_ACCOUNT")" 2>/dev/null)
      [[ "$W1_ACCESS" == *"$AGENT_ACCOUNT"* ]] \
        && pass "W1 the row sits on chain owned by the wallet, whitelisting only itself" \
        || fail "W1 the stored condition is '$W1_ACCESS', expected a whitelist naming $AGENT_ACCOUNT"

      POLL_KEY="$AGENT_PAYMENT_KEY"
      call_https "$AGENT_PAYMENT_KEY" "$PROJECT" "$AGENT_ACCOUNT/$W1_PROFILE"
      [[ "$RUN_OK" == "true" && "$(secret_value USER_SECRET)" == "$W1_CANARY" ]] \
        && pass "W1 the wallet read its own secret back, payer=$(field .payer)" \
        || fail "W1 the wallet could not read its own row: success=$RUN_OK value='$(secret_value USER_SECRET)' err='$RUN_ERR'"

      POLL_KEY="$AGENT2_PAYMENT_KEY"
      call_https "$AGENT2_PAYMENT_KEY" "$PROJECT" "$AGENT_ACCOUNT/$W1_PROFILE"
      if [[ "$(secret_value USER_SECRET)" == "$W1_CANARY" ]]; then
        fail "W1 a second wallet READ the row — the wallet's own whitelist did not gate it"
      elif [[ "$RUN_OK" == "false" ]] && grep -qi "denied\|permission" <<<"$RUN_ERR"; then
        pass "W1 a second wallet is refused by that condition: $(head -c 90 <<<"$RUN_ERR")"
      else
        fail "W1 the second wallet neither read the secret nor was clearly refused: success=$RUN_OK err='$RUN_ERR'"
      fi

      # Asked of the chain, not of the answer: a re-run starts from nothing.
      if wallet_delete_own "$W1_PROFILE"; then
        W1_GONE=""
        for _ in $(seq 1 15); do
          W1_ROW=$(row_of_owner "$PROJECT" "$W1_PROFILE" "$AGENT_ACCOUNT")
          if [[ -n "$W1_ROW" ]] && jq empty >/dev/null 2>&1 <<<"$W1_ROW" && [[ -z "$(jq -r '.encrypted_secrets // empty' <<<"$W1_ROW")" ]]; then
            W1_GONE=1; break
          fi
          sleep 2
        done
        [[ -n "$W1_GONE" ]] \
          && note "W1 the wallet's row was deleted again (tx $WCALL_TX)" \
          || fail "W1 the wallet's row $AGENT_ACCOUNT/$W1_PROFILE is still on chain 30 s after its delete_secrets (tx $WCALL_TX) — delete it through /wallet/v1/call"
        unset W1_GONE
      else
        fail "W1 the wallet could not delete its row $AGENT_ACCOUNT/$W1_PROFILE: $(head -c 160 <<<"$WCALL_ANS") — delete it through /wallet/v1/call"
      fi
    fi
  fi
fi
fi

# ── W2: the wallet lends a row of its own ────────────────────────────────────
#
# W1 is a wallet keeping a secret for itself; this is the same kind of row
# granted to someone else. The wallet edits its OWN row's condition through
# `/wallet/v1/call` — `update_access` is keyed by its predecessor, so only the
# owning wallet can — to `Whitelist[$PARENT]`, and $PARENT, a named account
# calling over HTTPS on its own key, names `{<wallet's implicit account>,
# profile}` and reads the wallet's secret. The row lives under the wallet's
# name and the reader is billed as itself: `payer` and `sender` are $PARENT.
#
# Each verdict is asked twice, so neither can come from a dead door. $PARENT
# is refused by the condition before the grant and admitted after it, and both
# callers first run the project naming no row (the control S1 uses). The
# account the grant does not name (the AGENT2 wallet) is then refused for the
# row, and the refusal must name the access condition: a spent key or an empty
# balance answers with the same shape and is not the condition's verdict.
#
# Nothing shared changes: the row is the wallet's own profile, deleted at the
# end. A row left by an interrupted run is overwritten by the next store, which
# also puts its condition back to the wallet alone.
if ! want W2; then
  :
elif [[ -z "$AGENT_WK" || -z "$AGENT_ACCOUNT" ]]; then
  skip "W2 needs AGENT_WK and AGENT_ACCOUNT (the wallet that owns the row and edits its condition)"
elif [[ -z "$OWNER_PAYMENT_KEY" ]]; then
  skip "W2 needs OWNER_PAYMENT_KEY (a payment key owned by $PARENT, the account the grant names)"
elif [[ -z "$AGENT2_PAYMENT_KEY" ]]; then
  skip "W2 needs AGENT2_PAYMENT_KEY — the account the grant does not name; without it the refusal half cannot run"
elif [[ ! -x "$ROW_HELPER" ]]; then
  skip "W2 needs $ROW_HELPER — it seals an envelope for an owner the CLI cannot sign as"
else
  log "W2 the wallet grants its own row to $PARENT through /wallet/v1/call update_access"
  W2_PROFILE="wallet-grant"
  W2_CANARY="w2-$(openssl rand -hex 6)"
  W2_BODY=$(jq -nc --arg a "$AGENT_ACCOUNT" --arg pr "$W2_PROFILE" \
    '{input:{message:"w2"}, secrets_ref:{account_id:$a, profile:$pr}}')
  W2_UPDATED=$(jq -r '.updated_at // 0' <<<"$(row_of_owner "$PROJECT" "$W2_PROFILE" "$AGENT_ACCOUNT")")
  W2_BLOB=$(wallet_seal "$W2_PROFILE" "$(jq -nc --arg v "$W2_CANARY" '{USER_SECRET:$v}')")
  if [[ -z "$W2_BLOB" ]]; then
    fail "W2 no envelope could be sealed for owner=$AGENT_ACCOUNT — the keystore's pubkey for that owner is what the row needs"
  elif ! wallet_store_own "$W2_PROFILE" "$W2_BLOB"; then
    fail "W2 the wallet could not store its own row: $(head -c 220 <<<"$WCALL_ANS")"
  else
    wait_row_after "$PROJECT" "$W2_PROFILE" "$W2_UPDATED" "$AGENT_ACCOUNT" \
      || note "W2 the row did not appear within 30 s of the store"
    W2_LIVE=1

    # The controls. Both keys must run the project when they name no row: the
    # author's row is AllowAll, so a refusal here is the key, the balance or
    # the project — and every verdict below would read it as the condition.
    POLL_KEY="$OWNER_PAYMENT_KEY"
    https_post "$OWNER_PAYMENT_KEY" "$PROJECT" '{"input":{"message":"w2-control"}}'
    if [[ "$RUN_OK" == "true" ]]; then
      pass "W2 control: $PARENT's key runs the project when it names no row"
    else
      fail "W2 control: $PARENT's key did not run the project naming no row ($RUN_OK, $(head -c 120 <<<"$RUN_ERR")) — the verdicts below would prove nothing, so they are not judged"
      W2_LIVE=0
    fi
    POLL_KEY="$AGENT2_PAYMENT_KEY"
    https_post "$AGENT2_PAYMENT_KEY" "$PROJECT" '{"input":{"message":"w2-control"}}'
    if [[ "$RUN_OK" == "true" ]]; then
      pass "W2 control: the AGENT2 wallet's key runs the project when it names no row"
    else
      fail "W2 control: the AGENT2 wallet's key did not run the project naming no row ($RUN_OK, $(head -c 120 <<<"$RUN_ERR")) — its refusal below would prove nothing, so it is not judged"
      W2_LIVE=0
    fi

    if [[ "$W2_LIVE" == "1" ]]; then
      # Before the grant the row names the wallet alone.
      POLL_KEY="$OWNER_PAYMENT_KEY"
      https_post "$OWNER_PAYMENT_KEY" "$PROJECT" "$W2_BODY"
      if [[ "$(secret_value USER_SECRET)" == "$W2_CANARY" ]]; then
        fail "W2 $PARENT read the wallet's row BEFORE the grant — the wallet's Whitelist[self] did not gate it"
        W2_LIVE=0
      elif [[ "$RUN_OK" == "false" ]] && grep -qi "access condition" <<<"$RUN_ERR"; then
        pass "W2 before the grant, $PARENT is refused by the wallet's condition: $(head -c 90 <<<"$RUN_ERR")"
      else
        fail "W2 before the grant, $PARENT neither read the row nor was refused by the condition: success=$RUN_OK err='$(head -c 160 <<<"$RUN_ERR")' — the grant below would prove nothing, so it is not judged"
        W2_LIVE=0
      fi
    fi

    if [[ "$W2_LIVE" == "1" ]]; then
      # The grant: the wallet's own update_access, priced by the contract
      # against the row's real ciphertext. The deposit already held counts
      # towards it and the excess comes back in the same transaction.
      W2_COND=$(whitelist "$PARENT")
      W2_PRICE=$(access_price "$PROJECT" "$W2_PROFILE" "$W2_COND" "$AGENT_ACCOUNT")
      [[ "$W2_PRICE" =~ ^[0-9]+$ ]] || W2_PRICE=100000000000000000000000
      W2_UPDATED=$(jq -r '.updated_at // 0' <<<"$(row_of_owner "$PROJECT" "$W2_PROFILE" "$AGENT_ACCOUNT")")
      if ! wallet_call update_access \
           "$(jq -nc --arg pj "$PROJECT" --arg pr "$W2_PROFILE" --argjson x "$W2_COND" \
             '{accessor:{Project:{project_id:$pj}}, profile:$pr, new_access:$x}')" \
           30000000000000 "$W2_PRICE"; then
        fail "W2 the wallet could not send its own update_access: $(head -c 220 <<<"$WCALL_ANS")"
      else
        wait_row_after "$PROJECT" "$W2_PROFILE" "$W2_UPDATED" "$AGENT_ACCOUNT" \
          || note "W2 the row's condition did not move within 30 s of the update_access"
        W2_ACCESS=$(jq -Sc '.access // empty' <<<"$(row_of_owner "$PROJECT" "$W2_PROFILE" "$AGENT_ACCOUNT")" 2>/dev/null)
        if [[ "$W2_ACCESS" != "$(jq -Sc . <<<"$W2_COND")" ]]; then
          fail "W2 after the wallet's update_access (tx $WCALL_TX) the row's condition is '$W2_ACCESS', expected Whitelist[$PARENT]"
        else
          pass "W2 the wallet's own update_access landed (tx $WCALL_TX): its row now whitelists $PARENT alone"

          POLL_KEY="$OWNER_PAYMENT_KEY"
          https_post "$OWNER_PAYMENT_KEY" "$PROJECT" "$W2_BODY"
          [[ "$RUN_OK" == "true" && "$(field .user)" == "true" && "$(secret_value USER_SECRET)" == "$W2_CANARY" ]] \
            && pass "W2 $PARENT reads the wallet's row through the grant, with the wallet's canary" \
            || fail "W2 $PARENT was not admitted by the wallet's grant: success=$RUN_OK user=$(field .user) err='$(head -c 160 <<<"$RUN_ERR")'"
          if [[ "$RUN_OK" == "true" ]]; then
            [[ "$(field .payer)" == "$PARENT" && "$(field .sender)" == "$PARENT" ]] \
              && pass "W2 and the run is $PARENT's own: payer=$(field .payer) sender=$(field .sender) — the row's owner pays nothing and is acted as by no one" \
              || fail "W2 the guest saw payer='$(field .payer)' sender='$(field .sender)', expected $PARENT for both"
          fi

          POLL_KEY="$AGENT2_PAYMENT_KEY"
          https_post "$AGENT2_PAYMENT_KEY" "$PROJECT" "$W2_BODY"
          if [[ "$(secret_value USER_SECRET)" == "$W2_CANARY" || "$(field .user)" == "true" ]]; then
            fail "W2 an account the grant does not name READ the wallet's row"
          else
            answered "W2 an account the grant does not name"
            grep -qi "access condition" <<<"$RUN_ERR" \
              && pass "W2 and the refusal names the access condition, not a spent key or an empty balance" \
              || fail "W2 refused, but not by the condition: '$(head -c 160 <<<"$RUN_ERR")'"
          fi
        fi
      fi
    fi

    # The row goes, whatever the verdicts: a grant to $PARENT must not outlive
    # the case. Asked of the chain, not of the answer.
    if wallet_delete_own "$W2_PROFILE"; then
      W2_GONE=""
      for _ in $(seq 1 15); do
        W2_ROW=$(row_of_owner "$PROJECT" "$W2_PROFILE" "$AGENT_ACCOUNT")
        if [[ -n "$W2_ROW" ]] && jq empty >/dev/null 2>&1 <<<"$W2_ROW" && [[ -z "$(jq -r '.encrypted_secrets // empty' <<<"$W2_ROW")" ]]; then
          W2_GONE=1; break
        fi
        sleep 2
      done
      [[ -n "$W2_GONE" ]] \
        && note "W2 the wallet's row was deleted again (tx $WCALL_TX)" \
        || fail "W2 the wallet's row $AGENT_ACCOUNT/$W2_PROFILE is still on chain 30 s after its delete_secrets (tx $WCALL_TX) — delete it through /wallet/v1/call"
    else
      fail "W2 the wallet could not delete its row $AGENT_ACCOUNT/$W2_PROFILE: $(head -c 160 <<<"$WCALL_ANS") — delete it through /wallet/v1/call"
    fi
  fi
  unset W2_LIVE W2_GONE
fi

# ── D12 a body that claims another sender ────────────────────────────────────
#
# An HTTPS body claiming another sender (`context.sender_id`, `sender_id`)
# names nothing the request type has, so the door ignores it — but "ignored"
# is a claim about the guest's ENVIRONMENT and the row's condition, and those
# are what is read here: the guest sees the payer, the row is judged against
# the key's owner. The bound half is D3.
if ! want D12; then
  :
elif [[ -z "$OWNER_PAYMENT_KEY" ]]; then
  skip "D12 needs OWNER_PAYMENT_KEY"
else
  log "D12 the body claims sender_id=$STRANGER on a key owned by $PARENT"
  https_post "$OWNER_PAYMENT_KEY" "$PROJECT" \
    "$(jq -nc --arg s "$STRANGER" --arg o "$PARENT" --arg pr "$ROW" \
      '{input:{message:"d12"}, context:{sender_id:$s}, sender_id:$s, secrets_ref:{account_id:$o, profile:$pr}}')"
  if [[ "$RUN_OK" == "false" ]] && grep -qiE "denied|permission" <<<"$RUN_ERR"; then
    fail "D12 refused by the condition — the claimed name reached the check: $(head -c 140 <<<"$RUN_ERR")"
  elif [[ "$RUN_OK" != "true" ]]; then
    fail "D12 the call did not run (HTTP $HTTP_CODE, $(head -c 140 <<<"$RUN_ERR")) — nothing can be said about the guest's sender"
  else
    [[ "$(field .sender)" == "$PARENT" && "$(field .payer)" == "$PARENT" ]] \
      && pass "D12 the guest sees the payer: sender=$(field .sender) payer=$(field .payer) — the body's claim was ignored" \
      || fail "D12 the guest saw sender='$(field .sender)' payer='$(field .payer)' — a body field renamed the caller"
    [[ "$(field .user)" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "D12 and the row was judged against the key's owner, not the claimed name" \
      || fail "D12 the owner's own row did not arrive (user=$(field .user))"
  fi
fi

# ── U10b a hostile profile on the ON-CHAIN door ──────────────────────────────
#
# M1–M8 are the HTTPS door. On this one the contract refuses a profile no row
# could match before yielding, naming the rule, and a worker that meets one
# refuses it before any keystore round trip: a clean refusal naming why, never
# a 5xx, never a hang.
if want U10b; then
  log "U10b a 10 KB profile in an on-chain secrets_ref"
  run_as "$PARENT" "$PARENT/$(head -c 10240 /dev/zero | tr '\0' p)"
  if [[ "$RUN_OK" == "absent" ]]; then
    # A contract that refuses the reference before yielding leaves no event —
    # only its panic, which must still name the rule.
    if grep -q "Smart contract panicked" <<<"${RUN_RAW:-}" && grep -q "secrets_ref.profile" <<<"${RUN_RAW:-}"; then
      pass "U10b refused by the contract at the door, naming the rule: $(grep -o 'secrets_ref.profile[^"]\{0,110\}' <<<"$RUN_RAW" | head -1)"
    else
      fail "U10b no completion event and no contract refusal naming the profile — the request hung, or died for another reason: $(grep -iE 'panick|error' <<<"${RUN_RAW:-}" | head -1 | head -c 160)"
    fi
  elif [[ "$RUN_OK" == "true" ]]; then
    [[ "$(field .user)" != "true" ]] \
      && pass "U10b not found: the run completed with no caller secret (user=$(field .user))" \
      || fail "U10b a 10 KB profile delivered a caller secret"
  elif grep -qi "internal" <<<"$RUN_ERR"; then
    fail "U10b refused with an internal error, which is the 5xx of this door: $(head -c 140 <<<"$RUN_ERR")"
  elif grep -qiE "not found|no such|1.64 bytes|64 bytes|too long|profile" <<<"$RUN_ERR"; then
    pass "U10b refused, naming why: $(head -c 120 <<<"$RUN_ERR")"
  else
    # Every refusal names its reason. A generic "failed to decrypt" tells the
    # caller nothing about a 10 KB profile; both doors say which half of the
    # profile rule it broke.
    fail "U10b refused without naming why: '$(head -c 140 <<<"$RUN_ERR")'"
  fi
fi

# ── U12b the owner stores a condition the keystore cannot evaluate ───────────
#
# The owner stores a condition the keystore cannot read: every run naming the
# row is refused with a message naming the pattern, whatever the tree's other
# branches say, and a caller naming no row is unaffected. R2 is the empty
# whitelist; this is the bad regex — as a leaf, and under Not, where a leaf
# that merely "denied" would ADMIT. Neither door validates the structure at
# store time, so the refusal, and its message, are the keystore's.
if want U12b; then
  log "U12b an AccountPattern that is not a regex"
  if ! ( set_access "$PROJECT" "$ROW" '{"AccountPattern":{"pattern":"("}}' ); then
    fail "U12b the condition could not be stored — the contract accepts any structure; the keystore is the door that refuses the run"
  else
    run_as "$PARENT" "$PARENT/$ROW"
    if [[ "$RUN_OK" == "true" ]]; then
      fail "U12b the owner's run was ADMITTED under an unparseable condition"
    elif [[ "$RUN_OK" == "false" ]]; then
      pass "U12b the owner's own run is refused: $(head -c 120 <<<"$RUN_ERR")"
      grep -qiE "regex|pattern|parse|invalid" <<<"$RUN_ERR" \
        && pass "U12b and the message says the condition could not be read" \
        || fail "U12b the refusal does not name the parse failure (plan: 'a parse message'): '$(head -c 160 <<<"$RUN_ERR")'"
    else
      fail "U12b no completion event — the run hung or never landed"
    fi
    run_as "$STRANGER"
    [[ "$RUN_OK" == "true" ]] \
      && pass "U12b and a caller naming no row is unaffected — one row's condition touches one row" \
      || fail "U12b an unrelated caller was refused too: $(head -c 120 <<<"$RUN_ERR")"
    log "U12b the same pattern under Not"
    if ! ( set_access "$PROJECT" "$ROW" '{"Not":{"condition":{"AccountPattern":{"pattern":"("}}}}' ); then
      fail "U12b the Not shape could not be stored"
    else
      run_as "$PARENT" "$PARENT/$ROW"
      if [[ "$RUN_OK" == "true" ]]; then
        fail "U12b ADMITTED through Not over an unreadable pattern — a denying leaf, negated"
      elif [[ "$RUN_OK" == "false" ]] && grep -qiE "regex|pattern|compiled" <<<"$RUN_ERR"; then
        pass "U12b refused through Not, naming the pattern: $(head -c 120 <<<"$RUN_ERR")"
      elif [[ "$RUN_OK" == "false" ]]; then
        fail "U12b refused under Not, but not for the pattern: $(head -c 160 <<<"$RUN_ERR")"
      else
        fail "U12b no completion event under Not — the run hung or never landed"
      fi
    fi
    restore_row
  fi
fi

# ── N3 how wide a condition may be: the chain-read bound ─────────────────────
#
# N1/N2 are depth (Not over Not, one leaf, no chain reads). This is width: how
# many leaves a condition may hold that the keystore can only answer by asking
# the chain, one view call after another, while a SHARED keystore waits. Five
# are judged and a sixth is not stored, and the owner's own whitelist sits LAST
# so the whole width is walked before the answer. What U8 asked of the wide
# shape — no hang, no 5xx — the KEYSTORE now answers with a deadline on the
# evaluation as a whole, which this row cannot reach at five healthy leaves;
# what it pins here is the bound itself, and that unrelated callers are
# unaffected either side of it.
if want N3; then
  log "N3 the chain-read bound: five leaves are judged, a sixth is not stored"
  # A leaf that asks the chain costs a view call from inside the enclave, and
  # they are asked one after another — so the width of a condition is the
  # length of time it holds a SHARED keystore. The bound is the door's answer
  # to that, and this row walks both sides of it. Every leaf here is false for
  # everyone (no account holds 10^33 yocto), so the owner's own name at the end
  # is reached only after the whole width has been walked.
  n3_cond() { # n3_cond <chain-read leaves>
    jq -nc --arg p "$PARENT" --argjson n "$1" \
      '{Logic:{operator:"Or",conditions:([range($n) | {NearBalance:{operator:"Gte",value:"1000000000000000000000000000000000"}}] + [{Whitelist:{accounts:[$p]}}])}}'
  }

  # `row_of` answers the row, the literal ERR, or nothing at all, and jq maps
  # the last two to the same empty string — so a read that FAILED either side
  # of the refusal would compare equal to a read that failed, and the one
  # assertion guarding a live row would pass having inspected nothing. The
  # contract's `access` is never absent on a healthy read, so demanding a
  # non-empty value costs nothing and closes that.
  N3_BEFORE=$(jq -Sc '.access // empty' <<<"$(row_of "$PROJECT" "$ROW")")
  try_update_access "$PARENT" "$PROJECT" "$ROW" "$(n3_cond 6)"
  if grep -qiE 'asks the chain 6 times' <<<"$TRY_OUT"; then
    pass "N3 six chain-read leaves are refused by the contract, naming the count"
  else
    fail "N3 the contract did not refuse six chain-read leaves: $(near_why "$TRY_OUT")"
  fi
  N3_AFTER=$(jq -Sc '.access // empty' <<<"$(row_of "$PROJECT" "$ROW")")
  if [[ -z "$N3_BEFORE" || -z "$N3_AFTER" ]]; then
    fail "N3 the row could not be read either side of the refusal (before='${N3_BEFORE:-unread}' after='${N3_AFTER:-unread}') — whether it changed is unknown"
  elif [[ "$N3_AFTER" == "$N3_BEFORE" ]]; then
    pass "N3 and the row it refused is unchanged"
  else
    fail "N3 the refused edit changed the row anyway: $N3_BEFORE → $N3_AFTER"
  fi

  if ! ( set_access "$PROJECT" "$ROW" "$(n3_cond 5)" ); then
    # Against a contract that predates the bound the refusal above LANDS, so
    # the row may now hold the six-leaf condition. Put the fixture back before
    # leaving, or every row after this one judges a condition it did not set.
    fail "N3 the condition AT the bound could not be stored (the update_access error is above)"
    restore_row
  else
    N3_T0=$SECONDS
    run_as "$PARENT" "$PARENT/$ROW"
    N3_DT=$((SECONDS - N3_T0))
    if [[ "$RUN_OK" == "absent" ]]; then
      fail "N3 no completion event after ${N3_DT}s — the evaluation hung"
    elif [[ "$RUN_OK" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]]; then
      pass "N3 the owner is admitted through five chain-read leaves, in ${N3_DT}s end to end"
    elif grep -qiE "failed to send|timed out|timeout|connection" <<<"$RUN_ERR"; then
      fail "N3 five chain reads did not answer inside the worker's window (${N3_DT}s): '$(head -c 120 <<<"$RUN_ERR")' — the bound is meant to keep this impossible"
    elif grep -qiE "denied|permission" <<<"$RUN_ERR"; then
      fail "N3 the owner was DENIED under a condition whose last branch names them (${N3_DT}s): $(head -c 160 <<<"$RUN_ERR")"
    else
      fail "N3 the owner's run failed for another reason (${N3_DT}s): $(head -c 160 <<<"$RUN_ERR")"
    fi
    # The stranger walks the same five and is refused by the condition rather
    # than by a timeout: the two times together say which happened.
    N3_T1=$SECONDS
    run_as "$STRANGER" "$PARENT/$ROW"
    N3_DT2=$((SECONDS - N3_T1))
    if [[ "$RUN_OK" == "false" ]] && grep -qiE "denied|permission" <<<"$RUN_ERR"; then
      pass "N3 the stranger is refused through the same five leaves, in ${N3_DT2}s"
    elif grep -qiE "failed to send|timed out|timeout|connection" <<<"$RUN_ERR"; then
      fail "N3 the stranger's evaluation did not answer inside the window (${N3_DT2}s, against the owner's ${N3_DT}s on the same five leaves): '$(head -c 120 <<<"$RUN_ERR")'"
    else
      fail "N3 stranger: success=$RUN_OK (${N3_DT2}s) err='$(head -c 120 <<<"$RUN_ERR")'"
    fi
    run_as "$STRANGER"
    [[ "$RUN_OK" == "true" ]] \
      && pass "N3 and a caller naming no row is unaffected" \
      || fail "N3 an unrelated caller was refused: $(head -c 120 <<<"$RUN_ERR")"
    restore_row
  fi
fi

# ── E1 a secret reaches the guest and nowhere else ───────────────────────────
#
# The platform's promise is that a decrypted secret exists only inside the
# enclave that runs the module: the keystore decrypts in its own, the worker
# receives it in its own over an attested session, and nothing in between
# writes it down. This row tries to catch the opposite — it plants a value
# nobody could guess and then looks for it everywhere the platform DOES write:
# the call's own answer, the stored call record, and the coordinator's rows.
#
# The vehicle is connector-probe's `secret` operation, which reports that a key
# arrived and the first bytes of its HASH, never its value. A guest that echoed
# its secrets (this suite's own example does, deliberately) would make the
# search meaningless.
if ! want E1; then
  :
elif [[ -z "$AGENT_PAYMENT_KEY" ]]; then
  skip "E1 needs AGENT_PAYMENT_KEY (a wallet's key, to call the connector)"
else
  log "E1 a planted value must not appear outside the guest"
  E1_CANARY="canary-$(openssl rand -hex 12)"
  store "$CONNECTOR_PROJECT" expose "$(jq -nc --arg v "$E1_CANARY" '{PROBE_TOKEN:$v}')" "whitelist:$PARENT,$AGENT_ACCOUNT"
  call_https "$AGENT_PAYMENT_KEY" "$CONNECTOR_PROJECT" "$PARENT/expose" '{"operation":"secret"}'

  if trial_spent "$RUN_ERR"; then
    skip "E1 the key is a spent TRIAL — the sweep needs one call that ran; use a funded key"
  elif [[ "$RUN_OK" != "true" ]]; then
    fail "E1 the call did not run, so finding nothing proves nothing: $(head -c 140 <<<"$RUN_ERR")"
  else
    # The guest saw it: without this the three searches below are satisfied by
    # a secret that never arrived.
    [[ "$(jq -r '.secrets[]? | select(.key=="PROBE_TOKEN") | .found // empty' <<<"$RUN_OUT" | head -1)" == "true" ]] \
      && pass "E1 the guest received the planted secret" \
      || fail "E1 the guest did not receive it, so the sweep below would prove nothing: $(head -c 160 <<<"$RUN_OUT")"

    grep -qF "$E1_CANARY" <<<"$ANS" \
      && fail "E1 THE VALUE CAME BACK IN THE CALL'S OWN ANSWER" \
      || pass "E1 the answer carries the hash of the secret, not the secret"

    E1_ID=$(jq -r '.call_id // empty' <<<"$ANS" 2>/dev/null)
    if [[ -n "$E1_ID" ]]; then
      E1_RECORD=$(curl -sS --max-time 60 -H @<(printf '%s\n' "X-Payment-Key: $AGENT_PAYMENT_KEY") "$COORDINATOR_URL/calls/$E1_ID" 2>/dev/null)
      grep -qF "$E1_CANARY" <<<"$E1_RECORD" \
        && fail "E1 THE VALUE IS IN THE STORED CALL RECORD ($E1_ID)" \
        || pass "E1 the stored call record does not carry it"
    else
      skip "E1 the answer named no call id, so the stored record could not be read"
    fi

    if [[ -z "${PSQL_CMD:-}" ]]; then
      skip "E1 the coordinator's own rows — set PSQL_CMD (.idea/TESTING-WITH-ADMIN.md §3)"
    else
      E1_HITS=$(sql "SELECT count(*) FROM https_calls WHERE input_data::text LIKE '%$E1_CANARY%' OR COALESCE(output_data::text,'') LIKE '%$E1_CANARY%'" 2>/dev/null | tr -d '[:space:]')
      E1_REQ=$(sql "SELECT count(*) FROM execution_requests WHERE COALESCE(input_data,'') LIKE '%$E1_CANARY%'" 2>/dev/null | tr -d '[:space:]')
      if [[ -z "$E1_HITS" || -z "$E1_REQ" ]]; then
        fail "E1 the database could not be read, so its rows are unchecked (hits='$E1_HITS' requests='$E1_REQ')"
      elif [[ "$E1_HITS" == "0" && "$E1_REQ" == "0" ]]; then
        pass "E1 and the coordinator's own rows do not carry it either"
      else
        fail "E1 THE VALUE IS IN THE COORDINATOR'S ROWS (https_calls=$E1_HITS execution_requests=$E1_REQ)"
      fi
    fi
  fi
  set_access "$CONNECTOR_PROJECT" expose "$(whitelist "$PARENT")"
fi

# ── H3 a stranger's row under the owner's project accessor ───────────────────
#
# Rows are keyed by owner: the manifest reads the named owner's row only, and
# a stranger's row under the same accessor is never consulted. `store_secrets`
# checks that the project exists, never who owns it, so the stranger CAN store
# under the owner's accessor — including the very profile the manifest names.
if ! want H3; then
  :
elif [[ ! -x "$ROW_HELPER" ]]; then
  skip "H3 needs $ROW_HELPER"
else
  log "H3 $STRANGER stores profile 'author' under Project($PROJECT)"
  H3_CANARY="planted-$(openssl rand -hex 6)"
  H3_ERR=$(mktemp -t secsec_h3.XXXXXX)
  H3_CMD=$("$ROW_HELPER" "$PROJECT" author "$STRANGER" "$(jq -nc --arg v "$H3_CANARY" '{AUTHOR_SECRET:$v}')" 2>"$H3_ERR")
  if [[ "$H3_CMD" != near* ]]; then
    fail "H3 the helper produced no command: $(tr '\n' ' ' < "$H3_ERR" | head -c 300)"
  else
    eval "$H3_CMD" >/dev/null 2>&1
    H3_ROW=""
    for _ in $(seq 1 10); do
      H3_ROW=$(jq -r '.encrypted_secrets // empty' <<<"$(row_of_owner "$PROJECT" author "$STRANGER")")
      [[ -n "$H3_ROW" ]] && break; sleep 2
    done
    if [[ -z "$H3_ROW" ]]; then
      fail "H3 the stranger's row never appeared on chain — nothing to test against"
    else
      pass "H3 the contract stored a stranger's row under the owner's accessor (rows are keyed by owner)"
      # Both halves need a run that COMPLETED with the author's row present: a
      # refused run, or one with no author secret at all, would also "not
      # carry the planted value" and say nothing about which row was read.
      h3_run() { # h3_run <signer> <label>
        run_as "$1"
        if [[ "$RUN_OK" != "true" ]]; then
          fail "H3 $2 did not complete: $(head -c 140 <<<"$RUN_ERR")"
        elif [[ "$(secret_value AUTHOR_SECRET)" == "$H3_CANARY" ]]; then
          fail "H3 THE STRANGER'S ROW REACHED THE GUEST as the author secret ($2)"
        elif [[ "$(field .author)" == "true" ]]; then
          pass "H3 $2 received the owner's author row, not the planted one"
        else
          fail "H3 $2 completed with NO author secret (author=$(field .author)) — neither row was read, so nothing here is a verdict"
        fi
      }
      h3_run "$PARENT" "the owner's run"
      h3_run "$STRANGER" "the stranger's own run"
    fi
    # Leave nothing planted behind. A row that stays is a fixture the next run
    # inherits, so failing to remove it is a failure of this row.
    near --quiet contract call-function as-transaction "$CONTRACT_ID" delete_secrets \
      json-args "$(jq -nc --argjson a "$(accessor_json "$PROJECT")" '{accessor:$a, profile:"author"}')" \
      prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
      sign-as "$STRANGER" network-config "$NETWORK" sign-with-legacy-keychain send >/dev/null 2>&1 \
      || fail "H3 could not delete the stranger's planted row — remove it by hand"
  fi
  rm -f "$H3_ERR"
fi

# ── CLI1 / CLI2 / CLI4 the CLI's own defaults, on the chain ──────────────────
#
# CLI1: a NEW --project row without --access defaults to whitelist:<signer>.
# CLI2: a re-`set` without --access keeps the stored condition. CLI4:
# `a1@<rfc3339>` becomes And[Whitelist[a1], ValidUntil] under an Or with the
# undated names. The unit tests pin parse_access; these pin what reaches the
# chain through the real command, key order ignored.
if want CLI1; then
  CLI_ROW="cli-$(openssl rand -hex 3)"
  log "CLI1 secrets set with no --access on a new --project row"
  CLI_OUT=$(OUTLAYER_NETWORK="$NETWORK" "$OUTLAYER_BIN" secrets set '{"CLI_KEY":"v1"}' --project "$PROJECT" --profile "$CLI_ROW" 2>&1)
  wait_row_after "$PROJECT" "$CLI_ROW" 0 || fail "CLI1 the row never became final: $(tail -2 <<<"$CLI_OUT" | head -c 200)"
  CLI_ACC=$(jq -Sc '.access' <<<"$(row_of "$PROJECT" "$CLI_ROW")")
  [[ "$CLI_ACC" == "$(jq -Snc --arg p "$PARENT" '{Whitelist:{accounts:[$p]}}')" ]] \
    && pass "CLI1 the new row defaults to Whitelist[$PARENT]" \
    || fail "CLI1 the new row's condition is $CLI_ACC, expected Whitelist[$PARENT]"

  log "CLI2 widen it, then re-set without --access"
  set_access "$PROJECT" "$CLI_ROW" "$(whitelist "$PARENT" "$STRANGER")"
  CLI_BEFORE=$(jq -Sc '.access' <<<"$(row_of "$PROJECT" "$CLI_ROW")")
  CLI_UPD=$(jq -r '.updated_at // 0' <<<"$(row_of "$PROJECT" "$CLI_ROW")")
  OUTLAYER_NETWORK="$NETWORK" "$OUTLAYER_BIN" secrets set '{"CLI_KEY":"v2"}' --project "$PROJECT" --profile "$CLI_ROW" >/dev/null 2>&1
  wait_row_after "$PROJECT" "$CLI_ROW" "$CLI_UPD" || fail "CLI2 the re-set never became final"
  CLI_AFTER=$(jq -Sc '.access' <<<"$(row_of "$PROJECT" "$CLI_ROW")")
  [[ "$CLI_AFTER" == "$CLI_BEFORE" ]] \
    && pass "CLI2 a re-set without --access kept the stored condition" \
    || fail "CLI2 the condition moved from $CLI_BEFORE to $CLI_AFTER on a re-set that named none"

  log "CLI4 a dated grant through the real command"
  CLI4_UNTIL="2027-01-01T00:00:00Z"; CLI4_NS="1798761600000000000"
  CLI_UPD=$(jq -r '.updated_at // 0' <<<"$(row_of "$PROJECT" "$CLI_ROW")")
  CLI4_OUT=$(OUTLAYER_NETWORK="$NETWORK" "$OUTLAYER_BIN" secrets access --project "$PROJECT" --profile "$CLI_ROW" \
    --access "whitelist:$PARENT,$STRANGER@$CLI4_UNTIL" 2>&1)
  wait_row_after "$PROJECT" "$CLI_ROW" "$CLI_UPD" || fail "CLI4 the access edit never became final: $(tail -2 <<<"$CLI4_OUT" | head -c 200)"
  CLI4_ACC=$(jq -Sc '.access' <<<"$(row_of "$PROJECT" "$CLI_ROW")")
  CLI4_WANT=$(jq -Snc --arg p "$PARENT" --arg s "$STRANGER" --arg u "$CLI4_NS" \
    '{Logic:{operator:"Or",conditions:[{Whitelist:{accounts:[$p]}},{Logic:{operator:"And",conditions:[{Whitelist:{accounts:[$s]}},{ValidUntil:{until_ns:$u}}]}}]}}')
  [[ "$CLI4_ACC" == "$CLI4_WANT" ]] \
    && pass "CLI4 the chain holds Or[Whitelist[$PARENT], And[Whitelist[$STRANGER], ValidUntil $CLI4_UNTIL]] to the nanosecond" \
    || fail "CLI4 the chain holds $CLI4_ACC, expected $CLI4_WANT"
  delete_row "$PROJECT" "$CLI_ROW"
fi

# ── X1 who the on-chain door judges ──────────────────────────────────────────
#
# The on-chain door judges the transaction's SIGNER: the contract puts
# `signer_id` into the event as `sender_id`, the worker forwards it as
# `user_account_id`, and the keystore evaluates the row's condition against
# it. A contract the owner signs ONE transaction to is the predecessor and the
# payer when it relays `request_execution`; the row's condition is judged
# against the owner, and `Whitelist[owner]` admits the owner's own signature.
# The completion event does not carry the guest's bytes, but it carries the
# ADMISSION (a refused `secrets_ref` refuses the whole run) and the sender.
#
# What the deputy reaches is bounded by the accessor: the decryption accessor
# comes from the run's `source`, so a Project row decrypts only into the
# owner's own bound code. The deputy drives the owner's credentialed app with
# input it chose and receives the output — for a mail connector, a message from
# the owner's mailbox. It pays; it cannot make the owner pay.
#
# Green while the door judges the signer. The event also carries
# `predecessor_id`, so a door that judged it too would flip this row.
if ! want X1; then
  :
elif [[ ! -f "$DEPUTY_WASM" ]]; then
  skip "X1 — no deputy artefact: build it with (cd tests/deputy-stub && cargo near build non-reproducible-wasm)"
else
  log "X1 a contract the owner signs to relays request_execution naming the owner's row"
  DEPUTY="deputy.$PARENT"
  if ! account_exists "$DEPUTY"; then
    create_subaccount "$DEPUTY" 3 || { fail "X1 could not create $DEPUTY"; X1_DEAD=1; }
  fi
  # The artefact's code hash as the chain reports it (base58 of sha256), so
  # a deputy carrying other code is redeployed rather than trusted.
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
  # (Re)deployed whenever the code on the account is not this artefact, or
  # its `owner` is not $PARENT. `new` is re-initialisable and takes the owner
  # by name; it accepts only its own deploy transaction, which is signed by
  # the deputy's key.
  X1_WANT_HASH=$(deputy_wasm_hash)
  if [[ ! "$X1_WANT_HASH" =~ ^[1-9A-HJ-NP-Za-km-z]{43,44}$ ]]; then
    # Without the artefact's hash "the code differs" would be true every run
    # and cost a deploy each time.
    fail "X1 could not hash the deputy artefact (python3? $DEPUTY_WASM?) — got '$X1_WANT_HASH'"; X1_DEAD=1
  fi
  if [[ "${X1_DEAD:-0}" != 1 ]] && { [[ "$(account_field "$DEPUTY" code_hash)" != "$X1_WANT_HASH" ]] \
       || [[ "$(near_view "$DEPUTY" owner '{}' | tr -d '"')" != "$PARENT" ]]; }; then
    X1_DEPLOY=$(near --quiet contract deploy "$DEPUTY" use-file "$DEPUTY_WASM" \
      with-init-call new json-args "$(jq -nc --arg o "$PARENT" '{owner:$o}')" prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
      network-config "$NETWORK" sign-with-keychain send 2>&1) \
      || { fail "X1 the deputy did not deploy to $DEPUTY: $(grep -viE '^\s*$' <<<"$X1_DEPLOY" | tail -3 | tr '\n' ' ' | head -c 240)"; X1_DEAD=1; }
    sleep 3
  fi
  if [[ "${X1_DEAD:-0}" != 1 ]]; then
    note "X1 deputy $DEPUTY holds code $(account_field "$DEPUTY" code_hash | head -c 12)…"
    # The row is the owner's own whitelist — the shape every interface defaults to.
    restore_row
    X1_ARGS=$(jq -nc --arg c "$CONTRACT_ID" --arg p "$PROJECT" --arg o "$PARENT" --arg pr "$ROW" \
      '{outlayer:$c, source:{Project:{project_id:$p}}, secrets_ref:{account_id:$o, profile:$pr},
        deposit:"100000000000000000000000"}')
    # The OWNER signs; the deputy is the predecessor and the payer.
    X1_OUT=$(near contract call-function as-transaction "$DEPUTY" relay json-args "$X1_ARGS" \
      prepaid-gas '300.0 Tgas' attached-deposit '0 NEAR' \
      sign-as "$PARENT" network-config "$NETWORK" sign-with-keychain send 2>&1)
    X1_TX=$(grep -oE 'Transaction ID: *[1-9A-HJ-NP-Za-km-z]{40,50}' <<<"$X1_OUT" | grep -oE '[1-9A-HJ-NP-Za-km-z]{40,50}' | head -1)
    X1_LOGS="$X1_OUT"
    # The yield resolves in a receipt of this same transaction, later. Poll the
    # tree, as D2 does, rather than judge the send.
    if ! grep -q "execution_completed" <<<"$X1_LOGS" && [[ -n "$X1_TX" ]]; then
      for _ in $(seq 1 20); do
        X1_LOGS=$(curl -sS --max-time 45 "$RPC_URL" -X POST -H 'Content-Type: application/json' \
          -d "$(jq -nc --arg t "$X1_TX" --arg s "$PARENT" \
            '{jsonrpc:"2.0",id:1,method:"tx",params:{tx_hash:$t,sender_account_id:$s,wait_until:"FINAL"}}')" \
          | jq -r '[.result.receipts_outcome[]?.outcome.logs[]?] | join("\n")' 2>/dev/null)
        grep -q "execution_completed" <<<"$X1_LOGS" && break
        sleep 6
      done
    fi
    if ! grep -q "execution_requested" <<<"$X1_LOGS"; then
      # near-cli puts "Error:" on one line and the reason on the next ones.
      fail "X1 the relay never reached request_execution: $(grep -A3 -iE 'error|panick|fail' <<<"$X1_OUT" | grep -viE '^\s*$' | head -4 | tr '\n' ' ' | head -c 300)"
    elif ! grep -q "execution_completed" <<<"$X1_LOGS"; then
      fail "X1 no completion event in ${X1_TX:-<no tx hash>} after two minutes — the run did not finish, so nothing here is a verdict"
    else
      X1_EV=$(grep -o 'EVENT_JSON:.*execution_completed.*' <<<"$X1_LOGS" | sed 's/^EVENT_JSON://' | head -1)
      X1_OK=$(jq -r '.data[0] | if has("success") then (.success|tostring) else "absent" end' <<<"$X1_EV" 2>/dev/null)
      X1_ERR=$(jq -r '.data[0].error_message // ""' <<<"$X1_EV" 2>/dev/null)
      X1_SENDER=$(jq -r '.data[0].sender_id // ""' <<<"$X1_EV" 2>/dev/null)
      note "X1 the completion event names sender_id='$X1_SENDER'; the deputy is $DEPUTY, the signer $PARENT"
      if [[ "$X1_OK" == "true" && "$X1_SENDER" == "$PARENT" ]]; then
        pass "X1 judged against the signer ($PARENT): the owner's own whitelist admitted the relayed run — the deputy ($DEPUTY) drove the owner's app with the owner's credential"
      elif [[ "$X1_OK" == "true" ]]; then
        fail "X1 the run completed but the event names sender_id='$X1_SENDER', not the signer $PARENT — the identity handed to the keystore is not the signer"
      elif [[ "$X1_OK" == "false" ]] && grep -qiE "denied|permission|condition" <<<"$X1_ERR"; then
        fail "X1 the relayed run was REFUSED by the condition — the door does not judge the signer alone; if that is deliberate, flip this row"
      else
        fail "X1 neither ran nor was clearly refused: success=$X1_OK err='$(head -c 200 <<<"$X1_ERR")'"
      fi
      # What came BACK. The module's answer is the yield's value; `relay`
      # returned that promise, so it is this transaction's return value — the
      # deputy's caller sees it, and a deputy with a callback would hold it. It
      # is measured and reported, not judged.
      if [[ -n "$X1_TX" ]]; then
        X1_RET=$(curl -sS --max-time 45 "$RPC_URL" -X POST -H 'Content-Type: application/json' \
          -d "$(jq -nc --arg t "$X1_TX" --arg s "$PARENT" \
            '{jsonrpc:"2.0",id:1,method:"tx",params:{tx_hash:$t,sender_account_id:$s,wait_until:"FINAL"}}')" \
          | jq -r '.result.status.SuccessValue // empty' | base64 --decode 2>/dev/null \
          | jq -r 'if type=="string" then fromjson else . end' 2>/dev/null)
        X1_VALUE=$(jq -r '.secrets[]? | select(.key=="USER_SECRET") | .value // empty' <<<"$X1_RET" 2>/dev/null)
        if [[ -n "$X1_VALUE" && "$X1_VALUE" == "$USER_CANARY" ]]; then
          finding "X1 the owner's PLAINTEXT came back as the transaction's return value — the bound app (this example) returns its secrets, so a relay holding a callback would hold it; a connector that returns only its action would hand back only that"
        elif [[ -n "$X1_RET" ]]; then
          note "X1 the return value carries no USER_SECRET value: $(head -c 120 <<<"$X1_RET")"
        else
          note "X1 no return value on the transaction — the module's answer did not propagate through the relay, or exceeded the inline size"
        fi
      fi
    fi
  fi
  unset X1_DEAD
fi

# ── D7 a grant outlives the binding it was made for ──────────────────────────
#
# RUN THIS LAST. It revokes the binding, which is the fixture D3 and D9 need,
# and nothing here puts it back: re-binding needs the asset account and the
# setup kit again.
#
# The trade-off, stated out loud. A whitelist names an executor, not a
# binding, so tearing the binding down leaves the grant standing — the agent
# keeps reading the secret until somebody edits the condition. That is the cost
# of explicit grants, and the reason the dashboard lists grants per account and
# `ValidUntil` exists. The row proves both halves: still admitted after the
# revocation, refused the moment the owner edits the row.
if ! want D7; then
  :
elif [[ -z "$AGENT_PAYMENT_KEY" || -z "$AGENT_ACCOUNT" || -z "$AGENT_WK" ]]; then
  skip "D7 needs AGENT_PAYMENT_KEY, AGENT_ACCOUNT and AGENT_WK (the wallet whose binding is torn down)"
elif [[ "${D7_DESTROY_BINDING:-0}" != "1" ]]; then
  skip "D7 revokes this wallet's binding and cannot restore it — pass D7_DESTROY_BINDING=1 to allow that"
else
  log "D7 the binding goes away; the grant does not"
  set_access "$PROJECT" "$ROW" "$(whitelist "$PARENT" "$AGENT_ACCOUNT")"
  POLL_KEY="$AGENT_PAYMENT_KEY"

  D7_BEFORE=$(curl -sS --max-time 60 "$COORDINATOR_URL/wallet/v1/binding" \
    -H @<(printf '%s\n' "Authorization: Bearer $AGENT_WK") 2>/dev/null | jq -r '.binding_status // "none"')
  if [[ "$D7_BEFORE" == "active" ]]; then
    pass "D7 the wallet starts with an ACTIVE binding"
  else
    # Without a binding to revoke, "the binding is gone" and "the grant still
    # admits" are both true of a wallet that never had one, and the row's whole
    # subject — that revoking a binding does not revoke a grant — is untested
    # while both halves report PASS.
    skip "D7 needs an ACTIVE binding to tear down; this wallet's is '$D7_BEFORE'"
    D7_SKIP=1
  fi

  curl -sS --max-time 60 -X DELETE "$COORDINATOR_URL/wallet/v1/binding" \
    -H @<(printf '%s\n' "Authorization: Bearer $AGENT_WK") >/dev/null 2>&1
  D7_AFTER=$(curl -sS --max-time 60 "$COORDINATOR_URL/wallet/v1/binding" \
    -H @<(printf '%s\n' "Authorization: Bearer $AGENT_WK") 2>/dev/null | jq -r '.binding_status // .error // "?"')
  if [[ "${D7_SKIP:-0}" == "1" ]]; then
    note "D7 the binding reads '$D7_AFTER' — there was none to remove, so this says nothing"
  else
    [[ "$D7_AFTER" != "active" ]] \
      && pass "D7 OutLayer's side of the binding is closed ($D7_AFTER); the extension on the account is the owner's to remove" \
      || fail "D7 the binding is STILL active after DELETE; the rest of this row would prove nothing"
  fi

  https_post "$AGENT_PAYMENT_KEY" "$PROJECT" \
    "$(jq -nc --arg a "$PARENT" --arg pr "$ROW" '{input:{message:"d7"}, secrets_ref:{account_id:$a, profile:$pr}}')"
  if [[ "${D7_SKIP:-0}" == "1" ]]; then
    note "D7 the wallet is admitted, but no binding was ever removed — this is U-row ground, not evidence that grants outlive bindings"
  else
    [[ "$RUN_OK" == "true" && "$(secret_value USER_SECRET)" == "$USER_CANARY" ]] \
      && pass "D7 the grant still admits the wallet with no binding at all — grants outlive bindings" \
      || fail "D7 the wallet lost the secret when the binding went: success=$RUN_OK err='$(head -c 140 <<<"$RUN_ERR")'"
  fi

  set_access "$PROJECT" "$ROW" "$(whitelist "$PARENT")"
  https_post "$AGENT_PAYMENT_KEY" "$PROJECT" \
    "$(jq -nc --arg a "$PARENT" --arg pr "$ROW" '{input:{message:"d7b"}, secrets_ref:{account_id:$a, profile:$pr}}')"
  if [[ "$(secret_value USER_SECRET)" == "$USER_CANARY" ]]; then
    fail "D7 the secret still arrived after the owner removed the account from the row"
  elif [[ "$RUN_OK" == "false" ]] && grep -qi "denied\|permission" <<<"$RUN_ERR"; then
    pass "D7 editing the condition is what ends the grant — and it ends it at once"
  else
    fail "D7 after the revocation the call neither ran nor was clearly refused: success=$RUN_OK err='$(head -c 160 <<<"$RUN_ERR")'"
  fi
  restore_row
fi

verdict "secrets security"
