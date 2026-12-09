#!/usr/bin/env bash
#
# Every kind of access condition, judged for an HTTPS call: the caller is the
# payment key's owner, and the keystore holds the run to the job ticket the
# coordinator issued for that call.
#
# The condition suites (secret_access_conditions_e2e.sh, secrets_security_e2e.sh,
# 03_project_model.sh) judge most leaves on chain, where the caller is the
# transaction's signer. Over HTTPS the subject comes from somewhere else — the
# key's owner, written by the coordinator into the call's row, and the calling
# account is that same owner because nothing relays an HTTPS call — so each
# leaf is driven here again, through that door, against one row of $PARENT's.
#
# Callers: three accounts with funded payment keys (A, B, C) and the owner's
# own key. Every ADMIT checks that the canary VALUE reached the guest and that
# the guest saw the key's owner as its caller; every REFUSE that the call did
# not complete, that no canary came back, and that the reason is the
# condition's, never a ticket or a deployment error:
#   C0  Whitelist[A]: A admitted, the guest's payer is A; B refused; the owner
#       refused by a row that does not name them
#   C1  AllowAll: B admitted
#   C2  AccountPattern, anchored: the exact name admits A and refuses B; a
#       pattern that is only A's tail (`alice\.testnet`) or only its head
#       (`outlayer-alice`) refuses A; an alternation admits B, refuses C
#   C3  Logic: Or[Whitelist[A], Whitelist[B]] admits B, refuses C;
#       And[Whitelist[A,B], Not{Whitelist[B]}] admits A, refuses B
#   C4  ValidUntil: A's grant that ended refuses A; one that has not admits A
#   C5  NearBalance (a chain read of the caller's account): at least 1 yocto
#       admits A; at least a billion NEAR refuses A
#   C6  FtBalance on the stablecoin: at least 0 admits A; at least 10^30
#       refuses A
#   C7  NftOwned: a contract that does not exist cannot be evaluated and
#       refuses; one where A owns no token 1 refuses by the condition — with
#       two different reasons
#   C8  DaoMember: A, not in the DAO's council, refused by the condition
#   C9  WasmHash: And[Whitelist[A], WasmHash{the active build}] admits A;
#       another build refuses A
#   C10 Predecessor: the calling account over HTTPS is the payer —
#       Predecessor{Whitelist[A]} admits A, refuses B stating B
#   C11 nested 60 deep: Whitelist[A] under 60 NOTs admits A, refuses B
#   C12 the author's row of the project's manifest reaches B's call
# and the rows that choose WHICH row a call reads, which the ticket of an HTTPS
# call is held to (its project, its user):
#   C13 a row stored for ANOTHER project, named from A's call: not found, and
#       the call still runs without it (on chain: secrets_security U4)
#   C14 A names the author's row itself: refused as a collision with the
#       manifest's own reading of it (U5)
#   C15 B plants a row of its own under the project's accessor and the author
#       profile: B's call and the owner's call get the owner's author row,
#       never the planted one (H3)
#   C16 the author's row narrowed to the owner: B's call is refused before
#       anything runs, the owner's runs; reopened, B's runs again (A3)
#
# Not here, because HTTPS has no such thing: a relay contract between the
# caller and the door (secret_predecessor_e2e.sh, secret_relay_hash_e2e.sh), a
# WasmHash-keyed row (a bare WasmUrl run exists only on chain), the on-chain
# door's own refusals (secrets_security_e2e.sh U10b), and the contract's
# handling of update_access (R, CLI rows).
#
# Needs: PARENT (owns the row; the CLI signs as PARENT), the project
# $PARENT/test-secrets, and payment keys: CALLER_A_KEY, CALLER_B_KEY,
# CALLER_C_KEY for CALLER_A, CALLER_B, CALLER_C (default outlayer-alice,
# outlayer-bob, outlayer-carol on testnet), OWNER_PAYMENT_KEY for PARENT.
# DAO_CONTRACT / DAO_ROLE: a DAO whose role does NOT name CALLER_A (default
# the A4 fixture, olseca4.sputnikv2.testnet council). OTHER_PROJECT: another
# project of PARENT's (default $PARENT/tasks-probe). CALLER_B signs C15's
# planted row with its key in the legacy keychain.
#
# Money: about 40 HTTPS calls at the project's price, and three storage rows
# (removed at the end).
#
# Run:
#   PARENT=you.testnet CALLER_A_KEY=… CALLER_B_KEY=… CALLER_C_KEY=… OWNER_PAYMENT_KEY=… \
#     ./tests/secret_conditions_https_e2e.sh --apply
#   ONLY=C2,C10 … --apply                                                   # a subset

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/hos_common.sh"

PARENT="${PARENT:-}"
PROJECT="${SECRETS_PROJECT:-${PARENT:-}/test-secrets}"
PROFILE="${PROFILE:-httpsgate}"
CALLER_A="${CALLER_A:-outlayer-alice.testnet}"
CALLER_B="${CALLER_B:-outlayer-bob.testnet}"
CALLER_C="${CALLER_C:-outlayer-carol.testnet}"
DAO_CONTRACT="${DAO_CONTRACT:-olseca4.sputnikv2.testnet}"
DAO_ROLE="${DAO_ROLE:-council}"
FT_CONTRACT="${FT_CONTRACT:-usdc.fakes.testnet}"
OTHER_PROJECT="${OTHER_PROJECT:-${PARENT:-}/tasks-probe}"
ROW_HELPER="${ROW_HELPER:-$SCRIPT_DIR/lib/store_row_for_owner.py}"
PRESENT_NFT="${PRESENT_NFT:-nft.examples.testnet}"
ABSENT_NFT="no-such-nft-$(openssl rand -hex 4).testnet"
CANARY="https-canary-$(openssl rand -hex 6)"
OTHER_BUILD="$(openssl rand -hex 32)"

[[ "${1:-}" == "--apply" ]] || { sed -n '3,58p' "$0" >&2; echo "  Pass --apply to run." >&2; exit 0; }
[[ -n "$PARENT" ]] || { echo "✗ set PARENT" >&2; exit 1; }
: "${CALLER_A_KEY:?a payment key of CALLER_A}" "${CALLER_B_KEY:?a payment key of CALLER_B}" \
  "${CALLER_C_KEY:?a payment key of CALLER_C}" "${OWNER_PAYMENT_KEY:?a payment key of PARENT}"
hos_require
source "$SCRIPT_DIR/lib/secrets_common.sh"

want() { [[ -z "${ONLY:-}" ]] || [[ ",$ONLY," == *",$1,"* ]]; }

and_of()  { jq -nc --argjson a "$1" --argjson b "$2" '{Logic:{operator:"And",conditions:[$a,$b]}}'; }
or_of()   { jq -nc --argjson a "$1" --argjson b "$2" '{Logic:{operator:"Or",conditions:[$a,$b]}}'; }
not_of()  { jq -nc --argjson c "$1" '{Not:{condition:$c}}'; }
via()     { jq -nc --argjson c "$1" '{Predecessor:{condition:$c}}'; }
pattern() { jq -nc --arg p "$1" '{AccountPattern:{pattern:$p}}'; }
escaped() { sed 's/\./\\./g' <<<"$1"; }

# ── fixture ──────────────────────────────────────────────────────────────────
log "Fixture: the project, its author row, the row under test"
PROJECT_VIEW=$(near_view "$CONTRACT_ID" get_project "$(jq -nc --arg p "$PROJECT" '{project_id:$p}')")
if [[ -z "$PROJECT_VIEW" || "$PROJECT_VIEW" == "null" || "$PROJECT_VIEW" == "ERR" ]]; then
  skip "$PROJECT is not deployed — deploy wasi-examples/test-secrets-example as \`test-secrets\` first"
  verdict "secret conditions over HTTPS"; exit $?
fi
ACTIVE_BUILD=$(jq -r '.active_version // ""' <<<"$PROJECT_VIEW")
[[ "$ACTIVE_BUILD" =~ ^[0-9a-f]{64}$ ]] || { echo "✗ $PROJECT names no active build: '$ACTIVE_BUILD'" >&2; exit 1; }
note "project: $PROJECT, active build ${ACTIVE_BUILD:0:12}…"
# The active build's manifest names the author's row: without it every run of
# the project is refused before the row under test is read.
if [[ -z "$(jq -r '.encrypted_secrets // empty' <<<"$(row_of "$PROJECT" author)")" ]]; then
  store "$PROJECT" author "$(jq -nc --arg v "author-$(openssl rand -hex 6)" '{AUTHOR_SECRET:$v}')" allow-all
else
  note "the author profile is stored; left as it is"
fi
store "$PROJECT" "$PROFILE" "$(jq -nc --arg v "$CANARY" '{USER_SECRET:$v}')" "whitelist:$PARENT"

# ── one call, by whose key ───────────────────────────────────────────────────
key_of() {
  case "$1" in
    "$CALLER_A") printf '%s' "$CALLER_A_KEY" ;;
    "$CALLER_B") printf '%s' "$CALLER_B_KEY" ;;
    "$CALLER_C") printf '%s' "$CALLER_C_KEY" ;;
    "$PARENT")   printf '%s' "$OWNER_PAYMENT_KEY" ;;
  esac
}
call_as() { # call_as <caller> [owner/profile | -] — the row under test unless another is named; `-` names none
  local ref=${2:-$PARENT/$PROFILE}
  [[ "$ref" == "-" ]] && ref=""
  call_https "$(key_of "$1")" "$PROJECT" "$ref" '{"message":"https-condition"}'
  # A key's daily limit or empty balance is the fixture running dry, not a
  # verdict on any row: every row after it would read as a refusal. Stop, and
  # say whose key.
  if [[ "$HTTP_CODE" == 429 || "$HTTP_CODE" == 402 ]]; then
    skip "$1's key cannot pay or is over its limit (HTTP $HTTP_CODE: $(head -c 120 <<<"$RUN_ERR")) — the rows from here on were not judged; give CALLER_* a key with calls left"
    ( delete_row "$PROJECT" "$PROFILE" )
    verdict "secret conditions over HTTPS"; exit $?
  fi
}

secret_arrived() { [[ "$(secret_value USER_SECRET)" == "$CANARY" ]]; }

# expect_admitted <row> <caller [what]> — the call completed, the canary
# reached the guest, and the guest ran as the key's owner (the first word).
expect_admitted() {
  if [[ "$RUN_OK" == "true" ]] && secret_arrived; then
    if [[ "$(field .payer)" == "${2%% *}" ]]; then
      pass "$1 $2: admitted, the canary reached the guest, and it ran as $2"
    else
      fail "$1 $2: admitted, but the guest ran as '$(field .payer)'"
    fi
  elif [[ "$RUN_OK" == "absent" ]]; then
    fail "$1 $2: nothing answered (HTTP $HTTP_CODE) — a call that never finished is not an admission"
  elif [[ "$RUN_OK" == "true" ]]; then
    fail "$1 $2: the call completed but the canary did not reach the guest: $(head -c 200 <<<"$RUN_OUT")"
  else
    fail "$1 $2: REFUSED where it should have been admitted (HTTP $HTTP_CODE): $(head -c 300 <<<"$RUN_ERR")"
  fi
}

# expect_refused <row> <caller> [must-say-regex] — a verdict about the
# condition, never an error the keystore could not judge past or a ticket.
expect_refused() {
  local must=${3:-}
  if secret_arrived; then
    fail "$1 $2: the canary came back — the condition did NOT hold"
  elif [[ "$RUN_OK" == "absent" ]]; then
    fail "$1 $2: nothing answered (HTTP $HTTP_CODE) — a timeout is not a refusal"
  elif [[ "$RUN_OK" == "true" ]]; then
    fail "$1 $2: the call completed without the secret instead of being refused: $(head -c 200 <<<"$RUN_OUT")"
  elif [[ "$HTTP_CODE" == 5* ]]; then
    fail "$1 $2: HTTP $HTTP_CODE — a refusal is never a server error: $(head -c 300 <<<"$RUN_ERR")"
  elif grep -qiE "validation failed|reports none|parse access condition|unknown variant|ticket" <<<"$RUN_ERR"; then
    fail "$1 $2: refused for the DEPLOYMENT, not the condition: $(head -c 300 <<<"$RUN_ERR")"
  elif ! grep -qiE "denied" <<<"$RUN_ERR"; then
    fail "$1 $2: failed, but not as an access refusal (HTTP $HTTP_CODE): $(head -c 300 <<<"$RUN_ERR")"
  elif [[ -n "$must" ]] && ! grep -qE "$must" <<<"$RUN_ERR"; then
    fail "$1 $2: refused, but the reason does not say '$must': $(head -c 300 <<<"$RUN_ERR")"
  else
    pass "$1 $2: refused — $(grep -oE 'Access denied by access condition.*' <<<"$RUN_ERR" | head -c 160)"
  fi
}

# ── C0 a whitelist ───────────────────────────────────────────────────────────
log "C0 Whitelist[$CALLER_A] — the key's owner is the caller"
set_access "$PROJECT" "$PROFILE" "$(whitelist "$CALLER_A")"
call_as "$CALLER_A"
if ! { [[ "$RUN_OK" == "true" ]] && secret_arrived; }; then
  fail "C0 $CALLER_A: the control call did not read the row (HTTP $HTTP_CODE, '$(head -c 300 <<<"$RUN_ERR")') — nothing below would mean anything"
  delete_row "$PROJECT" "$PROFILE"
  verdict "secret conditions over HTTPS"; exit $?
fi
expect_admitted C0 "$CALLER_A"
# A condition with no `Predecessor` is refused in one sentence: the signer and
# the calling account are stated only where a leaf judges the calling account.
call_as "$CALLER_B"
expect_refused C0 "$CALLER_B"
call_as "$PARENT"
expect_refused C0 "$PARENT (the owner, not in the list)"

# ── C1 open to anyone ────────────────────────────────────────────────────────
if want C1; then
  log "C1 AllowAll"
  set_access "$PROJECT" "$PROFILE" '"AllowAll"'
  call_as "$CALLER_B"
  expect_admitted C1 "$CALLER_B"
fi

# ── C2 patterns, anchored ────────────────────────────────────────────────────
if want C2; then
  A_RE=$(escaped "$CALLER_A")
  log "C2 AccountPattern '$A_RE' — the exact name"
  set_access "$PROJECT" "$PROFILE" "$(pattern "$A_RE")"
  call_as "$CALLER_A"
  expect_admitted C2 "$CALLER_A"
  call_as "$CALLER_B"
  expect_refused C2 "$CALLER_B"

  A_TAIL=$(escaped "${CALLER_A#*-}")
  log "C2 AccountPattern '$A_TAIL' — only the tail of $CALLER_A"
  set_access "$PROJECT" "$PROFILE" "$(pattern "$A_TAIL")"
  call_as "$CALLER_A"
  expect_refused C2 "$CALLER_A (tail '$A_TAIL')"

  A_HEAD="${CALLER_A%%.*}"
  log "C2 AccountPattern '$A_HEAD' — only the head of $CALLER_A"
  set_access "$PROJECT" "$PROFILE" "$(pattern "$A_HEAD")"
  call_as "$CALLER_A"
  expect_refused C2 "$CALLER_A (head '$A_HEAD')"

  ALT="(?:$(escaped "$CALLER_A")|$(escaped "$CALLER_B"))"
  log "C2 AccountPattern '$ALT' — an alternation"
  set_access "$PROJECT" "$PROFILE" "$(pattern "$ALT")"
  call_as "$CALLER_B"
  expect_admitted C2 "$CALLER_B"
  call_as "$CALLER_C"
  expect_refused C2 "$CALLER_C"
fi

# ── C3 logic ─────────────────────────────────────────────────────────────────
if want C3; then
  log "C3 Or[Whitelist[$CALLER_A], Whitelist[$CALLER_B]]"
  set_access "$PROJECT" "$PROFILE" "$(or_of "$(whitelist "$CALLER_A")" "$(whitelist "$CALLER_B")")"
  call_as "$CALLER_B"
  expect_admitted C3 "$CALLER_B"
  call_as "$CALLER_C"
  expect_refused C3 "$CALLER_C"
  log "C3 And[Whitelist[$CALLER_A, $CALLER_B], Not{Whitelist[$CALLER_B]}]"
  set_access "$PROJECT" "$PROFILE" "$(and_of "$(whitelist "$CALLER_A" "$CALLER_B")" "$(not_of "$(whitelist "$CALLER_B")")")"
  call_as "$CALLER_A"
  expect_admitted C3 "$CALLER_A"
  call_as "$CALLER_B"
  expect_refused C3 "$CALLER_B"
fi

# ── C4 a time limit ──────────────────────────────────────────────────────────
if want C4; then
  until_of() { # until_of <ns> — the owner always; A until the instant
    or_of "$(whitelist "$PARENT")" "$(and_of "$(whitelist "$CALLER_A")" "$(jq -nc --arg u "$1" '{ValidUntil:{until_ns:$u}}')")"
  }
  log "C4 $CALLER_A's grant ended an hour ago"
  set_access "$PROJECT" "$PROFILE" "$(until_of "$(( ($(date +%s) - 3600) * 1000000000 ))")"
  call_as "$CALLER_A"
  expect_refused C4 "$CALLER_A (ended)"
  log "C4 $CALLER_A's grant ends in a day"
  set_access "$PROJECT" "$PROFILE" "$(until_of "$(( ($(date +%s) + 86400) * 1000000000 ))")"
  call_as "$CALLER_A"
  expect_admitted C4 "$CALLER_A"
fi

# ── C5 the caller's NEAR balance ─────────────────────────────────────────────
if want C5; then
  log "C5 NearBalance — read from the chain for the caller"
  set_access "$PROJECT" "$PROFILE" '{"NearBalance":{"operator":"Gte","value":"1"}}'
  call_as "$CALLER_A"
  expect_admitted C5 "$CALLER_A (at least 1 yocto)"
  set_access "$PROJECT" "$PROFILE" '{"NearBalance":{"operator":"Gte","value":"1000000000000000000000000000000000"}}'
  call_as "$CALLER_A"
  expect_refused C5 "$CALLER_A (at least a billion NEAR)"
fi

# ── C6 the caller's token balance ────────────────────────────────────────────
if want C6; then
  log "C6 FtBalance on $FT_CONTRACT"
  set_access "$PROJECT" "$PROFILE" "$(jq -nc --arg c "$FT_CONTRACT" '{FtBalance:{contract:$c, operator:"Gte", value:"0"}}')"
  call_as "$CALLER_A"
  expect_admitted C6 "$CALLER_A (at least 0)"
  set_access "$PROJECT" "$PROFILE" "$(jq -nc --arg c "$FT_CONTRACT" '{FtBalance:{contract:$c, operator:"Gte", value:"1000000000000000000000000000000"}}')"
  call_as "$CALLER_A"
  expect_refused C6 "$CALLER_A (at least 10^30)"
fi

# ── C7 an NFT ────────────────────────────────────────────────────────────────
if want C7; then
  log "C7 NftOwned — a contract that does not exist, and one where $CALLER_A owns nothing"
  set_access "$PROJECT" "$PROFILE" "$(jq -nc --arg c "$ABSENT_NFT" '{NftOwned:{contract:$c, token_id:"1"}}')"
  call_as "$CALLER_A"
  ABSENT_ERR=$RUN_ERR
  # No answer from the chain is no verdict: the keystore cannot evaluate the
  # condition, and a condition it cannot evaluate is not satisfied. The call
  # fails without the secret, and not as a server error.
  if secret_arrived || [[ "$RUN_OK" != "false" || "$HTTP_CODE" == 5* ]]; then
    fail "C7 $CALLER_A ($ABSENT_NFT): success=$RUN_OK HTTP $HTTP_CODE canary=$(secret_arrived && echo yes || echo no) — an unanswerable condition must refuse"
  elif grep -qiE "ticket" <<<"$RUN_ERR"; then
    fail "C7 $CALLER_A ($ABSENT_NFT): refused for the ticket, not the condition: $(head -c 200 <<<"$RUN_ERR")"
  else
    pass "C7 $CALLER_A ($ABSENT_NFT): refused, nothing decrypted — $(head -c 120 <<<"$RUN_ERR")"
  fi
  set_access "$PROJECT" "$PROFILE" "$(jq -nc --arg c "$PRESENT_NFT" '{NftOwned:{contract:$c, token_id:"1"}}')"
  call_as "$CALLER_A"
  expect_refused C7 "$CALLER_A ($PRESENT_NFT)"
  if [[ -n "$ABSENT_ERR" && "$ABSENT_ERR" != "$RUN_ERR" ]]; then
    pass "C7 the two refusals do not read alike — an unreachable condition is told from a false one"
  else
    finding "C7 the two refusals read the same: '$(head -c 160 <<<"$RUN_ERR")'"
  fi
fi

# ── C8 a DAO role ────────────────────────────────────────────────────────────
if want C8; then
  if jq -e --arg p "$CALLER_A" --arg r "$DAO_ROLE" '.roles[]? | select(.name==$r) | .kind.Group // [] | index($p)' \
       <<<"$(near_view "$DAO_CONTRACT" get_policy '{}' 2>/dev/null)" >/dev/null 2>&1; then
    skip "C8 $CALLER_A IS in $DAO_CONTRACT/$DAO_ROLE — point DAO_CONTRACT at a DAO whose $DAO_ROLE does not name them"
  else
    log "C8 DaoMember{$DAO_CONTRACT, $DAO_ROLE} — $CALLER_A is not a member"
    set_access "$PROJECT" "$PROFILE" "$(jq -nc --arg d "$DAO_CONTRACT" --arg r "$DAO_ROLE" '{DaoMember:{dao_contract:$d, role:$r}}')"
    call_as "$CALLER_A"
    expect_refused C8 "$CALLER_A"
  fi
fi

# ── C9 a build lock ──────────────────────────────────────────────────────────
if want C9; then
  log "C9 And[Whitelist[$CALLER_A], WasmHash{the active build}]"
  set_access "$PROJECT" "$PROFILE" "$(and_of "$(whitelist "$CALLER_A")" "$(jq -nc --arg h "$ACTIVE_BUILD" '{WasmHash:{hash:$h}}')")"
  call_as "$CALLER_A"
  expect_admitted C9 "$CALLER_A"
  log "C9 And[Whitelist[$CALLER_A], WasmHash{another build}]"
  set_access "$PROJECT" "$PROFILE" "$(and_of "$(whitelist "$CALLER_A")" "$(jq -nc --arg h "$OTHER_BUILD" '{WasmHash:{hash:$h}}')")"
  call_as "$CALLER_A"
  expect_refused C9 "$CALLER_A"
fi

# ── C10 the calling account over HTTPS ───────────────────────────────────────
if want C10; then
  log "C10 Predecessor{Whitelist[$CALLER_A]} — over HTTPS the payer is the calling account"
  set_access "$PROJECT" "$PROFILE" "$(via "$(whitelist "$CALLER_A")")"
  call_as "$CALLER_A"
  expect_admitted C10 "$CALLER_A"
  call_as "$CALLER_B"
  expect_refused C10 "$CALLER_B" "called from $CALLER_B"
fi

# ── C11 deep nesting ─────────────────────────────────────────────────────────
if want C11; then
  log "C11 Whitelist[$CALLER_A] under 60 NOTs"
  set_access "$PROJECT" "$PROFILE" "$(jq -nc --arg p "$CALLER_A" 'reduce range(60) as $i ({Whitelist:{accounts:[$p]}}; {Not:{condition:.}})')"
  call_as "$CALLER_A"
  expect_admitted C11 "$CALLER_A"
  call_as "$CALLER_B"
  expect_refused C11 "$CALLER_B"
fi

# ── C12 the author's row ─────────────────────────────────────────────────────
if want C12; then
  log "C12 the manifest's author row reaches $CALLER_B's call"
  set_access "$PROJECT" "$PROFILE" "$(whitelist "$CALLER_B")"
  call_as "$CALLER_B"
  if [[ "$RUN_OK" == "true" && "$(field .author)" == "true" ]]; then
    pass "C12 $CALLER_B: the author's secret reached the guest beside the caller's"
  else
    fail "C12 $CALLER_B: success=$RUN_OK author=$(field .author) err='$(head -c 200 <<<"$RUN_ERR")'"
  fi
fi

# ── C13 a row of another project ─────────────────────────────────────────────
if want C13; then
  log "C13 a row stored for $OTHER_PROJECT, named from $CALLER_A's call to $PROJECT"
  store "$OTHER_PROJECT" c13 "$(jq -nc --arg v "other-$CANARY" '{USER_SECRET:$v}')" allow-all
  call_as "$CALLER_A" "$PARENT/c13"
  if [[ "$RUN_OK" != "true" ]]; then
    fail "C13 the call was refused rather than run without the missing row (HTTP $HTTP_CODE): $(head -c 200 <<<"$RUN_ERR")"
  elif [[ -z "$(secret_value USER_SECRET)" && "$(field .user)" == "false" ]]; then
    pass "C13 the other project's row was not found, and this project ran anyway"
  else
    fail "C13 a row stored for $OTHER_PROJECT reached a call of $PROJECT: user=$(field .user)"
  fi
  ( delete_row "$OTHER_PROJECT" c13 ) || fail "C13 could not delete its row under $OTHER_PROJECT — remove it by hand"
fi

# ── C14 the author's row, named by the caller ────────────────────────────────
if want C14; then
  log "C14 $CALLER_A names $PARENT/author itself"
  call_as "$CALLER_A" "$PARENT/author"
  if [[ "$RUN_OK" == "false" ]] && grep -q "both define" <<<"$RUN_ERR"; then
    pass "C14 refused as a collision with the manifest's reading of the same row: $(head -c 120 <<<"$RUN_ERR")"
  elif [[ "$RUN_OK" == "true" ]]; then
    fail "C14 the author's row arrived from the manifest AND the call, and the call ran"
  else
    fail "C14 refused for something other than the collision (HTTP $HTTP_CODE): $(head -c 200 <<<"$RUN_ERR")"
  fi
fi

# ── C15 a planted author row ─────────────────────────────────────────────────
if ! want C15; then
  :
elif [[ ! -x "$ROW_HELPER" ]]; then
  skip "C15 needs $ROW_HELPER"
else
  log "C15 $CALLER_B stores profile 'author' under Project($PROJECT), owned by $CALLER_B"
  PLANTED="planted-$(openssl rand -hex 6)"
  C15_ERR=$(mktemp -t https_c15.XXXXXX)
  C15_CMD=$("$ROW_HELPER" "$PROJECT" author "$CALLER_B" "$(jq -nc --arg v "$PLANTED" '{AUTHOR_SECRET:$v}')" 2>"$C15_ERR")
  if [[ "$C15_CMD" != near* ]]; then
    fail "C15 the helper produced no command: $(tr '\n' ' ' < "$C15_ERR" | head -c 300)"
  else
    eval "$C15_CMD" >/dev/null 2>&1
    C15_ROW=""
    for _ in $(seq 1 10); do
      C15_ROW=$(jq -r '.encrypted_secrets // empty' <<<"$(row_of_owner "$PROJECT" author "$CALLER_B")")
      [[ -n "$C15_ROW" ]] && break; sleep 2
    done
    if [[ -z "$C15_ROW" ]]; then
      fail "C15 the planted row never appeared on chain — nothing to test against"
    else
      for who in "$CALLER_B" "$PARENT"; do
        call_as "$who" -
        if [[ "$RUN_OK" != "true" ]]; then
          fail "C15 $who's call did not complete (HTTP $HTTP_CODE): $(head -c 160 <<<"$RUN_ERR")"
        elif [[ "$(secret_value AUTHOR_SECRET)" == "$PLANTED" ]]; then
          fail "C15 THE PLANTED ROW REACHED $who's call as the author secret"
        elif [[ "$(field .author)" == "true" ]]; then
          pass "C15 $who's call received the owner's author row, not the planted one"
        else
          fail "C15 $who's call completed with NO author secret — neither row was read, so this is no verdict"
        fi
      done
    fi
    near --quiet contract call-function as-transaction "$CONTRACT_ID" delete_secrets \
      json-args "$(jq -nc --argjson a "$(accessor_json "$PROJECT")" '{accessor:$a, profile:"author"}')" \
      prepaid-gas '100.0 Tgas' attached-deposit '0 NEAR' \
      sign-as "$CALLER_B" network-config "$NETWORK" sign-with-legacy-keychain send >/dev/null 2>&1 \
      || fail "C15 could not delete $CALLER_B's planted row — remove it by hand"
  fi
  rm -f "$C15_ERR"
fi

# ── C16 the author's condition is the gate ───────────────────────────────────
if want C16; then
  AUTHOR_ACCESS=$(jq -c '.access // empty' <<<"$(row_of "$PROJECT" author)" 2>/dev/null)
  if [[ -z "$AUTHOR_ACCESS" ]]; then
    fail "C16 the author's row could not be read — nothing to narrow and restore"
  else
    log "C16 the author's row narrowed to $PARENT (it was $(head -c 80 <<<"$AUTHOR_ACCESS"))"
    # Restored whatever happens below: every later run of the project, in any
    # suite, passes this gate.
    trap 'set_access "$PROJECT" author "$AUTHOR_ACCESS"' EXIT
    set_access "$PROJECT" author "$(whitelist "$PARENT")"
    call_as "$CALLER_B" -
    if [[ "$RUN_OK" == "false" ]] && grep -qi "denied" <<<"$RUN_ERR" && [[ "$HTTP_CODE" != 5* ]]; then
      pass "C16 $CALLER_B refused before anything ran: $(head -c 120 <<<"$RUN_ERR")"
    else
      fail "C16 $CALLER_B: success=$RUN_OK HTTP $HTTP_CODE err='$(head -c 200 <<<"$RUN_ERR")' (expected an access refusal)"
    fi
    call_as "$PARENT" -
    [[ "$RUN_OK" == "true" && "$(field .author)" == "true" ]] \
      && pass "C16 the owner still runs, with the author's secret" \
      || fail "C16 owner: success=$RUN_OK author=$(field .author) err='$(head -c 200 <<<"$RUN_ERR")'"
    set_access "$PROJECT" author "$AUTHOR_ACCESS"
    trap - EXIT
    call_as "$CALLER_B" -
    [[ "$RUN_OK" == "true" && "$(field .author)" == "true" ]] \
      && pass "C16 the gate is open again: $CALLER_B runs" \
      || fail "C16 THE GATE STAYED NARROWED: success=$RUN_OK err='$(head -c 200 <<<"$RUN_ERR")'"
  fi
fi

log "cleanup"
delete_row "$PROJECT" "$PROFILE"

verdict "secret conditions over HTTPS"
