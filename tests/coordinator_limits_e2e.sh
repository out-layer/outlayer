#!/usr/bin/env bash
#
# Needs the release v0.2.26-1 or later on the network under test.
#
# Coordinator limits of the release, on testnet: what each refuses, and that
# the lawful request next to it still goes through.
#
#   K1  POST /wallet/v1/storage-deposit is counted before it is sent. A minted
#       wallet under a policy whose daily native cap is exactly two deposits
#       (2 x 0.00125 NEAR) registers two fresh accounts on the token, and the
#       third is refused:
#         K1a  deposit 1 → 200 success, a tx hash, the account registered on chain
#         K1b  deposit 2 → 200 success, registered on chain
#         K1c  deposit 3 → 403 policy_denied, the refusal names the daily limit
#         K1d  deposit 3's account is NOT registered on chain: nothing was sent
#   K2  GET /public/workers answers from a copy computed at most once a minute:
#       two answers in a row are the same bytes (or, at the copy's expiry, the
#       next two are)
#   K3  GET /public/workers has its own limit of 60 a minute per IP: requests
#       in a burst are answered 200 until a 429 with the coordinator's own text
#   K4  USD amounts on create-payment-key are digits only. A minted wallet,
#       funded with stablecoin, first buys a key the ordinary way (K4a: 200), then:
#         K4b  max_per_call "1-0"          → 400 invalid USD amount
#         K4c  max_per_call "-5"           → 400 invalid USD amount
#         K4d  max_per_call "0.0000001"    → 400 below the smallest USDC unit
#         K4e  max_per_call "1.aaaaaé"     → 400 invalid USD amount
#         K4f  initial_deposit_usdc "0.0099999999999999999" → 400 minimum $0.01
#         K4g  none of K4b–K4f minted a key: the contract's next key nonce is unchanged
#         K4h  max_per_call "0.000001" with a $0.01 deposit → 200, a key minted
#   K5  GET /admin/health/detailed: `checks.storage` carries database_bytes and
#       the disk's total, available and percent, consistent with each other, and
#       a status that is one of ok / warning / critical (not unreadable)
#   K6  GET /admin/egress-audit: every entry of the last 24 h carries `count` >= 1
#       and the `dropped_records` field; entries stored by this release carry a
#       number there. Per-run proof of both is connector_pricing_e2e.sh C8 and
#       worker_limits_e2e.sh W8.
#
# Needs:
#   PARENT       a testnet account with NEAR and stablecoin, its key in
#                ~/.near-credentials/testnet/ (default outlayer-alice.testnet)
#   ADMIN_TOKEN  (or MONITORING_TOKEN for K5 alone) — K5 and K6 skip without it:
#                  set -a; source scripts/.env; set +a; ADMIN_TOKEN="$ADMIN_BEARER_TOKEN_TESTNET"
#   A keyed RPC (lib/rpc.sh: FASTNEAR_API_KEY or near-cli's config); the suite
#   stops without one.
#
# Spends (testnet), all from PARENT:
#   K1  0.05 NEAR to the minted wallet; 0.1 NEAR policy storage deposit, back on
#       delete_wallet_policy; two token registrations of 0.00125 NEAR (kept by
#       the token); the wallet is swept back to PARENT at the end.
#   K4  0.5 NEAR and $0.10 of stablecoin to a second minted wallet, one token
#       registration; two keys of $0.01 each stay on the contract. The wallet is
#       swept back (NEAR only; its remaining stablecoin, about $0.08, stays
#       with the deleted account).
#   K3  makes up to 130 requests to /public/workers: this IP is refused there
#       for up to a minute afterwards (a dashboard open from the same IP too).
#   A minted wallet's wk_ is held in memory only and is never written or
#   printed: a sweep that fails leaves that wallet's testnet NEAR behind.
#
# Run:
#   ./tests/coordinator_limits_e2e.sh                     # the plan; sends nothing
#   set -a; source scripts/.env; set +a; ADMIN_TOKEN="$ADMIN_BEARER_TOKEN_TESTNET" \
#     PARENT=outlayer-alice.testnet ./tests/coordinator_limits_e2e.sh --apply
#   ONLY=K2,K3,K5,K6 ./tests/coordinator_limits_e2e.sh --apply   # no wallet, no money
#
# Not deterministic: K1 straddling 00:00 UTC (the daily bucket turns over and
# deposit 3 is allowed); K2 when more than one coordinator instance answers
# (each keeps its own copy); K3 when this IP is on IP_RATE_LIMIT_WHITELIST
# (no 429 ever: reported as a FAIL naming that cause).

set -uo pipefail

APPLY=false
[[ "${1:-}" == "--apply" ]] && APPLY=true
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NETWORK="${NETWORK:-testnet}"
[[ "$NETWORK" == testnet ]] || { echo "✗ testnet only (NETWORK=$NETWORK)" >&2; exit 1; }
PARENT="${PARENT:-outlayer-alice.testnet}"
[[ "$PARENT" == zavodil* ]] && { echo "✗ not as $PARENT: runs are made as outlayer-alice/bob/carol" >&2; exit 1; }
TOKEN_CONTRACT="${TOKEN_CONTRACT:-usdc.fakes.testnet}"
ADMIN_TOKEN="${ADMIN_TOKEN:-}"
MONITORING_TOKEN="${MONITORING_TOKEN:-}"
ONLY="${ONLY:-}"
want() { [[ -z "$ONLY" ]] || [[ ",$ONLY," == *",$1,"* ]]; }

source "$SCRIPT_DIR/lib/hos_common.sh"
[[ "$COORDINATOR_URL" == https://testnet-api.outlayer.ai ]] \
  || { echo "✗ COORDINATOR_URL must be the testnet API for this suite" >&2; exit 1; }

STORAGE_DEPOSIT_YOCTO=1250000000000000000000          # the route's fixed 0.00125 NEAR
DAILY_CAP_YOCTO=$(python3 -c "print(2 * $STORAGE_DEPOSIT_YOCTO)")

log "coordinator limits — $COORDINATOR_URL, signer $PARENT"
note "RPC: $(rpc_url_public)"
cat >&2 <<'PLAN'
  K1a-d  storage-deposit under a daily native cap of two deposits: 2 sent, the 3rd refused and not sent
  K2     /public/workers: two answers in a row are one cached copy
  K3     /public/workers: past 60 a minute from one IP → 429
  K4a-h  create-payment-key: max_per_call "1-0" "-5" "0.0000001" "1.aaaaaé" and a deposit of
         "0.0099999999999999999" → 400, no key minted; "0.000001" and an ordinary key → 200
  K5     /admin/health/detailed: checks.storage (database_bytes, disk total/available/percent)
  K6     /admin/egress-audit: count and dropped_records on every entry
PLAN

if [[ "$APPLY" != true ]]; then
  warn "Dry run: nothing was sent. --apply runs the checks (K1 and K4 spend testnet NEAR and stablecoin; see the header)."
  exit 0
fi

# Keyed RPC or nothing: an unkeyed host's timeouts read exactly like product failures.
[[ "$(rpc_url_public)" == *"(keyed)" ]] || { echo "✗ the RPC is not keyed — set FASTNEAR_API_KEY or near-cli's rpc_url; not running" >&2; exit 1; }
for tool in jq curl near python3 openssl; do command -v "$tool" >/dev/null || { echo "✗ missing $tool" >&2; exit 1; }; done
[[ -f "$HOME/.near-credentials/$NETWORK/$PARENT.json" ]] || { echo "✗ no key for $PARENT in ~/.near-credentials/$NETWORK" >&2; exit 1; }

# ── helpers ──────────────────────────────────────────────────────────────────

# mint <tag> — a fresh coordinator-minted wallet. Sets M_WK, M_WID, M_ACC. The
# wk_ stays in M_WK and goes nowhere else.
mint() {
  local r
  r=$(curl -sS --max-time 60 -X POST "$COORDINATOR_URL/register" -H 'Content-Type: application/json' -d '{}')
  M_WK=$(jq -r '.api_key // empty' <<<"$r"); M_WID=$(jq -r '.wallet_id // empty' <<<"$r")
  M_ACC=$(jq -r '.near_account_id // empty' <<<"$r")
  [[ -n "$M_WK" && -n "$M_WID" && -n "$M_ACC" ]] || { warn "$1: /register minted no wallet"; return 1; }
  note "$1: wallet ${M_ACC:0:12}…"
}

# chain_call <receiver> <method> <args-json> <deposit> — PARENT signs; WHY on failure.
WHY=""
chain_call() {
  local out rc=0
  out=$(near --quiet contract call-function as-transaction "$1" "$2" json-args "$3" \
    prepaid-gas '30.0 Tgas' attached-deposit "$4" \
    sign-as "$PARENT" network-config "$NETWORK" sign-with-keychain send 2>&1) || rc=$?
  WHY=$(near_why "$out")
  [[ $rc -eq 0 ]] && ! LC_ALL=C grep -aqE 'Smart contract panicked|Error:' <<<"$out"
}

registered() { # registered <account> — the token holds a storage balance for it
  local r; r=$(near_view "$TOKEN_CONTRACT" storage_balance_of "$(jq -nc --arg a "$1" '{account_id:$a}')")
  [[ -n "$r" && "$r" != null && "$r" != ERR ]]
}

# sweep <wk> — the wallet's NEAR back to PARENT (POST /wallet/v1/delete), a few
# tries: a policy just deleted can still be held by the coordinator's cache.
sweep() {
  local i
  for i in 1 2 3 4 5 6; do
    api_wk "$1" POST /wallet/v1/delete "$(jq -nc --arg b "$PARENT" '{beneficiary:$b, chain:"near"}')" >/dev/null
    [[ "$HTTP" == 200 ]] && { note "swept to $PARENT ($(jq -r '.status // "?"' <<<"$BODY"))"; return 0; }
    sleep 10
  done
  warn "the sweep answered $HTTP: $(msg_of) — the wallet's testnet NEAR stays with it"
  return 1
}

K1_WK=""; K1_PUB=""; K4_WK=""
cleanup() {
  if [[ -n "$K1_PUB" ]]; then
    chain_call "$CONTRACT_ID" delete_wallet_policy "$(jq -nc --arg k "$K1_PUB" '{wallet_pubkey:$k}')" '0 NEAR' \
      && note "cleanup: K1's policy deleted (its 0.1 NEAR back to $PARENT)" \
      || warn "cleanup: delete_wallet_policy for K1: $WHY"
  fi
  [[ -n "$K1_WK" ]] && sweep "$K1_WK"
  [[ -n "$K4_WK" ]] && sweep "$K4_WK"
}
trap cleanup EXIT

# ── K1: storage-deposit under a daily native cap ─────────────────────────────
if want K1; then
  log "K1 storage-deposit: counted before it is sent, refused at the daily native cap"
  if mint K1; then
    K1_WK="$M_WK"; K1_WID="$M_WID"; K1_ACC="$M_ACC"
    # The policy BEFORE the wallet's first request: the coordinator remembers
    # "no policy" for five minutes, and a deposit judged under that memory
    # would not be judged under the cap.
    POL=$(jq -nc --arg d "$DAILY_CAP_YOCTO" '{rules:{addresses:{mode:"none"}, limits:{daily:{native:$d}}}}')
    if store_policy - "$K1_WID" "$POL" "$K1_WK"; then
      K1_PUB="$WALLET_PUBKEY"
      pass "K1 policy stored: daily native cap $DAILY_CAP_YOCTO yocto (two deposits)"
      if fund_account "$K1_ACC" 0.05; then
        for i in 1 2 3; do account_exists "$K1_ACC" && break; sleep 2; done
        sd() { api_wk "$K1_WK" POST /wallet/v1/storage-deposit "$(jq -nc --arg t "$TOKEN_CONTRACT" --arg a "$1" '{token:$t, account_id:$a}')" >/dev/null; }
        T1=$(openssl rand -hex 32); T2=$(openssl rand -hex 32); T3=$(openssl rand -hex 32)
        for n in 1 2; do
          var="T$n"; tgt=${!var}; id="K1$( [[ $n == 1 ]] && echo a || echo b )"
          sd "$tgt"
          if [[ "$HTTP" == 200 && "$(jq -r '.status' <<<"$BODY")" == success && "$(jq -r '.already_registered' <<<"$BODY")" == false \
                && -n "$(jq -r '.tx_hash // empty' <<<"$BODY")" ]]; then
            ok=false; for j in $(seq 1 12); do registered "$tgt" && { ok=true; break; }; sleep 5; done
            $ok && pass "$id deposit $n sent and registered ${tgt:0:10}… on $TOKEN_CONTRACT" \
                || fail "$id deposit $n answered success but ${tgt:0:10}… is not registered on chain after 60 s"
          else
            fail "$id deposit $n under the cap: HTTP $HTTP $(err_of): $(msg_of)"
          fi
        done
        sd "$T3"
        if [[ "$HTTP" == 403 && "$(err_of)" == policy_denied ]]; then
          pass "K1c deposit 3 refused: policy_denied"
          assert_msg "K1c the refusal names the window" "daily|limit"
        else
          fail "K1c deposit 3 past the cap: expected 403 policy_denied, got HTTP $HTTP $(err_of): $(msg_of)"
        fi
        sleep 10
        registered "$T3" \
          && fail "K1d deposit 3's account IS registered on chain: the refused deposit was sent" \
          || pass "K1d deposit 3's account is not registered on chain: nothing was sent"
      else
        fail "K1 the wallet could not be funded with 0.05 NEAR — the cap was never reached"
      fi
    else
      fail "K1 the policy could not be stored — the cap was never tested"
    fi
  else
    fail "K1 no wallet"
  fi
fi

# ── K2 / K3: /public/workers ─────────────────────────────────────────────────
if want K2; then
  log "K2 /public/workers is served from a copy"
  w() { curl -sS --max-time 30 "$COORDINATOR_URL/public/workers"; }
  A=$(w); B=$(w)
  if ! jq -e 'type == "array"' >/dev/null 2>&1 <<<"$A"; then
    fail "K2 /public/workers did not answer a list: $(head -c 160 <<<"$A")"
  elif [[ "$A" == "$B" ]]; then
    pass "K2 two answers in a row are the same bytes ($(jq length <<<"$A") workers, $(printf '%s' "$A" | wc -c | tr -d ' ') bytes)"
  else
    C=$(w)
    [[ "$B" == "$C" ]] \
      && pass "K2 the copy turned over between the first two; the next two are the same bytes" \
      || fail "K2 three answers in a row differ — the list is computed per request (or several instances answer)"
  fi
fi

if want K3; then
  log "K3 /public/workers past 60 requests a minute from one IP"
  OKS=0; CODE=""; LAST=""
  for i in $(seq 1 130); do
    LAST=$(curl -sS --max-time 30 -o - -w '\n%{http_code}' "$COORDINATOR_URL/public/workers")
    CODE=$(tail -1 <<<"$LAST")
    [[ "$CODE" == 200 ]] && { OKS=$((OKS + 1)); continue; }
    break
  done
  if [[ "$CODE" == 429 ]]; then
    grep -q "Too many requests" <<<"$LAST" \
      && pass "K3 429 after $OKS answers in the burst, with the coordinator's own text" \
      || fail "K3 429 after $OKS answers, but not the coordinator's text (a proxy in front?): $(sed '$d' <<<"$LAST" | head -c 120)"
    (( OKS <= 60 )) \
      && pass "K3 no more than 60 answers before the refusal ($OKS; fewer when this IP had used the window already)" \
      || note "K3 $OKS answers before the 429: the window turned over during the burst"
  elif [[ "$CODE" == 200 ]]; then
    fail "K3 130 requests in a burst, all answered: no limit on /public/workers (or this IP is on IP_RATE_LIMIT_WHITELIST)"
  else
    fail "K3 the burst stopped on HTTP $CODE after $OKS answers, not on a 429"
  fi
fi

# ── K4: USD amounts on create-payment-key ────────────────────────────────────
if want K4; then
  log "K4 create-payment-key: USD amounts are digits only"
  if mint K4; then
    K4_WK="$M_WK"; K4_ACC="$M_ACC"
    funded=false
    if chain_call "$TOKEN_CONTRACT" storage_deposit "$(jq -nc --arg a "$K4_ACC" '{account_id:$a, registration_only:true}')" '0.00125 NEAR'; then
      for i in $(seq 1 24); do registered "$K4_ACC" && break; sleep 5; done
      if chain_call "$TOKEN_CONTRACT" ft_transfer "$(jq -nc --arg a "$K4_ACC" '{receiver_id:$a, amount:"100000"}')" '1 yoctoNEAR' \
         && fund_account "$K4_ACC" 0.5; then
        for i in $(seq 1 10); do
          have=$(near_view "$TOKEN_CONTRACT" ft_balance_of "$(jq -nc --arg a "$K4_ACC" '{account_id:$a}')" | tr -d '"')
          [[ "$have" =~ ^[0-9]+$ ]] && (( have >= 100000 )) && account_exists "$K4_ACC" && { funded=true; break; }
          sleep 3
        done
      else
        warn "K4 funding: $WHY"
      fi
    else
      warn "K4 storage_deposit for the wallet: $WHY"
    fi
    if ! $funded; then
      fail "K4 the wallet never held \$0.10 and NEAR — the amounts would be refused for the balance, not parsed"
    else
      cpk() { api_wk "$K4_WK" POST /wallet/v1/create-payment-key "$1" >/dev/null; }
      nonce() { near_view "$CONTRACT_ID" get_next_payment_key_nonce "$(jq -nc --arg a "$K4_ACC" '{account_id:$a}')"; }
      cpk '{"initial_deposit_usdc":"0.01"}'
      [[ "$HTTP" == 200 && -n "$(jq -r '.payment_key // empty' <<<"$BODY")" ]] \
        && pass "K4a an ordinary key with a \$0.01 deposit is minted" \
        || fail "K4a an ordinary key: HTTP $HTTP $(err_of): $(msg_of)"
      BODY=""   # the answer carried the key
      sleep 8
      N0=$(nonce)
      refuse() { # refuse <id> <body> <pattern>
        cpk "$2"
        [[ "$HTTP" == 400 ]] && grep -qiE "$3" <<<"$BODY" \
          && pass "$1 refused 400: $(msg_of | head -c 120)" \
          || fail "$1 expected 400 /$3/, got HTTP $HTTP: $(msg_of)"
      }
      INVALID='Invalid USD amount'
      refuse K4b '{"initial_deposit_usdc":"0.01","max_per_call":"1-0"}' "$INVALID"
      refuse K4c '{"initial_deposit_usdc":"0.01","max_per_call":"-5"}' "$INVALID"
      refuse K4d '{"initial_deposit_usdc":"0.01","max_per_call":"0.0000001"}' 'below the smallest USDC unit'
      refuse K4e '{"initial_deposit_usdc":"0.01","max_per_call":"1.aaaaaé"}' "$INVALID"
      refuse K4f '{"initial_deposit_usdc":"0.0099999999999999999"}' 'Minimum USDC deposit is \$0\.01'
      sleep 5
      N1=$(nonce)
      [[ -n "$N0" && "$N0" != ERR && "$N0" == "$N1" ]] \
        && pass "K4g no key minted by the refusals: next nonce still $N1" \
        || fail "K4g the next key nonce moved from '$N0' to '$N1' across the refusals"
      cpk '{"initial_deposit_usdc":"0.01","max_per_call":"0.000001"}'
      [[ "$HTTP" == 200 && -n "$(jq -r '.payment_key // empty' <<<"$BODY")" ]] \
        && pass "K4h max_per_call 0.000001 (one smallest unit) is a key" \
        || fail "K4h max_per_call 0.000001: HTTP $HTTP $(err_of): $(msg_of)"
      BODY=""
    fi
  else
    fail "K4 no wallet"
  fi
fi

# ── K5: the storage check in the detailed health ─────────────────────────────
if want K5; then
  log "K5 /admin/health/detailed: checks.storage"
  TOK="${MONITORING_TOKEN:-$ADMIN_TOKEN}"
  if [[ -z "$TOK" ]]; then
    skip "K5 needs ADMIN_TOKEN or MONITORING_TOKEN"
  else
    H=$(printf 'Authorization: Bearer %s\n' "$TOK" | curl -sS --max-time 30 -H @- -w '\n%{http_code}' "$COORDINATOR_URL/admin/health/detailed")
    unset TOK
    HC=$(tail -1 <<<"$H"); H=$(sed '$d' <<<"$H")
    if [[ "$HC" != 200 ]]; then
      fail "K5 /admin/health/detailed answered HTTP $HC"
    else
      S=$(jq -c '.checks.storage // empty' <<<"$H")
      if [[ -z "$S" ]]; then
        fail "K5 no checks.storage in the detailed health"
      else
        V=$(jq -r 'def num: type == "number";
            if (.database_bytes|num) and .database_bytes > 0
               and (.disk_total_bytes|num) and .disk_total_bytes > 0
               and (.disk_available_bytes|num) and .disk_available_bytes <= .disk_total_bytes
               and (.disk_available_percent|num)
               and ((.disk_available_percent - (.disk_available_bytes * 100 / .disk_total_bytes)) | fabs) < 0.01
               and (.status | IN("ok","warning","critical"))
            then "ok" else "bad" end' <<<"$S")
        [[ "$V" == ok ]] \
          && pass "K5 checks.storage: status $(jq -r .status <<<"$S"), database $(jq -r '.database_bytes/1048576|floor' <<<"$S") MiB, disk $(jq -r '.disk_available_percent*10|floor/10' <<<"$S") % available of $(jq -r '.disk_total_bytes/1073741824|floor' <<<"$S") GiB" \
          || fail "K5 checks.storage is incomplete or inconsistent: status $(jq -r .status <<<"$S"), fields present: $(jq -r '[to_entries[] | select(.value != null) | .key] | join(",")' <<<"$S")"
      fi
    fi
  fi
fi

# ── K6: count and dropped_records on the egress audit ────────────────────────
if want K6; then
  log "K6 /admin/egress-audit entries carry count and dropped_records"
  if [[ -z "$ADMIN_TOKEN" ]]; then
    skip "K6 needs ADMIN_TOKEN"
  else
    FROM=$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) - d.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
    E=$(printf 'Authorization: Bearer %s\n' "$ADMIN_TOKEN" | curl -sS --max-time 30 -H @- -w '\n%{http_code}' \
          "$COORDINATOR_URL/admin/egress-audit?from=$FROM&limit=500")
    EC=$(tail -1 <<<"$E"); E=$(sed '$d' <<<"$E")
    N=$(jq -r '.attempts | length' <<<"$E" 2>/dev/null)
    if [[ "$EC" != 200 ]]; then
      fail "K6 /admin/egress-audit answered HTTP $EC"
    elif [[ -z "$N" || "$N" == 0 ]]; then
      skip "K6 no egress entry in the last 24 h to judge"
    else
      BAD=$(jq -r '[.attempts[] | select((.count|type) != "number" or .count < 1 or (has("dropped_records") | not))] | length' <<<"$E")
      NUM=$(jq -r '[.attempts[] | select((.dropped_records|type) == "number")] | length' <<<"$E")
      [[ "$BAD" == 0 ]] \
        && pass "K6 all $N entries carry count >= 1 and the dropped_records field" \
        || fail "K6 $BAD of $N entries lack count >= 1 or the dropped_records field"
      if (( NUM > 0 )); then
        pass "K6 $NUM entries stored by this release carry a dropped_records number ($(jq -r '[.attempts[] | .dropped_records // 0] | max' <<<"$E") at most)"
      else
        skip "K6 no entry of the last 24 h was stored by this release (all dropped_records null)"
      fi
    fi
  fi
fi

verdict "coordinator limits"
