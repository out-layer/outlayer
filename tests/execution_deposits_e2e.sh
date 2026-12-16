#!/usr/bin/env bash
#
# LIVE (testnet): money a wallet puts on its own payment keys is an execution
# deposit, held to the policy's `rules.execution_deposits` and nothing else.
#
#   D1  a top-up within the caps lands on the key, under a `limits` cap of one
#       unit on the same token: `limits` neither count nor cap a deposit
#   D2  a top-up past the daily cap is refused, naming that cap
#   D3  a key whose deposit is above the cap per transaction is refused before
#       anything is minted: the contract's next free nonce does not move
#   D0  with no cap set, a deposit for `attached_usd` (`deposit_balance` through
#       `/wallet/v1/call`) works as it always did
#   D4  under the cap the same deposits as plain calls (a key top-up, a
#       `deposit_balance`) are refused, and the refusal names the route
#   D5  a key of another account cannot be topped up through the route
#   D6  NEAR is refused off mainnet, before anything is sent
#   D7  the policy read counts the deposits under their own key, not the token's
#   D8  an address whitelist judges a top-up as a payment to the OutLayer
#       contract: refused while the list leaves the contract out, sent once it
#       names it
#
# The wallet is minted here (`POST /register`) with a funded key of its own,
# made before any policy: that deposit is counted too, and D1/D2 read it.
#
# Spends testnet NEAR and testnet USDC of PARENT's (~1.2 NEAR, ~3 USDC).
#   PARENT=you.testnet ./tests/execution_deposits_e2e.sh --apply

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/hos_common.sh"

[[ "${1:-}" == "--apply" ]] || { sed -n '3,25p' "$0" >&2; warn "Dry run. Pass --apply."; exit 0; }
hos_require

TOKEN="${TOKEN_CONTRACT:-usdc.fakes.testnet}"
USDC="nep141:$TOKEN"

log "setup: a minted wallet with a funded key, then a policy with deposit caps"
FUND_USDC_MINIMAL=3000000 DEPOSIT_USDC=0.30 mint_agent_wallet || { echo "✗ no wallet" >&2; exit 1; }
WK="$MINTED_WK"; ACCOUNT="$MINTED_ACCOUNT"
NONCE=$(jq -r '.nonce // empty' <<<"$BODY")
[[ -n "$NONCE" ]] || { echo "✗ the key's nonce is unknown" >&2; exit 1; }
api_wk "$WK" GET "/wallet/v1/address?chain=near" >/dev/null
WALLET_ID=$(jq -r '.wallet_id // empty' <<<"$BODY")
[[ -n "$WALLET_ID" ]] || { echo "✗ no wallet id: HTTP $HTTP" >&2; exit 1; }
note "wallet $WALLET_ID / ${ACCOUNT:0:12}… / key #$NONCE (0.30 deposited before the policy)"

# ft_transfer_call of the stablecoin to the OutLayer contract through /wallet/v1/call.
call_into_outlayer() { # <msg-json> <amount-minimal>
  api_wk "$WK" POST /wallet/v1/call "$(jq -nc --arg r "$TOKEN" --arg c "$CONTRACT_ID" --arg m "$1" --arg a "$2" \
    '{receiver_id:$r, method_name:"ft_transfer_call", args:{receiver_id:$c, amount:$a, msg:$m}, gas:"150000000000000", deposit:"1"}')" >/dev/null
}

log "D0 no cap yet: a deposit for attached_usd through a plain call"
before_balance=$(near_view "$CONTRACT_ID" get_user_stablecoin_balance "$(jq -nc --arg a "$ACCOUNT" '{account_id:$a}')" | tr -d '"')
call_into_outlayer '{"action":"deposit_balance"}' 10000
if [[ "$HTTP" == 200 ]]; then
  after_balance="$before_balance"
  for _ in $(seq 1 10); do
    after_balance=$(near_view "$CONTRACT_ID" get_user_stablecoin_balance "$(jq -nc --arg a "$ACCOUNT" '{account_id:$a}')" | tr -d '"')
    [[ "$after_balance" =~ ^[0-9]+$ ]] && (( after_balance >= ${before_balance:-0} + 10000 )) && break
    sleep 2
  done
  [[ "$after_balance" =~ ^[0-9]+$ ]] && (( after_balance >= ${before_balance:-0} + 10000 )) \
    && pass "D0 the wallet's balance in the contract grew by 0.01 ($before_balance → $after_balance)" \
    || fail "D0 the call went through but the balance did not grow ($before_balance → $after_balance)"
else
  fail "D0 answered $HTTP: $(msg_of)"
fi

# 0.30 already deposited today. Per transaction 0.50, a day 0.80: 0.40 more fits
# (0.70), 0.20 after it does not (0.90). `limits` caps the same token at one unit.
POLICY=$(jq -nc --arg t "$USDC" '{rules:{
  limits:{daily:{($t):"1"}},
  execution_deposits:{per_transaction:{($t):"500000"}, daily:{($t):"800000"}}}}')
store_policy - "$WALLET_ID" "$POLICY" "$WK" || { echo "✗ policy not stored" >&2; exit 1; }

balance_of_key() {
  api - GET "/public/payment-keys/$ACCOUNT/$1/balance" >/dev/null
  jq -r '.available // "0"' <<<"$BODY"
}
next_nonce() { near_view "$CONTRACT_ID" get_next_payment_key_nonce "$(jq -nc --arg a "$ACCOUNT" '{account_id:$a}')"; }

log "D1 a top-up within the caps, under a limits cap of one unit"
before=$(balance_of_key "$NONCE")
api_wk "$WK" POST /wallet/v1/payment-key/top-up "$(jq -nc --argjson n "$NONCE" '{nonce:$n, amount_usdc:"0.40"}')" >/dev/null
if [[ "$HTTP" == 200 && -n "$(jq -r '.top_up_tx // empty' <<<"$BODY")" ]]; then
  pass "D1 sent: $(jq -r '.top_up_tx' <<<"$BODY" | head -c 12)…"
  after="$before"
  for _ in $(seq 1 30); do
    after=$(balance_of_key "$NONCE")
    [[ "$after" =~ ^[0-9]+$ && "$before" =~ ^[0-9]+$ ]] && (( after >= before + 400000 )) && break
    sleep 2
  done
  [[ "$after" =~ ^[0-9]+$ && "$before" =~ ^[0-9]+$ ]] && (( after >= before + 400000 )) \
    && pass "D1 the key holds 0.40 more ($before → $after)" \
    || fail "D1 the key's balance did not grow by 0.40 within a minute ($before → $after)"
else
  fail "D1 answered $HTTP: $(msg_of)"
fi

log "D2 a top-up past the daily cap"
api_wk "$WK" POST /wallet/v1/payment-key/top-up "$(jq -nc --argjson n "$NONCE" '{nonce:$n, amount_usdc:"0.20"}')" >/dev/null
if [[ "$HTTP" == 403 ]] && grep -q 'Daily execution deposit limit exceeded' <<<"$(msg_of)"; then
  pass "D2 refused: $(msg_of | head -c 120)"
else
  fail "D2 answered $HTTP: $(msg_of)"
fi

log "D3 a key above the cap per transaction mints nothing"
nonce_before=$(next_nonce)
api_wk "$WK" POST /wallet/v1/create-payment-key '{"initial_deposit_usdc":"0.60"}' >/dev/null
nonce_after=$(next_nonce)
if [[ "$HTTP" == 403 ]] && grep -q 'per transaction' <<<"$(msg_of)"; then
  pass "D3 refused: $(msg_of | head -c 120)"
else
  fail "D3 answered $HTTP: $(msg_of)"
fi
[[ -n "$nonce_before" && "$nonce_before" == "$nonce_after" ]] \
  && pass "D3 nothing minted: the next free nonce is still $nonce_after" \
  || fail "D3 the next free nonce moved ($nonce_before → $nonce_after)"

log "D4 under the cap, the same deposits as plain calls"
for msg in "$(jq -nc --argjson n "$NONCE" '{action:"top_up_payment_key", nonce:$n}')" '{"action":"deposit_balance"}'; do
  call_into_outlayer "$msg" 100000
  if [[ "$HTTP" == 403 ]] && grep -q 'caps deposits into OutLayer' <<<"$(msg_of)" \
     && grep -q 'payment-key/top-up' <<<"$(jq -r '.message // ""' <<<"$BODY")"; then
    pass "D4 refused as a call ($(jq -r .action <<<"$msg")), naming the route"
  else
    fail "D4 ($(jq -r .action <<<"$msg")) answered $HTTP: $(msg_of)"
  fi
done

log "D5 a key that is not the wallet's"
api_wk "$WK" POST /wallet/v1/payment-key/top-up '{"nonce":999999, "amount_usdc":"0.10"}' >/dev/null
[[ "$HTTP" == 400 ]] && grep -q 'no payment key' <<<"$(msg_of)" \
  && pass "D5 refused: $(msg_of | head -c 120)" \
  || fail "D5 answered $HTTP: $(msg_of)"

log "D6 NEAR off mainnet"
api_wk "$WK" POST /wallet/v1/payment-key/top-up "$(jq -nc --argjson n "$NONCE" '{nonce:$n, amount_near:"0.1"}')" >/dev/null
[[ "$HTTP" == 400 ]] && grep -q 'mainnet only' <<<"$(msg_of)" \
  && pass "D6 refused: $(msg_of | head -c 120)" \
  || fail "D6 answered $HTTP: $(msg_of)"

log "D7 the policy read counts deposits apart from the token's spend"
api_wk "$WK" GET /wallet/v1/policy >/dev/null
deposited=$(jq -r --arg k "execution_deposit:$USDC" '.usage.daily[$k].spent // empty' <<<"$BODY")
spent=$(jq -r --arg k "$USDC" '.usage.daily[$k].spent // "0"' <<<"$BODY")
[[ "$deposited" == 700000 && "$spent" == 0 ]] \
  && pass "D7 deposited 0.70 today under its own key; the token's spend is 0" \
  || fail "D7 the counters read deposited=${deposited:-none} spent=$spent (HTTP $HTTP)"

log "D8 an address whitelist judges a top-up as a payment to the OutLayer contract"
for listed in "bob.testnet" "$CONTRACT_ID"; do
  POLICY=$(jq -nc --arg t "$USDC" --arg l "$listed" '{rules:{
    addresses:{mode:"whitelist", list:[$l]},
    execution_deposits:{per_transaction:{($t):"500000"}, daily:{($t):"800000"}}}}')
  store_policy - "$WALLET_ID" "$POLICY" "$WK" || { fail "D8 policy listing $listed not stored"; continue; }
  api_wk "$WK" POST /wallet/v1/payment-key/top-up "$(jq -nc --argjson n "$NONCE" '{nonce:$n, amount_usdc:"0.05"}')" >/dev/null
  if [[ "$listed" == "$CONTRACT_ID" ]]; then
    [[ "$HTTP" == 200 && -n "$(jq -r '.top_up_tx // empty' <<<"$BODY")" ]] \
      && pass "D8 sent with the contract on the list" \
      || fail "D8 with the contract on the list answered $HTTP: $(msg_of)"
  else
    [[ "$HTTP" == 403 ]] && grep -q "'$CONTRACT_ID' is not in whitelist" <<<"$(msg_of)" \
      && pass "D8 refused off the list: $(msg_of | head -c 120)" \
      || fail "D8 off the list answered $HTTP: $(msg_of)"
  fi
done

verdict "execution deposits"
