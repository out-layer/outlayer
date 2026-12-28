#!/bin/bash
# ============================================================================
# Wallet Integration Tests — EVM signing (sign-typed-data / sign-message /
# sign-transaction)
#
# Exercises the EVM signing surface end-to-end (coordinator → keystore) with a
# fresh, UNFUNDED wallet — no on-chain funds, no broadcast, read/sign only:
#   1. one shared EVM address across all EVM chains (ethereum == polygon == base)
#   2. POST /wallet/v1/evm/sign-typed-data  (EIP-712 v4) → a 65-byte r‖s‖v sig
#   3. POST /wallet/v1/evm/sign-message     (EIP-191)    → a 65-byte r‖s‖v sig
#   4. POST /wallet/v1/evm/sign-transaction (raw tx)     → a 65-byte r‖s‖v sig
#      (a no-policy wallet is unrestricted, so raw-tx is allowed here)
#   5. a connector's sub-key (`connector.*`): its address is readable over the
#      wallet's API key, and each of the three routes refuses to sign with it
#      (403); any other sub-key signs as its own address
#   6. EIP-712 bounds (E1–E12): a repeated field name, > 64 struct types,
#      > 1024 fields, a type/field name or field type over 256 bytes and a
#      20 000-type chain are refused 400 "Invalid EIP-712 typed data"; each
#      shape on its bound signs; the keystore signs right after the chain; real
#      Permit2 / Seaport / Safe / EIP-2612 payloads sign as the wallet
#   Each signature is checked against the wallet's own address: ecrecover over the EIP-712
#   digest, the EIP-191 digest and keccak256 of the unsigned typed tx must give the address of
#   test 1, and the same signature over a changed payload must not (tests/lib/sig_verify.py).
#
# NOT covered here: evm_sign / evm_sign.raw_tx capability GATING under an
# on-chain policy. It is checked live in tests/hos_custody_matrix_e2e.sh, section
# M (default deny, allowed, raw_tx refused then signed, allowed:false), and in
# the shared-tee-helpers unit test
# wallet_policy.rs::evm_sign_capability_defaults_and_raw_tx_subflag.
#
#   E13 EIP-712 at every cap at once with a ~1.9 MB message of ~150 000 array
#      elements: signed as the wallet, in the time a same-size body of 10
#      elements takes (under 2 s apart); one type over the cap is refused
#
# Run on testnet (moves nothing; mints one unfunded wallet):
#   COORDINATOR_URL=https://testnet-api.outlayer.ai ./tests/wallet_evm_sign_e2e.sh
#   ONLY=E13 …   test 1 (the wallet's address) and E13 alone
#
# Prerequisites:
#   - Coordinator running on localhost:8080 (the default), or COORDINATOR_URL
#   - Keystore running on localhost:8081
#   - Keystore configured with a reachable NEAR RPC. The three sign endpoints
#     (tests 2-4) read the wallet's on-chain policy via load_wallet_policy even
#     for a no-policy wallet, so without RPC they return 503 (not a signing bug).
#     Test 1 (address derivation) is pure key derivation and needs no RPC.
# ============================================================================

set -euo pipefail

COORDINATOR_URL="${COORDINATOR_URL:-http://localhost:8080}"
ONLY="${ONLY:-}"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
NC='\033[0m'

PASSED=0
FAILED=0
SKIPPED=0
TOTAL=0

# ============================================================================
# Helpers (mirror tests/wallet_mode1_agent.sh)
# ============================================================================

assert_status() {
    local expected="$1" actual="$2" name="$3"
    TOTAL=$((TOTAL + 1))
    if [ "$actual" = "$expected" ]; then
        echo -e "  ${GREEN}PASS${NC} $name (HTTP $actual)"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} $name (expected HTTP $expected, got $actual)"
        FAILED=$((FAILED + 1))
    fi
}

assert_equals() {
    local expected="$1" actual="$2" name="$3"
    TOTAL=$((TOTAL + 1))
    if [ "$expected" = "$actual" ]; then
        echo -e "  ${GREEN}PASS${NC} $name ($actual)"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} $name (expected '$expected', got '$actual')"
        FAILED=$((FAILED + 1))
    fi
}

# A valid EVM signature is 0x + 130 hex chars (r‖s‖v = 65 bytes) with v=0x1b/0x1c.
assert_evm_sig() {
    local sig="$1" name="$2"
    TOTAL=$((TOTAL + 1))
    if [[ "$sig" =~ ^0x[0-9a-fA-F]{130}$ ]]; then
        local v="${sig: -2}"
        if [ "$v" = "1b" ] || [ "$v" = "1c" ]; then
            echo -e "  ${GREEN}PASS${NC} $name (65-byte r‖s‖v, v=0x$v)"
            PASSED=$((PASSED + 1))
        else
            echo -e "  ${RED}FAIL${NC} $name (v must be 0x1b/0x1c, got 0x$v)"
            FAILED=$((FAILED + 1))
        fi
    else
        echo -e "  ${RED}FAIL${NC} $name (not 0x + 130 hex: ${sig:0:24}...)"
        FAILED=$((FAILED + 1))
    fi
}

# assert_signed_by <kind> <address> <signature> <payload> <changed-payload> <name>: the signature
# is the wallet's own — it recovers (EVM) or verifies (ed25519) to <address> over <payload>
# (tests/lib/sig_verify.py) — and the same signature over <changed-payload> is NOT, so a check
# that passes anything cannot pass here.
SIG_VERIFY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/sig_verify.py"
assert_signed_by() {
    local kind="$1" addr="$2" sig="$3" payload="$4" changed="$5" name="$6" out
    TOTAL=$((TOTAL + 1))
    if ! out=$(python3 -I "$SIG_VERIFY" "$kind" "$addr" "$sig" "$payload" 2>&1); then
        echo -e "  ${RED}FAIL${NC} $name — not the wallet's signature: $out"
        FAILED=$((FAILED + 1))
    elif python3 -I "$SIG_VERIFY" "$kind" "$addr" "$sig" "$changed" >/dev/null 2>&1; then
        echo -e "  ${RED}FAIL${NC} $name — the check passed a changed payload too: it proves nothing"
        FAILED=$((FAILED + 1))
    else
        echo -e "  ${GREEN}PASS${NC} $name ($out; a changed payload does not verify)"
        PASSED=$((PASSED + 1))
    fi
}

curl_get() {
    curl -s -w "\n%{http_code}" -H @<(printf '%s\n' "Authorization: Bearer $API_KEY") "${COORDINATOR_URL}$1"
}

curl_post() {
    curl -s -w "\n%{http_code}" -X POST -H "Content-Type: application/json" \
        -H @<(printf '%s\n' "Authorization: Bearer $API_KEY") -d "$2" "${COORDINATOR_URL}$1"
}

parse_response() {
    RESP_BODY=$(echo "$1" | sed '$d')
    RESP_CODE=$(echo "$1" | tail -1)
}

PAYLOADS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/eip712_payloads.py"
E712_DIR=$(mktemp -d)
trap 'rm -rf "$E712_DIR"' EXIT

# typed_body <kind> <name>: writes the request body for that payload to a file
# (the 20 000-type chain is ~880 KB, past what one argv holds) and prints its path.
typed_body() {
    local f="$E712_DIR/$2.json"
    python3 -I "$PAYLOADS" "$1" "$2" | jq -c '{chain: "ethereum", typed_data: .}' > "$f"
    printf '%s' "$f"
}

curl_post_file() {
    curl -s -w "\n%{http_code}" -X POST -H "Content-Type: application/json" \
        -H @<(printf '%s\n' "Authorization: Bearer $API_KEY") --data-binary @"$2" "${COORDINATOR_URL}$1"
}


# ============================================================================
# Setup
# ============================================================================

echo ""
echo "============================================="
echo " Wallet: EVM signing (EIP-712 / EIP-191 / tx)"
echo "============================================="
echo ""

if ! curl -s "${COORDINATOR_URL}/health" > /dev/null 2>&1; then
    echo -e "${RED}ERROR: Coordinator not running at ${COORDINATOR_URL}${NC}"
    exit 1
fi

echo "Registering new wallet..."
parse_response "$(curl -s -w "\n%{http_code}" -X POST "${COORDINATOR_URL}/register")"
assert_status "200" "$RESP_CODE" "POST /register"
API_KEY=$(echo "$RESP_BODY" | jq -r '.api_key')
WALLET_ID=$(echo "$RESP_BODY" | jq -r '.wallet_id')
echo "  Wallet ID: $WALLET_ID"
echo ""

# ============================================================================
# Test 1: one shared EVM address across all EVM chains
# ============================================================================

echo "1. EVM address derivation (one 0x address across all EVM chains)"
parse_response "$(curl_get "/wallet/v1/address?chain=ethereum")"
assert_status "200" "$RESP_CODE" "GET /address?chain=ethereum"
EVM_ADDR=$(echo "$RESP_BODY" | jq -r '.address')
TOTAL=$((TOTAL + 1))
if [[ "$EVM_ADDR" =~ ^0x[0-9a-fA-F]{40}$ ]]; then
    echo -e "  ${GREEN}PASS${NC} ethereum address is a 0x EOA ($EVM_ADDR)"
    PASSED=$((PASSED + 1))
else
    echo -e "  ${RED}FAIL${NC} ethereum address is not a 0x EOA (got '$EVM_ADDR')"
    FAILED=$((FAILED + 1))
fi
parse_response "$(curl_get "/wallet/v1/address?chain=polygon")"
assert_status "200" "$RESP_CODE" "GET /address?chain=polygon"
assert_equals "$EVM_ADDR" "$(echo "$RESP_BODY" | jq -r '.address')" "polygon address == ethereum address"
parse_response "$(curl_get "/wallet/v1/address?chain=base")"
assert_status "200" "$RESP_CODE" "GET /address?chain=base"
assert_equals "$EVM_ADDR" "$(echo "$RESP_BODY" | jq -r '.address')" "base address == ethereum address"
echo ""

# ONLY=E13 runs test 1 (the wallet's address) and E13 alone.
if [[ -z "$ONLY" ]]; then

# ============================================================================
# Test 2: sign EIP-712 typed data (the canonical "Mail" example)
# ============================================================================

echo "2. POST /wallet/v1/evm/sign-typed-data (EIP-712 v4)"
TYPED_BODY='{
  "chain": "polygon",
  "typed_data": {
    "domain": { "name": "Ether Mail", "version": "1", "chainId": 137, "verifyingContract": "0xcccccccccccccccccccccccccccccccccccccccc" },
    "types": {
      "EIP712Domain": [ {"name":"name","type":"string"}, {"name":"version","type":"string"}, {"name":"chainId","type":"uint256"}, {"name":"verifyingContract","type":"address"} ],
      "Person": [ {"name":"name","type":"string"}, {"name":"wallet","type":"address"} ],
      "Mail": [ {"name":"from","type":"Person"}, {"name":"to","type":"Person"}, {"name":"contents","type":"string"} ]
    },
    "primaryType": "Mail",
    "message": {
      "from": { "name": "Cow", "wallet": "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826" },
      "to": { "name": "Bob", "wallet": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
      "contents": "Hello, Bob!"
    }
  }
}'
parse_response "$(curl_post "/wallet/v1/evm/sign-typed-data" "$TYPED_BODY")"
assert_status "200" "$RESP_CODE" "POST /evm/sign-typed-data"
SIG=$(echo "$RESP_BODY" | jq -r '.signature')
assert_evm_sig "$SIG" "EIP-712 signature shape"
assert_signed_by eip712 "$EVM_ADDR" "$SIG" "$(jq -c '.typed_data' <<<"$TYPED_BODY")" \
    "$(jq -c '.typed_data.message.contents = "Hello, Eve!"' <<<"$TYPED_BODY")" "EIP-712 signature is the wallet's"
echo ""

# ============================================================================
# Test 3: sign EIP-191 personal_sign message
# ============================================================================

echo "3. POST /wallet/v1/evm/sign-message (EIP-191)"
parse_response "$(curl_post "/wallet/v1/evm/sign-message" '{"chain":"polygon","message":"Sign in to Polymarket"}')"
assert_status "200" "$RESP_CODE" "POST /evm/sign-message"
SIG=$(echo "$RESP_BODY" | jq -r '.signature')
assert_evm_sig "$SIG" "EIP-191 signature shape"
assert_signed_by eip191 "$EVM_ADDR" "$SIG" "Sign in to Polymarket" "Sign in to Polymarket!" "EIP-191 signature is the wallet's"
echo ""

# ============================================================================
# Test 4: sign a raw EVM transaction (no-policy wallet ⇒ unrestricted)
# ============================================================================

echo "4. POST /wallet/v1/evm/sign-transaction (serialized unsigned EIP-1559 tx)"
# 0x02 ‖ rlp(chainId, nonce, maxPrio, maxFee, gas, to, value, data, accessList[])
UNSIGNED_TX="0x02e80180843b9aca00851bf08eb00082520894abababababababababababababababababababab8080c0"
# Build the body in a variable (printf) so the `{...,...}` literal can't undergo
# bash brace/word-splitting — same safe pattern as the typed-data body above.
TX_BODY=$(printf '{"chain":"polygon","unsigned_tx":"%s"}' "$UNSIGNED_TX")
parse_response "$(curl_post "/wallet/v1/evm/sign-transaction" "$TX_BODY")"
assert_status "200" "$RESP_CODE" "POST /evm/sign-transaction (no policy ⇒ raw-tx unrestricted)"
SIG=$(echo "$RESP_BODY" | jq -r '.signature')
assert_evm_sig "$SIG" "raw-tx signature shape"
assert_signed_by evmtx "$EVM_ADDR" "$SIG" "$UNSIGNED_TX" "${UNSIGNED_TX%c0}c1" "raw-tx signature is the wallet's"
echo ""

# ============================================================================
# Test 5: sub-keys. A connector's sub-key (`connector.*`) signs only for the
# connector: over the wallet's API key its address is readable and each of the
# three routes refuses it (403). Any other sub-key signs over the same key, as
# its own address.
# ============================================================================

echo "5. Sub-keys: a connector's is not signed for over the API key"
CONNECTOR_SUB="connector.hyperliquid.trading"
parse_response "$(curl_get "/wallet/v1/address?chain=ethereum&sub_path=$CONNECTOR_SUB")"
assert_status "200" "$RESP_CODE" "GET /address of the connector's sub-key"
CONNECTOR_ADDR=$(echo "$RESP_BODY" | jq -r '.address')
TOTAL=$((TOTAL + 1))
lower() { tr '[:upper:]' '[:lower:]' <<<"$1"; }
if [[ "$CONNECTOR_ADDR" =~ ^0x[0-9a-fA-F]{40}$ && "$(lower "$CONNECTOR_ADDR")" != "$(lower "$EVM_ADDR")" ]]; then
    echo -e "  ${GREEN}PASS${NC} the connector's sub-key is an address of its own ($CONNECTOR_ADDR)"
    PASSED=$((PASSED + 1))
else
    echo -e "  ${RED}FAIL${NC} connector sub-key address '$CONNECTOR_ADDR' (wallet $EVM_ADDR)"
    FAILED=$((FAILED + 1))
fi

assert_refused_for_connector() {
    local route="$1" body="$2"
    parse_response "$(curl_post "$route" "$body")"
    assert_status "403" "$RESP_CODE" "POST $route with sub_path=$CONNECTOR_SUB"
    TOTAL=$((TOTAL + 1))
    if grep -q "a connector's sub-key signs only for the connector" <<<"$RESP_BODY"; then
        echo -e "  ${GREEN}PASS${NC} $route names the reason"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} $route answered: $(head -c 200 <<<"$RESP_BODY")"
        FAILED=$((FAILED + 1))
    fi
}
assert_refused_for_connector "/wallet/v1/evm/sign-message" \
    "$(jq -nc --arg p "$CONNECTOR_SUB" '{chain:"polygon",message:"hi",sub_path:$p}')"
assert_refused_for_connector "/wallet/v1/evm/sign-typed-data" \
    "$(jq -c --arg p "$CONNECTOR_SUB" '.sub_path = $p' <<<"$TYPED_BODY")"
assert_refused_for_connector "/wallet/v1/evm/sign-transaction" \
    "$(jq -nc --arg p "$CONNECTOR_SUB" --arg tx "$UNSIGNED_TX" '{chain:"polygon",unsigned_tx:$tx,sub_path:$p}')"

OWN_SUB="trading"
parse_response "$(curl_get "/wallet/v1/address?chain=ethereum&sub_path=$OWN_SUB")"
assert_status "200" "$RESP_CODE" "GET /address of sub-key '$OWN_SUB'"
OWN_ADDR=$(echo "$RESP_BODY" | jq -r '.address')
parse_response "$(curl_post "/wallet/v1/evm/sign-message" "$(jq -nc --arg p "$OWN_SUB" '{chain:"polygon",message:"sub-key",sub_path:$p}')")"
assert_status "200" "$RESP_CODE" "POST /evm/sign-message with sub_path=$OWN_SUB"
SIG=$(echo "$RESP_BODY" | jq -r '.signature')
assert_signed_by eip191 "$OWN_ADDR" "$SIG" "sub-key" "sub-key!" "the '$OWN_SUB' signature is its sub-key's"
echo ""

# ============================================================================
# Test 6 needs the release v0.2.26-1 or later on the network under test.
# Test 6: EIP-712 bounds (keystore-worker/src/eip712.rs). The keystore parses
# `types` under four rules before it hashes anything: every field name of a
# struct is distinct, at most 64 struct types, at most 1024 fields across them,
# and no type name, field name or field type over 256 bytes. Each payload past
# a rule is refused 400 "Invalid EIP-712 typed data: <the rule>", and the same
# shape ON the bound signs and recovers to the wallet — so the rule refuses
# what it names and nothing short of it. A 20 000-type chain (~880 KB, the
# depth collect_deps would follow) is refused, and a sign right after it
# succeeds: the keystore is still answering. Real payloads (Permit2 batch
# witness, Seaport OrderComponents, Safe SafeTx, EIP-2612 Permit) sign and
# recover to the wallet's address; tests/lib/eip712_payloads.py builds them.
#
#   E1  a struct naming a field twice               → 400, "names the field 'amount' more than once"
#   E2  65 struct types (EIP712Domain + 64)          → 400, "at most 64 are accepted"; 64 sign (E2b)
#   E3  1025 fields in all                           → 400, "at most 1024 are accepted"; 1024 sign (E3b)
#   E4  a field type of 257 bytes                    → 400, "has a type 257 bytes long"; 255 signs (E4b)
#   E5  a field name of 257 bytes                    → 400, "has a name 257 bytes long"; 256 signs (E5b)
#   E6  a struct type name of 257 bytes              → 400, "struct type name is 257 bytes long"; 256 signs (E6b)
#   E7  a 20 000-type chain                          → 400, "20001 struct types"; then E8
#   E8  the Mail example signs right after E7        → 200, recovers to the wallet
#   E9  Permit2 PermitBatchWitnessTransferFrom       → 200, recovers to the wallet
#   E10 Seaport OrderComponents                      → 200, recovers to the wallet
#   E11 Safe SafeTx                                  → 200, recovers to the wallet
#   E12 EIP-2612 Permit (USDC)                       → 200, recovers to the wallet
# Each refusal and each signature counts one custody operation of the wallet
# (`custody:evm_sign_typed_data`): this section adds 17 to the fresh wallet's.
# ============================================================================

echo "6. EIP-712 bounds and real payloads (E1–E12)"
# refused <id> <payload> <text>: 400, the keystore's own prefix, and the rule's text.
refused() {
    local id="$1" name="$2" want="$3"
    parse_response "$(curl_post_file "/wallet/v1/evm/sign-typed-data" "$(typed_body limit "$name")")"
    assert_status "400" "$RESP_CODE" "$id $name refused"
    TOTAL=$((TOTAL + 1))
    if grep -qF "Invalid EIP-712 typed data" <<<"$RESP_BODY" && grep -qF "$want" <<<"$RESP_BODY"; then
        echo -e "  ${GREEN}PASS${NC} $id names the rule ($want)"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} $id answered: $(head -c 300 <<<"$RESP_BODY")"
        FAILED=$((FAILED + 1))
    fi
}

# signs <id> <kind> <payload> <jq that changes the message>: 200, and the signature
# recovers to the wallet over this payload and not over the changed one.
signs() {
    local id="$1" kind="$2" name="$3" change="$4" body
    body=$(typed_body "$kind" "$name")
    parse_response "$(curl_post_file "/wallet/v1/evm/sign-typed-data" "$body")"
    assert_status "200" "$RESP_CODE" "$id $name signs"
    [ "$RESP_CODE" = "200" ] || { echo "    answered: $(head -c 300 <<<"$RESP_BODY")"; return 0; }
    SIG=$(echo "$RESP_BODY" | jq -r '.signature')
    assert_signed_by eip712 "$EVM_ADDR" "$SIG" "$(jq -c '.typed_data' "$body")" \
        "$(jq -c ".typed_data | $change" "$body")" "$id $name is the wallet's signature"
}

refused E1 duplicate_field "names the field 'amount' more than once"
refused E2 types_over "at most 64 are accepted"
signs E2b limit types_at '.message.v = "2"'
refused E3 fields_over "at most 1024 are accepted"
signs E3b limit fields_at '.message.f0 = "2"'
refused E4 field_type_over "has a type 257 bytes long"
signs E4b limit field_type_at '.domain = {"name": "x"} | .types.EIP712Domain = [{"name": "name", "type": "string"}]'
refused E5 field_name_over "has a name 257 bytes long"
signs E5b limit field_name_at '.message[(.message | keys[0])] = "2"'
refused E6 type_name_over "struct type name is 257 bytes long"
signs E6b limit type_name_at '.message.v = "2"'

CHAIN_T0=$(date +%s)
refused E7 chain_20000 "types defines 20001 struct types"
echo "    E7 answered in $(( $(date +%s) - CHAIN_T0 )) s ($(wc -c < "$E712_DIR/chain_20000.json" | tr -d ' ') bytes sent)"
parse_response "$(curl_post "/wallet/v1/evm/sign-typed-data" "$TYPED_BODY")"
assert_status "200" "$RESP_CODE" "E8 a sign right after the 20 000-type chain"
if [ "$RESP_CODE" = "200" ]; then
    SIG=$(echo "$RESP_BODY" | jq -r '.signature')
    assert_signed_by eip712 "$EVM_ADDR" "$SIG" "$(jq -c '.typed_data' <<<"$TYPED_BODY")" \
        "$(jq -c '.typed_data.message.contents = "Hello, Eve!"' <<<"$TYPED_BODY")" "E8 the keystore still signs as the wallet"
fi

signs E9 real permit2_batch_witness '.message.nonce = "1993350745823233"'
signs E10 real seaport_order '.message.counter = "1"'
signs E11 real safe_tx '.message.nonce = "8"'
signs E12 real eip2612_permit '.message.nonce = "1"'
echo ""

fi  # ONLY

# ============================================================================
# E13: EIP-712 at every cap at once. 64 struct types, 1024 fields, field names
# and field types of 256 bytes, every type reaching every other, so the
# encodeType of the element type spells out about 540 KB; the message is one
# array of as many elements of that type as fit a ~1.9 MB body
# (tests/lib/eip712_payloads.py `caps`). The keystore computes each typeHash
# once per digest, so the ~150 000 elements cost next to nothing: the request
# takes what a body of the same size and the same types with 10 elements takes
# (E13c, padded with a message key no type names), which is the upload and the
# sign path. Hashing encodeType once per element instead would hash
# elements × encodeType bytes; the suite prints that figure and the time keccak
# takes over it here. Three rounds of E13 and E13c, the medians compared.
#
#   E13  the cap payload                       → 200, recovers to the wallet
#   E13  its median time − E13c's               → under 2 s (the elements' own cost)
#   E13b the same plus a 65th struct type      → 400 "at most 64 are accepted"
# Custody operations of the wallet: 7.
# ============================================================================

if [[ -z "$ONLY" || ",$ONLY," == *",E13,"* ]]; then
    echo "E13. EIP-712 at the caps, with a message of many array elements"
    CAPS="$E712_DIR/caps.json"; CAPS_OVER="$E712_DIR/caps_over.json"; CAPS_PAD="$E712_DIR/caps_pad.json"
    python3 -I "$PAYLOADS" caps 1900000 > "$CAPS"
    jq -c '.typed_data.types["Zx"] = [{"name": "v", "type": "uint256"}]' "$CAPS" > "$CAPS_OVER"
    jq -c '.typed_data.message.items |= .[0:10]' "$CAPS" > "$E712_DIR/caps10.json"
    jq -c --argjson n $(( $(wc -c < "$CAPS") - $(wc -c < "$E712_DIR/caps10.json") - 9 )) \
        '.typed_data.message.pad = ("x" * $n)' "$E712_DIR/caps10.json" > "$CAPS_PAD"
    python3 -I "$PAYLOADS" caps-stats "$CAPS"
    # timed <file> <out> — "<http code> <seconds>"
    timed() {
        curl -s -o "$2" -w '%{http_code} %{time_total}' -X POST -H "Content-Type: application/json" \
            -H @<(printf '%s\n' "Authorization: Bearer $API_KEY") --data-binary @"$1" "${COORDINATOR_URL}/wallet/v1/evm/sign-typed-data"
    }
    median() { python3 -c 'import statistics, sys; print(statistics.median(map(float, sys.argv[1:])))' $1; }
    T_CAPS=""; T_PAD=""; CODES=""
    for _ in 1 2 3; do
        R=$(timed "$CAPS" "$E712_DIR/e13.out"); CODES+="${R% *} "; T_CAPS+="${R#* } "
        R=$(timed "$CAPS_PAD" "$E712_DIR/e13c.out"); CODES+="${R% *} "; T_PAD+="${R#* } "
    done
    R=$(timed "$CAPS_OVER" "$E712_DIR/e13b.out"); CODE_OVER="${R% *}"
    echo "    E13 $(wc -c < "$CAPS" | tr -d ' ') B: ${T_CAPS}s; E13c $(wc -c < "$CAPS_PAD" | tr -d ' ') B, 10 elements: ${T_PAD}s; E13b refused in ${R#* } s; codes ${CODES}${CODE_OVER}"
    assert_equals "200 200 200 200 200 200 " "$CODES" "E13 the cap payload and its 10-element twin are signed, three rounds"
    M_CAPS=$(median "$T_CAPS"); M_PAD=$(median "$T_PAD")
    TOTAL=$((TOTAL + 1))
    if python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) - float(sys.argv[2]) < 2.0 else 1)' "$M_CAPS" "$M_PAD"; then
        echo -e "  ${GREEN}PASS${NC} E13 answered in $M_CAPS s (median), the 10-element twin in $M_PAD s: the elements cost under 2 s (once per element: ≥ 100 s)"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} E13 answered in $M_CAPS s (median), the 10-element twin in $M_PAD s: the elements cost 2 s or more"
        FAILED=$((FAILED + 1))
    fi
    assert_status "400" "$CODE_OVER" "E13b the same body with a 65th struct type is refused"
    TOTAL=$((TOTAL + 1))
    if grep -qF "at most 64 are accepted" "$E712_DIR/e13b.out"; then
        echo -e "  ${GREEN}PASS${NC} E13b names the rule (at most 64 are accepted)"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} E13b answered: $(head -c 300 "$E712_DIR/e13b.out")"
        FAILED=$((FAILED + 1))
    fi
    if grep -q '"signature"' "$E712_DIR/e13.out"; then
        SIG=$(jq -r '.signature' "$E712_DIR/e13.out")
        jq -c '.typed_data' "$CAPS" > "$E712_DIR/caps_td.json"
        jq -c '.typed_data | .message.items |= .[1:]' "$CAPS" > "$E712_DIR/caps_td_changed.json"
        assert_signed_by eip712 "$EVM_ADDR" "$SIG" "@$E712_DIR/caps_td.json" "@$E712_DIR/caps_td_changed.json" \
            "E13 the signature is the wallet's over the whole message"
    fi
    echo ""
fi

# ============================================================================
# Results
# ============================================================================

echo "============================================="
echo -e " Results: ${GREEN}${PASSED} passed${NC}, ${RED}${FAILED} failed${NC}, ${YELLOW}${SKIPPED} skipped${NC} (${TOTAL} total)"
echo "============================================="
[ "$FAILED" -eq 0 ]
