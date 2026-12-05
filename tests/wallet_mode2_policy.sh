#!/bin/bash
# ============================================================================
# Wallet Integration Tests — Mode 2: a wallet with an approver
#
#   1. Register a wallet and an approver (API key auth)
#   2. Encrypt a policy with limits, a whitelist and an approval threshold
#   3. The wallet's routes answer: policy status, dry-run, withdraw, request
#      status, pending approvals, audit
#
# A policy is in force once it is stored on chain, which this script does not
# do: what a policy enforces is tested by the live suites (`policy_*_e2e.sh`,
# `approval_votes_e2e.sh`, `policy_lock_e2e.sh`).
#
# Prerequisites:
#   - Coordinator running on localhost:8080
#   - Keystore running on localhost:8081
#   - PostgreSQL + Redis running
# ============================================================================

set -euo pipefail

COORDINATOR_URL="${COORDINATOR_URL:-http://localhost:8080}"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
NC='\033[0m'

PASSED=0
FAILED=0
SKIPPED=0
TOTAL=0

# ============================================================================
# Helpers
# ============================================================================

assert_status() {
    local expected="$1"
    local actual="$2"
    local test_name="$3"
    TOTAL=$((TOTAL + 1))
    if [ "$actual" = "$expected" ]; then
        echo -e "  ${GREEN}PASS${NC} $test_name (HTTP $actual)"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} $test_name (expected HTTP $expected, got $actual)"
        FAILED=$((FAILED + 1))
    fi
}

assert_json_field() {
    local json="$1"
    local field="$2"
    local expected="$3"
    local test_name="$4"
    TOTAL=$((TOTAL + 1))
    local actual
    actual=$(echo "$json" | jq -r "$field" 2>/dev/null || echo "PARSE_ERROR")
    if [ "$actual" = "$expected" ]; then
        echo -e "  ${GREEN}PASS${NC} $test_name ($field = $actual)"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} $test_name ($field: expected '$expected', got '$actual')"
        FAILED=$((FAILED + 1))
    fi
}

assert_json_not_empty() {
    local json="$1"
    local field="$2"
    local test_name="$3"
    TOTAL=$((TOTAL + 1))
    local actual
    actual=$(echo "$json" | jq -r "$field" 2>/dev/null || echo "")
    if [ -n "$actual" ] && [ "$actual" != "null" ] && [ "$actual" != "" ]; then
        echo -e "  ${GREEN}PASS${NC} $test_name ($field = ${actual:0:40}...)"
        PASSED=$((PASSED + 1))
    else
        echo -e "  ${RED}FAIL${NC} $test_name ($field is empty or null)"
        FAILED=$((FAILED + 1))
    fi
}

skip_test() {
    local test_name="$1"
    local reason="$2"
    TOTAL=$((TOTAL + 1))
    SKIPPED=$((SKIPPED + 1))
    echo -e "  ${YELLOW}SKIP${NC} $test_name ($reason)"
}

# Build curl with API key for GET requests
curl_get() {
    local api_key="$1"
    local path="$2"
    curl -s -w "\n%{http_code}" \
        -H @<(printf '%s\n' "Authorization: Bearer $api_key") \
        "${COORDINATOR_URL}${path}"
}

# Build curl with API key for POST requests
curl_post() {
    local api_key="$1"
    local path="$2"
    local body="$3"
    local idem_key="${4:-}"
    local extra_headers=()
    if [ -n "$idem_key" ]; then
        extra_headers+=(-H "X-Idempotency-Key: $idem_key")
    fi
    curl -s -w "\n%{http_code}" \
        -X POST \
        -H "Content-Type: application/json" \
        -H @<(printf '%s\n' "Authorization: Bearer $api_key") \
        ${extra_headers[@]+"${extra_headers[@]}"} \
        -d "$body" \
        "${COORDINATOR_URL}${path}"
}

parse_response() {
    local response="$1"
    RESP_BODY=$(echo "$response" | sed '$d')
    RESP_CODE=$(echo "$response" | tail -1)
}

# ============================================================================
# Setup: Register wallets
# ============================================================================

echo ""
echo "============================================="
echo " Wallet Mode 2: User with Policy"
echo "============================================="
echo ""

if ! curl -s "${COORDINATOR_URL}/health" > /dev/null 2>&1; then
    echo -e "${RED}ERROR: Coordinator not running at ${COORDINATOR_URL}${NC}"
    exit 1
fi

# Register wallet (the controlled wallet)
echo "Registering wallet (controller)..."
REGISTER_RESP=$(curl -s -w "\n%{http_code}" -X POST "${COORDINATOR_URL}/register")
parse_response "$REGISTER_RESP"
assert_status "200" "$RESP_CODE" "POST /register (wallet)"
API_KEY=$(echo "$RESP_BODY" | jq -r '.api_key')
WALLET_ID=$(echo "$RESP_BODY" | jq -r '.wallet_id')
echo "  Wallet ID: $WALLET_ID"
echo "  API Key: ${API_KEY:0:10}..."
echo ""

# Register approver (second signer for multisig)
echo "Registering approver (multisig co-signer)..."
REGISTER_RESP=$(curl -s -w "\n%{http_code}" -X POST "${COORDINATOR_URL}/register")
parse_response "$REGISTER_RESP"
assert_status "200" "$RESP_CODE" "POST /register (approver)"
APPROVER_API_KEY=$(echo "$RESP_BODY" | jq -r '.api_key')
APPROVER_WALLET_ID=$(echo "$RESP_BODY" | jq -r '.wallet_id')
echo "  Approver ID: $APPROVER_WALLET_ID"
echo "  API Key: ${APPROVER_API_KEY:0:10}..."
echo ""

# ============================================================================
# Phase A: Policy Encryption
# ============================================================================

echo "=== Phase A: Policy Management ==="
echo ""

# Test 1: Encrypt policy
echo "1. Encrypt policy"
POLICY_BODY=$(cat <<ENDJSON
{
    "wallet_id": "$WALLET_ID",
    "rules": {
        "transaction_types": ["intents_withdraw"],
        "addresses": {
            "mode": "whitelist",
            "list": ["allowed.near", "recipient.near"]
        },
        "limits": {
            "per_transaction": {"native": "5000000000000000000000000"},
            "daily": {"native": "10000000000000000000000000"},
            "hourly": {"native": "3000000000000000000000000"}
        },
        "rate_limit": {"max_per_hour": 5}
    },
    "approval": {
        "above_usd": 100,
        "threshold": {"required": 2}
    },
    "webhook_url": "https://httpbin.org/post"
}
ENDJSON
)
RESP=$(curl -s -w "\n%{http_code}" -X POST \
    -H "Content-Type: application/json" \
    -d "$POLICY_BODY" \
    "${COORDINATOR_URL}/wallet/v1/encrypt-policy")
parse_response "$RESP"
assert_status "200" "$RESP_CODE" "POST /encrypt-policy"
if [ "$RESP_CODE" = "200" ]; then
    assert_json_not_empty "$RESP_BODY" ".encrypted_base64" "encrypted policy returned"
    ENCRYPTED_POLICY=$(echo "$RESP_BODY" | jq -r '.encrypted_base64')
    echo "  Encrypted policy: ${ENCRYPTED_POLICY:0:40}..."
    HAS_POLICY=true
else
    HAS_POLICY=false
    echo -e "  ${YELLOW}Policy encryption failed — subsequent tests may be limited${NC}"
fi
echo ""

# ============================================================================
# Phase B: Policy status and dry-run
# ============================================================================

echo "=== Phase B: Policy status and dry-run ==="
echo ""

# Test 3: Get policy
echo "3. Get policy status"
parse_response "$(curl_get "$API_KEY" "/wallet/v1/policy")"
assert_status "200" "$RESP_CODE" "GET /policy"
echo ""

# Test 4: Dry-run within limits, whitelisted address
echo "4. Dry-run: within limits, whitelisted address"
DRYRUN_OK='{"chain":"near","to":"allowed.near","amount":"1000000000000000000000000"}'
parse_response "$(curl_post "$API_KEY" "/wallet/v1/intents/withdraw/dry-run" "$DRYRUN_OK" "dryrun-ok-$(date +%s%N)")"
assert_status "200" "$RESP_CODE" "POST /withdraw/dry-run (within limits)"
assert_json_field "$RESP_BODY" ".would_succeed" "true" "would_succeed=true (within limits)"
echo ""

# ============================================================================
# Phase C: Withdrawal
# ============================================================================

echo "=== Phase C: Withdrawal ==="
echo ""

# Test 7: Withdrawal
echo "7. Withdrawal"
WITHDRAW_BODY='{"chain":"near","to":"allowed.near","amount":"1000000000000000000000000"}'
parse_response "$(curl_post "$API_KEY" "/wallet/v1/intents/withdraw" "$WITHDRAW_BODY" "wd-small-$(date +%s%N)")"
assert_status "200" "$RESP_CODE" "POST /withdraw"
SMALL_REQUEST_ID=$(echo "$RESP_BODY" | jq -r '.request_id')
SMALL_STATUS=$(echo "$RESP_BODY" | jq -r '.status')
echo "  request_id=$SMALL_REQUEST_ID status=$SMALL_STATUS"
echo ""

# Test 8: Check request status
echo "8. Check request status"
if [ -n "$SMALL_REQUEST_ID" ] && [ "$SMALL_REQUEST_ID" != "null" ]; then
    parse_response "$(curl_get "$API_KEY" "/wallet/v1/requests/$SMALL_REQUEST_ID")"
    assert_status "200" "$RESP_CODE" "GET /requests/{id}"
else
    skip_test "GET /requests/{id}" "no request_id"
fi
echo ""

# Test 9: Get pending approvals
echo "9. Get pending approvals"
parse_response "$(curl_get "$API_KEY" "/wallet/v1/pending_approvals")"
assert_status "200" "$RESP_CODE" "GET /pending_approvals"
PENDING_COUNT=$(echo "$RESP_BODY" | jq '.approvals | length' 2>/dev/null || echo "0")
echo "  Pending approvals: $PENDING_COUNT"
echo ""

# ============================================================================
# Phase E: Audit log
# ============================================================================

echo "=== Phase E: Audit Log ==="
echo ""

# Test 16: the audit log answers
echo "16. Audit log"
parse_response "$(curl_get "$API_KEY" "/wallet/v1/audit")"
assert_status "200" "$RESP_CODE" "GET /audit"
echo ""

# ============================================================================
# Summary
# ============================================================================

echo "============================================="
echo "Results: $PASSED/$TOTAL passed, $FAILED failed"
if [ "$SKIPPED" -gt 0 ]; then
    echo "Skipped: $SKIPPED"
fi
if [ "$FAILED" -eq 0 ]; then
    echo -e "${GREEN}All tests passed!${NC}"
else
    echo -e "${RED}$FAILED test(s) failed${NC}"
    exit 1
fi
echo ""
