#!/usr/bin/env bash
# Does a vault still get the SAME master? Read-only, any network.
#
# A vault's master is what NEAR MPC derives for (the vault account, the request:
# its derivation path and its domain); the keystore asks for it in a
# `request_master` transaction signed with the vault's TEE key, once per keystore
# start. Every wallet address and every secret key of the vault comes from that
# master. So a locked vault is served by a new keystore exactly as by the old
# one when every `request_master` that MPC answered, before and after, carries
# ONE request and ONE signing key, and that key is the one the keystore derives
# today and the only `request_master` key on the account.
#
# This reads the vault's own transactions and says so. It needs no key of the
# vault and sends nothing. A vault whose history has a single derivation has
# nothing to compare yet; give SINCE_BLOCK to require one from the new keystore.
#
#   NETWORK=testnet ./tests/vault_continuity.sh vault.alice.testnet
#   NETWORK=mainnet ./tests/vault_continuity.sh vault.a.near vault.b.near
#   SINCE_BLOCK=<height>   also require a derivation MPC answered at or after
#                          this block (where a new keystore started serving)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NETWORK="${NETWORK:-testnet}"
source "$SCRIPT_DIR/lib/rpc.sh"
case "$NETWORK" in
  mainnet) TX_API=https://tx.main.fastnear.com; COORDINATOR_URL="${COORDINATOR_URL:-https://api.outlayer.ai}" ;;
  *)       TX_API=https://tx.test.fastnear.com; COORDINATOR_URL="${COORDINATOR_URL:-https://testnet-api.outlayer.ai}" ;;
esac
[[ $# -gt 0 ]] || { echo "usage: NETWORK=<net> $0 <vault account>…" >&2; exit 2; }
echo "RPC: $(rpc_url_public)   transactions: $TX_API   coordinator: $COORDINATOR_URL" >&2

FAILED=0
for VAULT in "$@"; do
  DERIVED=$(curl -sS --max-time 30 -X POST "$COORDINATOR_URL/customer/derive-tee-key" -H 'Content-Type: application/json' \
    -d "{\"vault_account_id\":\"$VAULT\"}" | jq -r '.public_key // empty')
  KEYS=$(curl -sS --max-time 30 "$RPC_URL" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"query\",\"params\":{\"request_type\":\"view_access_key_list\",\"finality\":\"final\",\"account_id\":\"$VAULT\"}}" \
    | jq -c '[.result.keys[]? | {key: .public_key, methods: (if .access_key.permission == "FullAccess" then "FullAccess" else (.access_key.permission.FunctionCall.method_names | join(",")) end)}]')
  STATE=$(curl -sS --max-time 30 "$RPC_URL" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"query\",\"params\":{\"request_type\":\"call_function\",\"finality\":\"final\",\"account_id\":\"$VAULT\",\"method_name\":\"get_state\",\"args_base64\":\"e30=\"}}" \
    | jq -c '.result.result // [] | implode | (try fromjson catch {})')
  VAULT="$VAULT" DERIVED="$DERIVED" KEYS="$KEYS" STATE="$STATE" TX_API="$TX_API" SINCE_BLOCK="${SINCE_BLOCK:-}" python3 -I - <<'EOF' || FAILED=$((FAILED+1))
import base64, json, os, sys, urllib.request
vault, api = os.environ["VAULT"], os.environ["TX_API"]
derived, since = os.environ["DERIVED"], os.environ["SINCE_BLOCK"]
keys, state = json.loads(os.environ["KEYS"] or "[]"), json.loads(os.environ["STATE"] or "{}")
PAGES = 200

def post(path, body):
    req = urllib.request.Request(api + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=60))

# every transaction the vault account signed
hashes, token, truncated = [], None, False
for page_no in range(PAGES):
    body = {"account_id": vault, "is_signer": True}
    if token: body["resume_token"] = token
    page = post("/v0/account", body)
    hashes += [t["transaction_hash"] for t in page.get("account_txs", [])]
    token = page.get("resume_token")
    if not token: break
else:
    truncated = True

# A derivation is a `request_master` that MPC ANSWERED: no receipt of the
# transaction failed, and a receipt run by another account than the vault
# returned a value — the encrypted master.
answered, attempts, malformed = [], 0, 0   # answered: (block, signing key, (path, domain))
for i in range(0, len(hashes), 20):
    for tx in post("/v0/transactions", {"tx_hashes": hashes[i:i + 20]})["transactions"]:
        t = tx["transaction"]
        for action in t["actions"]:
            call = action.get("FunctionCall") if isinstance(action, dict) else None
            if not call or call["method_name"] != "request_master": continue
            attempts += 1
            statuses = [(r["execution_outcome"]["outcome"]["executor_id"], r["execution_outcome"]["outcome"]["status"])
                        for r in tx.get("receipts", [])]
            failed = any("Failure" in st for _, st in statuses)
            mpc_answer = any(who != vault and st.get("SuccessValue") for who, st in statuses)
            if failed or not mpc_answer: continue
            try:
                request = json.loads(base64.b64decode(call["args"]))["request"]
                what = (request["derivation_path"], json.dumps(request["domain_id"]))
            except (ValueError, KeyError, TypeError):
                malformed += 1; continue
            answered.append((tx["execution_outcome"]["block_height"], t["public_key"], what))
answered.sort()

requests, signers = {a[2] for a in answered}, {a[1] for a in answered}
tee = [k["key"] for k in keys if k["methods"] == "request_master"]
unlocked = state.get("unlocked")
problems = []
if truncated: problems.append(f"the account has more than {PAGES} pages of transactions: its history was not read whole")
if malformed: problems.append(f"{malformed} answered request_master call(s) whose request could not be read")
if not answered: problems.append("no request_master that MPC answered: the vault's master was never derived")
if len(requests) > 1: problems.append(f"{len(requests)} different requests (derivation path, domain) — different masters")
if len(signers) > 1: problems.append(f"{len(signers)} different signing keys: {sorted(signers)!r}")
if unlocked is None:
    problems.append("get_state could not be read: is this a vault?")
elif unlocked is False:
    if not derived: problems.append("the coordinator returned no derived key")
    if derived and signers and signers != {derived}: problems.append(f"signed with {sorted(signers)!r}, the keystore derives {derived!r}")
    if derived and tee != [derived]: problems.append(f"the account's request_master keys are {tee!r}, not the keystore's one key {derived!r}")
    if derived and state.get("initial_tee_key") != derived: problems.append(f"initial_tee_key {state.get('initial_tee_key')!r} is not the keystore's key")
if since and not any(a[0] >= int(since) for a in answered): problems.append(f"no derivation at or after block {since}: the new keystore has not served this vault yet")

print(f"\n{vault}")
print(f"  state: {'locked' if unlocked is False else 'UNLOCKED — its parent holds the master' if unlocked else 'unreadable'}"
      f", request_master keys on the account: {len(tee)}")
if answered:
    print(f"  derivations MPC answered: {len(answered)} (blocks {answered[0][0]} … {answered[-1][0]}), other attempts: {attempts - len(answered)}")
    print(f"  requests (path, domain): {len(requests)}   signing keys: {len(signers)}   the keystore derives today: {derived or '?'}")
    if since:
        before = sum(1 for a in answered if a[0] < int(since))
        print(f"  before block {since}: {before}   at or after it: {len(answered) - before}")
if problems:
    for p in problems: print(f"  ✗ {p}")
    sys.exit(1)
if unlocked:
    print("  ✓ while it was served, every derivation used one request and one key")
elif len(answered) == 1:
    print("  ✓ one derivation, under the keystore's key; nothing to compare it with yet")
else:
    print(f"  ✓ {len(answered)} derivations, one request, one key, the keystore's own: the same master each time")
EOF
done
[[ $FAILED -eq 0 ]] || { echo; echo "✗ $FAILED vault(s) not continuous" >&2; exit 1; }
