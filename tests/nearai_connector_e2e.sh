#!/usr/bin/env bash
#
# The NEAR AI connector (connectors/nearai-connector) on testnet, through both
# doors: the enclave key, the envelopes, every refusal, the caller gate, the
# secret row's condition and the manifest of the active version.
#
# ── THE RULE OF THIS SUITE: NO MODEL IS ASKED, NO NEAR AI MONEY IS SPENT ─────
# No call here may reach the point where the connector contacts
# cloud-api.near.ai. In the connector's `answer()` the order is: parse the
# opened request → read NEARAI_API_KEY from the run's environment → build the
# body → fetch NEAR AI's attestation report → chat. Every `ask` below is
# refused before the network, one of three ways: it does not open, or it names
# no `secrets_ref` (the key is absent from the run), or the request fails
# `Request::parse`. The suite holds itself to it:
#   * an `ask` is never sent with a `secrets_ref`: `no_key_guard` stops the
#     suite (exit 2) before such a body leaves this machine;
#   * the one row that names a secret row (N8) sends `enclave_key`, which has
#     no network path at all, and only after reading on chain that the row's
#     condition does not admit the caller — otherwise it SKIPS;
#   * every answer is read by `never_answered`: an `ask` that came back
#     `success: true`, or a receipt that opens to `"outcome": "answered"`,
#     fails the suite loudly and stops it on the spot (exit 2). The last row,
#     N10, states the count.
#
# Rows:
#   N1  `enclave_key` over HTTPS: 200, a 33-byte compressed secp256k1 key that
#       the sealing tool accepts as a point; the same key on a second call; the
#       answer's `attestation_url` is `/attestations/by-call/{call_id}` and its
#       record names the active version's hash, the project and the caller
#   N2  the same caller on chain (`request_execution`, a Project source) gets
#       the SAME key as over HTTPS; $OTHER gets a different one, and its own
#       key is also the same through both doors
#   N3  `ask` with no `secrets_ref`, over HTTPS: the call completes,
#       `success: false`, the fixed open sentence, and `output.sealed` opens
#       with the reply secret to a receipt of format outlayer-nearai-receipt/1,
#       outcome `refused`, a reason naming NEARAI_API_KEY, `caller` = the
#       payment key's owner, `call_id` = the call's id, exactly 1024 bytes,
#       whose sha256 is `receipt_digest`. The same on chain: `caller` is the
#       signer and `call_id` is null (a run on chain has no call id)
#   N4  two other refusals (`max_tokens: 0`; a conversation ending with the
#       assistant) are sealed too, both 1024 bytes, each reason inside; the
#       open outputs of the two, and of N3's, are byte-identical apart from
#       `receipt_digest` and `sealed`, and the three envelopes are one length
#   N5  refusals said in the open, before a reply key is known, each with its
#       sentence and no `output`: `sealed` not base64; a blob that does not
#       open; a request sealed for $CALLER sent by $OTHER; an opened request
#       that is not JSON, names no `reply_pubkey`, or names one that is not
#       hex / not 33 or 65 bytes / not a point
#   N6  the input's shape, and who refuses it: `op` for `operation` and a
#       missing operation — the platform, before any run (status failed, no
#       attestation); an unknown operation, a member beside `sealed`, `ask`
#       with no `sealed`, `enclave_key` with one — the connector, in a run
#   N7  `callers`: a call relayed by $RELAY_CONTRACT is refused before
#       anything runs, with the manifest's sentence
#   N8  a `secrets_ref` naming a row the caller may not read
#       ($ROW_OWNER/$ROW_PROFILE): refused by the platform with the
#       access-condition error, no run
#   N9  the manifest in the active version's bytes (the coordinator's public
#       describe endpoint when it serves this connector, else the
#       `outlayer.manifest` section of the wasm the version names, checked
#       against its hash): exactly two operations, four hosts, `callers`
#       {"contract":"deny","meta_tx":"allow"}, one encryption key `inbox`
#   N10 no call of this run was answered by a model
#
# Needs: CALLER and OTHER (default outlayer-alice.testnet / outlayer-bob.testnet,
# keys in the legacy keychain); their payment keys ALICE_PAYMENT_KEY and
# BOB_PAYMENT_KEY and RELAY_CONTRACT, from the environment or from
# .env.testnet-keys at the repo root; near, jq, curl, cargo, python3, shasum.
# The RPC is keyed through tests/lib/rpc.sh. The envelopes are made by the
# connector's own example (`examples/envelope.rs`), built on --apply.
#
# Money: ~21 HTTPS calls at the base fee and 4 on-chain runs at $DEPOSIT (a
# refused or tiny run keeps the base fee and refunds the rest). Nothing at
# NEAR AI.
#
# Run:
#   ./tests/nearai_connector_e2e.sh            # dry run: what it would do, and the fixture's state
#   ./tests/nearai_connector_e2e.sh --apply

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/hos_common.sh"   # NETWORK, CONTRACT_ID, keyed RPC_URL, COORDINATOR_URL, pass/fail/skip/verdict, throttle

APPLY=false
[[ "${1:-}" == "--apply" ]] && APPLY=true

CALLER="${CALLER:-outlayer-alice.testnet}"
OTHER="${OTHER:-outlayer-bob.testnet}"
PROJECT="${PROJECT:-connectors.outlayer.testnet/nearai}"
ROW_OWNER="${ROW_OWNER:-zavodil2.testnet}"
ROW_PROFILE="${ROW_PROFILE:-nearai}"
DEPOSIT="${DEPOSIT:-0.1 NEAR}"
CONN_DIR="$REPO_ROOT/connectors/nearai-connector"
LOCAL_WASM="$CONN_DIR/target/wasm32-wasip2/release/nearai-connector.wasm"
ENVELOPE="$CONN_DIR/target/debug/examples/envelope"
KEYS_FILE="$REPO_ROOT/.env.testnet-keys"
MODEL="deepseek-ai/DeepSeek-V4.1-Flash-1017"
OPEN_SENTENCE='the request was not answered; the reason is in the receipt, sealed to its `reply_pubkey`'
NOT_OPENED="the request does not open with this enclave's key"

# A value of the keys file, read in a subshell so the rest of that file never
# enters this process; one already in the environment wins.
from_keys() { # from_keys <VARIABLE>
  [[ -n "${!1:-}" ]] && { printf '%s' "${!1}"; return 0; }
  [[ -r "$KEYS_FILE" ]] || return 0
  ( set -a; source "$KEYS_FILE" >/dev/null 2>&1; set +a; printf '%s' "${!1:-}" )
}
ALICE_PAYMENT_KEY="$(from_keys ALICE_PAYMENT_KEY)"
BOB_PAYMENT_KEY="$(from_keys BOB_PAYMENT_KEY)"
RELAY_CONTRACT="$(from_keys RELAY_CONTRACT)"

WORK=$(mktemp -d -t nearai_connector_e2e.XXXXXX)
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

# ── the rule, enforced ───────────────────────────────────────────────────────

ANSWERED=0
ASKS=0

# Before anything is sent: a body that names a secret row and is not
# `enclave_key` does not leave this machine.
no_key_guard() { # no_key_guard <operation> <has-secrets-ref: true|false>
  if [[ "$2" == true && "$1" != "enclave_key" ]]; then
    printf '\033[31m✗ SUITE BUG: an `%s` naming a secrets_ref was about to be sent. Stopped: this suite never gives a run a NEAR AI key.\033[0m\n' "$1" >&2
    exit 2
  fi
}

answered_stop() { # answered_stop <where>
  ANSWERED=$((ANSWERED + 1))
  fail "$1 — A MODEL ANSWERED. A call of this suite reached NEAR AI and spent the key's money; the suite's rule is broken. Stopping."
  verdict "nearai connector"
  exit 2
}

# After every answer: an `ask` that succeeded is an answered call, whatever
# else the row was about. <envelope> is the connector's own JSON.
never_answered() { # never_answered <row> <envelope-json>
  [[ "$(jq -r 'select(type=="object") | (.operation // "") + "/" + ((.success // false) | tostring)' <<<"${2:-null}" 2>/dev/null)" == "ask/true" ]] \
    && answered_stop "$1"
  return 0
}

# ── chain ────────────────────────────────────────────────────────────────────

# The keyed RPC URL reaches curl on stdin (a config line written by a shell
# builtin), never on a command line.
rpc_post() { # rpc_post <json-body>
  printf 'url = "%s"\n' "$RPC_URL" | curl -sS --max-time 45 -K - -X POST \
    -H 'Content-Type: application/json' --data-binary "$1" 2>/dev/null
}
view() { # view <account> <method> <args-json> — the decoded result, or empty
  rpc_post "$(jq -nc --arg a "$1" --arg m "$2" --arg g "$(printf '%s' "$3" | base64 | tr -d '\n')" \
    '{jsonrpc:"2.0",id:1,method:"query",params:{request_type:"call_function",finality:"final",account_id:$a,method_name:$m,args_base64:$g}}')" \
    | jq -r 'if .result.result then (.result.result | implode) else empty end' 2>/dev/null
}
sha_of() { shasum -a 256 "$1" | cut -d' ' -f1; }

call_on() { # call_on <signer> <receiver> <method> <args-json> — the CLI's transcript (never printed)
  local out try
  # A transaction refused before it reached a block (expired, or its nonce
  # taken) changed nothing: it is sent again rather than read as an answer.
  for try in 1 2 3; do
    out=$(near contract call-function as-transaction "$2" "$3" json-args "$4" \
      prepaid-gas '300.0 Tgas' attached-deposit "$DEPOSIT" sign-as "$1" network-config "$NETWORK" sign-with-legacy-keychain send 2>&1)
    grep -qE 'Transaction has expired|InvalidNonce|must be account\[access_key\]\.nonce' <<<"$out" || break
    sleep 3
  done
  printf '%s\n' "$out"
}

exec_args() { # exec_args <input-json>
  local op; op=$(jq -r '.operation // ""' <<<"$1" 2>/dev/null)
  no_key_guard "$op" false
  jq -nc --arg p "$PROJECT" --arg i "$1" \
    '{source:{Project:{project_id:$p}}, input_data:$i, response_format:"Json",
      resource_limits:{max_instructions:10000000000,max_memory_mb:128,max_execution_seconds:60}}'
}

# One run on chain. RUN_OK is the completion event's `success` (true / false /
# absent), RUN_ERR its error, RUN_OUT the connector's own envelope: the value
# some receipt of the transaction returned (the transaction's own on a direct
# call, a receipt inside it through the relay).
RUN_OK=""; RUN_ERR=""; RUN_OUT=""
chain_run() { # chain_run <row> <signer> <receiver> <method> <input-json>
  local row=$1 signer=$2 out tx ev="" logs="" i
  out=$(call_on "$signer" "$3" "$4" "$(exec_args "$5")")
  tx=$(grep -oE 'Transaction ID: *[1-9A-HJ-NP-Za-km-z]{40,50}' <<<"$out" | grep -oE '[1-9A-HJ-NP-Za-km-z]{40,50}' | head -1)
  RUN_OK=absent; RUN_ERR=""; RUN_OUT=""
  if [[ -z "$tx" ]]; then RUN_ERR="no transaction: $(near_why "$out" | head -c 240)"; return 0; fi
  for i in $(seq 1 30); do
    logs=$(rpc_post "$(jq -nc --arg t "$tx" --arg s "$signer" \
      '{jsonrpc:"2.0",id:1,method:"tx",params:{tx_hash:$t,sender_account_id:$s,wait_until:"FINAL"}}')")
    ev=$(jq -r '[.result.receipts_outcome[]?.outcome.logs[]?] | join("\n")' <<<"$logs" 2>/dev/null \
      | grep -o 'EVENT_JSON:.*execution_completed.*' | sed 's/^EVENT_JSON://' | head -1)
    [[ -n "$ev" ]] && break
    jq -e '[.result.receipts_outcome[]?.outcome.status | select(type=="object" and has("Failure"))] | length > 0' <<<"$logs" >/dev/null 2>&1 && break
    sleep 6
  done
  RUN_OUT=$(jq -r '[.result.status.SuccessValue?, (.result.receipts_outcome[]? | .outcome.status.SuccessValue?)] | .[] | select(. != null and . != "")' \
    <<<"$logs" 2>/dev/null | while read -r b; do printf '%s' "$b" | base64 --decode 2>/dev/null; echo; done \
    | jq -c 'if type=="string" then (fromjson? // .) else . end | select(type=="object" and has("operation") and has("success"))' 2>/dev/null | head -1)
  never_answered "$row" "$RUN_OUT"
  if [[ -z "$ev" ]]; then
    RUN_ERR=$( { near_why "$out"; jq -r '.result.receipts_outcome[]?.outcome.status.Failure? // empty | tostring' <<<"$logs" 2>/dev/null | head -2; } | tr '\n' ' ' | head -c 300)
    return 0
  fi
  RUN_OK=$(jq -r '.data[0] | if has("success") then (.success|tostring) else "absent" end' <<<"$ev" 2>/dev/null)
  RUN_ERR=$(jq -r '.data[0].error_message // ""' <<<"$ev" 2>/dev/null)
}
direct()  { chain_run "$1" "$2" "$CONTRACT_ID" request_execution "$3"; }   # direct <row> <signer> <input-json>
relayed() { chain_run "$1" "$2" "$RELAY_CONTRACT" relay "$3"; }           # relayed <row> <signer> <input-json>

# ── HTTPS ────────────────────────────────────────────────────────────────────

# One call. The payment key goes to curl as a config line on stdin, never a
# command line; the body through a file of this run's own directory. Leaves
# HTTP_CODE (`000` when nothing answered), ANS (the coordinator's answer),
# CALL_ID, STATUS, TOP_ERR (the coordinator's own error) and ENV (the
# connector's envelope, when a run made one).
HTTP_CODE=""; ANS=""; CALL_ID=""; STATUS=""; TOP_ERR=""; ENV=""
https_call() { # https_call <row> <payment-key> <body-json>
  local row=$1 key=$2 raw op ref
  op=$(jq -r '.input.operation? // ""' <<<"$3" 2>/dev/null)
  ref=$(jq -r 'if type=="object" and has("secrets_ref") then "true" else "false" end' <<<"$3" 2>/dev/null)
  no_key_guard "$op" "${ref:-true}"
  [[ "$op" == "ask" ]] && ASKS=$((ASKS + 1))
  throttle
  printf '%s' "$3" > "$WORK/body.json"
  key=${key//\\/\\\\}; key=${key//\"/\\\"}
  raw=$(printf 'header = "X-Payment-Key: %s"\nheader = "Content-Type: application/json"\n' "$key" \
    | curl -sS --max-time 120 -w '\nHTTP:%{http_code}' -K - -X POST "$COORDINATOR_URL/call/$PROJECT" --data-binary "@$WORK/body.json" 2>/dev/null)
  HTTP_CODE=${raw##*HTTP:}; ANS=${raw%$'\n'HTTP:*}
  CALL_ID=$(jq -r '.call_id // ""' <<<"$ANS" 2>/dev/null)
  STATUS=$(jq -r '.status // ""' <<<"$ANS" 2>/dev/null)
  TOP_ERR=$(jq -r '.error // .message // ""' <<<"$ANS" 2>/dev/null)
  ENV=$(jq -c '.output | if type=="string" then (fromjson? // .) else . end | select(type=="object")' <<<"$ANS" 2>/dev/null)
  never_answered "$row" "$ENV"
}
input_call() { https_call "$1" "$2" "$(jq -nc --argjson i "$3" '{input:$i}')"; }   # input_call <row> <key> <input-json>
ask_call()   { input_call "$1" "$2" "$(jq -nc --arg s "$3" '{operation:"ask", sealed:$s}')"; }   # ask_call <row> <key> <sealed-base64>
env_field()  { jq -r "$1 | if . == null then \"\" else tostring end" <<<"${ENV:-null}" 2>/dev/null; }
why_https()  { printf 'HTTP %s, status %s: %s' "$HTTP_CODE" "${STATUS:-none}" "$( { [[ -n "$TOP_ERR" ]] && printf '%s' "$TOP_ERR" || env_field .error; } | head -c 260)"; }

# ── envelopes ────────────────────────────────────────────────────────────────

REPLY_KEY_FILE="$WORK/reply.key"   # a throwaway secp256k1 secret of this run, read by the tool from the file
REPLY_PUB=""
seal_to() { printf '%s' "$2" | "$ENVELOPE" seal "$1" 2>/dev/null; }   # seal_to <pubkey-hex> <plaintext> → base64
request() { # request [jq filter over the plain request] — a request no model is asked with unless a key is in the run
  jq -nc --arg m "$MODEL" --arg k "$REPLY_PUB" \
    '{model:$m, messages:[{role:"user", content:"nearai e2e: refused before any network call"}], max_tokens:16, reply_pubkey:$k}' \
    | jq -c "${1:-.}"
}

# Open a sealed receipt into $WORK/<name>.receipt. Stops the suite on an
# answered one. Returns 1 when it does not open with the reply secret.
open_receipt() { # open_receipt <row> <sealed-base64> <name>
  local file="$WORK/$3.receipt"
  printf '%s' "$2" | "$ENVELOPE" open "@$REPLY_KEY_FILE" > "$file" 2>/dev/null || { rm -f "$file"; return 1; }
  [[ "$(jq -r '.outcome // ""' "$file" 2>/dev/null)" == "answered" ]] && answered_stop "$1"
  return 0
}
rc() { jq -r "$2 | if . == null then \"null\" else tostring end" "$WORK/$1.receipt" 2>/dev/null; }   # rc <name> <jq path>

# A refusal sealed to the reply key, judged whole. <envelope> is the
# connector's JSON, from either door.
sealed_refusal() { # sealed_refusal <row> <envelope-json> <name> <reason-regex> <caller> <call-id | null>
  local row=$1 env=$2 name=$3 bad=0 sealed digest len
  [[ "$(jq -r '.success | tostring' <<<"$env" 2>/dev/null)" == "false" ]] || { fail "$row — success is not false: $(head -c 200 <<<"$env")"; return 1; }
  [[ "$(jq -r '.error // ""' <<<"$env")" == "$OPEN_SENTENCE" ]] \
    && pass "$row — the open output says only that there is a sealed reason" \
    || { fail "$row — the open sentence is '$(jq -r '.error // ""' <<<"$env" | head -c 200)'"; bad=1; }
  sealed=$(jq -r '.output.sealed // ""' <<<"$env"); digest=$(jq -r '.output.receipt_digest // ""' <<<"$env")
  if ! open_receipt "$row" "$sealed" "$name"; then
    fail "$row — output.sealed (${#sealed} base64 chars) does not open with the reply secret"; return 1
  fi
  len=$(wc -c < "$WORK/$name.receipt" | tr -d ' ')
  [[ "$len" == 1024 ]] && pass "$row — the receipt is exactly 1024 bytes" || { fail "$row — the receipt is $len bytes, not 1024"; bad=1; }
  [[ "$(sha_of "$WORK/$name.receipt")" == "$digest" ]] && pass "$row — receipt_digest is the sha256 of the opened receipt" \
    || { fail "$row — receipt_digest '$digest' is not the sha256 of the opened receipt"; bad=1; }
  [[ "$(rc "$name" .format)/$(rc "$name" .outcome)" == "outlayer-nearai-receipt/1/refused" ]] \
    && pass "$row — format outlayer-nearai-receipt/1, outcome refused" \
    || { fail "$row — format '$(rc "$name" .format)', outcome '$(rc "$name" .outcome)'"; bad=1; }
  grep -qE "$4" <<<"$(rc "$name" .reason)" && pass "$row — the reason, inside: $(rc "$name" .reason | head -c 110)" \
    || { fail "$row — the reason does not match /$4/: $(rc "$name" .reason | head -c 240)"; bad=1; }
  [[ "$(rc "$name" .caller)" == "$5" ]] && pass "$row — caller is $5" || { fail "$row — caller is '$(rc "$name" .caller)', not $5"; bad=1; }
  [[ "$(rc "$name" .call_id)" == "$6" ]] && pass "$row — call_id is $6" || { fail "$row — call_id is '$(rc "$name" .call_id)', not $6"; bad=1; }
  [[ "$(rc "$name" '.salt | length')" == 64 ]] || { fail "$row — the salt is not 32 bytes of hex"; bad=1; }
  return $bad
}

# A refusal said in the open by the connector: a run, `success: false`, the
# sentence, and no `output`.
open_refusal() { # open_refusal <row> <sentence, a fixed string>
  if [[ "$HTTP_CODE" != 200 || "$STATUS" != completed ]]; then fail "$1 — no run answered ($(why_https))"; return 1; fi
  if [[ "$(env_field .success)" != "false" ]]; then fail "$1 — success is '$(env_field .success)': $(head -c 200 <<<"$ENV")"; return 1; fi
  if ! grep -qF -- "$2" <<<"$(env_field .error)"; then fail "$1 — the sentence is '$(env_field .error | head -c 240)', expected '$2'"; return 1; fi
  if [[ "$(jq -r 'has("output")' <<<"$ENV")" != "false" ]]; then fail "$1 — refused in the open, yet there is an output: $(jq -c '.output' <<<"$ENV" | head -c 200)"; return 1; fi
  pass "$1 — the connector, in the open, nothing sealed: $(env_field .error | head -c 120)"
}

# A refusal the platform makes before any run: the call failed, the sentence
# is the coordinator's, and there is no envelope and no attestation.
platform_refusal() { # platform_refusal <row> <sentence, a fixed string>
  if [[ "$STATUS" == completed || -n "$ENV" ]]; then fail "$1 — a run answered: $(head -c 240 <<<"${ENV:-$ANS}")"; return 1; fi
  if ! grep -qF -- "$2" <<<"$TOP_ERR"; then fail "$1 — not the expected refusal ($(why_https))"; return 1; fi
  if [[ -n "$(jq -r '.attestation_url // empty' <<<"$ANS" 2>/dev/null)" ]]; then fail "$1 — refused before a run, yet the answer names an attestation"; return 1; fi
  pass "$1 — the platform, before any run (HTTP $HTTP_CODE, status ${STATUS:-none}): $(head -c 130 <<<"$TOP_ERR")"
}

have() { # have <row> <VARIABLE…> — SKIP the row when one is unset
  local row=$1 v; shift
  for v in "$@"; do
    [[ -n "${!v:-}" ]] && continue
    skip "$row needs $v"
    return 1
  done
  return 0
}

# ── preflight ────────────────────────────────────────────────────────────────

note "RPC: $(rpc_url_public)"
for tool in jq curl near cargo python3 shasum base64; do
  command -v "$tool" >/dev/null || { echo "✗ missing $tool" >&2; exit 1; }
done
for acct in "$CALLER" "$OTHER"; do
  [[ "$acct" != zavodil* ]] || { echo "✗ $acct: suites run as outlayer-alice/bob/…, never as a zavodil account" >&2; exit 1; }
done
[[ "$CALLER" != "$OTHER" ]] || { echo "✗ OTHER must be another account than CALLER" >&2; exit 1; }
CREDS_DIR="$HOME/.near-credentials/$NETWORK"
for acct in "$CALLER" "$OTHER"; do
  [[ -f "$CREDS_DIR/$acct.json" ]] && continue
  [[ "$APPLY" == true ]] && { echo "✗ no key in $CREDS_DIR for $acct" >&2; exit 1; }
  warn "no key in $CREDS_DIR for $acct — --apply will stop here"
done
# A payment key is `<owner>:<nonce>:<secret>`: the owner is printed, the rest never.
for pair in "ALICE_PAYMENT_KEY:$CALLER" "BOB_PAYMENT_KEY:$OTHER"; do
  var=${pair%%:*}; who=${pair#*:}; val=${!var}
  if [[ -z "$val" ]]; then
    [[ "$APPLY" == true ]] && : "${val:?$var is not set: export it, or put it in $KEYS_FILE}"
    warn "$var is not set (environment or $KEYS_FILE) — --apply will stop here"
  elif [[ "${val%%:*}" != "$who" ]]; then
    echo "✗ $var is a key of '${val%%:*}', not of $who" >&2; exit 1
  else
    note "$var: present (${#val} chars), owner $who"
  fi
done

PROJECT_JSON=$(view "$CONTRACT_ID" get_project "$(jq -nc --arg p "$PROJECT" '{project_id:$p}')")
ACTIVE=$(jq -r '.active_version // empty' <<<"$PROJECT_JSON" 2>/dev/null)
[[ "$ACTIVE" =~ ^[0-9a-f]{64}$ ]] || { echo "✗ $PROJECT has no active version on $CONTRACT_ID (the chain read gave '${ACTIVE:-nothing}')" >&2; exit 1; }
note "$PROJECT: active version $ACTIVE"
if [[ -f "$LOCAL_WASM" ]]; then
  LOCAL_HASH=$(sha_of "$LOCAL_WASM")
  if [[ "$LOCAL_HASH" == "$ACTIVE" ]]; then note "the local build is the active version"
  else warn "the local build is $LOCAL_HASH, not the active version: the rows below judge what is published, not this tree (the hash depends on where the repository is checked out)"; fi
else
  note "no local build ($CONN_DIR/build.sh makes one); the rows judge the active version"
fi

RELAY_WHY=""
if [[ -z "$RELAY_CONTRACT" ]]; then
  RELAY_WHY="RELAY_CONTRACT is not set (environment or $KEYS_FILE)"
else
  target=$(view "$RELAY_CONTRACT" outlayer '{}' | jq -r 'select(type == "string")' 2>/dev/null)
  [[ "$target" == "$CONTRACT_ID" ]] || RELAY_WHY="$RELAY_CONTRACT does not relay to $CONTRACT_ID (its outlayer(): '${target:-unreadable}')"
fi
[[ -z "$RELAY_WHY" ]] && note "N7: $RELAY_CONTRACT relays to $CONTRACT_ID" || warn "N7 will SKIP: $RELAY_WHY"

# The row N8 names: its condition as the chain reports it. `refuses` only for
# a whitelist that does not hold the caller; anything else is not run.
ROW_JSON=$(view "$CONTRACT_ID" get_secrets "$(jq -nc --arg p "$PROJECT" --arg pr "$ROW_PROFILE" --arg o "$ROW_OWNER" \
  '{accessor:{Project:{project_id:$p}}, profile:$pr, owner:$o}')")
ROW_STATE=$(jq -r --arg c "$CALLER" 'if . == null then "missing"
  elif (.access | type) == "object" and (.access | has("Whitelist")) and ((.access.Whitelist.accounts // []) | index($c) | not) then "refuses"
  else "may-admit" end' <<<"${ROW_JSON:-null}" 2>/dev/null)
ROW_ACCESS=$(jq -c '.access // null' <<<"${ROW_JSON:-null}" 2>/dev/null | head -c 200)
case "${ROW_STATE:-unreadable}" in
  refuses)   note "N8: the row $ROW_OWNER/$ROW_PROFILE admits $ROW_ACCESS, not $CALLER" ;;
  missing)   warn "N8 will SKIP: no row $ROW_OWNER/$ROW_PROFILE under $PROJECT" ;;
  may-admit) warn "N8 will SKIP: the row's condition is $ROW_ACCESS, which may admit $CALLER — naming it could hand a run the key" ;;
  *)         warn "N8 will SKIP: the row could not be read"; ROW_STATE=unreadable ;;
esac

if [[ "$APPLY" != true ]]; then
  log "dry run — nothing is built, signed or called"
  sed -n '3,/^$/p' "$0" >&2
  [[ -x "$ENVELOPE" ]] && note "the sealing tool is built: $ENVELOPE" || note "the sealing tool is not built yet (--apply builds $CONN_DIR/examples/envelope.rs)"
  echo "  Pass --apply to run." >&2
  exit 0
fi

log "build the sealing tool"
(cd "$CONN_DIR" && CARGO_PROFILE_DEV_DEBUG=0 cargo build --quiet --locked --example envelope >/dev/null 2>&1) && [[ -x "$ENVELOPE" ]] \
  || { echo "✗ cargo build --example envelope failed in $CONN_DIR" >&2; exit 1; }
REPLY_PUB=$("$ENVELOPE" keygen "$REPLY_KEY_FILE" | awk '$1=="public"{print $2}')
[[ "$REPLY_PUB" =~ ^0[23][0-9a-f]{64}$ ]] || { echo "✗ the sealing tool made no reply key" >&2; exit 1; }
note "reply key of this run: $REPLY_PUB"

# ── N1 the enclave key over HTTPS ────────────────────────────────────────────

log "N1 enclave_key over HTTPS"
input_call "N1" "$ALICE_PAYMENT_KEY" '{"operation":"enclave_key"}'
KEY_CALLER=$(env_field .output.enclave_pubkey)
N1_CALL=$CALL_ID; N1_ATT=$(jq -r '.attestation_url // ""' <<<"$ANS" 2>/dev/null)
if [[ "$HTTP_CODE" == 200 && "$STATUS" == completed && "$(env_field .success)" == "true" && "$KEY_CALLER" =~ ^0[23][0-9a-f]{64}$ ]]; then
  pass "N1a 200, a 33-byte compressed key: $KEY_CALLER"
else
  fail "N1a no enclave key ($(why_https)): $(head -c 200 <<<"$ENV")"
  note "without the enclave key nothing can be sealed: the rest is not run"
  verdict "nearai connector"; exit $?
fi
[[ -n "$(seal_to "$KEY_CALLER" probe)" ]] && pass "N1a the key is a point on secp256k1: the tool seals to it" \
  || fail "N1a the sealing tool refuses the key as a secp256k1 public key"
input_call "N1" "$ALICE_PAYMENT_KEY" '{"operation":"enclave_key"}'
[[ "$(env_field .output.enclave_pubkey)" == "$KEY_CALLER" ]] && pass "N1b the same key on a second call" \
  || fail "N1b a second call answered '$(env_field .output.enclave_pubkey)' ($(why_https))"
if [[ "$N1_ATT" == "/attestations/by-call/$N1_CALL" ]]; then
  pass "N1c attestation_url is $N1_ATT"
  ATT=""
  for i in $(seq 1 12); do
    ATT=$(curl -sS --max-time 20 "$COORDINATOR_URL$N1_ATT" 2>/dev/null)
    [[ -n "$(jq -r '.executed_wasm_sha256 // .wasm_hash // empty' <<<"$ATT" 2>/dev/null)" ]] && break
    sleep 3
  done
  att() { jq -r "$1 // \"\"" <<<"$ATT" 2>/dev/null; }
  if [[ "$(att .executed_wasm_sha256)" == "$ACTIVE" && "$(att .wasm_hash)" == "$ACTIVE" ]]; then
    pass "N1c the attestation's record names the active version (wasm_hash and executed_wasm_sha256)"
  else
    fail "N1c the record names wasm_hash '$(att .wasm_hash)', executed_wasm_sha256 '$(att .executed_wasm_sha256)'; the active version is $ACTIVE"
  fi
  [[ "$(att .project_id)/$(att .caller_account_id)/$(att .call_id)" == "$PROJECT/$CALLER/$N1_CALL" ]] \
    && pass "N1c the record names the project, the caller $CALLER and the call" \
    || fail "N1c the record names project '$(att .project_id)', caller '$(att .caller_account_id)', call '$(att .call_id)'"
  [[ "$(att '.tdx_quote | length')" -gt 1000 ]] 2>/dev/null && pass "N1c the record carries a TDX quote ($(att '.tdx_quote | length') base64 chars)" \
    || fail "N1c the record carries no TDX quote"
else
  fail "N1c attestation_url is '$N1_ATT', expected /attestations/by-call/$N1_CALL"
fi

# ── N2 the same key on chain, another caller another key ─────────────────────

log "N2 enclave_key on chain"
direct "N2a" "$CALLER" '{"operation":"enclave_key"}'
got=$(jq -r '.output.enclave_pubkey // ""' <<<"${RUN_OUT:-null}" 2>/dev/null)
if [[ "$RUN_OK" == "true" && "$got" == "$KEY_CALLER" ]]; then pass "N2a $CALLER on chain gets the key it gets over HTTPS"
else fail "N2a $CALLER on chain ($RUN_OK): key '$got', over HTTPS '$KEY_CALLER' — $(head -c 240 <<<"$RUN_ERR")"; fi
direct "N2b" "$OTHER" '{"operation":"enclave_key"}'
KEY_OTHER=$(jq -r '.output.enclave_pubkey // ""' <<<"${RUN_OUT:-null}" 2>/dev/null)
if [[ "$RUN_OK" == "true" && "$KEY_OTHER" =~ ^0[23][0-9a-f]{64}$ && "$KEY_OTHER" != "$KEY_CALLER" ]]; then pass "N2b $OTHER gets another key: $KEY_OTHER"
else fail "N2b $OTHER on chain ($RUN_OK): key '$KEY_OTHER' (the caller's is $KEY_CALLER) — $(head -c 240 <<<"$RUN_ERR")"; fi
input_call "N2c" "$BOB_PAYMENT_KEY" '{"operation":"enclave_key"}'
[[ -n "$KEY_OTHER" && "$(env_field .output.enclave_pubkey)" == "$KEY_OTHER" ]] && pass "N2c $OTHER over HTTPS gets the key it gets on chain" \
  || fail "N2c $OTHER over HTTPS answered '$(env_field .output.enclave_pubkey)', on chain '$KEY_OTHER' ($(why_https))"

# ── N3 no key in the run: a sealed refusal ───────────────────────────────────

log "N3 ask with no secrets_ref"
ask_call "N3a" "$ALICE_PAYMENT_KEY" "$(seal_to "$KEY_CALLER" "$(request)")"
N3_OPEN=""; N3_SEALED_LEN=""
if [[ "$HTTP_CODE" == 200 && "$STATUS" == completed && -n "$ENV" ]]; then
  pass "N3a the call completed (HTTP 200)"
  sealed_refusal "N3a" "$ENV" n3 'NEARAI_API_KEY' "$CALLER" "$CALL_ID"
  N3_OPEN=$(jq -cS 'del(.output.receipt_digest, .output.sealed)' <<<"$ENV"); N3_SEALED_LEN=$(env_field '.output.sealed | length')
else
  fail "N3a no run answered ($(why_https))"
fi
direct "N3b" "$CALLER" "$(jq -nc --arg s "$(seal_to "$KEY_CALLER" "$(request)")" '{operation:"ask", sealed:$s}')"
ASKS=$((ASKS + 1))
if [[ -n "$RUN_OUT" ]]; then
  note "N3b on chain the completion event says success=$RUN_OK${RUN_ERR:+, error: $(head -c 120 <<<"$RUN_ERR")}"
  sealed_refusal "N3b on chain" "$RUN_OUT" n3chain 'NEARAI_API_KEY' "$CALLER" null
else
  fail "N3b on chain: no envelope came back ($RUN_OK): $(head -c 300 <<<"$RUN_ERR")"
fi

# ── N4 other refusals look the same from outside ─────────────────────────────

log "N4 two more refusals, sealed alike"
ask_call "N4a" "$ALICE_PAYMENT_KEY" "$(seal_to "$KEY_CALLER" "$(request '.max_tokens = 0')")"
N4A_OPEN=""; N4A_LEN=""
if [[ "$STATUS" == completed && -n "$ENV" ]]; then
  sealed_refusal "N4a max_tokens 0" "$ENV" n4a 'max_tokens' "$CALLER" "$CALL_ID"
  N4A_OPEN=$(jq -cS 'del(.output.receipt_digest, .output.sealed)' <<<"$ENV"); N4A_LEN=$(env_field '.output.sealed | length')
  N4A_INSTR=$(jq -r '.instructions // ""' <<<"$ANS")
else fail "N4a no run answered ($(why_https))"; fi
ask_call "N4b" "$ALICE_PAYMENT_KEY" "$(seal_to "$KEY_CALLER" "$(request '.messages += [{role:"assistant", content:"and this is where it ends"}]')")"
N4B_OPEN=""; N4B_LEN=""
if [[ "$STATUS" == completed && -n "$ENV" ]]; then
  sealed_refusal "N4b the assistant speaks last" "$ENV" n4b "the user's" "$CALLER" "$CALL_ID"
  N4B_OPEN=$(jq -cS 'del(.output.receipt_digest, .output.sealed)' <<<"$ENV"); N4B_LEN=$(env_field '.output.sealed | length')
  N4B_INSTR=$(jq -r '.instructions // ""' <<<"$ANS")
else fail "N4b no run answered ($(why_https))"; fi
if [[ -n "$N4A_OPEN" && -n "$N4B_OPEN" ]]; then
  [[ "$N4A_OPEN" == "$N4B_OPEN" ]] && pass "N4c apart from receipt_digest and sealed, the two open outputs are byte-identical: $(head -c 150 <<<"$N4A_OPEN")" \
    || fail "N4c the open outputs differ: $(head -c 200 <<<"$N4A_OPEN") vs $(head -c 200 <<<"$N4B_OPEN")"
  [[ -n "$N3_OPEN" && "$N3_OPEN" == "$N4A_OPEN" ]] && pass "N4c and identical to N3's (no key in the run)" \
    || fail "N4c N3's open output differs: $(head -c 200 <<<"$N3_OPEN")"
  [[ "$N4A_LEN" == "$N4B_LEN" && "$N4A_LEN" == "$N3_SEALED_LEN" ]] && pass "N4c the three envelopes are one length ($N4A_LEN base64 chars)" \
    || fail "N4c the envelopes differ in length: $N3_SEALED_LEN / $N4A_LEN / $N4B_LEN"
  [[ "$(rc n4a .reason)" != "$(rc n4b .reason)" ]] && pass "N4c the two reasons, inside, are different ones" \
    || fail "N4c the two receipts carry one reason: $(rc n4a .reason | head -c 160)"
  note "N4 the coordinator's answer also carries the run's instruction count: ${N4A_INSTR:-?} (max_tokens) vs ${N4B_INSTR:-?} (last message)"
fi

# ── N5 refusals before a reply key is known ──────────────────────────────────

log "N5 refusals said in the open"
ask_call "N5a" "$ALICE_PAYMENT_KEY" '!! not base64 !!'
open_refusal "N5a sealed is not base64" '`sealed` is not base64'
ask_call "N5b" "$ALICE_PAYMENT_KEY" "$(head -c 200 /dev/urandom | base64 | tr -d '\n')"
open_refusal "N5b a blob that is no envelope" "$NOT_OPENED"
FOR_CALLER=$(seal_to "$KEY_CALLER" "$(request)")
ask_call "N5c" "$BOB_PAYMENT_KEY" "$FOR_CALLER"
open_refusal "N5c sealed for $CALLER, sent by $OTHER" "$NOT_OPENED"
ask_call "N5d" "$ALICE_PAYMENT_KEY" "$(seal_to "$KEY_CALLER" 'not json at all')"
open_refusal "N5d the opened request is not JSON" 'the sealed request is not a JSON object with a `reply_pubkey`'
ask_call "N5e" "$ALICE_PAYMENT_KEY" "$(seal_to "$KEY_CALLER" "$(request 'del(.reply_pubkey)')")"
open_refusal "N5e no reply_pubkey" 'the sealed request is not a JSON object with a `reply_pubkey`'
ask_call "N5f" "$ALICE_PAYMENT_KEY" "$(seal_to "$KEY_CALLER" "$(request '.reply_pubkey = "not hex"')")"
open_refusal "N5f reply_pubkey not hex" '`reply_pubkey` is not hex'
ask_call "N5g" "$ALICE_PAYMENT_KEY" "$(seal_to "$KEY_CALLER" "$(request '.reply_pubkey = "abcd"')")"
open_refusal "N5g reply_pubkey of 2 bytes" '`reply_pubkey` must be 33 or 65 bytes; got 2'
ask_call "N5h" "$ALICE_PAYMENT_KEY" "$(seal_to "$KEY_CALLER" "$(request '.reply_pubkey = "05" + (.reply_pubkey[2:])')")"
open_refusal "N5h reply_pubkey off the curve" '`reply_pubkey` is not a point on secp256k1'

# ── N6 the input's shape ─────────────────────────────────────────────────────

log "N6 the input's shape, and who refuses it"
NO_OPERATION='its input does not name "operation" as a non-empty string at the top level. Nothing was executed.'
input_call "N6a" "$ALICE_PAYMENT_KEY" "$(jq -nc --arg s "$FOR_CALLER" '{op:"ask", sealed:$s}')"
platform_refusal "N6a op instead of operation" "$NO_OPERATION"
input_call "N6b" "$ALICE_PAYMENT_KEY" "$(jq -nc --arg s "$FOR_CALLER" '{sealed:$s}')"
platform_refusal "N6b no operation" "$NO_OPERATION"
input_call "N6c" "$ALICE_PAYMENT_KEY" '{"operation":"complete"}'
open_refusal "N6c an unknown operation" '"complete" is not an operation of this connector (enclave_key, ask)'
input_call "N6d" "$ALICE_PAYMENT_KEY" '{"operation":"ask","sealed":"AA==","prompt":"what a caller must not put here"}'
open_refusal "N6d a member beside sealed" 'the input is not this connector'"'"'s: unknown field `prompt`'
input_call "N6e" "$ALICE_PAYMENT_KEY" '{"operation":"ask"}'
open_refusal "N6e ask with no sealed" '`ask` takes `sealed`'
input_call "N6f" "$ALICE_PAYMENT_KEY" '{"operation":"enclave_key","sealed":"AA=="}'
open_refusal "N6f enclave_key with an input" '`enclave_key` takes no input'

# ── N7 the caller gate ───────────────────────────────────────────────────────

log "N7 a call made through a contract"
if [[ -n "$RELAY_WHY" ]]; then
  skip "N7 the relayed call — $RELAY_WHY"
else
  relayed "N7" "$CALLER" '{"operation":"enclave_key"}'
  if [[ "$RUN_OK" == "true" || -n "$RUN_OUT" ]]; then
    fail "N7 the relayed call RAN: $(head -c 200 <<<"$RUN_OUT")"
  elif [[ "$RUN_OK" == "absent" ]]; then
    fail "N7 nothing answered; a timeout is not a refusal: $(head -c 300 <<<"$RUN_ERR")"
  elif grep -qF "does not admit calls made through a contract" <<<"$RUN_ERR" && grep -qF "Nothing was executed." <<<"$RUN_ERR"; then
    pass "N7 refused before anything ran: $(head -c 200 <<<"$RUN_ERR")"
    grep -qF "$RELAY_CONTRACT" <<<"$RUN_ERR" && pass "N7 the refusal names the contract, $RELAY_CONTRACT" \
      || fail "N7 the refusal does not name $RELAY_CONTRACT: $(head -c 300 <<<"$RUN_ERR")"
  else
    fail "N7 refused, but not by the caller gate: $(head -c 300 <<<"$RUN_ERR")"
  fi
fi

# ── N8 a secret row the caller may not read ──────────────────────────────────

log "N8 a secrets_ref the caller is not admitted to"
if [[ "$ROW_STATE" != refuses ]]; then
  skip "N8 the row $ROW_OWNER/$ROW_PROFILE is '$ROW_STATE' (condition: ${ROW_ACCESS:-unread}): a call naming it is not made unless the chain says it refuses $CALLER"
else
  https_call "N8" "$ALICE_PAYMENT_KEY" "$(jq -nc --arg pr "$ROW_PROFILE" --arg o "$ROW_OWNER" \
    '{input:{operation:"enclave_key"}, secrets_ref:{profile:$pr, account_id:$o}}')"
  if [[ "$STATUS" == completed || -n "$ENV" ]]; then
    fail "N8 the run HAPPENED with a row $CALLER is not admitted to: $(head -c 200 <<<"${ENV:-$ANS}")"
  elif grep -qF "Access denied by access condition" <<<"$TOP_ERR"; then
    pass "N8 refused by the platform, no run (HTTP $HTTP_CODE, status ${STATUS:-none}): $(head -c 200 <<<"$TOP_ERR")"
  else
    fail "N8 refused, but not with the access-condition error ($(why_https))"
  fi
fi

# ── N9 the manifest of the active version ────────────────────────────────────

log "N9 the manifest in the active version"
MANIFEST=""; MANIFEST_FROM=""
DESC=$(curl -sS --max-time 30 -w '\nHTTP:%{http_code}' "$COORDINATOR_URL/public/connectors/nearai/describe" 2>/dev/null)
DESC_CODE=${DESC##*HTTP:}; DESC=${DESC%$'\n'HTTP:*}
if [[ "$DESC_CODE" == 200 ]]; then
  [[ "$(jq -c '(.operations // .describe.operations // {}) | if type=="object" then keys else map(.name? // .) end | sort' <<<"$DESC" 2>/dev/null)" == '["ask","enclave_key"]' ]] \
    && pass "N9a the describe endpoint lists the two operations" \
    || fail "N9a the describe endpoint answered other operations: $(head -c 240 <<<"$DESC")"
else
  note "N9 the describe endpoint does not serve this connector (HTTP $DESC_CODE: $(jq -r '.error // ""' <<<"$DESC" 2>/dev/null | head -c 100)); reading the wasm"
fi
WASM_URL=$(view "$CONTRACT_ID" get_version "$(jq -nc --arg p "$PROJECT" --arg v "$ACTIVE" '{project_id:$p, version_key:$v}')" \
  | jq -r '.source.WasmUrl.url // empty' 2>/dev/null)
mkdir "$WORK/wasm"
if [[ "$WASM_URL" == https://* ]] && curl -sSL --max-time 120 -o "$WORK/wasm/active.wasm" "$WASM_URL" 2>/dev/null \
   && [[ "$(sha_of "$WORK/wasm/active.wasm")" == "$ACTIVE" ]]; then
  pass "N9b the bytes the version names hash to the active version"
  # The custom section's payload is the manifest's JSON, right after its name.
  MANIFEST=$(python3 -I - "$WORK/wasm/active.wasm" <<'PY'
import json, sys
data = open(sys.argv[1], "rb").read()
name = b"outlayer.manifest"
at = data.find(name)
if at < 0:
    sys.exit(1)
text = data[at + len(name):at + len(name) + 65536].decode("utf-8", "replace")
manifest, _ = json.JSONDecoder().raw_decode(text[text.index("{"):])
print(json.dumps(manifest))
PY
  )
  MANIFEST_FROM="the wasm's outlayer.manifest section"
else
  fail "N9b the active version's bytes could not be read as $ACTIVE (source: ${WASM_URL:-not a WasmUrl})"
fi
if [[ -n "$MANIFEST" ]]; then
  m() { jq -c "$1" <<<"$MANIFEST" 2>/dev/null; }
  [[ "$(m .operations)" == '["enclave_key","ask"]' ]] && pass "N9c operations are exactly enclave_key and ask ($MANIFEST_FROM)" \
    || fail "N9c operations: $(m .operations)"
  [[ "$(m '[.capabilities.network[] | if type=="object" then .host else . end] | sort')" == '["api.trustedservices.intel.com","certificates.trustedservices.intel.com","cloud-api.near.ai","nras.attestation.nvidia.com"]' ]] \
    && pass "N9c the network is exactly the four hosts" || fail "N9c the network: $(m .capabilities.network | head -c 300)"
  [[ "$(m '[.capabilities.network[] | select(type=="object" and .host=="cloud-api.near.ai") | .timeout_secs]')" == '[120]' ]] \
    && pass "N9c cloud-api.near.ai has 120 s a request" || fail "N9c NEAR AI's entry: $(m .capabilities.network | head -c 300)"
  [[ "$(jq -cS .callers <<<"$MANIFEST")" == '{"contract":"deny","meta_tx":"allow"}' ]] && pass 'N9c callers is {"contract":"deny","meta_tx":"allow"}' \
    || fail "N9c callers: $(m .callers)"
  [[ "$(m .encryption_keys)" == '[{"path":"inbox"}]' ]] && pass "N9c one encryption key, inbox" || fail "N9c encryption_keys: $(m .encryption_keys)"
  [[ "$(m '[.connector_id, has("author_secrets")]')" == '["nearai",false]' ]] && pass "N9c connector_id nearai, no author secrets" \
    || fail "N9c connector_id / author_secrets: $(m '[.connector_id, has("author_secrets")]')"
elif [[ -n "$MANIFEST_FROM" ]]; then
  fail "N9c the active version's bytes carry no readable outlayer.manifest section"
fi

# ── N10 the rule held ────────────────────────────────────────────────────────

log "N10 no model was asked"
[[ "$ANSWERED" == 0 ]] && pass "N10 of $ASKS \`ask\` calls none was answered: every one was refused before the network, and no receipt says \"answered\"" \
  || fail "N10 $ANSWERED call(s) were ANSWERED by a model"

verdict "nearai connector"
