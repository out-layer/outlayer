#!/usr/bin/env bash
#
# Shared harness for the HoS Agent Connect testnet suites (§1 of
# .idea/hos-testnet-test-plan.md).
#
# Sourced, never executed. Gives every hos_* script the same coordinator
# client, the same chain client, the same assertion vocabulary and — the part
# that decides whether a run finishes at all — the same IP-rate-limit
# throttle. The wallet routes allow 100 requests/minute per IP and the limiter
# is in-memory in the coordinator, so nothing outside can reset it: a suite
# that fires faster than that reads its own 429s as product defects.

set -uo pipefail

HOS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HOS_LIB_DIR/../.." && pwd)"

NETWORK="${NETWORK:-testnet}"
CONTRACT_ID="${CONTRACT_ID:-outlayer.testnet}"
COORDINATOR_URL="${COORDINATOR_URL:-https://testnet-api.outlayer.ai}"
# The RPC every probe here reads through — keyed, or a warning (lib/rpc.sh).
source "$HOS_LIB_DIR/rpc.sh"
# Where an operator's suite reaches our hosts over ssh — COORD_SSH (root@<coordinator>),
# DAL_HOST and AMS_HOST (the TDX nodes) — lives in the gitignored .env.nodes at the
# repo root, never in a tracked file. A suite that needs one it lacks says so.
[[ -f "$REPO_ROOT/.env.nodes" ]] && { set -a; source "$REPO_ROOT/.env.nodes"; set +a; }
PARENT="${PARENT:-}"
export OUTLAYER_NETWORK="$NETWORK"

# The published no-sign wallet artifact the verifier's allowlist pins.
PINNED_HASH_B58="${PINNED_HASH_B58:-BwjDnyemmBhrCyuviDGpoQAm9mdjTfrX7ZjqgZB4MHvM}"

PASS=0; FAILED=0; SKIPPED=0; FINDINGS=0
declare -a FAILED_NAMES=()
declare -a SKIP_NAMES=()
declare -a FINDING_NAMES=()

log()  { printf '\n\033[36m▶ %s\033[0m\n' "$*" >&2; }

# An `outlayer upload` can report success while the gateway never serves the
# file; a second upload of the same bytes then lands. Upload, wait up to ~90 s
# for the bytes, upload again, up to three times. Prints the URL; returns 1
# (with the last served sha256 on stderr) when the bytes never arrive.
fastfs_upload() { # fastfs_upload <file> <sha256>
  local up url="" got="" attempt i
  command -v outlayer >/dev/null || { echo "fastfs_upload: the outlayer CLI is not on PATH" >&2; return 1; }
  for attempt in 1 2 3; do
    up=$(OUTLAYER_RPC_URL="$RPC_URL" outlayer upload "$1" 2>&1)
    url=$(grep -oE 'https://[A-Za-z0-9._-]+\.fastfs\.io/[^[:space:]"]+\.wasm' <<<"$up" | head -1)
    [[ -n "$url" ]] || continue
    for i in $(seq 1 18); do
      got=$(curl -sL --max-time 60 "$url" | shasum -a 256 | cut -d' ' -f1)
      [[ "$got" == "$2" ]] && { printf '%s' "$url"; return 0; }
      sleep 5
    done
  done
  echo "fastfs_upload: ${url:-no URL} serves ${got:-nothing}, not $2 after 3 uploads" >&2
  return 1
}
note() { printf '\033[35m• %s\033[0m\n' "$*" >&2; }
warn() { printf '\033[33m⚠ %s\033[0m\n' "$*" >&2; }
pass() { printf '\033[32m✓ %s\033[0m\n' "$*" >&2; PASS=$((PASS+1)); }
fail() { printf '\033[31m✗ %s\033[0m\n' "$*" >&2; FAILED=$((FAILED+1)); FAILED_NAMES+=("$*"); }
skip() { printf '\033[33m∅ SKIP: %s\033[0m\n' "$*" >&2; SKIPPED=$((SKIPPED+1)); SKIP_NAMES+=("$*"); }
# A behaviour that is not a broken assertion but IS something the partner will
# meet on their first run and we would rather tell them than have them find.
# Counted apart from failures so a real regression never hides inside a list of
# known deviations.
finding() { printf '\033[33m⚑ FINDING: %s\033[0m\n' "$*" >&2; FINDINGS=$((FINDINGS+1)); FINDING_NAMES+=("$*"); }

verdict() {
  local name="${1:-suite}"
  log "$name — $PASS passed, $FAILED failed, $SKIPPED skipped, $FINDINGS finding(s)"
  if (( ${#FINDING_NAMES[@]} > 0 )); then
    for n in "${FINDING_NAMES[@]}"; do printf '  \033[33m⚑ %s\033[0m\n' "$n" >&2; done
  fi
  if (( ${#SKIP_NAMES[@]} > 0 )); then
    for n in "${SKIP_NAMES[@]}"; do printf '  \033[33m∅ %s\033[0m\n' "$n" >&2; done
  fi
  if (( FAILED > 0 )); then
    for n in "${FAILED_NAMES[@]}"; do printf '  \033[31m✗ %s\033[0m\n' "$n" >&2; done
    return 1
  fi
  # A suite that asserted NOTHING is not a suite that passed. Its subject may be
  # unreachable from here — a quota spent, a credential this machine does not
  # hold — and the run is then worth exactly as much as it judged. Returning 0
  # here would print a green tick over a count of zero, which is the reading
  # every skip in this harness exists to prevent. 3 is the runner's
  # "ran nothing" code (`run_hos_suite.sh`, `run_custody.sh`).
  if (( PASS == 0 )); then
    warn "NOTHING RAN in $name — every probe stepped aside; see the SKIP lines above for why"
    return 3
  fi
  return 0
}

# ── preflight ────────────────────────────────────────────────────────────────

hos_require() {
  # Which endpoint this run reads the chain through — the host and whether a
  # key is on it, never the URL, which carries the key.
  note "RPC: $(rpc_url_public)"
  local tool
  for tool in jq curl near openssl base64; do
    command -v "$tool" >/dev/null || { echo "✗ missing $tool" >&2; exit 1; }
  done
  [[ -n "$PARENT" ]] || { echo "USAGE: PARENT=you.testnet $0 --apply" >&2; exit 1; }
  CREDS_DIR="$HOME/.near-credentials/$NETWORK"
  [[ -f "$CREDS_DIR/$PARENT.json" ]] || { echo "✗ creds missing: $CREDS_DIR/$PARENT.json" >&2; exit 1; }
  PARENT_PRIVKEY=$(jq -r '.private_key' "$CREDS_DIR/$PARENT.json")
  RECOVERY_BIN="$REPO_ROOT/scripts/customer-recovery/target/release/customer-recovery"
  # Built on every run: cargo does nothing when the binary is up to date, and a binary
  # older than its source would test code that is no longer there.
  (cd "$REPO_ROOT/scripts/customer-recovery" && cargo build --release --quiet) \
    || { echo "✗ customer-recovery build failed" >&2; exit 1; }
}

# ── coordinator client, throttled ────────────────────────────────────────────
#
# One bucket for the whole process. 78/minute against a 100/minute limiter
# leaves headroom for the chain-side calls a suite makes through near-cli and
# for anything else running from this IP.

HOS_RL_LIMIT="${HOS_RL_LIMIT:-78}"
HOS_RL_COUNT=0
HOS_RL_WINDOW=$(date +%s)

throttle() {
  local now elapsed
  now=$(date +%s); elapsed=$(( now - HOS_RL_WINDOW ))
  if (( elapsed >= 60 )); then HOS_RL_COUNT=0; HOS_RL_WINDOW=$now; return; fi
  if (( HOS_RL_COUNT >= HOS_RL_LIMIT )); then
    local wait=$(( 61 - elapsed ))
    note "IP rate-limit throttle: sleeping ${wait}s (${HOS_RL_COUNT} calls this window)"
    sleep "$wait"
    HOS_RL_COUNT=0; HOS_RL_WINDOW=$(date +%s)
  fi
  HOS_RL_COUNT=$(( HOS_RL_COUNT + 1 ))
}

mk_token() { CUSTOMER_RECOVERY_PRIVATE_KEY="$PARENT_PRIVKEY" "$RECOVERY_BIN" sign-bearer-near --account-id "$PARENT" --seed "$1"; }
AUTH_FOR() { echo "Authorization: Bearer near:$(mk_token "$1")"; }

# api <seed|-> <METHOD> <path> [body-json] [extra curl args…]
# `-` as the seed sends NO Authorization header. Echoes "<http> <body>".
#
# Neither the credential nor the body is put on curl's command line, which
# every process on the machine can read while curl runs: the header goes in
# through stdin (`-H @-`), the body through a file only this user reads.
HTTP=""; BODY=""
api() {
  local seed=$1 method=$2 path=$3 body=${4:-}; shift 4 2>/dev/null || shift $#
  local out http body_file=""
  throttle
  out=$(mktemp -t hos_api.XXXXXX)
  local -a args=(-sS -o "$out" -w '%{http_code}' -X "$method" "$COORDINATOR_URL$path" --max-time 60)
  if [[ -n "$body" ]]; then
    body_file=$(mktemp -t hos_body.XXXXXX); chmod 600 "$body_file"; printf '%s' "$body" > "$body_file"
    args+=(-H 'Content-Type: application/json' --data-binary @"$body_file")
  fi
  args+=("$@")
  if [[ "$seed" != "-" ]]; then
    http=$(AUTH_FOR "$seed" | curl "${args[@]}" -H @- 2>/dev/null)
  else
    http=$(curl "${args[@]}" 2>/dev/null)
  fi
  HTTP="$http"; BODY="$(tr -d '\n' < "$out")"
  rm -f "$out" ${body_file:+"$body_file"}
  printf '%s %s\n' "$HTTP" "$BODY"
}

# api_raw <seed> <METHOD> <path> <raw-body> — body sent verbatim (may be
# invalid JSON on purpose).
api_raw() { api "$1" "$2" "$3" "$4"; }

# api_wk <wk_key> <METHOD> <path> [body] — the same, authenticated by a `wk_`
# rather than a NEAR-signed bearer. Needed wherever the wallet under test is
# one the coordinator MINTED (POST /register) rather than one derived from an
# account we hold the key for.
api_wk() {
  local key=$1 method=$2 path=$3 body=${4:-} out http
  throttle
  out=$(mktemp -t hos_apiwk.XXXXXX)
  local body_file=""
  local -a args=(-sS -o "$out" -w '%{http_code}' -X "$method" "$COORDINATOR_URL$path" --max-time 90 -H @-)
  if [[ -n "$body" ]]; then
    body_file=$(mktemp -t hos_body.XXXXXX); chmod 600 "$body_file"; printf '%s' "$body" > "$body_file"
    args+=(-H 'Content-Type: application/json' --data-binary @"$body_file")
  fi
  # The key through stdin, never on the command line (see `api`).
  http=$(printf 'Authorization: Bearer %s\n' "$key" | curl "${args[@]}" 2>/dev/null)
  HTTP="$http"; BODY="$(tr -d '\n' < "$out")"
  rm -f "$out" ${body_file:+"$body_file"}
  printf '%s %s\n' "$HTTP" "$BODY"
}

# bool_of <field> [body] — a BOOLEAN out of a JSON body, or "absent".
#
# Not `jq -r '.terminal // ""'`: jq's `//` treats FALSE as empty, exactly like
# null, so a correct `terminal: false` reads as absent and a probe asserting it
# can never pass — while its failure message sends the reader looking for a
# field that was there all along.
bool_of() {
  local body=${2:-$BODY}
  # An EMPTY body needs its own arm: jq reads no input, prints nothing and exits
  # 0, so neither a catch nor a `||` ever fires and the caller is back to
  # comparing against a blank — which is the whole reason this helper exists.
  [[ -n "${body// /}" ]] || { echo absent; return; }
  # `try … catch` INSIDE jq, not just `2>/dev/null` outside it: `has` throws on a
  # body that is not an object — an HTML error page, a bare array — and the
  # swallowed error printed nothing at all.
  jq -r --arg f "$1" 'try (if has($f) then (.[$f]|tostring) else "absent" end) catch "absent"' \
    <<<"$body" 2>/dev/null || echo absent
}

err_of()   { jq -r '.error // ""' <<<"${1:-$BODY}" 2>/dev/null; }
class_of() { jq -r '.class // ""' <<<"${1:-$BODY}" 2>/dev/null; }
msg_of()   { jq -r '.message // .error // ""' <<<"${1:-$BODY}" 2>/dev/null | head -c 300; }

# ── assertions ───────────────────────────────────────────────────────────────

# Has the wallet under test run out of allowance rather than been refused by a
# rule? The daily custody cap and a spent trial are LIMITS, and a suite that
# reports one as a policy failure sends the reader to fix the wrong thing — the
# mistake the admin runbook calls out by name.
exhausted() {
  # A spent trial is spelled once, in `trial_spent`; the rest are the
  # allowances this helper knows about. The custody cap is a typed refusal
  # (429 `operation_limit_reached`); its sentence is matched too, for the
  # places that quote it inside another body.
  trial_spent "$BODY" && return 0
  grep -qiE '"error":"operation_limit_reached"|limit reached: [0-9]+ per day for custody|already has its trial key' <<<"$BODY"
}

# assert_status <desc> <expected-http>
assert_status() {
  if exhausted; then skip "$1 — the wallet has spent its daily custody allowance; the rule was never reached"; return 0; fi
  local desc=$1 want=$2
  if [[ "$HTTP" == "$want" ]]; then pass "$desc (HTTP $HTTP)"; return 0; fi
  fail "$desc — expected HTTP $want, got $HTTP: $(msg_of)"; return 1
}

# assert_denied <desc> [error-code] — any 4xx refusal, optionally with the
# coordinator's own error code.
assert_denied() {
  if exhausted; then skip "$1 — the wallet has spent its daily custody allowance; the rule was never reached"; return 0; fi
  local desc=$1 want_err=${2:-}
  if [[ ! "$HTTP" =~ ^4 ]]; then
    fail "$desc — expected a refusal, got HTTP $HTTP: $(msg_of)"; return 1
  fi
  if [[ -n "$want_err" && "$(err_of)" != "$want_err" ]]; then
    fail "$desc — refused ($HTTP) but as '$(err_of)', not '$want_err': $(msg_of)"; return 1
  fi
  pass "$desc — refused $HTTP $(err_of): $(msg_of | head -c 120)"; return 0
}

# assert_class <desc> <class> — an agent_connect_denied carrying exactly this
# class (`rule` or `rule:subcode`).
assert_class() {
  if exhausted; then skip "$1 — the wallet has spent its daily custody allowance; the rule was never reached"; return 0; fi
  local desc=$1 want=$2 got
  got=$(class_of)
  if [[ "$HTTP" == "403" && "$got" == "$want" ]]; then
    pass "$desc — class '$got'"; return 0
  fi
  fail "$desc — expected 403 class '$want', got HTTP $HTTP class '${got:-none}' err '$(err_of)': $(msg_of | head -c 160)"
  return 1
}

# assert_msg <desc> <grep-pattern> — the refusal NAMES the thing. A bare status
# assertion passes on any generic error; the point of most of these refusals is
# that the caller is told which rule bit.
# The quota guard is needed HERE too, and not only in the status assertions
# above: these two are chained after them — `assert_denied … && assert_msg …` —
# and a skip returns 0, so the chain runs on. Without this, an exhausted wallet
# skipped the status and then FAILED on the sentence, reporting a daily cap as
# a missing diagnostic.
assert_msg() {
  if exhausted; then skip "$1 — the wallet has spent its daily custody allowance; the rule was never reached"; return 0; fi
  local desc=$1 pat=$2
  if grep -qiE "$pat" <<<"$BODY"; then pass "$desc — message names /$pat/"; return 0; fi
  fail "$desc — message does not name /$pat/: $(msg_of | head -c 200)"; return 1
}

assert_json() {
  if exhausted; then skip "$1 — the wallet has spent its daily custody allowance; the rule was never reached"; return 0; fi
  local desc=$1 expr=$2 want=$3 got
  got=$(jq -r "$expr // \"\"" <<<"$BODY" 2>/dev/null)
  if [[ "$got" == "$want" ]]; then pass "$desc ($expr = $got)"; return 0; fi
  fail "$desc — $expr is '$got', expected '$want'"; return 1
}

# ── the coordinator's own rows ───────────────────────────────────────────────
#
# `PSQL_CMD` is a command the operator supplies that runs ONE statement of SQL
# against the coordinator's database and prints tuples only — see
# `.idea/TESTING-WITH-ADMIN.md`. The database is not reachable off the
# coordinator's host, so a suite that needs it either is given a command or says
# out loud that it judged nothing.
#
# An empty answer means two entirely different things: the row is not there
# (yet), or the transport died on the way. A wrapper over ssh returns the empty
# string for the second as readily as for the first — with ssh multiplexing left
# on it does so on every call after the first — and a probe that then compares
# "" against "" reports a pass. So nothing here interprets an absence until
# `sql_alive` has shown the command works at all, and `sql_row` waits for a row
# that may simply be late.
PSQL_CMD="${PSQL_CMD:-}"

sql() { [[ -n "$PSQL_CMD" ]] && $PSQL_CMD "$1"; }

# Does reading the coordinator's rows work at all? Asks a question whose answer
# cannot be empty, so a broken command is told apart from an absent row BEFORE
# either is believed.
sql_alive() {
  [[ -n "$PSQL_CMD" ]] || return 1
  [[ "$(sql "SELECT 'alive'")" == "alive" ]]
}

# sql_row <statement> [attempts] — one row, waited for. A row written by the
# worker's callback lands seconds after the answer the client already has, so an
# immediate read of a correct system finds nothing. Empty only after the wait.
sql_row() {
  local q=$1 n=${2:-10} out
  for _ in $(seq 1 "$n"); do
    out=$(sql "$q"); [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
    sleep 3
  done
  return 1
}

# ── chain ────────────────────────────────────────────────────────────────────

# The keyed RPC URL reaches curl through stdin (`-K -`), never its command line,
# which `ps` shows to every process on the machine.
account_field() {
  printf 'url = "%s"\n' "$RPC_URL" | curl -s -K - -X POST -H 'Content-Type: application/json' --max-time 30 \
    -d "$(jq -nc --arg a "$1" '{jsonrpc:"2.0",id:1,method:"query",params:{request_type:"view_account",finality:"final",account_id:$a}}')" \
    2>/dev/null | jq -r ".result.$2 // \"null\"" 2>/dev/null || echo null
}

account_exists() { [[ "$(account_field "$1" amount)" != "null" ]]; }

near_view() {
  local acc=$1 method=$2 args=${3:-'{}'}
  printf 'url = "%s"\n' "$RPC_URL" | curl -s -K - -X POST -H 'Content-Type: application/json' --max-time 30 \
    -d "$(jq -nc --arg a "$acc" --arg m "$method" --arg g "$(printf '%s' "$args" | base64)" \
        '{jsonrpc:"2.0",id:1,method:"query",params:{request_type:"call_function",finality:"final",account_id:$a,method_name:$m,args_base64:$g}}')" \
    2>/dev/null | jq -r 'if .result.result then (.result.result | implode) else (.error.cause.name // "ERR") end' 2>/dev/null
}

near_tty() {
  if command -v script >/dev/null 2>&1 && [ -t 1 ]; then
    local tmp; tmp=$(mktemp -t hos_cmd.XXXXXX.sh)
    printf 'set -euo pipefail\n%s\n' "$*" > "$tmp"
    script -q /dev/null bash "$tmp"; local rc=$?; rm -f "$tmp"; return $rc
  else eval "$@"; fi
}

fund_account() {
  # A transfer of NEAR is what CREATES an implicit account, so a silent failure
  # here leaves an account that does not exist while everything downstream —
  # a token balance, a registration — reads as ready. The message is kept and
  # the status returned; one retry, because the usual cause is a nonce raced
  # by the transaction before it on the same access key.
  local out rc i
  for i in 1 2; do
    out=$(near --quiet tokens "$PARENT" send-near "$1" "$2 NEAR" \
      network-config "$NETWORK" sign-with-keychain send 2>&1); rc=$?
    [[ $rc -eq 0 ]] && return 0
    # Only what a retry can fix. A transfer whose ANSWER was lost may already
    # be on chain, and sending it again doubles an amount some suites choose
    # deliberately (a starved executor is starved by its balance).
    grep -qiE 'expired|connection refused|dns error|could not resolve|failed to connect' <<<"$out" || break
    [[ $i -eq 1 ]] && sleep 4
  done
  warn "could not send $2 NEAR to $1: $(grep -oE 'panic_msg: [^,}]*|[Ee]rror: .*' <<<"$out" | head -1 | head -c 160)"
  return 1
}

create_subaccount() {
  local acc=$1 amount=$2
  near account create-account fund-myself "$acc" "$amount NEAR" \
    autogenerate-new-keypair save-to-keychain sign-as "$PARENT" \
    network-config "$NETWORK" sign-with-keychain send >/dev/null 2>&1
  local i
  for i in 1 2 3 4 5 6; do account_exists "$acc" && return 0; sleep 2; done
  return 1
}

delete_account() {
  near account delete-account "$1" beneficiary "$PARENT" \
    network-config "$NETWORK" sign-with-keychain send >/dev/null 2>&1 || true
}

# install_wallet <asset-account> <executor> — the setup kit's three actions,
# signed by the account's own key (which we hold, since we created it).
install_wallet() {
  local acc=$1 executor=$2 add_args
  add_args=$(jq -nc --arg e "$executor" '{request:{internal:[{op:"add_extension",payload:{account_id:$e}}]}}')
  near transaction construct-transaction "$acc" receiver-id "$acc" \
    add-action use-global-contract use-global-hash "$PINNED_HASH_B58" without-init-call \
    add-action function-call w_init json-args '{}' \
      prepaid-gas '30.0 Tgas' attached-deposit '1 yoctoNEAR' \
    add-action function-call w_execute_extension json-args "$add_args" \
      prepaid-gas '30.0 Tgas' attached-deposit '1 yoctoNEAR' \
    skip network-config "$NETWORK" sign-with-keychain send >/dev/null 2>&1
  [[ "$(account_field "$acc" global_contract_hash)" == "$PINNED_HASH_B58" ]]
}

# extension_op <asset-account> <op-json> — an owner-signed w_execute_extension
# (used to add/remove an executor out of band, i.e. §6 lifecycle).
extension_op() {
  local acc=$1 req=$2
  near --quiet contract call-function as-transaction "$acc" w_execute_extension \
    json-args "$req" prepaid-gas '30.0 Tgas' attached-deposit '1 yoctoNEAR' \
    sign-as "$acc" network-config "$NETWORK" sign-with-keychain send >/dev/null 2>&1
}

# ── policy ───────────────────────────────────────────────────────────────────

# store_policy <seed> <wallet_id> <rules-json> — encrypt, sign, put on chain.
store_policy() {
  local seed=$1 wid=$2 pol=$3 wk=${4:-} body enc encb64 sg sig_hex pub_hex store_args hdr body_file
  # The wallet's own credential, through stdin: its near: bearer for `seed`,
  # or — a 4th argument — a wk_ of that wallet.
  if [[ -n "$wk" ]]; then hdr="Authorization: Bearer $wk"; else hdr=$(AUTH_FOR "$seed"); fi
  # The policy can carry a secret of its own (a webhook URL with its token), so
  # it never goes on a command line: into jq through stdin, to curl through a
  # file only this user reads (stdin already carries the credential).
  body=$(printf '%s' "$pol" | jq -c --arg wid "$wid" '. + {wallet_id:$wid}')
  body_file=$(mktemp -t hos_policy.XXXXXX); chmod 600 "$body_file"; printf '%s' "$body" > "$body_file"
  throttle
  enc=$(printf '%s\n' "$hdr" | curl -sS -X POST "$COORDINATOR_URL/wallet/v1/encrypt-policy" --max-time 60 \
    -H @- -H 'Content-Type: application/json' --data-binary @"$body_file")
  rm -f "$body_file"
  encb64=$(jq -r '.encrypted_base64 // empty' <<<"$enc")
  [[ -n "$encb64" ]] || { warn "encrypt-policy failed: $(head -c 200 <<<"$enc")"; return 1; }
  throttle
  sg=$(printf '%s\n' "$hdr" | curl -sS -X POST "$COORDINATOR_URL/wallet/v1/sign-policy" --max-time 60 \
    -H @- -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg ed "$encb64" --arg c "$PARENT" '{encrypted_data:$ed, caller:$c}')")
  # A locked policy on chain: its approvers decide, nothing was signed. The
  # caller gets the approval to vote on and the request that will carry the
  # signature, and 2 — not a failure, not a store.
  if [[ "$(jq -r '.status // empty' <<<"$sg")" == pending_approval ]]; then
    POLICY_APPROVAL_ID=$(jq -r '.approval_id' <<<"$sg")
    POLICY_REQUEST_ID=$(jq -r '.request_id' <<<"$sg")
    POLICY_REQUEST_HASH=$(jq -r '.request_hash' <<<"$sg")
    POLICY_ENC="$encb64"
    return 2
  fi
  sig_hex=$(jq -r '.signature_hex // empty' <<<"$sg")
  POLICY_VERSION=$(jq -r '.version // empty' <<<"$sg")
  POLICY_LOCKED=$(jq -r '.locked // empty' <<<"$sg")
  POLICY_VALID_UNTIL=$(jq -r '.valid_until // empty' <<<"$sg")
  pub_hex=$(jq -r '.public_key_hex // empty' <<<"$sg")
  [[ -n "$sig_hex" ]] || { warn "sign-policy failed: $(head -c 200 <<<"$sg")"; return 1; }
  # The signed write, for a suite that files it again on purpose.
  POLICY_SIG="$sig_hex"; POLICY_ENC="$encb64"
  # Side effect on purpose: this is the only place the wallet's own public key
  # is revealed, and `freeze_wallet` needs it. Asking for it separately means a
  # second sign-policy call, which the keystore refuses without a genuine
  # ciphertext to attest.
  WALLET_PUBKEY="ed25519:$pub_hex"
  store_args=$(jq -nc --arg pk "ed25519:$pub_hex" --arg ed "$encb64" --argjson v "${POLICY_VERSION:-0}" --argjson l "${POLICY_LOCKED:-false}" --argjson u "${POLICY_VALID_UNTIL:-0}" --arg sg "$sig_hex" \
    '{wallet_pubkey:$pk, encrypted_data:$ed, wallet_signature:$sg, version:$v, locked:$l, valid_until:$u}')
  # Retried once: several suites store policies back to back from the same
  # key, and a swallowed nonce collision would otherwise leave the NEXT case
  # judged against the PREVIOUS policy — the worst possible failure, because it
  # reads as a product defect in whichever case runs next.
  local attempt
  # STORE_POLICY_WAIT=optimistic: return the moment the newest block shows the
  # write — before a block holding it is final — for a probe that acts inside
  # that window. near-cli's own `send` returns later, so the transaction is
  # signed by near-cli (`display`), sent here without waiting, and the policy
  # record is polled at the newest block until it carries this ciphertext.
  if [[ "${STORE_POLICY_WAIT:-}" == optimistic ]]; then
    local shown signed answer
    for attempt in 1 2; do
      shown=$(near --quiet contract call-function as-transaction "$CONTRACT_ID" store_wallet_policy \
        json-args "$store_args" prepaid-gas '100.0 Tgas' attached-deposit '0.1 NEAR' \
        sign-as "$PARENT" network-config "$NETWORK" sign-with-keychain display 2>&1)
      signed=$(awk '/Signed transaction \(serialized as base64\):/{getline; print; exit}' <<<"$shown" | tr -d ' \r')
      if [[ -n "$signed" ]]; then
        answer=$(printf 'url = "%s"\n' "$RPC_URL" | curl -sS --max-time 60 -K - -H 'Content-Type: application/json' \
          -d "$(jq -nc --arg t "$signed" '{jsonrpc:"2.0", id:1, method:"send_tx", params:{signed_tx_base64:$t, wait_until:"NONE"}}')")
        if jq -e '.error' >/dev/null 2>&1 <<<"$answer"; then
          warn "store_wallet_policy (optimistic) attempt $attempt: $(jq -c '.error.cause // .error' <<<"$answer" 2>/dev/null | head -c 200)"
        else
          local i got args_b64
          args_b64=$(printf '{"wallet_pubkey":"ed25519:%s"}' "$pub_hex" | base64)
          for i in $(seq 1 150); do
            got=$(printf 'url = "%s"\n' "$RPC_URL" | curl -sS --max-time 5 -K - -H 'Content-Type: application/json' \
              -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"query\",\"params\":{\"request_type\":\"call_function\",\"finality\":\"optimistic\",\"account_id\":\"$CONTRACT_ID\",\"method_name\":\"get_wallet_policy\",\"args_base64\":\"$args_b64\"}}" 2>/dev/null \
              | jq -r '.result.result | implode | fromjson | .encrypted_data // empty' 2>/dev/null)
            [[ "$got" == "$encb64" ]] && return 0
            perl -e 'select(undef,undef,undef,0.1)'
          done
          warn "store_wallet_policy (optimistic) attempt $attempt: the write did not show at the newest block in 30 s"
          return 1
        fi
      else
        warn "store_wallet_policy (optimistic) attempt $attempt: near-cli did not sign"
      fi
      sleep 5
    done
    return 1
  fi
  for attempt in 1 2; do
    if near_tty "near contract call-function as-transaction $CONTRACT_ID store_wallet_policy \
      json-args '$store_args' prepaid-gas '100.0 Tgas' attached-deposit '0.1 NEAR' \
      sign-as $PARENT network-config $NETWORK sign-with-keychain send" >/dev/null 2>&1; then
      # STORE_POLICY_NO_SETTLE=1: return as soon as the transaction is in, for a
      # probe that acts before a final block holds the new record.
      [[ -n "${STORE_POLICY_NO_SETTLE:-}" ]] || sleep 4
      return 0
    fi
    warn "store_wallet_policy attempt $attempt failed"
    sleep 5
  done
  return 1
}

WALLET_PUBKEY=""
POLICY_VERSION=""; POLICY_LOCKED=""; POLICY_VALID_UNTIL=""; POLICY_SIG=""; POLICY_ENC=""
POLICY_APPROVAL_ID=""; POLICY_REQUEST_ID=""; POLICY_REQUEST_HASH=""

# ── wallets ──────────────────────────────────────────────────────────────────

# wallet_address <seed> — echoes "<wallet_id> <near-address>".
wallet_address() {
  local r
  api "$1" GET "/wallet/v1/address?chain=near" >/dev/null
  r="$BODY"
  # The coordinator answers a rate limit and a gateway fault in PLAIN TEXT, and
  # handing that to jq prints a parse error where the reason belongs — which is
  # how a run whose fixture was merely rate-limited reads as a broken endpoint.
  if [[ "$HTTP" != "200" ]] || ! jq -e . >/dev/null 2>&1 <<<"$r"; then
    warn "/wallet/v1/address answered HTTP $HTTP: $(head -c 140 <<<"$r")"
    return 1
  fi
  printf '%s %s\n' "$(jq -r '.wallet_id // empty' <<<"$r")" "$(jq -r '.address // empty' <<<"$r")"
}

# new_bound_wallet <tag> — mint a wallet, create a named account, install the
# pinned no-sign contract with this wallet's executor in its extension set, and
# wait for the binding to go ACTIVE. Sets SEED / WALLET_ID / EXECUTOR / ASSET.
#
# Exists because the daily custody cap is per WALLET (100 operations) and the
# heavier suites spend most of one on their own. Sharing a fixture across all of
# them made whichever ran last fail on the cap — which reads exactly like a
# policy defect and is not one.
new_bound_wallet() {
  local tag=$1 status=""
  SEED="hos-$tag-$(date +%s)-$$"
  read -r WALLET_ID EXECUTOR < <(wallet_address "$SEED")
  [[ -n "$WALLET_ID" ]] || { warn "$tag: /address failed"; return 1; }
  ASSET="hos-$tag-$(openssl rand -hex 3).$PARENT"
  note "$tag: wallet $WALLET_ID / executor $EXECUTOR / account $ASSET"
  create_subaccount "$ASSET" 1.2 || { warn "$tag: $ASSET never appeared"; return 1; }
  api "$SEED" PUT /wallet/v1/binding "$(jq -nc --arg a "$ASSET" '{asset_account_id:$a, kind:"personal_account"}')" >/dev/null
  [[ "$HTTP" == "200" ]] || { warn "$tag: PUT failed $HTTP: $BODY"; return 1; }
  install_wallet "$ASSET" "$EXECUTOR" || { warn "$tag: the setup transaction did not land"; return 1; }
  fund_account "$EXECUTOR" 0.3 || warn "the executor was not topped up; a spend below may fail for gas rather than for the rule"
  local i
  for i in 1 2 3 4 5 6 7 8; do
    api "$SEED" GET /wallet/v1/binding >/dev/null
    status=$(jq -r '.binding_status // ""' <<<"$BODY")
    [[ "$status" == "active" ]] && break
    sleep 3
  done
  [[ "$status" == "active" ]] || { warn "$tag: the binding never went active ('$status')"; return 1; }
  pass "$tag: a fresh bound wallet, with its full daily custody allowance"
}

# buy_payment_key <wk_key> <wallet-near-address> — a payment key for a wallet
# the coordinator MINTED, bought with stablecoin instead of claimed as a trial.
#
# A trial is not always on offer (`trial_unavailable`), so a suite that can only
# claim trials loses itself to that — and §5, which judges the HTTPS half of `use_bound_identity`, is the
# suite that finds things. This route spends the PARENT's testnet USDC instead
# and is not capped.
#
# NOT the NEAR-deposit route: `top_up_payment_key_with_near` wraps NEAR and
# swaps it through Intents, and its own contract doc says it works on mainnet
# only. On testnet its third promise calls `request_execution` for a project
# that does not exist there and the whole call panics with "Project not found",
# which reads as a coordinator defect and is not one.
#
# Sets PAID_KEY on success.
PAID_KEY=""
buy_payment_key() {
  local wk=$1 addr=$2 reg="" have="" i
  local token="${TOKEN_CONTRACT:-usdc.fakes.testnet}"
  local minimal="${FUND_USDC_MINIMAL:-1500000}" deposit="${DEPOSIT_USDC:-0.30}"
  PAID_KEY=""

  # The message is kept: a storage_deposit that never lands leaves the poll
  # below to report "the token never registered the account", which names the
  # symptom and hides the cause (a raced nonce, an expired block, a refusal).
  local SD_OUT FT_OUT
  SD_OUT=$(near --quiet contract call-function as-transaction "$token" storage_deposit \
    json-args "$(jq -nc --arg a "$addr" '{account_id:$a, registration_only:true}')" \
    prepaid-gas '30.0 Tgas' attached-deposit '0.00125 NEAR' \
    sign-as "$PARENT" network-config "$NETWORK" sign-with-keychain send 2>&1) \
    || warn "storage_deposit for $addr did not land: $(grep -oE 'panic_msg: [^,}]*|[Ee]rror: .*' <<<"$SD_OUT" | head -1 | head -c 160)"
  # The registration has to be FINAL before the tokens are sent: NEP-141 refuses
  # a transfer to an account it has not registered, and the two calls go out on
  # one access key back to back.
  # "Not registered" and "could not ask" are different answers, and reporting
  # the view's failure as the chain's verdict is how a fixture calls a landed
  # storage_deposit a failure. The last ERR is remembered and named.
  # A registration can take upwards of a minute to become visible through the
  # view, so the wait is sized to that: a deposit that landed must never be
  # reported as one that did not.
  local last_err=""
  for i in $(seq 1 24); do
    reg=$(near_view "$token" storage_balance_of "$(jq -nc --arg a "$addr" '{account_id:$a}')")
    [[ -n "$reg" && "$reg" != "null" && "$reg" != "ERR" ]] && break
    # `near_view` says ERR on an RPC error and NOTHING when curl or jq died;
    # both mean "we could not ask", which is not "there is no registration".
    [[ "$reg" == "ERR" || -z "$reg" ]] && last_err="the view itself did not answer"
    reg=""; sleep 5
  done
  [[ -n "$reg" ]] || {
    warn "$token still shows no registration for $addr after 2 minutes${last_err:+ — $last_err}"; return 1; }

  FT_OUT=$(near --quiet contract call-function as-transaction "$token" ft_transfer \
    json-args "$(jq -nc --arg a "$addr" --arg m "$minimal" '{receiver_id:$a, amount:$m}')" \
    prepaid-gas '30.0 Tgas' attached-deposit '1 yoctoNEAR' \
    sign-as "$PARENT" network-config "$NETWORK" sign-with-keychain send 2>&1) \
    || warn "ft_transfer to $addr did not land: $(grep -oE 'panic_msg: [^,}]*|[Ee]rror: .*' <<<"$FT_OUT" | head -1 | head -c 160)"
  # NEAR as well as tokens: the key is created by transactions the KEYSTORE
  # signs as this wallet, and they pay their own gas and storage deposits.
  # A failed `fund_account` is not proof the account is absent: the send may
  # have landed and lost its answer. Ask the chain before giving up on it.
  if ! fund_account "$addr" 1.0 && ! account_exists "$addr"; then
    warn "$addr was never funded and is not on chain — create-payment-key would refuse it as invisible"
    return 1
  fi
  # The ACCOUNT has to exist, not merely hold tokens: a NEP-141 balance lives
  # in the token contract and says nothing about the account being on chain,
  # and it is the account the coordinator looks for when it signs as it.
  for i in $(seq 1 10); do
    account_exists "$addr" && break
    [[ $i -eq 10 ]] && { warn "$addr is still not on chain after the transfer"; return 1; }
    sleep 2
  done

  for i in $(seq 1 10); do
    have=$(near_view "$token" ft_balance_of "$(jq -nc --arg a "$addr" '{account_id:$a}')" | tr -d '"')
    [[ -n "$have" && "$have" != "null" && "$have" != "ERR" ]] \
      && python3 -c "exit(0 if int('$have') >= int('$minimal') else 1)" && break
    have=""; sleep 3
  done
  [[ -n "$have" ]] || { warn "the stablecoin never arrived at $addr — create-payment-key would answer 402, correctly"; return 1; }

  api_wk "$wk" POST /wallet/v1/create-payment-key "$(jq -nc --arg d "$deposit" '{initial_deposit_usdc:$d}')" >/dev/null
  PAID_KEY=$(jq -r '.payment_key // empty' <<<"$BODY")
  # The SENTENCE first, the code second: these refusals name the figure that is
  # short, and a bare `wallet_underfunded` sends the reader to the coordinator
  # instead of to the funding above.
  [[ -n "$PAID_KEY" ]] || { warn "create-payment-key refused (HTTP $HTTP): $(jq -r '.message // .error // .' <<<"$BODY" | head -c 200)"; return 1; }

  # The key exists at once; its deposit is credited when the top-up settles on
  # chain, seconds later. A caller spends the key, so the purchase is done when
  # the money is on it. BODY is the purchase's answer again on return: callers
  # read its `nonce`.
  local created=$BODY created_http=$HTTP pk_owner=${PAID_KEY%%:*} pk_rest=${PAID_KEY#*:} want available=0
  want=$(awk -v d="$deposit" 'BEGIN{printf "%d", d*1000000 + 0.5}')
  for i in $(seq 1 30); do
    api - GET "/public/payment-keys/$pk_owner/${pk_rest%%:*}/balance" >/dev/null
    available=$(jq -r '.available // "0"' <<<"$BODY")
    [[ "$available" =~ ^[0-9]+$ ]] && (( available >= want )) && break
    sleep 2
  done
  BODY=$created; HTTP=$created_http
  [[ "$available" =~ ^[0-9]+$ ]] && (( available >= want )) \
    || { warn "the key's deposit was not credited within a minute: available $available of $want"; return 1; }
  return 0
}

# ── a spent trial ────────────────────────────────────────────────────────────
# The one count on connector calls is the trial's: ten calls, then
# `402 trial_exhausted` for good. A row run on a TRIAL key that has made its ten
# is refused for that and not for whatever the row tests, so it asks this before
# it judges a refusal and skips itself. A funded key is never refused this way —
# a caller who pays has no call limit — so on one this is always false.
# Takes the raw body OR the sentence out of it (`RUN_ERR` is `.error`), so it
# knows the refusal by its reason and by how the sentence opens.
trial_spent() { grep -qiE 'trial_exhausted|trial_expired|This trial key' <<<"${1:-}"; }

# mint_agent_wallet — a coordinator-minted wallet with a FUNDED payment key of
# its own, for a run that wants a caller nothing else has touched. Sets
# MINTED_WK, MINTED_ACCOUNT and MINTED_PAYMENT_KEY. Signs as $PARENT to fund it,
# so nothing else may be signing.
mint_agent_wallet() {
  local r attempt
  for attempt in 1 2; do
    MINTED_WK=""; MINTED_ACCOUNT=""; MINTED_PAYMENT_KEY=""
    r=$(curl -sS --max-time 60 -X POST "$COORDINATOR_URL/register" -H 'Content-Type: application/json' -d '{}')
    MINTED_WK=$(jq -r '.api_key // empty' <<<"$r")
    MINTED_ACCOUNT=$(jq -r '.near_account_id // empty' <<<"$r")
    [[ -n "$MINTED_WK" && -n "$MINTED_ACCOUNT" ]] || {
      warn "/register minted no wallet: $(jq -c 'del(.api_key)' <<<"$r" 2>/dev/null | head -c 200)"; return 1; }
    if buy_payment_key "$MINTED_WK" "$MINTED_ACCOUNT"; then
      MINTED_PAYMENT_KEY="$PAID_KEY"
      note "minted ${MINTED_ACCOUNT:0:10}… with a funded key for the connector rows"
      return 0
    fi
    # The purchase is never retried on the SAME wallet: the coordinator refuses
    # a transfer it could not confirm and says a second call would mint another
    # key and pay another deposit whatever the first one did. Its own answer
    # names the way to find out — `GET /public/payment-keys/{owner}/{nonce}/
    # balance` answers for a key that exists, and the contract's
    # `get_next_payment_key_nonce` names the next free nonce — which is worth
    # having for a wallet somebody owns. A fixture's wallet is worth nothing:
    # a fresh one costs the same deposit and leaves nothing half-done behind.
    [[ $attempt -eq 1 ]] && { warn "the key purchase failed; starting over with a new wallet"; sleep 5; }
  done
  return 1
}

# ── the w_execute_extension envelope ─────────────────────────────────────────

b64() { printf '%s' "$1" | base64 | tr -d '\n'; }

# ext_transfer <receiver> <yocto> [refund_to]
ext_transfer() {
  local to=$1 amt=$2 refund=${3:-}
  if [[ -n "$refund" ]]; then
    jq -nc --arg r "$to" --arg a "$amt" --arg f "$refund" \
      '{request:{external:[{receiver_id:$r, refund_to:$f, actions:[{action:"transfer",payload:{amount:$a}}]}]}}'
  else
    jq -nc --arg r "$to" --arg a "$amt" \
      '{request:{external:[{receiver_id:$r, actions:[{action:"transfer",payload:{amount:$a}}]}]}}'
  fi
}

# ext_call <receiver> <method> <args-json> <deposit-yocto> [gas]
ext_call() {
  local to=$1 m=$2 a=$3 dep=$4 gas=${5:-30000000000000}
  jq -nc --arg r "$to" --arg m "$m" --arg a "$(b64 "$3")" --arg d "$dep" --arg g "$gas" \
    '{request:{external:[{receiver_id:$r, actions:[{action:"function_call",payload:{function_name:$m,args:$a,deposit:$d,gas:$g}}]}]}}'
}

# call_ext <seed> <asset-account> <envelope-json> [deposit] — POST /wallet/v1/call
# with the envelope in args_base64, exactly as a client would build it.
call_ext() {
  local seed=$1 acc=$2 env=$3 dep=${4:-1}
  api "$seed" POST /wallet/v1/call "$(jq -nc --arg r "$acc" --arg a "$(b64 "$env")" --arg d "$dep" \
      '{receiver_id:$r, method_name:"w_execute_extension", args_base64:$a, deposit:$d, gas:"90000000000000"}')"
}

# call_ext_raw <seed> <asset-account> <raw-args-base64> [deposit] — for the
# cases where the args are deliberately not a valid envelope.
call_ext_raw() {
  local seed=$1 acc=$2 a=$3 dep=${4:-1}
  api "$seed" POST /wallet/v1/call "$(jq -nc --arg r "$acc" --arg a "$a" --arg d "$dep" \
      '{receiver_id:$r, method_name:"w_execute_extension", args_base64:$a, deposit:$d, gas:"90000000000000"}')"
}
