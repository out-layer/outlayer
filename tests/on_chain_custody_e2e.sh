#!/usr/bin/env bash
#
# Agent On-chain custody on testnet: an owner sets up a wallet contract for their agent, the
# agent moves its funds under two ML-DSA-65 signatures, and the owner's two policies decide what
# is signed: the wallet contract's (`policy_of: wallet_contract`, under `contract_policy_pubkey`)
# over what leaves the wallet contract, the agent's (`policy_of: agent`, under the wallet's own
# key) over the working account. The agent's side is tests/lib/custody_agent.mjs (custody-core's byte formats, held to
# its vectors before anything runs; `npm ci --ignore-scripts` in tests/ once for its
# pinned @noble/post-quantum); the owner's page is played by near-cli and the recovery tool.
#
#   P   the keystore DAO lists the build; the agent's side matches custody-core's vectors,
#       the keystore's statement vector among them
#   F   an owner registers the exit and gets a wallet (generation 1, seed 0) from an agent link
#   W9  a wallet with no wallet contract has no wallet contract's policy: `?of=wallet_contract`
#       on GET /wallet/v1/policy, and `policy_of: wallet_contract` on encrypt-policy, are 400;
#       `?of=` naming no policy is 400
#   S1  the setup: the agent opens it with a one-time X-Wing key; the owner reads it, holds that
#       key to `to` of the link (its SHA3-256), checks the keystore's statement over the hash of
#       the TEE key (its signature, the standard and the root, then is_keystore_approved on the
#       DAO), signs the agent key's message, creates `agent.<owner>`, installs the published
#       build with the two key hashes and removes every key; seals the owner's signature and
#       its key (the page refuses a one-time key that is not the link's); the agent collects it
#       as the SDK does (the NEP-413 signature, its key a full-access key of the owner on chain,
#       the key it derives, the keystore's statement, the pair of hashes on chain) and has the
#       same key; a seal of a signature by a key that is not the owner's is refused at the
#       agent; the agent says it stored its key: the sealed key is dropped, `done` stays true,
#       and saying it again changes nothing
#   S2  on chain: the account runs the approved build, answers `w_public_key` with the pair of
#       hashes the coordinator recorded, and has no access key; GET /wallet/v1/contract names
#       the key the wallet contract's policy is stored under (`contract_policy_pubkey`)
#   S3  the setup token is spent; a setup naming an account outside the owner's, or an agent
#       key that does not hash to the pair's first half, is refused; the agent cannot name an
#       account whose TEE key is another wallet's, one with no wallet contract, or its own
#       with another agent key
#   S4  a second wallet (seed 1) set up on the owner's own account: the owner's keys stay
#   N   no policy on chain: the wallet contract works under the built-in default; one
#       yoctoNEAR moves under both signatures, a call to the Intents contract is refused
#   W2  the agent's policy alone (calls only): the working account's transfer is refused by
#       it, and the wallet contract, with no policy of its own, still runs under the default —
#       a transfer passes, a call to the Intents contract is refused; GET ?of=wallet_contract
#       answers `policy: none` under the contract policy's key
#   W7  a ciphertext encrypted as one of the two policies is refused when signed as the other
#   W6  the owner stores both policies in ONE transaction (two store_wallet_policy actions, one
#       per key): both land, each entry's version moves on by one; the encrypt and sign answers
#       name each policy and its key. The agent's: transfers and calls, 0.001 NEAR a day, the
#       wallet contract exempt (`rules.recipients`). The wallet contract's: transfers only,
#       0.05 NEAR a transaction, 0.02 a day without the approver
#   W1  each door is judged by its own policy: 0.01 NEAR the agent's policy refuses on the
#       working account is prepared on the wallet contract (M1); a call the agent's policy
#       allows on the working account is refused on the wallet contract (403 policy_denied)
#   M1  a transfer within the policy: asked, the request checked and the TEE's half verified
#       by the agent against the TEE hash of the pair, signed last, relayed by the working
#       account; the recipient is paid once. Every signed request carries a 4412-character
#       signature header and the relay a body of 7063 bytes, through the whole front
#   R   refusals: a relay with a half that is not one (400), with a random signature, with an
#       HTTPS-request signature as the half, with the TEE's half in the agent's place, with a
#       valid half of a key that is not the agent's; on chain: the TEE's half beside a
#       signature of zeros, the two swapped, and M1's proof sent again — none moves the
#       balance. Then the agent's half: the operation goes through
#   H   the HTTPS door: a request taken twice (409), a stale timestamp, a `wk_` on the
#       operation routes, an agent's signature on a `wk_` route, another key's signature;
#       an internal operation of the wallet contract (add_extension) cannot be asked for
#   P1  over `per_transaction`: refused, nothing to sign
#   A   the agent: the same id with another body is refused; the open operations list shows
#       an operation waiting for the agent's half; asking again continues it
#   O   one prepared operation of a wallet at a time: while one waits for the agent's half a
#       new id answers 409 operation_waiting naming it in `waiting_operation_id`, is no
#       operation and is not counted in the day's usage;
#       the same id answers where it stands; with the first relayed the new id is prepared
#   W4  two purses: an operation of the wallet contract counts in the contract's usage
#       (GET /wallet/v1/policy?of=wallet_contract) and not in the agent's; a transfer of the
#       working account counts in the agent's and not in the contract's, and passes the agent's
#       0.001 a day while the contract's purse is far past it
#   W8  an exempt return: past the agent's daily limit the working account cannot pay
#       RECIPIENT, and pays the wallet contract (exempt in the agent's policy) all the same; a
#       call to the wallet contract with the same deposit is counted and refused
#   W5  two freezes: with the agent's entry frozen the working account starts nothing (403
#       wallet_frozen) and the wallet contract's operation is prepared, relayed and executed;
#       with the wallet contract's entry frozen its operations are refused (403 wallet_frozen)
#       and the working account pays; each lifted by the owner's unfreeze_wallet of its key
#   S5  a new account with no key: the owner funds a one-time key with an ordinary transfer,
#       the key creates the wallet contract at its 0s address (NEP-616) by StateInit and
#       deletes its own account; the account has no key and no balance, runs the approved
#       build and holds the pair; the setup takes it; the spent token answers 409; the owner
#       stores its wallet contract's policy (`policy_of: wallet_contract`, under the key
#       GET /wallet/v1/contract names); a move
#   Z   STORAGE_MOVES calls (default 0) with no deposit from that zero-balance contract
#       (then, with STORAGE_REST seconds, a rest and one more call):
#       its storage against the zero-balance limit of 770 bytes
#   D   the build list: the DAO revokes the build; an operation is not prepared (wallet 0),
#       and one prepared before (T's, on the 0s wallet) is not relayed; the DAO approves it
#       again and the agent goes on
#   T   a request of the 0s wallet left unsigned: past its ten minutes it no longer holds the
#       wallet (a new id is prepared and executed), it is not executed, and the balance does
#       not move
#   C   the day's window counts what was spent before: a move that fills it is prepared and
#       executed; the next, under every limit on its own, waits for the approver
#   V   the approver vetoes it: the vote answers `rejected`, the operation is closed at once
#       (before the agent asks), and asked again it stays closed
#   P2  above `auto_up_to`: the operation waits; listed as pending; the approver votes; the
#       agent's repeat under the same id is prepared and goes through
#   W3  the approval of P2 is decided under the wallet contract's policy: it names that
#       policy and its key; the approver's vote over the agent policy's key is refused (401),
#       the approval stays pending and the operation keeps waiting
#   I1  use_bound_identity: a program run with the flag runs as the wallet contract's account
#       (needs a trial key for the wallet; steps aside loudly without one)
#   NM  an agent on a new machine: the owner's own signature (Bearer near:) stores an agent's
#       policy naming a new key, which runs the wallet while the old one stops; a setup again shows
#       the wallet contract on record, is refused on the setup token alone and with the owner's
#       word of another setup (401), and with the owner's word hands the same agent key over
#       for the same account
#   K   a call under a policy whose `transaction_types` names only transfers: refused (403
#       policy_denied), nothing to sign
#   U   under the approver's policy, what a wallet contract does not do (a delete, a call to
#       the OutLayer contract) is refused (400) and opens no vote
#   RV  refused after its vote: the approver votes, the owner lowers `per_transaction` of the
#       wallet contract's policy below the amount, the repeat is refused; the operation is
#       closed (an approval is used once) and the same move under a new id is judged anew
#   L   a locked wallet contract's policy (wallet 0, `policy_of: wallet_contract`, under
#       `contract_policy_pubkey`; APPROVER and APPROVER2, 2 of 2): every write, freeze and
#       read of L's rows is of that entry; the agent's stays unlocked. The keystore signs
#       the lock only when the owner's exit needs the same quorum
#       in the DAO, and never with an approver pinned to a key; with the set named, the owner
#       alone stores the first locked policy
#   LF  under the lock the owner alone freezes: nothing is prepared (an operation prepared
#       before the freeze reached the coordinator is relayed first); the owner's unfreeze is
#       refused on chain; a write with `unfreeze` is held for the approvers, who see it; with
#       their quorum it lifts the freeze and the lock stays
#   LZ  a freeze in the policy itself under the lock: the quorum stores `frozen: true`;
#       nothing is prepared with the contract's flag clear; lifting the policy's freeze is
#       held for the approvers, and with their quorum operations are prepared again
#   LB  an operation inside the limits needs no approver: prepared, the TEE's half verified,
#       the agent's half last, executed
#   LC  a change of the policy by the owner alone is held: nothing signed, the chain and the
#       limit in force unchanged, a delete refused on chain; one vote of two keeps it held;
#       the second signs it, the owner stores it (still locked) and the new limit applies
#   LE  the exit under the lock: the owner alone cannot drop the exit approvers (one reject
#       ends the change); an exit past its window is not claimed without a vote, a vote from
#       outside the set is refused, and one reject ends the exit; the wallet goes on with
#       an operation, executed
#   LU  the unlock is a change like any other: held, then signed by the quorum and stored
#   X   the owner's exit: with exit approvers in force (L) one vote of two does not open the
#       claim and the second does; after the claim the agent's operations are refused; the
#       owner, with the recovery tool and no OutLayer service, moves funds out of the wallet
#       contract: the tool writes the call's arguments to a file, and near-cli reads it
#
# D takes two DAO votes on testnet (members' keys in the local keychain); between them every
# wallet contract on testnet is refused, and the cleanup approves the build again if the run
# stops there. T waits out the ten minutes and the coordinator's 30 s margin, on the 0s
# wallet. No row leaves a prepared operation behind on a wallet that is asked again: each is
# relayed to its end, and the one kept unsigned (T's) is the last thing its wallet does but
# for T's own rows after its time.
# Not here: an extension added to a wallet contract by hand (it takes both keys, so it is the
# owner's after the exit, when the keystore no longer serves that generation anyway: keystore
# unit tests hold the rule), and the NEAR Intents kinds (mainnet only).
#
# Run:
#   PARENT=outlayer-alice.testnet ./tests/on_chain_custody_e2e.sh --apply
# APPROVER (default outlayer-carol) votes; APPROVER2 (default RECIPIENT) is the lock's second
# approver; RECIPIENT (default outlayer-daniel) is paid; STRANGER (default outlayer-bob) sends
# the on-chain refusals. About 4.8 NEAR of PARENT's, most of it left on the run's accounts. The
# working account relays: nearcore reserves 300 Tgas at its pessimistic gas price before a relay
# runs (0.3 NEAR on testnet), so it is funded with 1 NEAR; W4 and W8 spend 0.0025 NEAR of it
# (0.0005 to RECIPIENT, 0.002 back to the wallet contract) and W5's probes a few millionths.
# W2 and W6 are three policy writes (0.1 NEAR attached to each, W6's two in one transaction),
# W5 four freeze/unfreeze transactions. RV and L are the owner's: four policy writes
# (0.1 NEAR attached to each), one more exit fee (0.01 NEAR) and one more exit window (60 s);
# the approvers pay the gas of their exit votes. O and LE relay what they prepare (0.003 NEAR
# to RECIPIENT from wallet 0; C fills the 0.02 a day the wallet contract's policy allows
# without the approver to 0.001 short of it, so P2 waits for its vote; W2, W4 and W5 move one
# yoctoNEAR each so the window keeps room for C), and T one more move of 0.001 from the 0s
# wallet.

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/hos_common.sh"
source "$HOS_LIB_DIR/near_sign.sh"

[[ "${1:-}" == "--apply" ]] || { sed -n '3,/^$/p' "$0" >&2; warn "Dry run. Pass --apply."; exit 0; }
[[ "$NETWORK" == testnet ]] || { echo "✗ this suite runs on testnet" >&2; exit 1; }

DAO="${DAO:-dao.outlayer.testnet}"
CONTRACT_ID="${CONTRACT_ID:-outlayer.testnet}"
APPROVER="${APPROVER:-outlayer-carol.testnet}"
RECIPIENT="${RECIPIENT:-outlayer-daniel.testnet}"
APPROVER2="${APPROVER2:-$RECIPIENT}"
STRANGER="${STRANGER:-outlayer-bob.testnet}"
DAO_MEMBER="${DAO_MEMBER:-zavodil.testnet}"
MPC_CONTRACT="${MPC_CONTRACT:-v1.signer-prod.testnet}"
VECTORS="${VECTORS:-$REPO_ROOT/../shared-tee-helpers/custody-core/vectors}"
AGENT_JS="$HOS_LIB_DIR/custody_agent.mjs"
hos_require
# The agent's ML-DSA library is the version tests/package.json pins, installed from the
# lockfile (its hashes) with no install script run.
PQ_WANT=$(jq -r '.dependencies["@noble/post-quantum"] // ""' "$HOS_LIB_DIR/../package.json")
PQ_HAVE=$(jq -r '.version // ""' "$HOS_LIB_DIR/../node_modules/@noble/post-quantum/package.json" 2>/dev/null)
[[ -n "$PQ_WANT" && "$PQ_HAVE" == "$PQ_WANT" ]] \
  || { echo "✗ @noble/post-quantum is '${PQ_HAVE:-not installed}', tests/package.json pins '$PQ_WANT': run \`npm ci --ignore-scripts\` in $(cd "$HOS_LIB_DIR/.." && pwd)" >&2; exit 1; }
# The build the agent's side derives 0s addresses for, and the one installed here: the one
# custody-core names.
BUILD=$(node "$AGENT_JS" build)
[[ -n "$BUILD" ]] || { echo "✗ custody_agent.mjs names no build" >&2; exit 1; }
for a in "$APPROVER" "$APPROVER2" "$RECIPIENT" "$STRANGER"; do
  [[ -f "$CREDS_DIR/$a.json" ]] || { echo "✗ creds missing for $a" >&2; exit 1; }
done

OWNER="oc$(date +%s).$PARENT"
OWNER_CREDS="$CREDS_DIR/$OWNER.json"
AGENT_ACC="agent.$OWNER"
AGENT_CREDS="$CREDS_DIR/$AGENT_ACC.json"
WORK=$(mktemp -d -t on_chain_custody.XXXXXX) || exit 1
chmod 700 "$WORK"
TS=$(date +%s)

REVOKED=""
approve_build() { # the DAO's vote for the build, driven to execution
  local i
  for i in 1 2 3 4 5; do
    (NETWORK=testnet; source "$REPO_ROOT/scripts/lib/dao_gov.sh"; dao_drive "$DAO" "$DAO_MEMBER" "$(jq -nc --arg h "$BUILD" '{ApproveWalletContract:{code_hash:$h}}')") >/dev/null 2>&1 && return 0
    sleep 65
  done
  return 1
}
cleanup() {
  if [[ -n "$REVOKED" ]]; then
    warn "the run stopped with the build revoked: approving it again"
    approve_build || warn "the build is NOT approved again: run the ApproveWalletContract vote by hand"
  fi
  # The agent's account has no key by design: what it holds stays there.
  rm -f -- "${AGENT_CREDS:?}"
  if [[ -f "$OWNER_CREDS" ]]; then
    near account delete-account "$OWNER" beneficiary "$PARENT" \
      network-config "$NETWORK" sign-with-keychain send >/dev/null 2>&1 || true
    rm -f -- "${OWNER_CREDS:?}"
  fi
  [[ -d "$WORK" ]] && rm -rf -- "${WORK:?}"
}
trap cleanup EXIT

why() { jq -r '"\(.error // "no error code"): \(.message // "" | .[0:200])"' <<<"$BODY" 2>/dev/null || echo "an answer that is not JSON"; }
rpc_post() { printf 'url = "%s"\n' "$RPC_URL" | curl -sS --max-time 30 -K - -H 'Content-Type: application/json' --data-binary "$1"; }
view_account() { rpc_post "$(jq -nc --arg a "$1" '{jsonrpc:"2.0",id:1,method:"query",params:{request_type:"view_account",finality:"final",account_id:$a}}')"; }
# balance <account> — its yoctoNEAR; nothing, and a failure, when the chain did not answer
# with one: a read that failed is never a balance.
balance() { view_account "$1" | jq -er '.result.amount | select(type == "string" and test("^[0-9]+$"))'; }
# unmoved <account> <before> — the balance was read both times and is the same.
unmoved() { local now; [[ "$2" =~ ^[0-9]+$ ]] && now=$(balance "$1") && [[ "$now" == "$2" ]]; }
access_keys() { rpc_post "$(jq -nc --arg a "$1" '{jsonrpc:"2.0",id:1,method:"query",params:{request_type:"view_access_key_list",finality:"final",account_id:$a}}')" | jq -c '[.result.keys[]?.public_key]'; }
# sub <a> <b> — a − b; "unread" when either is not a number (a balance that was not read).
sub() { [[ "$1" =~ ^[0-9]+$ && "$2" =~ ^[0-9]+$ ]] || { echo unread; return 0; }; python3 -I -c 'import sys; print(int(sys.argv[1]) - int(sys.argv[2]))' "$1" "$2"; }
OUT=""
sent_tx() { grep -oE 'Transaction ID: [1-9A-HJ-NP-Za-km-z]{43,44}' <<<"$OUT" | tail -1 | cut -d' ' -f3; }

# agent <METHOD> <path> [body] — a request signed by the agent's key (AGENT_SEED_FILE), with
# the wallet contract named in ACCOUNT_OF_AGENT. AGENT_NONCE / AGENT_TIMESTAMP override the
# signed nonce and time; EXTRA_HEADER adds one header line. Sets HTTP and BODY, and
# SIGNATURE_HEADER_CHARS to the length of the signature header sent.
SIGNATURE_HEADER_CHARS=0
agent() {
  local method=$1 path=$2 body=${3:-} out bodyf headers
  throttle
  out=$(mktemp "$WORK/out.XXXXXX"); bodyf=$(mktemp "$WORK/body.XXXXXX")
  printf '%s' "$body" > "$bodyf"
  headers=$(node "$AGENT_JS" headers "$ACCOUNT_OF_AGENT" "$method" "$path" "$bodyf") || { HTTP=000; BODY='{"error":"the agent could not sign"}'; return; }
  local signature; signature=$(sed -n 's/^x-agent-signature: //p' <<<"$headers"); SIGNATURE_HEADER_CHARS=${#signature}
  [[ -n "${EXTRA_HEADER:-}" ]] && headers+=$'\n'"$EXTRA_HEADER"
  local -a args=(-sS -o "$out" -w '%{http_code}' -X "$method" "$COORDINATOR_URL$path" --max-time 120 -H @-)
  [[ "$method" == POST ]] && args+=(-H 'Content-Type: application/json' --data-binary @"$bodyf")
  HTTP=$(curl "${args[@]}" <<<"$headers" 2>/dev/null)
  BODY=$(tr -d '\n' < "$out"); rm -f "$out" "$bodyf"
}
OPS=/wallet/contract/v1/operations
ask() { agent POST "$OPS" "$(jq -nc --arg id "$1" --argjson op "$2" '{id:$id, op:$op}')"; }
op_state() { agent GET "$OPS/$1"; }
# Save what an operation waiting for the agent holds: the request and the TEE's half (its
# public key and its signature, as the API answers them).
keep_prepared() { # keep_prepared <name>
  jq -c '.message' <<<"$BODY" > "$WORK/$1.msg"; jq -c '.tee_half' <<<"$BODY" > "$WORK/$1.tee"
}
# check_prepared <name> <op-json> [account] [tee-key-hash] — the agent's own checks before it
# signs: the request is this wallet contract's (the agent's account and wallet 0's TEE key
# unless named), is the operation asked for, and carries a valid TEE half by the key whose
# hash the contract's pair holds.
check_prepared() {
  local name=$1 op=$2 signer=${3:-$ACCOUNT_OF_AGENT} tee=${4:-$TEE_HASH} msg; msg=$(cat "$WORK/$name.msg")
  local kind; kind=$(jq -r .kind <<<"$op")
  local want
  case "$kind" in
    transfer) want=$(jq -nc --arg s "$signer" --argjson op "$op" '[$s, $op.to, "transfer", $op.amount]')
              [[ "$(jq -c '[.signer_id, .promise.receiver_id, .promise.action.action, .promise.action.amount]' <<<"$msg")" == "$want" ]] || return 1 ;;
    *) return 1 ;;
  esac
  [[ "$(jq -r .chain_id <<<"$msg")" == testnet ]] || return 1
  node "$AGENT_JS" verify-tee "$WORK/$name.msg" "$WORK/$name.tee" "$tee"
}
# A half is two base64 fields of 2604 and 4412 characters: it stays in a file.
# sign_half <name> — the agent's half over the request kept as <name>, into <name>.half. The
# agent signs last: only when the TEE's half kept beside the request is valid over it under
# the TEE hash of the agent's wallet contract (TEE_OF_AGENT).
sign_half() { node "$AGENT_JS" half "$WORK/$1.msg" "$WORK/$1.tee" "$TEE_OF_AGENT" > "$WORK/$1.half"; }
# relay_with <id> <half-file> — relay the operation with the half in the file; the file's
# content goes as it is, a half or not. RELAY_BYTES is the size of the body sent.
RELAY_BYTES=0
relay_with() {
  local body; body=$(jq -c -n --slurpfile h "$2" '{agent_half:$h[0]}')
  RELAY_BYTES=${#body}
  agent POST "$OPS/$1/relay" "$body"
}
# relay_signed <id> <name> — sign the request kept as <name>, last, and relay it.
relay_signed() { sign_half "$2" && relay_with "$1" "$WORK/$2.half"; }
# settle <id> — poll the operation until the chain answered; STATUS is where it ended.
STATUS=""
settle() {
  local i
  for i in $(seq 1 30); do
    STATUS=$(jq -r '.status // ""' <<<"$BODY")
    [[ "$STATUS" == success || "$STATUS" == failed || "$STATUS" == closed ]] && return 0
    sleep 3; op_state "$1"
  done
  return 1
}
# Raw execute_signed on chain from STRANGER: <name> <first-half-file> <second-half-file>, the
# first in the agent's place of the proof. 0 when the transaction went through, 1 when it was
# sent and did not, 2 when there was nothing to send (the proof or the arguments could not be
# built); the CLI's output stays in OUT. The proof is 14 KB: the arguments go to near-cli in
# a file.
execute_signed_raw() {
  node "$AGENT_JS" proof "$2" "$3" > "$WORK/$1.proof" \
    && node "$AGENT_JS" execute-args "$WORK/$1.msg" "$WORK/$1.proof" > "$WORK/$1.args.json" || { OUT="the proof could not be built"; return 2; }
  OUT=$(near contract call-function as-transaction "$AGENT_ACC" w_execute_signed file-args "$WORK/$1.args.json" \
    prepaid-gas '300 Tgas' attached-deposit '0 NEAR' sign-as "$STRANGER" \
    network-config "$NETWORK" sign-with-keychain send 2>&1)
}
near_refusal() { grep -oiE '(Smart contract panicked|FunctionCallError|ExecutionError)[^"]{0,160}' <<<"$OUT" | head -1; }
# refused_on_chain <row> <what> <the contract's error> <name> <first-half-file> <second-half-file>
# — a proof the wallet contract must refuse, sent to it: the row passes only when the
# transaction reached the contract and the contract answered with that error of its own. A
# proof that could not be built, a transaction near-cli could not send, and any other failure
# are failures of the row.
refused_on_chain() {
  local row=$1 what=$2 error=$3 rc=0
  execute_signed_raw "$4" "$5" "$6" || rc=$?
  if (( rc == 0 )); then fail "$row the chain took $what"
  elif (( rc == 1 )) && grep -qF "Smart contract panicked: $error" <<<"$OUT"; then pass "$row the chain refuses $what ($error)"
  else fail "$row $what was not refused by the wallet contract as '$error': $(near_refusal || true)${OUT:0:160}"; fi
}

# tx <signer> <contract> <method> <args-json> <deposit> — a transaction; its output in OUT.
# One refused for its nonce was never applied (near-cli read the key's nonce from a node a
# block behind) and is sent again.
tx() {
  local attempt rc
  for attempt in 1 2 3; do
    OUT=$(near --quiet contract call-function as-transaction "$2" "$3" json-args "$4" \
      prepaid-gas '100 Tgas' attached-deposit "$5" sign-as "$1" network-config "$NETWORK" \
      sign-with-keychain send 2>&1); rc=$?
    sleep 3
    # Sent again only when the chain refused it before it ran: a nonce another
    # transaction took, or a block hash the chain no longer accepts.
    grep -q -e 'Transaction nonce .* must be account\[access_key\].nonce' -e 'Transaction has expired' <<<"$OUT" || return $rc
  done
  return $rc
}
# policy_chain [key] — the policy entry under the key on chain as version/locked/frozen: by
# default wallet 0's wallet contract's (CPUB0); chain_shows waits for it.
policy_chain() { near_view "$CONTRACT_ID" get_wallet_policy "$(jq -nc --arg k "${1:-${CPUB0:-}}" '{wallet_pubkey:$k}')" | jq -r '"\(.version)/\(.locked)/\(.frozen)"' 2>/dev/null; }
chain_shows() { # chain_shows <row and what> <version/locked/frozen> [key]
  local i got=""
  for i in 1 2 3 4 5 6; do got=$(policy_chain "${3:-}"); [[ "$got" == "$2" ]] && break; sleep 3; done
  [[ "$got" == "$2" ]] && pass "$1: the chain shows version/locked/frozen $got" || fail "$1: the chain shows $got, expected $2"
}
# entry_version <key> — the version of the policy entry under the key on chain; 0 when the key
# has no entry, nothing when the chain did not answer.
entry_version() {
  near_view "$CONTRACT_ID" get_wallet_policy "$(jq -nc --arg k "$1" '{wallet_pubkey:$k}')" \
    | jq -er 'if . == null then 0 else (.version | select(type == "number")) end' 2>/dev/null
}
# entry_versions_are <a-key> <a-version> <c-key> <c-version> — both entries show the versions
# named, waited for.
entry_versions_are() {
  local i
  for i in 1 2 3 4 5 6 7 8; do
    [[ "$(entry_version "$1")/$(entry_version "$3")" == "$2/$4" ]] && return 0
    sleep 3
  done
  return 1
}
# policy_signed <wk> <agent|wallet_contract> <policy-json> — one of the wallet's two policies
# encrypted and signed for the owner to store: ENC_ANSWER is the encrypt answer, SIGN_ANSWER
# the sign answer, P_ENC the ciphertext and P_ARGS the store_wallet_policy arguments. 1 when
# either step answered no ciphertext or no signature (HTTP and BODY say why).
ENC_ANSWER=""; SIGN_ANSWER=""; P_ENC=""; P_ARGS=""
policy_signed() {
  local wk=$1 of=$2
  P_ENC=""; P_ARGS=""; SIGN_ANSWER=""
  api_wk "$wk" POST /wallet/v1/encrypt-policy "$(jq -c --arg of "$of" '. + {policy_of:$of}' <<<"$3")" >/dev/null
  ENC_ANSWER=$BODY
  P_ENC=$(jq -r '.encrypted_base64 // ""' <<<"$BODY" 2>/dev/null); [[ -n "$P_ENC" ]] || return 1
  api_wk "$wk" POST /wallet/v1/sign-policy "$(jq -nc --arg ed "$P_ENC" --arg c "$OWNER" --arg of "$of" '{encrypted_data:$ed, caller:$c, policy_of:$of}')" >/dev/null
  SIGN_ANSWER=$BODY
  [[ "$HTTP" == 200 && -n "$(jq -r '.signature_hex // ""' <<<"$BODY" 2>/dev/null)" ]] || return 1
  P_ARGS=$(jq -c --arg ed "$P_ENC" '{wallet_pubkey:("ed25519:" + .public_key_hex), encrypted_data:$ed, wallet_signature:.signature_hex, version, locked, valid_until}' <<<"$BODY")
}
# store_one <store args> — the owner's store_wallet_policy of one entry.
store_one() { tx "$OWNER" "$CONTRACT_ID" store_wallet_policy "$1" '0.1 NEAR'; }
# store_both <store args> <store args> — the owner stores two entries in ONE transaction: two
# store_wallet_policy actions, both applied or neither.
store_both() {
  OUT=$(near --quiet transaction construct-transaction "$OWNER" "$CONTRACT_ID" \
    add-action function-call store_wallet_policy json-args "$1" prepaid-gas '100.0 Tgas' attached-deposit '0.1 NEAR' \
    add-action function-call store_wallet_policy json-args "$2" prepaid-gas '100.0 Tgas' attached-deposit '0.1 NEAR' \
    skip network-config "$NETWORK" sign-with-keychain send 2>&1)
}
# The working account of wallet 0, through its wk_ (WK0): the agent's door, judged by the
# agent's policy. Each sets HTTP and BODY.
wa_transfer() { # wa_transfer <to> <yoctoNEAR>
  api_wk "$WK0" POST /wallet/v1/transfer "$(jq -nc --arg to "$1" --arg a "$2" '{chain:"near", to:$to, amount:$a}')" >/dev/null
}
wa_call() { # wa_call <receiver> <method> <deposit>
  api_wk "$WK0" POST /wallet/v1/call "$(jq -nc --arg r "$1" --arg m "$2" --arg d "$3" '{receiver_id:$r, method_name:$m, args:{}, deposit:$d, gas:"30000000000000"}')" >/dev/null
}
# wa_until <error code | ok> <command…> — the command until it is refused with the code named
# (or answers 200 for `ok`): a write on chain reaches the coordinator within a minute. Only
# for probes whose passing moves next to nothing.
wa_until() {
  local want=$1 i; shift
  for i in $(seq 1 20); do
    "$@"
    if [[ "$want" == ok ]]; then [[ "$HTTP" == 200 ]] && return 0
    elif [[ "$(jq -r '.error // ""' <<<"$BODY" 2>/dev/null)" == "$want" ]]; then return 0; fi
    sleep 3
  done
  return 1
}
# spent_of <agent|wallet_contract> — the day's NEAR the policy's own purse counts, as the
# owner's policy page shows it; nothing when it was not read.
spent_of() {
  api_wk "$WK0" GET "/wallet/v1/policy?of=$1" >/dev/null
  [[ "$HTTP" == 200 ]] || return 1
  jq -r '.usage.daily.native.spent // "0" | tostring' <<<"$BODY" 2>/dev/null
}
# What the wallet contract has spent of its daily NEAR: its own purse.
spent_today() { spent_of wallet_contract; }
# spent_moves <agent|wallet_contract> <before> — the purse's figure once it is not <before>,
# waited for; <before> when it did not move.
spent_moves() {
  local i now=""
  for i in 1 2 3 4 5 6; do now=$(spent_of "$1"); [[ -n "$now" && "$now" != "$2" ]] && break; sleep 3; done
  printf '%s' "${now:-$2}"
}
# A write on chain reaches the coordinator within a minute, and a wallet has one prepared
# operation at a time, so neither wait leaves one behind. ASKED is the id of the last ask.
# ask_until <name> <op> <status> — the agent asks under ONE id until the answer's status is
# the one named: a refusal writes no operation, so the id is judged anew each time.
ASKED=""
ask_until() {
  local i
  ASKED="$1-$TS"
  for i in $(seq 1 20); do
    ask "$ASKED" "$2"
    [[ "$(jq -r '.status // ""' <<<"$BODY" 2>/dev/null)" == "$3" ]] && return 0
    sleep 3
  done
  return 1
}
# refused_until <name> <op> <error> — the agent asks until the refusal named, a new id each
# time. An ask the coordinator still prepares is an operation: it is signed and relayed to its
# end before the next ask.
refused_until() {
  local i
  for i in $(seq 1 20); do
    ASKED="$1$i-$TS"; ask "$ASKED" "$2"
    [[ "$(jq -r '.error // ""' <<<"$BODY" 2>/dev/null)" == "$3" ]] && return 0
    if [[ "$(jq -r '.status // ""' <<<"$BODY" 2>/dev/null)" == awaiting_signature ]]; then
      keep_prepared early
      relay_signed "$ASKED" early
      [[ "$HTTP" == 200 ]] && settle "$ASKED"
    fi
    sleep 3
  done
  return 1
}
# run_prepared <row> <name> <op> — the operation in BODY is waiting for the agent: checked,
# signed last, relayed, settled.
run_prepared() {
  keep_prepared "$2"
  check_prepared "$2" "$3" && pass "$1 prepared: the request is the transfer asked for, and the TEE's half is valid" \
    || fail "$1 the prepared request is not the operation asked for"
  relay_signed "$ASKED" "$2"
  if [[ "$HTTP" == 200 ]] && settle "$ASKED" && [[ "$STATUS" == success ]]; then pass "$1 the agent's half last: executed"
  else fail "$1 relay: $HTTP status=$STATUS $(why)"; fi
}

# ── P ────────────────────────────────────────────────────────────────────────
log "P  the build and the agent's side"
APPROVED=$(near_view "$DAO" get_approved_wallet_contracts '{}')
if jq -e --arg b "$BUILD" 'index($b) != null' <<<"$APPROVED" >/dev/null 2>&1; then pass "P  $DAO lists the build $BUILD"
else echo "✗ $DAO does not list $BUILD: $APPROVED" >&2; exit 1; fi
if [[ -d "$VECTORS" ]] && node "$AGENT_JS" selftest "$VECTORS" >/dev/null; then pass "P  the agent's side matches custody-core's vectors: $(node "$AGENT_JS" selftest "$VECTORS" | grep -oE '[0-9]+ checks')"
else echo "✗ custody_agent.mjs does not match the vectors in $VECTORS" >&2; exit 1; fi

# ── F ────────────────────────────────────────────────────────────────────────
log "F  the owner $OWNER and its wallet"
EXIT_CFG=$(near_view "$DAO" get_config | jq -c '.exit // empty' 2>/dev/null)
[[ -n "$EXIT_CFG" ]] || { echo "✗ $DAO offers no exit" >&2; exit 1; }
REG_FEE=$(jq -r .registration_fee <<<"$EXIT_CFG"); MIN_W=$(jq -r .min_window_secs <<<"$EXIT_CFG")
KP=$(node "$HOS_LIB_DIR/ed25519_keypair.mjs")
( umask 077; jq -c --arg a "$OWNER" '. + {account_id:$a}' <<<"$KP" > "$OWNER_CREDS" )
unset KP
OWNER_PUB=$(jq -r .public_key "$OWNER_CREDS")
# create_account <account> <amount> <public key> <signer> — once more after a failure: another
# process signing as the same account can take the nonce.
create_account() {
  local try
  for try in 1 2; do
    OUT=$(near account create-account fund-myself "$1" "$2" use-manually-provided-public-key "$3" \
      sign-as "$4" network-config "$NETWORK" sign-with-keychain send 2>&1)
    for _ in 1 2 3 4 5 6 7 8; do account_exists "$1" && return 0; sleep 2; done
    warn "creating $1 (attempt $try): $(near_why "$OUT")"
  done
  return 1
}
create_account "$OWNER" '3 NEAR' "$OWNER_PUB" "$PARENT" || { echo "✗ $OWNER was not created" >&2; exit 1; }
FEE="$REG_FEE yoctoNEAR"
tx "$OWNER" "$DAO" register_exit_owner "$(jq -nc --argjson w "$MIN_W" '{exit_window_sec:$w}')" "$FEE" \
  || { echo "✗ register_exit_owner: $(near_why "$OUT")" >&2; exit 1; }

# new_wallet <seed> → WID, WK, WACC: an agent link, and the owner's NEP-413 proof for it.
new_wallet() {
  api - POST /wallet/v1/exit-link "$(jq -nc --arg s "$1" '{seed:$s}')" >/dev/null
  local link; link=$(jq -r '.link // ""' <<<"$BODY"); WK=$(jq -r '.api_key // ""' <<<"$BODY")
  [[ "$HTTP" == 200 && -n "$link" && "$WK" == wk_* ]] || return 1
  api - POST /wallet/v1/owner-wallet/prepare "$(jq -nc --arg l "$link" --arg a "$OWNER" '{link:$l, account_id:$a}')" >/dev/null
  local msg nonce sig; msg=$(jq -r '.message // ""' <<<"$BODY"); [[ -n "$msg" ]] || return 1
  nonce=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
  sig=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$OWNER_CREDS")" "$RECOVERY_BIN" sign-nep413 \
    --message "$msg" --recipient outlayer:owner-wallet --nonce-base64 "$nonce" | jq -r .signature)
  api - POST /wallet/v1/owner-wallet "$(jq -nc --arg l "$link" --arg a "$OWNER" --arg pk "$OWNER_PUB" \
    --arg s "$sig" --arg n "$nonce" '{link:$l, account_id:$a, public_key:$pk, signature:$s, nonce:$n}')" >/dev/null
  # The first wallet writes the escrow; the keystore may read its own write back too early.
  if [[ "$HTTP" != 200 && "$(jq -r '.message // ""' <<<"$BODY")" == *"is not on chain after its write"* ]]; then
    sleep 10
    api - POST /wallet/v1/owner-wallet "$(jq -nc --arg l "$link" --arg a "$OWNER" --arg pk "$OWNER_PUB" \
      --arg s "$sig" --arg n "$nonce" '{link:$l, account_id:$a, public_key:$pk, signature:$s, nonce:$n}')" >/dev/null
  fi
  [[ "$HTTP" == 200 ]] || return 1
  WID=$(jq -r .wallet_id <<<"$BODY"); WACC=$(jq -r .near_account_id <<<"$BODY")
}
if new_wallet 0; then WID0=$WID WK0=$WK WACC0=$WACC; pass "F  the owner's wallet: $WID0 (working account $WACC0)"
else echo "✗ the owner's wallet was not created: $HTTP $(why)" >&2; exit 1; fi
# The working account pays the gas of each relay.
if fund_account "$WACC0" 1; then pass "F  the working account funded with 1 NEAR"
else fail "F  the working account could not be funded"; fi

# ── W9 ───────────────────────────────────────────────────────────────────────
log "W9 a wallet with no wallet contract has the agent's policy alone"
api_wk "$WK0" GET '/wallet/v1/policy?of=wallet_contract' >/dev/null
[[ "$HTTP" == 400 && "$(jq -r '.error // ""' <<<"$BODY")" == bad_request ]] && grep -q 'has no wallet contract' <<<"$BODY" \
  && pass "W9 GET /wallet/v1/policy?of=wallet_contract of a wallet with no wallet contract: 400 bad_request" \
  || fail "W9 ?of=wallet_contract with no wallet contract answered $HTTP $(why)"
api_wk "$WK0" POST /wallet/v1/encrypt-policy "$(jq -nc --arg w "$WID0" '{wallet_id:$w, policy_of:"wallet_contract", rules:{transaction_types:["transfer"]}}')" >/dev/null
[[ "$HTTP" == 400 && -z "$(jq -r '.encrypted_base64 // ""' <<<"$BODY")" ]] && grep -q 'has no wallet contract' <<<"$BODY" \
  && pass "W9 encrypt-policy as policy_of wallet_contract there: 400, nothing encrypted" \
  || fail "W9 encrypt-policy as wallet_contract with no wallet contract answered $HTTP $(why)"
api_wk "$WK0" GET '/wallet/v1/policy?of=contract' >/dev/null
[[ "$HTTP" == 400 ]] && grep -q 'names no policy' <<<"$BODY" && pass "W9 ?of= naming no policy (contract): 400" \
  || fail "W9 ?of=contract answered $HTTP $(why)"

# ── S1 ───────────────────────────────────────────────────────────────────────
log "S1 the setup"
api_wk "$WK0" GET /wallet/v1/contract/key >/dev/null
TEE_HASH=$(jq -r '.tee_key_hash // ""' <<<"$BODY")
[[ "$HTTP" == 200 && "$TEE_HASH" =~ ^[0-9a-f]{64}$ && "$(jq -c '[.standard, .root]' <<<"$BODY")" == '["wallet-two-key-ml-dsa-65","ckd-bls12-381:0"]' ]] \
  && pass "S1 the hash of the wallet's TEE key, with its standard and its root" || fail "S1 /wallet/v1/contract/key: $HTTP $(why)"
[[ "$(jq -r 'has("tee_public_key")' <<<"$BODY")" == false ]] && pass "S1 the answer carries the key's hash and no key" || fail "S1 /wallet/v1/contract/key carries tee_public_key: the key itself is not part of the answer"
api_wk "$WK0" POST /wallet/v1/contract/setup "$(jq -nc --arg r "$(openssl rand -hex 32)" '{recipient_public_key:$r}')" >/dev/null
[[ "$HTTP" == 400 ]] && pass "S1 a setup opened with a key that is not an X-Wing key (32 bytes in hex): 400" || fail "S1 a 32-byte one-time key answered $HTTP $(why)"
RPUB=$(node "$AGENT_JS" setup-key-new "$WORK/setup.x")
TO=$(node "$AGENT_JS" setup-key-hash "$RPUB")
api_wk "$WK0" POST /wallet/v1/contract/setup "$(jq -nc --arg r "$RPUB" '{recipient_public_key:$r}')" >/dev/null
SETUP_TOKEN=$(jq -r '.token // ""' <<<"$BODY")
[[ "$HTTP" == 200 && -n "$SETUP_TOKEN" ]] && pass "S1 the agent opened a setup" || { fail "S1 open: $HTTP $(why)"; verdict on_chain_custody; exit 1; }
api_wk "$WK0" GET /wallet/v1/contract/setup >/dev/null
[[ "$HTTP" == 200 && "$(jq -r .done <<<"$BODY")" == false ]] && pass "S1 the agent sees it not done" || fail "S1 not done: $HTTP $(why)"

# The owner's page: what the setup token shows.
owner_page() { # owner_page <METHOD> [body]
  local out bodyf; out=$(mktemp "$WORK/out.XXXXXX"); throttle
  local -a args=(-sS -o "$out" -w '%{http_code}' -X "$1" "$COORDINATOR_URL/wallet/v1/contract/setup/owner" --max-time 60 -H @-)
  if [[ -n "${2:-}" ]]; then bodyf=$(mktemp "$WORK/body.XXXXXX"); printf '%s' "$2" > "$bodyf"; args+=(-H 'Content-Type: application/json' --data-binary @"$bodyf"); fi
  HTTP=$(curl "${args[@]}" <<<"Authorization: Bearer $SETUP_TOKEN" 2>/dev/null)
  BODY=$(tr -d '\n' < "$out"); rm -f "$out" ${bodyf:+"$bodyf"}
}
# The agent's collect, as the SDK's collectSetup: the setup answer in BODY, the TEE key's
# statement read here; agent_collect <wk> <x-file> <out> [setup-json]. Prints the account.
agent_collect() {
  local setup=${4:-$BODY}
  api_wk "$1" GET /wallet/v1/contract/key >/dev/null
  jq -nc --argjson s "$setup" --argjson k "$BODY" '{setup:$s, key:$k}' \
    | RPC_URL="$RPC_URL" node "$AGENT_JS" collect "$2" "$OWNER" "$DAO" "$3"
}
owner_page GET
if [[ "$HTTP" == 200 && "$(jq -c '[.wallet_id, .owner, .tee_key_hash, .recipient_public_key, .agent_key_request.recipient]' <<<"$BODY")" == "$(jq -nc --arg w "$WID0" --arg o "$OWNER" --arg t "$TEE_HASH" --arg r "$RPUB" '[$w,$o,$t,$r,"outlayer-agent-key"]')" ]]; then
  pass "S1 the owner's page shows the wallet, the owner, the hash of the TEE key and the agent's one-time key"
else fail "S1 the owner's page: $HTTP $(why)"; fi
# The page seals only to the key the link names: `to` came from the agent, the key from the API.
[[ "$(node "$AGENT_JS" setup-key-hash "$(jq -r '.recipient_public_key // ""' <<<"$BODY")" 2>/dev/null)" == "$TO" ]] \
  && pass "S1 the one-time key the API shows hashes to \`to\` of the agent's link" || fail "S1 the API's one-time key is not the link's"
# The page uses the TEE key only once the keystore's statement over it checks out.
if STATED=$(RPC_URL="$RPC_URL" node "$AGENT_JS" tee-statement "$DAO" "$OWNER" "$WID0" <<<"$BODY" 2>&1) && [[ "$STATED" == "$TEE_HASH" ]]; then
  pass "S1 the TEE key's hash comes with the keystore's statement: signed by a key $DAO approves, for this owner, wallet, standard and root"
else fail "S1 the keystore's statement over the TEE key: $STATED"; fi
AK_MSG=$(jq -r '.agent_key_request.message' <<<"$BODY"); AK_NONCE=$(jq -r '.agent_key_request.nonce_base64' <<<"$BODY")
AK_SIG=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$OWNER_CREDS")" "$RECOVERY_BIN" sign-nep413 \
  --message "$AK_MSG" --recipient outlayer-agent-key --nonce-base64 "$AK_NONCE" | jq -r .signature)
AGENT_KEY_SIGNATURE="$AK_SIG" node "$AGENT_JS" seed "$OWNER" "$WID0" "$WORK/owner_side.seed"
AK_SIG2=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$OWNER_CREDS")" "$RECOVERY_BIN" sign-nep413 \
  --message "$AK_MSG" --recipient outlayer-agent-key --nonce-base64 "$AK_NONCE" | jq -r .signature)
[[ "$AK_SIG" == "$AK_SIG2" ]] && pass "S1 the owner's signature repeats: the agent's key needs no backup" || fail "S1 the owner's signature differs on a second signing"
( umask 077; printf '%s' "$AK_SIG" > "$WORK/ak.sig" )
unset AK_SIG AK_SIG2
AGENT_PUB=$(AGENT_SEED_FILE="$WORK/owner_side.seed" node "$AGENT_JS" pub)
AGENT_HASH=$(AGENT_SEED_FILE="$WORK/owner_side.seed" node "$AGENT_JS" pub-hash)
[[ ${#AGENT_PUB} == 2604 && "$AGENT_HASH" =~ ^[0-9a-f]{64}$ ]] || fail "S1 the agent's key: ${#AGENT_PUB} characters, hash '$AGENT_HASH'"

# The account: created with the owner's key, the build installed with the two key hashes
# (the agent's, then the TEE's), every key removed.
( umask 077; jq -c --arg a "$AGENT_ACC" '. + {account_id:$a}' "$OWNER_CREDS" > "$AGENT_CREDS" )
create_account "$AGENT_ACC" '0.5 NEAR' "$OWNER_PUB" "$OWNER" || fail "S1 $AGENT_ACC was not created"
OUT=$(near contract deploy "$AGENT_ACC" use-global-hash "$BUILD" with-init-call w_init \
  json-args "$(jq -nc --arg p "$AGENT_HASH$TEE_HASH" '{public_key:$p}')" prepaid-gas '10 Tgas' attached-deposit '1 yoctoNEAR' \
  network-config "$NETWORK" sign-with-keychain send 2>&1) && pass "S1 $AGENT_ACC created and the build installed with the pair of hashes" \
  || fail "S1 the install: $(near_why "$OUT")"
OUT=$(near account delete-keys "$AGENT_ACC" public-keys "$OWNER_PUB" network-config "$NETWORK" sign-with-keychain send 2>&1) \
  || fail "S1 the owner's key was not removed: $(near_why "$OUT")"
# The page refuses a one-time key that is not the one the link names.
OTHER_RPUB=$(node "$AGENT_JS" setup-key-new "$WORK/other.x"); rm -f "$WORK/other.x"
if OUT=$(AGENT_KEY_SIGNATURE="$(cat "$WORK/ak.sig")" node "$AGENT_JS" seal "$OTHER_RPUB" "$TO" "$OWNER" "$WID0" "$OWNER_PUB" 2>&1); then
  fail "S1 the page sealed to a one-time key that is not the link's"
elif grep -q 'not the one the setup link names' <<<"$OUT"; then pass "S1 the page seals to no key but the one \`to\` names"
else fail "S1 a key that is not the link's was refused for another reason: $OUT"; fi
SEALED=$(AGENT_KEY_SIGNATURE="$(cat "$WORK/ak.sig")" node "$AGENT_JS" seal "$RPUB" "$TO" "$OWNER" "$WID0" "$OWNER_PUB")
[[ ${#SEALED} == 1644 ]] && pass "S1 the sealed owner's signature: 1233 bytes (1644 characters of base64)" || fail "S1 the seal is ${#SEALED} characters"
# finish <account> <agent-public-key> <sealed> — the page's last request.
finish() { owner_page POST "$(jq -nc --arg a "$1" --arg k "$2" --arg s "$3" '{account_id:$a, agent_public_key:$k, sealed_agent_key:$s}')"; }
# finish_word <account> <agent-public-key> <sealed> <owner_signature json> — the same, with the owner's word.
finish_word() { owner_page POST "$(jq -nc --arg a "$1" --arg k "$2" --arg s "$3" --argjson w "$4" '{account_id:$a, agent_public_key:$k, sealed_agent_key:$s, owner_signature:$w}')"; }
# handover_word <account> <agent-key-hash> <token> — the owner's NEP-413 signature of the hand-over in
# the setup of <token>: {public_key, signature}, what `owner_signature` takes.
handover_word() {
  local nonce; nonce=$(printf '%s' "$3" | openssl dgst -sha256 -binary | base64)
  CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$OWNER_CREDS")" "$RECOVERY_BIN" sign-nep413 \
    --message "$(printf 'Give your OutLayer agent the wallet contract %s. Sign it only on app.outlayer.ai, when you set up an agent of yours.\nOwner: %s\nWallet: %s\nAgent key: %s' "$1" "$OWNER" "$WID0" "$2")" \
    --recipient outlayer-wallet-contract-setup --nonce-base64 "$nonce"
}
finish "$OWNER.evil.testnet" "$AGENT_PUB" "$SEALED"
[[ "$HTTP" == 400 ]] && pass "S3 a setup naming an account outside the owner's: 400" || fail "S3 an outside account answered $HTTP $(why)"
# Another ML-DSA key in the agent's place: the chain holds the hash of the agent's, not of this one.
openssl rand -hex 32 > "$WORK/stranger.seed"
STRANGER_PUB=$(AGENT_SEED_FILE="$WORK/stranger.seed" node "$AGENT_JS" pub)
finish "$AGENT_ACC" "$STRANGER_PUB" "$SEALED"
[[ "$HTTP" == 400 ]] && grep -q "is not the agent's key of the wallet contract" <<<"$BODY" \
  && pass "S3 a setup with an agent key that does not hash to the pair's first half: 400" || fail "S3 another agent key answered $HTTP $(why)"
finish "$AGENT_ACC" "$AGENT_HASH" "$SEALED"
[[ "$HTTP" == 400 ]] && pass "S3 the key's hash in place of the key: 400" || fail "S3 a hash as the agent key answered $HTTP $(why)"
owner_page POST "$(jq -nc --arg a "$AGENT_ACC" --arg s "$SEALED" '{account_id:$a, sealed_agent_key:$s}')"
[[ "$HTTP" == 422 ]] && pass "S3 a finish with no agent key: 422, the body is not the request" || fail "S3 a finish with no agent key answered $HTTP $(why)"
finish "$AGENT_ACC" "$AGENT_PUB" "$(openssl rand -base64 145 | tr -d '\n')"
[[ "$HTTP" == 400 && "$(jq -r '.error // ""' <<<"$BODY")" == bad_request ]] && pass "S3 a sealed key that is not 1233 bytes (145 random ones): 400 bad_request" || fail "S3 a 145-byte seal answered $HTTP $(why)"
finish "$AGENT_ACC" "$AGENT_PUB" "$SEALED"
if [[ "$HTTP" == 200 && "$(jq -c '[.account_id, .agent_public_key, .agent_key_hash]' <<<"$BODY")" == "$(jq -nc --arg a "$AGENT_ACC" --arg k "$AGENT_PUB" --arg h "$AGENT_HASH" '[$a,$k,$h]')" ]]; then
  pass "S1 the owner finished the setup: the coordinator read the pair from the chain and held the agent's key to its hash"
else fail "S1 the owner's finish: $HTTP $(why)"; fi
owner_page GET
[[ "$HTTP" == 409 ]] && grep -q "\`$AGENT_ACC\`" <<<"$BODY" && pass "S3 the spent token says the setup was finished, with its account (409)" \
  || fail "S3 the spent token answered $HTTP $(why)"

# The agent collects its key.
api_wk "$WK0" GET /wallet/v1/contract/setup >/dev/null
if [[ "$HTTP" == 200 && "$(jq -c '[.done, .collected, .account_id, .agent_public_key]' <<<"$BODY")" == "$(jq -nc --arg a "$AGENT_ACC" --arg k "$AGENT_PUB" '[true,false,$a,$k]')" ]]; then
  SETUP_DONE=$BODY
  if COLLECTED=$(agent_collect "$WK0" "$WORK/setup.x" "$WORK/agent.seed" 2>&1) && [[ "$COLLECTED" == "$AGENT_ACC" ]] \
     && [[ "$(AGENT_SEED_FILE="$WORK/agent.seed" node "$AGENT_JS" pub)" == "$AGENT_PUB" ]]; then
    pass "S1 the agent's collect verified the owner's NEP-413 signature, its key as a full-access key of $OWNER on chain, and the pair of hashes on $AGENT_ACC: the contract's agent key"
  else fail "S1 the agent's collect: $COLLECTED"; fi
  # Anyone who knows the one-time key can seal to it: a signature of the owner's message by a
  # key of its own, with the account it would name, is refused by the chain's access keys.
  KP=$(node "$HOS_LIB_DIR/ed25519_keypair.mjs")
  FORGED_SIG=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key <<<"$KP")" "$RECOVERY_BIN" sign-nep413 \
    --message "$AK_MSG" --recipient outlayer-agent-key --nonce-base64 "$AK_NONCE" | jq -r .signature)
  FORGED=$(AGENT_KEY_SIGNATURE="$FORGED_SIG" node "$AGENT_JS" seal "$RPUB" "$TO" "$OWNER" "$WID0" "$(jq -r .public_key <<<"$KP")")
  unset KP FORGED_SIG
  if OUT=$(agent_collect "$WK0" "$WORK/setup.x" "$WORK/forged.seed" "$(jq -c --arg s "$FORGED" '.sealed_agent_key = $s' <<<"$SETUP_DONE")" 2>&1); then
    fail "S1 a seal of a signature by a key that is not the owner's was taken: $OUT"
  elif grep -q "is not a full-access key of $OWNER" <<<"$OUT"; then
    pass "S1 a seal of a signature by a key that is not the owner's is refused at the agent (view_access_key on chain)"
  else fail "S1 the forged seal was refused for another reason: $OUT"; fi
  rm -f "$WORK/forged.seed"
  # The agent stored its key: the sealed key is dropped, and the setup stays done.
  api_wk "$WK0" POST /wallet/v1/contract/setup/collected >/dev/null
  WANT_COLLECTED=$(jq -nc --arg a "$AGENT_ACC" --arg k "$AGENT_PUB" '[true,true,$a,$k,false]')
  [[ "$HTTP" == 200 && "$(jq -c '[.done, .collected, .account_id, .agent_public_key, has("sealed_agent_key")]' <<<"$BODY")" == "$WANT_COLLECTED" ]] \
    && pass "S1 the agent says it stored its key: collected, and the sealed key is not answered again" || fail "S1 collected: $HTTP $(why)"
  api_wk "$WK0" GET /wallet/v1/contract/setup >/dev/null
  [[ "$HTTP" == 200 && "$(jq -c '[.done, .collected, .account_id, .agent_public_key, has("sealed_agent_key")]' <<<"$BODY")" == "$WANT_COLLECTED" ]] \
    && pass "S1 the setup stays done after the collect, with no sealed key" || fail "S1 the setup after the collect: $HTTP $(why)"
  api_wk "$WK0" POST /wallet/v1/contract/setup/collected >/dev/null
  [[ "$HTTP" == 200 && "$(jq -r .collected <<<"$BODY")" == true ]] && pass "S1 saying it again changes nothing (200, collected)" || fail "S1 a second collected: $HTTP $(why)"
else fail "S1 the agent's collect: $HTTP $(why)"; fi
skip "S1 a link without \`to\`: the suite finishes the setup with the token and opens no link; the page's setupLink refuses one (dashboard test/wallet-contract.test.mjs)"
rm -f "$WORK/owner_side.seed"
export AGENT_SEED_FILE="$WORK/agent.seed" ACCOUNT_OF_AGENT="$AGENT_ACC" TEE_OF_AGENT="$TEE_HASH"

# ── S2 ───────────────────────────────────────────────────────────────────────
log "S2 the wallet contract on chain"
GCH=$(view_account "$AGENT_ACC" | jq -r '.result.global_contract_hash // ""')
[[ "$GCH" == "$BUILD" ]] && pass "S2 $AGENT_ACC runs the approved build" || fail "S2 the account runs '$GCH'"
ON_CHAIN_PAIR=$(near_view "$AGENT_ACC" w_public_key '{}' | tr -d '"')
[[ "$ON_CHAIN_PAIR" == "$AGENT_HASH$TEE_HASH" ]] && pass "S2 w_public_key is the pair of hashes registered" || fail "S2 w_public_key is '$ON_CHAIN_PAIR'"
KEYS=$(access_keys "$AGENT_ACC")
[[ "$KEYS" == "[]" ]] && pass "S2 the account has no access key" || fail "S2 access keys left: $KEYS"
api_wk "$WK0" GET /wallet/v1/contract >/dev/null
[[ "$HTTP" == 200 && "$(jq -c '[.account_id, .agent_public_key, .agent_key_hash]' <<<"$BODY")" == "$(jq -nc --arg a "$AGENT_ACC" --arg k "$AGENT_PUB" --arg h "$AGENT_HASH" '[$a,$k,$h]')" ]] \
  && pass "S2 GET /wallet/v1/contract names it, with the agent's key and its hash" || fail "S2 /wallet/v1/contract: $HTTP $(why)"
# The key the wallet contract's policy is stored under: its own entry, apart from the agent's.
CPUB0=$(jq -r '.contract_policy_pubkey // ""' <<<"$BODY")
[[ "$CPUB0" =~ ^ed25519:[0-9a-f]{64}$ ]] && pass "S2 it names the key of the wallet contract's policy ($CPUB0)" \
  || fail "S2 contract_policy_pubkey is '$CPUB0'"
api_wk "$WK0" GET /wallet/v1/contract >/dev/null
[[ "$(jq -r '.contract_policy_pubkey // ""' <<<"$BODY")" == "$CPUB0" ]] && pass "S2 asked again, the same key: it is kept" \
  || fail "S2 contract_policy_pubkey changed between two reads"

# ── S4 + S3 ──────────────────────────────────────────────────────────────────
log "S4 a second wallet, on the owner's own account"
if new_wallet 1; then
  WID1=$WID WK1=$WK
  api_wk "$WK1" GET /wallet/v1/contract/key >/dev/null; TEE1=$(jq -r '.tee_key_hash // ""' <<<"$BODY")
  [[ "$TEE1" != "$TEE_HASH" && "$TEE1" =~ ^[0-9a-f]{64}$ ]] && pass "S4 each wallet has its own TEE key" || fail "S4 TEE key hash of wallet 1: '$TEE1'"
  # Another agent key for it, from the owner's signature for that wallet.
  api_wk "$WK1" POST /wallet/v1/contract/setup "$(jq -nc --arg r "$RPUB" '{recipient_public_key:$r}')" >/dev/null
  SETUP_TOKEN=$(jq -r '.token // ""' <<<"$BODY")
  owner_page GET
  S4_SIG=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$OWNER_CREDS")" "$RECOVERY_BIN" sign-nep413 \
    --message "$(jq -r '.agent_key_request.message' <<<"$BODY")" --recipient outlayer-agent-key \
    --nonce-base64 "$(jq -r '.agent_key_request.nonce_base64' <<<"$BODY")" | jq -r .signature)
  AGENT_KEY_SIGNATURE="$S4_SIG" node "$AGENT_JS" seed "$OWNER" "$WID1" "$WORK/s4.seed"
  ( umask 077; printf '%s' "$S4_SIG" > "$WORK/s4.sig" ); unset S4_SIG
  A1=$(AGENT_SEED_FILE="$WORK/s4.seed" node "$AGENT_JS" pub); A1_HASH=$(AGENT_SEED_FILE="$WORK/s4.seed" node "$AGENT_JS" pub-hash)
  [[ "$A1" != "$AGENT_PUB" && "$A1_HASH" != "$AGENT_HASH" ]] && pass "S4 each wallet has its own agent key" || fail "S4 the same agent key for two wallets"
  OUT=$(near contract deploy "$OWNER" use-global-hash "$BUILD" with-init-call w_init \
    json-args "$(jq -nc --arg p "$A1_HASH$TEE1" '{public_key:$p}')" prepaid-gas '10 Tgas' attached-deposit '1 yoctoNEAR' \
    network-config "$NETWORK" sign-with-keychain send 2>&1) || fail "S4 the install on $OWNER: $(near_why "$OUT")"
  finish "$OWNER" "$A1" "$(AGENT_KEY_SIGNATURE="$(cat "$WORK/s4.sig")" node "$AGENT_JS" seal "$RPUB" "$TO" "$OWNER" "$WID1" "$OWNER_PUB")"
  [[ "$HTTP" == 200 && "$(jq -r .account_id <<<"$BODY")" == "$OWNER" ]] && pass "S4 the owner's own account is the second wallet's contract" || fail "S4 finish: $HTTP $(why)"
  [[ "$(access_keys "$OWNER")" == "[\"$OWNER_PUB\"]" ]] && pass "S4 the owner's key stays on it" || fail "S4 keys on $OWNER: $(access_keys "$OWNER")"
  api_wk "$WK1" GET /wallet/v1/contract/setup >/dev/null
  if [[ "$HTTP" == 200 && "$(jq -c '[.done, .account_id, .agent_public_key]' <<<"$BODY")" == "$(jq -nc --arg a "$OWNER" --arg k "$A1" '[true,$a,$k]')" ]]; then
    if COLLECTED=$(agent_collect "$WK1" "$WORK/setup.x" "$WORK/s4.collected" 2>&1) && [[ "$COLLECTED" == "$OWNER" ]] \
       && [[ "$(AGENT_SEED_FILE="$WORK/s4.collected" node "$AGENT_JS" pub)" == "$A1" ]]; then
      pass "S4 the agent collected its key for the owner's own account: the owner's signature, its key on chain and the pair on $OWNER checked"
    else fail "S4 the agent's collect: $COLLECTED"; fi
  else fail "S4 the agent's collect: $HTTP $(why)"; fi
  # name <account> <agent-public-key> — the agent names its wallet contract (PUT).
  name() { api_wk "$WK1" PUT /wallet/v1/contract "$(jq -nc --arg a "$1" --arg k "$2" '{account_id:$a, agent_public_key:$k}')" >/dev/null; }
  name "$AGENT_ACC" "$A1"
  [[ "$HTTP" == 400 ]] && grep -q 'was not set up for this wallet' <<<"$BODY" && pass "S3 the agent cannot name another wallet's contract: 400" \
    || fail "S3 another wallet's contract answered $HTTP $(why)"
  name "$PARENT" "$A1"
  [[ "$HTTP" == 400 ]] && grep -q 'A wallet contract is on' <<<"$BODY" && pass "S3 an account outside the owner's is not named by the agent: 400" \
    || fail "S3 an account outside the owner's answered $HTTP $(why)"
  name "nocode.$OWNER" "$A1"
  [[ "$HTTP" == 400 ]] && grep -q 'does not answer `w_public_key`' <<<"$BODY" && pass "S3 an account of the owner's with no wallet contract: 400" \
    || fail "S3 an account with no contract answered $HTTP $(why)"
  name "$OWNER" "$AGENT_PUB"
  [[ "$HTTP" == 400 ]] && grep -q "is not the agent's key of the wallet contract" <<<"$BODY" \
    && pass "S3 its own contract named with an agent key that does not hash to the pair: 400" || fail "S3 another agent key in PUT answered $HTTP $(why)"
  api_wk "$WK1" PUT /wallet/v1/contract "$(jq -nc --arg a "$OWNER" '{account_id:$a}')" >/dev/null
  [[ "$HTTP" == 422 ]] && pass "S3 a PUT with no agent key: 422, the body is not the request" || fail "S3 a PUT with no agent key answered $HTTP $(why)"
  api_wk "$WK1" GET /wallet/v1/contract >/dev/null
  [[ "$(jq -c '[.account_id, .agent_public_key]' <<<"$BODY")" == "$(jq -nc --arg a "$OWNER" --arg k "$A1" '[$a,$k]')" ]] \
    && pass "S3 the refused names left the record as it was" || fail "S3 the record after the refusals: $HTTP $(why)"
  name "$OWNER" "$A1"
  [[ "$HTTP" == 200 && "$(jq -c '[.account_id, .agent_key_hash]' <<<"$BODY")" == "$(jq -nc --arg a "$OWNER" --arg h "$A1_HASH" '[$a,$h]')" ]] \
    && pass "S3 named again with its own key: recorded, with the hash read from the chain" || fail "S3 the agent's own PUT: $HTTP $(why)"
  rm -f "$WORK/s4.seed" "$WORK/s4.sig" "$WORK/s4.collected"
else fail "S4 the second wallet: $HTTP $(why)"; fi

# ── N ────────────────────────────────────────────────────────────────────────
log "N  no policy on chain"
TRANSFER_SMALL=$(jq -nc --arg to "$RECIPIENT" '{kind:"transfer", to:$to, amount:"10000000000000000000000"}')   # 0.01 NEAR
# One yoctoNEAR: it shows the rule and leaves the day's total, which later rows count, where it was.
TRANSFER_ONE=$(jq -nc --arg to "$RECIPIENT" '{kind:"transfer", to:$to, amount:"1"}')
ask "n-$TS" "$TRANSFER_ONE"
if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
  keep_prepared n
  pass "N  a wallet contract with no policy is prepared for: awaiting the agent's half"
  check_prepared n "$TRANSFER_ONE" && pass "N  the request is the transfer asked for, under a valid TEE half" \
    || fail "N  the prepared request is not the operation asked for: $(cat "$WORK/n.msg")"
  # relayed, so the wallet's one prepared request is not left in the way of the rows below
  relay_signed "n-$TS" n
  if [[ "$HTTP" == 200 ]] && settle "n-$TS" && [[ "$STATUS" == success ]]; then pass "N  relayed and executed under both signatures"
  else fail "N  relay: $HTTP status=$STATUS $(why)"; fi
else fail "N  without a policy: $HTTP $(why)"; fi
# and a call to the Intents contract is refused with or without a policy
ask "n-intents-$TS" "$(jq -nc '{kind:"call", to:"intents.near", method:"add_public_key", args_base64:"e30=", gas:"30000000000000", deposit:"1"}')"
[[ "$HTTP" == 400 ]] && grep -q 'NEAR Intents contract' <<<"$BODY" && pass "N  a call to the Intents contract is refused (400)" \
  || fail "N  a call to the Intents contract answered $HTTP $(why)"
# and a vault's parent-only methods, on any receiver: a wallet contract on a vault's parent
# account would call them as the parent
for m in unilateral_initiate_recovery finalize_recovery unlocked_add_key set_exit_window; do
  ask "n-vault-$m-$TS" "$(jq -nc --arg m "$m" '{kind:"call", to:"vault.outlayer-alice.testnet", method:$m, args_base64:"e30=", gas:"30000000000000", deposit:"1"}')"
  [[ "$HTTP" == 400 ]] && grep -q "only a vault's parent calls" <<<"$BODY" && pass "N  $m, a vault's parent-only method, is refused (400)" \
    || fail "N  $m answered $HTTP $(why)"
done

# policy_reads <agent|wallet_contract> <jq filter> <want> — GET /wallet/v1/policy?of=… until
# the filter over the answer is <want>, waited for; BODY is the last answer.
policy_reads() {
  local i
  for i in 1 2 3 4 5 6; do
    api_wk "$WK0" GET "/wallet/v1/policy?of=$1" >/dev/null
    [[ "$HTTP" == 200 && "$(jq -cS "$2" <<<"$BODY" 2>/dev/null)" == "$(jq -cS . <<<"$3")" ]] && return 0
    sleep 3
  done
  return 1
}
# A probe of the working account that moves next to nothing: a millionth of a NEAR.
WA_PROBE=1000000000000000000

# ── W2 ───────────────────────────────────────────────────────────────────────
log "W2 the agent's policy alone: the wallet contract runs under the default, not under it"
AGENT_CALLS_ONLY=$(jq -nc --arg w "$WID0" '{wallet_id:$w, rules:{transaction_types:["call"]}}')
WPUB0=""
if policy_signed "$WK0" agent "$AGENT_CALLS_ONLY"; then
  WPUB0="ed25519:$(jq -r .public_key_hex <<<"$SIGN_ANSWER")"
  [[ "$(jq -c '[.policy_of, .wallet_pubkey]' <<<"$ENC_ANSWER")" == "$(jq -nc --arg k "$WPUB0" '["agent",$k]')" && "$(jq -r .policy_of <<<"$SIGN_ANSWER")" == agent ]] \
    && pass "W2 encrypt-policy and sign-policy name the agent's policy and the key it is stored under ($WPUB0)" \
    || fail "W2 the answers: encrypt $(jq -c '[.policy_of, .wallet_pubkey]' <<<"$ENC_ANSWER" 2>/dev/null), sign $(jq -c '[.policy_of, .public_key_hex]' <<<"$SIGN_ANSWER" 2>/dev/null)"
  [[ "$WPUB0" =~ ^ed25519:[0-9a-f]{64}$ && "$WPUB0" != "$CPUB0" ]] && pass "W2 the agent's policy and the wallet contract's are two entries under two keys" \
    || fail "W2 the agent's policy key '$WPUB0' against the contract's '$CPUB0'"
  store_one "$P_ARGS" && pass "W2 the owner stored the agent's policy alone: calls only" || fail "W2 store_wallet_policy: $(near_why "$OUT")"
else fail "W2 the agent's policy was not signed: $HTTP $(why)"; fi
policy_reads agent '[.policy_of, .wallet_pubkey, .policy, .rules.transaction_types]' "$(jq -nc --arg k "$WPUB0" '["agent",$k,"stored",["call"]]')" \
  && pass "W2 GET /wallet/v1/policy reads the agent's: stored, calls only" \
  || fail "W2 GET /wallet/v1/policy: $HTTP $(jq -c '[.policy_of, .wallet_pubkey, .policy, .rules.transaction_types]' <<<"$BODY" 2>/dev/null)"
policy_reads wallet_contract '[.policy_of, .wallet_pubkey, .policy]' "$(jq -nc --arg k "$CPUB0" '["wallet_contract",$k,"none"]')" \
  && pass "W2 GET /wallet/v1/policy?of=wallet_contract: no policy of its own (policy: none), under the contract policy's key" \
  || fail "W2 ?of=wallet_contract: $HTTP $(jq -c '[.policy_of, .wallet_pubkey, .policy]' <<<"$BODY" 2>/dev/null)"
wa_until policy_denied wa_transfer "$RECIPIENT" "$WA_PROBE" && [[ "$HTTP" == 403 ]] \
  && pass "W2 the agent's policy is in force on the working account: its transfer is refused (403 policy_denied)" \
  || fail "W2 the working account's transfer under a calls-only policy answered $HTTP $(why)"
ask "w2-$TS" "$TRANSFER_ONE"
if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
  keep_prepared w2
  check_prepared w2 "$TRANSFER_ONE" || fail "W2 the prepared request is not the operation asked for: $(cat "$WORK/w2.msg")"
  relay_signed "w2-$TS" w2
  if [[ "$HTTP" == 200 ]] && settle "w2-$TS" && [[ "$STATUS" == success ]]; then
    pass "W2 the same transfer from the wallet contract, with no policy of its own, is prepared and executed: the default judges it, not the agent's policy"
  else fail "W2 relay: $HTTP status=$STATUS $(why)"; fi
else fail "W2 a transfer of the wallet contract with the agent's policy alone: $HTTP $(why)"; fi
ask "w2-intents-$TS" "$(jq -nc '{kind:"call", to:"intents.near", method:"add_public_key", args_base64:"e30=", gas:"30000000000000", deposit:"1"}')"
[[ "$HTTP" == 400 ]] && grep -q 'NEAR Intents contract' <<<"$BODY" && pass "W2 under the default a call to the Intents contract is still refused (400)" \
  || fail "W2 a call to the Intents contract answered $HTTP $(why)"

# ── W6 + W7 ──────────────────────────────────────────────────────────────────
log "W6 the owner stores both policies in one transaction"
# The agent's: transfers and calls, 0.001 NEAR a day, the wallet contract exempt (a return to
# it is outside the working account's limits).
AGENT_POLICY=$(jq -nc --arg w "$WID0" --arg c "$AGENT_ACC" '{wallet_id:$w,
  rules:{transaction_types:["transfer","call"], limits:{daily:{native:"1000000000000000000000"}}, recipients:[{address:$c, exempt:true}]}}')
# The wallet contract's: transfers only, 0.05 NEAR a transfer, 0.02 a day without the approver.
APPROVER_PUB=$(jq -r .public_key "$CREDS_DIR/$APPROVER.json")
POLICY=$(jq -nc --arg w "$WID0" --arg a "$APPROVER" --arg k "$APPROVER_PUB" '{wallet_id:$w,
  rules:{transaction_types:["transfer"], limits:{per_transaction:{native:"50000000000000000000000"}}},
  approval:{threshold:{required:1}, approvers:[{id:$a, pubkey:$k}], auto_up_to:{daily:{native:"20000000000000000000000"}}}}')
# The versions before: the agent's as the newest block holds it, the contract's (none yet) 0.
A_V0=""; policy_reads agent '.version | type' '"number"' && A_V0=$(jq -r .version <<<"$BODY")
C_V0=$(entry_version "$CPUB0")
[[ "$A_V0" =~ ^[0-9]+$ && "$C_V0" =~ ^[0-9]+$ ]] || fail "W6 the entries' versions were not read: agent '$A_V0', contract '$C_V0'"
A_ENC=""; C_ENC=""; A_ARGS=""; C_ARGS=""
if policy_signed "$WK0" agent "$AGENT_POLICY"; then
  A_ENC=$P_ENC A_ARGS=$P_ARGS
  [[ "$(jq -c '[.policy_of, .wallet_pubkey]' <<<"$ENC_ANSWER")" == "$(jq -nc --arg k "$WPUB0" '["agent",$k]')" \
     && "$(jq -c '[.policy_of, ("ed25519:" + .public_key_hex), .version]' <<<"$SIGN_ANSWER")" == "$(jq -nc --arg k "$WPUB0" --argjson v "$(( ${A_V0:-0} + 1 ))" '["agent",$k,$v]')" ]] \
    && pass "W6 the agent's policy: encrypted and signed under the wallet's own key, version $(( ${A_V0:-0} + 1 ))" \
    || fail "W6 the agent's answers: $(jq -c '[.policy_of, .wallet_pubkey]' <<<"$ENC_ANSWER" 2>/dev/null) $(jq -c '[.policy_of, .public_key_hex, .version]' <<<"$SIGN_ANSWER" 2>/dev/null)"
else fail "W6 the agent's policy was not signed: $HTTP $(why)"; fi
if policy_signed "$WK0" wallet_contract "$POLICY"; then
  C_ENC=$P_ENC C_ARGS=$P_ARGS
  [[ "$(jq -c '[.policy_of, .wallet_pubkey]' <<<"$ENC_ANSWER")" == "$(jq -nc --arg k "$CPUB0" '["wallet_contract",$k]')" \
     && "$(jq -c '[.policy_of, ("ed25519:" + .public_key_hex), .version]' <<<"$SIGN_ANSWER")" == "$(jq -nc --arg k "$CPUB0" --argjson v "$(( ${C_V0:-0} + 1 ))" '["wallet_contract",$k,$v]')" ]] \
    && pass "W6 the wallet contract's policy: encrypted and signed under contract_policy_pubkey, version $(( ${C_V0:-0} + 1 ))" \
    || fail "W6 the wallet contract's answers: $(jq -c '[.policy_of, .wallet_pubkey]' <<<"$ENC_ANSWER" 2>/dev/null) $(jq -c '[.policy_of, .public_key_hex, .version]' <<<"$SIGN_ANSWER" 2>/dev/null)"
else fail "W6 the wallet contract's policy was not signed: $HTTP $(why)"; fi

log "W7 a ciphertext is one policy's"
# cross_signed <ciphertext> <policy_of> — sign-policy of a ciphertext as the policy named:
# 0 when refused with nothing signed, because it does not decrypt as that policy.
cross_signed() {
  api_wk "$WK0" POST /wallet/v1/sign-policy "$(jq -nc --arg ed "$1" --arg c "$OWNER" --arg of "$2" '{encrypted_data:$ed, caller:$c, policy_of:$of}')" >/dev/null
  [[ "$HTTP" == 400 && -z "$(jq -r '.signature_hex // ""' <<<"$BODY" 2>/dev/null)" ]] && grep -q 'did not decrypt' <<<"$BODY"
}
if [[ -n "$A_ENC" && -n "$C_ENC" ]]; then
  cross_signed "$A_ENC" wallet_contract && pass "W7 the agent's ciphertext signed as the wallet contract's policy: refused (400), nothing signed" \
    || fail "W7 the agent's ciphertext as wallet_contract answered $HTTP $(why)"
  cross_signed "$C_ENC" agent && pass "W7 the wallet contract's ciphertext signed as the agent's policy: refused (400), nothing signed" \
    || fail "W7 the wallet contract's ciphertext as agent answered $HTTP $(why)"
else skip "W7 the two ciphertexts are not there (W6)"; fi

if [[ -n "$A_ARGS" && -n "$C_ARGS" ]]; then
  store_both "$A_ARGS" "$C_ARGS" && pass "W6 one transaction of two store_wallet_policy actions, one per key" \
    || fail "W6 the transaction of both: $(near_why "$OUT")"
  if entry_versions_are "$WPUB0" "$(( A_V0 + 1 ))" "$CPUB0" "$(( C_V0 + 1 ))"; then
    pass "W6 both entries landed: the agent's at version $(( A_V0 + 1 )), the wallet contract's at $(( C_V0 + 1 ))"
  else fail "W6 the entries show agent '$(entry_version "$WPUB0")' and contract '$(entry_version "$CPUB0")', expected $(( A_V0 + 1 )) and $(( C_V0 + 1 ))"; fi
  unset A_ARGS C_ARGS
fi
policy_reads wallet_contract '[.policy_of, .wallet_pubkey, .policy, .rules.transaction_types]' "$(jq -nc --arg k "$CPUB0" '["wallet_contract",$k,"stored",["transfer"]]')" \
  && pass "W6 GET ?of=wallet_contract reads the wallet contract's: stored, transfers only" \
  || fail "W6 ?of=wallet_contract: $HTTP $(jq -c '[.policy_of, .wallet_pubkey, .policy, .rules.transaction_types]' <<<"$BODY" 2>/dev/null)"
policy_reads agent '[.policy_of, .rules.recipients]' "$(jq -nc --arg c "$AGENT_ACC" '["agent",[{address:$c, exempt:true}]]')" \
  && pass "W6 GET /wallet/v1/policy reads the agent's: the wallet contract exempt" \
  || fail "W6 GET /wallet/v1/policy: $HTTP $(jq -c '[.policy_of, .rules.recipients]' <<<"$BODY" 2>/dev/null)"
api_wk "$WK0" POST /wallet/v1/invalidate-cache "$(jq -nc --arg w "$WID0" '{wallet_id:$w}')" >/dev/null
# The agent's new policy reaches the working account: a transfer the calls-only one refused.
wa_until ok wa_transfer "$AGENT_ACC" "$WA_PROBE" \
  && pass "W6 the agent's new policy is in force: the working account's transfer goes through" \
  || fail "W6 the working account's transfer under the new policy answered $HTTP $(why)"

# ── W1 ───────────────────────────────────────────────────────────────────────
log "W1 each door is judged by its own policy"
CALL_WRAP=$(jq -nc '{kind:"call", to:"wrap.testnet", method:"ft_metadata", args_base64:"e30=", gas:"5000000000000", deposit:"0"}')
wa_transfer "$RECIPIENT" 10000000000000000000000
[[ "$HTTP" == 403 && "$(jq -r '.error // ""' <<<"$BODY")" == policy_denied ]] \
  && pass "W1 the working account's 0.01 NEAR to $RECIPIENT is over the agent's 0.001 a day: refused (403 policy_denied); M1 asks the same from the wallet contract" \
  || fail "W1 0.01 NEAR from the working account answered $HTTP $(why)"
refused_until w1c "$CALL_WRAP" policy_denied && [[ "$HTTP" == 403 ]] \
  && pass "W1 a call from the wallet contract, whose policy names only transfers, is refused (403 policy_denied)" \
  || fail "W1 a call of the wallet contract answered $HTTP $(why)"
wa_call wrap.testnet ft_metadata 0
[[ "$HTTP" == 200 ]] && pass "W1 the same call from the working account, which the agent's policy allows, goes through" \
  || fail "W1 the working account's call answered $HTTP $(why)"

# ── M1 ───────────────────────────────────────────────────────────────────────
log "M1 a transfer within the policy"
R_BEFORE=$(balance "$RECIPIENT"); C_BEFORE=$(balance "$AGENT_ACC")
ask "m1-$TS" "$TRANSFER_SMALL"
if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
  keep_prepared m1
  pass "M1 prepared: awaiting the agent's half"
  pass "W1 0.01 NEAR the agent's policy refuses on the working account is prepared on the wallet contract: its own policy judges it"
  check_prepared m1 "$TRANSFER_SMALL" && pass "M1 the request is the transfer asked for, and the TEE's half is valid under the TEE hash of the pair" \
    || fail "M1 the prepared request is not the operation asked for: $(cat "$WORK/m1.msg")"
  [[ "$(jq -r 'has("message_hash")' <<<"$BODY")" == false && "$(jq -r '.tee_half | type' <<<"$BODY")" == object ]] \
    && pass "M1 the TEE's half is its public key and its signature; the agent computes the request's hash itself" \
    || fail "M1 the prepared answer's shape: tee_half is $(jq -r '.tee_half | type' <<<"$BODY")"
  # The agent's check is of the key as well as of the signature: the same half under the
  # agent's own hash, or under any other, is not the TEE's.
  if node "$AGENT_JS" verify-tee "$WORK/m1.msg" "$WORK/m1.tee" "$AGENT_HASH"; then fail "M1 the TEE's half passed under another key's hash"
  else pass "M1 the TEE's half is refused under a hash that is not the pair's TEE hash"; fi
  relay_signed "m1-$TS" m1
  # The sizes the whole front carries: the agent's half (a key of 2604 and a signature of 4412
  # characters in {"agent_half":{"public_key":"…","signature":"…"}}), under a signature header
  # of 4412 characters.
  [[ "$RELAY_BYTES" == 7063 && "$SIGNATURE_HEADER_CHARS" == 4412 ]] \
    && pass "M1 the relay's body is 7063 bytes under a 4412-character signature header" \
    || fail "M1 the relay's body is $RELAY_BYTES bytes and its signature header $SIGNATURE_HEADER_CHARS characters"
  if [[ "$HTTP" == 200 ]] && settle "m1-$TS" && [[ "$STATUS" == success ]]; then
    pass "M1 relayed and executed (tx $(jq -r '.tx_hash // "?"' <<<"$BODY"))"; M1_DONE=1
    sleep 3
    GOT=$(sub "$(balance "$RECIPIENT")" "$R_BEFORE")
    [[ "$GOT" == 10000000000000000000000 ]] && pass "M1 the recipient got 0.01 NEAR, once" || fail "M1 the recipient's balance moved by $GOT"
  else fail "M1 relay: $HTTP status=$STATUS $(why)"; fi
  relay_with "m1-$TS" "$WORK/m1.half"
  [[ "$(jq -r '.status // ""' <<<"$BODY")" == success ]] && pass "M1 relaying a settled operation again answers where it stands" \
    || fail "M1 a second relay answered $HTTP $(why)"
else fail "M1 ask: $HTTP $(why)"; fi

# ── R ────────────────────────────────────────────────────────────────────────
log "R  refusals"
TRANSFER_TINY=$(jq -nc --arg to "$RECIPIENT" '{kind:"transfer", to:$to, amount:"1000000000000000000000"}')   # 0.001 NEAR
ask "r-$TS" "$TRANSFER_TINY"
if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
  keep_prepared r
  # A string where a half is taken: 64 bytes in hex, not the object of a key and a signature.
  jq -n --arg h "$(openssl rand -hex 64)" '$h' > "$WORK/r.bad"
  relay_with "r-$TS" "$WORK/r.bad"
  [[ "$HTTP" == 400 ]] && pass "R  a half that is a string of hex and no half: 400" || fail "R  a hex string as the half answered $HTTP $(why)"
  # The agent's key beside 3309 random bytes.
  jq -nc --arg k "$AGENT_PUB" --arg s "$(openssl rand -base64 3309 | tr -d '\n')" '{public_key:$k, signature:$s}' > "$WORK/r.bad"
  relay_with "r-$TS" "$WORK/r.bad"
  [[ "$HTTP" == 401 ]] && pass "R  the agent's key with a random signature: 401" || fail "R  a random signature answered $HTTP $(why)"
  bf=$(mktemp "$WORK/body.XXXXXX"); printf '{}' > "$bf"
  node "$AGENT_JS" https-half "$AGENT_ACC" POST "$OPS/r-$TS/relay" "$bf" > "$WORK/r.bad"; rm -f "$bf"
  relay_with "r-$TS" "$WORK/r.bad"
  [[ "$HTTP" == 401 ]] && pass "R  an HTTPS-request signature as the half: 401" || fail "R  an HTTPS signature as the half answered $HTTP $(why)"
  relay_with "r-$TS" "$WORK/r.tee"
  [[ "$HTTP" == 401 ]] && pass "R  the TEE's half in the agent's place: 401" || fail "R  the TEE's half as the agent's answered $HTTP $(why)"
  # A half that verifies under its own key, made by a key the contract does not hold.
  AGENT_SEED_FILE="$WORK/stranger.seed" node "$AGENT_JS" half-unchecked "$WORK/r.msg" > "$WORK/r.bad"
  relay_with "r-$TS" "$WORK/r.bad"
  [[ "$HTTP" == 401 ]] && pass "R  a valid half of a key that is not the agent's: 401" || fail "R  a stranger's half answered $HTTP $(why)"
  op_state "r-$TS"
  [[ "$(jq -r .status <<<"$BODY")" == awaiting_signature ]] && pass "R  after the refused relays the operation still waits for the agent's half" \
    || fail "R  the refused relays left it $(jq -r .status <<<"$BODY")"
  # On chain, past the coordinator.
  C0=$(balance "$AGENT_ACC")
  sign_half r || fail "R  the agent's half over the prepared request was not made"
  node "$AGENT_JS" zero-half > "$WORK/r.zero"
  # Each is the wallet contract's own refusal: a signature of zeros is an invalid signature,
  # never an input the host function cannot take.
  refused_on_chain "R " "the TEE's half beside a signature of zeros" 'invalid signature' r "$WORK/r.zero" "$WORK/r.tee"
  refused_on_chain "R " "the two halves swapped" 'invalid signature' r "$WORK/r.tee" "$WORK/r.half"
  refused_on_chain "R " "a stranger's half in the agent's place" 'invalid signature' r "$WORK/r.bad" "$WORK/r.tee"
  # M1's proof is valid and its request was executed: the contract refuses it by its nonce.
  [[ -n "${M1_DONE:-}" ]] && refused_on_chain "R " "M1's request a second time" 'nonce: has already been used' m1 "$WORK/m1.half" "$WORK/m1.tee"
  sleep 3
  unmoved "$AGENT_ACC" "$C0" && pass "R  the wallet contract's balance did not move" || fail "R  the balance moved, or was not read: $C0 → $(balance "$AGENT_ACC")"
  relay_with "r-$TS" "$WORK/r.half"
  if [[ "$HTTP" == 200 ]] && settle "r-$TS" && [[ "$STATUS" == success ]]; then pass "R  after the refusals, the agent's half: executed"
  else fail "R  the operation after the refusals: $HTTP status=$STATUS $(why)"; fi
else fail "R  ask: $HTTP $(why)"; fi

# ── H ────────────────────────────────────────────────────────────────────────
log "H  the HTTPS door"
NONCE=$(openssl rand -hex 16)
AGENT_NONCE=$NONCE agent GET "$OPS"
[[ "$HTTP" == 200 ]] && pass "H  a signed request: 200" || fail "H  a signed list: $HTTP $(why)"
AGENT_NONCE=$NONCE agent GET "$OPS"
[[ "$HTTP" == 409 ]] && pass "H  the same request again: 409" || fail "H  a request taken twice answered $HTTP $(why)"
AGENT_TIMESTAMP=$(( $(date +%s) - 3600 )) agent GET "$OPS"
[[ "$HTTP" == 401 && "$(jq -r '.error // ""' <<<"$BODY")" == invalid_signature ]] && pass "H  a timestamp an hour old: 401 invalid_signature" || fail "H  a stale timestamp answered $HTTP $(why)"
api_wk "$WK0" GET "$OPS" >/dev/null
[[ "$HTTP" == 400 && "$(jq -r '.error // ""' <<<"$BODY")" == bad_request ]] && pass "H  a wk_ key on the operation routes, with no signature headers: 400 bad_request" || fail "H  a wk_ key answered $HTTP $(why)"
H_HEADERS=$(node "$AGENT_JS" headers "$AGENT_ACC" GET /wallet/v1/contract "")
HTTP=$(curl -sS -o /dev/null -w '%{http_code}' "$COORDINATOR_URL/wallet/v1/contract" -H @- <<<"$H_HEADERS" 2>/dev/null)
[[ "$HTTP" == 401 ]] && pass "H  an agent's signature on a wk_ route: 401" || fail "H  an agent's signature on a wk_ route answered $HTTP"
ask "h-ext-$TS" "$(jq -nc --arg a "$STRANGER" '{kind:"add_extension", account_id:$a}')"
[[ "$HTTP" == 400 && -z "$(jq -r '.tee_half // ""' <<<"$BODY")" ]] \
  && pass "H  an internal operation of the wallet contract (add_extension) cannot be asked for: 400" \
  || fail "H  add_extension answered $HTTP $(why)"
AGENT_SEED_FILE="$WORK/stranger.seed" agent GET "$OPS"
[[ "$HTTP" == 401 ]] && pass "H  another key's signature in the wallet contract's name: 401" || fail "H  another key answered $HTTP $(why)"
H_HEADERS=$(node "$AGENT_JS" headers "$AGENT_ACC" GET "$OPS" "" | sed -E 's/^(x-agent-signature: ).*/\1'"$(openssl rand -hex 64)"'/')
HTTP=$(curl -sS -o /dev/null -w '%{http_code}' "$COORDINATOR_URL$OPS" --max-time 60 -H @- <<<"$H_HEADERS" 2>/dev/null)
[[ "$HTTP" == 400 ]] && pass "H  a signature header of 64 bytes in hex: 400, not a signature in base64" || fail "H  a hex signature header answered $HTTP"
rm -f "$WORK/stranger.seed"

# ── P1 ───────────────────────────────────────────────────────────────────────
log "P1 over per_transaction"
ask "p1-$TS" "$(jq -nc --arg to "$RECIPIENT" '{kind:"transfer", to:$to, amount:"100000000000000000000000"}')"   # 0.1 NEAR
[[ "$HTTP" == 403 && -z "$(jq -r '.message // empty | select(type=="object")' <<<"$BODY")" && "$(jq -r '.tee_half // ""' <<<"$BODY")" == "" ]] \
  && pass "P1 refused with nothing to sign (403): $(jq -r '.message' <<<"$BODY" | head -c 120)" || fail "P1 over the limit answered $HTTP $(why)"

# ── A ────────────────────────────────────────────────────────────────────────
log "A  the agent"
ask "m1-$TS" "$TRANSFER_TINY"
[[ "$HTTP" == 409 ]] && pass "A  the same id with another body: 409" || fail "A  the same id, another body answered $HTTP $(why)"
ask "a-$TS" "$TRANSFER_TINY"
if [[ "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
  HASH_A=$(jq -r .request_hash <<<"$BODY"); keep_prepared a
  agent GET "$OPS"
  [[ "$(jq -r --arg id "a-$TS" '[.operations[]? | select(.id == $id) | .status][0] // ""' <<<"$BODY")" == awaiting_signature ]] \
    && pass "A  the open operations list it, waiting for the agent's half" || fail "A  the list: $HTTP $(why)"
  ask "a-$TS" "$TRANSFER_TINY"
  [[ "$(jq -r '[.status, .request_hash] | @json' <<<"$BODY")" == "[\"awaiting_signature\",\"$HASH_A\"]" ]] \
    && pass "A  a restarted agent asks again under the same id: the same operation" || fail "A  the repeat: $HTTP $(why)"
  relay_signed "a-$TS" a
  if [[ "$HTTP" == 200 ]] && settle "a-$TS" && [[ "$STATUS" == success ]]; then pass "A  and continues to the end"
  else fail "A  relay: $HTTP status=$STATUS $(why)"; fi
  agent GET "$OPS"
  [[ "$(jq -r --arg id "a-$TS" '[.operations[]? | select(.id == $id)] | length' <<<"$BODY")" == 0 ]] && pass "A  a settled operation is no longer open" \
    || fail "A  the settled operation is still listed"
else fail "A  ask: $HTTP $(why)"; fi

# ── O ────────────────────────────────────────────────────────────────────────
log "O  one prepared operation of a wallet at a time"
# What the wallet contract has spent of its daily NEAR: spent_today, its own purse.
U0=$(spent_today)
ask "o1-$TS" "$TRANSFER_TINY"
if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
  HASH_O=$(jq -r .request_hash <<<"$BODY"); keep_prepared o1
  U1=$(spent_today)
  ask "o2-$TS" "$TRANSFER_TINY"
  if [[ "$HTTP" == 409 && "$(jq -r .error <<<"$BODY")" == operation_waiting \
        && "$(jq -r '.waiting_operation_id // ""' <<<"$BODY")" == "o1-$TS" && -z "$(jq -r '.tee_half // ""' <<<"$BODY")" ]] \
     && jq -r '.message // ""' <<<"$BODY" | grep -qF "\`o1-$TS\` of this wallet was prepared and its request can still execute"; then
    pass "O  with one operation prepared, a new id is refused and names the one that waits (409 operation_waiting, waiting_operation_id)"
  else fail "O  a new id beside a prepared operation: $HTTP $(why)"; fi
  op_state "o2-$TS"; O2_HTTP=$HTTP
  agent GET "$OPS"
  [[ "$O2_HTTP" == 404 && "$(jq -c --arg a "o1-$TS" --arg b "o2-$TS" '[.operations[]? | select(.id == $a or .id == $b) | [.id, .status]]' <<<"$BODY")" == "[[\"o1-$TS\",\"awaiting_signature\"]]" ]] \
    && pass "O  nothing was prepared for it: the id is no operation (404), and the open list holds the first alone" \
    || fail "O  the refused id: GET answered $O2_HTTP; the list: $(jq -c '[.operations[]? | [.id, .status]]' <<<"$BODY" 2>/dev/null | head -c 200)"
  U2=$(spent_today)
  [[ "$U1" != "$U0" && "$U2" == "$U1" ]] && pass "O  the prepared operation is counted in the day's usage, the refused one is not ($U0 → $U1 → $U2)" \
    || fail "O  the day's usage went $U0 → $U1 (prepared) → $U2 (after the refusal)"
  ask "o1-$TS" "$TRANSFER_TINY"
  [[ "$(jq -r '[.status, .request_hash] | @json' <<<"$BODY")" == "[\"awaiting_signature\",\"$HASH_O\"]" ]] \
    && pass "O  the same id answers where it stands: the same request, waiting for the agent's half" || fail "O  the same id: $HTTP $(why)"
  relay_signed "o1-$TS" o1
  if [[ "$HTTP" == 200 ]] && settle "o1-$TS" && [[ "$STATUS" == success ]]; then
    pass "O  the first is relayed and executed"
    ask "o2-$TS" "$TRANSFER_TINY"
    if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
      pass "O  with the first relayed, the id refused before is prepared"
      keep_prepared o2
      relay_signed "o2-$TS" o2
      if [[ "$HTTP" == 200 ]] && settle "o2-$TS" && [[ "$STATUS" == success ]]; then pass "O  and executed"
      else fail "O  relay of the second: $HTTP status=$STATUS $(why)"; fi
    else fail "O  a new id after the relay: $HTTP $(why)"; fi
  else fail "O  relay of the first: $HTTP status=$STATUS $(why)"; fi
else fail "O  ask: $HTTP $(why)"; fi

# ── W4 ───────────────────────────────────────────────────────────────────────
log "W4 two purses: each policy counts its own"
api_wk "$WK0" GET /wallet/v1/policy >/dev/null
[[ "$HTTP" == 200 && "$(jq -c '[.policy_of, .wallet_pubkey, (.usage | type)]' <<<"$BODY" 2>/dev/null)" == "$(jq -nc --arg k "$WPUB0" '["agent",$k,"object"]')" ]] \
  && pass "W4 GET /wallet/v1/policy answers the agent's policy with its usage, under the wallet's own key" \
  || fail "W4 GET /wallet/v1/policy: $HTTP $(jq -c '[.policy_of, .wallet_pubkey, (.usage | type)]' <<<"$BODY" 2>/dev/null)"
api_wk "$WK0" GET '/wallet/v1/policy?of=wallet_contract' >/dev/null
[[ "$HTTP" == 200 && "$(jq -c '[.policy_of, .wallet_pubkey, (.usage | type)]' <<<"$BODY" 2>/dev/null)" == "$(jq -nc --arg k "$CPUB0" '["wallet_contract",$k,"object"]')" ]] \
  && pass "W4 GET ?of=wallet_contract answers the wallet contract's policy with its own usage, under its key" \
  || fail "W4 GET ?of=wallet_contract: $HTTP $(jq -c '[.policy_of, .wallet_pubkey, (.usage | type)]' <<<"$BODY" 2>/dev/null)"
CU0=$(spent_of wallet_contract); AU0=$(spent_of agent)
if [[ "$CU0" =~ ^[0-9]+$ && "$AU0" =~ ^[0-9]+$ ]]; then
  ask "w4-$TS" "$TRANSFER_ONE"
  if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
    CU1=$(spent_moves wallet_contract "$CU0"); AU1=$(spent_of agent)
    [[ "$(sub "$CU1" "$CU0")" == 1 && "$AU1" == "$AU0" ]] \
      && pass "W4 a yoctoNEAR of the wallet contract counts in its own purse ($CU0 → $CU1) and not in the agent's ($AU0)" \
      || fail "W4 after the wallet contract's yoctoNEAR the contract's purse went $CU0 → $CU1 and the agent's $AU0 → $AU1"
    keep_prepared w4
    relay_signed "w4-$TS" w4
    [[ "$HTTP" == 200 ]] && settle "w4-$TS" && [[ "$STATUS" == success ]] || fail "W4 relay: $HTTP status=$STATUS $(why)"
  else fail "W4 ask: $HTTP $(why)"; fi
  W4_SPEND=500000000000000000000   # 0.0005 NEAR, inside the agent's 0.001 a day
  CU1=$(spent_of wallet_contract); AU1=$(spent_of agent)
  wa_transfer "$RECIPIENT" "$W4_SPEND"
  if [[ "$HTTP" == 200 ]]; then
    AU2=$(spent_moves agent "$AU1"); CU2=$(spent_of wallet_contract)
    [[ "$(sub "$AU2" "$AU1")" == "$W4_SPEND" && "$CU2" == "$CU1" ]] \
      && pass "W4 0.0005 NEAR of the working account counts in the agent's purse ($AU1 → $AU2) and not in the contract's ($CU1)" \
      || fail "W4 after the working account's 0.0005 the agent's purse went $AU1 → $AU2 and the contract's $CU1 → $CU2"
    [[ "$(sub "$CU2" 1000000000000000000000)" =~ ^[1-9][0-9]*$ ]] \
      && pass "W4 the working account paid inside the agent's 0.001 a day while the wallet contract's purse holds $CU2: the other purse is not its limit" \
      || fail "W4 the wallet contract's purse holds '$CU2', not past the agent's daily limit: the row shows nothing"
  else fail "W4 the working account's 0.0005 NEAR answered $HTTP $(why)"; fi
else fail "W4 the purses were not read: contract '$CU0', agent '$AU0'"; fi

# ── W8 ───────────────────────────────────────────────────────────────────────
log "W8 an exempt return: the wallet contract is outside the working account's limits"
W8_AMOUNT=2000000000000000000000   # 0.002 NEAR, over the agent's 0.001 a day on its own
wa_transfer "$RECIPIENT" "$W8_AMOUNT"
[[ "$HTTP" == 403 && "$(jq -r '.error // ""' <<<"$BODY")" == policy_denied ]] \
  && pass "W8 0.002 NEAR to $RECIPIENT is past the agent's daily limit: refused (403 policy_denied)" \
  || fail "W8 0.002 NEAR to $RECIPIENT answered $HTTP $(why)"
CB0=$(balance "$AGENT_ACC")
wa_transfer "$AGENT_ACC" "$W8_AMOUNT"
if [[ "$HTTP" == 200 ]]; then
  pass "W8 the same 0.002 NEAR to the wallet contract, exempt in the agent's policy, goes through past the limit"
  GOT=""; for _ in 1 2 3 4 5 6 7 8; do GOT=$(sub "$(balance "$AGENT_ACC")" "$CB0"); [[ "$GOT" == "$W8_AMOUNT" ]] && break; sleep 3; done
  [[ "$GOT" == "$W8_AMOUNT" ]] && pass "W8 the wallet contract received 0.002 NEAR" || fail "W8 the wallet contract's balance moved by $GOT"
else fail "W8 0.002 NEAR to the exempt wallet contract answered $HTTP $(why)"; fi
wa_call "$AGENT_ACC" w_public_key "$W8_AMOUNT"
[[ "$HTTP" == 403 && "$(jq -r '.error // ""' <<<"$BODY")" == policy_denied ]] \
  && pass "W8 a call to the wallet contract with the same deposit is counted: past the daily limit, refused (403 policy_denied)" \
  || fail "W8 a call to the exempt wallet contract with 0.002 NEAR answered $HTTP $(why)"

# ── W5 ───────────────────────────────────────────────────────────────────────
log "W5 two freezes: each entry stops its own door"
# frozen_pair_is <agent's>/<contract's> — the freeze flags of the two entries as the chain
# shows them, waited for.
frozen_pair_is() {
  local i
  for i in 1 2 3 4 5 6; do
    [[ "$(policy_chain "$WPUB0" | cut -d/ -f3)/$(policy_chain "$CPUB0" | cut -d/ -f3)" == "$1" ]] && return 0
    sleep 3
  done
  return 1
}
tx "$OWNER" "$CONTRACT_ID" freeze_wallet "$(jq -nc --arg k "$WPUB0" '{wallet_pubkey:$k}')" '0 NEAR' \
  && frozen_pair_is true/false && pass "W5 the owner froze the agent's entry; the wallet contract's is not frozen" \
  || fail "W5 freeze_wallet of the agent's entry: $(near_why "$OUT"); the chain shows $(policy_chain "$WPUB0") and $(policy_chain "$CPUB0")"
wa_until wallet_frozen wa_transfer "$AGENT_ACC" "$WA_PROBE" && [[ "$HTTP" == 403 ]] \
  && pass "W5 with the agent's entry frozen the working account starts nothing (403 wallet_frozen)" \
  || fail "W5 the working account with its entry frozen answered $HTTP $(why)"
if ask_until w5a "$TRANSFER_ONE" awaiting_signature; then
  pass "W5 with the agent's entry frozen the wallet contract's operation is prepared"
  run_prepared "W5 (relayed by the working account whose entry is frozen)" w5a "$TRANSFER_ONE"
else fail "W5 the wallet contract's operation with the agent's entry frozen: $HTTP $(why)"; fi
tx "$OWNER" "$CONTRACT_ID" unfreeze_wallet "$(jq -nc --arg k "$WPUB0" '{wallet_pubkey:$k}')" '0 NEAR' \
  || fail "W5 unfreeze_wallet of the agent's entry: $(near_why "$OUT")"
wa_until ok wa_transfer "$AGENT_ACC" "$WA_PROBE" && pass "W5 the owner's unfreeze of the agent's entry: the working account pays again" \
  || fail "W5 the working account after the unfreeze answered $HTTP $(why)"
tx "$OWNER" "$CONTRACT_ID" freeze_wallet "$(jq -nc --arg k "$CPUB0" '{wallet_pubkey:$k}')" '0 NEAR' \
  && frozen_pair_is false/true && pass "W5 the owner froze the wallet contract's entry; the agent's is not frozen" \
  || fail "W5 freeze_wallet of the contract's entry: $(near_why "$OUT"); the chain shows $(policy_chain "$WPUB0") and $(policy_chain "$CPUB0")"
refused_until w5c "$TRANSFER_ONE" wallet_frozen && [[ "$HTTP" == 403 ]] \
  && pass "W5 with the wallet contract's entry frozen nothing is prepared for it (403 wallet_frozen)" \
  || fail "W5 the wallet contract's operation with its entry frozen answered $HTTP $(why)"
wa_transfer "$AGENT_ACC" "$WA_PROBE"
[[ "$HTTP" == 200 ]] && pass "W5 with the wallet contract's entry frozen the working account pays" \
  || fail "W5 the working account with the contract's entry frozen answered $HTTP $(why)"
policy_reads wallet_contract '[.frozen, .contract_frozen]' '[true,true]' && policy_reads agent '[.frozen, .contract_frozen]' '[false,false]' \
  && pass "W5 GET /wallet/v1/policy: the wallet contract's frozen by its entry, the agent's not" \
  || fail "W5 GET /wallet/v1/policy frozen/contract_frozen: $(jq -c '[.policy_of, .frozen, .contract_frozen]' <<<"$BODY" 2>/dev/null)"
tx "$OWNER" "$CONTRACT_ID" unfreeze_wallet "$(jq -nc --arg k "$CPUB0" '{wallet_pubkey:$k}')" '0 NEAR' \
  || fail "W5 unfreeze_wallet of the contract's entry: $(near_why "$OUT")"
if ask_until w5d "$TRANSFER_ONE" awaiting_signature; then
  pass "W5 the owner's unfreeze of the wallet contract's entry: its operations are prepared again"
  run_prepared W5 w5d "$TRANSFER_ONE"
else fail "W5 the wallet contract's operation after the unfreeze: $HTTP $(why)"; fi

# ── S5 + Z ───────────────────────────────────────────────────────────────────
log "S5 a new account with no key: the 0s wallet contract (NEP-616)"
if new_wallet 2; then
  WID2=$WID WK2=$WK WACC2=$WACC
  # 1 NEAR, and 1 more per 1000 storage calls: each relay spends about 0.0004
  fund_account "$WACC2" $(( 1 + ${STORAGE_MOVES:-0} / 1000 )) || fail "S5 the working account could not be funded"
  api_wk "$WK2" GET /wallet/v1/contract/key >/dev/null; TEE2=$(jq -r '.tee_key_hash // ""' <<<"$BODY")
  RPUB2=$(node "$AGENT_JS" setup-key-new "$WORK/s5.x"); TO2=$(node "$AGENT_JS" setup-key-hash "$RPUB2")
  api_wk "$WK2" POST /wallet/v1/contract/setup "$(jq -nc --arg r "$RPUB2" '{recipient_public_key:$r}')" >/dev/null
  SETUP_TOKEN=$(jq -r '.token // ""' <<<"$BODY")
  owner_page GET
  S5_SIG=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$OWNER_CREDS")" "$RECOVERY_BIN" sign-nep413 \
    --message "$(jq -r '.agent_key_request.message' <<<"$BODY")" --recipient outlayer-agent-key \
    --nonce-base64 "$(jq -r '.agent_key_request.nonce_base64' <<<"$BODY")" | jq -r .signature)
  AGENT_KEY_SIGNATURE="$S5_SIG" node "$AGENT_JS" seed "$OWNER" "$WID2" "$WORK/s5.seed"
  ( umask 077; printf '%s' "$S5_SIG" > "$WORK/s5.sig" ); unset S5_SIG
  A2=$(AGENT_SEED_FILE="$WORK/s5.seed" node "$AGENT_JS" pub); A2_HASH=$(AGENT_SEED_FILE="$WORK/s5.seed" node "$AGENT_JS" pub-hash)
  PAIR2="$A2_HASH$TEE2"; EXPECTED_0S=$(node "$AGENT_JS" deterministic "$PAIR2")
  # the one-time key: funded by the owner with an ordinary transfer, nothing else
  KP=$(node "$HOS_LIB_DIR/ed25519_keypair.mjs")
  ( umask 077; jq -r .private_key <<<"$KP" > "$WORK/page.key" )
  K_ACC=$(node -e 'const B="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";let n=0n;for(const c of process.argv[1].slice(8))n=n*58n+BigInt(B.indexOf(c));console.log(n.toString(16).padStart(64,"0"))' "$(jq -r .public_key <<<"$KP")")
  unset KP
  O0=$(balance "$OWNER")
  OUT=$(near --quiet tokens "$OWNER" send-near "$K_ACC" '0.02 NEAR' network-config "$NETWORK" sign-with-keychain send 2>&1) \
    || fail "S5 the owner's transfer to the one-time key: $(near_why "$OUT")"
  sleep 4
  ACC0S=$(RPC_URL="$RPC_URL" PAGE_KEY_FILE="$WORK/page.key" node "$AGENT_JS" create-0s "$OWNER" "$PAIR2" 2>&1 | tail -1)
  rm -f "$WORK/page.key"
  SEALED2=$(AGENT_KEY_SIGNATURE="$(cat "$WORK/s5.sig")" node "$AGENT_JS" seal "$RPUB2" "$TO2" "$OWNER" "$WID2" "$OWNER_PUB")
  rm -f "$WORK/s5.sig"
  if [[ "$ACC0S" == "$EXPECTED_0S" ]]; then
    pass "S5 the one-time key created the wallet contract by StateInit at its address ($ACC0S)"
    sleep 3
    V=$(view_account "$ACC0S")
    [[ "$(jq -r '[.result.amount, .result.global_contract_hash] | @json' <<<"$V")" == "[\"0\",\"$BUILD\"]" ]] \
      && pass "S5 the account runs the approved build with no balance ($(jq -r .result.storage_usage <<<"$V") bytes)" \
      || fail "S5 the account: $(jq -c '.result | {amount, global_contract_hash, storage_usage}' <<<"$V")"
    [[ "$(access_keys "$ACC0S")" == "[]" ]] && pass "S5 no access key on it" || fail "S5 keys: $(access_keys "$ACC0S")"
    [[ "$(near_view "$ACC0S" w_public_key '{}' | tr -d '"')" == "$PAIR2" ]] && pass "S5 w_public_key is the pair of hashes" || fail "S5 w_public_key differs"
    [[ "$(view_account "$K_ACC" | jq -r '.error.cause.name // "exists"')" == UNKNOWN_ACCOUNT ]] \
      && pass "S5 the one-time key's account is deleted" || fail "S5 the one-time key's account is still there"
    SPENT=$(python3 -I -c 'import sys; print((int(sys.argv[1]) - int(sys.argv[2])) / 1e24)' "$O0" "$(balance "$OWNER")")
    note "S5 the owner spent $SPENT NEAR in all (the transfer's gas, the StateInit, the rest returned)"
    # The 0s address commits to the pair: with another agent key the account is not this setup's.
    finish "$ACC0S" "$AGENT_PUB" "$SEALED2"
    [[ "$HTTP" == 400 ]] && pass "S5 the 0s account with an agent key that does not hash to its pair: 400" || fail "S5 another agent key on the 0s account answered $HTTP $(why)"
    finish "$ACC0S" "$A2" "$SEALED2"
    [[ "$HTTP" == 200 && "$(jq -r .account_id <<<"$BODY")" == "$ACC0S" ]] && pass "S5 the setup takes the 0s account" || fail "S5 finish: $HTTP $(why)"
    owner_page GET
    [[ "$HTTP" == 409 ]] && grep -q 'finished already' <<<"$BODY" && pass "S5 the spent token says the setup was finished (409)" \
      || fail "S5 the spent token answered $HTTP $(why)"
    api_wk "$WK2" GET /wallet/v1/contract/setup >/dev/null
    if COLLECTED=$(agent_collect "$WK2" "$WORK/s5.x" "$WORK/s5.collected" 2>&1) && [[ "$COLLECTED" == "$ACC0S" ]] \
       && [[ "$(AGENT_SEED_FILE="$WORK/s5.collected" node "$AGENT_JS" pub)" == "$A2" ]]; then
      pass "S5 the agent collected its key: the owner's signature, the pair on chain and the 0s address checked"
    else fail "S5 the agent's collect: $COLLECTED"; fi

    # the owner's policy for this wallet contract: transfers and calls, under the key
    # GET /wallet/v1/contract names for it
    api_wk "$WK2" GET /wallet/v1/contract >/dev/null; CPUB2=$(jq -r '.contract_policy_pubkey // ""' <<<"$BODY")
    POLICY2=$(jq -nc --arg w "$WID2" '{wallet_id:$w, rules:{transaction_types:["transfer","call"], limits:{per_transaction:{native:"50000000000000000000000"}}}}')
    if policy_signed "$WK2" wallet_contract "$POLICY2"; then
      [[ "$CPUB2" =~ ^ed25519: && "$(jq -r '"ed25519:" + .public_key_hex' <<<"$SIGN_ANSWER")" == "$CPUB2" ]] \
        || fail "S5 the policy was signed under $(jq -r .public_key_hex <<<"$SIGN_ANSWER"), not the contract policy's key '$CPUB2'"
      store_one "$P_ARGS" || fail "S5 store_wallet_policy: $(near_why "$OUT")"
      unset P_ARGS; sleep 5
    else fail "S5 the wallet contract's policy was not signed: $HTTP $(why)"; fi
    SAVED_ACCOUNT=$ACCOUNT_OF_AGENT SAVED_SEED=$AGENT_SEED_FILE
    export ACCOUNT_OF_AGENT="$ACC0S" AGENT_SEED_FILE="$WORK/s5.seed" TEE_OF_AGENT="$TEE2"

    log "Z  storage of a zero-balance 0s contract: ${STORAGE_MOVES:-0} calls with no deposit"
    CALL0=$(jq -nc '{kind:"call", to:"wrap.testnet", method:"ft_metadata", args_base64:"e30=", gas:"5000000000000", deposit:"0"}')
    Z0=$(view_account "$ACC0S" | jq -r .result.storage_usage); ZOK=0; ZFAIL=""
    for i in $(seq 1 "${STORAGE_MOVES:-0}"); do
      ask "z$i-$TS" "$CALL0"
      if [[ "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
        keep_prepared z
        relay_signed "z$i-$TS" z
        if [[ "$HTTP" == 200 ]] && settle "z$i-$TS" && [[ "$STATUS" == success ]]; then ZOK=$((ZOK + 1))
        else ZFAIL="call $i: $HTTP status=$STATUS $(why)"; Z_HELD=1; break; fi
      else ZFAIL="call $i asked: $HTTP $(why)"; break; fi
      (( i % 25 == 0 )) && note "Z  $(date -u +%T) after $i calls: $(view_account "$ACC0S" | jq -r .result.storage_usage) bytes, last nonce $(jq -r .nonce "$WORK/z.msg")"
    done
    # A call that was handed the TEE half and did not succeed holds the wallet until its
    # time ends (600 s + the coordinator's 30 s clock margin): S5 and T ask on this wallet next.
    if [[ -n "${Z_HELD:-}" ]]; then
      Z_UNTIL=$(( $(jq -r .created_at_ns "$WORK/z.msg" | cut -c1-10) + 600 + 30 + 15 ))
      (( Z_UNTIL > $(date +%s) )) && { note "Z  the failed call holds the wallet: waiting until $(date -u -r "$Z_UNTIL" +%T)"; sleep $(( Z_UNTIL - $(date +%s) )); }
    fi
    if (( ${STORAGE_MOVES:-0} > 0 )); then
      Z1=$(view_account "$ACC0S" | jq -r .result.storage_usage)
      if [[ -z "$ZFAIL" ]]; then pass "Z  $ZOK calls from a zero-balance 0s contract: storage $Z0 → $Z1 bytes (zero-balance limit 770)"
      else finding "Z  after $ZOK calls the next one failed at $Z1 bytes (from $Z0): $ZFAIL"; fi
      # STORAGE_REST seconds with no call, then one: past two timeouts the contract drops
      # every nonce it keeps on that call
      if (( ${STORAGE_REST:-0} > 0 )); then
        note "Z  $(date -u +%T) resting ${STORAGE_REST}s"
        sleep "$STORAGE_REST"
        ask "zr-$TS" "$CALL0"
        if [[ "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
          keep_prepared z
          relay_signed "zr-$TS" z
          if [[ "$HTTP" == 200 ]] && settle "zr-$TS" && [[ "$STATUS" == success ]]; then
            pass "Z  after the rest the call executes: storage $(view_account "$ACC0S" | jq -r .result.storage_usage) bytes (was $Z1)"
          else finding "Z  after the rest the call failed: $HTTP status=$STATUS $(why)"; fi
        else finding "Z  after the rest the call was not prepared: $HTTP $(why)"; fi
      fi
    fi

    log "S5 a move out of the 0s contract"
    near --quiet tokens "$PARENT" send-near "$ACC0S" '0.05 NEAR' network-config "$NETWORK" sign-with-keychain send >/dev/null 2>&1
    sleep 3
    ask "s5m-$TS" "$TRANSFER_SMALL"
    if [[ "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
      keep_prepared s5m
      check_prepared s5m "$TRANSFER_SMALL" "$ACC0S" "$TEE2" && pass "S5 the move is prepared, and is the transfer asked for" || fail "S5 the prepared request differs"
      relay_signed "s5m-$TS" s5m
      if [[ "$HTTP" == 200 ]] && settle "s5m-$TS" && [[ "$STATUS" == success ]]; then
        pass "S5 a move out of the 0s contract executed"; S5_READY=1
      else fail "S5 the move: $HTTP status=$STATUS $(why)"; fi
    else fail "S5 ask: $HTTP $(why)"; fi
    export ACCOUNT_OF_AGENT="$SAVED_ACCOUNT" AGENT_SEED_FILE="$SAVED_SEED" TEE_OF_AGENT="$TEE_HASH"
  else fail "S5 create-0s: $ACC0S"; fi
else fail "S5 the third wallet: $HTTP $(why)"; fi

# ── D + T ────────────────────────────────────────────────────────────────────
log "D  the build list"
in_list() { near_view "$DAO" get_approved_wallet_contracts '{}' | jq -e --arg b "$BUILD" 'index($b) != null' >/dev/null 2>&1; }
# The request kept unsigned is the 0s wallet's (S5): a wallet has one prepared operation at a
# time, so wallet 0 holds none while D asks for its own, and nothing else needs the 0s wallet
# while the ten minutes run. on_0s <command…> runs a command as that wallet's agent.
on_0s() { ACCOUNT_OF_AGENT="$ACC0S" AGENT_SEED_FILE="$WORK/s5.seed" TEE_OF_AGENT="$TEE2" "$@"; }
T_READY=""
if [[ -n "${S5_READY:-}" ]]; then
  on_0s ask "t-$TS" "$TRANSFER_TINY"
  if [[ "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
    keep_prepared t; on_0s sign_half t && T_READY=1
    T_DEADLINE=$(( $(jq -r .created_at_ns "$WORK/t.msg" | cut -c1-10) + 600 ))
    pass "T  prepared on the 0s wallet, and kept unsigned until its ten minutes end"
  else fail "T  ask: $HTTP $(why)"; fi
else skip "T, and D's request prepared before the revoke: the 0s wallet (S5) is not there to hold a request unsigned"; fi
REVOKED=1
for i in 1 2 3 4 5; do
  (NETWORK=testnet; source "$REPO_ROOT/scripts/lib/dao_gov.sh"; dao_drive "$DAO" "$DAO_MEMBER" "$(jq -nc --arg h "$BUILD" '{RevokeWalletContract:{code_hash:$h}}')") >/dev/null 2>&1 && break
  sleep 65
done
if ! in_list; then
  pass "D  the DAO revoked the build"
  ask "d-$TS" "$TRANSFER_TINY"
  [[ "$HTTP" == 403 && "$(jq -r .error <<<"$BODY")" == wallet_contract_refused ]] \
    && pass "D  an operation is not prepared for a build off the list (403 wallet_contract_refused)" \
    || fail "D  with the build revoked: $HTTP $(why)"
  if [[ -n "$T_READY" ]]; then
    on_0s relay_with "t-$TS" "$WORK/t.half"
    [[ "$HTTP" == 403 && "$(jq -r .error <<<"$BODY")" == wallet_contract_refused ]] \
      && pass "D  a request prepared before is not relayed either (403 wallet_contract_refused)" \
      || fail "D  a prepared request was relayed with the build revoked: $HTTP $(why)"
    on_0s op_state "t-$TS"
    [[ "$(jq -r .status <<<"$BODY")" == awaiting_signature ]] && pass "D  and it still waits for its half" || fail "D  the refused relay left it $(jq -r .status <<<"$BODY")"
  fi
else fail "D  the revoke vote did not execute"; fi
if approve_build && in_list; then
  REVOKED=""
  pass "D  the DAO approved the build again"
  ask "d-$TS" "$TRANSFER_TINY"
  if [[ "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
    keep_prepared d
    relay_signed "d-$TS" d
    if [[ "$HTTP" == 200 ]] && settle "d-$TS" && [[ "$STATUS" == success ]]; then pass "D  the agent goes on under the same id"
    else fail "D  relay after the approval: $HTTP status=$STATUS $(why)"; fi
  else fail "D  after the approval: $HTTP $(why)"; fi
else fail "D  the build is not approved again"; fi

log "T  a request past its time"
if [[ -n "$T_READY" ]]; then
  # The coordinator holds the wallet 30 s past the request's end (CHAIN_CLOCK_MARGIN_SECS in
  # the coordinator's custody/status.rs): the chain's clock may differ from its database's.
  WAIT=$(( T_DEADLINE + 30 + 15 - $(date +%s) ))
  (( WAIT > 0 )) && { note "waiting ${WAIT}s for the request's ten minutes and the coordinator's 30 s margin to end"; sleep "$WAIT"; }
  # It still waits for the agent's half; past its time it holds the wallet no longer.
  on_0s ask "tn-$TS" "$TRANSFER_TINY"
  if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
    pass "T  past its ten minutes the unsigned request no longer holds the wallet: a new id is prepared"
    keep_prepared tn
    on_0s relay_signed "tn-$TS" tn
    if [[ "$HTTP" == 200 ]] && on_0s settle "tn-$TS" && [[ "$STATUS" == success ]]; then pass "T  and executed"
    else fail "T  relay of the new operation: $HTTP status=$STATUS $(why)"; fi
    sleep 3
  else fail "T  a new id after the ten minutes: $HTTP $(why)"; fi
  C0=$(balance "$ACC0S")
  on_0s relay_with "t-$TS" "$WORK/t.half"
  [[ "$HTTP" == 200 ]] && on_0s settle "t-$TS"
  T_STATUS=$(jq -r '.status // ""' <<<"$BODY")
  # A request past its time is closed when it is read: the relay answers where it stands.
  if [[ "$HTTP" == 200 && "$T_STATUS" == closed ]]; then pass "T  not executed, closed: $(jq -r '(.reason // .message // "") | .[0:120]' <<<"$BODY")"
  else fail "T  a request past its ten minutes answered $HTTP status=${T_STATUS:-none} $(why)"; fi
  sleep 3
  unmoved "$ACC0S" "$C0" && pass "T  the balance did not move" || fail "T  the balance moved, or was not read"
fi

# approver_vote <approve|reject> <approval id> — APPROVER's NEP-413 vote over the approval as
# the coordinator describes it. HTTP and BODY are the coordinator's answer.
approver_vote() {
  local verb=$1 aid=$2 details nonce sig
  details=$(curl -sS "$COORDINATOR_URL/wallet/v1/approval/$aid")
  nonce=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
  sig=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$CREDS_DIR/$APPROVER.json")" "$RECOVERY_BIN" sign-nep413 \
    --message "$verb:$aid:$(jq -r .wallet_pubkey <<<"$details"):$(jq -r .request_hash <<<"$details"):$(jq -r .valid_until <<<"$details")" \
    --recipient "$CONTRACT_ID" --nonce-base64 "$nonce" | jq -r .signature)
  api - POST "/wallet/v1/$verb/$aid" "$(jq -nc --arg s "$sig" --arg pk "$APPROVER_PUB" --arg a "$APPROVER" --arg n "$nonce" \
    '{signature:$s, public_key:$pk, account_id:$a, nonce:$n}')" >/dev/null
}

# ── C + V ────────────────────────────────────────────────────────────────────
log "C  the day's window counts what was spent before; V  the approver's veto"
# A move that leaves 0.001 NEAR of the 0.02 a day without the approver, then one of 0.002.
C_LEFT=$(sub 20000000000000000000000 "$(spent_today)")
TRANSFER_C1=$(jq -nc --arg to "$RECIPIENT" --arg a "$(sub "$C_LEFT" 1000000000000000000000)" '{kind:"transfer", to:$to, amount:$a}')
TRANSFER_C2=$(jq -nc --arg to "$RECIPIENT" '{kind:"transfer", to:$to, amount:"2000000000000000000000"}')   # 0.002 NEAR
if [[ ! "$(sub "$C_LEFT" 1000000000000000000000)" =~ ^[1-9][0-9]*$ ]]; then
  fail "C  the day's usage could not be read, or less than 0.001 NEAR of the window is left ($C_LEFT)"
else
  ask "c1-$TS" "$TRANSFER_C1"
  if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
    keep_prepared c1
    relay_signed "c1-$TS" c1
    if [[ "$HTTP" == 200 ]] && settle "c1-$TS" && [[ "$STATUS" == success ]]; then pass "C  a move inside the day's window: prepared and executed, 0.001 NEAR of it left"
    else fail "C  relay: $HTTP status=$STATUS $(why)"; fi
  else fail "C  a move inside the window: $HTTP $(why)"; fi
  ask "c2-$TS" "$TRANSFER_C2"
  C2_APPROVAL=$(jq -r '.approval_id // ""' <<<"$BODY")
  if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == pending_approval && -n "$C2_APPROVAL" ]]; then
    pass "C  0.002 NEAR, under every limit on its own, waits for the approver: with what was spent today it is over the window"
    approver_vote reject "$C2_APPROVAL"
    [[ "$HTTP" == 200 && "$(jq -r '.status // ""' <<<"$BODY")" == rejected ]] && pass "V  the approver's veto stops it: rejected" \
      || fail "V  the veto answered $HTTP $(jq -c '{status, error}' <<<"$BODY" 2>/dev/null)"
    op_state "c2-$TS"
    [[ "$(jq -c '[.status, .reason]' <<<"$BODY")" == '["closed","the approval ended as `rejected`"]' ]] \
      && pass "V  the operation is closed at once, before the agent asks" || fail "V  after the veto the operation is $(jq -c '[.status, .reason]' <<<"$BODY" 2>/dev/null)"
    ask "c2-$TS" "$TRANSFER_C2"
    [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == closed && -z "$(jq -r '.tee_half // ""' <<<"$BODY")" ]] \
      && pass "V  asked again it stays closed: nothing to sign" || fail "V  asked again after the veto: $HTTP $(why)"
  else fail "C  0.002 NEAR over the day's window: $HTTP $(why)"; fi
fi

# ── P2 ───────────────────────────────────────────────────────────────────────
log "P2 above auto_up_to: the approver"
TRANSFER_MID=$(jq -nc --arg to "$RECIPIENT" '{kind:"transfer", to:$to, amount:"30000000000000000000000"}')   # 0.03 NEAR
ask "p2-$TS" "$TRANSFER_MID"
APPROVAL_ID=$(jq -r '.approval_id // ""' <<<"$BODY")
if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == pending_approval && -n "$APPROVAL_ID" ]]; then
  pass "P2 the operation waits for the approver"
  ask "p2-$TS" "$TRANSFER_MID"
  [[ "$(jq -r .status <<<"$BODY")" == pending_approval ]] && pass "P2 asked again before the vote: still waiting" || fail "P2 a repeat before the vote: $HTTP $(why)"
  api_wk "$WK0" GET /wallet/v1/pending_approvals >/dev/null
  [[ "$(jq -c --arg id "$APPROVAL_ID" '[.approvals[]? | select(.approval_id == $id) | [.type, .policy_of]][0] // []' <<<"$BODY")" == '["wallet_contract","wallet_contract"]' ]] \
    && pass "P2 the wallet's pending approvals list it as wallet_contract, decided under the contract's policy" || fail "P2 pending_approvals: $HTTP $(why)"
  # W10: the owner's list is one policy entry's. Asked by the wallet contract's
  # policy key it holds this operation, each row naming that key and policy;
  # asked by the agent's policy key it does not.
  OWNER_PAGE="$WORK/owner-page"; mkdir -p "$OWNER_PAGE"
  owner_list() {
    OWN=$(INBOX_URL="$COORDINATOR_URL" OWNER="$OWNER" OWNER_KEY_FILE="$OWNER_CREDS" RECIPIENT="$CONTRACT_ID" \
          STATE_DIR="$OWNER_PAGE" SESSION_SECONDS=3600 node "$REPO_ROOT/tests/lib/tasks_owner.mjs" "$@" 2>/dev/null)
  }
  owner_list sign-in a "$OWNER_CREDS"
  owner_list raw GET "/wallet/v1/pending_approvals_by_pubkey?near_pubkey=$CPUB0" "" a
  W10_ROW=$(jq -c --arg id "$APPROVAL_ID" '[.body.pending_approvals[]? | select(.id == $id) | [.policy_of, .wallet_pubkey]][0] // []' <<<"$OWN" 2>/dev/null)
  [[ "$(jq -r .status <<<"$OWN" 2>/dev/null)" == 200 && "$W10_ROW" == "$(jq -nc --arg k "$CPUB0" '["wallet_contract",$k]')" ]] \
    && pass "W10 the owner's list by the contract policy's key holds the operation, naming that key and policy" \
    || fail "W10 the owner's list by the contract policy's key: $(jq -c '{status, ids: [.body.pending_approvals[]?.id], row: "'"$W10_ROW"'"}' <<<"$OWN" 2>/dev/null)"
  if [[ -n "$WPUB0" ]]; then
    owner_list raw GET "/wallet/v1/pending_approvals_by_pubkey?near_pubkey=$WPUB0" "" a
    [[ "$(jq -r .status <<<"$OWN" 2>/dev/null)" == 200 \
       && "$(jq -r --arg id "$APPROVAL_ID" '[.body.pending_approvals[]? | select(.id == $id)] | length' <<<"$OWN" 2>/dev/null)" == 0 \
       && "$(jq -r .body.policy_of <<<"$OWN" 2>/dev/null)" == agent ]] \
      && pass "W10 the owner's list by the agent policy's key does not hold the contract's operation" \
      || fail "W10 the owner's list by the agent policy's key: $(jq -c '{status, policy_of: .body.policy_of, ids: [.body.pending_approvals[]?.id]}' <<<"$OWN" 2>/dev/null)"
  else
    skip "W10 the agent policy's key was not learnt (W2), the list by it is not asked"
  fi
  DETAILS=$(curl -sS "$COORDINATOR_URL/wallet/v1/approval/$APPROVAL_ID")
  # The vote names the approval's end: `expires_at` in unix seconds, within the day it lives.
  P2_UNTIL=$(jq -r '.valid_until // ""' <<<"$DETAILS")
  P2_NOW=$(date +%s)
  [[ "$P2_UNTIL" =~ ^[0-9]+$ ]] && (( P2_UNTIL > P2_NOW && P2_UNTIL <= P2_NOW + 86400 + 300 )) \
    && [[ "$P2_UNTIL" == "$(jq -r '.expires_at | sub("\\.[0-9]+"; "") | sub("\\+00:00$"; "Z") | fromdateiso8601' <<<"$DETAILS")" ]] \
    && pass "P2 the approval names its end for the vote: valid_until is its expires_at, within a day" \
    || fail "P2 valid_until '$P2_UNTIL' against expires_at $(jq -r .expires_at <<<"$DETAILS")"
  # W3: the approval is the wallet contract's policy's, and a vote names that policy's key.
  [[ "$(jq -c '[.policy_of, .wallet_pubkey]' <<<"$DETAILS")" == "$(jq -nc --arg k "$CPUB0" '["wallet_contract",$k]')" ]] \
    && pass "W3 the approval of a wallet contract's operation is decided under the wallet contract's policy, and names its key" \
    || fail "W3 the approval names $(jq -c '[.policy_of, .wallet_pubkey]' <<<"$DETAILS" 2>/dev/null)"
  if [[ -n "$WPUB0" ]]; then
    NONCE_B64=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
    VOTE=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$CREDS_DIR/$APPROVER.json")" "$RECOVERY_BIN" sign-nep413 \
      --message "approve:$APPROVAL_ID:$WPUB0:$(jq -r .request_hash <<<"$DETAILS"):$P2_UNTIL" --recipient "$CONTRACT_ID" --nonce-base64 "$NONCE_B64" | jq -r .signature)
    api - POST "/wallet/v1/approve/$APPROVAL_ID" "$(jq -nc --arg s "$VOTE" --arg pk "$APPROVER_PUB" --arg a "$APPROVER" --arg n "$NONCE_B64" \
      '{signature:$s, public_key:$pk, account_id:$a, nonce:$n}')" >/dev/null
    [[ "$HTTP" == 401 ]] && pass "W3 the approver's vote naming the agent policy's key is refused (401 $(jq -r '.error // ""' <<<"$BODY"))" \
      || fail "W3 a vote naming the agent policy's key answered $HTTP $(why)"
    [[ "$(curl -sS "$COORDINATOR_URL/wallet/v1/approval/$APPROVAL_ID" | jq -r '.status // ""')" == pending ]] \
      && pass "W3 the approval stays pending" || fail "W3 after the vote for the other key the approval is not pending"
    ask "p2-$TS" "$TRANSFER_MID"
    [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == pending_approval ]] \
      && pass "W3 the operation still waits for the approver: a vote for the agent's policy releases nothing of the wallet contract" \
      || fail "W3 the repeat after the vote for the other key: $HTTP $(why)"
  else skip "W3 the vote for the agent policy's key: the agent's key is not known (W2)"; fi
  APPROVE_MSG="approve:$APPROVAL_ID:$(jq -r .wallet_pubkey <<<"$DETAILS"):$(jq -r .request_hash <<<"$DETAILS"):$P2_UNTIL"
  NONCE_B64=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
  VOTE=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$CREDS_DIR/$APPROVER.json")" "$RECOVERY_BIN" sign-nep413 \
    --message "$APPROVE_MSG" --recipient "$CONTRACT_ID" --nonce-base64 "$NONCE_B64" | jq -r .signature)
  api - POST "/wallet/v1/approve/$APPROVAL_ID" "$(jq -nc --arg s "$VOTE" --arg pk "$APPROVER_PUB" --arg a "$APPROVER" --arg n "$NONCE_B64" \
    '{signature:$s, public_key:$pk, account_id:$a, nonce:$n}')" >/dev/null
  [[ "$HTTP" == 200 ]] && pass "P2 the approver voted" || fail "P2 the vote: $HTTP $(why)"
  ask "p2-$TS" "$TRANSFER_MID"
  if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == awaiting_signature ]]; then
    keep_prepared p2
    check_prepared p2 "$TRANSFER_MID" && pass "P2 after the vote the repeat is prepared, and is the transfer approved" || fail "P2 the prepared request is not the one approved"
    relay_signed "p2-$TS" p2
    if [[ "$HTTP" == 200 ]] && settle "p2-$TS" && [[ "$STATUS" == success ]]; then pass "P2 executed"
    else fail "P2 relay: $HTTP status=$STATUS $(why)"; fi
  else fail "P2 the repeat after the vote: $HTTP $(why)"; fi
else fail "P2 ask: $HTTP $(why)"; fi

# ── I1 ───────────────────────────────────────────────────────────────────────
log "I1 use_bound_identity"
CLAIM=$(curl -sS -m 60 -X POST "$COORDINATOR_URL/trial-key" -H @<(printf '%s\n' "Authorization: Bearer $WK0") \
  -H 'Content-Type: application/json' -d '{}' 2>/dev/null)
PK=$(jq -r '.payment_key // empty' <<<"$CLAIM")
if [[ -z "$PK" ]]; then
  skip "I1 no trial key for the wallet ($(jq -r '.error // "no answer"' <<<"$CLAIM")): the identity row needs one"
else
  out=$(mktemp "$WORK/out.XXXXXX")
  HTTP=$(curl -sS -o "$out" -w '%{http_code}' -m 300 -X POST "$COORDINATOR_URL/call/connectors.outlayer.testnet/connector-probe" \
    -H @<(printf '%s\n' "X-Payment-Key: $PK") -H 'Content-Type: application/json' \
    -d '{"input":{"operation":"whoami"},"use_bound_identity":true}' 2>/dev/null)
  BODY=$(tr -d '\n' < "$out"); rm -f "$out"
  SENDER=$(jq -r '.output // .result // "{}"' <<<"$BODY" 2>/dev/null | jq -r '.sender_id // ""' 2>/dev/null)
  [[ "$HTTP" == 200 && "$SENDER" == "$AGENT_ACC" ]] && pass "I1 the program runs as the wallet contract's account ($SENDER)" \
    || fail "I1 use_bound_identity: $HTTP sender='$SENDER' $(why)"
  unset PK
fi

# ── NM ───────────────────────────────────────────────────────────────────────
log "NM an agent on a new machine: a new key through the owner's own signature, the same agent key again"
# The owner's request under `Bearer near:` in the owner's scope, signed with the owner's key file
# (tests/lib/owner_token.mjs, the code the skill gives the owner). Sets HTTP and BODY.
owner_api() {
  local method=$1 path=$2 body=${3:-} out bodyf
  throttle
  out=$(mktemp "$WORK/out.XXXXXX")
  local -a args=(-sS -o "$out" -w '%{http_code}' -X "$method" "$COORDINATOR_URL$path" --max-time 60 -H @-)
  if [[ -n "$body" ]]; then bodyf=$(mktemp "$WORK/body.XXXXXX"); printf '%s' "$body" > "$bodyf"; args+=(-H 'Content-Type: application/json' --data-binary @"$bodyf"); fi
  HTTP=$(curl "${args[@]}" <<<"Authorization: Bearer near:$(OWNER_KEY_FILE="$OWNER_CREDS" node "$HOS_LIB_DIR/owner_token.mjs" "$OWNER" 0)" 2>/dev/null)
  BODY=$(tr -d '\n' < "$out"); rm -f "$out" ${bodyf:+"$bodyf"}
}
# owner_policy <agent|wallet_contract> <jq filter over GET /wallet/v1/policy?of=…> — the owner
# stores that policy as the filter makes it, under its own key.
owner_policy() {
  local of=$1
  owner_api GET "/wallet/v1/policy?of=$of"; local current=$BODY
  [[ "$HTTP" == 200 && "$(jq -r .policy_of <<<"$current")" == "$of" ]] || return 1
  owner_api POST /wallet/v1/encrypt-policy "$(jq -c "$2" <<<"$current" | jq -c --arg of "$of" '. + {policy_of:$of}')"
  local enc; enc=$(jq -r '.encrypted_base64 // ""' <<<"$BODY"); [[ -n "$enc" ]] || return 1
  owner_api POST /wallet/v1/sign-policy "$(jq -nc --arg e "$enc" --arg c "$OWNER" --arg of "$of" '{encrypted_data:$e, caller:$c, policy_of:$of}')"
  [[ "$HTTP" == 200 && "$(jq -r .policy_of <<<"$BODY")" == "$of" ]] || return 1
  local args; args=$(jq -c --arg e "$enc" '{wallet_pubkey:("ed25519:"+.public_key_hex), encrypted_data:$e, wallet_signature:.signature_hex, version, locked, valid_until}' <<<"$BODY")
  near contract call-function as-transaction "$CONTRACT_ID" store_wallet_policy json-args "$args" \
    prepaid-gas '100 Tgas' attached-deposit '0.1 NEAR' sign-as "$OWNER" network-config "$NETWORK" sign-with-keychain send >/dev/null 2>&1
}
key_works() { # key_works <wk_> — the key answers within a minute
  local i; for i in $(seq 1 20); do api_wk "$1" GET '/wallet/v1/address?chain=near' >/dev/null; [[ "$HTTP" == 200 ]] && return 0; sleep 3; done; return 1
}
owner_api GET /wallet/v1/contract
[[ "$HTTP" == 200 && "$(jq -r .account_id <<<"$BODY")" == "$AGENT_ACC" ]] \
  && pass "NM the owner reaches the wallet by its own signature: seed 0 holds $AGENT_ACC" || fail "NM the owner's token: $HTTP $(why)"
[[ "$(jq -r '.contract_policy_pubkey // ""' <<<"$BODY")" == "$CPUB0" ]] \
  && pass "NM the owner reads the same contract_policy_pubkey the agent does" \
  || fail "NM the owner's contract_policy_pubkey is '$(jq -r '.contract_policy_pubkey // ""' <<<"$BODY")', the agent's '$CPUB0'"
( umask 077; printf 'wk_%s' "$(openssl rand -hex 32)" > "$WORK/new.wk" )
NEW_HASH=$(printf '%s' "$(cat "$WORK/new.wk")" | shasum -a 256 | cut -d' ' -f1)
api_wk "$(cat "$WORK/new.wk")" GET '/wallet/v1/address?chain=near' >/dev/null
[[ "$HTTP" == 401 ]] || fail "NM the new key answered $HTTP before any policy named it"
if owner_policy agent "$(printf '{wallet_id, rules, approval, capabilities, refund_addresses, authorized_key_hashes: ["%s"]} | with_entries(select(.value != null))' "$NEW_HASH")" \
   && key_works "$(cat "$WORK/new.wk")"; then
  pass "NM the owner's policy names the new key, and it runs the wallet"
  api_wk "$WK0" GET '/wallet/v1/address?chain=near' >/dev/null
  [[ "$HTTP" == 401 ]] && pass "NM the key of the old machine stops with the same write" || fail "NM the old key answered $HTTP"
else fail "NM the new key: the policy store or its sync failed"; fi

# A setup again from the new machine: the same owner key, the same agent key, the same account.
RPUB3=$(node "$AGENT_JS" setup-key-new "$WORK/new.x"); TO3=$(node "$AGENT_JS" setup-key-hash "$RPUB3")
api_wk "$(cat "$WORK/new.wk")" POST /wallet/v1/contract/setup "$(jq -nc --arg r "$RPUB3" '{recipient_public_key:$r}')" >/dev/null
SETUP_TOKEN=$(jq -r '.token // ""' <<<"$BODY")
owner_page GET
if [[ "$HTTP" == 200 && "$(jq -c '[.current_contract.account_id, .current_contract.agent_public_key, .current_contract.agent_key_hash]' <<<"$BODY")" == "$(jq -nc --arg a "$AGENT_ACC" --arg k "$AGENT_PUB" --arg h "$AGENT_HASH" '[$a,$k,$h]')" ]]; then
  pass "NM the owner's page names the wallet contract the wallet has, and its agent key"
else fail "NM current_contract: $HTTP $(jq -c '.current_contract // "absent"' <<<"$BODY" 2>/dev/null | cut -c1-160)"; fi
AGENT_KEY_SIGNATURE="$(cat "$WORK/ak.sig")" node "$AGENT_JS" seed "$OWNER" "$WID0" "$WORK/again.seed"
[[ "$(AGENT_SEED_FILE="$WORK/again.seed" node "$AGENT_JS" pub)" == "$AGENT_PUB" ]] \
  && pass "NM the owner's key makes the agent key on record again" || fail "NM the signature made another agent key"
SEALED3=$(AGENT_KEY_SIGNATURE="$(cat "$WORK/ak.sig")" node "$AGENT_JS" seal "$RPUB3" "$TO3" "$OWNER" "$WID0" "$OWNER_PUB")
# A wallet that has a wallet contract moves its agent only with the owner's word on the hand-over.
finish "$AGENT_ACC" "$AGENT_PUB" "$SEALED3"
[[ "$HTTP" == 401 && "$(jq -r '.error // ""' <<<"$BODY")" == invalid_signature ]] \
  && pass "NM the setup token alone does not finish a setup of a wallet that has a wallet contract: 401 invalid_signature" \
  || fail "NM a setup again without the owner's word answered $HTTP $(why)"
finish_word "$AGENT_ACC" "$AGENT_PUB" "$SEALED3" "$(handover_word "$AGENT_ACC" "$AGENT_HASH" "$(openssl rand -hex 32)")"
[[ "$HTTP" == 401 ]] && pass "NM the owner's word in another setup does not finish this one: 401" || fail "NM a word of another setup answered $HTTP $(why)"
finish_word "$AGENT_ACC" "$AGENT_PUB" "$SEALED3" "$(handover_word "$AGENT_ACC" "$AGENT_HASH" "$SETUP_TOKEN")"
[[ "$HTTP" == 200 && "$(jq -r .account_id <<<"$BODY")" == "$AGENT_ACC" ]] && pass "NM the setup again, with the owner's word, hands the key over for the same account" \
  || fail "NM the hand-over: $HTTP $(why)"
api_wk "$(cat "$WORK/new.wk")" GET /wallet/v1/contract/setup >/dev/null
[[ "$(jq -c '[.done, .collected, has("sealed_agent_key")]' <<<"$BODY")" == '[true,false,true]' ]] \
  && pass "NM the setup again is not collected yet: a new sealed key waits for the new machine" || fail "NM the setup again: $(jq -c '{done, collected}' <<<"$BODY" 2>/dev/null)"
if [[ "$(jq -r .done <<<"$BODY")" == true ]] \
   && [[ "$(agent_collect "$(cat "$WORK/new.wk")" "$WORK/new.x" "$WORK/new.seed")" == "$AGENT_ACC" ]] \
   && [[ "$(AGENT_SEED_FILE="$WORK/new.seed" node "$AGENT_JS" pub)" == "$AGENT_PUB" ]]; then
  pass "NM the agent on the new machine holds the same agent key, for $AGENT_ACC"
else fail "NM the new machine's agent key: $(jq -c '{done, error}' <<<"$BODY" 2>/dev/null)"; fi
rm -f "$WORK/again.seed" "$WORK/new.seed" "$WORK/new.x"

# Back as it was: a policy that names no key brings the creation key back.
if owner_policy agent '{wallet_id, rules, approval, capabilities, refund_addresses} | with_entries(select(.value != null))' && key_works "$WK0"; then
  pass "NM a policy naming no key brings the creation key back"
else fail "NM the creation key did not come back"; fi
rm -f "$WORK/new.wk"

# ── K ────────────────────────────────────────────────────────────────────────
log "K  a call under a policy that names only transfers"
ask "k-$TS" "$(jq -nc --arg to "$RECIPIENT" '{kind:"call", to:$to, method:"ping", args_base64:"e30=", gas:"30000000000000", deposit:"0"}')"
[[ "$HTTP" == 403 && "$(jq -r '.error // ""' <<<"$BODY")" == policy_denied && -z "$(jq -r '.tee_half // ""' <<<"$BODY")" ]] \
  && pass "K  refused by transaction_types (403 policy_denied), nothing to sign" || fail "K  a call answered $HTTP $(why)"

# ── U ────────────────────────────────────────────────────────────────────────
log "U  what a wallet contract does not do opens no vote"
waiting_votes() { api_wk "$WK0" GET /wallet/v1/pending_approvals >/dev/null; jq -r '[.approvals[]?] | length' <<<"$BODY" 2>/dev/null; }
U_BEFORE=$(waiting_votes)
ask "u-del-$TS" "$(jq -nc --arg b "$RECIPIENT" '{kind:"delete", beneficiary:$b}')"
[[ "$HTTP" == 400 ]] && pass "U  a delete: 400" || fail "U  a delete answered $HTTP $(why)"
ask "u-ol-$TS" "$(jq -nc --arg c "$CONTRACT_ID" '{kind:"call", to:$c, method:"store_wallet_policy", args_base64:"e30=", gas:"30000000000000", deposit:"0"}')"
[[ "$HTTP" == 400 ]] && grep -q 'OutLayer contract' <<<"$BODY" && pass "U  a call to the OutLayer contract: 400" || fail "U  a call to the OutLayer contract answered $HTTP $(why)"
[[ "$(waiting_votes)" == "$U_BEFORE" && "$U_BEFORE" =~ ^[0-9]+$ ]] && pass "U  no vote was opened for either ($U_BEFORE waiting)" \
  || fail "U  the votes waiting went $U_BEFORE → $(waiting_votes)"

# ── RV ───────────────────────────────────────────────────────────────────────
log "RV refused after its vote: an approval is used once"
ask "rv-$TS" "$TRANSFER_TINY"
RV_APPROVAL=$(jq -r '.approval_id // ""' <<<"$BODY")
if [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == pending_approval && -n "$RV_APPROVAL" ]]; then
  approver_vote approve "$RV_APPROVAL"
  [[ "$HTTP" == 200 ]] && pass "RV the approver voted for 0.001 NEAR" || fail "RV the vote: $HTTP $(why)"
  if owner_policy wallet_contract '{wallet_id, rules: (.rules | .limits.per_transaction.native = "500000000000000000000"), approval, capabilities, refund_addresses} | with_entries(select(.value != null))'; then
    sleep 5
    ask "rv-$TS" "$TRANSFER_TINY"
    [[ "$HTTP" == 403 && -z "$(jq -r '.tee_half // ""' <<<"$BODY")" ]] && pass "RV with per_transaction lowered to 0.0005 NEAR the repeat is refused (403)" \
      || fail "RV the repeat under the lower limit: $HTTP $(why)"
    ask "rv-$TS" "$TRANSFER_TINY"
    [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == closed ]] && jq -r '.reason // ""' <<<"$BODY" | grep -q 'an approval is used once' \
      && pass "RV the operation is closed: an approval is used once" || fail "RV asked again after the refusal: $HTTP $(why)"
    ask "rv2-$TS" "$TRANSFER_TINY"
    [[ "$HTTP" == 403 && "$(jq -r '.error // ""' <<<"$BODY")" == policy_denied ]] \
      && pass "RV the same move under a new id is judged anew: over per_transaction (403 policy_denied)" || fail "RV a new id: $HTTP $(why)"
  else fail "RV the owner's lower limit was not stored"; fi
else fail "RV ask: $HTTP $(why)"; fi

# ── L ────────────────────────────────────────────────────────────────────────
# The owner's side of the DAO's exit, for L and X.
MPC_PK=$(near_view "$MPC_CONTRACT" public_key '{"domain_id":2}' | tr -d '"')
exit_tool() {
  local cmd=$1; shift
  RPC_URL="$RPC_URL" OWNER_PRIVATE_KEY="$(jq -r .private_key "$OWNER_CREDS")" MPC_PUBLIC_KEY="$MPC_PK" \
    "$RECOVERY_BIN" owner-exit "$cmd" --owner "$OWNER" --dao "$DAO" "$@" 2>&1
}
exit_record() { near_view "$DAO" get_exit_owner "$(jq -nc --arg a "$OWNER" '{account:$a}')"; }
# exit_set — the exit approvers in force, sorted, and their threshold.
exit_set() { exit_record | jq -c '[(.approvers | sort), .threshold]' 2>/dev/null; }
# exit_vote <approve|reject> <approver> <nonce> — an approver's vote on the owner's pending action.
exit_vote() { tx "$2" "$DAO" "${1}_exit" "$(jq -nc --arg o "$OWNER" --argjson n "$3" '{owner:$o, nonce:$n}')" '1 yoctoNEAR'; }
# policy_ask <policy-json> — wallet 0's key asks the keystore to sign a policy for the owner.
# 0: signed, BODY is the signature and L_ENC the ciphertext. 2: held for the approvers
# (L_AID, L_RID, L_HASH). 1: refused, HTTP and BODY say why.
policy_ask() { # policy_ask <policy-json> [unfreeze true|false] — of the wallet contract's policy
  L_ENC=""; L_AID=""; L_RID=""; L_HASH=""
  api_wk "$WK0" POST /wallet/v1/encrypt-policy "$(jq -c '. + {policy_of:"wallet_contract"}' <<<"$1")" >/dev/null
  L_ENC=$(jq -r '.encrypted_base64 // ""' <<<"$BODY" 2>/dev/null); [[ -n "$L_ENC" ]] || return 1
  api_wk "$WK0" POST /wallet/v1/sign-policy "$(jq -nc --arg ed "$L_ENC" --arg c "$OWNER" --argjson u "${2:-false}" '{encrypted_data:$ed, caller:$c, unfreeze:$u, policy_of:"wallet_contract"}')" >/dev/null
  if [[ "$(jq -r '.status // ""' <<<"$BODY" 2>/dev/null)" == pending_approval ]]; then
    L_AID=$(jq -r .approval_id <<<"$BODY"); L_RID=$(jq -r .request_id <<<"$BODY"); L_HASH=$(jq -r .request_hash <<<"$BODY")
    return 2
  fi
  [[ "$HTTP" == 200 && -n "$(jq -r '.signature_hex // ""' <<<"$BODY" 2>/dev/null)" ]]
}
# policy_store <store_wallet_policy args> — the owner's transaction.
policy_store() { tx "$OWNER" "$CONTRACT_ID" store_wallet_policy "$1" '0.1 NEAR'; }
# policy_vote <approver> <approval id> <request hash> — a NEP-413 approve by the approver's own
# key. HTTP and BODY are the coordinator's answer.
policy_vote() {
  local who=$1 aid=$2 hash=$3 wpk vu nonce sig
  api - GET "/wallet/v1/approval/$aid" >/dev/null; wpk=$(jq -r '.wallet_pubkey // ""' <<<"$BODY"); vu=$(jq -r '.valid_until // ""' <<<"$BODY")
  nonce=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
  sig=$(CUSTOMER_RECOVERY_PRIVATE_KEY="$(jq -r .private_key "$CREDS_DIR/$who.json")" "$RECOVERY_BIN" sign-nep413 \
    --message "approve:$aid:$wpk:$hash:$vu" --recipient "$CONTRACT_ID" --nonce-base64 "$nonce" | jq -r .signature)
  api - POST "/wallet/v1/approve/$aid" "$(jq -nc --arg s "$sig" --arg pk "$(jq -r .public_key "$CREDS_DIR/$who.json")" \
    --arg a "$who" --arg n "$nonce" '{signature:$s, public_key:$pk, account_id:$a, nonce:$n}')" >/dev/null
}
# policy_request <request id> — the held write's request, waited for; R_ST is where it ended
# and BODY the request.
R_ST=""
policy_request() {
  local i; R_ST=""
  for i in $(seq 1 20); do
    sleep 3
    api_wk "$WK0" GET "/wallet/v1/requests/$1" >/dev/null
    R_ST=$(jq -r '.status // ""' <<<"$BODY" 2>/dev/null)
    [[ "$R_ST" == success || "$R_ST" == failed || "$R_ST" == rejected ]] && return 0
  done
  return 1
}

log "L  a locked policy on a wallet with a wallet contract: approvers $APPROVER + $APPROVER2 (2 of 2)"
# 0.05 NEAR a transfer, 0.2 a day without the approvers; LC raises the first to 0.1.
lock_policy() { # lock_policy <per_transaction> <locked true|false> [approvers-json]
  jq -nc --arg w "$WID0" --arg a "$APPROVER" --arg b "$APPROVER2" --arg per "$1" --argjson locked "$2" --argjson approvers "${3:-null}" \
    '{wallet_id:$w, rules:{transaction_types:["transfer"], limits:{per_transaction:{native:$per}}},
      approval:({threshold:{required:2}, approvers:($approvers // [{id:$a},{id:$b}]), auto_up_to:{daily:{native:"200000000000000000000000"}}}
                + (if $locked then {locked:true} else {} end))}'
}
PER_OLD=50000000000000000000000; PER_NEW=100000000000000000000000; L_PER=$PER_OLD
TRANSFER_OVER=$(jq -nc --arg to "$RECIPIENT" '{kind:"transfer", to:$to, amount:"60000000000000000000000"}')   # 0.06 NEAR
WANT_SET=$(jq -nc --arg a "$APPROVER" --arg b "$APPROVER2" '[([$a,$b] | sort), 2]')
L_LOCKED=""; L_V=""
if [[ -z "${CPUB0:-}" || "$(policy_chain | cut -d/ -f2)" != false ]]; then
  fail "L  wallet 0's wallet contract has no unlocked policy on chain to lock ($(policy_chain))"
else
  L_V=$(policy_chain | cut -d/ -f1)
  policy_ask "$(lock_policy "$PER_OLD" true)"; RC=$?
  [[ $RC -eq 1 && "$HTTP" =~ ^4 ]] && grep -q 'set_exit_approvers' <<<"$BODY" \
    && pass "L  with no exit approvers in the DAO the keystore does not sign a locked policy ($HTTP, names set_exit_approvers)" \
    || fail "L  a lock with no exit approvers: rc=$RC $HTTP $(why)"
  tx "$OWNER" "$DAO" set_exit_approvers "$(jq -nc --arg a "$APPROVER" --arg b "$APPROVER2" '{approvers:[$a,$b], threshold:2}')" '1 yoctoNEAR'
  [[ "$(exit_set)" == "$WANT_SET" ]] && pass "L  the owner names the exit approvers in the DAO: the first set is in force at once" \
    || fail "L  set_exit_approvers: $(near_why "$OUT"); the DAO shows $(exit_set)"
  policy_ask "$(lock_policy "$PER_OLD" true "$(jq -nc --arg a "$APPROVER" --arg k "$APPROVER_PUB" --arg b "$APPROVER2" '[{id:$a, pubkey:$k},{id:$b}]')")"; RC=$?
  [[ $RC -eq 1 && "$HTTP" =~ ^4 ]] && grep -q 'pinned to a key' <<<"$BODY" \
    && pass "L  a lock with an approver pinned to a key is not signed ($HTTP)" \
    || fail "L  a lock with a pinned approver: rc=$RC $HTTP $(why)"
  policy_ask "$(lock_policy "$PER_OLD" true)"; RC=$?
  if [[ $RC -eq 0 && "$(jq -c '[.version, .locked]' <<<"$BODY")" == "[$((L_V + 1)),true]" ]]; then
    pass "L  the keystore signs the lock for the owner alone: version $((L_V + 1)), locked"
    policy_store "$(jq -c --arg ed "$L_ENC" '{wallet_pubkey:("ed25519:" + .public_key_hex), encrypted_data:$ed, wallet_signature:.signature_hex, version, locked, valid_until}' <<<"$BODY")" \
      && pass "L  the owner alone stores the first locked policy" || fail "L  store_wallet_policy: $(near_why "$OUT")"
    L_V=$((L_V + 1))
    chain_shows "L  after the owner's write" "$L_V/true/false"
    [[ "$(policy_chain)" == "$L_V/true/false" ]] && L_LOCKED=1
  else fail "L  the first lock: rc=$RC $HTTP $(why)"; fi
fi

if [[ -z "$L_LOCKED" ]]; then
  skip "LF LZ LB LC LE LU: the locked policy is not on chain, so nothing under it is judged"
else
  # quorum_write <policy-json> <row> [unfreeze] — a write held for the approvers, voted by
  # both, signed and stored by the owner; L_V moves on by one.
  quorum_write() {
    local aid rid hash
    policy_ask "$1" "${3:-false}"; RC=$?
    [[ $RC -eq 2 ]] || { fail "$2 the write was not held for the approvers: rc=$RC $HTTP $(why)"; return 1; }
    pass "$2 the owner alone gets no signature: the write is held for the approvers"
    aid=$L_AID; rid=$L_RID; hash=$L_HASH
    api - GET "/wallet/v1/approval/$aid" >/dev/null
    APPROVAL_SEEN=$BODY
    policy_vote "$APPROVER" "$aid" "$hash"; [[ "$HTTP" == 200 ]] || { fail "$2 the first vote: $HTTP $(why)"; return 1; }
    policy_vote "$APPROVER2" "$aid" "$hash"; [[ "$HTTP" == 200 ]] || { fail "$2 the second vote: $HTTP $(why)"; return 1; }
    policy_request "$rid"
    if [[ "$R_ST" == success ]] && policy_store "$(jq -c '.result | {wallet_pubkey, encrypted_data, wallet_signature, version, locked, unfreeze, valid_until}' <<<"$BODY")"; then
      L_V=$((L_V + 1)); pass "$2 with the quorum the write is signed and the owner stores it (version $L_V)"; return 0
    fi
    fail "$2 the held write ended '$R_ST': $(near_why "$OUT") $(jq -c '.result' <<<"$BODY" 2>/dev/null | head -c 160)"; return 1
  }

  # ── LF ─────────────────────────────────────────────────────────────────────
  log "LF under the lock the owner alone freezes; the quorum lifts the freeze and the lock stays"
  tx "$OWNER" "$CONTRACT_ID" freeze_wallet "$(jq -nc --arg k "$CPUB0" '{wallet_pubkey:$k}')" '0 NEAR' \
    && { L_V=$((L_V + 1)); pass "LF freeze_wallet by the owner alone went through (the version moves on to $L_V)"; } \
    || fail "LF freeze_wallet: $(near_why "$OUT")"
  chain_shows "LF frozen" "$L_V/true/true"
  refused_until lf "$TRANSFER_TINY" wallet_frozen && [[ "$HTTP" == 403 ]] \
    && pass "LF nothing is prepared for a frozen wallet (403 wallet_frozen)" || fail "LF an operation of a frozen wallet: $HTTP $(why)"
  if tx "$OWNER" "$CONTRACT_ID" unfreeze_wallet "$(jq -nc --arg k "$CPUB0" '{wallet_pubkey:$k}')" '0 NEAR'; then
    fail "LF unfreeze_wallet by the owner alone went through under the lock"
  elif grep -q "the freeze is lifted by a policy write the approvers' quorum signs with unfreeze" <<<"$(near_why "$OUT")"; then
    pass "LF the owner alone does not unfreeze a locked wallet"
  else fail "LF unfreeze_wallet refused for another reason: $(near_why "$OUT")"; fi
  chain_shows "LF still frozen" "$L_V/true/true"
  # A write that keeps the freeze cannot be passed off as one that lifts it: the signature
  # carries `unfreeze`, and the contract rebuilds the message with what it is sent.
  if quorum_write "$(lock_policy "$L_PER" true)" "LF unfreeze" true; then
    [[ "$(jq -r '.request_data.unfreeze' <<<"$APPROVAL_SEEN" 2>/dev/null)" == true ]] \
      && pass "LF the approvers saw the write lift the freeze" || fail "LF the approval does not carry unfreeze: true"
    chain_shows "LF unfrozen by the quorum, still locked" "$L_V/true/false"
  fi

  # ── LZ ─────────────────────────────────────────────────────────────────────
  log "LZ a freeze in the policy: set by the quorum, lifted by the quorum"
  # policy_freeze <true|false> <row> — the lock policy with the policy's own freeze, by the quorum.
  policy_freeze() {
    quorum_write "$(lock_policy "$L_PER" true | jq -c --argjson f "$1" '. + {frozen:$f}')" "$2" || return 1
    [[ "$(jq -r '.request_data.policy_json | fromjson | .frozen' <<<"$APPROVAL_SEEN" 2>/dev/null)" == "$1" ]] \
      && pass "$2 the approvers saw frozen: $1 in the policy they voted on" || fail "$2 the approval's policy did not carry frozen: $1"
  }
  if policy_freeze true LZ; then
    chain_shows "LZ the contract's flag is clear" "$L_V/true/false"
    refused_until lz "$TRANSFER_TINY" wallet_frozen && [[ "$HTTP" == 403 ]] \
      && pass "LZ frozen by the policy alone: nothing is prepared (403 wallet_frozen)" || fail "LZ an operation of a wallet its policy freezes: $HTTP $(why)"
    api_wk "$WK0" GET '/wallet/v1/policy?of=wallet_contract' >/dev/null
    [[ "$(jq -r '"\(.policy_of)/\(.frozen)/\(.policy_frozen)/\(.contract_frozen)"' <<<"$BODY" 2>/dev/null)" == wallet_contract/true/true/false ]] \
      && pass "LZ GET /policy?of=wallet_contract: frozen, by the policy, not by the contract" \
      || fail "LZ GET /policy frozen/policy_frozen/contract_frozen: $(jq -r '"\(.frozen)/\(.policy_frozen)/\(.contract_frozen)"' <<<"$BODY" 2>/dev/null)"
    if policy_freeze false "LZ lift"; then
      chain_shows "LZ lifted" "$L_V/true/false"
      if ask_until lz "$TRANSFER_TINY" awaiting_signature; then
        pass "LZ with the freeze lifted by the quorum an operation is prepared again"
        run_prepared LZ lz "$TRANSFER_TINY"
      else fail "LZ an operation after the lift: $HTTP $(why)"; fi
    fi
  fi

  # ── LB ─────────────────────────────────────────────────────────────────────
  log "LB an operation inside the limits, under the lock"
  if ask_until lb "$TRANSFER_TINY" awaiting_signature; then
    pass "LB 0.001 NEAR under the locked policy waits for no approver"
    run_prepared LB lb "$TRANSFER_TINY"
  else fail "LB ask: $HTTP $(why)"; fi

  # ── LC ─────────────────────────────────────────────────────────────────────
  log "LC a change of the policy under the lock: 0.05 → 0.1 NEAR a transfer"
  ask "lc0-$TS" "$TRANSFER_OVER"
  [[ "$HTTP" == 403 && "$(jq -r .error <<<"$BODY")" == policy_denied ]] && pass "LC 0.06 NEAR is over the limit in force (403 policy_denied)" \
    || fail "LC 0.06 NEAR before the change: $HTTP $(why)"
  policy_ask "$(lock_policy "$PER_NEW" true)"; RC=$?
  if [[ $RC -eq 2 ]]; then
    C_AID=$L_AID C_RID=$L_RID C_HASH=$L_HASH
    [[ -z "$(jq -r '.signature_hex // ""' <<<"$BODY")" ]] && pass "LC the owner alone gets no signature: the write is held for the approvers" \
      || fail "LC a held write carries a signature"
    api - GET "/wallet/v1/approval/$C_AID" >/dev/null
    [[ "$(jq -c '[.request_type, .required_approvals, .request_data.version, .request_data.locked, .policy_of, .wallet_pubkey]' <<<"$BODY")" == "[\"policy_update\",2,$((L_V + 1)),true,\"wallet_contract\",\"$CPUB0\"]" ]] \
      && pass "LC the approvers see a policy_update of the wallet contract's policy (its key) to version $((L_V + 1)), still locked, needing 2 votes" \
      || fail "LC the approval: $(jq -c '[.request_type, .required_approvals, .request_data.version, .request_data.locked, .policy_of, .wallet_pubkey]' <<<"$BODY" 2>/dev/null)"
    tx "$OWNER" "$CONTRACT_ID" delete_wallet_policy "$(jq -nc --arg k "$CPUB0" '{wallet_pubkey:$k}')" '0 NEAR'
    RC=$?; WHY=$(near_why "$OUT")
    [[ $RC -ne 0 ]] && grep -q 'policy is locked' <<<"$WHY" && pass "LC the owner cannot delete the policy instead: refused on chain (policy is locked)" \
      || fail "LC delete_wallet_policy under the lock: rc=$RC $WHY"
    policy_vote "$APPROVER" "$C_AID" "$C_HASH"
    [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == pending ]] && pass "LC one vote of two: still held" || fail "LC the first vote: $HTTP $(why)"
    chain_shows "LC with one vote" "$L_V/true/false"
    ask "lc1-$TS" "$TRANSFER_OVER"
    [[ "$HTTP" == 403 && "$(jq -r .error <<<"$BODY")" == policy_denied ]] && pass "LC the limit in force is still the old one (403 policy_denied)" \
      || fail "LC 0.06 NEAR with one vote: $HTTP $(why)"
    policy_vote "$APPROVER2" "$C_AID" "$C_HASH"
    [[ "$HTTP" == 200 ]] || fail "LC the second vote: $HTTP $(why)"
    policy_request "$C_RID"
    if [[ "$R_ST" == success && "$(jq -c '[.result.version, .result.locked]' <<<"$BODY")" == "[$((L_V + 1)),true]" ]]; then
      pass "LC with the quorum the keystore signed the write: version $((L_V + 1)), locked"
      policy_store "$(jq -c '.result | {wallet_pubkey, encrypted_data, wallet_signature, version, locked, valid_until}' <<<"$BODY")" \
        && pass "LC the owner stores the approved policy" || fail "LC store_wallet_policy: $(near_why "$OUT")"
      L_V=$((L_V + 1)); L_PER=$PER_NEW
      chain_shows "LC after the quorum" "$L_V/true/false"
      if ask_until lc "$TRANSFER_OVER" awaiting_signature; then
        pass "LC the new limit applies: 0.06 NEAR is prepared"
        run_prepared LC lc "$TRANSFER_OVER"
      else fail "LC 0.06 NEAR after the change: $HTTP $(why)"; fi
    else fail "LC the held write ended '$R_ST': $(jq -c '.result' <<<"$BODY" 2>/dev/null | head -c 200)"; fi
  else fail "LC a change under the lock was not held: rc=$RC $HTTP $(why)"; fi

  # ── LE ─────────────────────────────────────────────────────────────────────
  log "LE the exit under the lock"
  tx "$OWNER" "$DAO" set_exit_approvers '{"approvers":[], "threshold":0}' '1 yoctoNEAR'
  E_REC=$(exit_record); E_NONCE=$(jq -r '.pending.nonce // ""' <<<"$E_REC")
  if [[ -n "$E_NONCE" && "$(jq -c '.pending.kind | keys' <<<"$E_REC")" == '["SetApprovers"]' && "$(exit_set)" == "$WANT_SET" ]]; then
    pass "LE the owner alone cannot drop the exit approvers: the change is pending, the set stays in force"
    exit_vote reject "$APPROVER" "$E_NONCE"
    [[ "$(exit_record | jq -c '.pending')" == null && "$(exit_set)" == "$WANT_SET" ]] && pass "LE one reject ends the change: the set is as it was" \
      || fail "LE reject_exit on the change: $(near_why "$OUT"); the DAO shows $(exit_set)"
  else fail "LE set_exit_approvers to none: $(near_why "$OUT"); pending $(jq -c '.pending.kind // null' <<<"$E_REC" 2>/dev/null)"; fi
  if [[ "$MPC_PK" == bls12381g2:* ]] && OUT=$(exit_tool initiate); then
    E_REC=$(exit_record); E_NONCE=$(jq -r '.pending.nonce // ""' <<<"$E_REC"); E_GEN=$(jq -r .generation <<<"$E_REC")
    pass "LE the owner started an exit (nonce $E_NONCE)"
    exit_vote approve "$STRANGER" "$E_NONCE"
    RC=$?; WHY=$(near_why "$OUT")
    [[ $RC -ne 0 ]] && grep -q 'not an approver of this owner' <<<"$WHY" && pass "LE a vote from outside the set is refused on chain" \
      || fail "LE approve_exit by $STRANGER: rc=$RC $WHY"
    AFTER=$(jq -r '(.pending.kind.Exit.finalize_after // 0) / 1e9 | floor' <<<"$E_REC")
    WAIT=$(( AFTER + 6 - $(date +%s) )); (( WAIT > 0 )) && { note "waiting ${WAIT}s for the exit window"; sleep "$WAIT"; }
    OUT=$(exit_tool claim --claim-file "$WORK/claim-novote.json" --master-file "$WORK/master-novote")
    E_REC=$(exit_record)
    if grep -q '0 of 2 approvals' <<<"$OUT" && [[ "$(jq -c '[.generation, .claim_in_flight, (.pending.nonce | tostring)]' <<<"$E_REC")" == "[$E_GEN,false,\"$E_NONCE\"]" ]]; then
      pass "LE past the window the claim is refused without the approvers (0 of 2 approvals); the generation stays $E_GEN"
    else fail "LE a claim with no vote: $(grep -oE '[0-9]+ of [0-9]+ approvals|the exit window has not elapsed|no exit is pending' <<<"$OUT" | head -1); the DAO shows $(jq -c '{generation, claim_in_flight}' <<<"$E_REC" 2>/dev/null)"; fi
    exit_vote reject "$APPROVER2" "$E_NONCE"
    [[ "$(exit_record | jq -c '[.pending, .generation]')" == "[null,$E_GEN]" ]] && pass "LE one reject by an approver ends the exit" \
      || fail "LE reject_exit: $(near_why "$OUT"); pending $(exit_record | jq -c '.pending.kind // null' 2>/dev/null)"
    if ask_until le "$TRANSFER_TINY" awaiting_signature; then
      pass "LE the wallet goes on after the rejected exit: an operation is prepared"
      run_prepared LE le "$TRANSFER_TINY"
    else fail "LE an operation after the rejected exit: $HTTP $(why)"; fi
  else fail "LE the exit did not start: $(near_why "$OUT")"; fi

  # ── LU ─────────────────────────────────────────────────────────────────────
  log "LU the unlock"
  policy_ask "$(lock_policy "$L_PER" false)"; RC=$?
  if [[ $RC -eq 2 ]]; then
    pass "LU the owner alone does not unlock: the write is held for the approvers"
    U_AID=$L_AID U_RID=$L_RID U_HASH=$L_HASH
    policy_vote "$APPROVER" "$U_AID" "$U_HASH"
    [[ "$HTTP" == 200 && "$(jq -r .status <<<"$BODY")" == pending ]] && pass "LU one vote of two: still held" || fail "LU the first vote: $HTTP $(why)"
    chain_shows "LU with one vote" "$L_V/true/false"
    policy_vote "$APPROVER2" "$U_AID" "$U_HASH"
    [[ "$HTTP" == 200 ]] || fail "LU the second vote: $HTTP $(why)"
    policy_request "$U_RID"
    if [[ "$R_ST" == success && "$(jq -c '[.result.version, .result.locked]' <<<"$BODY")" == "[$((L_V + 1)),false]" ]]; then
      policy_store "$(jq -c '.result | {wallet_pubkey, encrypted_data, wallet_signature, version, locked, valid_until}' <<<"$BODY")" \
        && pass "LU with the quorum the unlock is signed, and the owner stores it" || fail "LU store_wallet_policy: $(near_why "$OUT")"
      L_V=$((L_V + 1))
      chain_shows "LU after the quorum" "$L_V/false/false"
    else fail "LU the held unlock ended '$R_ST': $(jq -c '.result' <<<"$BODY" 2>/dev/null | head -c 200)"; fi
  else fail "LU an unlock was not held: rc=$RC $HTTP $(why)"; fi
fi

# ── X ────────────────────────────────────────────────────────────────────────
log "X  the owner's exit"
MASTER=""
if [[ "$MPC_PK" == bls12381g2:* ]] && OUT=$(exit_tool initiate); then
  pass "X  the owner started the exit"
  X_REC=$(exit_record); X_NONCE=$(jq -r '.pending.nonce // ""' <<<"$X_REC"); X_GEN=$(jq -r .generation <<<"$X_REC")
  AFTER=$(jq -r '(.pending.kind.Exit.finalize_after // 0) / 1e9 | floor' <<<"$X_REC")
  WAIT=$(( AFTER + 6 - $(date +%s) )); (( WAIT > 0 )) && { note "waiting ${WAIT}s for the exit window"; sleep "$WAIT"; }
  # With exit approvers in force (L) the claim takes their quorum as well as the window.
  if [[ "$(jq -r '.approvers | length' <<<"$X_REC")" != 0 ]]; then
    exit_vote approve "$APPROVER" "$X_NONCE" && pass "X  $APPROVER approves the exit on chain" || fail "X  approve_exit by $APPROVER: $(near_why "$OUT")"
    OUT=$(exit_tool claim --claim-file "$WORK/claim-onevote.json" --master-file "$WORK/master-onevote")
    grep -q '1 of 2 approvals' <<<"$OUT" && [[ "$(exit_record | jq -r .generation)" == "$X_GEN" ]] \
      && pass "X  one vote of two does not open the claim (1 of 2 approvals)" \
      || fail "X  a claim with one vote of two: $(grep -oE '[0-9]+ of [0-9]+ approvals|the exit window has not elapsed|no exit is pending' <<<"$OUT" | head -1)"
    exit_vote approve "$APPROVER2" "$X_NONCE" && pass "X  $APPROVER2 approves: the quorum" || fail "X  approve_exit by $APPROVER2: $(near_why "$OUT")"
  fi
  OUT=$(exit_tool claim --claim-file "$WORK/claim.json" --master-file "$WORK/master")
  MASTER=""; [[ -f "$WORK/master" ]] && { MASTER=$(<"$WORK/master"); rm -f -- "$WORK/master"; }
  [[ -n "$MASTER" ]] && pass "X  the claim gave the owner the master" || fail "X  claim: $(near_why "$OUT")"
else fail "X  the exit did not start: $(near_why "$OUT")"; fi
if [[ -n "$MASTER" ]]; then
  ask "x-$TS" "$TRANSFER_TINY"
  [[ "$HTTP" =~ ^4 && "$(jq -r '.error // ""' <<<"$BODY")" != operation_waiting && -z "$(jq -r '.waiting_operation_id // ""' <<<"$BODY")" ]] \
    && pass "X  after the claim the agent's operation is refused ($HTTP $(why))" \
    || fail "X  after the claim: $HTTP $(why)"
  KEYS_OUT=$(CUSTOMER_RECOVERY_MASTER="$MASTER" AGENT_KEY_SIGNATURE="$(cat "$WORK/ak.sig")" "$RECOVERY_BIN" wallet-contract keys --owner "$OWNER" --wallet-id "$WID0" 2>/dev/null)
  [[ "$(jq -r .public_key <<<"$KEYS_OUT")" == "$AGENT_HASH$TEE_HASH" ]] && pass "X  the tool derives both keys of the pair from the master and the signature: their hashes are the contract's" \
    || fail "X  the tool's pair is not the contract's"
  R0=$(balance "$RECIPIENT")
  # A master or a signature that makes another pair than the contract's writes nothing.
  if CUSTOMER_RECOVERY_MASTER="$MASTER" AGENT_KEY_SIGNATURE="$(cat "$WORK/ak.sig")" "$RECOVERY_BIN" wallet-contract request \
       --owner "$OWNER" --wallet-id "$WID0" --contract "$AGENT_ACC" --network testnet --expect-public-key "$TEE_HASH$AGENT_HASH" \
       --args-file "$WORK/exit.other.json" --transfer-to "$RECIPIENT" --amount 1 >/dev/null 2>&1 || [[ -e "$WORK/exit.other.json" ]]; then
    fail "X  the tool made a request for a pair that is not the one expected"
  else pass "X  the tool refuses a pair that is not the one the contract answers, and writes nothing"; fi
  MADE=$(CUSTOMER_RECOVERY_MASTER="$MASTER" AGENT_KEY_SIGNATURE="$(cat "$WORK/ak.sig")" "$RECOVERY_BIN" wallet-contract request \
    --owner "$OWNER" --wallet-id "$WID0" --contract "$AGENT_ACC" --network testnet --expect-public-key "$AGENT_HASH$TEE_HASH" \
    --sign-as "$STRANGER" --args-file "$WORK/exit.args.json" --transfer-to "$RECIPIENT" --amount 50000000000000000000000 2>"$WORK/exit.said")
  [[ "$(jq -r .args_file <<<"$MADE")" == "$WORK/exit.args.json" && "$(jq -r '.proof | length' "$WORK/exit.args.json")" == 14113 ]] \
    && pass "X  the tool wrote the call's arguments to a file: the request and a proof of 14113 characters" \
    || fail "X  the tool's arguments file: $(jq -c 'del(.public_key)' <<<"$MADE" 2>/dev/null | head -c 200)"
  # The command the tool printed, as it printed it: one line, quoted for a shell, naming the
  # file and never holding the arguments.
  grep -E '^near contract call-function as-transaction ' "$WORK/exit.said" > "$WORK/exit.cmd"
  if [[ "$(wc -l < "$WORK/exit.cmd" | tr -d ' ')" == 1 && "$(wc -c < "$WORK/exit.cmd" | tr -d ' ')" -lt 600 ]] \
     && grep -qF "file-args '$WORK/exit.args.json'" "$WORK/exit.cmd" && grep -qF "sign-as '$STRANGER'" "$WORK/exit.cmd"; then
    pass "X  the tool printed one near-cli command that reads the file by its full path and signs as the account named"
    OUT=$(bash "$WORK/exit.cmd" 2>&1) || fail "X  the command the tool printed: $(near_why "$OUT")"
  else fail "X  the tool's printed command: $(head -c 300 "$WORK/exit.cmd")"; fi
  sleep 3
  [[ "$(sub "$(balance "$RECIPIENT")" "$R0")" == 50000000000000000000000 ]] \
    && pass "X  the owner moved 0.05 NEAR out of the wallet contract with no OutLayer service" \
    || fail "X  the owner's move did not arrive"
  unset MASTER MADE KEYS_OUT
fi

verdict on_chain_custody
