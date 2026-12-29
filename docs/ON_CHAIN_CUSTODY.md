# On-chain custody: an agent with a wallet contract

An agent with on-chain custody keeps its main balance in a **wallet contract**:
a NEAR account that runs the
[two-key ML-DSA-65 variant](https://github.com/out-layer/intents/tree/d2e004de9c5bfbb9f5e2a01bdd17127a3620c405/contracts/wallet/signatures/two-key-ml-dsa-65)
of the [NEAR Intents wallet contract](https://github.com/near/intents/tree/main/contracts/wallet).
The wallet contract executes a request only under two ML-DSA-65 signatures:
one by the agent's own key and one by a key held in OutLayer's Intel TDX
enclave. The enclave signs only an operation the wallet contract's own
policy (`wallet_contract`) allows, and the chain checks both signatures. The
agent's working account is judged by the agent's policy (`agent`).

On-chain custody is a non-custodial scheme: OutLayer holds one key of the two
the chain requires and moves nothing out of the wallet contract alone,
whatever happens to its enclave, its builds or its contracts
([section 11](#11-what-a-compromise-reaches)). It is one of several;
[NON_CUSTODIAL.md](NON_CUSTODIAL.md#non-custodial-schemes) sets them side by
side.

The two-key standard is kept on the `onchain-custody` branch of
[`out-layer/intents`](https://github.com/out-layer/intents/tree/onchain-custody);
it is not part of `near/intents`. The links here name one commit of that
branch. Which code an account runs is said by its code hash, and the enclave
signs only for a hash on the list the keystore DAO approves.

This document is the reference: the model, the keys, the setup, an operation
with every route, what each party's compromise reaches, the byte formats, and
the operator's configuration.

- API base: `https://api.outlayer.ai`
- The owner's setup page: `https://app.outlayer.ai/wallet/custody`
- OpenAPI: tag "On-chain custody" in the [API spec](https://github.com/out-layer/api-spec)
- SDK: `@outlayer/sdk` (`openSetup`, `collectSetup`, `dropSealedKey`, `AgentKey`, `WalletContract`)
- CLI: `outlayer wallet-contract` (a local signer: it keeps the agent's key and
  signs; it sends no operation)

## 1. Two modes of custody

Every OutLayer wallet keeps its keys in the enclave and signs within its
owner's policy: that is TEE custody, and it is what an agent gets when it
registers. On-chain custody is a second place for an agent's funds, added to
the same wallet by its owner. An agent with on-chain custody uses both: the
wallet contract holds the main balance, and the OutLayer wallet is its
**working account**.

| | TEE custody | On-chain custody |
|---|---|---|
| Where the balance lies | the wallet's own addresses: NEAR, NEAR Intents, EVM, Solana, a confidential balance, venue accounts | the wallet contract: a NEAR account, with its NEAR and its balance inside NEAR Intents |
| Who signs a move | the enclave, within the owner's policy of the wallet (`agent`) | the agent's key and the enclave's key, both ML-DSA-65; the wallet contract verifies both, and the enclave signs within the wallet contract's own policy (`wallet_contract`) |
| What the agent holds | an API key (`wk_…`); no private key | its own ML-DSA-65 key (a 32-byte seed), and the API key of its working account |
| Cost of a move | the operation's own cost; nothing is added per operation | one NEAR transaction to the wallet contract per move, with its gas, paid by the working account |
| Operations | every wallet operation: transfers, calls, swaps, withdrawals, limit orders, confidential intents, message and transaction signing on NEAR, EVM and Solana, connectors | NEAR transfer, contract call, transfer inside NEAR Intents, swap and withdrawal to another chain through 1Click, withdrawal to NEAR |
| What the owner does at setup | nothing is required; a policy and the registration for the owner's exit are the owner's choice | registers for the owner's exit and installs the wallet contract on an account; the owner stores the wallet contract's policy and the working account's when the agent gets money |
| The policy | the wallet's own, judged in the enclave before it signs | the wallet contract's own, judged in the enclave before it signs its half; the agent's half is required as well |
| Leaving | the owner's exit yields the wallet's keys | the owner's exit yields the enclave's key of the wallet contract; the owner derives the agent's key with their own signature and signs for both sides |

What on-chain custody adds:

- The chain itself requires both signatures for anything to leave the wallet
  contract.
- The policy engine cannot move those funds by itself: the enclave's key is
  one of two.
- The owner can leave and sign for both sides, with no OutLayer service
  ([section 10](#10-leaving-with-a-wallet-contract)).
- Every move out of the wallet contract needs a post-quantum (ML-DSA-65)
  signature of the agent's key; a quantum computer that breaks the enclave's
  key still moves nothing ([section 11](#post-quantum-signatures)).

What it costs:

- A NEAR transaction and its gas for every move.
- A signature made on the agent's side, with a key the agent keeps.
- A setup by the owner.
- A narrower set of operations; the rest run from the working account.

Choose on-chain custody when the owner wants that rule held by the chain for
the agent's main balance. An agent that needs every operation, no key of its
own and no transaction per operation uses its OutLayer wallet alone.

On-chain custody is for a wallet with an owner: an account registered for the
owner's exit in the keystore DAO contract ([OWNER_EXIT.md](OWNER_EXIT.md)). Any
other wallet is refused with `400 bad_request` when it opens a setup, asks
for the enclave's key or names a contract.

## 2. Who holds what

| Party | Holds | Alone it can |
|---|---|---|
| Agent | its ML-DSA-65 key: it signs the agent's HTTPS requests and the agent's half of every move out of the wallet contract | move nothing |
| Enclave (Intel TDX) | nothing at rest; it derives its key for a wallet contract when it signs | move nothing out of the wallet contract |
| Owner account | the right to store the policies, freeze and start an exit; approve while a policy is not locked | move nothing out of the wallet contract before an exit completes |
| Wallet contract | the agent's main balance; the pair of key hashes in its state | nothing: it executes a request that carries both signatures |
| The wallet contract account's own NEAR access keys | none on a `0s` account or a sub-account the setup made; the owner's own, when the owner account is the agent's | everything on the account, past both signatures and past the policy |
| The agent's OutLayer wallet (working account) | a key in the enclave, as every OutLayer wallet | relay a transaction and pay its gas; hold what the agent took out to work with |
| NEAR MPC | the root the enclave's secrets come from, in threshold shares between its nodes | release a key to the account the chain names; move nothing in a wallet contract |
| Keystore DAO contract | owner records and the escrow of each owner's master | nothing: it holds ciphertexts it cannot open |

## 3. The two keys

| Value | Where it comes from | Where it lives |
|---|---|---|
| Enclave's key | the ML-DSA-65 key whose 32-byte seed is `HMAC-SHA256(owner master, "wallet-contract:ml-dsa-65:{wallet_id}")` | nowhere; the enclave derives it when it signs |
| Agent's key | an ML-DSA-65 key whose 32-byte seed is `HMAC-SHA256(key = "outlayer/agent-key/v2", signature ‖ message)`, where `signature` is the owner's Ed25519 key's NEP-413 signature over a fixed message that names the owner account and the wallet | the agent's machine; the owner derives it again by the same signature |
| Hash of a key | `SHA3-256("near:ml-dsa-65-pubkey-hash:v1" ‖ public key)`, the handle NEAR stores for an ML-DSA-65 access key (NEP-645) | — |
| Wallet contract's public key | the pair `hash(agent) ‖ hash(tee)` | the contract's state, written by `w_init` in the installing transaction |
| A request's proof | two ML-DSA-65 signatures over the request's canonical hash, each under its own role prefix, each beside its public key | in the transaction |

### The signing standard

| | |
|---|---|
| Standard | `wallet-two-key-ml-dsa-65`, version 1.0.0, as the contract's metadata names it |
| Algorithm | ML-DSA-65 (FIPS 204), pure, with an empty context; verified by the chain's own `ml_dsa_verify` |
| Public key | 1952 bytes; in the API, standard base64 with padding (2604 characters) |
| Signature | 3309 bytes; in the API, standard base64 with padding (4412 characters) |
| Secret | a 32-byte seed; the key pair is `ML-DSA.KeyGen` of it |
| Signing | hedged (fresh randomness for each signature); the test vectors sign with 32 zero bytes of randomness, and both kinds verify |
| Root of the enclave's key | `ckd-bls12-381:0`: NEAR MPC's confidential key derivation on its BLS12-381 domain, which the owner's master comes from |

The standard and the root are closed sets: the keystore, the owner's page and
the agent refuse a wallet contract, a statement or a build that names any
other. The enclave signs for a build only when its code hash is in the table
compiled into the enclave and on the keystore DAO's list.

- **The enclave's key is a function of the owner's master and the wallet's
  id.** Nothing per wallet is stored in the enclave. The owner's master leaves
  with the owner's exit, and the enclave's key with it.
- **The agent's key needs no backup.** The owner's key is an Ed25519 key,
  whose signatures are deterministic, so the owner's wallet makes the same
  signature over the same message, and the same key follows. Whoever is given that signature holds the agent's key:
  the message says so and names the one site that asks for it.
- **The agent's key follows the owner's key that signed.** Another key of the
  same account signs the same message differently and makes another agent
  key, which is not in the contract. So the signing key is a full-access key
  of the owner account: NEP-413 has a wallet sign with one, and the page
  refuses a signature of any other before it uses it. While the agent holds
  funds in the wallet contract that key stays on the owner account: it is how
  the owner makes the agent's key again after an exit, and how a new machine
  of the agent gets it (section 4). Deleted, it leaves the agent's own copy as
  the only one.
- **A setup link gives the agent's key to whoever made it.** The page seals
  the signature to the one-time key the link names, and nothing on chain says
  whose key that is. The owner signs only on a link their own agent gave
  them: a link from anyone else, made with the wallet's API key or by the API
  itself, hands its maker the agent's key, and for a wallet contract already
  on record the page asks for no transaction on the way. The page says so
  beside the signature.
- **Any site can ask a wallet for that signature.** A NEP-413 request names
  its recipient, and the wallet does not hold the recipient to the site that
  asks; a page that asks for `outlayer-agent-key` with this message gets the
  agent's key. The message names `app.outlayer.ai` as the one place it is
  signed, and a wallet that shows the asking site shows where the request
  came from. The agent's key alone moves nothing out of the wallet contract:
  every operation also needs the enclave's half, under the wallet contract's
  policy.
- **The link between a wallet and its wallet contract is checked on chain.**
  The enclave's key comes from the wallet's id, and the contract's state holds
  that key's hash: a wrong id derives a key whose hash is not in the contract.
- **A signature of one role is never valid for the other.** Each half is made
  under its own prefix, and a signature the agent makes over an HTTPS request
  is in a third byte format. A half carries its public key, and the contract
  takes it only when the key hashes to that role's half of the pair. A pair of
  equal hashes is refused by the contract.
- **The enclave signs one shape of request, and never one it is given.** It
  builds every request itself from the operation the agent signed: one
  promise to another account, with one function call or one transfer. No
  route asks for the wallet contract's own operations (adding or removing an
  extension, switching signatures off), for a second promise, or for a
  request to sign as it is; such a body is refused as not an operation. This
  is the guarantee the rest stands on: an extension added under the two
  signatures could move everything the contract holds with neither.
- **A wallet contract has no extension.** An extension has full control of a
  wallet contract, so the enclave signs for no wallet contract that has one:
  the second line behind the one above.
- **A build the DAO approved, by its code hash.** The account uses a global
  contract by its code hash, so the installing transaction carries no code.
  The enclave reads the account's code hash before every signature and signs
  only for a build on the keystore DAO's list (`ApproveWalletContract`, a vote
  with the DAO's delay). An account stays on the build it was installed with,
  so a later build is approved beside the earlier one. The published build is
  `7kAGM1qsPXaU2dL7vaUxwM3K4UhHmsq68HPtpbuUvga9`.

## 4. Setup

The agent opens a setup and hands its owner a link; the owner finishes it on
the site; the agent collects its key. The agent and the owner do not meet, and
the API carries between them a token and the owner's signature, sealed, which
it cannot read.

| Step | Who | What |
|---|---|---|
| 1 | Agent | makes a one-time X-Wing key (ML-KEM-768 and X25519) and opens a setup: `POST /wallet/v1/contract/setup`; gives its owner the link `https://app.outlayer.ai/wallet/custody#to=<SHA3-256 of the one-time public key, hex>&setup=<token>` |
| 2 | Owner | opens the link and connects the owner account |
| 3 | Owner | signs one message with the owner key (a signature, not a transaction); the page checks it as NEP-413 over the message it built and checks that its key is a full-access key of the owner; the agent's ML-DSA-65 key follows from the signature |
| 4 | Owner | presses one button: the owner's wallet signs one transaction, and the page then creates the wallet contract with the pair of key hashes and hands the agent the owner's signature and its key, sealed to the agent's one-time key, naming the account and the agent's public key (`POST /wallet/v1/contract/setup/owner`); none of the page's own work opens a wallet |
| 5 | Owner | when the agent gets money: stores the wallet contract's policy and the working account's, in one transaction ([section 7](#7-limits-and-usage)). At the start the agent holds no money and the owner is not asked; until the wallet contract's policy is stored, the built-in default judges it: every operation but a call to the intents contract. The site says so where its setup ends and where a wallet contract is funded. Once the policy is stored, the enclave signs only what it allows, and only if the wallet's exit owner stored it: stored by any other account, every operation of the wallet contract answers `403 policy_denied`. The working account's policy is enforced whoever stored it |
| 6 | Agent | collects the account and the sealed signature, `GET /wallet/v1/contract/setup`, checks the signature and the account on chain, derives its key, stores its seed, and tells the API to drop the sealed signature: `POST /wallet/v1/contract/setup/collected` |

A wallet prompt comes only from a click, first thing in it. The page asks the
setup again at the end of step 3 and before each thing it does with its own
one-time key or sends to the API, so a link someone else finished stops it
there. The owner's own transaction of step 4 opens the wallet before that
read: when the link was finished in between, the page stops once the
transaction is on chain, and what it paid for stays the owner's. A refused wallet leaves the page on the same step; a
failed step is resumed from what the chain shows.

### The account

| Choice | The owner's transaction | The account after |
|---|---|---|
| A new account with no key (the default) | a transfer of 0.02 NEAR to a one-time key the page makes in the tab and stores nowhere | `0s…`, the NEP-616 address of the wallet contract: the hash of the published build and the first state with the pair. The page's key creates it by `DeterministicStateInit` and deletes its own account to the owner, so the rest of the 0.02 NEAR (about 0.0074 is spent) comes back. No access key, ever; no balance needed while its state is under the zero-balance limit (770 bytes) |
| A sub-account of the owner's, `<name>.<owner>` | the account with 0.5 NEAR for its storage, the owner's key and a key the page holds for the install alone | the page's key installs the global contract by its hash, `w_init` with the pair (1 yoctoNEAR attached), and removes both keys in the same transaction. No access key |
| The owner account itself | the install itself: `UseGlobalContract` and `w_init` | the owner's keys stay; the wallet contract replaces any contract on the account |

`w_init` takes its caller for the account itself and refuses a function-call
key, so on a new named account it is signed by a full-access key of that
account: the page's, for one transaction. A wallet that refuses to add a
full-access key leaves only the first and the third choice. A tab closed
between the owner's transaction and the install leaves a sub-account with the
owner's key on it, and the one-time key of a `0s` setup with what remains of
the 0.02 NEAR.

A `0s` account keeps its state under the zero-balance limit only while few
nonces are on record. The contract records each request's nonce in a map of
32-nonce blocks: one block is 8 bytes, and the coordinator gives a wallet's
requests consecutive nonces, so 32 consecutive nonces fill one block. On the first
request after an hour the contract moves the blocks it holds to an "old" set,
and on one after two hours it drops both, so the blocks on record are those of
the last one to two hours. A fresh `0s` wallet contract takes 265 bytes, which
leaves 63 blocks, about 2,000 nonces, inside that window. A wallet contract
busier than that needs NEAR on its account for the storage; the request that
would go over the limit fails and moves nothing.

The coordinator takes the account only when its pair on chain holds the hash
of this wallet's enclave key and the hash of the agent's public key the
request carries, and, for a `0s` address, only when the address derives
from the build the account runs and that build is on the keystore DAO's list
(`get_approved_wallet_contracts`; the coordinator needs `KEYSTORE_DAO_ACCOUNT_ID`).
An account the owner installed without the page is named by the agent with
`PUT /wallet/v1/contract`, under the same rule: the owner's account, a
sub-account of it (which only the owner can have made), or such a `0s`
address. An account of the agent's own making, whose access key would be
above the contract, is refused. A wallet that has a wallet contract is named
again only with the same account: another account, under the same agent key or
another, is refused, and the wallet moves only by a setup its owner finishes
with a signature of their own.

The contract's state holds hashes, and the contract cannot tell the hash of a
key from any other 32 bytes: a pair computed wrongly installs and then accepts
nothing. The page reads `w_public_key` back from the chain before it hands
anything to the agent, and the agent reads it again before it takes the
account.

### The account's own access keys

A NEAR account's access key acts on the account directly: it moves the balance
and replaces the code with no signature of the agent or of the enclave, and no
policy or lock applies to it. A `0s` account and a sub-account the setup made
have none. With the owner account itself as the agent's account the owner's
keys stay, since the account needs them to store a policy, to approve and to
leave. The agent then acts as the owner's account toward every contract its
policy lets it call: what that account may do there, a vote in a DAO
included, the agent does in its name. Calls to OutLayer's own contracts are
refused, so the agent cannot store the policy it is held to.

A key registered for an account in NEAR Intents is an access key for what the
account holds there: it signs intents for the account with no signature of the
agent or of the enclave. A sub-account the setup creates has none. An owner
account that has used NEAR Intents has its own, as it has its NEAR key.

On the owner account itself, the setup is undone from the owner's own wallet:
another contract deployed on the account.

### Routes of the setup

`POST /wallet/v1/contract/setup` — wallet API key.

```json
{ "recipient_public_key": "<the agent's one-time X-Wing public key, 1216 bytes in base64 with padding: 1624 characters>" }
```

```json
{ "token": "<64 hex characters>", "expires_at": "2026-11-27T12:00:00Z" }
```

The token is valid for 24 hours and ends when the setup is finished. For a
wallet with no wallet contract yet, whoever holds it can name one once: the owner's account, a
sub-account of it, or the `0s` address of a fresh wallet contract on a build
the keystore DAO approved; in every case the account is taken only when its
pair on chain holds the hash of this wallet's enclave key. A `0s` contract can be made by
anyone with any agent key beside the hash of the wallet's enclave key, so a holder
of the token who finishes first can name one with an agent key of their own
and act as the agent, within the wallet contract's policy, until the owner finishes a
new setup, which replaces it. The agent itself refuses to collect such a
setup: its seal is no signature of a full-access key of the owner. The link carries the token in its fragment,
which the browser sends to no server, and a spent token says it was spent. A
wallet has one setup: opening again issues another token for another one-time
key, ends the earlier token, and discards a sealed signature that was not collected.
A wallet that has a wallet contract is set up again only with the owner's
signature of the hand-over as well (`owner_signature`, below): the token alone
does not move its record.

`GET /wallet/v1/contract/setup/owner` — the token is the only credential, sent as
`Authorization: Bearer <token>` and never in a URL of the API.

```json
{
  "wallet_id": "…",
  "owner": "alice.near",
  "tee_key_hash": "<32 bytes in hex>",
  "standard": "wallet-two-key-ml-dsa-65",
  "root": "ckd-bls12-381:0",
  "scope": "owner:alice.near:1",
  "keystore_public_key": "ed25519:<base58>",
  "tee_key_signature": "<64 bytes in hex>",
  "recipient_public_key": "<1216 bytes in base64>",
  "agent_key_request": {
    "message": "This signature is the key of your OutLayer agent. Sign it only on app.outlayer.ai, when you set up or recover an agent.\nOwner: alice.near\nWallet: …",
    "recipient": "outlayer-agent-key",
    "nonce_base64": "b3V0bGF5ZXIvYWdlbnQta2V5L3YyL25vbmNlAAAAAAA="
  },
  "current_contract": null
}
```

`current_contract` is the wallet contract the wallet has already,
`{"account_id", "agent_public_key", "agent_key_hash", "root"}`, or `null`. The page computes the message
itself and signs only when the API's request equals it.

Neither key the page needs is taken on the API's word:

* **The key it seals the owner's signature to** is the one whose SHA3-256 is
  the `to` of the link, which the agent made and gave its owner. The API
  carries the key (`recipient_public_key`); the page seals to it only when it
  hashes to `to`, on the first read and again just before it seals, and
  refuses a link without `to`, with `to` or `setup` given twice, or with any
  other name in it.
* **The enclave's key** comes as its hash with the keystore's statement. The
  keystore signs, with its Ed25519 registration key, the text below (seven
  lines joined by `\n`, no final newline); the page builds the text itself,
  with its own DAO account, the wallet and the owner it set up, refuses a
  `standard` or a `root` outside its own lists, checks the signature with
  `keystore_public_key`, checks that `scope` is `owner:<owner>:<generation>`,
  and asks the DAO contract `is_keystore_approved` for that key. Only then is
  `tee_key_hash` half of the pair.

```text
OUTLAYER_WALLET_CONTRACT_TEE_KEY/V2
dao:<the keystore DAO account>
scope:<scope>
wallet:<wallet_id>
standard:<standard>
root:<root>
tee_hash:<tee_key_hash>
```

The SDK checks the same statement in `GET /wallet/v1/contract/key` before the
agent keeps the enclave's key hash.

A token that is unknown or expired, or that a later setup of the
wallet superseded, answers `404 request_not_found`; a token whose setup is
finished answers `409 conflict`, naming the account it named.

`POST /wallet/v1/contract/setup/owner` — the token, sent the same way; for a
wallet that has a wallet contract, the owner's signature as well.

```json
{
  "account_id": "agent.alice.near",
  "agent_public_key": "<1952 bytes in base64>",
  "sealed_agent_key": "<1233 bytes in base64>",
  "owner_signature": { "public_key": "ed25519:…", "signature": "<64 bytes in base64>" }
}
```

A wallet that has a wallet contract has funds behind the account on record,
and a setup re-points the record, so its setup is finished only with
`owner_signature`: a NEP-413 signature, by a full-access key of the owner, of
the text below (four lines joined by `\n`), with the recipient
`outlayer-wallet-contract-setup` and the SHA-256 of the setup's token as the
nonce. It names the account and the hash of `agent_public_key` (hex), and
finishes this setup and no other. Without it, or with one that does not hold,
the answer is `401 invalid_signature` and nothing is written. A wallet with no
contract needs none; a signature given is checked all the same. The page asks
for it with its own click, after step 4's work: the API key that opened the
setup does not move the agent of a wallet that has a contract.

```text
Give your OutLayer agent the wallet contract <account_id>. Sign it only on app.outlayer.ai, when you set up an agent of yours.
Owner: <owner>
Wallet: <wallet_id>
Agent key: <agent_key_hash>
```

```json
{
  "account_id": "agent.alice.near",
  "agent_public_key": "<1952 bytes in base64>",
  "agent_key_hash": "<32 bytes in hex>",
  "root": "ckd-bls12-381:0"
}
```

`root` is the key root the enclave's key of the contract comes from, as the
keystore named it when the account was recorded (`GET`/`PUT
/wallet/v1/contract` answer the same record).

`sealed_agent_key` is what the page sealed (below), in base64: 1233 bytes
(1644 characters) that start with the byte `0x04`, which is all the
coordinator checks of it; it does not read the content. The account's pair is
read from the chain (`w_public_key`). It is refused with `400 bad_request`
when the sealed key is not that, when `agent_public_key` is not 1952 bytes in
base64 with padding, when the account is none of the owner's account, a
sub-account of it, and the `0s` address of a fresh wallet contract on an
approved build; when it has no contract, does not answer with a pair of key
hashes, the pair's first half is not the hash of `agent_public_key`, or its
second half is not the hash of this wallet's enclave key; with
`409 conflict` when the account is another wallet's wallet contract, or the
setup is finished already (the answer names the account).

`GET /wallet/v1/contract/setup` — wallet API key.

```json
{ "wallet_id": "…", "done": false, "collected": false }
```

```json
{
  "wallet_id": "…",
  "done": true,
  "collected": false,
  "account_id": "agent.alice.near",
  "agent_public_key": "<1952 bytes in base64>",
  "sealed_agent_key": "<1233 bytes in base64>"
}
```

`sealed_agent_key` is present while the setup is finished and not collected.
The API drops it when the agent says it stored its key
(`POST /wallet/v1/contract/setup/collected`, below), and by itself 24 hours
after the owner finished: a finished setup nobody collected in that time
answers `409 conflict`, and the agent opens a new one.

Whoever knows the agent's one-time public key can seal to it, and the API
does, so the agent takes nothing of the answer on its word. It:

1. opens `sealed_agent_key` with the private half of its one-time key, for
   `wallet_id`: the owner's signature and the public key that made it;
2. builds the message itself from the owner it knows and the wallet id, and
   verifies the signature as NEP-413 (recipient `outlayer-agent-key`, the
   fixed nonce, no callback URL);
3. reads the owner's access keys through its own NEAR RPC, never the API:
   that key has to be one of them, with full access;
4. derives its seed, `HMAC-SHA256(key = "outlayer/agent-key/v2", signature ‖ message)`,
   as the page does, makes its ML-DSA-65 key from it, and requires its public
   key to be `agent_public_key`;
5. checks the keystore's statement of the enclave's key hash
   (`GET /wallet/v1/contract/key`, above);
6. takes `account_id` only when it is the `0s` address of the hashes of the
   agent's key and the enclave's key on an accepted build, computed by the agent (section 12,
   "The `0s` address"), the owner's account itself, or an account under it
   (`….<owner>`, at any depth). Any other account is refused whatever it
   answers on chain: anyone can deploy a contract whose `w_public_key`
   returns a given pair, and the API names the account. An account of the
   owner's is the owner's to keep: what else runs there, and which keys it
   holds, is trusted with the owner. The SDK holds a `0s` address to its
   builds; the SDK and the CLI also read the code hash of an owner's account
   or a sub-account from the chain and refuse a build outside their list;
7. reads `w_public_key` of `account_id` from the chain: it has to be exactly
   the hash of the agent's key followed by the hash of the enclave's;
8. stores its seed, reads it back, and only then posts
   `POST /wallet/v1/contract/setup/collected` (wallet API key, no body). The
   answer is the setup as `GET` shows it, with `collected: true` and no sealed
   key; posting again answers the same. A seed that was not stored is
   collected again while the sealed signature is there.

The owner's account name in these checks is the one the agent has from its
operator or its configuration. No API answer is a source for it: not the
setup, and not `exit_owner` of the wallet's status.

A setup answer of another owner's or another wallet's fails at step 2 or 4:
the signature names both. The wallet id is the one the agent recorded when
the wallet was made (`walletId`, which the SDK's `collectSetup` requires): a
setup the API names for another wallet is refused. `404 request_not_found`
when the wallet has opened no setup, or its owner did not finish the one it
opened within the token's 24 hours.

The same record without the setup link:

| Route | Does |
|---|---|
| `GET /wallet/v1/contract/key` | the hash of the enclave's key of this wallet's wallet contract, with the keystore's statement: `{ "tee_key_hash", "standard", "root", "scope", "keystore_public_key", "tee_key_signature" }`, checked as above |
| `PUT /wallet/v1/contract` | names the account, `{ "account_id": "…", "agent_public_key": "<1952 bytes in base64>" }`; reads its pair from the chain and takes the key only when it hashes to the pair's first half. The account is the owner's, a sub-account of it or a `0s` address of this pair on an approved build; any other is `400 bad_request`. Naming the same account again reads the pair again. A wallet that has a wallet contract keeps it: another account, under the same agent key or another, is `409 conflict`, and only a setup its owner finishes moves it. An account that is another wallet's is `409` |
| `GET /wallet/v1/contract` | the recorded account, the agent's public key, its hash and the key root (`root`); `404 request_not_found` when the wallet has none |

### A setup of a wallet that has a wallet contract

A setup of a wallet that has a wallet contract installs nothing: it hands the
same agent key over again, and only with the owner's word on the hand-over
(`owner_signature` above), which the owner signs with a click of its own at
the end of step 4. The page offers no choice of account unless the
owner chooses a new contract (below). It reads the chain before it keeps
anything, and the owner's signature decides:

| The signature makes | The page |
|---|---|
| the agent key on record, and the account answers with the pair | seals the key to the agent, for that account; nothing is sent |
| the agent key on record, and the account no longer answers with the pair (its contract was replaced or removed) | stops with nothing sent, and offers a new wallet contract for this key as the owner's explicit choice |
| another agent key, whose wallet contract already runs at its `0s` address or on the owner's account | that contract is the owner's: step 4 says the agent moves to it from the one on record, whose funds stay there, and hands the key to it |
| another agent key, with no contract | stops with nothing sent, names the key that signed and asks for a signature of the key that set the wallet up; or, as the owner's explicit choice, sets up a new wallet contract for this key. The funds of the contract on record do not follow |

Until step 4 nothing is sent, and the owner can go back from a new contract to
another signature. The new contract is the way out when the contract on record is not the
owner's (someone else finished a setup with the link first) or the key that
made it is gone. The page keeps nothing of an earlier signature: the chain and
the contract on record are the measure. An account the agent named
(`PUT /wallet/v1/contract`) is under the same rule as one a setup made, so
the page hands its key over in the same way; the one it cannot is a `0s`
address of a build the page does not know.

### An agent on a new machine

An agent that lost its machine has lost two secrets: its wallet API key and
the seed of its key. Both come back without the old files:

1. The agent makes a new wallet API key (`wk_` and 64 hex characters) and
   gives the owner its SHA-256 fingerprint.
2. The owner stores the working account's policy (`agent`) with the
   fingerprint as the wallet's key (`authorized_key_hashes`), on the policy
   page, in the list of keys, or through the API with `Bearer near:` in the
   owner's scope. API keys follow the working account's policy alone; the
   site does not write them into the wallet contract's policy. A locked policy
   needs its approvers for that, as for any change of policy. The list is the
   whole list: while a policy names keys, the key the wallet was created with
   steps aside, and a key the policy no longer names stops working. So the
   new key starts and the lost one ends with the same write, a few seconds
   after it; a policy that names no key brings the creation key back.
3. The agent opens a setup with the new key and gives the owner the link; the
   owner signs with the key that set the wallet up, signs the hand-over, and
   the agent collects the same agent key (the subsection above).

The owner's `Bearer near:` signs the plain text `auth:<seed>:<timestamp>:@owner`
with a full-access key of the owner account; it is not NEP-413, so a browser
wallet does not make it, and a key file does (`tests/lib/owner_token.mjs`). The
wallet's seed is the one its creation link named, or `0`, `1`, … in the order
the owner's wallets were made when the link named none; `GET /wallet/v1/contract`
under a seed tells which wallet contract that wallet holds. `GET /wallet/v1/policy`
returns the policy's fields but its webhook URL, which a policy stored again
carries only when the owner adds it.

### The sealed key

The page seals the owner's signature, not the agent's key: what it seals is
the 64-byte NEP-413 signature followed by the 32-byte Ed25519 public key that
made it, 96 bytes, to the agent's one-time X-Wing key
(draft-connolly-cfrg-xwing-kem-06: ML-KEM-768 and X25519; a public key of
1216 bytes):

| Part | Bytes |
|---|---|
| format | `0x04` |
| X-Wing ciphertext | 1120 |
| AES-256-GCM ciphertext of the signature and its key, with its tag | 112 |

1233 bytes. An opener refuses any other first byte or length: a sealed seed
is not taken, and the sealed input of a component is not a sealed agent key.

The AES key is `HKDF-SHA256(X-Wing shared secret, salt = empty, info = "outlayer-custody-agent-seal-v1:" ‖ wallet_id)`.
The nonce is twelve zero bytes: a key seals one message. The additional data
is the byte `0x04` followed by `outlayer:wallet-contract:agent-key:{wallet_id}`,
so a sealed key opens for its wallet only. Before it seals, the page verifies
the signature itself over the message it built: a wallet that signs something
other than standard NEP-413 is stopped on the owner's screen, not at the agent.

The signature is the agent's key, and the API holds its sealed bytes until the
agent collects them. X-Wing keeps them closed to whoever recorded them and
later has a quantum computer: a passive recorder. An attacker active at the
setup is in the threat model
([ON_CHAIN_CUSTODY_THREAT_MODEL.md](ON_CHAIN_CUSTODY_THREAT_MODEL.md), 2.10).

## 5. An operation

The agent asks for an operation in the words every wallet uses: a transfer, a
call, a swap, a withdrawal. The enclave judges that operation by the wallet
contract's policy, then builds the wallet contract's request for it. Nothing the agent supplies
is decoded or trusted as a request.

| Step | Who | What |
|---|---|---|
| 1 | Agent | sends the operation, signed by its key, under an id of its own choice: `POST /wallet/contract/v1/operations` |
| 2 | Enclave | reads the wallet contract from the chain: its code hash, its pair of key hashes, that it has no extension and accepts signatures; takes the agent's public key the API recorded only when it hashes to the pair's first half, and verifies the request against it |
| 3 | Enclave | reads the wallet contract's policy from the chain, under the key it derives for that policy, and checks that the owner account stored it; evaluates the operation against that policy's usage; refuses here if the policy does; requires the approvers' signatures here if the policy asks for them |
| 4 | Enclave | builds the request, hashes it, signs its half |
| 5 | Agent | receives the request and the enclave's half; verifies the half against the enclave's key hash it holds; checks that the request is the operation it asked for; signs its half |
| 6 | Working account | the API joins the two halves into the proof and relays `w_execute_signed(msg, proof)` from the wallet's own NEAR account, which pays the gas: `POST /wallet/contract/v1/operations/{id}/relay` |
| 7 | Wallet contract | checks that signatures are allowed, the chain id, the signer id, the nonce inside its validity window, and both signatures; executes |

- **The agent signs last.** Its signature under a move exists only for a move
  the policy and the approvers have already passed. A refused or a waiting
  operation leaves no half of a move anywhere.
- **The agent checks the request.** The enclave's half is over a request the
  enclave built. Before adding its own half the agent compares the request
  with the operation it asked for: the chain, the signer, the receiver, the
  method, the arguments, the amounts and, for a move inside NEAR Intents, the
  fixed gas (30 Tgas for `mt_transfer`, 80 Tgas for `ft_withdraw`); and it
  signs only a request whose `created_at_ns` is not ahead of its own clock
  and less than 600 seconds behind it. The enclave dates a request 60
  seconds back, so an agent whose clock is more than a minute slow refuses
  every request. The SDK's `messageIsFor` is that
  check. An agent that makes the check itself also holds the answer to the
  id it asked under, and writes the amounts of its operation as decimal
  strings with no sign and no leading zero: the request carries the number,
  so another spelling is prepared, counted, and then fails the comparison.
  It signs one request per operation id: the hash it signed under an id is
  kept, and another request under the same id is refused. With its half added the wallet contract executes
  the request, so the agent's check is what makes its signature mean the
  operation it asked for. For a swap or a withdrawal to another chain the
  receiver is a 1Click deposit address, so the agent reads that address at
  1Click itself (`GET /v0/status?depositAddress=…`, no key needed) and signs
  only when its quote is the operation's: `EXACT_INPUT` of the operation's
  amount of its token from `INTENTS` (`quoteRequest.amount` and the quote's
  own `quote.amountIn` both equal it), refunds to the wallet contract inside
  NEAR Intents, no app fees, no rebates and no `referral`, and, for a swap, `token_out` to the wallet
  contract inside NEAR Intents with at least `min_out`; for a withdrawal, the
  same token on the operation's chain to `to`. The quote still waits for its
  deposit, and the deadline it was requested with (`quoteRequest.deadline`) is
  ahead and no further than 24 hours: the coordinator asks 1Click for 600
  seconds, so a request deadline far ahead is not the coordinator's request.
  1Click's own `quote.deadline` is days ahead on every quote and is not
  checked.
- **Replay** is the wallet contract's own protection: a nonce per request,
  accepted once within the request's validity of ten minutes.
- **The operation is an object with an id.** The id is the agent's idempotency
  key: 1 to 64 characters of letters, digits, `-` and `_`. Asking again under
  the same id continues the same operation; the same id with another content
  is refused with `409 conflict`.
- **Nothing is repaired or retried on the agent's behalf.** A request off this
  path is refused, or the operation is closed with its reason.

### Operations

Amounts are decimal strings in the smallest unit: yoctoNEAR for NEAR, the
token's own for a token. A token is its id inside NEAR Intents
(`nep141:<account>`).

| `kind` | Fields | The wallet contract's request |
|---|---|---|
| `transfer` | `to`, `amount` | a transfer of NEAR to `to` |
| `call` | `to`, `method`, `args_base64`, `gas`, `deposit` | a function call on `to` with the exact gas, at most 250 Tgas |
| `intents_transfer` | `to`, `amount`, `token` | `mt_transfer` on the Intents contract to `to`'s balance there |
| `withdraw` | `to`, `amount`, `token` | `ft_withdraw` on the Intents contract: a NEP-141 token to the NEAR account `to` |
| `swap` | `token_in`, `amount_in`, `token_out`, `min_out` | `mt_transfer` of the input to the deposit address of a 1Click quote whose recipient and refund address are the wallet contract inside NEAR Intents |
| `cross_chain_withdraw` | `to`, `amount`, `token`, `chain` | `mt_transfer` of the input to the deposit address of a 1Click quote whose recipient is `to` on `chain` and whose refund address is the wallet contract |

- A `call` to a NEAR Intents contract, to the keystore DAO contract or to the
  OutLayer contract, a call of a method whose name starts with `w_execute_`,
  and a call of a vault's parent-only method (`unilateral_initiate_recovery`,
  `finalize_recovery`, `unlocked_add_key`, `set_exit_window`) on any account
  are refused. A wallet contract sends no request to itself and never acts as
  a vault's parent.
- NEAR Intents is on mainnet only: `intents_transfer`, `withdraw`, `swap` and
  `cross_chain_withdraw` are refused on testnet.
- The result of a swap arrives in the wallet contract's balance inside NEAR
  Intents, and so does a refund. A 1Click quote waits ten minutes for its
  input; an input that arrives later is returned by 1Click to the wallet
  contract. A swap is refused with `400 below_min_amount_out` when the quote
  guarantees less than `min_out`.
- Every other kind of wallet operation is refused with `400 bad_request` and
  runs from the working account
  ([section 8](#8-what-lies-in-the-wallet-contract-and-what-stays-on-the-working-account)).

### Statuses

| `status` | Meaning | What the agent does |
|---|---|---|
| `pending_approval` | the wallet contract's policy asks for approvers; `approval_id` names the vote | waits, then asks again under the same id with the same operation |
| `awaiting_signature` | prepared and counted; `message` and `tee_half` are present | checks `message`, signs its half, relays |
| `relayed` | the transaction `tx_hash` was sent and its outcome is not recorded | reads the operation; the read settles it |
| `success` | the request executed on chain. For a swap or a withdrawal to another chain it says the input reached 1Click's deposit address; `route_status` on a read follows the route | — |
| `failed` | the chain refused; `result` carries the chain's failure | reads the failure; the same thing again is another operation under another id, taken once the request's time has ended ([section 7](#7-limits-and-usage)) |
| `closed` | ended with nothing sent, for `reason`: the vote was rejected or expired, an approval was not used within its 24 hours, a prepared request was not relayed within its ten minutes, its transaction was not on chain fifteen minutes after the request was made, the node refused it three times, or it was refused when it was prepared after its approval | reads the reason; the same thing again is another operation under another id. After a close that came once the enclave's half was handed out, that id is taken once the request's time has ended ([section 7](#7-limits-and-usage)) |

### The agent's signed request

The operation routes take no API key. Each request carries four headers:

| Header | Value |
|---|---|
| `x-agent-account` | the wallet contract's account |
| `x-agent-timestamp` | Unix seconds, within 120 seconds of the server's clock |
| `x-agent-nonce` | 16 bytes in lowercase hex, the agent's choice; each request is taken once |
| `x-agent-signature` | 3309 bytes in standard base64 with padding (4412 characters): the agent key's ML-DSA-65 signature |

The signature covers the method, the path and the body
([section 12](#12-byte-formats)), so a request signed for one route is not
taken by another. A request not signed by the agent's key of the wallet
contract it names, or with a timestamp outside the window, answers
`401 invalid_signature`; so does an account that is no wallet's wallet
contract. A nonce seen before answers `409 conflict`. A proxy or a client library with a
limit on the size of one header has to let 4412 characters through.

### `POST /wallet/contract/v1/operations`

```json
{ "id": "pay-1", "op": { "kind": "transfer", "to": "bob.near", "amount": "1000000000000000000000000" } }
```

```json
{
  "id": "pay-1",
  "status": "awaiting_signature",
  "request_hash": "<sha256 of the operation's canonical JSON, hex>",
  "message": {
    "chain_id": "mainnet",
    "signer_id": "agent.alice.near",
    "nonce": 7,
    "created_at_ns": "1795000000000000000",
    "promise": {
      "receiver_id": "bob.near",
      "action": { "action": "transfer", "amount": "1000000000000000000000000" }
    }
  },
  "tee_half": { "public_key": "<1952 bytes in base64>", "signature": "<3309 bytes in base64>" }
}
```

`request_hash` is the hash of the operation: what approvers sign, and what a
later request under the same id is compared with. It is not the hash of
`message`: the agent computes that one itself ([section 12](#12-byte-formats)).
`tee_half` is the enclave's half: its public key, which the agent takes only
when it hashes to the enclave's key hash of the setup, and its signature. A swap or a withdrawal to another chain also carries `quote`:
`amount_in`, `amount_out`, `min_amount_out`, `deadline`, `time_estimate`.

| Refusal | Meaning |
|---|---|
| `400 bad_request` | a header is missing or malformed, the body is not an operation, the `id` is not valid, the kind is not one a wallet contract does, or a `call`'s `args_base64` is longer than 65,536 characters |
| `400 insufficient_balance` | a swap or a withdrawal to another chain sends more than the wallet contract holds of the token inside NEAR Intents; checked before any quote |
| `400 below_min_amount_out`, `upstream_rejected`, `no_liquidity`, `unsupported_token`, `unsupported_chain` | what 1Click answered to the quote |
| `401 invalid_signature` | the request is not the agent's |
| `403 policy_denied` | the wallet contract's policy, or the enclave judging the same operation again, refuses it, or that policy was stored by an account other than the wallet's owner; `message` says why |
| `403 wallet_frozen` | the wallet contract's policy is frozen, by the owner's freeze of its entry or by its own `frozen`; a freeze of the agent's entry alone does not stop an operation here |
| `403 wallet_contract_refused` | the enclave does not serve the account as this wallet's wallet contract: it runs no approved build, has an extension, has signatures switched off, or its pair does not hold the hash of this wallet's enclave key; `message` says which |
| `409 conflict` | the nonce was taken, or the `id` was used for another content |
| `409 wallet_busy` | another operation is using this wallet; one operation of a wallet runs at a time |
| `409 conflict` (votes) | 20 operations of this wallet already wait for the approvers; one is decided or closes before another is asked for. An operation whose vote ended is closed when the agent asks for it again or lists its operations |
| `409 operation_waiting` | another operation of this wallet was handed the enclave's half, did not succeed, and is within its ten minutes and 30 seconds more; `waiting_operation_id` names it ([section 7](#7-limits-and-usage)) |
| `429 rate_limited` | too many quotes for this wallet; try later |
| `503 upstream_unavailable` | a swap or a withdrawal to another chain whose quote could not be counted against the wallet's budget; nothing was prepared |
| `429 operation_limit_reached` | the wallet's counted ceiling on operations is reached |

A refusal creates no operation under the id. An operation that waited for
approvers has one already, and an approval is used once: refused when it is
prepared after the votes, the operation is `closed`, and the same thing again
is another operation under another id, with a vote of its own.

### `POST /wallet/contract/v1/operations/{id}/relay`

```json
{ "agent_half": { "public_key": "<1952 bytes in base64>", "signature": "<3309 bytes in base64>" } }
```

The body is about 7 KB. The half is verified against the agent's key hash and
joined with the enclave's into the proof, 14113 characters.
The enclave reads the wallet contract from the chain again, verifies the proof
for the request, and signs the transaction with the wallet's own NEAR key: one
call of `w_execute_signed` on the wallet contract with 300 Tgas and no deposit;
unused gas returns to the working account. The answer is the operation as the
chain settled it: `success`, or `failed` with the chain's failure in `result`.
A transaction whose outcome did not come back leaves the operation `relayed`
with its `tx_hash`.

A send the node did not take leaves the operation waiting for its half:
`402 wallet_underfunded` when the working account cannot pay it (fund it,
then relay again), `503 chain_unavailable` when the node could not be reached
or answered that the transaction expired, `422 tx_rejected_by_node`
otherwise. Each such send counts: after three, the next `relay` closes the
operation without sending, and what it counted stays counted.

An operation that is not `awaiting_signature` is answered as it stands, and
nothing is sent. An `agent_half` that is not a half (another field, base64
without padding, another length) answers `400 bad_request`; one whose key is
not the agent's, or whose signature is not over this operation's request,
answers `401 invalid_signature`.

### `GET /wallet/contract/v1/operations/{id}`

Where the operation stands. Signed over the method `GET`, the path and an
empty body. A `relayed` operation is looked up on chain and answered as
`success` or `failed` once the chain has it. `404 request_not_found` when the
wallet contract has no operation under the id.

A wallet contract's operation is not a row under `/wallet/v1/requests`.

## 6. Approvals

The wallet contract's policy's approval rules apply to a wallet contract's
operation as any policy's apply to the same kind of operation of a wallet:
M-of-N approvers over one exact operation, with amounts below the policy's
threshold passing without one. The approvers are the wallet contract's
policy's, and so is the key every vote names (`wallet_pubkey`, the key that
policy is stored under): a vote on an approval of the working account
releases nothing of the wallet contract, and the other way round.

- An operation that needs approvers is answered `pending_approval` with
  `approval_id`. The vote is read and cast on like any other
  (`GET /wallet/v1/approval/{id}`, `POST /wallet/v1/approve/{id}`); its type
  is `wallet_contract`, and it lives 24 hours: the agent asks again within
  them, voted or not, or the operation is closed. The wallet contract's policy's `webhook_url` receives `approval_needed`
  with `operation_id` (the agent's id), `approval_id`, `type` and `required`.
- **Each change of status is told to the owner's webhook.** When the wallet
  contract's policy names a `webhook_url`, it receives `operation_updated` with `operation_id`
  (the agent's id), `type` (`wallet_contract`), `status`, `tx_hash` and
  `reason` as an operation becomes `awaiting_signature`, `relayed`, `success`,
  `failed` or `closed`. The address is the one the policy named when the
  operation was asked.
- **What is under way.** `GET /wallet/contract/v1/operations`, signed like
  every other request, lists the operations that are not over (waiting for
  the approvers, for the agent's half, or for the chain), newest first, at
  most 100: the place an agent that restarted picks up from.
- **An approval starts nothing.** Once the approvers have voted, the agent
  sends the same request again under the same id. The votes go to the enclave
  with it, the enclave verifies them over the operation's hash, and the
  operation is prepared. A vote that ended any other way closes the operation
  with the reason.
- An approval covers one exact operation, which still has to fit the policy.
- **A vote names the end of its approval.** An approver signs
  `approve:{approval_id}:{wallet_pubkey}:{request_hash}:{valid_until}`
  (`reject:…` for a reject), where `valid_until` is the approval's
  `expires_at` in unix seconds, as `GET /wallet/v1/approval/{id}` answers it.
  The enclave counts no vote at or after `valid_until`, by its host-supplied
  clock, nor one whose `valid_until` lies more than 24 hours ahead, so a vote cannot be used once its approval has ended. An approver's
  tool signs only a `valid_until` that equals `expires_at` and lies within
  that bound: a vote for a later end is one the API could hold back and use in
  that end's last day.

## 7. Limits and usage

- **Two policies.** An agent with a wallet contract has two, each an entry of
  its own in the policy contract with its own version, lock, freeze,
  approvers, waiting changes and counters. The agent's (`policy_of: agent`)
  is stored under the wallet's own key and governs the working account, which
  the enclave signs for alone. The wallet contract's (`policy_of:
  wallet_contract`) is stored under a key the enclave derives for it
  (`contract-policy:{wallet_id}` in the wallet's scope) and governs every
  operation of this page: the enclave reads it from the chain before it gives
  its half. `GET /wallet/v1/contract` and the owner's wallet list name that
  key as `contract_policy_pubkey`; in the owner's list
  (`GET /wallet/v1/owner/wallets`) it is `null` for a wallet with no wallet
  contract, or when it could not be read this time — ask again. Every policy route takes the selector:
  `policy_of` on `POST /wallet/v1/encrypt-policy`, `sign-policy` and
  `open-policy`, `?of=wallet_contract` on `GET /wallet/v1/policy`; absent is
  `agent`, and `wallet_contract` for a wallet with no wallet contract is
  `400 bad_request`. Each answer names the policy and the key it is stored
  under (`wallet_pubkey`), and the keystore's statement over a policy's text
  names that key on its `wallet` line: a client verifies each statement
  against the key of the entry it reads or writes.
- **One transaction stores both.** The owner sends two `store_wallet_policy`
  actions, one per key, in one NEAR transaction: both apply or neither does.
  OutLayer's site writes the same approvers and lock into both and freezes
  and unfreezes both in one transaction. Below the site, the keystore signs
  a locked policy of an owner's wallet only with the owner's exit approvers
  and threshold in force, so two locked policies stored together have the
  same approvers; nothing
  makes both locked, or an unlocked one's approvers equal. With the working account's policy unlocked and the wallet
  contract's locked, the owner's key alone rewrites the working account's
  policy: a thief of it reaches the working account's balance plus what the
  wallet contract's policy lets move there per period.
- **A wallet contract with no policy works.** It is judged by the built-in
  default, never by the agent's policy: every operation but a call to the
  intents contract, with no limit and no approver, a swap and a withdrawal to
  another chain included. At the start the agent holds no money and the owner
  is not asked; the owner sets both policies when the agent gets money, and
  the site says so where a wallet contract is funded and where its setup
  ends. The owner adds rules as the funds grow: a policy, then
  limits, then approvers. A policy judges what is asked after it is stored:
  what the agent set up on another contract before (an approval of a token or
  an NFT to someone, a role, a delegate) is that contract's record and stays,
  and a freeze does not undo it. The owner looks at what the account has
  granted before funding it. Four things no policy opens: a call to a NEAR
  Intents contract, to the keystore DAO, to the OutLayer contract, and to a
  vault's parent-only method. While the wallet contract's policy sets
  `rules.execution_deposits`, a call naming the OutLayer contract as
  `receiver_id` (such as `ft_transfer_call`) is refused too. A payment key is
  funded from the working account, under the agent's `rules.execution_deposits`.
- **Each policy counts its own.** A policy's limits per transaction, hour,
  day and month count its own counters: an operation of the wallet contract,
  a move to the working account included, counts in the wallet contract's;
  what the working account does counts in the agent's. `GET /wallet/v1/policy`
  answers the usage of the policy it reads. The site's protected start of the
  agent's policy marks the wallet contract exempt (`rules.recipients`), so a
  return of NEAR, or of a token inside NEAR Intents, to the wallet contract is
  outside the working account's limits. It is still held to the token list:
  under the protected start, NEAR and the tokens with a limit row; a token
  without one cannot be returned until the owner adds a row.
- **How a token went out decides how it comes back.** A token taken from the
  wallet contract into NEAR Intents (`intents_transfer` to the working
  account) goes back with `intents_transfer`, which an exempt wallet contract
  leaves outside the working account's limits. A token taken out onto the
  working account's NEAR account (`withdraw`) goes back only by an
  `ft_transfer` call on the token's contract: the call's receiver is the
  token contract, not the wallet contract, so it is counted in the working
  account's limits, waits for that policy's approvers where it has them, and
  needs that policy to allow calls, which the protected start does not. Under that start such a token stays on
  the working account until the owner allows the call. An agent that will
  return a token takes it with `intents_transfer`; when the work needs the
  token on the NEAR account, the owner allows the call first.
- **Usage is counted when the request is prepared**, with the answer that
  hands out the enclave's half: from that moment the agent holds everything it
  needs to execute the request. It is not given back: not when the request is
  never relayed, and not when it fails on chain.
- A `transfer` counts its `amount` and a `call` its `deposit` under `native`;
  every other kind counts its input amount under its token.
- **A `call` is judged by where it goes and by the NEAR it attaches.** The
  policy reads its receiver and its `deposit`; the method and the arguments
  are the called contract's. An `ft_transfer` on a token contract attaches
  one yoctoNEAR whatever amount it names, so a token the wallet contract
  holds on a token contract directly (not inside NEAR Intents) moves under
  the `call` kind, past `allowed_tokens` and the amount limits. What bounds
  a `call` is whether the kind is allowed at all, the address list on its
  receiver, and the approvers: a `call` never runs on `auto_up_to` alone.
  Tokens inside NEAR Intents move only by the kinds that carry their amount.
- **A prepared request that is not relayed within its ten minutes is closed.** The
  wallet contract accepts a request for ten minutes from its `created_at_ns`,
  which the enclave sets 60 seconds back: nine minutes from the answer.
- **A wallet has one prepared request at a time.** While another operation
  of the wallet was handed the enclave's half, did not succeed, and is within
  its ten minutes (and 30 seconds more, for the chain's clock), a new id is
  refused with `409 operation_waiting`, and `waiting_operation_id` names that
  operation. Whatever its status, its request can still be executed until
  that time ends. The agent reads it by its id, relays it if it is still
  wanted, or asks again once its time has ended; an operation is not
  cancelled. Asking under its own id continues it.
- **A freeze stops new requests, not the one already prepared.** A prepared
  request carries the enclave's half, and the wallet contract accepts it with
  the agent's half until its ten minutes end. A wallet has one prepared
  request at a time, so that is one request at most.
- **Each policy has its own freeze.** `freeze_wallet` freezes the entry it
  names. The wallet contract's entry (`contract_policy_pubkey`) stops what
  leaves the wallet contract; the agent's entry (the wallet's own key) stops
  the working account. Freezing one leaves the other running: nothing in the
  policy contract, the enclave or the API links the two entries, and the
  owner is responsible for freezing what they mean to stop. OutLayer's site
  freezes both in one transaction from Wallets (`/wallet/manage`); from
  anywhere else the owner sends one `freeze_wallet` action per key in one
  transaction. If the agent's key may have leaked, the wallet contract's
  entry is the one that stops moves made with that key. What already reached
  the working account, or another hot wallet the wallet contract's policy
  lets money move to, is stopped only by that wallet's own freeze. The same
  holds for a lock: each policy is locked or unlocked on its own; the site
  sets both together.
- **Two freezes of one policy.** `freeze_wallet` on the policy contract is
  the owner's instant brake: one transaction from the owner account.
  `unfreeze_wallet` lifts it, except under a lock: then only a policy write
  filed with `sign-policy`'s `"unfreeze": true` and that policy's
  `policy_of`, approved by that policy's quorum, lifts it, and the lock
  stays. A freeze moves the policy's version on, which voids every
  policy signature made before it. Votes on a change are bound to the
  policy's `updated_at` on chain, so any later write or freeze voids them. The
  policy's own `frozen` (`encrypt-policy` with `"frozen": true`) is part of the
  policy: under a lock, setting or clearing it needs the quorum. The account
  that stores a lock is never among its approvers. While either freeze holds,
  nothing is prepared (`403 wallet_frozen`).
- One operation of a wallet runs at a time (`409 wallet_busy`), so the limits
  are counted correctly. The lock is the wallet's, across both policies: an
  operation of the wallet contract and one of the working account wait for
  each other.
- The working account pays the gas of every relay, and keeps **0.5 NEAR** for
  it. Before a relay runs, the node checks that the working account could pay
  the 300 Tgas the relay attaches at the highest gas price the transaction can
  meet, ten times the current one: 0.3 NEAR at today's 0.0001 NEAR per Tgas, on
  both networks. That 0.3 NEAR is checked, not spent. A relay of a transfer
  burns under 6 Tgas in the wallet contract, 0.0006 NEAR, with both signatures
  verified (the ceiling the contract's tests hold it to); a call burns
  more, at most 0.03 NEAR when it uses all 300 Tgas. With 0.5 NEAR the 0.2
  above the check pays for about 300 transfers, and for at least six relays
  that burn everything. Top the account up to 0.5
  once it is under 0.35 NEAR, rather than at a refusal: a relay the account
  cannot cover answers `402 wallet_underfunded` with its balance and the cost.

## 8. What lies in the wallet contract and what stays on the working account

Two signatures guard what lies in the wallet contract. Work that needs a key
that signs by itself runs from the agent's OutLayer wallet, whose key is in
the enclave like every OutLayer wallet's:

| | In the wallet contract | On the working account |
|---|---|---|
| What | the main balance: NEAR on the account and tokens inside NEAR Intents | a confidential balance; a venue's trading account (Hyperliquid, Polymarket); a balance kept for limit orders; NEAR for gas |
| Signed by | the agent and the enclave, within the wallet contract's policy | the enclave, within the working account's policy |
| Asked for with | the agent's signed request | the wallet's API key |

Funds reach the working account by a move out of the wallet contract, under
both signatures, and return to the wallet contract by an ordinary operation of
the working account: a token that went out with `intents_transfer` returns
with `intents_transfer`, one that went out with `withdraw` only by an
`ft_transfer` call the working account's policy has to allow (section 7). How
much stays on the working account is the agent's choice.

| Where | How |
|---|---|
| NEAR | the wallet contract's account: transfers, contract calls |
| NEAR Intents | the wallet contract's account holds the balance; a swap is a transfer to a 1Click quote's deposit address and returns to the wallet contract |
| Other chains | withdrawals through 1Click, from the wallet contract's balance inside NEAR Intents |
| Confidential intents, limit orders | from the working account |
| Hyperliquid, Polymarket | connectors: the venue's trading account belongs to the working account |

## 9. Running a program as the wallet contract's account

A program run in OutLayer acts as the account in `NEAR_SENDER_ID`. With
`use_bound_identity` set on a call, that account is the caller's wallet
contract instead of the wallet's own NEAR account. A wallet with an active
binding (Agent Connect) runs as its bound account: the wallet
contract is the name of a wallet that has no active binding. The flag is on both ways of
starting a run: the body of the HTTPS call and the arguments of
`request_execution` on chain. It is off by default and is the caller's choice
on each call.

- Billing does not follow the name: `NEAR_USER_ACCOUNT_ID` stays the account
  that paid.
- Over HTTPS the wallet is the one the paying key names. A call whose key
  names no wallet, or whose wallet has neither an active binding nor a wallet contract, is refused with
  `409 no_bound_identity` before it is priced or charged. On chain the wallet
  is the one whose NEAR account sent the transaction.
- Before the program is given the name, the worker asks the enclave. The
  enclave confirms that the caller is the NEAR account of the wallet and that
  the claimed account, read from the chain, is a wallet contract with that
  wallet's enclave key hash in its pair. A job that fails this is refused; it is
  never run under the caller's own name in its place.

The flag changes a name. It gives the program no signature of the wallet
contract: a move out of the wallet contract is an operation of
[section 5](#5-an-operation).

The history of runs (`/executions` on the site, `GET /public/jobs`) lists a run
under the account that sent and paid for it: the working account for a run
started on chain, the payment key's owner for an HTTPS call. The wallet
contract's name is what the program saw, not a filter of the history.

An HTTPS call parses the program's output as JSON unless the body says
otherwise: a program that prints text runs with `"response_format": "Text"`.

## 10. Leaving with a wallet contract

The owner's exit ([OWNER_EXIT.md](OWNER_EXIT.md)) yields the owner's master.
The enclave's key of every wallet contract of that owner is derived under it,
so it leaves with the master. The agent's key comes from the owner's own
signature. After the exit the owner holds both keys of each wallet contract.

| Step | Who | Needs |
|---|---|---|
| Start, wait, claim | the owner account, on the keystore DAO contract | NEAR, NEAR MPC |
| Derive the enclave's key | the owner, from the master | — |
| Derive the agent's key | the owner's wallet repeats the signature of the setup | — |
| Sign and send | a request to the wallet contract with both halves; any NEAR account relays it | the chain's RPC |

`customer-recovery wallet-contract` does the last three steps: it prints the
agent-key request for the owner key to sign, derives the pair, and builds a
request with both halves. The arguments of `w_execute_signed` carry a proof
of 14113 characters, so it writes them to a new file (`--args-file`) and
prints the near-cli command that reads the file (`file-args`), signed by the
account `--sign-as` names; `--expect-public-key` holds the derived pair to
the contract's `w_public_key` before anything is written. It talks to no
service and to no chain.
The commands and the moves they build:
[scripts/customer-recovery/README.md](../scripts/customer-recovery/README.md#a-wallet-contract-after-an-exit).

- The exit is the owner account's by its name. The keystore DAO contract
  builds the escrow's path from the account that calls it, never from an
  argument, so no call reaches another owner's master or OutLayer's own; and
  every exit method takes a deposit, which a function-call key cannot attach,
  so only a full-access key of the owner account starts, cancels or claims an
  exit. Any such key will do: the exit does not follow the key that signed the
  setup. The agent's key does: after an exit the owner makes it with that key.
- The registration for the exit comes before the wallet contract: on-chain
  custody is refused for a wallet without an owner, so no wallet contract is
  set up without a way out.
- The pair of a wallet contract is set once, when it is installed, and both
  keys are derived for the owner and the wallet: the same wallet always has
  the same pair. Every key of an owner's wallet comes from the owner's master,
  so a root belongs to the owner's generation: a wallet under another root is
  a wallet of the owner's next generation, with a new wallet contract and the
  same agent key, and the funds move there by ordinary operations under the
  policy. Another agent key is another agent: a new OutLayer wallet
  with a wallet contract on another account. The owner moves the assets there
  with their key of the old account, or through the exit where the keys were
  removed.
- An owner who keeps a key on the account acts on it at any time with that
  key, without an exit.

## 11. What a compromise reaches

| What is compromised | What it reaches |
|---|---|
| The enclave (memory read) | the enclave's key. No signature of the agent, so no move out of a wallet contract; and no move signed by the agent that the policy did not pass, since the agent signs last. What lies on the working account is under the enclave's key |
| OutLayer's governance: a hostile build, a hostile upgrade of OutLayer's own contracts | the enclave's key, and still no move out of a wallet contract without the agent's signature. No contract OutLayer can change is on the path of the funds in a wallet contract |
| The coordinator (the API in front of the enclave) | no move of its own and no request in the agent's name: the enclave verifies the agent's signature and reads the wallet contract itself. The agent checks the request before it signs, and the 1Click deposit address of a swap or a withdrawal to another chain at 1Click itself. At a setup the page seals the owner's signature to the key whose hash is in the link, the agent checks it and derives its key itself, and the page and the agent take the enclave's key hash only with a statement of a keystore the DAO approved. The coordinator supplies the request's nonce and the counters of what was spent |
| The agent's machine | the agent's key. Every operation still passes the enclave's policy; the owner freezes both policies — the wallet contract's entry is the one that stops moves made with the agent's key, the agent's entry stops the working account — sets up another agent on another account and moves the assets there. Under a lock the owner cannot lift a freeze alone: each policy's approvers lift its own freeze with a policy write that carries `unfreeze` and that policy's `policy_of`, and the assets move after that |
| A prompt injection into the agent | an operation request, which the enclave judges by the wallet contract's policy |
| The owner account's key | the agent's key, by the setup's signature. Under a lock of both policies: what the wallet contract's policy allows as it stands; with the working account's policy unlocked, also the working account's balance and what the wallet contract's policy lets move there per period (section 7). A change of policy, lifting the owner's freeze and an exit need the approvers, and the owner's account is not one of them. An approver account that holds the owner's key votes with the thief. The owner freezes both policies at once; the thief can freeze again, which leaves the funds safe but stuck. If the thief removes the owner's keys first, there is no brake. Without a lock the owner's key is the whole authority (threat model, section 2.8) |
| An access key of the wallet contract's account, where the owner kept one | everything on that account, at once: the key is above the contract, and neither the policy nor its lock applies |
| A setup token, or the wallet's API key, which opens a setup and so holds its token | for a wallet with no wallet contract yet, the right to name one once, within 24 hours: the owner's account, a sub-account of it, or the `0s` address of a fresh wallet contract on an approved build, always with the hash of this wallet's enclave key in its pair. A holder who finishes first with a `0s` contract of their own agent key acts as the agent, within the owner's policy, until the owner finishes a new setup: on the page, a new wallet contract for the owner's own key (section 4). The token ends when the setup is finished and says so after; the agent collects no setup whose seal is not the owner's signature. The sealed signature opens with the agent's one-time key alone. A wallet that has a wallet contract is not moved by either: its setup needs the owner's signature of the hand-over |
| NEAR MPC | the enclave's key, through the master; not the agent's, which comes from the owner's own signature. No move out of a wallet contract |
| A quantum computer | the enclave's key: under the root `ckd-bls12-381:0` the owner's master comes from a derivation on an elliptic curve, which such a computer inverts. Not the agent's signature, so no move out of a wallet contract. With the enclave's key the owner's policy is no barrier, so whoever also holds the agent's key moves everything (below) |

### Post-quantum signatures

Every move out of an agent's wallet contract needs a post-quantum (ML-DSA-65)
signature of the agent's key; a quantum computer that breaks the enclave's key
still moves nothing. The enclave's signature is ML-DSA-65 as well, but its key
is derived under the root `ckd-bls12-381:0`, which a quantum computer
computes: against it the enclave's half is no barrier, and the agent's half is
the one that holds.

That holds under these conditions:

- **The account has no access key**: a `0s` account, or a sub-account the
  setup made. A NEAR access key of the account is above the contract, and the
  owner's own keys are Ed25519.
- **The owner's signature that makes the agent's key has not leaked.** It is
  sent nowhere but sealed with X-Wing to the agent. A quantum computer that
  breaks the owner's Ed25519 key does not remake it: the attacker learns the
  key's scalar, while the signature's nonce comes from a prefix (the second
  half of SHA-512 of the key's seed, RFC 8032) that the scalar does not give.
  A signature forged with the scalar has another nonce and makes another
  agent key, whose hash is not in the contract.
- **The agent keeps its seed outside OutLayer.** The API never holds it
  unsealed, and drops the sealed signature once the agent collected it.
- **A swap or a withdrawal to another chain** sends its input to a deposit
  address the agent reads at 1Click over TLS, which is not post-quantum: an
  attacker who breaks that connection and the enclave's key can have the
  agent sign a move to an address of their own.

Until NEAR MPC offers a domain a quantum computer does not invert, the
enclave's key is computable by one. Against such an attacker the owner's
policy does not limit an agent whose own key is also theirs.

## 12. Byte formats

One implementation of each format is in the `custody-core` crate of
[shared-tee-helpers](https://github.com/out-layer/shared-tee-helpers); the
enclave, the API, the CLI and the owner's recovery tool build on it. Its
`vectors/` directory holds test vectors: `messages.json`, `proofs.json`,
`keys.json`, `agent_request.json`, `deterministic.json`, `statement.json`,
`seal.json`, `nep413_agent_key_vector.json`. The contract's standard
(`contracts/wallet/signatures/two-key-ml-dsa-65`) carries the same
`proofs.json`. An implementation that signs for a wallet contract checks
itself against these files. Their signatures are deterministic (FIPS 204 with
32 zero bytes of randomness); a hedged signature verifies as well and has
other bytes.

Libraries that reproduce the vectors byte for byte: Rust `ml-dsa` 0.1.2,
`@noble/post-quantum` 0.7.1, OpenSSL 3.5 and later, Python `dilithium-py`.
Python `cryptography` 51 makes the same key from the seed and signs hedged
only.

### The request and its hash

`hash = SHA3-256("NEAR_WALLET_CONTRACT/V1" ‖ borsh(request))`

The request is one promise to another account with one action. Its Borsh
encoding, in the wallet contract's own layout:

| Field | Encoding |
|---|---|
| `pay_for_gas` | `0x00` |
| `chain_id` | string: `mainnet` or `testnet` |
| `signer_id` | string: the wallet contract's account |
| `nonce` | `u32` |
| `created_at` | `u64`, nanoseconds since the Unix epoch |
| `timeout_secs` | `u32`, `600` |
| wallet operations | `u32` count, `0` |
| promises | `u32` count, `1` |
| `receiver_id` | string |
| `refund_to` | `0x00` (none) |
| actions | `u32` count, `1` |
| the action | function call: `0x02`, the method (string), the arguments (bytes), the deposit (`u128`), the gas (`u64`), the gas weight (`u64`, `0`). Transfer: `0x03`, the amount (`u128`) |

A Borsh string or byte array is its length as a little-endian `u32`, then the
bytes; integers are little-endian.

The API carries a request as JSON (`message`): `chain_id`, `signer_id`,
`nonce`, `created_at_ns` (a decimal string) and `promise` with `receiver_id`
and `action`. An action is `{ "action": "transfer", "amount" }` or
`{ "action": "function_call", "function_name", "args", "deposit", "gas" }`,
with `args` in base64 and the numbers as decimal strings. The contract's own
JSON form, the argument `msg` of `w_execute_signed`, is built from it by
`RequestMessage::to_json`.

### The two halves and the proof

| Value | Bytes |
|---|---|
| `hash(key)` | `SHA3-256("near:ml-dsa-65-pubkey-hash:v1" ‖ public key)`, 32 bytes |
| Agent's signature | the agent key's ML-DSA-65 signature over `"NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/AGENT" ‖ hash`, with an empty context |
| Enclave's signature | the enclave key's ML-DSA-65 signature over `"NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/TEE" ‖ hash`, with an empty context |
| A half | `{"public_key":"<base64>","signature":"<base64>"}`: the 1952-byte key and the 3309-byte signature, standard base64 with padding |
| Proof (`w_execute_signed(msg, proof)`) | the text `{"agent":<half>,"tee":<half>}`, 14113 characters |
| Public key (`w_public_key()`, `w_init(public_key)`) | `hash(agent) ‖ hash(tee)`, 128 characters of lowercase hex |

A proof has one text: compact JSON, `agent` then `tee`, `public_key` then
`signature`. Any other text is refused by the contract: whitespace, another
order of fields, another field, base64 without padding, another length. A half
is refused when its public key does not hash to that role's half of the pair.
A pair of equal hashes is refused, at initialization and at verification. Any
other form of the public key is refused: another length, an uppercase
character, a separator.

### The agent's signed HTTPS request

The agent's key signs (ML-DSA-65, empty context) the ASCII text `OUTLAYER_AGENT_REQUEST/V2` followed by
the Borsh encoding of, in this order:

1. the account (string): the value of `x-agent-account`;
2. the method (string), in capitals: `POST` or `GET`;
3. the path (string): exactly the route's path; these routes take no query;
4. the SHA-256 of the body as sent (32 bytes); of the empty string when there
   is no body;
5. the timestamp (`u64`): the value of `x-agent-timestamp`;
6. the nonce (16 bytes): the value of `x-agent-nonce`.

These bytes start with their own domain, so a signature over a request is
never valid as a half of a move.

### The agent's key

The owner's key signs, under NEP-413, the message

```text
This signature is the key of your OutLayer agent. Sign it only on app.outlayer.ai, when you set up or recover an agent.
Owner: {owner}
Wallet: {wallet_id}
```

for the recipient `outlayer-agent-key` with the 32-byte nonce
`outlayer/agent-key/v2/nonce` padded with five zero bytes. The agent key's
32-byte seed is `HMAC-SHA256(key = "outlayer/agent-key/v2", signature ‖ message)`,
and the key is the ML-DSA-65 key of that seed. `nep413_agent_key_vector.json`
holds one signature with its seed and key hash.

### The enclave's key

The enclave key's 32-byte seed is
`HMAC-SHA256(key = owner master, "wallet-contract:ml-dsa-65:{wallet_id}")`,
and the key is the ML-DSA-65 key of that seed. A wallet id holds no `:`, so
the string names one wallet and one algorithm. `keys.json` holds a master, a
wallet id and the key hash that follows.

### The `0s` address

The account of a fresh wallet contract of a pair (NEP-616) is `0s` followed by
40 characters of lowercase hex: the last 20 bytes of Keccak-256 (the original
Keccak padding, not SHA3-256) of the Borsh encoding of the contract's
`StateInit`. Integers are little-endian.

`StateInit`, 139 bytes:

1. `00`: the version, `V1`;
2. `00`, then the 32 bytes of the build's code hash: the code, by hash. The
   published build is
   `643492638ab7a0ff336f28dec2e9cfb03070104365f7f6646ffe32d3730a1076`
   (`7kAGM1qsPXaU2dL7vaUxwM3K4UhHmsq68HPtpbuUvga9` in base58);
3. `01000000`: the data has one entry;
4. `00000000`: its key is empty;
5. `5d000000`: its value is the 93 bytes of the state.

The state, `State::new(pair)`, 93 bytes:

1. `01`: signatures on;
2. `00000000`: the subwallet id (`u32`);
3. the hash of the agent's public key (32 bytes), then the hash of the enclave's (32 bytes);
4. `100e0000`: the timeout, 3600 seconds (`u32`);
5. eight zero bytes: `last_cleaned_at` (`u64`);
6. twelve zero bytes: no old nonces, no current nonces, no extension (three
   empty collections, a `u32` length each).

The address commits to the build and to the whole first state, so an account
at it runs that build with that pair and nothing else. `deterministic.json`
holds the state, the `StateInit` and the address of its cases.

## 13. Operator configuration

The keystore takes no setting for on-chain custody. The builds of the wallet
contract it signs for are the keystore DAO's list
(`get_approved_wallet_contracts`): a build is added by an
`ApproveWalletContract` vote and taken off by `RevokeWalletContract`, or at
once by the DAO's owner (`remove_approved_wallet_contract`). The DAO contract
that carries the list is upgraded before a keystore that reads it starts, and
the build is approved before the first setup.

The keystore's four routes take a coordinator or worker token, as every
keystore route that reads the chain or derives a key:

| Keystore route | Asked by | Does |
|---|---|---|
| `/wallet/contract/key` | coordinator | the hash of the enclave's key of a wallet's wallet contract, with its standard and root, and a statement over them signed by the keystore's registration key |
| `/wallet/contract/prepare` | coordinator | admits the wallet contract, holds the agent's public key to its hash in the pair, verifies the agent's request, judges the operation by the wallet contract's policy against that policy's usage (the coordinator's whole usage document, or nothing is judged), builds the request and signs the enclave's half |
| `/wallet/contract/relay` | coordinator | admits the wallet contract, verifies the proof, signs the relaying transaction with the wallet's NEAR key |
| `/wallet/contract/identity` | worker | whether a caller's wallet is the one an account is the wallet contract of |

An account is admitted as a wallet's wallet contract when, as the chain
answers at the moment of the request, it runs an approved build whose
standard the keystore knows, has no extension, accepts signatures, and holds a
pair whose second half is the hash of this wallet's enclave key. A build the
DAO approved that is not in the keystore's own table is refused before
any of its methods is called: the table says what a build's bytes mean, the DAO says that
it may be used. The account's own access keys and its balance are the
owner's and are not looked at.
