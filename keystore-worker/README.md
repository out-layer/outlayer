# Keystore Worker

The keystore is the OutLayer service that holds master secrets and derives every key
from them: the keys that encrypt and decrypt user secrets, custody-wallet signing keys,
per-project storage keys, VRF keys, and the keys a WebAssembly artefact declares. It runs
as a dstack confidential VM on Intel TDX hosts operated by OutLayer.

Callers:

- **TEE workers** — decrypt a job's secrets and receive its declared keys, encrypt and
  decrypt storage, VRF.
- **The coordinator** — relays the dashboard's secret-store calls and every custody-wallet
  operation (derive an address, check a policy, sign).
- **Anyone** — `/health`, `/pubkey` (default master), `/vrf/pubkey`.

## Where the master comes from

In production (`TEE_MODE=outlayer_tee`, `USE_TEE_REGISTRATION=true`):

1. At boot the keystore generates a registration keypair (`KEYSTORE_KEY_TYPE`, ed25519 or
   ml-dsa-65) in enclave memory. It is never written to disk.
2. It reads its TDX measurements from a fresh quote and asks the DAO contract
   (`KEYSTORE_DAO_CONTRACT`) whether they are approved. If not, it submits nothing and stops.
3. The init account (`INIT_ACCOUNT_ID`) submits `submit_keystore_registration` with the
   quote; the contract verifies it and opens a proposal.
4. The keystore polls for approval for up to 30 minutes. A DAO vote installs its key as a
   function-call key on the DAO account.
5. With that key it calls the DAO's `request_key`, which forwards a confidential key
   derivation (CKD) request to the NEAR MPC contract. The response is encrypted to a
   one-shot BLS12-381 key generated in enclave memory; the keystore decrypts it, verifies
   it against `MPC_PUBLIC_KEY`, and stretches it with HKDF to the 32-byte default master.
   Every approved keystore receives the same master, so a restarted or upgraded keystore
   reads every secret stored before.
6. Only then does it bind its HTTP port. An instance that fails any step stays up without
   a listener, so the gateway never routes traffic to it.

Per-customer vault masters are derived on first use: the keystore signs
`request_master` on the customer's own vault contract with a key derived for that vault,
and the vault forwards the CKD request to MPC. The derivation path is an HMAC of the
default master, so nobody outside an approved keystore can request the same master
first. Vault masters live in memory and are evicted when the vault leaves enclave control.

An owner's master — the master of a NEAR account registered in the DAO contract for an
[owner exit](../keystore-dao-contract/README.md#owner-exit) — is not fetched at all. It is
`HKDF-SHA256(salt = "outlayer/owner-master/v1", ikm = default master, info = owner path)`,
the owner path being `owner:{account}:{generation}`, so every approved keystore derives the
same one and a restart costs nothing.

What makes that master leave with its owner is its **escrow** in the DAO contract. On the
first use of a generation the keystore asks the DAO for the generation's escrow key
(`request_escrow_key` — MPC's CKD answer for the owner path, with the DAO as predecessor;
the keystore verifies the answer against the path it built itself), seals the master, opens
the result with the same key, stores it (`store_escrow`) and reads it back:

```
key   = HKDF-SHA256(salt = "outlayer/owner-escrow/v1", ikm = escrow key, info = owner path)
ct    = ChaCha20-Poly1305(key, nonce = 12 zero bytes, aad = owner path, master)       // 48 bytes
check = HMAC-SHA256(master, "owner-escrow-check/v1" || 0x00 || owner path || 0x00 || ct)
```

The escrow key is the 32 bytes the keystore gets from a CKD answer the same way as the
default master (decrypt, verify against `MPC_PUBLIC_KEY`, HKDF). The key seals one message,
hence the fixed nonce, and every keystore writes the same bytes. `crypto.rs` pins a vector.

Before every operation of an owner's wallet the keystore reads the owner's record from the
DAO contract (`get_exit_owner`), uncached, and serves only when the wallet's generation is
the owner's current one, no claim of its key is in flight, and the escrow on chain is the
one verified when the master was loaded. A generation the owner left answers 403 — its keys
are the owner's.

A wallet's scope — which master its keys derive from — arrives in `X-Customer-Vault`: a
vault's account id, or an owner path. A secret is never sealed under an owner's master: the
secrets of an owner's wallet are under the default master, and `/payment-key/top-up`
refuses an owner scope.

The contract side, and what the DAO owner and the DAO account's full-access key can do at
this stage, is in [keystore-dao-contract/README.md](../keystore-dao-contract/README.md).

Outside a TEE (`TEE_MODE=none`, `USE_TEE_REGISTRATION=false`) the master is
`KEYSTORE_MASTER_SECRET`, or a random one generated at start and printed once to stderr
(or to the file named by `KEYSTORE_MASTER_SECRET_OUT_PATH_NON_TEE`). In TEE mode either of
those variables aborts startup, and `TEE_MODE=outlayer_tee` without
`USE_TEE_REGISTRATION=true` aborts too.

## How a worker authenticates

A request to a worker route needs both:

1. `Authorization: Bearer <token>` whose SHA-256 is in `ALLOWED_WORKER_TOKEN_HASHES`;
2. `X-TEE-Session: <uuid>` naming a live session, when `TEE_MODE=outlayer_tee`.

A session comes from a challenge-response:

```
POST /tee-challenge                      → {"challenge": "<64 hex>"}     (valid 60 s, one use)
POST /register-tee {public_key, challenge, signature}
     → signature verified over "outlayer-tee-session-v1:" ‖ challenge
       (schemes allowed by TEE_ALLOWED_KEY_TYPES)
     → view_access_key(OPERATOR_ACCOUNT_ID, public_key) must exist on chain
     → {"session_id": "<uuid>"}
```

A session is honoured for one hour, and only together with the bearer token it was registered
with; the id alone opens nothing and is never logged. The worker renews its session at half that
age, so a worker key removed from `OPERATOR_ACCOUNT_ID` stops decrypting within the hour.

`OPERATOR_ACCOUNT_ID` is the worker registration contract (`worker.outlayer.near`), which
adds a worker's key only after verifying its TDX quote; see
[WORKER_ATTESTATION.md](../WORKER_ATTESTATION.md).

What the check does and does not cover:

- It accepts **any** access key on the operator account, of any permission. A full-access
  key on `worker.outlayer.near`, if one is present, opens a session as well as a
  TDX-registered key does.
- The key is checked once, at `/register-tee`. Sessions live in memory until the keystore
  restarts; they do not expire, and removing the key from the operator account does not
  end a session already open.
- With `TEE_MODE=none` no session is required: the bearer token alone reaches the worker
  routes.

A restarted keystore has no sessions; a worker that receives "TEE session not found"
re-registers and retries.

## API

| Route | Auth | Purpose |
|---|---|---|
| `GET /health` | none | `{"status": "ok", "tee_mode": "outlayer_tee" \| "none"}` |
| `POST /pubkey` | none; coordinator or worker token when `vault_id` is set | public key to encrypt a secret to |
| `GET /vrf/pubkey` | none | VRF public key |
| `POST /decrypt`, `/storage/encrypt`, `/storage/decrypt`, `/vrf/generate` | worker token + TEE session + the job's ticket (`X-Job-Ticket`) | job secrets and declared keys; storage; VRF — for the user, the predecessor and the project the ticket names ([Job tickets](#job-tickets)) |
| `POST /payment-key/top-up` | worker token + TEE session | `{owner, nonce, amount}`: the keystore reads the key's row from the contract at the final block (a request carries no blob), adds the amount and answers the re-sealed blob, the key's SHA-256, `project_ids`, `max_per_call` and its `statement` of them — `OUTLAYER_PAYMENT_KEY/V1`, signed by the ed25519 registration key in the keystore DAO — never the key. The coordinator records a key's name only with that statement. `amount` `0` names a new key and re-seals nothing. A row the contract does not hold yet answers 503 |
| `POST /add_generated_secret`, `/update_user_secrets` | coordinator token | secrets generated inside the keystore; secret updates |
| `POST /encryption-pubkey` | coordinator token | public key a client seals an input to (`outlayer:encryption-keys`, `open`) |
| `POST /wallet/*` (derive-address, sign, evm/*, solana/*, sign-policy, sign-secret-store, sign-secret-delete, check-policy, encrypt-policy, decrypt-policy, open-policy, policy-pubkey, derive-ephemeral-key) | coordinator token | custody wallets. `encrypt-policy` and `open-policy` answer a policy's ciphertext and plaintext with the `OUTLAYER_WALLET_POLICY/V1` statement (`dao`, `wallet`, `blob`, `policy`, `vote`) signed by the ed25519 registration key in the keystore DAO; without that key, or for a plaintext that is not JSON, they refuse. A wallet with a wallet contract has two policies: `sign-policy`, `check-policy`, `encrypt-policy`, `decrypt-policy` and `open-policy` take `policy_of` (`agent`, the default, or `wallet_contract`) and use that policy's keys ([The keys of a wallet's policies](#the-keys-of-a-wallets-policies)); `policy-pubkey` `{wallet_id, policy_of}` answers `{wallet_pubkey}`, the key the contract files that policy's entry under |
| `POST /wallet/contract/key`, `/wallet/contract/prepare`, `/wallet/contract/relay` | coordinator token | on-chain custody: the hash of the TEE's key of a wallet with its standard and root, in a statement signed by the registration key; its half of a request (the agent's public key comes with it and is held to the hash on chain) the wallet contract's own policy (`wallet_contract`) allows, its votes bound to that policy's key, judged against the coordinator's whole usage document (`daily`, `hourly`, `monthly`, `hourly_tx_count`; any other shape is refused); the relaying transaction ([docs/ON_CHAIN_CUSTODY.md](../docs/ON_CHAIN_CUSTODY.md)) |
| `POST /wallet/contract/identity` | worker token | whether a caller's wallet is the one an account is the wallet contract of, before a program runs as that account |
| `POST /sign-vault-verification` | coordinator token | verifies a vault and submits `mark_vault_verified` on the DAO |
| `POST /derive-vault-tee-key` | coordinator or worker token | public key a vault must carry for the keystore |
| `POST /tee-challenge`, `/register-tee` | coordinator or worker token | TEE session |
| `GET /admin/loaded-vaults` | coordinator or worker token | vault masters currently in memory, TEE sessions held, and `job_tickets`: what the ticket door served and refused since this instance started |

**A route with no token costs nothing to answer.** The listener is reachable from the
internet and has no rate limit of its own. The three routes above marked `none` derive or
read nothing an outsider could run up: no read of the chain, no vault load, no signature.
Anything that does one of those takes a token and is reached through the coordinator, which
limits by IP. `api_tests::public_routes` pins the list; adding a public route is a decision
made there.

With TEE registration the port opens only once the master is loaded. Errors are
`{"error": "<message>"}`.

### `POST /pubkey`

```json
{"seed": "github.com/alice/app:alice.near", "secrets_json": "{\"API_KEY\":\"...\"}", "vault_id": null}
```

Returns `{"pubkey": "<hex>"}`, the X25519 public key of
`HMAC-SHA256(master, "ecies:" || seed)`. Before deriving, the keystore parses
`secrets_json` and refuses reserved names and the `PROTECTED_` prefix, which marks secrets
generated inside the keystore. Only the names are read, so clients send each name with an
empty value: the request is what the key is asked with, and nothing in it is sealed. The
ciphertext the client then stores on the contract is
ECIES: X25519 ECDH + HKDF-SHA256 + ChaCha20-Poly1305,
`[0x01 | ephemeral_pubkey(32) | nonce(12) | ciphertext | tag(16)]`.

### `POST /encryption-pubkey`

```json
{"project_id": "alice.near/app", "caller": "signer", "account_id": "bob.near", "path": "input"}
```

or `"wasm": "<sha256>"` in place of `project_id` for a key bound to a build. Returns
`{"pubkey": "<hex>"}`: the X25519 public half of the encryption key a run holds at `path`
for that account — what `public-key` answers inside the run, and what a client seals an
input to. The project's uuid is read from the contract on every request. `caller` is
`signer` (default) or `predecessor`, as the manifest declares the key. A key that names a
vault is not answered here; unknown fields are refused. Only the public half is computed.

### `POST /decrypt`

```json
{
  "accessor": {"type": "Repo", "repo": "github.com/alice/app", "branch": null},
  "profile": "default",
  "owner": "alice.near",
  "user_account_id": "bob.near",
  "task_id": "123",
  "executed_wasm_sha256": "<64 hex>",
  "predecessor_id": "bob.near"
}
```

`accessor.type` is `Repo`, `WasmHash`, `Project` or `System`. The keystore reads the
encrypted row from the contract (`NEAR_CONTRACT_ID`), evaluates its access condition
(`AllowAll`, `Whitelist`, `AccountPattern`, `NearBalance`, `FtBalance`, `NftOwned`,
`DaoMember`, `ValidUntil`, `WasmHash`, `Predecessor`, `Logic`, `Not`) and returns
`{"plaintext_secrets": "<base64>"}`. `user_account_id`, `predecessor_id` and
`executed_wasm_sha256` are taken from the worker on the trust of its session; balances,
membership and ownership are read from the chain. A body that names `signing_keys`,
`encryption_keys` or `task_key` is a keyed request, described under "Signing keys" below.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `SERVER_HOST`, `SERVER_PORT` | no (`0.0.0.0`, `8081`) | listen address |
| `NEAR_NETWORK` | no (`testnet`) | |
| `NEAR_RPC_URL` | yes, except for a production DAO | keyed RPC; every chain read and the registration transactions. Refused for `dao.outlayer.<net>`, see below |
| `NEAR_RPC_API_KEY` | for a production DAO | the FastNEAR key for the host fixed in code; without it the host is used unkeyed, with a warning |
| `NEAR_CONTRACT_ID` | yes, to read secrets, except for a production DAO | the contract secrets are read from (`outlayer.near`) |
| `ALLOWED_WORKER_TOKEN_HASHES` | yes | comma-separated SHA-256 hex of worker tokens |
| `ALLOWED_COORDINATOR_TOKEN_HASHES` | yes | comma-separated SHA-256 hex of coordinator tokens |
| `JOB_TICKET_PUBLIC_KEYS` | with `outlayer_tee` | comma-separated Ed25519 public keys, 64 hex each: the public half of the coordinator's `JOB_TICKET_SIGNING_KEY` (two while it rotates). Without it a keystore in the TEE does not start |
| `TEE_MODE` | no (`outlayer_tee`) | `outlayer_tee` or `none`; `none` (no TEE session, development only) is set explicitly |
| `USE_TEE_REGISTRATION` | no (`false`) | `true`: master from MPC after the DAO vote |
| `OPERATOR_ACCOUNT_ID` | with `outlayer_tee`, except for a production DAO | account whose access keys admit a worker (`worker.outlayer.near`) |
| `TEE_ALLOWED_KEY_TYPES` | no (`ed25519`) | worker key schemes accepted for sessions, e.g. `ed25519,ml-dsa-65` |
| `KEYSTORE_KEY_TYPE` | no (`ed25519`) | registration key scheme: `ed25519` or `ml-dsa-65` |
| `KEYSTORE_DAO_CONTRACT` | with TEE registration | `dao.outlayer.near` |
| `INIT_ACCOUNT_ID`, `INIT_ACCOUNT_PRIVATE_KEY` | with TEE registration | pays for `submit_keystore_registration` (`init-keystore.outlayer.near`) |
| `MPC_CONTRACT_ID` | with TEE registration | `v1.signer` (mainnet), `v1.signer-prod.testnet` |
| `MPC_PUBLIC_KEY` | with TEE registration | the domain's `bls12381g2:` public key; CKD responses are verified against it |
| `DSTACK_SIMULATOR_ENDPOINT` | no | dstack socket for quotes, `/var/run/dstack.sock` in the CVM |
| `KEYSTORE_MASTER_SECRET` | non-TEE only | 64-hex master |
| `KEYSTORE_MASTER_SECRET_OUT_PATH_NON_TEE` | non-TEE only | file a generated master is written to (mode 0600) |
| `LOG_MASTER_KEY_HASH` | no | `true` logs a SHA-256 of the master and extra registration diagnostics |
| `RUST_LOG` | no | log filter |

**A production DAO fixes the chain in code.** For `KEYSTORE_DAO_CONTRACT` =
`dao.outlayer.near` / `dao.outlayer.testnet` the keystore reads the chain only through
`rpc.mainnet.fastnear.com` / `rpc.testnet.fastnear.com`, about `worker.outlayer.<net>` and
`outlayer.<net>`. The env is not part of the keystore's measurement: an RPC answering the
worker-key check, or another operator account or secrets contract, would decide who opens a TEE
session and which access conditions apply, under the same approved build. The keystore refuses
to start when `NEAR_RPC_URL` is set, or when `OPERATOR_ACCOUNT_ID` / `NEAR_CONTRACT_ID` name
anything else (both values are named in the error). Changing the RPC provider of a production
DAO is a keystore release. Any other DAO, or none, takes the three from the env.

A token is generated and hashed like this; the worker or coordinator holds the token,
the keystore only its hash:

```bash
TOKEN=$(openssl rand -hex 32)
printf '%s' "$TOKEN" | shasum -a 256 | cut -d' ' -f1
```

## Running

Locally, without a TEE:

```bash
cd keystore-worker
cp .env.example .env     # TEE_MODE=none, USE_TEE_REGISTRATION=false; set the token hashes
cargo run --release
curl http://localhost:8081/health
```

`scripts/run_keystore.sh [dev|testnet|mainnet]` runs it with `.env.dev`, `.env.testnet`
or `.env`.

In production the keystore runs as a dstack CVM built from a pinned, attested release
image (`deploy/self-hosted-tdx/40-deploy-keystore.sh`). From an operator machine,
`scripts/deploy_tdx.sh keystore <testnet|mainnet> --version <ver> --node <host>` deploys
it, reads the new measurements, approves them on the DAO as the owner, waits for the
registration proposal and votes on it (printed for manual signing on mainnet), then polls
`/health`.

## Deploying

**Keystore first, then the workers for it.** A worker has its keystore instances baked in
(`KEYSTORE_BASE_URLS`, all of one version), so it only ever talks to keystores it was deployed
for — the new worker needs those keystores to already exist. The same pinning is why the two can
change their shared request shape in a single release with no deprecation window: a worker never
meets a keystore of a different version. With several instances listed the worker holds a TEE
session on the one serving it and moves to the next only when that one becomes unreachable.

Restarting the keystore mints a fresh registration key and needs a DAO vote within 30
minutes, so schedule the release when a voter is on hand. Retire the previous version's
keys afterwards with `scripts/revoke_old_keystore_keys.sh <network>`: it asks each TDX node
for the registration keys of its running keystores (`worker-ctl.sh keystore-keys <net>`),
keeps those, and proposes revoking every other approved key and removing every older
approved image.

## Keys

### Adding a key family

Every key this keystore holds is `HMAC-SHA256(master, seed)` over a seed
STRING, and the two curves — ed25519 (`derive_keypair`) and secp256k1
(`derive_secp256k1_keypair`) — feed the seed into the HMAC without a curve tag.
`derive_seed` is the same HMAC for the ML-DSA-65 TEE key of a wallet contract,
and takes no string outside the root `wallet-contract:`.
So two seeds that are the same string are the same key, whatever curve or
endpoint asked for it. The seed namespace is flat, and what keeps families of
keys apart is only the shape of their strings. Three consequences for anyone
adding a family:

1. **Know which endpoints hand out private material.** Two do:
   `/wallet/derive-ephemeral-key` (payment checks) and `/decrypt` when it names
   `signing_keys`, `encryption_keys` or `task_key` (key material, to a TEE
   worker). The exporter builds `wallet:{id}:{chain}:{sub_path}` from two
   request strings and returns the private key. Any signing key whose seed that
   endpoint could spell is a signing key it can export. The families it cannot
   reach are: two-segment seeds under `wallet:` (it always appends a non-empty
   third segment), and anything under a different root. `/decrypt` builds its
   strings itself, from validated fields, only under `signing-key:v1:`,
   `encryption-key:v1:` and `task-key:v1:` — see "Signing keys" below,
   `src/encryption_keys.rs` and `src/task_keys.rs`.

2. **Give a new signing family its own root, not a level under `wallet:`.**
   EVM sub-keys are `subkey:{id}:evm:{sub_path}` for this reason alone — under
   `wallet:{id}:evm:{sub_path}` they would be reachable through the exporter
   with `chain=evm`. A root is separation by construction; a validation rule on
   the exporter is separation by a check somebody has to remember. Prefer the
   root. (Separating at the HMAC level with a domain tag, as `secret-path:` and
   `ecies:` do, is stronger still, but rotates every existing key of the family
   it is applied to — fine for a new family, never for an old one.)

3. **Keep `:` out of caller-supplied path segments.** `:` is the segment
   separator of every seed; a path that may contain it can spell a deeper level
   (`validate_sub_path` refuses it). Validate the shape, do not normalise it: two
   spellings that derive one key, or one that derives a different key than the
   caller wrote, are both silent.

`no_exportable_seed_can_name_a_signing_key` in `api_tests.rs` encodes the invariant:
add the new family's seed to that test before adding the family.

### The TEE's key of a wallet contract

A wallet with an owner may have a wallet contract (Agent On-chain custody): an
account that runs the two-key ML-DSA-65 standard and executes a request only
under two signatures, the agent's and the TEE's. The contract's state holds the
hash of each key, not the key.

The TEE's key is an ML-DSA-65 key whose 32-byte seed is
`HMAC-SHA256(owner master, "wallet-contract:ml-dsa-65:{wallet_id}")`:
`wallet-contract:` is a root of its own that no caller-written seed may start
at (`DECLARED_KEY_ROOTS`). The seed is derived in `src/custody.rs` (`tee_key`,
through `Keystore::derive_seed`), is neither cached nor logged, and the key
signs one thing: its half of a request that `/wallet/contract/prepare` built
for an operation the wallet contract's policy allowed, with fresh random bytes. An owner
who leaves derives the same key from their master
(`custody_core::keys::tee_key`).

`/wallet/contract/key` states the hash of the TEE's key with the standard and
the root it is for, signed by the registration key (`custody_core::statement`).
`/wallet/contract/prepare` takes the agent's public key from the coordinator
and refuses it unless its hash is the one in the contract's state; `relay`
verifies both halves against the hashes it read from the chain and signs only
the working account's transaction.

The builds of that contract the keystore signs for are the keystore DAO's list
(`get_approved_wallet_contracts`, set by `ApproveWalletContract`), read on
every request, and of them the ones whose standard this build knows
(`custody_core::standard`); an account that runs any other code is refused.

### The keys of a wallet's policies

A wallet with a wallet contract has two policies, each an entry of its own in the
OutLayer contract under the key it is filed under: the agent's own (`agent`), over
the working account the keystore signs for alone, and the wallet contract's
(`wallet_contract`), over what `/wallet/contract/prepare` co-signs. Each has a
key that signs its store message (whose public half, `ed25519:<hex>`, is the
entry's `wallet_pubkey` and what an approver's vote is bound to) and a key it is
encrypted to, both in the wallet's scope (`api::policy_seeds`):

| | signs the store message | encrypts the policy |
|---|---|---|
| `agent` | `wallet:{id}:near`, the wallet's NEAR key | `wallet-policy:{id}` |
| `wallet_contract` | `contract-policy:{id}` | `contract-policy-data:{id}` |

`contract-policy:` and `contract-policy-data:` are roots of their own: not under
`wallet:`, whose deeper strings the exporter spells, nor under `wallet-contract:`,
whose bytes `derive_seed` hands out. A policy has two seeds because the legacy
decrypt takes a seed's Ed25519 public key as its AEAD key, and the signing key's
public half is on chain. `/wallet/sign` judges under `agent`, `/wallet/contract/prepare`
under `wallet_contract`; a contract with no policy of its own is judged by the
stand-in for a wallet with none, never by the agent's.

### Signing keys

A WebAssembly artefact may declare signing keys in its manifest
(`signing_keys`); the guest signs with them through the `outlayer:signing-keys`
host interface, never seeing the seed.

```text
bind "project": HMAC-SHA256(master, "signing-key:v1:{type}:project:{project_uuid}:{caller}:{account_id}:{path}")
bind "wasm":    HMAC-SHA256(master, "signing-key:v1:{type}:wasm:{wasm_sha256}:{caller}:{account_id}:{path}")
```

No other binding exists; any other `bind` value is refused.

- `type` is `ed25519` or `secp256k1` — the keystore returns the 32-byte HMAC
  output for either, and the worker reads it as an ed25519 seed or a
  secp256k1 secret scalar; `path` is `[a-z0-9][a-z0-9_-]{0,31}`; `project_uuid` is
  the contract's `p{16 hex}` for the project, read through `get_project` on
  every run and never cached (a project deleted and created again under the
  same name is another uuid, and so other keys); `caller` is `signer` or
  `predecessor`; `account_id` is the job's `user_account_id` for a `signer`
  key and its `predecessor_id` for a `predecessor` key; `wasm_sha256` 64
  lowercase hex. No field can hold a `:`, so the string parses back uniquely.
  The keystore builds it (`src/signing_keys.rs`); a request never supplies one,
  and the project's `owner/name` id is not part of it. At most 3 signing keys
  per request.
- **Issued strictly by how the code is run.** A request that names a
  `project_id` is a project run and holds `project` keys only; one that names
  none is a direct run of a wasm URL and holds `wasm` keys only. There is no
  field saying how the run was started. A run built from GitHub is refused
  through a project by the contract's version (below), and directly by the
  worker, which holds the resolved code source; the keystore sees only the
  hash. A `predecessor` key on a request with no `predecessor_id`, or a
  caller that is the worker's placeholder for a missing account
  (`anonymous`), is refused. One key that does not match refuses the whole
  request.
- **Trusted, not verified:** `user_account_id`, `predecessor_id`,
  `executed_wasm_sha256` and `project_id` come from the worker on the trust of
  its TEE session, exactly as for secrets. Verified on chain: the project's
  version and owner, the vault's ownership.
- **One request per run.** A `/decrypt` body with a `signing_keys` or
  `encryption_keys` member (other than `null` or `[]`), or a `task_key` member
  (other than `null` or `false`), is a `KeyedDecryptRequest`: the job's secret
  row if it has one (`accessor` + `profile` + `owner`, all or none), plus
  `signing_keys: [{path, type, bind?, caller?, vault?}]`, `encryption_keys`,
  `task_key`, `project_id`, `executed_wasm_sha256`, `user_account_id`,
  `predecessor_id`. Every other body is a plain `DecryptRequest`; an object
  naming one of those members twice is neither and is refused (422) before
  either parser reads it. The answer is an object with independent parts:
  `{"secrets": {"status": "decrypted", "plaintext_secrets": …} | {"status": "not_found", "error": …}, "signing_keys": {path: seed_hex}, "encryption_keys": {path: key_hex}, "task_key": …}`
  (each part only when the request asked for it; `task_key` is also left out
  beside a row that admitted the caller by a rule naming no account, unless the
  caller is the row's owner).
- **Independent checks.** The keys are judged first and in full; any refusal
  fails the whole request with `{"error": …, "code": "signing_keys_refused"}`
  before the row is read. The row is then judged by its own access condition,
  exactly as without keys: a row that does not exist (`ApiError::SecretsNotFound`,
  a 400 on a plain request) is reported as `secrets.status = "not_found"`
  beside the keys; any other refusal of the row fails the request with the
  status and message a plain request gets.
- A project run must run a `WasmUrl` version of its project:
  `get_version(project_id, executed_wasm_sha256)` on the contract must answer
  with a `WasmUrl` source of that hash, and `get_project(project_id)` must
  exist, be owned by the id's owner and carry a well-formed `uuid`; both are
  read together, at one final block, on every project run — two answers from
  different blocks are reconciled at the older one. A GitHub-sourced version is keyed by
  `repo@commit` and is refused. A direct run's `wasm` keys come from the hash
  the worker reports. Text from the RPC or the contract reaches a refusal or a
  log line cut to 200 characters.
- `vault` (on `project` keys only) selects that vault's master. The vault must
  be a direct sub-account of the project's owner — decided on the names, before
  the vault is read, so a vault that is not the owner's costs no RPC — AND name
  that owner as its `parent`; it is then loaded through the usual gate. What
  the chain or the gate says about the vault refuses with the code: another
  parent, not verified on keystore-dao or banned, unlocked — 403; underfunded —
  402. A chain that could not be asked or a master that could not be loaded is
  a 500 without the code, the keystore's own outage; a master that leaves
  memory between the checks and the derivation is a 503 without the code — a
  retry loads it again. Either way the default master is never used
  in its place. A `wasm` key cannot name a vault.
- `signing_key_seed_audit` in `api_tests.rs` pins the root against every other
  family, for both string shapes. A caller-written seed — a raw seed sent to
  `/pubkey` or `/add_generated_secret`, or a `Repo` secret
  accessor's `{repo}:{owner}[:{branch}]`, whose repository and branch are free
  strings on chain — that starts with `signing-key:`, `encryption-key:` or
  `task-key:` is refused with a 400; a repository URL never starts there. Were
  one derived, it would reach the master only as `ecies:` + seed, or bare for
  its public key alone.

## Troubleshooting

### Startup stops at "this build is not approved by the DAO yet"

The DAO has not approved this build: its guest OS (`mrtd`, `rtmr0`–`rtmr2`) or its
`compose_hash`, both printed in the log; no transaction was sent. DAO members approve them
(`ApproveOsImage`, `ApproveCompose`), then restart the keystore — the same CVM: a new deploy
is a new instance. `scripts/deploy_tdx.sh keystore` proposes both and continues with
`--resume`.

### Startup stops at "dstack gave no event log with the quote"

A keystore registers only with the boot event log of its quote. dstack returns it with every
quote; without it the guest is not a dstack CVM the DAO can register.

### Startup stops waiting for the DAO vote

The registration proposal was not approved within 24 hours. The instance stays up without
a listener. Restart it after a voter is available: the restart generates a new key and a new
proposal.

### "TEE session not found or expired"

The keystore has no session for this worker: it restarted, the session is older than an hour
("TEE session expired"), the request carries another bearer token than the handshake did, or
the worker never completed the handshake. The worker re-registers on this error for `/decrypt` and
`/payment-key/top-up`; if that fails, check that the worker's key is still an access key on
`OPERATOR_ACCOUNT_ID`.

### "job_ticket_…"

A request at the ticket door was refused (403). `job_ticket_expired`: the job outran its
execution limit plus the claim margin. Every other code — `job_ticket_missing`,
`job_ticket_malformed`, `job_ticket_signature`, `job_ticket_not_yet_valid`, `job_ticket_scope` —
is something an honest worker of this release never causes: a worker sends the ticket its job
was claimed with and names what the job carries. Check that `JOB_TICKET_PUBLIC_KEYS` holds the
public key the coordinator logs at start; if it does, treat the worker as compromised
(stop its CVM, remove its key from the operator account).

### "Invalid worker token"

The worker's `KEYSTORE_AUTH_TOKEN` hashes to nothing in `ALLOWED_WORKER_TOKEN_HASHES`.

## Job tickets

A worker's token and TEE session say which instance is calling, not for whom. The coordinator
dispatches the jobs, so it signs each execute job's facts when a worker claims it, and the
worker sends that ticket in `X-Job-Ticket` with every request it makes for the job. The
keystore takes the user, the predecessor and the project from the ticket: a worker opens what
the jobs dispatched to it are owed, and nothing of an account whose job runs elsewhere.

| Route | What must equal the ticket |
|---|---|
| `/decrypt` | `user_account_id`; `predecessor_id` when sent; a keyed request's `project_id`, exactly (absent where the ticket has none). With a project, the row's accessor is that project. Without one, the row's accessor is the ticket's code — a `Repo` row its `code_repo`, a `WasmHash` row its `code_wasm_hash` — the executed hash is that `code_wasm_hash`, and a keyed request is served only where the ticket names one: a repository's ticket derives no key. The row's owner and profile are the caller's and the manifest's to name: each row is judged by its own access condition, for the ticket's user |
| `/storage/*` | `project_uuid` (storage is a project's: a run without one has none); `account_id` is the ticket's user, its predecessor, `@worker`, or `anonymous` for a run with no user |
| `/vrf/generate` | `alpha` starts with `vrf:{request_id}:{vrf_sender}:` |

A ticket is `base64url(payload) "." base64url(signature)`: the payload is JSON (`v`, `job_id`,
`kind`, `request_id`, `project_id`, `project_uuid`, `code_repo`, `code_wasm_hash`,
`user_account_id`, `predecessor_id`,
`vrf_sender`, `not_before`, `expires_at`), the signature Ed25519 over
`OUTLAYER_JOB_TICKET/V1`, a newline and the payload bytes, under one of
`JOB_TICKET_PUBLIC_KEYS`. It is not single-use and names no worker: it fixes what an answer may
contain, and is worth nothing without a worker's token and session.

Refusals are counted and read with `GET /admin/loaded-vaults` (`job_tickets`); the coordinator
relays them in `/health/detailed` and records new ones as the ops event
`keystore_ticket_refused`.

## Development

```bash
cargo test
RUST_LOG=debug cargo run
```

## License

Apache-2.0.
