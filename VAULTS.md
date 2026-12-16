# Sovereign Vaults — Architecture & Recovery Procedure

OutLayer's per-customer master keys with on-chain recoverability.
This document describes the **architecture**, the **trust model**,
and the two **recovery procedures**. The customer-facing how-to is
https://app.outlayer.ai/docs/vaults and `outlayer vault --help`; the
step-by-step exit runbook is [`docs/LEAVING_OUTLAYER.md`](docs/LEAVING_OUTLAYER.md).
A vault is not the only way to leave with a wallet's keys: any NEAR account can own its
wallets' exit through the keystore DAO with one transaction
([`docs/OWNER_EXIT.md`](docs/OWNER_EXIT.md)); what a vault adds is the secrets and an exit
no upgrade can change ([`docs/EXITS.md`](docs/EXITS.md)).

## Why vaults exist

By default, every wallet key and encrypted secret on OutLayer is
derived from a shared **OutLayer default master**, held inside the
keystore-worker's TEE. Zero customer setup, shared infrastructure. The
only path back to those keys is an enclave that OutLayer's keystore
DAO approves.

A **vault** replaces that shared master with a per-customer master
derived through NEAR's MPC network from the customer's own account,
with two on-chain exits back to the customer:

1. **Cessation recovery** — the keystore DAO declares
   `is_ceased() == true`; anyone can start the recovery; fixed 7-day
   delay; the parent account finalizes.
2. **Unilateral recovery** — the customer's parent NEAR account
   exits at any time without DAO involvement, after an exit window
   chosen at deploy (1–30 days in the production build).

Finalizing either recovery atomically deletes every OutLayer key on
the vault and installs a key the parent supplies as the vault's only
full-access key.

## Components

| Layer | Responsibility | Path |
|---|---|---|
| **Vault contract** | Per-customer NEAR sub-account holding the TEE function-call key, the `request_master` MPC proxy and the recovery state machine | `vault-contract/` |
| **Keystore-DAO** | Whitelists vault WASM hashes, tracks `verified_vaults`, `banned_vaults`, `ceased_operations` | `keystore-dao-contract/src/lib.rs` |
| **Keystore-worker** | Per-vault master cache with lazy MPC CKD load and a per-request serving gate; `/derive-vault-tee-key`, `/sign-vault-verification`, `/admin/loaded-vaults` | `keystore-worker/src/mpc_ckd.rs`, `vault_verifier.rs`, `api_support.rs` (router in `api.rs`) |
| **Vault-checker WASI** | Open-source, independent implementation of the vault checks | `wasi-examples/vault-checker/` |
| **Coordinator** | `/customer/derive-tee-key`, `/customer/sign-verification`, `/customer/register`, `/register {vault_id}`, and the `/call` vault-serving pre-check | `outlayer-coordinator` (private repo): `src/wallet/handlers.rs`, `src/handlers/call.rs` |
| **CLI** | `outlayer vault {init,resume,status,verify,initiate-recovery,initiate-unilateral-recovery,finalize-recovery,set-exit-window,unlocked-add-key}` | [outlayer-cli](https://github.com/out-layer/cli) `src/commands/vault.rs` |
| **Dashboard** | `/vault` management page; vault scope on the secrets and wallet pages | [dashboard](https://github.com/out-layer/dashboard) `app/vault/page.tsx`, `lib/vault.ts` |
| **Recovery tool** | Customer-side MPC CKD, wallet-key re-derivation, local secret decryption | `scripts/customer-recovery/` |

## Atomic deploy flow

The parent account signs a single transaction with five actions that
either all succeed or all roll back:

```
receiver = vault.<customer.near>
actions  = [
    CreateAccount,
    Transfer(1 NEAR),                       // storage (~0.004 NEAR) + standing gas reserve for MPC calls
    UseGlobalContract(approved_code_hash),  // NEP-591: the WASM lives in the global registry
    FunctionCall("new", {parent, keystore_dao, mpc_contract,
                         initial_tee_pubkey, initial_exit_window}),
    AddKey(tee_pubkey,
           FunctionCall { receiver: vault.<customer.near>,
                          methods: ["request_master"],
                          allowance: unlimited }),
]
```

`new()` requires the vault to be a direct sub-account of `parent`, so
a vault cannot name an unrelated account as its parent. The code hash
is the newest non-deprecated entry of
`keystore_dao.list_approved_vault_versions()`.

A half-deployed vault (account exists, contract not initialised, or
TEE key absent) cannot exist: every failure mode collapses into
"sub-account never existed; retry safely".

The CLI calls two coordinator endpoints around the deploy:

1. `POST /customer/derive-tee-key {vault_id}` — BEFORE the deploy, so
   the `AddKey` action installs the right TEE pubkey (deterministic,
   computed inside the TEE; see Layer 1 below).
2. `POST /customer/sign-verification {vault_id}` — AFTER the deploy.
   The keystore re-runs its vault checks (`vault_verifier.rs`: not
   banned, code hash approved, exactly one access key and it is the
   `request_master` function-call key, `unlocked == false`, no
   recovery in flight, expected `keystore_dao`, both that access
   key and `initial_tee_key` are the key the keystore derives for the
   vault, `parent` is the account the vault is a sub-account of, and the
   exit window is within the contract's bounds with no lowering pending;
   the vault account is read at one final block) and submits
   `mark_vault_verified` on the DAO contract.

`outlayer vault resume <vault>` re-runs step 2 idempotently. Custody
wallets are minted separately, any number per vault, with
`POST /register {"vault_id": "<vault>"}` (returns `wallet_id`,
`api_key`, `near_account_id`) or `POST /customer/register
{"vault_account_id": "<vault>", "webhook_url": "..."}`; both require
`is_vault_verified == true`.

## Two-layer key derivation

```
Layer 1 (TEE function-call key, derived from the OutLayer default master):
    tee_keypair = ed25519(HMAC-SHA256(default_master, "outlayer.near:{vault_id}"))
    installed on the vault as a function-call key on (vault, ["request_master"])

Layer 2 (per-vault master, MPC CKD called FROM the vault):
    derivation_path = hex(HMAC-SHA256(default_master, "secret-path:vault-master:{vault_id}"))
    tx: signer = vault_id (Layer 1 key) → vault.request_master({request})
        → mpc_contract.request_app_private_key({derivation_path,
                                                app_public_key = ephemeral BLS12-381 G1,
                                                domain_id = 2}), 1 yoctoNEAR from the vault
    app_id = SHA3-256("near-mpc v0.1.0 app_id derivation:" + vault_id + "," + derivation_path)
    master = HKDF-SHA256(decrypted 48-byte G1 secret) → 32 bytes
```

`request_master` accepts only `predecessor == current_account_id`
(a transaction signed by a key on the vault itself), and refuses once
the vault is unlocked. The proxy exists because MPC requires 1
yoctoNEAR and a function-call key cannot attach a deposit.

Determinism: same vault id + same default master → same
derivation path → same MPC-derived master, whichever approved keystore
runs the derivation. MPC binds the result to the predecessor (the
vault account), so the same path from another account yields an
unrelated secret.

The derivation path is unguessable before the keystore's first CKD
call and is public in that call's arguments afterwards. Knowing it
gives nothing without the ability to sign a transaction as the vault.

Wallet keys and secret-encryption keys under a vault use the same
recipes as the default master, with the per-vault master as the HMAC
key: `wallet:{wallet_id}:near` (ed25519), `wallet:{wallet_id}:evm`
(secp256k1, one key for every EVM chain), `wallet:{wallet_id}:solana`
(ed25519); secrets use ECIES with the recipient key derived from
`"ecies:" + seed`.

## Serving gate

On every operation that names a vault, the keystore reads the chain
before it serves (`mpc_ckd.rs::ensure_customer_loaded` →
`assert_serving_allowed`):

- `keystore_dao.is_vault_verified(vault)` — false for unverified and
  banned vaults;
- `vault.get_state().unlocked == false`.

Either failing evicts the cached master and refuses. The CKD call is
made only after both pass, so the master is first derived after
`mark_vault_verified`. The coordinator runs the same two checks on
`/call` for Project-bound secrets that carry a vault binding and
answers `423 Locked` for an unlocked vault, `403` for an unverified
one.

The same two checks stand before every spend by a payment key of a
vault's wallet — a call, a subscription purchase, the run of an
approved task — and a vault the gate refuses spends nothing. A served
vault is remembered for 30 s, only after `get_state` answered
`unlocked: false`. A call and a purchase answer `403` with
`reason: "wallet_exited"`, and `503` when a read fails. The run of an
approved task answers nothing: the task fails `preparer_key_unavailable`,
or `queue_unavailable` when a read fails. Closing the key
(`close_payment_key`, `outlayer keys close <nonce>`), claiming its
refund a day later (`claim_payment_key_refund`, `outlayer keys claim
<nonce>`) and `withdraw_balance` stay open to the wallet's NEAR
account, whose key the vault's master gives. After the vault's exit the
parent holds the master. A vault the DAO does not verify is not
unlocked and not served: its keys spend again if the DAO verifies it
again, and until then the master — and with it the wallet's NEAR key —
comes only from the vault's recovery
([`docs/LEAVING_OUTLAYER.md`](docs/LEAVING_OUTLAYER.md), Phases A and B).

## Trust model

### What the vault guarantees

- After the atomic deploy the vault holds **only** the TEE
  function-call key, restricted to `vault.request_master`. That key
  cannot add keys, deploy code, transfer funds, or call any other
  method. The parent holds **no key on the vault account**.
- The approved contract has no method that deploys code, and adds
  keys only in the recovery swap and `unlocked_add_key` (parent, after
  unlock): while the vault is locked its one TEE key is the one the
  deploy installed. Audit checklist: `vault-contract/src/lib.rs`
  module doc.
- Every derivation of the per-vault master is a transaction on the
  customer's own vault account, visible in its history.
- The only paths from "deployed, verified" to "parent-controlled" are
  the two recoveries below. Both impose a delay (exit window ≥ 1 day;
  cessation 7 days) and are visible on chain in `get_state().recovery`,
  which `outlayer vault status` prints.

### What it does not guarantee at this stage

The Layer 1 key and the derivation path are derived from the OutLayer
default master. A keystore build the DAO approves can therefore derive
any locked vault's TEE key and obtain its per-vault master through
`request_master`. Today approving keystore measurements is owner-only,
the DAO has one member and its account also has a full-access key
(see [NON_CUSTODIAL.md — Governance at this stage](docs/NON_CUSTODIAL.md#governance-at-this-stage)).
So while a vault is locked, the customer still trusts OutLayer's
governance not to approve a build that misuses a master. What the
vault adds is that every such derivation is a public transaction on
the customer's account, and that the customer can leave without
OutLayer's cooperation.

Recovery does not rotate keys: the master the customer recovers is
the master the keystore used, and every wallet keeps its address. A
customer who leaves because they distrust a past keystore build should
move funds to fresh keys after recovering.

### Customer vs end-user

The end-user (the customer's customer) interacts with the customer's
app. OutLayer is the customer's TEE infrastructure provider, not a
counterparty to end-users. **Unilateral recovery is a customer escape
hatch, not an end-user protection.** A customer can regain full
control of the vault:

1. Call `unilateral_initiate_recovery`, wait
   `unilateral_exit_window_secs` (set at deploy, on chain).
2. Call `finalize_recovery(new_pubkey)` — the vault now has the
   customer's full-access key and no OutLayer key.
3. Sign `mpc_contract.request_app_private_key` from the vault with the
   public derivation path and receive the per-vault master — and with
   it every wallet key and every secret encrypted under that vault.

That is the sovereignty feature working as designed. For end-users:
**the vault's parent can take every key of the vault's wallets
whenever it chooses, and OutLayer does not protect you from that.**
Deposit into a vault's wallet only as far as you trust its parent, as
you would trust a custodian.

- The exit window and `get_recovery_state()` do not change this. A
  parent that has exited once can delete the vault account and create
  it again under the same id, with the same approved code and the same
  TEE key: the DAO still answers `is_vault_verified == true`, `outlayer
  vault status` shows it locked with no recovery, and the keystore
  serves it with the master the parent already holds.
- A `parent` controlled by a multisig or a contract shifts the trust
  from "the customer" to "the customer's signers".
- An OutLayer wallet contract installed on the parent account does not act
  as the parent: it never calls `unilateral_initiate_recovery`,
  `finalize_recovery`, `unlocked_add_key` or `set_exit_window`, on any
  account, whatever its policy says. Those calls are the parent's own,
  signed with its own key.

### A vault wallet is bound only to the parent

A wallet's NEAR key is the executor of the account it is bound to
through Agent Connect (`PUT /wallet/v1/binding`), and every key of a
vault wallet leaves with the vault's master to `parent`. A vault wallet
is therefore bound to `parent` itself, in the `personal_account` mode,
and to no other account: the coordinator refuses any other
`asset_account_id` (400, naming the parent), and refuses
`kind=hos_lease` outright — a leased account is never the parent's own.
The keystore holds the same line on its own: it signs no
`w_execute_extension` of a vault wallet whose receiver is not the
`parent` named by the vault's `get_state` — the answer its serving gate
reads on every request — under any policy and whatever binding is
recorded.

A vault wallet also signs no raw NEAR payload (`raw_sign` on `near`),
whatever its policy lists: 32 bytes signed with its NEAR key are any
NEAR transaction, and the keystore cannot read them. And an account
that names a vault wallet's address in its own extensions, outside
OutLayer, hands itself to whoever holds the vault's master after the
exit — name it only from `parent`'s own account.

### Who can derive a vault's master

Only the keystore, while the vault is locked, and the parent, after
it has finalized a recovery. The parent keeps the master after that:
a vault deleted and created again under the same id is served again,
with the same master ([For end-users](#what-it-does-not-guarantee-at-this-stage)).

* `request_master` is the vault's only path to MPC, and it is a
  self-call: a transaction from any other account is refused
  (`vault-contract/src/lib.rs`, `request_master`).
* The only key that signs as the vault is the TEE function-call key,
  derived inside the TEE from the vault id. Before a vault is marked
  verified, and so before its first request, the keystore checks at
  one final block: the code hash is approved on the DAO, the vault
  has no full-access key and exactly one key, that key is a
  function-call key on the vault's own `request_master`, and it is the
  keystore's derived key (`keystore-worker/src/vault_verifier.rs`,
  `verify_vault_for_signing`).
* While locked, the vault has no deploy, migrate or add-key method.
  The parent receives a full-access key only through
  `finalize_recovery`, the intended exit; after it, deriving the
  master is the parent's right.
* The keystore checks `is_vault_verified` and `unlocked == false` on
  every request and drops the cached master when either fails
  (`keystore-worker/src/mpc_ckd.rs`, `assert_serving_allowed`). A
  vault the DAO bans fails `is_vault_verified`; `unban_vault` is
  DAO-member-only.

A second derivation for the same vault and path is therefore not a
sign of attack: a keystore restart re-derives, several keystore
instances each load the vault, and a request is retried after
`InvalidNonce`.

## Recovery procedures

### Cessation recovery

Used when OutLayer stops operating. Starting it is permissionless and
gated on DAO state; finalizing it is parent-only.

```
DAO member → keystore_dao.declare_cessation()
              [ceased_operations = true; any single DAO member, reversible]

Anyone     → vault.initiate_recovery()
              ↓ cross-contract is_ceased() check
              ↓ if true: recovery = {trigger: Cessation,
                                     finalize_after: now + 7d,
                                     finalize_before: finalize_after + 7d}

(7-day delay)

Parent     → vault.finalize_recovery(new_parent_pubkey)
              ↓ is_ceased() re-checked; if the DAO revoked cessation,
              ↓ the recovery is cleared and the vault stays locked
              ↓ else: atomic batch on the vault account —
              ↓   DeleteKey(initial_tee_key), AddFullAccessKey(new_parent_pubkey)
              ↓ callback_after_swap: unlocked = true, recovery = None
```

After a revocation the recovery can be started again once cessation is
declared again.

### Unilateral recovery

Customer-driven exit. No DAO involvement.

```
Parent     → vault.set_exit_window(secs)             [optional; 1d–30d; future recoveries only]
Parent     → vault.unilateral_initiate_recovery()
              [recovery = {trigger: Unilateral,
                           finalize_after: now + unilateral_exit_window_secs,
                           finalize_before: finalize_after + 7d}]

(exit window)

Parent     → vault.finalize_recovery(new_parent_pubkey)
              [same atomic key swap as above, no DAO check]
```

Common rules (both triggers):

- One recovery at a time.
- The window is frozen at initiate time; `set_exit_window` during a
  recovery only affects later ones.
- Finalizing before `finalize_after` panics with no state change.
- A finalize after `finalize_before` clears the recovery (the vault
  stays locked) and must be started again.
- If the swap batch fails (e.g. `new_parent_pubkey` already on the
  account), state is unchanged and the parent can retry with another
  key inside the window.
- If the parent account is lost, the vault stays locked forever, even
  after cessation. Finalize is parent-only so that no one watching the
  chain can substitute their own key.

`unlocked_add_key` adds further keys after unlock (parent only).

## Vault versions

A vault runs the code hash it was deployed with, for good, and this
document describes the newest approved one. Some approved hashes — `v1.1`
on mainnet — also carry `propose_tee_key`: anyone may add a keystore key
the DAO approves at that moment as a further function-call key on
`request_master` (at most 32; the parent removes all but the last with
`clear_unused_tee_keys`). Such a vault logs `vault_tee_key_added`, and its
recovery swap deletes those keys together with `initial_tee_key`. The
keystore signs with none of them.

## Governance

The DAO's vault-version registry is quorum-gated:
`approve_vault_version(hash, label, audit_url)` and
`revoke_vault_version(hash)` execute when `approval_threshold` (>50%
of DAO members) distinct members have voted. Votes are keyed on the
hash; the first proposer's `(label, audit_url)` is locked and later
voters must pass the same values. Votes from accounts no longer in the
DAO are dropped before counting. `deprecate_vault_version` is
single-member: deprecation keeps the hash approved (existing vaults
keep working) and only steers new deployments away from it.
`declare_cessation`, `revoke_cessation` and `unban_vault` are
single-member.

With the DAO at one member, every one of these is a single-signer
action today, and the DAO account's full-access key can change the
contract itself.

## Operational considerations

- **Balance:** `outlayer vault init` transfers 1 NEAR to the vault.
  Storage is ~0.004 NEAR (state only; the WASM is a global contract).
  The rest is a standing reserve: each `request_master` call must
  prepay its attached gas from the vault's balance (most of it is
  refunded), and the keystore re-derives the master after every
  keystore restart, because the cache lives in enclave memory. A vault
  that cannot cover the prepayment cannot derive its master; top it up.
- **Webhooks:** `POST /customer/register` takes `webhook_url`. The
  coordinator sends `vault_registered` and `vault_verified`, each
  signed with OutLayer's Ed25519 key; the receiver verifies it with
  the public keys of `GET /wallet/v1/webhook-keys`
  ([docs/DETERMINISTIC_WALLETS.md](docs/DETERMINISTIC_WALLETS.md#verifying-a-webhook)).
  On-chain transitions of the vault (recovery, exit window, ban) are
  not sent as webhooks: they are read from the chain
  (`outlayer vault status`, the vault's `get_state` and
  `get_recovery_state`).

## Cross-references

- https://app.outlayer.ai/docs/vaults — customer-facing how-to
- [`docs/LEAVING_OUTLAYER.md`](docs/LEAVING_OUTLAYER.md) — sovereign exit runbook
- [`docs/NON_CUSTODIAL.md`](docs/NON_CUSTODIAL.md) — custody and governance model
- [`vault-contract/README.md`](vault-contract/README.md) — contract API, events, build
- [`scripts/customer-recovery/README.md`](scripts/customer-recovery/README.md) — recovery tool
- `tests/vault_e2e.sh`, `tests/vault_recovery_e2e.sh` — CLI deploy and contract recovery state machine on testnet
- `tests/unified_vault_e2e.sh` (V1–V6) — isolation, multi-wallet, sovereign exit with offline re-derivation, secret decryption after recovery
