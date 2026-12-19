# OutLayer API

The OutLayer HTTP API is served by the **coordinator** — the task queue and
gateway that fronts the TEE workers, contracts, and keystore. It exposes the
Agent Custody wallet and the verifiable compute layer — connectors and arbitrary
WASI modules — over plain HTTPS.

## Base URLs (Networks)

| Network | Base URL | Contract |
|---------|----------|----------|
| Mainnet | `https://api.outlayer.ai` | `outlayer.near` |
| Testnet | `https://testnet-api.outlayer.ai` | `outlayer.testnet` |

The paths below are identical on both networks — only the host differs. Pick the
base URL that matches the network your project / wallet is deployed on. The
dashboard host `app.outlayer.ai` serves no API.

> **NEAR Intents is mainnet-only.** Testnet does not run the Intents solver
> network, so the intents-dependent Agent Custody endpoints are **not available
> on testnet**: every `/wallet/v1/intents/*` route, cross-chain gasless
> withdrawals, and all `/wallet/v1/confidential/*` routes. Test those against
> the **mainnet** API only. The rest of the wallet API (address, balance,
> transfer, `call`, `sign-message`, policy, approval) works on both networks.

- **Interactive reference (Scalar UI)**: `https://api.outlayer.ai/docs`
- **OpenAPI 3.1 spec**: `https://api.outlayer.ai/openapi.json` — source of truth at [out-layer/api-spec](https://github.com/out-layer/api-spec); request and response schemas live there
- **TypeScript SDK**: [`@outlayer/sdk`](https://www.npmjs.com/package/@outlayer/sdk) ([source](https://github.com/out-layer/sdk-js))

## Authentication

| Header | Used by | Meaning |
|--------|---------|---------|
| `X-Payment-Key: owner:nonce:secret` | `/call`, `/calls/{id}`, `/payment-keys/balance`, `/subscription/*` | A payment key: a funded key, a subscription, or the wallet's trial key |
| `Authorization: Bearer wk_...` or `Bearer near:...` | All wallet endpoints, `POST /trial-key`, `GET /calls/{id}` | Wallet API key, or a deterministic wallet's NEAR signature. It runs the wallet and does not pay: on `/call` alone it is refused as `401 wk_is_not_a_payer` |
| `x-agent-account`, `x-agent-timestamp`, `x-agent-nonce`, `x-agent-signature` | `/wallet/contract/v1/*` | The agent's own ML-DSA-65 key, one of the pair in its wallet contract: each request is signed by it, and `x-agent-signature` is 3309 bytes in base64 with padding (4412 characters). No API key on these routes |
| `X-Wallet-Id` | `/call` to a connector that acts on the wallet | The paying key's own wallet (`wallet_id` from `GET /wallet/v1/address`); without it the run has no wallet |
| _(none)_ | `/register`, `/wallet/v1/exit-link`, `/wallet/v1/webhook-keys`, public read endpoints | No auth |

> Only `X-Payment-Key` or `Authorization: Bearer wk_...` / `near:...` are
> accepted for authenticated calls. There is no `X-API-Key` header.

## Execution API

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | `/call/{owner}/{project}` | `X-Payment-Key` | Execute a project's WASI module. Body: `{"input": …, "secrets_ref"?, "secrets_refs"?, "async"?, "version_key"?, "resource_limits"?}`. `secrets_refs` names several secret rows in order (at most 5; not with `secrets_ref`; the project's manifest must say `"secrets_refs": true`): each opens for the caller as one does, their variables join (a name set differently by two rows refuses the run), and a task may be opened for the owner of any of them; refused on a connector that reads the wallet owner's policy row (Polymarket, Hyperliquid), which no other row joins. Sync by default; `"async": true` returns a `call_id` |
| GET | `/calls/{call_id}` | `X-Payment-Key` of the calling key, or `Bearer wk_` of the wallet that owns it | Poll a `pending` call: an async one, or a sync one the API restarted during |
| GET | `/payment-keys/balance` | `X-Payment-Key` | The key's balance |
| GET | `/subscription/status` | `X-Payment-Key` | What a key has left — for a trial key, `trial.calls_left` |
| POST | `/subscription/purchase` | `X-Payment-Key` | Turn balance already on the key into subscription allowance |
| PUT | `/subscription/notifications` | `X-Payment-Key` | Where to warn the owner about allowance and expiry |
| POST | `/trial-key` | `Bearer wk_...` / `near:...` | Claim the wallet's trial key: an allowance for connector calls only, with an expiry; the key is derived and can be read again below |
| GET | `/wallet/v1/payment-key` | `Bearer wk_...` / `near:...` | The wallet's nonce-0 key (trial or sponsored), derived again; only the credential that claimed it reads it |
| POST | `/wallet/v1/sponsorship` | `Bearer wk_...` / `near:...` | Redeem a sponsor code (`spn_…`): a subscription, paid by the sponsor, on the nonce-0 key |

Optional execution headers: `X-Compute-Limit` (max compute budget in
stablecoin minimal units), `X-Attached-Deposit` (payment forwarded to the
project author, read by the WASM via the `USD_PAYMENT` env var; never honoured
for a trial or other granted key).

## Agent Custody Wallet API

Per-agent wallets whose keys are derived inside the keystore TEE from a master
secret issued by the NEAR MPC network. All endpoints except `/register`,
`/wallet/v1/exit-link` and `/wallet/v1/webhook-keys` require
`Authorization: Bearer wk_...` (or `Bearer near:...`).

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/register` | Register a wallet, get API key and the trial offer (no auth) |
| POST | `/wallet/v1/exit-link` | A wallet whose owner can leave through the keystore DAO: the API key and a link for the user to finish it (no auth) — [docs/OWNER_EXIT.md](docs/OWNER_EXIT.md) |
| GET | `/wallet/v1/webhook-keys` | The Ed25519 public keys a webhook's `X-Webhook-Signature-Ed25519` is verified under (no auth) |
| GET | `/wallet/v1/balance` | Balance (NEAR or FT), per chain |
| GET | `/wallet/v1/address` | Address for any supported chain |
| GET | `/wallet/v1/tokens` | List supported tokens |
| POST | `/wallet/v1/transfer` | Transfer NEAR / FT |
| POST | `/wallet/v1/call` | Call a NEAR smart contract |
| POST | `/wallet/v1/storage-deposit` | Register storage on a token contract, paid in NEAR from the wallet's account |
| POST | `/wallet/v1/sign-message` | NEP-413 message signing |
| POST | `/wallet/v1/auth-sign` | OutLayer NEAR-key auth signature (`{purpose, seed, vault_id?}`) |
| POST | `/wallet/v1/evm/sign-message` · `/evm/sign-transaction` · `/evm/sign-typed-data` | EVM signing |
| POST | `/wallet/v1/solana/sign-message` · `/solana/sign-transaction` | Solana signing |
| POST | `/wallet/v1/intents/deposit` | Deposit FT into Intents balance · **mainnet only** |
| POST | `/wallet/v1/intents/withdraw` | Withdrawal — same-chain (native NEAR / NEP-141) or cross-chain (gasless); `/dry-run` available · **mainnet only** |
| POST | `/wallet/v1/intents/storage-deposit` | Register storage on a token contract, paid in Intents wNEAR (gasless) · **mainnet only** |
| POST | `/wallet/v1/intents/transfer` | Transfer inside Intents · **mainnet only** |
| POST | `/wallet/v1/intents/swap` | Swap tokens via Intents; `/swap/quote` for a quote · **mainnet only** |
| POST | `/wallet/v1/intents/deposit/cross-chain` | Cross-chain deposit via 1Click (alias `/wallet/v1/deposit-intent`); `/cross-chain/status` + `/cross-chain/list` available · **mainnet only** |
| POST/GET | `/wallet/v1/limit-orders` | Create / list limit orders (via 1Click); `/{id}`, `/{id}/cancel`, `/cancel-all` |
| POST | `/wallet/v1/create-payment-key` | A key with money on it — no call limit (USDC or NEAR deposit). The answer comes once the deposit's transaction is sent (`top_up_tx`); the key can spend the deposit once that top-up is final on chain and credited, usually within 15 s. Until then a call answers `402` with `available=0`: poll `GET /payment-keys/balance` |
| GET | `/wallet/v1/subscription/purchase-info` | What a subscription costs and where the money has to land first |
| GET/POST | `/wallet/v1/agent-secret/pubkey` · `/agent-secret` · `/agent-secret/prepare` · `/agent-secret/delete/prepare` | A secret an owner leaves for the agent, read by a connector the agent calls with `x-use-owner-secret: true`: the key to encrypt it to; store it, paid by the wallet; or the keystore-signed call to store or remove it, for the `payer` who sends it and pays. The deposit a secret holds is the agent's: a delete returns it to the agent's account, whoever sends it, and a smaller store over a larger one returns the difference there; the payer gets back only what it attached above what the call needed |
| GET/PUT/DELETE/POST | `/wallet/v1/binding` · `/binding/setup` · `/binding/balance` · `/binding/transfer` | Agent Connect: bind the wallet to an account it acts as, and that account's balance and transfers — [Binding API](https://app.outlayer.ai/docs/binding-api) |
| GET | `/wallet/v1/policy` | One of the wallet's policies, `?of=agent` (absent) or `?of=wallet_contract`: the answer names it (`policy_of`), the key it is stored under (`wallet_pubkey`) and that policy's own usage. `of=wallet_contract` for a wallet with no wallet contract is `400 bad_request`. Also under the owner's session (`Bearer os_…`) with `X-Wallet-Id`, as `encrypt-policy`, `sign-policy`, `open-policy` and the status of a policy write are |
| GET | `/wallet/v1/owner/wallets` | The wallets the signed-in owner holds (owner's session), with their wallet contracts and generations; for a wallet with a wallet contract, the key its policy is stored under (`contract_policy_pubkey`: null for a wallet with no wallet contract, or when it could not be read this time — ask again) and whether OutLayer holds that policy (`contract_policy`: null for a wallet with no wallet contract) |
| POST | `/wallet/v1/sign-policy` · `/encrypt-policy` | Prepare a policy for storing on chain (spend limits, allowlists). `policy_of` names which of the wallet's policies (`agent`, the default, or `wallet_contract`, which is `400` for a wallet with no wallet contract); the answer names it back. `encrypt-policy` answers the ciphertext with its plaintext and the keystore's signed statement over the two, for the owner to verify before signing |
| POST | `/wallet/v1/open-policy` | The plaintext of a policy's ciphertext (as the contract holds it) with the keystore's signed statement over the two: a stored policy read without trusting the API. `policy_of` names the policy the ciphertext is of (`agent`, the default, or `wallet_contract`, which is `400` for a wallet with no wallet contract); the answer names it back |
| GET/POST | `/wallet/v1/approval/{id}` · `/approve/{id}` · `/reject/{id}` · `/pending_approvals` | Multisig approval flow |
| PUT/DELETE | `/wallet/v1/api-key` · `/api-key/{key_hash}` | Register a delegate `wk_` key (for a sub-agent wallet by seed, or for a deterministic wallet by NEAR signature) / revoke one |
| GET | `/wallet/v1/requests` · `/requests/{id}` | Request list / status |
| GET | `/wallet/v1/audit` | Audit log |
| POST | `/wallet/v1/delete` | Delete wallet |

### On-chain custody (wallet contract)

A wallet with an owner can keep its main balance in a wallet contract: a NEAR
account, installed by the owner, that executes a request only under two
ML-DSA-65 signatures — the agent's own key and the wallet's TEE key. The wallet's API
key names the account; the agent's own key asks for each operation.

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/wallet/v1/contract/key` | Wallet API key | The hash of the wallet's TEE key, one half of the pair the owner installs, with its standard, its root and the keystore's signed statement of them |
| PUT | `/wallet/v1/contract` | Wallet API key | Name the account that is this wallet's wallet contract, with the agent's public key: the owner's account, a sub-account of it, or the `0s` address of a fresh wallet contract on an approved build. Its pair is read from the chain and must hold the hash of that key and of this wallet's TEE key. A wallet that has a wallet contract is named again with the same account only (`409` for any other) |
| GET | `/wallet/v1/contract` | Wallet API key | The wallet contract of this wallet: its account, the agent's public key and its hash, the key root, and the key the wallet contract's policy is stored under on chain (`contract_policy_pubkey`) |
| POST | `/wallet/v1/contract/setup` | Wallet API key | Open a setup: a one-time token for the owner's page, which the agent hands over as a link |
| GET | `/wallet/v1/contract/setup` | Wallet API key | Collect the finished setup: the account and the owner's signature the agent's key is derived from, sealed to the agent's one-time key |
| POST | `/wallet/v1/contract/setup/collected` | Wallet API key | The agent stored its key: the sealed key is dropped. Without it the sealed key is dropped 24 hours after the owner finished |
| GET | `/wallet/v1/contract/setup/owner` | Setup token (`Authorization: Bearer`) | What the owner's page needs: the hash of the wallet's TEE key with the keystore's statement, the agent's one-time key and the message the agent's key is derived from |
| POST | `/wallet/v1/contract/setup/owner` | Setup token (`Authorization: Bearer`); for a wallet that has a wallet contract, the owner's NEP-413 signature of the hand-over (`owner_signature`) | Finish: name the `0s` address of a fresh wallet contract, the owner's account or a sub-account of it, with the agent's public key, and hand the agent its sealed key; the token ends |
| POST | `/wallet/contract/v1/operations` | Agent's signature | Ask for an operation: the wallet contract's own policy (`policy_of: wallet_contract`) judges it and counts it in its own purse, and the enclave signs its half of the request for an operation that policy allows. That policy must be stored by the wallet's exit owner: stored by any other account, every operation answers `403 policy_denied`; with no policy of its own, the built-in default judges (every operation but a call to the intents contract). A wallet has one prepared request at a time: another is `409 operation_waiting`, whose `waiting_operation_id` names it |
| GET | `/wallet/contract/v1/operations` | Agent's signature | The operations the agent has under way, up to 100; one whose request is past use closes as it is read and is left out |
| GET | `/wallet/contract/v1/operations/{id}` | Agent's signature | Where the operation stands |
| POST | `/wallet/contract/v1/operations/{id}/relay` | Agent's signature | The agent adds its half: `{"agent_half": {"public_key", "signature"}}`, base64; the API joins it with the enclave's into the proof, and the wallet's own NEAR account sends the transaction to the wallet contract and pays its gas |

Operations: a NEAR transfer, a contract call, a transfer inside NEAR Intents, a
swap and a withdrawal to another chain through 1Click, a withdrawal to NEAR.
The model, the setup and every refusal: [docs/ON_CHAIN_CUSTODY.md](docs/ON_CHAIN_CUSTODY.md).

### Confidential Intents (private balances)

**Mainnet only** — built on NEAR Intents, so unavailable on the testnet API.

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/wallet/v1/confidential/shield` | Shield funds into the private shard (alias `/wallet/v1/confidential/deposit`) |
| GET | `/wallet/v1/confidential/balance` | Private balance |
| POST | `/wallet/v1/confidential/transfer` | Private transfer |
| POST | `/wallet/v1/confidential/swap` | Private swap; `/swap/quote` for a quote |
| POST | `/wallet/v1/confidential/withdraw` | Withdraw (incl. native NEAR); `/dry-run` available |
| POST | `/wallet/v1/confidential/unshield` | Move back to public balance |
| POST | `/wallet/v1/confidential/deposit/cross-chain` | Cross-chain deposit into the confidential shard, quote-only: returns a deposit address (alias `/wallet/v1/confidential/deposit-intent`) |

### Payment Checks (gasless agent-to-agent payments)

`/wallet/v1/payment-check/{create,batch-create,claim,reclaim,peek,status,list}`
— see [docs/PAYMENT_CHECKS.md](docs/PAYMENT_CHECKS.md).

### Owner's inbox

`/inbox/*` — the tasks an agent opens for its owner, read and answered inside
the owner's session — see [docs/TASKS.md](docs/TASKS.md).

## Public (read-only, no auth)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check |
| GET | `/public/pricing` | Current pricing |
| GET | `/public/stats` · `/public/workers` | Network stats / live workers |
| GET | `/public/connectors` · `/public/connectors/{id}/describe` | Connector catalogue / one connector's operations |
| GET | `/public/storage/get` | One key of a project's public (unencrypted) storage |
| POST | `/public/storage/batch` | Several keys of a project's public (unencrypted) storage |
| GET | `/public/payment-keys/{owner}/{nonce}/balance` | Payment key balance |
| GET | `/public/payment-keys/{owner}/{nonce}/usage` | Payment key usage |
| GET | `/public/project-earnings/{owner}` · `/public/users/{account}/earnings` | Earnings (read) |
| GET | `/attestations/by-call/{call_id}` · `/by-tx/{tx_hash}` · `/by-request/{request_id}` | Attestation record of one execution |
| GET | `/public/collateral` | Intel TDX collateral for verifying an attestation |
| GET | `/vrf/pubkey` | VRF public key (for on-chain verification) |

## Source availability and trust

**The coordinator (this API) is closed source.** It is the task queue, WASM
cache, payment accounting and HTTPS gateway. It cannot read TEE memory, forge
an attestation, or produce an execution result that passes attestation without
a registered worker having computed it.

It is **not** a stateless proxy, and for agent custody it is a trusted
component:

- it authenticates wallet API keys (it stores only SHA-256 hashes of `wk_` keys);
- it keeps usage counters, pending approvals and a readable copy of wallet
  policies in PostgreSQL — cumulative (daily/hourly/monthly) limits are counted
  here, outside the enclave;
- for swaps, cross-chain withdrawals, confidential transfers, limit orders and
  payment checks it supplies the intents message the enclave signs.

The keystore TEE reads the wallet's policy from the chain before signing, and
enforces per-transaction limits, multisig and freeze inside the enclave. The
exact split, and the governance keys OutLayer holds at this stage, are in
[docs/NON_CUSTODIAL.md](docs/NON_CUSTODIAL.md).

**The components that run in or govern the TEE are open source:**

- **Workers** — execute WASI modules inside Intel TDX TEEs ([worker/](worker/))
- **Contracts** — `outlayer.near` and friends ([contract/](contract/),
  [register-contract/](register-contract/),
  [keystore-dao-contract/](keystore-dao-contract/), [vault-contract/](vault-contract/))
- **Keystore worker** — key derivation, signing and secrets decryption inside the TEE ([keystore-worker/](keystore-worker/))
- **Libraries / SDKs** — [sdk/outlayer/](sdk/outlayer/) (Rust, on crates.io as
  [`outlayer`](https://crates.io/crates/outlayer)),
  [`@outlayer/sdk`](https://github.com/out-layer/sdk-js) (TypeScript),
  [shared-tee-helpers](https://github.com/out-layer/shared-tee-helpers)
  (TEE challenge-response auth)

See [README.md](README.md#security-model) and
[WORKER_ATTESTATION.md](WORKER_ATTESTATION.md).
