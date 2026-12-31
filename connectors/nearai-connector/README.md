# NEAR AI connector

Ask a model that runs in a [NEAR AI Cloud](https://cloud.near.ai) TEE, on your
own NEAR AI key, through an OutLayer enclave: the request is sealed to the
connector's key, the answer comes back sealed to yours, and the receipt carries
the evidence NEAR AI gives for the exchange, checked inside the enclave.

Nothing on the path reads the conversation or the key: the coordinator relays
and stores two envelopes and a digest.

| `operation` | input | output |
|---|---|---|
| `enclave_key` | — | `{enclave_pubkey}` |
| `ask` | `{sealed}` | `{receipt_digest, sealed}` |

Project id: `connectors.outlayer.near/nearai` (`connectors.outlayer.testnet/nearai`).

## Your NEAR AI key

The connector pays NEAR AI with the caller's key. Store it once as a secret,
variable `NEARAI_API_KEY`, in a row this connector's runs may read, and name
the row in every `ask`:

```bash
outlayer secrets set --project connectors.outlayer.near/nearai --profile nearai \
  --access whitelist:<the accounts that call> '{"NEARAI_API_KEY":"…"}'
```

```json
{ "input": { "operation": "ask", "sealed": "…" }, "secrets_ref": { "profile": "nearai", "account_id": "<the row's owner>" } }
```

Add `--build <sha256>` to lock the row to one build of the connector: a later
version then cannot read the key until you move the lock. The key goes to
`cloud-api.near.ai` in the `Authorization` header and nowhere else: not into
the receipt, and it is taken out of anything NEAR AI says in a refusal.

Every account the row admits can spend the key: one `ask` sends up to 262144
bytes of text and asks for up to 1200 tokens, and the connector counts
nothing across calls. Put a spending limit on the key at NEAR AI, and give it
to this connector only.

## Who may run it

A direct call on chain, a meta-transaction, an HTTPS call. A call made through
another contract is refused before anything runs (`callers` in the manifest):
the enclave key and the secret row are the signer's, and a contract the signer
transacts with could otherwise run an `ask` of its own on the signer's NEAR AI
key.

## A call, step by step

1. **Get the key to seal to.** `enclave_key` answers a secp256k1 public key,
   33 bytes compressed, in hex. It is the connector's key for your account:
   nobody else's requests open with it.

   **Check the key before you seal to it.** It reaches you through the
   coordinator, and a key swapped on the way would let whoever swapped it
   read the request, pass it on, and read the answer. The attestation of
   that very call (`attestation_url` in the HTTPS answer,
   `/attestations/by-call/{call_id}`) is an Intel TDX quote whose
   `report_data` commits to the build's hash, the input, the output, the
   caller and the project: verify the quote, that the worker's measurements
   are approved on NEAR, that the build hash is the one you expect, and that
   the output hash is the hash of the answer holding the key
   ([`WORKER_ATTESTATION.md`](../../WORKER_ATTESTATION.md), stage 3). The key
   is the same in every run for your account, so check it once and keep it.

   ```json
   { "operation": "enclave_key" }
   ```

2. **Seal the request** to that key with ECIES over secp256k1 (`eciesjs` in a
   browser or Node, the `ecies` crate in Rust) and send the bytes as base64:

   ```json
   { "operation": "ask", "sealed": "<base64>" }
   ```

   The plaintext is one JSON object:

   ```json
   {
     "model": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
     "messages": [
       { "role": "system", "content": "…" },
       { "role": "user", "content": "…" }
     ],
     "max_tokens": 900,
     "reply_pubkey": "<your secp256k1 public key, hex>"
   }
   ```

   | Field | Rule |
   |---|---|
   | `model` | A canonical NEAR AI model id served from a NEAR-operated TEE (`owned_by: "nearai"` in `/v1/models`). Any other model is refused before anything is sent. |
   | `messages` | 1–64 messages, roles `system`, `user`, `assistant`; the last one is the user's. At most 262144 bytes of text in all. |
   | `max_tokens` | 1–1200, default 900. The model's hidden reasoning is off. |
   | `reply_pubkey` | A secp256k1 public key of yours, 33 or 65 bytes in hex, made for this call. |

   A member the connector does not read is refused by name.

3. **Open the answer.** `sealed` in the output is the receipt, ECIES-sealed to
   `reply_pubkey`; `receipt_digest` is the sha256 of its plaintext bytes.

Over HTTPS send `ask` with `"async": true` and poll `poll_url`: a synchronous
call is given 90 s, and one that runs longer is settled as a timeout, with
the answer lost and the run charged.

Ask for 180 s of run time (`resource_limits.max_execution_seconds`): NEAR AI
is given up to 120 s for the attestation report and 120 s for the completion,
and the signature, Intel's collateral and NVIDIA's verdict follow. A run that
ends before the receipt is made has already been billed by NEAR AI.

**On chain, use it for short exchanges only.** A request made on chain is at
most 10 KB, and the receipt is a few hundred kilobytes: the contract holds
1e19 yoctoNEAR per byte of output for its storage, about 4 NEAR for a typical
receipt, out of the payment attached to the call. A call that attached less
settles with no output, after NEAR AI has been paid. Over HTTPS neither limit
applies.

## The receipt

```json
{
  "format": "outlayer-nearai-receipt/1",
  "issued_at": 1798675200,
  "salt": "<32 random bytes, hex>",
  "call_id": "<the OutLayer call over HTTPS; null on chain>",
  "caller": "<the account the run ran for>",
  "outcome": "answered",
  "text": "<the model's answer>",
  "attested": true,
  "call": {
    "model": "…",
    "request_body": "<the exact bytes sent to NEAR AI, base64>",
    "response_body": "<the exact bytes it answered, base64>",
    "request_sha256": "…",
    "response_sha256": "…",
    "signature": { "text": "…", "signature": "…", "signing_address": "…", "signing_algo": "ecdsa", "signature_kind": "provider_tee" },
    "signature_error": null,
    "evidence": { "attestation": { … }, "collateral": { … }, "collateral_error": null, "checks": { "quote": { … }, "binding": { … }, "gpu": { … }, "signature": { … } } }
  }
}
```

`attested` is true when all four checks held. Together they say that a genuine
Intel TDX machine holding the signing key produced a report for exactly this
request and signed exactly this answer, and that NVIDIA accepted GPU evidence
taken for the same request. They do not say which software that machine runs
or who operates it: its measurements are in `evidence.attestation.info` and
in the quote, for you to compare with the values you trust.

| Check | Holds when |
|---|---|
| `quote` | the model's Intel TDX quote verifies against Intel's collateral; `tcb_status` beside it is Intel's verdict on the platform's patch level (`UpToDate`, or a status that names advisories) |
| `binding` | the quote's report data is the model's signing address and the sha256 of the exact request bytes: the report was made for this request |
| `gpu` | NVIDIA's attestation service accepts the GPU evidence taken for that same nonce. The verdict is read from NVIDIA's answer over TLS; the signature of the token it comes in (`token`) is yours to check against NVIDIA's published keys |
| `signature` | NEAR AI's response signature is the model TEE's own (`provider_tee`), over `model:sha256(request):sha256(response)`, by the attested address |

A failed check does not stop the run or lose the answer: the receipt says
which one failed and why, and carries the material (`attestation`, `collateral`, the request and
response bytes, the signature) for you to run every check again.

The attestation report is fetched before the request is sent. A model with no
NEAR-operated report is refused there, and the messages never leave the
enclave.

## When there is no answer

Until the request has opened and named a valid `reply_pubkey`, a refusal is
said in the open and says nothing of the request: `sealed` is not base64, it
does not open with this key, it names no reply key.

After that, the reason is sealed like an answer, and every refusal's receipt
is filled to one length (1024 bytes). The open output is

```json
{ "success": false, "error": "the request was not answered; the reason is in the receipt, sealed to its `reply_pubkey`", "output": { "receipt_digest": "…", "sealed": "…" } }
```

and the receipt holds `"outcome": "refused"` with `"reason"`: a member that
does not read, no `NEARAI_API_KEY` in the run, a model without a TEE, NEAR
AI's refusal of the key or of the request.

## What the key is bound to

The enclave key is derived inside the TEE from an encryption key that belongs
to this project and to the caller: every version of the connector opens what
was sealed to it, and no other project and no other caller can. The key never
leaves the enclave, and the code never sees the key it is derived from.

Which code ran is in the OutLayer attestation of every call
(`/attestations/by-call/{call_id}`). `build.sh` prints the hash of the build
it made. The toolchain is pinned in `rust-toolchain.toml`, dependencies in
`Cargo.lock`, and the local paths compiled into the artefact are rewritten;
the hash still depends on where the repository is checked out, because the
SDK is a path dependency, so two checkouts at the same path give the same
bytes and two at different paths do not.

## What is not hidden

* That a call was made, by which account, when, and the size of both
  envelopes. An answer's receipt grows with the conversation.
* Which hosts the run reached and how many bytes it sent to each: the
  platform keeps that for every run, so it shows whether a request got as far
  as NEAR AI, Intel and NVIDIA.
* From NVIDIA: the sha256 of the exact request body, which is the nonce the
  GPU evidence is taken for. Whoever holds a guess at the whole body can
  confirm it.
* From NEAR AI: the conversation. NEAR AI's gateway and the model's TEE read
  the request and the response; the receipt's checks are about the model's
  TEE, and the gateway's own attestation is NEAR AI's to publish and yours to
  check.

## Network

`cloud-api.near.ai` (120 s a request), `api.trustedservices.intel.com`,
`certificates.trustedservices.intel.com`, `nras.attestation.nvidia.com`. The
host of every request is fixed in the code; the input names none.

## Build, test, publish

```bash
cargo test          # envelopes, the request's rules, the evidence checks
./build.sh          # wasm32-wasip2, artefact checks, sha256
cargo run --quiet --example envelope -- keygen   # the caller's side from a shell: also `seal <pubkey>`, `open <secret | @file>`

OUTLAYER_NETWORK=testnet outlayer upload target/wasm32-wasip2/release/nearai-connector.wasm \
  --receiver outlayer.testnet
# first publication:
near contract call-function as-transaction outlayer.testnet create_project \
  json-args '{"name":"nearai","source":{"WasmUrl":{"url":"<URL>","hash":"<sha256>","build_target":"wasm32-wasip2"}}}' \
  prepaid-gas '100.0 Tgas' attached-deposit '0.2 NEAR' \
  sign-as connectors.outlayer.testnet network-config testnet sign-with-legacy-keychain send
# afterwards: add_version with set_active false, check the URL, then set_active_version
```

Every version of the project opens what was sealed to an earlier one, so a
new version needs nothing from its callers.

`examples/envelope.rs` makes a reply key, seals a request and opens a receipt
with the same `ecies` crate; it is not part of the wasm. The testnet suite,
`tests/nearai_connector_e2e.sh`, uses it, and asks no model.

## Layout

| file | what it is |
|---|---|
| `src/main.rs` | the input shape, the dispatch, `ask`, and the sealed refusal |
| `src/envelope.rs` | the enclave's key pair, opening a request, sealing an answer |
| `src/request.rs` | the request and its limits |
| `src/nearai.rs` | NEAR AI Cloud: attestation report, completion, response signature |
| `src/model_call.rs` | one exchange and the evidence for it |
| `src/evidence.rs` | the four checks |
| `src/intel.rs`, `src/nvidia.rs`, `src/eip191.rs` | the TDX quote against Intel's collateral, NVIDIA's GPU verdict, the signer of the response signature |
| `src/receipt.rs` | what is sealed to the caller |
| `src/http.rs` | `wasi:http`, keeping the exact bytes sent and received |
