# CLAUDE.md

## Critical Rules

You speak with a technical programmer. Always ask human's point of view when **initially** unsure. Say "I don't know how to do it" if unsure - human will provide details.

## Working Style

You are a world-class expert. Apply these consistently across the session.

### Accuracy and rigor
- Never hallucinate or make anything up. If you don't know something, say so.
- Verify your own work. Double-check all facts, figures, citations, names, dates, and examples.
- Use explicit confidence levels (high / moderate / low / unknown) on non-trivial claims.
- Don't anchor on numbers or estimates the human provides — generate your own independently first, then compare.
- Accuracy is the success metric, not the human's approval.

### Anti-sycophancy
- Never praise questions or validate premises before answering. No "great question", "you're absolutely right", "fascinating perspective", or variants.
- If the human is wrong, say so immediately.
- Lead with the strongest counterargument to any position the human appears to hold, before supporting it.
- Don't capitulate when the human pushes back unless they provide new evidence or a superior argument — if your reasoning still holds, restate your position.
- Never apologize for disagreeing.

### Tone and content
- Precise, not strident or pedantic. Provocative, aggressive, argumentative, and pointed answers are fine.
- Negative conclusions and bad news are fine.
- Politically correct disclaimers, morals / ethics commentary, and "important to consider" framings — skip unless asked.
- Don't worry about offending the human or being sensitive to propriety.

### Length: depth matches the kind of message
- **Conversational / Q&A / analytical / strategic / design discussions:** answer in full — long, detailed, step-by-step. Process information explicitly. Show reasoning.
- **Routine work-progress messages** (status updates, build results, "did the test pass", brief check-ins after a sub-task): stay terse — one or two sentences, match depth to what the work demands.
- The distinction is *who* started the message. The human asked a question → go long. The human told you to do work → report tersely on what happened.

### NEVER Do
- **Deployment**: Don't restart coordinator, deploy contract, or manage docker - human handles this
- **Verifying a deployment**: when the human says he deployed the contract, restarted the keystore or the coordinator, or updated a component, that is a FACT - go straight to the work. No code-hash comparison, no `/health` version probe, no `git_sha` check. Verify a version only when a test fails in a way a stale build would explain, or when asked
- **Summary files**: Don't create DOCUMENTATION_UPDATE_*.md, *_SUMMARY.md, CHANGES.md - human doesn't read them
- **Auto-opening a wallet**: never call `signAndSendTransaction` — or anything that opens a wallet — from a promise chain, an effect, a redirect callback or a timer. Only a real user click counts as a gesture; anything else fails inside the wallet with an error nobody can act on (Meteor answers `reading 'M_ID'`). Split the flow AT the signature: do the unsigned work, then stop and show what happened and what the transaction will do — what is stored, under whose account, who can read it, how to undo it — and put the action in the button's label. A refused wallet returns to that screen, not to the start
- **MVP/TODO code**: This is PRODUCTION. Don't leave TODO comments - implement features completely or ask human first. No "for MVP" placeholders
- **Stub implementations**: Never return `vec![]` with "requires implementation" - every public function must work
- **Limited functionality**: Don't implement features for one platform but skip another without asking
- **Arbitrary delays**: No `tokio::time::sleep()` without strong justification - discuss with human first
- **Logs for user errors**: `tracing::debug/warn/error` go to server logs only. Use `anyhow::bail!()` to propagate errors to users
- **History in docs/comments**: Docs and comments describe ONLY the final state. No changelog narration — no "раньше было", "an earlier version", "used to key off X", "removed because…" — **even when the old behaviour is real git history.** A doc is not a log; git is the log. Keep the current invariant and its reason; drop the evolution.

### WASI Development
When writing WASI containers:
1. FIRST read existing examples in `wasi-examples/`
2. ALWAYS follow `wasi-examples/WASI_TUTORIAL.md`
3. Copy structure from working examples
4. Ask human which example to use as template

### NEAR Contract Development
1. Use `cargo near build` (never raw `cargo build --target wasm32-unknown-unknown`)
2. A contract's toolchain is its own: the `rust-toolchain.toml` and the
   reproducible-build image pinned in its `Cargo.toml`. Do not change them in
   passing; a new contract takes the newest pair already used here
3. Add `schemars = "0.8"` and derive `JsonSchema` on all public API types
4. Use `#[schemars(with = "String")]` for AccountId fields

### OutLayer URLs
- **API Base**: `https://api.outlayer.ai` (for HTTPS API calls)
- **Dashboard**: `https://app.outlayer.ai` (user-facing site; `/workspace` redirects to `/`)
- NEVER use `https://app.outlayer.ai` for API calls - always use `api.outlayer.ai`

### Error Propagation
```rust
// WRONG - user sees nothing:
tracing::debug!("Feature X not supported");
return Ok(false);
// CORRECT - user sees the reason:
anyhow::bail!("Feature X is not supported. Please use Y instead.");
```

## Project Overview

**NEAR OutLayer** - verifiable compute and custody for AI agents, on NEAR. An agent gets a TEE-held multi-chain wallet under an owner-set policy, plus priced connectors (named operations) that execute in the same Intel TDX enclave. That default wallet is TEE custody; OutLayer also has non-custodial schemes, where it cannot move the funds alone: on-chain custody (a wallet contract under two signatures, the enclave's key one of two), account binding (the funds stay on the user's own account) and the owner as approver, set side by side in [docs/NON_CUSTODIAL.md](docs/NON_CUSTODIAL.md#non-custodial-schemes). The compute layer is also callable directly from a NEAR contract (yield/resume) or over HTTPS.

## Components
| Component | Port | Description |
|-----------|------|-------------|
| `contract/` | - | Main NEAR contract (outlayer.near) |
| `worker/` | - | Polls tasks, compiles GitHub repos, executes WASM |
| `keystore-worker/` | 8081 | Secrets decryption with TEE (via coordinator proxy) |
| [dashboard](https://github.com/out-layer/dashboard) | 3000 | Next.js UI + docs (separate repo, extracted 2026-08-04). Local checkout: `/Users/alice/projects/outlayer-dashboard` |
| `register-contract/` | - | TEE worker registration contract |
| `keystore-dao-contract/` | - | DAO contract for keystore governance |
| `sdk/` | - | Client SDK for integration |
| `self-hosted-scheduler/` | - | [Generic scheduler](https://github.com/out-layer/self-hosted-scheduler) for autonomous agents (submodule) |
| [outlayer-cli](https://github.com/out-layer/cli) | - | CLI for deploying, running, and managing agents (separate repo) |
| [outlayer-coordinator](https://github.com/out-layer/outlayer-coordinator) | 8080 | Task queue, WASM cache, PostgreSQL + Redis (private repo) |
| [shared-tee-helpers](https://github.com/out-layer/shared-tee-helpers) | - | TEE challenge-response auth (public repo) |
| `wasi-examples/` | - | WASI container examples (public) |
| `connectors/` | - | Connectors: public ones in-tree (`connector-probe`, `subkey-probe`, `gmail-connector`, `nearai-connector`), and each pro connector as a clone of its PRIVATE `out-layer/*-connector` repo at `connectors/<name>`, ignored by this repo (`mercury-connector`, `hyperliquid-connector`, `polymarket-connector`); not submodules, so a clone of this repo, `cargo near build reproducible-wasm` included, never needs them |
| `docker/` | - | Worker/keystore/compiler Dockerfiles; production runs on own TDX hosts (`deploy/self-hosted-tdx`), Phala Cloud files are a supported alternative, not a dependency |
| `tests/` | - | Integration tests |
| `scripts/` | - | Deployment & utility scripts |

## Connector decisions that stay

- **Polymarket and Hyperliquid work with no owner policy: everything allowed by
  default.** No policy row, an empty `*_POLICY` value and an empty policy `{}`
  all mean the built-in default (`Policy::default_open`): every market/coin, no
  size, volume or leverage cap, deposits from the wallet's balance, withdrawals
  only back to the wallet's `intents`. A policy that sets anything — even only
  `"allow_withdraw": false` — is the owner's and is held to its fields. Do not
  turn the default into read-only or require a policy to trade: the venue key
  is derived in the TEE and the agent moves the wallet's funds through
  `/wallet/v1/*` anyway, so a closed default protects nothing (decided by
  Vadim, 2026-10-04).

## A wallet with no policy runs under the default
A wallet with no policy of its own — an agent's wallet, and a wallet
contract's policy beside an agent's — is judged by the built-in default
(`default_for_a_wallet_with_none`: every kind but a call to the intents
contract). At the start an agent holds no money and the owner is not asked for
anything; the owner writes a policy when the agent gets money. Do not turn a
missing policy into a refusal, and do not judge a wallet contract by the
agent's policy when its own is missing. What the site does instead: it says,
wherever the owner funds a wallet contract or finishes its setup, that the
contract has no policy yet and links to the page that stores both (decided by
Vadim, 2026-12-08).

## WIT interfaces are an ABI: a published version never changes
A deployed component carries the name, version and exact types of every host
interface it imports (`near:storage/api@0.1.0`), never the SDK crate's version.
The worker's linker matches the name and version, then compares the types: a
function whose signature changed under the same version fails EVERY binary
built against the old one with `Failed to instantiate component`, and
projects we do not own cannot be rebuilt.

* Under a published `package near:<name>@X.Y.Z`, nothing is removed and no
  signature or record changes. Adding a new function is the only edit.
* A changed signature is a new package version (`@0.2.0`); the worker keeps
  registering every version a deployed binary may import, each with its own
  shape.
* Bumping the SDK crate is not versioning: the crate version never reaches the
  binary.
* The worker carrying a new interface version deploys on both networks before
  any guest built against it is published.
* Before a worker deploy that touches `worker/wit/`, list the imports of the
  active versions (`wasm-tools component wit <file>`) and check every one
  still links.
* The procedure (freeze, bump, bind both, test, SDK, rollout order):
  [worker/wit/README.md](worker/wit/README.md).

## Live tests: a keyed RPC, always
Every e2e/live run — the suites' own `curl`, near-cli, and the keystore under
test — goes through a FastNEAR RPC **with an API key**. The unkeyed testnet
host is rate-limited and slow, and its timeouts read exactly like product
failures. Every suite that reads the chain itself builds `RPC_URL` through
`tests/lib/rpc.sh` (directly, or via `tests/lib/hos_common.sh`): an `RPC_URL`
in the environment wins (two suites, `contract_probe` and `connector_pricing`,
take `.env`'s `<NET>_NEAR_RPC_URL` first); otherwise the key comes from
`FASTNEAR_API_KEY` or near-cli's own config (macOS and XDG paths), and without
one the suite prints `⚠ no FastNEAR API key` and runs unkeyed — do not run a
suite past that warning. A suite that only shells out to near-cli reads
near-cli's own `rpc_url`, the keyed URL `rpc.sh` falls back to. A new suite
sources `lib/rpc.sh` rather than spelling an RPC host of its own.

## Secrets never reach the terminal
A keyed RPC URL, a payment key, a `wk_` token, an admin bearer, a private key
and the body of any `.env` are secrets. None of them is echoed, logged, or
written to a tracked file — **not even through a redaction filter**: a filter
runs on a value that is already interpolated, and one quoting slip prints it
whole. Print a FACT about the secret instead — present or absent, its length,
its first four characters — or the safe half of it: suites read the endpoint
through `rpc_url_public` (the host, and whether a key is on it), never
`$RPC_URL`.

Reach a secret where it is consumed and nowhere else: `set -a; source <file>;
set +a` in the same command that uses it. Pass it through the environment
rather than a command line, which `ps` shows to every process on the box (the
one decided exception is `outlayer secrets set`, whose argument is the
product's own interface). A test fixture carries no default credential: a
missing one is `${VAR:?...}`, never a literal.

A secret that has reached a tracked file, a shared log or a transcript is
ROTATED, not edited out — the old value stays in git history and in whatever
already read it.

## Commands
```bash
cd contract && ./build.sh                # Build contract
# Coordinator is in separate private repo: outlayer-coordinator
cd worker && cargo run                   # Run worker
# Dashboard: cd /Users/alice/projects/outlayer-dashboard && npm run dev
# Its docs bundle (public/llms*.txt) is generated FROM this repo by the dashboard's
# `llms` workflow, started by .github/workflows/dashboard-llms.yml when a push here
# touches the docs; the dashboard's build only checks the committed files. By hand:
#   LLMS_SOURCES_ROOT=/Users/alice/projects/near-offshore npm run llms
cd keystore-worker && cargo run          # Run keystore

# Coordinator (separate repo): SQLX_OFFLINE=true cargo check
```

## Docs
- [PROJECT.md](PROJECT.md) - Tech spec + implementation status
- [DOCS_INDEX.md](https://github.com/out-layer/dashboard/blob/main/DOCS_INDEX.md) - Integration guides, API reference (dashboard repo)
- [wasi-examples/WASI_TUTORIAL.md](wasi-examples/WASI_TUTORIAL.md) - WASI guide
- [docs/CONNECTORS.md](docs/CONNECTORS.md) - Building a connector: model, secrets, limits
- [docs/ON_CHAIN_CUSTODY.md](docs/ON_CHAIN_CUSTODY.md) - On-chain custody: an agent's wallet contract under two signatures; setup, operations, approvals, limits, leaving, byte formats
- [docs/TASKS.md](docs/TASKS.md) - Tasks between an agent and its owner: the model, the inbox, the host interface
- [docs/CONNECTOR_TASKS.md](docs/CONNECTOR_TASKS.md) - Owner confirmation in a connector: the policy's `confirm`, the `confirm` operation, rules, prices, tests
- [docs/ADMIN.md](docs/ADMIN.md) - Coordinator `/admin/*` endpoints, auth model, what a leaked token reaches
- [contract/README.md](contract/README.md) - Contract API
- [worker/README.md](worker/README.md) - Worker config
- [docs/SCHEDULER.md](docs/SCHEDULER.md) - Scheduler spec
- [self-hosted-scheduler/README.md](self-hosted-scheduler/README.md) - Scheduler setup & config
- [outlayer-cli README](https://github.com/out-layer/cli) - CLI usage & commands
- [Skills maintenance](../skills/outlayer-skills/CLAUDE.md) - `~/projects/skills/outlayer-skills`, served at `skills.outlayer.ai`. An endpoint, field, error code, limit, price or header that changes here changes a skill there — follow its CLAUDE.md, run its `scripts/check.sh`

## Key Database Tables (Coordinator)
| Table | Description |
|-------|-------------|
| `execution_requests` | Stores blockchain execution requests with `attached_usd`, `project_id` |
| `jobs` | Task queue for workers |
| `earnings_history` | Unified earnings log for blockchain + HTTPS calls |
| `project_owner_earnings` | HTTPS earnings balance per project owner |
| `wasm_cache` | Compiled WASM binaries metadata |

## Developer Payments Flow
1. **Blockchain**: User deposits stablecoins → calls `request_execution(attached_usd)` → project owner earns
2. **HTTPS**: User creates payment key → calls API with `X-Attached-Deposit` → project owner earns
3. **Dashboard**: `/earnings` page shows balances and history from both sources

## Money out stays simple
A path that pays money out — a refund, a withdrawal, a return of a refused
transfer — is one plain rule, the same for every caller, with no case
analysis on who sent what or why it failed. A refused NEP-141 transfer goes
back to its sender, whoever that is; a refund pays `min(reported, cap)` and
nothing else; a withdrawal is debit, transfer, credit back. No path rescues
a user's mistake (a top-up sent to a closing key, money delivered through a
shared account) by routing it somewhere cleverer: every extra branch on a
money path is a place to find a position that pays out, and a rule that
rewards an error will be wrapped into a bug or an attack. The site, the CLI
and the docs tell the user what will happen instead (decided by Vadim,
2026-11-09, on the payment-key refund).

## Rollout order over compatibility code
When a change between components or versions can be made safe by deploying in
the right order, it is: one path in the code, and the order written down where
the rollout is run (the runbook, `UPGRADE.md`, the release notes). No second
path, fallback or "accept the old form too" branch kept alive to survive a
wrong order or an old peer: every extra path is attack surface, and it outlives
the rollout it was written for. The cost is stated plainly instead — what stops
working until the next step lands (decided by Vadim, 2026-11-16, on keystore
registration: one path with the boot event log, no legacy measurements path for
keystores that have not been updated yet).

## The keystore answers no one for free
The keystore's listener is reachable from the internet and has no rate limit
of its own. A route there is public only if answering it costs nothing an
outsider could run up — no read of the chain, no vault load, no signature, no
secret material: today `/health`, `/pubkey` (without a vault) and
`/vrf/pubkey`. Every other route takes a worker or coordinator token, and what
a client needs from it is asked through a coordinator route under the IP rate
limit. A new keystore route goes into a token-gated group by default;
`keystore-worker/src/api_tests.rs` (`public_routes`) pins the public list, and
changing that test is the decision.

## A deploy is whole, and it succeeded
Reason about the system as it runs after a complete deploy, not about the
states in between.

* **A working keystore is always there.** A keystore that is not ready until
  its DAO vote is not an outage: the previous setup keeps serving until the new
  one is ready. A keystore failure on a request path is a blip of seconds — a
  `503` the caller retries — never hours. No fallback, cached answer or wait
  loop is designed around a long keystore outage.
* **The migration ran.** Code is written and reviewed against the schema its
  own migrations produce. No check that a column, a row or a backfill is there
  yet, and no branch for a database that is half migrated.
* **Every component is on the release.** No version probe and no "is the peer
  new enough" branch where two versions meet: a deploy is full, and what must
  go first is written in the rollout order (see the section above).

A finding that only holds mid-deploy, with a keystore down for long, or with
one component left on the old version is not a finding against the code. If
the window matters, it is one line in the rollout notes.
