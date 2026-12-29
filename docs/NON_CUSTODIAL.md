# Custody model

Who holds the keys, and who can move the money.

## Non-custodial schemes

OutLayer has several non-custodial schemes, and an owner chooses one per
wallet. In each of them OutLayer cannot move the funds alone; they differ in
what that rests on and in what enforces it.

| Scheme | Why OutLayer cannot move the funds alone | Enforced by |
|---|---|---|
| **On-chain custody** ([ON_CHAIN_CUSTODY.md](ON_CHAIN_CUSTODY.md)) | The main balance lies in a wallet contract that executes a request only under two signatures: the agent's own key, made from the owner's signature and kept on the agent's machine, and a key in the enclave. The enclave's key is one of two | the chain. It holds against a compromised enclave, a hostile build and the governance keys of [section 11](#governance-at-this-stage) |
| **Bound personal account** ([section 6](#6-the-four-configurations)) | The funds stay on the user's own NEAR account, under the user's own keys. The agent holds a scoped extension, and one transaction of the user ends it | the chain, for the user's keys and for ending the extension; the enclave, for what the extension may do until then |
| **The owner as approver** ([section 5](#5-making-the-owners-signature-mandatory)) | Every fund-moving operation waits for the owner's NEP-413 signature, made with a key OutLayer does not hold | the enclave, exactly; the governance keys of [section 11](#governance-at-this-stage) sit above it |

The wallet an agent gets when it registers is TEE custody: its key exists
only inside the enclave, which signs within the owner's policy, and a wallet
with no policy is unrestricted. A wallet with a registered owner also has an
exit: the owner leaves with the keys ([section 8](#8-leaving-outlayer)).

## The test

Two questions decide whether a party is a custodian of someone else's funds:

1. Does it hold the private key?
2. Can it move the balance without the owner's own signature?

For OutLayer the first answer is that wallet keys are derived inside an
enclave and never stored. One exception applies at this stage, set out in
[Governance at this stage](#governance-at-this-stage). The second answer is set by the wallet's policy,
which the owner writes and only the owner can change. This page states
precisely what each party can and cannot do, and how to configure a
wallet so that nothing moves without the owner signing it.

A wallet with on-chain custody keeps its main balance in a wallet
contract, which executes a request only under two signatures: the agent's
own key and a key in the enclave. There the enclave's key alone moves
nothing out of the wallet contract, and the enclave gives its signature only
under the wallet contract's own policy, a second policy beside the wallet's,
stored in the same contract under a key the enclave derives for it; see
[ON_CHAIN_CUSTODY.md](ON_CHAIN_CUSTODY.md).

---

## 1. No one holds a private key

A wallet's private key is never generated, stored, or transmitted. It is
derived on demand inside an Intel TDX enclave:

```
master secret (from the NEAR MPC network, never leaves the enclave)
    └── HMAC-SHA256(master, "wallet:{wallet_id}:{chain}")  →  signing key
```

Four properties follow, and each is verifiable without trusting us:

| Property | How it is enforced |
|---|---|
| The master secret is issued by the NEAR MPC network, not by OutLayer | The keystore obtains it through a chain-key derivation call to the MPC contract. The MPC network holds threshold shares; no single node can reconstruct it |
| Attested code obtains it | The keystore submits a TDX attestation quote on chain. The contract verifies the quote's signature chain up to Intel's certification service and checks the build's five measurements against the approved set. Only then does an on-chain DAO vote install the access key the keystore needs. At this stage the DAO account also carries a full-access key: see [Governance at this stage](#governance-at-this-stage) |
| The code does not export a wallet key | The enclave derives and signs. No endpoint, log path, or debug facility emits a wallet's signing key. The one endpoint that returns a private key, callable only by the coordinator, derives separate single-purpose keys under the wallet (a payment check's bearer key, the wallet's trial payment key), because handing those keys over is the product. It cannot derive the wallet's own key. The image is measured, so the code that runs is the code that was approved |
| The infrastructure operator cannot read memory | TDX encrypts enclave memory against the host. An operator can stop a machine; it cannot look inside one |

The consequence for the custody test: there is no key for OutLayer to
hand over, seize, or lose, and no version of our software that behaves
differently without a new on-chain registration that anyone can see.

The TEE key of a wallet contract is derived the same way, under the
owner's master, from the string `wallet-contract:ml-dsa-65:{wallet_id}`: an
ML-DSA-65 key. The second key of that pair is the agent's own, an ML-DSA-65 key the
agent keeps outside OutLayer.

## 2. Every master secret is issued on chain

Keys and secrets are derived from a master secret, so the question that
matters is how a master comes to exist inside an enclave. It cannot
happen quietly. Each acquisition is a public NEAR transaction:

| Master | Who signs the request | Where it is visible |
|---|---|---|
| Shared root (default wallets) | the keystore's access key on the DAO contract, calling `request_key` | a public transaction. That access key exists only because DAO members voted to install it after the contract verified the enclave's attestation quote |
| Per-customer vault master | the enclave's function-call key on **your own vault contract**, calling `request_master`, which proxies the call to the MPC contract | a public transaction **on your own account** — it appears in your vault's history, not only in ours |

Two things follow. An enclave's authority to obtain a master comes from an
on-chain vote on a verified attestation, so an unapproved build gets
nothing; at this stage the DAO account's full-access key is a second way in
(see [Governance at this stage](#governance-at-this-stage)), and its use is
equally a public transaction. And a customer running a vault does not have to take our word
for how often their root was derived: the transactions are on the
customer's own contract.

Serving is re-checked continuously, not just at issue time. Every signing
operation on a vault-scoped wallet re-reads on-chain state first — the
DAO's verified set, and whether the vault is still under enclave control
— even when the master is already in enclave memory. The moment a
customer finishes recovery, that check fails, the cached master is
evicted, and the keystore refuses to sign. The customer does not have to
ask us to stop.

To be precise about scope: deriving an individual wallet key and
decrypting an individual secret happen inside the enclave from the
master and do not each produce a transaction. What is on chain and
DAO-gated is which builds may hold a master and every event of one being
issued.

## 3. The state that governs your funds lives on chain

The things that decide what may happen to your money are contract state,
not rows in a database we control:

| What | Where it lives | Who can read it | Who can change it |
|---|---|---|---|
| Wallet policy (and a wallet contract's own) | encrypted in the NEAR contract | the enclave decrypts it; our coordinator keeps a readable copy (below) | only its controller account |
| Freeze flag | the same contract entry | anyone | only the controller |
| Secrets | encrypted in the NEAR contract, bound to an owner and a profile | only the enclave decrypts them | their owner |
| Approved builds | the DAO contract | anyone | the DAO owner, at this stage |
| Keystore registrations | the DAO contract | anyone | DAO vote |
| Vault state, exit window, recovery status | your own vault contract | anyone | you, through the parent account |

What our database holds is operational: the job queue, usage counters,
webhook records, the hash of an API key, and a readable copy of each wallet
policy. The coordinator uses that copy to show the policy to its owner and
agent, and for three narrow facts: the hashes of keys authorised for the
wallet, refund addresses for cross-chain deposits, and the approvers for
votes. No signing decision reads it. An attacker who owned that database
entirely could disrupt service and read the policies. They could not
weaken a policy, lift a spending limit, or produce a signature, because
none of those are decided there.

The enclave connects the two halves: it reads the encrypted policy
directly from the chain, decrypts it in memory the host cannot observe,
evaluates it, and only then signs. The rules are enforced by code you can
identify, over data you can read. Two things sit in between: the NEAR RPC
endpoint the enclave reads through, and, for agent custody, our coordinator,
which authenticates the agent and says which wallet a request is for.

## 4. Nothing is signed outside the policy

Every signable action is expressed as a canonical operation, hashed, and
checked against the wallet's policy **inside the enclave** before a
signature exists.

The policy lives encrypted in a NEAR smart contract, and only its
controller — the owner account that stores it — can change it, so the rules cannot be edited by our operations
team or anyone who compromises our servers. They can be read: the
coordinator keeps a readable copy (see section 3).

Two facts about the policy matter more than any other on this page:

- **The account that first stores a policy becomes its controller.** Only
  that account can update it, delete it, freeze the wallet, or unfreeze
  it. The signature we produce for a policy write is bound to the exact
  account that will send the transaction and to the policy's version, so
  the controller cannot be set to someone else by mistake or by us, and a
  signature is good for one write.
- **A locked policy is changed only with its approvers' quorum.** A policy
  with `approval.locked` makes every later write, including the one that
  clears the lock, and every delete wait for the votes of the approvers it
  names, counted against its threshold, inside the enclave. The controller
  alone can set the lock, as a tightening, and cannot lift it. The controller
  is not one of the approvers: a lock that names the controller's account
  among them is refused when it is stored. The controller freezes the wallet
  alone; under a lock that freeze is lifted only by a policy write the quorum
  approves, and the lock stays. So an organisation whose wallet is governed
  two of two cannot have one controller rewrite the policy to one of one.
- **A wallet with no policy is unrestricted.** Registration does not
  create rules. Until a policy is stored, whoever holds the API key can
  move the balance within the limits of the primitives enabled by
  default. Storing a policy is the act that creates the constraint.
- **On a wallet with no policy, the agent can store one itself.** The API
  key signs a first policy for any account it names, and that account
  becomes the controller. Such a policy can open what the default keeps
  closed, a call to the NEAR Intents contract included; a key added to the
  wallet's NEAR Intents account while it stands keeps working after the
  policy is deleted, under any policy stored later and a freeze. A deleted
  policy leaves its version on the contract (`get_wallet_policy_version`),
  and OutLayer's wallet page warns when a wallet with no policy has a
  version above zero. An owner who did not store and delete that policy
  does not fund the wallet.

The controller can also freeze the wallet by sending one transaction
directly to the contract. That path does not involve our API at all, so a
freeze works even if OutLayer is unreachable or uncooperative, and while
the contract is paused (section 11). `freeze_wallet` freezes the entry it
names. An agent with a wallet contract has two entries, the working
account's and the wallet contract's, each frozen and locked on its own:
freezing one leaves the other running. The wallet contract's entry is the one
that stops moves made with the agent's key; to stop both, the controller sends
one `freeze_wallet` action per key in one transaction, as OutLayer's site does
([ON_CHAIN_CUSTODY.md](ON_CHAIN_CUSTODY.md), section 7).

## 5. Making the owner's signature mandatory

A policy can name approvers and a threshold. When it does, every
fund-moving operation stops and waits:

```json
{
  "version": 1,
  "rules": { "limits": { "per_transaction": { "*": "..." } } },
  "approval": {
    "threshold": { "required": 1 },
    "approvers": [
      { "id": "customer.near", "role": "admin", "pubkey": "ed25519:<base58>" }
    ]
  }
}
```

Two members narrow or widen what waits. `approval.auto_up_to` names, per
window (`hourly`, `daily`, `monthly`) and token, a total that may leave
without the approvers: a native NEAR transfer, a withdrawal out of NEAR
Intents or a transfer inside it runs at once while what the
wallet already spent in that window plus this amount stays at most the entry,
and waits past it. A token other than NEAR is covered only when it leaves the
intents balance: sent from the wallet's NEAR account it is a contract call,
which always waits. NEAR on the account is `native` and NEAR inside intents is
`nep141:wrap.near`; each needs its own entry, in the limits as well. A
withdrawal of NEAR leaves the intents balance, so it is `nep141:wrap.near` —
in the token list, the limits, the counters and `auto_up_to` — whether it is
delivered as native NEAR or as wNEAR; a token list that names only `native`
does not admit it. A `delete` carries no
amount and hands the account's whole NEAR balance to its beneficiary, so under
any limit on `native` (or on `*`) it is refused. It reads the spend counters the daily limit reads, so it has
that limit's standing (see [Limits we state plainly](#11-limits-we-state-plainly)),
and when the counters cannot be read the operation waits.
`rules.addresses.unlisted: "ask"` makes a payment to an address off the
whitelist wait for the approvers, who sign over that address, instead of being
refused. Only a payment is asked about; everything else aimed off the list is
refused, asking or not:

| Aimed at an address off the list | With `unlisted: "ask"` |
|---|---|
| `transfer` (native NEAR) | waits for approval |
| `withdraw` (out of NEAR Intents) | waits for approval |
| `intents_transfer` (inside NEAR Intents) | waits for approval |
| `cross_chain_withdraw` (to another chain; its capability must be on) | waits for approval |
| `call` (a contract call, `w_execute_extension` and the accounts inside it included) | refused |
| `delete` (the beneficiary) | refused |
| `limit_order` (the recipient) | refused |
| `intents_storage_deposit` (the token contract) | refused |
| `confidential` (the recipient) | refused |
| `execution_deposit` (the OutLayer contract, for the wallet's own payment key) | refused |

A payment that asks is held to everything else first — its type, its token,
the limits — and neither rule raises a limit.

`rules.recipients` lists addresses a payment to which is not counted:
`[{"address": "0s…", "exempt": true}]`. A payment on NEAR to one (`transfer`,
`withdraw` to that account, `intents_transfer`) is outside the general limits,
the hourly count and the approval trigger. Everything else still applies:
the freeze, the kinds, the tokens, the address list, the hours and the
capabilities. A withdrawal to another chain is counted — an address names no
chain, and the same string elsewhere is another holder — and so is a call or
any other kind aimed at it: a NEP-141 token sent back from the wallet's NEAR
account is an `ft_transfer` call. An entry does not list an address: the policy
is refused when stored if it names an address the address list refuses.

`rules.execution_deposits` caps what the wallet puts on its own payment keys
to pay for calls (`POST /wallet/v1/create-payment-key`, `POST
/wallet/v1/payment-key/top-up`): per transaction, hour, day and month, per
token (`native`, `nep141:<stablecoin>`, `*`), counted apart from `limits`,
which neither count nor cap a deposit. Absent, a deposit is not capped. The
deposit is its own kind, `execution_deposit`, which a kinds list naming `call`
permits too; the keystore builds it, so it lands on the wallet's own key.
The address list judges it as a payment to the OutLayer contract.
`allowed_tokens` applies to the token it moves, it counts toward
`rate_limit.max_per_hour`, and one the approvers would have to sign is refused
(exempt it with `approval.excluded_types: ["execution_deposit"]`). While the
cap is set, a call that may pay into the OutLayer contract is refused: one whose
arguments name it as `receiver_id`, named or positional (`ft_transfer_call`,
`deposit_balance` for `attached_usd` among them, an intents `ft_withdraw`), or
the contract's `top_up_payment_key*` methods; the refusal says the owner removes
the cap to allow such a call. Without the cap such a call is judged like any
other. A call is measured by the NEAR it attaches: a token moved by
`ft_transfer` inside one is not held to the token's limits, so an owner who caps
a token restricts `call` by kind or by address. The same holds for the cap on
deposits: it is a ceiling only while calls to the token contract are closed,
or the agent sends the token to an account of its own and deposits from there.

The coordinator records every payment under its recipient as well as in the
total of the policy that judged it, whatever the rules say (a wallet contract's
policy keeps totals of its own); the enclave takes the payments to
exempt addresses off the totals before it compares them with a limit or with
`auto_up_to`. So making an address exempt frees what was paid to it earlier in
the window, and dropping the exemption counts it again. The breakdown is the
coordinator's counter, with the standing of the daily limit (see
[Limits we state plainly](#11-limits-we-state-plainly)); when it cannot be read,
nothing is taken off the totals. The `usage` a policy read returns is the gross
total.

With this policy in place:

- An API key can **propose** a transfer. The response is a pending
  approval, not a transaction.
- The approver signs `approve:{approval_id}:{wallet_pubkey}:{request_hash}:{valid_until}`
  as a NEP-413 message with their own wallet. `valid_until` is the end of
  the approval, 24 hours after it was opened.
- The enclave re-derives `request_hash` from the stored canonical
  operation and verifies the signature itself, and counts no vote from
  `valid_until` on. Our coordinator transports the approver's signature; it
  cannot forge one, re-bind it to a different operation, or use it after
  its approval has ended. What the approval then covers depends on who
  builds the signed message: see the intents operations under
  [Limits we state plainly](#11-limits-we-state-plainly).
- Only then does a signature over the transaction come into existence.

So the owner's signature is not a courtesy step in a user interface. It
is a precondition enforced by measured code, using the public key pinned
in the on-chain policy. An approver entry without a `pubkey` accepts any
full-access key of that account, which the enclave checks on chain.

This configuration cannot carry `approval.locked`: a lock refuses the account
that stores it as an approver. To have both, approve from a second account
that holds none of the controller's keys.

## 6. The four configurations

| Configuration | Who holds the API credential | Who can move funds | What OutLayer can do alone |
|---|---|---|---|
| **Default, no policy** | whoever registered the wallet | that credential holder, unrestricted | nothing outside the primitives, but the rules are empty — do not run value on this |
| **Policy, no approvers** | the operator of the agent | the credential holder, within the owner's limits, whitelists and caps | nothing outside the policy; the controller can freeze on chain at any time |
| **Policy with the owner as approver** (never under a lock) | may be the platform or the agent | **no one without the owner's NEP-413 signature** | nothing; a proposal without the owner's signature never becomes a transaction |
| **Bound personal account** | the agent holds only a scoped extension | the account holder, always | nothing; the account's own keys stay with its holder, and the extension is revoked in one transaction |

These describe who may authorise a transaction. The last column holds for
operations the enclave builds itself; the five intents operations in
section 11 rely on the coordinator for the message they sign, and the
governance keys in section 11 sit outside this table. The next two
sections are about where the root itself lives and how its owner takes it
out, which is a separate choice.

> Availability: all four configurations and per-customer vaults are live
> on mainnet.

## 7. Per-customer vaults: your own custody root

By default a wallet's keys descend from a shared root held by
DAO-approved enclaves. Convenient, and sufficient when the policy already
prevents unilateral movement. Its owner can still leave with the keys: a
NEAR account that registers in the keystore DAO owns its wallets'
master, an escrow of it sits in the DAO contract, and after a wait the
owner chose the account claims it — section 8. What that exit keeps is a
dependence on the DAO contract's code, which an upgrade could change
after the governance delay.

A vault removes that too. You deploy a small contract on an account you
create, and that contract becomes the issuer of your master secret:

| Property | What enforces it |
|---|---|
| The vault has no full-access key from the moment it is deployed | It is created in a single atomic transaction; its only key is a function-call key restricted to the MPC derivation call. That key cannot add keys, deploy code, or call anything else |
| The code is a version the DAO approved | The contract is referenced by hash as a published global contract. `outlayer vault verify <vault_id>` runs five independent on-chain checks, including that the hash is on the DAO's whitelist and that no unexpected access key exists |
| Your master is derived through the MPC network from **your** account | The derivation is a transaction on your vault, so its identity, and every issuance of it, are yours to audit |
| You can take it over unilaterally | Your parent account starts recovery; after an exit window you chose at deployment, `finalize_recovery` deletes every OutLayer key and installs your key as the vault's only full-access key |
| You can take it over if we stop | If the DAO declares cessation, the same recovery opens on a fixed delay without any further action from us |

The trade-off is stated plainly on the vaults documentation: the
vault's parent can take the keys of the vault's wallets whenever it
chooses, and OutLayer does not protect the vault's users from that.
That is the escape hatch working as designed; whoever deposits into a
vault's wallet trusts its parent as a custodian.

## 8. Leaving OutLayer

A sovereignty claim is only worth what the exit procedure is worth, so
ours are published as operational runbooks rather than promises. There
are two, and a wallet does not need a vault to have one:

- the **owner exit**, for any wallet whose owner is a NEAR account
  registered in the keystore DAO — one transaction to set up, 24–48 hours
  to leave, the wallets' keys: [`OWNER_EXIT.md`](OWNER_EXIT.md);
- the **vault exit**, for wallets and secrets under a vault of your own —
  the keys and the secrets, under code no upgrade reaches:
  [`LEAVING_OUTLAYER.md`](LEAVING_OUTLAYER.md).

[`EXITS.md`](EXITS.md) sets the two side by side.

After running either you sign for the same wallet addresses with a key you
re-derive locally; after a vault's you also decrypt the secrets bound to
the vault locally. Nothing changes address, and no value has to be moved to a new
wallet first. What you give up for those wallets is everything that is
OutLayer: API keys, policies, our execution layer.

Neither requires cooperation from us — not our API, not our dashboard, not
our consent. The contract checks that the caller is the account that owns
the exit and that the time window has elapsed — and, for an owner who
named exit approvers, that their quorum agreed; those are the only
conditions.
We cannot cancel a recovery in progress. The runbook also lists what to
store offline beforehand, because a few identifiers (the vault id, the
wallet ids, the MPC verification key) are returned once and are needed to
re-derive specific keys later.

## 9. If you are a platform building on OutLayer

A platform that holds one credential covering every customer wallet is a
custodian of those wallets, whatever the infrastructure underneath is
capable of. The infrastructure does not make that determination; the
configuration does. Three patterns avoid it:

**Customer holds the credential.** Derive the wallet through us and hand
the credential to the customer at creation. The customer calls our API
directly, so your platform is never in the signing path and stores
nothing that can move funds. Best when the customer operates the agent
themselves.

**Platform proposes, customer signs.** The platform keeps a credential
for orchestration and the customer is the approver with a threshold of
one. The platform can assemble and submit work; it cannot complete a
transfer. Best when the platform drives the workflow but must not have
independent control.

**Customer's own account, scoped extension.** The customer's existing
NEAR account keeps its own keys and grants a revocable, policy-bounded
extension to the agent's executor. Best when the customer already holds a
wallet and wants to keep signing with it.

For escrow, hold the funds in an on-chain contract rather than in a
platform wallet. Funds locked by contract rules are not held by anyone,
and the release condition is public. If the release decision needs
judgement rather than a rule, the deciding code can itself run as an
attested OutLayer application: its build is measured, its key exists only
inside the enclave, and every decision carries a TEE attestation. The
decision is then made by code both parties can inspect, not by an
employee of the platform.

**On delegation.** An agent that transacts while its owner is asleep
needs delegated authority by definition. The useful question is not
whether delegation exists but how tightly it is bounded and who can
revoke it. A policy sets per-transaction and cumulative caps, restricts
recipients to a whitelist, limits which primitives are available at all,
and can require the owner's signature above a threshold while allowing
small routine actions to proceed. The owner can tighten or freeze it on
chain without asking anyone. That is a materially different arrangement
from one credential with unrestricted authority over every wallet, and it
is the arrangement we recommend designing toward.

## 10. What you can verify yourself

Nothing on this page asks for trust in a statement by OutLayer:

| Claim | How to check it |
|---|---|
| The wallet's policy is what you wrote | Read the entry in the contract; the ciphertext is public and only the enclave holds the decryption key |
| You are the controller | The controller account is stored with the entry and is what the contract checks on every update, freeze, and delete |
| The keystore is an approved build | Registrations, measurements, and the DAO's votes are on-chain records |
| Your master was issued only when you expect | Every issuance is a transaction; for a vault, it is a transaction on your own contract |
| A specific execution ran in a real enclave | Each call has an attestation containing the TDX quote, verifiable against Intel's certification service |
| The vault is intact and locked | `outlayer vault verify <vault_id>` runs five independent on-chain checks |


### Verifying the code itself

The chain records which build is approved. These steps tie that record
back to source you can read:

| Step | What it proves |
|---|---|
| Release published on GitHub with Sigstore certification | the binary was built by CI from the exact source at that tag; a substituted binary fails the signature |
| Rebuild from that tag | you can compare hashes yourself rather than trusting the published artifact |
| Five TDX measurements (MRTD, RTMR0-3) | firmware, kernel, application and runtime of the enclave that ran, not just the application layer — a debug image with a shell enabled fails even when the application matches |
| The on-chain approved list | the measurements of the enclave that signed for you are on a public, DAO-gated allowlist |
| Per-execution attestation | the TDX quote for that specific call, signed up to Intel's certification chain |
| `outlayer-verify` | an open-source binary that re-runs these checks on your own machine. Intel's root certificate is compiled into it, so a chain that does not end at Intel fails regardless of what we serve. It needs no account, no API key and no key material |

The full walkthrough, including both deployment methods and the
registration flow, is at https://app.outlayer.ai/docs/trust-verification.

## 11. Limits we state plainly

- **A wallet with no policy is unrestricted.** This is the single most
  important sentence on this page. Store a policy before funding a wallet.
- **Five intents operations carry a residual trust in our coordinator.**
  For transfers, contract calls, withdrawals to a NEAR account and intents
  transfers, the enclave builds the signed message from the approved
  operation, so what is signed is exactly what was approved. For swaps,
  cross-chain withdrawals, confidential-intents operations (shield,
  unshield, transfer, withdraw, swap), limit orders and payment checks, the
  coordinator supplies the intents message: the route and deposit address
  come from a third-party solver at execution time, and a payment check's
  receiving account is named by the coordinator. The
  enclave checks the policy, per-transaction caps and approvals against the
  token and amount the operation declares, pins the message to an intents
  verifier (`intents.near` or `intents.far`), and signs the message as
  supplied, without parsing it. A compromised coordinator could therefore
  have the enclave sign a different intent for a wallet on which these
  operations are enabled. All five are denied by default once a policy is
  stored; a wallet with no policy allows them.
- **Cumulative limits are best-effort under concurrency.** Daily, hourly
  and monthly caps are counted outside the enclave, so a burst of
  simultaneous requests can overshoot one. Per-transaction limits,
  multisig and freeze are enforced inside the enclave and are exact.
- **An approval is good for its day, not for one signature.** The enclave
  counts the approvers' votes until the approval's `valid_until`, 24 hours
  after it was opened. Within that day a compromised coordinator could
  present the same votes again and have the same approved operation (same
  receiver, same amount) signed more than once, each time within the
  per-transaction cap. After `valid_until`, by the enclave's clock (which its
  host supplies), the votes count for nothing. A
  wallet contract's operation moves once: within its approval the enclave
  gives its half for each request the agent asks for under it, the agent
  signs one request for an operation, and the contract takes each request's
  nonce once.
- **A contract pause blocks storing a policy and unfreezing, not freezing.**
  The contract owner can pause the contract; while it is paused,
  `store_wallet_policy` and `unfreeze_wallet` fail, but `freeze_wallet`
  works: a pause never takes the owner's emergency stop away. The enclave
  does not read the pause, so signing continues.
- **We can refuse service.** An operator can stop executing or shut down
  infrastructure. Outside the governance keys below it cannot move funds,
  and with a vault it cannot prevent you from taking over your own keys.

### Governance at this stage

While volumes are small, governance runs on single keys held by OutLayer.
Every use of them is a public NEAR transaction.

- **The DAO account carries a full-access key.** `dao.outlayer.near` holds
  one full-access key besides the keystore keys installed by vote. A
  transaction signed with it passes the `request_key` check, so its holder
  can obtain the shared master secret outside any enclave.
- **One account approves builds.** Enclave measurements are approved by
  the DAO owner alone, and the DAO has one member.
- **Contracts upgrade by key.** The policy contract (`outlayer.near`) and
  the DAO contract are each redeployed with a full-access key, without a
  vote or a delay. A redeploy of the policy contract can rewrite or remove
  any stored policy. The worker registration contract
  (`worker.outlayer.near`) holds no full-access key and upgrades only
  through a DAO proposal.

Before significant funds go through, these move to the DAO: the
full-access keys are removed, measurement approval, membership changes and
contract upgrades go to a vote, and the DAO takes independent members.
