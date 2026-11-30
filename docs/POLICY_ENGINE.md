# The policy engine, behind the 1Click API

An agent's money moves only as its owner's rules allow. The policy engine is
what holds every move to those rules, and the 1Click API is the door agents and
apps already use. This page is how the two fit: what 1Click calls, what the
owner does on chain, and what each side adds.

The design underneath, the custody it protects and the threat model:
[ON_CHAIN_CUSTODY_DESIGN.md](ON_CHAIN_CUSTODY_DESIGN.md),
[ON_CHAIN_CUSTODY_THREAT_MODEL.md](ON_CHAIN_CUSTODY_THREAT_MODEL.md). Routes and
byte formats: [ON_CHAIN_CUSTODY.md](ON_CHAIN_CUSTODY.md).

## 1. The idea in one picture

```text
  agent / app ──► 1Click API ──► policy engine ──► chain
                  quotes          the owner's      the wallet contract executes
                  intents         policy, limits,  only with two signatures:
                  relayer         approvals,       the agent's and the engine's
                  status          freeze
                                     ▲
  owner ─────────────────────────────┘ sets the policy, approves, freezes, leaves
                                       (on chain, from the owner's own wallet)
```

* **The agent talks to 1Click only.** It asks for a quote, a swap, a transfer,
  a withdrawal to another chain, as it does today.
* **1Click asks the policy engine** before anything leaves the agent's wallet.
  The engine judges the operation by the owner's policy and, if it passes,
  adds the second signature.
* **The chain enforces it.** The agent's main balance sits in a NEAR Intents
  wallet contract that executes a request only with both signatures. Neither
  the agent, nor the engine, nor 1Click moves funds alone.
* **The owner acts from their own wallet,** on chain: the policy, approvals,
  freeze and leaving are the owner's transactions and signatures, not calls a
  service makes for them.

## 2. Roles

| Role | Holds | Does |
|---|---|---|
| Agent | its own key A | asks for operations; signs each move last, after checking it |
| Owner | their NEAR account | stores the policy, approves above the limits, freezes, leaves |
| Approvers (M of N) | their NEAR accounts | sign the exact operation above the owner's threshold |
| 1Click API | quotes, deposit addresses, a relayer | the agents' entrance; builds the route; relays |
| Policy engine | key E, in an attested enclave | judges by the policy on chain; signs only what passes |
| Wallet contract | the main balance | executes with A and E, nothing else |

## 3. One swap, through 1Click

1. **Agent → 1Click:** a swap request (token in, amount, token out, minimum
   out), signed with the agent's key A.
2. **1Click:** takes the quote and its deposit address, as today. The quote's
   recipient and refund address are the wallet contract.
3. **1Click → engine:** "prepare this operation for this wallet contract, to
   this deposit address". The engine reads the owner's policy and the wallet
   contract from the chain, checks the kind, token, amount, limits and
   receivers, and, when approvals are needed, whether they are there. It builds
   the wallet contract's request itself (one `mt_transfer` of the input to the
   deposit address) and signs its half, E.
4. **1Click → agent:** the request with E's half. The agent compares it with
   what it asked for and with the quote, and signs its half, A.
5. **1Click:** relays `w_execute_signed` with both halves (any NEAR account can
   relay; the request cannot be changed) and follows the deposit to its
   result, as today.

A transfer, a contract call and a withdrawal on NEAR are the same steps
without the quote. A refused operation stops at step 3 with the policy's
reason; an operation above the threshold waits at step 3 for the approvers.

**Nothing here is new to 1Click's own model:** the quote, the deposit address,
the relayer and the status are what it runs today. What it adds is one call to
the engine before the deposit, and handing the agent the request to sign.

## 4. What goes through the API, what goes on chain

| Action | Who | Through | Authorized by |
|---|---|---|---|
| Ask for an operation, read its status | agent | 1Click API → engine | the agent's key A |
| Sign the move | agent | 1Click API → chain | A over the exact request, plus E from the engine |
| Relay the move | 1Click (or anyone) | chain | the two signatures; the relayer adds nothing |
| Set up the wallet contract | owner | page + one transaction | the owner's NEAR key |
| Store or change the policy | owner | engine prepares the ciphertext, owner's transaction stores it | the owner's NEAR key; a locked policy also its approvers |
| Approve an operation above the limits | approvers | signature (NEP-413), or a transaction for a contract approver | each approver's NEAR account |
| Freeze, unfreeze | owner | transaction, straight to the policy contract | the owner's NEAR key |
| Leave without the engine | owner | transactions to the governance contract, then an offline tool | the owner's NEAR key, NEAR MPC |
| Read the policy and the freeze | engine | chain | — |

Everything that decides where money may go is on chain or signed by a person
in their own wallet. The API carries requests and signatures; it holds no key
and decides nothing alone.

## 5. What the engine offers 1Click

Server to server, for 1Click's backend:

| Call | Returns | Today |
|---|---|---|
| **Prepare** an operation (with the quote's deposit address for a swap) | the wallet contract's request and the engine's half, or the refusal | runs, called by the agent; a 1Click credential to add |
| **Operation status** | prepared, waiting for approvers, relayed, succeeded, failed | runs |
| **Policy, as stated** | the owner's policy text with the engine's signed statement over it, so 1Click (or the agent) can show it and know it is the one the engine judges by | runs |
| **Events** | an approval is needed, and the other wallet events, signed | runs (webhooks) |
| **Check** an operation for a wallet contract | allowed / needs approvers / refused, with the reason; nothing is signed | runs for the working balance; to add for the wallet contract |

The engine holds 1Click to the same rule as anyone: an operation counts only
with the agent's signature, and the policy is read from the chain, not taken
from the caller.

## 6. Two balances: main and working

* **Main balance, the wallet contract.** Two signatures for every move;
  NEAR and NEAR Intents, and other chains through 1Click swaps and
  withdrawals.
* **Working balance, an enclave-held account.** Signed by the engine alone,
  under the same policy and limits: one call per move and no NEAR transaction,
  for a confidential balance, EVM chains, Solana and venues. The agent moves to
  it what the work needs and returns the rest.

One policy and one set of limits cover both.

## 7. What 1Click adds

| Item | Why | Size |
|---|---|---|
| Call **prepare** before taking a deposit from a wallet contract | the move needs the engine's half | one call |
| Hand the agent the request to sign; take back its half | the agent signs last, over the exact bytes | one round trip |
| Relay `w_execute_signed` | the agent need not hold NEAR for gas | the relayer exists |
| Pass **check** results and reasons to the agent | an agent learns why it was refused | error mapping |
| **A signing standard for a contract** in `MultiPayload` (NEP-641, `w_resolve_auth`) | confidential intents and signed intents from the wallet contract, with no NEAR transaction; the wallet contract's two-key standard already implements the contract side (`verify_offchain_msg`) | 1Click and the Intents verifier |

The first four make swaps and withdrawals from the wallet contract work through
1Click. The fifth moves the confidential balance from the working account to
the wallet contract.

## 8. What already runs

* The policy engine: kinds of operation, limits per transaction and per period,
  receivers' allowlists, M-of-N approvals, freeze, a lock on the policy itself;
  the owner's exit.
* The wallet contract's two-key signing standard on the NEAR Intents wallet
  contract, the engine's side, an API and a JS SDK, and the owner's setup page,
  end to end on testnet.
* Swaps from a wallet contract through 1Click by a quote and one `mt_transfer`,
  checked on mainnet.

## 9. To agree on

| Question | Our proposal |
|---|---|
| How an agent authenticates to 1Click | by its key A, the key that signs its moves |
| Who relays and pays gas | 1Click's relayer |
| Where the spending counters live | in the engine, one set across both balances |
| One policy schema | the engine's: kinds, limits per transaction and per period, allowlists, approvals, lock, freeze |
| Errors and events | the engine's codes passed through, mapped once |
| The contract signing standard (§7, last row) | NEP-641, on 1Click's and the Intents verifier's side |
