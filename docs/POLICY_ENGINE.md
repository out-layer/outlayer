# The policy engine

An agent acts on its own, around the clock, on input nobody reviewed. The
policy engine holds every move of its money to the rules its owner set: what
kinds of operation, which tokens, how much per transaction and per period, to
whom, and what needs a person's approval. Part 1 is the engine. Part 2 is how
it runs inside the 1Click API.

The design underneath: [ON_CHAIN_CUSTODY_DESIGN.md](ON_CHAIN_CUSTODY_DESIGN.md).
The threat model: [ON_CHAIN_CUSTODY_THREAT_MODEL.md](ON_CHAIN_CUSTODY_THREAT_MODEL.md).
Routes and byte formats: [ON_CHAIN_CUSTODY.md](ON_CHAIN_CUSTODY.md).

---

# Part 1. The engine

## 1. What it protects

| Balance | Where | Signed by |
|---|---|---|
| **Main** | the agent's NEAR Intents wallet contract | the agent's key **and** the engine's key; the contract executes only with both |
| **Working** | an account whose key the engine's enclave holds | the engine alone |

The main balance holds the agent's funds. The working balance is for work that
needs no NEAR transaction per move or another chain directly: a confidential
balance, EVM chains, Solana, trading venues. The agent moves to it what the
work needs and returns the rest.

Each balance has its own policy, and the owner writes both. The wallet
contract's policy governs what the engine co-signs from the main balance; the
agent's policy governs what the engine signs for the working account alone.
Each has its own limits, counters, approvers, lock and freeze, and nothing
links the two: freezing or locking one leaves the other as it was. The
owner's page writes the same approvers and lock into both, stores them
together, and freezes and unfreezes both in one transaction.
Below the page a locked policy must name the owner's exit approvers in
force, so two locked policies stored together have the same approvers;
nothing makes both locked.

## 2. The policy

| Rule | What the owner sets |
|---|---|
| Kinds | transfer, contract call, swap, withdrawal to another chain |
| Tokens | which tokens each kind may move |
| Limits | per transaction, and per hour, day and month, per token |
| Money for calls | what the agent may put on its own payment keys, per transaction and per hour, day and month, apart from the limits |
| Receivers | an allowlist or a blocklist; a payment on NEAR to an address marked exempt is not counted in the limits |
| Approvals | M of N approvers sign the exact operation above an amount; an amount per period runs without them; a payment to an unlisted address can wait for them instead of being refused |
| Lock | a change of the policy, the lifting of a freeze and the owner's exit need the same approvers, of whom the owner is not one (checked when the lock is stored) |
| Freeze | one transaction from the owner stops new operations at once; under a lock it is lifted only by a policy change the approvers approve, and the lock stays. Each policy has its own: `freeze_wallet` freezes the entry it names. The wallet contract's (`contract_policy_pubkey`) stops what leaves the wallet contract, the agent's stops the working account; freezing one leaves the other running. The site's freeze on Wallets freezes both in one transaction; from anywhere else, one `freeze_wallet` action per key in one transaction. If the agent's key may have leaked, the wallet contract's freeze is the one that stops moves made with it |

Both policies live on NEAR, in the policy contract, each under its own key:
the agent's under the working account's key, the wallet contract's under a key
the engine derives for it. Each is stored by the owner's account and changed by
no one else; the owner stores both in one transaction, two actions that apply
together or not at all. The engine reads the policy an operation falls under
from the chain before it signs: an operation from the wallet contract by the
wallet contract's policy, an operation of the working account by the agent's.
The engine serves a wallet contract only under a policy the wallet's exit
owner stored: stored by any other account, every operation of the wallet
contract answers `403 policy_denied`. The agent's policy is enforced whoever
stored it. A wallet contract with no policy of its own is judged by the
built-in default, never by the agent's policy: every operation but a call to
the intents contract, with no limit. At the start the agent holds no money
and the owner is not asked; the owner sets both policies when the agent gets
money, and the site says so where a wallet contract is funded and where its
setup ends.

A move from the wallet contract to the working account is held to the wallet
contract's policy: its limits are what may leave the main balance. The agent's
policy can mark the wallet contract exempt, so that returning money is never
stopped by the working account's limits. The return is still held to the
agent's token list: under the site's protected start, NEAR and the tokens with
a limit row, so a token without one cannot be returned until the owner adds a
row. A token on the working account's NEAR account (outside NEAR Intents)
returns by an `ft_transfer` call, which is counted and needs calls allowed.

Money the agent puts on its own payment keys to pay for calls is its own kind
of operation, `execution_deposit`. The enclave builds its transaction: the
OutLayer contract is its own, the stablecoin is the one that contract names,
the swap account for NEAR is fixed in its code, and the key credited is the
agent's own. It is held to `rules.execution_deposits` and not to the limits,
which neither count it nor cap it; without that rule it is not capped. A kinds
list that names `call` or `execution_deposit` permits it, the token list
applies to the token it moves, and the address list judges it as a payment to
the OutLayer contract: a whitelist has to name that contract, a blacklist that
names it refuses it. It counts toward the hourly number of
transactions. A deposit the approvers would have to sign is refused: a payment
key is not funded through an approval, and the owner exempts deposits with
`approval.excluded_types: ["execution_deposit"]`.

While a policy sets `rules.execution_deposits`, a contract call that may pay
into the OutLayer contract is refused, so that the cap cannot be stepped
around: a call whose arguments name the contract as `receiver_id` (an
`ft_transfer_call` of any token, `deposit_balance` for `attached_usd` among
them, or an intents `ft_withdraw`), in named or positional form, and the
contract's own `top_up_payment_key*` methods. An owner who wants such calls
removes the cap. Without it they are judged like any other call. A contract
call is measured by the NEAR it attaches, so a token moved inside one
(`ft_transfer`) is not held to that token's limits: an owner who caps a token
restricts calls by kind or by address. The same holds for a deposit made in
two steps, through an account the agent controls: the cap on execution
deposits is a ceiling only while calls to the token contract are closed, by
a kinds list that names `execution_deposit` without `call` or by an address
whitelist without the token contract. It never covers the wallet contract's
calls, which its own policy judges, a `request_execution` with NEAR attached,
held to the NEAR limits, or an open `intents_call`, which hands the intents
balance over.

## 3. Roles

| Role | Holds | Does |
|---|---|---|
| Agent | its own key | asks for operations; signs each move last, after checking it |
| Owner | their NEAR account | sets up the wallet, stores the policy, approves, freezes, leaves |
| Approvers | their NEAR accounts | sign the exact operation above the owner's threshold |
| Policy engine | its key, in an attested enclave | judges by the policy; signs only what passes |
| Wallet contract | the main balance | executes with both signatures and nothing else |

## 4. One operation

1. **Prepare.** The agent asks for an operation, signed with its key. The
   engine reads the policy and the wallet contract from the chain, judges the
   operation, and, if it passes, builds the wallet contract's request itself
   and signs its half. Above the threshold it waits for the approvers first;
   outside the policy it refuses with the reason.
2. **Sign.** The agent compares the request with what it asked for and adds
   its half.
3. **Submit.** Any NEAR account sends the request with both halves to the
   wallet contract. Nobody can change it on the way.

A wallet has one prepared operation at a time. For a swap or a withdrawal to
another chain, the request funds a 1Click quote: one `mt_transfer` of the input
to the quote's deposit address.

## 5. What the owner and approvers sign

| Action | Signed by | Form |
|---|---|---|
| Set up the wallet contract | owner | one message (the agent's key follows from it) and one transaction |
| Store or change a policy | owner; a locked policy also its approvers | a transaction carrying the policy, encrypted for the engine; both policies in one transaction, one action each |
| Approve an operation above the limits | each approver | a signed message (NEP-413) over the exact operation and the key of the policy it falls under, or a transaction for an approver that is a contract |
| Freeze | owner | a transaction to the policy contract: one `freeze_wallet` action per policy it stops |
| Unfreeze | owner (`unfreeze_wallet`); under a lock, the owner files a policy write with `unfreeze` and that policy's `policy_of` that its approvers' quorum approved | a transaction to the policy contract |
| Leave without the engine | owner | transactions to the governance contract; then an offline tool signs with both keys |

Every one of them is signed in the signer's own wallet. The engine holds no
key of the owner's or the approvers'.

## 6. What the engine offers

| Call | Returns |
|---|---|
| **Prepare** an operation | the wallet contract's request and the engine's half, a wait for approvers, or the refusal |
| **Status** of an operation | prepared, waiting for approvers, sent, succeeded, failed, closed |
| **Check** an operation | allowed, needs approvers or refused, with the reason; nothing signed (the working balance today; the wallet contract to add) |
| **Policy, as stated** | the policy text with the engine's signed statement over it |
| **Events** | an approval is needed, and the wallet's other events, signed |

## 7. What runs today

The engine with all the rules above and the owner's exit; the wallet
contract's two-key ML-DSA-65 signing standard on the NEAR Intents wallet contract; an
API, a JS SDK and the owner's setup page, end to end on testnet. NEAR Intents
is on mainnet only, so a swap from a wallet contract (a 1Click quote and one
`mt_transfer`) runs there.

---

# Part 2. Inside the 1Click API

## 8. 1Click's own pattern

The 1Click API already works in three steps:

1. **`/v0/generate-intent`** checks the target state and the caller's right to
   act, and returns an unsigned payload.
2. The user signs it in their own wallet.
3. **`/v0/submit-intent`** checks the signature and executes.

The policy engine fits into steps 1 and 3. Agents and apps keep one entrance,
the 1Click API, and see the engine only through its answers.

## 9. A move from the wallet contract, in 1Click's steps

| 1Click step | What happens |
|---|---|
| `/v0/quote` | as today; the quote's recipient and refund address are the wallet contract |
| `/v0/generate-intent` for a wallet contract | 1Click asks the engine to **prepare** the operation with the quote's deposit address; the engine judges it and returns the request with its half; 1Click returns the request as the payload to sign |
| the agent signs | the agent's key signs the request, last |
| `/v0/submit-intent` | 1Click joins the two halves and sends the request to the wallet contract |
| `/v0/status` | as today |

A transfer, a contract call or a withdrawal on NEAR is the same, without the
quote. A refusal comes back from `generate-intent` with the policy's reason; an
operation above the threshold comes back as waiting for the approvers.

## 10. The owner's and approvers' actions, in the same steps

Each action of section 5 is a payload to sign, so 1Click can offer it the same
way: `generate-intent` returns the transaction or the message, the owner or the
approver signs it in their wallet, `submit-intent` sends it.

| Action | Payload |
|---|---|
| Store or change the policy | the `store_wallet_policy` transaction, with the policy the engine encrypted and stated |
| Approve | the NEP-413 message over the exact operation |
| Freeze, unfreeze | the transaction to the policy contract |
| Set up | the setup message, then the transaction that creates the wallet contract |

The owner's exit stays on chain, with NEAR and NEAR MPC: it works with no
service at all.

## 11. What 1Click adds

| Item | What it is |
|---|---|
| A wallet contract as a signer | `generate-intent` and `submit-intent` for a signer that is a wallet contract: the payload is the wallet contract's request, the signature has two halves |
| One call to the engine in `generate-intent` | **prepare**, with the quote's deposit address |
| Sending the request | `submit-intent` calls `w_execute_signed` on the wallet contract |
| Request types for the owner and approvers | section 10, if 1Click offers those actions in its API |
| Passing the engine's answers through | the refusal reasons, the wait for approvers, the statuses |
| A contract signing standard in `MultiPayload` (NEP-641, `w_resolve_auth`) | signed intents and confidential intents from the wallet contract with no NEAR transaction; the wallet contract's two-key ML-DSA-65 standard already implements the contract side |

## 12. To agree on

| Question | Our proposal |
|---|---|
| How an agent authenticates to 1Click | by its key, the key that signs its moves |
| Where the spending counters live | in the engine, one set per policy |
| One policy schema | the engine's (section 2) |
| Errors and events | the engine's codes passed through, mapped once |
| The contract signing standard (section 11, last row) | NEP-641, on 1Click's and the Intents verifier's side |
