# Agent On-chain custody: the design

Agent On-chain custody keeps an AI agent's balance in the NEAR Intents wallet
contract, under a pair of keys: the agent's and one held in OutLayer's
enclave (Intel TDX). The chain requires both signatures on every move. The
enclave signs only an operation the wallet contract's own policy
(`wallet_contract`) allows, and the agent signs last; the agent's working
account is judged by the agent's policy (`agent`). Neither key moves anything alone, and neither does OutLayer, the agent's
machine or NEAR MPC.

It is built from parts that already exist, used the way their authors meant
them to be used: the wallet contract with one added signing standard, a
deterministic account (NEP-616), a global contract named by its code hash,
and the 1Click API as it is.

This page is the design and its reasons. Routes, byte formats and the setup
are in the reference: [ON_CHAIN_CUSTODY.md](ON_CHAIN_CUSTODY.md).

![Agent On-chain custody: the agent with its wallet contract, and OutLayer's enclave](images/on-chain-custody.svg)

## 1. What a contract that holds an agent's funds has to do

An agent acts on its own, around the clock, on input nobody reviewed. The
account that holds its money has to meet five requirements at once:

| # | Requirement | Where it is met |
|---|---|---|
| 1 | The chain itself refuses a move that two independent parties did not sign | [section 2](#2-the-wallet-contract-used-as-designed) |
| 2 | The party that checks the policy moves nothing alone | [section 3](#3-two-keys-and-where-each-comes-from) |
| 3 | The network that derives keys moves nothing alone | [section 3](#3-two-keys-and-where-each-comes-from) |
| 4 | The owner acts alone when the provider is gone | [section 7](#7-leaving-without-outlayer) |
| 5 | No new stateful code sits under the funds | [section 2](#2-the-wallet-contract-used-as-designed) |

## 2. The wallet contract, used as designed

The account is an instance of the NEAR Intents wallet contract
([`near/intents`, `contracts/wallet`](https://github.com/near/intents/tree/main/contracts/wallet)).
Nothing in the contract's core is changed. Each of its design choices is taken
at its word:

- **One more signing standard.** The contract is built so that "additional
  variants can be implemented by anyone", each deployed as its own global
  contract. Agent On-chain custody adds one: `wallet-two-key-ml-dsa-65`
  ([`contracts/wallet/signatures/two-key-ml-dsa-65`](https://github.com/out-layer/intents/tree/d2e004de9c5bfbb9f5e2a01bdd17127a3620c405/contracts/wallet/signatures/two-key-ml-dsa-65)),
  an implementation of `SignatureSchema` behind the `wallet!` macro. Its
  public key is the pair `hash(A) ‖ hash(E)` of two ML-DSA-65 keys, each
  hashed as NEAR hashes an ML-DSA-65 access key (NEP-645); its proof is two
  signatures over the request's hash, each beside its public key, the agent's
  under the prefix `NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/AGENT` and the enclave's
  under `NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/TEE`, verified by the chain's own
  `ml_dsa_verify`. A signature of one role is never valid for the other, a key
  is taken only when it hashes to its half of the pair, and a pair of equal
  hashes is refused. It is signature verification with no state, no clock and
  no queue: the whole of what a reviewer reads beyond the core.
- **Post-quantum signatures.** ML-DSA-65 (FIPS 204) is the signature NEAR
  itself takes for an access key. Every move out of the wallet contract needs
  one by the agent's key, so a quantum computer that breaks the enclave's key
  still moves nothing; the conditions are in
  [ON_CHAIN_CUSTODY.md](ON_CHAIN_CUSTODY.md#post-quantum-signatures).
- **A public key that cannot be changed.** The wallet contract fixes its
  public key at the first initialization. With the pair as that key, on an account
  with no access key, "both must sign" is a permanent rule of the account,
  not a setting.
- **A deterministic account (NEP-616), by default.** The address is `0s…`,
  derived from the `StateInit`: the code hash of the build and the first state
  with the pair. It commits to both, so the address alone says which code runs
  and whose keys it answers to. One `DeterministicStateInit` action creates
  it, and anyone can send that action: no factory, no deploy by the owner, and
  no access key on the account at any moment of its life.
- **A zero-balance account.** A fresh `0s…` wallet contract takes 265 bytes of
  the 770 the protocol stores for free, so the account needs no NEAR to exist.
- **Or an account with a name.** The same contract and the same pair install
  on a named account when the owner wants one: a sub-account of the owner's,
  left with no access key, or the owner's own account, for an owner who wants
  the agent to act under that name; there the owner's keys stay above the
  contract. The choice is the owner's, at setup; the
  two signatures are the same in each.
- **Nonces as the contract recommends.** The contract keeps "double-timeout
  window" nonces in a bitmap and recommends that a single signer generate
  them incrementally. The coordinator gives a wallet's requests consecutive
  nonces, so 32 requests share one 8-byte entry, and the contract's own
  rotation drops them after two timeouts. The state stays inside the
  zero-balance limit under an agent's ordinary load.
- **A permissionless relayer.** A signed request is executed by whoever
  delivers it. The agent's working account relays and pays the gas; the
  wallet contract itself holds the balance and nothing else.
- **Extensions have full control, so there are none.** The contract's README
  says an extension controls the instance. The enclave therefore never signs
  the addition of an extension, and signs for no wallet contract that has one.
- **A global contract by its code hash.** The account names its code by hash,
  so the installing transaction carries no code, and a keyless account stays
  on that code for good. The keystore DAO (`dao.outlayer.near`; `dao.outlayer.testnet` on testnet) approves
  builds by that hash, and the
  enclave reads the account's hash from the chain before every signature.

On chain, the new code under the funds is the signing standard. There is no
contract of OutLayer's on the path of the money, and none that OutLayer can
upgrade.

## 3. Two keys, and where each comes from

| Key | Where it comes from | Who can make it |
|---|---|---|
| A, the agent's | an ML-DSA-65 key. One NEP-413 signature of the owner's full-access key over a fixed message that names the owner and the wallet; the key's seed is an HMAC of that signature | the owner, in their own wallet, at any time, with the same key of their account that signed at setup. The enclave never sees it |
| E, the enclave's | an ML-DSA-65 key, derived inside the enclave from the owner's master and the wallet's id, at the moment of signing; kept only in the enclave's memory | the enclave; the owner after an exit |

The two keys have different origins on purpose. A comes from the owner's own
key and passes through no service: the owner's page seals it to the agent
with X-Wing (ML-KEM-768 and X25519), and the API carries a ciphertext it
cannot open. The owner's key is an Ed25519 key, whose signatures are
deterministic, so the owner's wallet makes the same signature again and the
agent's key needs no backup. E follows from the owner's master. NEAR MPC
issues the master secret behind it only to an enclave whose attested build the
keystore DAO approved, through the DAO's contract. The two are the agent signer and the TEE
signer of every request.

What each party can do alone:

| Party | Alone it can | Alone it cannot |
|---|---|---|
| Agent (A) | ask for an operation | move anything: E is required, and the enclave gives it under the policy |
| Enclave (E) | refuse | move anything out of the wallet contract: A is required |
| Coordinator / API | carry and relay | sign either half, or ask in the agent's name |
| NEAR MPC | reach E, through the master | reach A; move anything in the wallet contract |
| Owner account | store the policies, freeze, approve while the policy is not locked; hold both keys after an exit | — |
| Wallet contract | — | execute without both signatures |

## 4. One operation

![One operation: the enclave signs what the policy allows, the agent signs last](images/on-chain-custody-operation.svg)

Three rules make this more than "two signatures":

- **The enclave builds the request; it never signs one it is handed.** The
  agent signs an operation ("transfer this much to that account", "swap", "call
  this method"). The enclave turns it into the wallet contract's request
  itself: one promise to another account, with one function call or one
  transfer. No route takes a request to sign as it is, a second promise, or
  one of the wallet contract's own operations.
- **The enclave reads the chain before every signature.** The account runs an
  approved build, its pair holds this wallet's enclave key, it has no
  extension and it accepts signatures. The link between a wallet and its
  wallet contract is this check, not a database row.
- **The agent signs last.** The enclave's half exists only for an operation
  that passed the policy and its approvals, and the agent compares the request
  with what it asked for before it signs. A refused or a waiting operation
  leaves no half of a move anywhere.

## 5. The owner's policies

An agent with a wallet contract has two policies, both the owner's, stored on
NEAR by the owner account and changed by no one else. The wallet contract's
policy is stored in the policy contract (`outlayer.near`) under a key the
enclave derives for it; the enclave reads it from the chain before it gives
its half, and holds every operation of the wallet contract to it. The
working account's policy is stored there under the working account's own key
and governs what the enclave signs for that account alone. Each policy has
the same rules:

| Rule | What the owner sets |
|---|---|
| What the agent may do at all | the kinds of operation: transfer, contract call, swap, withdrawal to another chain |
| Limits | per transaction and per period (hour, day and month), per token |
| Addresses | an allowlist or a blocklist of receivers |
| Approvals | M of N approvers sign the exact operation in their own wallets; an amount per period goes out without them, and a payment to an address off the allowlist can wait for them instead of being refused |
| Lock | a change of the policy, lifting the owner's freeze and an exit need the same approvers; the account that stores the policy is not one of them |
| Freeze | one transaction from the owner straight to the contract stops new requests at once; under a lock only that policy's approvers' quorum lifts it, with a policy write carrying `unfreeze` and that policy's `policy_of` |

Each policy has its own version, limits and counters, approvers, lock and
freeze, and an approver's vote is bound to the key of the policy it is about.
Nothing links the two entries: `freeze_wallet` freezes the entry it names,
and each is locked or unlocked on its own. The wallet contract's entry
(`contract_policy_pubkey`) stops what leaves the wallet contract; the agent's
entry stops the working account; freezing one leaves the other running. If
the agent's key may have leaked, the wallet contract's entry is the one that
stops moves made with that key. The owner is responsible for freezing both:
from anywhere but the site, with one `freeze_wallet` action per key in one
transaction.
The owner stores both in one NEAR transaction of two `store_wallet_policy`
actions, which apply together or not at all. OutLayer's site writes the same
approvers and lock into both and freezes and unfreezes both in one
transaction. Below the site, only a locked policy is held to the others: the
keystore signs it only with the owner's exit approvers and threshold in
force, so two locked policies stored together have the same approvers;
whether each is locked is its own write. A wallet contract with
no policy of its own is judged by the built-in default: every operation but
a call to the intents contract. At the start the agent holds no money and
the owner is not asked; the owner sets both policies when the agent gets
money, and the site says so where a wallet contract is funded and where its
setup ends. The wallet contract's policy must be stored by the wallet's exit
owner: stored by any other account, every operation of the wallet contract
answers `403 policy_denied`; the working account's policy is enforced
whoever stored it. An agent can ask for anything; what
is outside the policy is never signed, however the request is worded.

The cost of two policies: the lock is equal across them only because the
site writes it so. With the working account's policy
unlocked and the wallet contract's locked, a thief of the owner's key
rewrites the working account's policy and reaches the working account's
balance plus what the wallet contract's policy lets move to it per period.

## 6. What a compromise reaches

| What is compromised | What it reaches in the wallet contract |
|---|---|
| The enclave's memory | E, and no signature of the agent: nothing moves. The agent signs last, so no signed half of a refused move exists to be found |
| OutLayer's governance: a hostile build or upgrade | E at most, and still no move without the agent's signature |
| The coordinator | no key and no move; the enclave verifies the agent's signature and reads the wallet contract itself |
| The agent's machine | A. Every operation still passes the enclave's policy; the owner freezes both policies, and the wallet contract's freeze is the one that stops moves made with A |
| A prompt injection into the agent | an operation request, which the enclave judges by the policy |
| The owner's key, under a locked policy | on a wallet contract account with no access key, what the wallet contract's policy allows per period: a change of the policy, its unlock, lifting a freeze and an exit need the approvers' quorum. A thief can freeze again, which leaves the funds safe but stuck. A wallet contract on the owner's own account is under that account's keys. Without a lock the owner's key is the whole authority over the policy; the threat model, sections 2.7 and 2.8, compares the lock with a delay on the owner's actions |
| NEAR MPC | E, through the master; not A, which comes from the owner's own signature. Nothing moves |

On a wallet contract account with no access key (the `0s…` default and a
sub-account the setup made), nothing leaves the wallet contract without both
signatures, and the enclave gives its own only to an operation the wallet
contract's policy allows. None of the systems on the list moves funds alone,
the network that derives keys included.

## 7. Leaving without OutLayer

The owner leaves alone, holding both keys of every wallet contract they own
([OWNER_EXIT.md](OWNER_EXIT.md)).

The owner's master is escrowed in the keystore DAO's contract (`dao.outlayer.near`; `dao.outlayer.testnet` on testnet), sealed under a
key only NEAR MPC can produce for that owner. The contract builds the key's
path from the account that calls it, so the exit belongs to the owner account
by its name. The owner starts an exit, waits the window they chose, and claims
the master. From it they derive E; their wallet repeats one signature, with
the same key of the owner's account that signed at setup, and gives A; and an offline tool builds a request with both halves that any NEAR
account can relay. No OutLayer service takes part: NEAR and NEAR MPC are
enough.

After the exit the owner holds both keys. The pair of the wallet contract
does not change, so the owner moves the balance to an account of their own.

## 8. Questions for any design that holds an agent's funds

| Question | Agent On-chain custody |
|---|---|
| What does a move need? | the agent's signature and the enclave's, which the enclave gives only under the policy; none of the systems moves funds alone |
| What can the party that checks the policy do alone? | refuse |
| What can the network that derives keys do alone? | reach one key of the two |
| What runs for each move? | one NEAR transaction with two ML-DSA-65 verifications by the chain's host function; no signing round of a network |
| How does the owner act with the provider gone? | the owner exit: both keys, signed offline |
| What new contract code sits under the funds? | one signing standard, with no state and no clock |
| What does the agent reach beyond the chain? | every OutLayer connector and secret; the connector's own rules and the owner's approvals apply |

## 9. NEAR Intents and other chains

The wallet contract holds its balance in `intents.near` like any Intents
account. A swap or a withdrawal to another chain goes through the 1Click API
as it is: for a swap the quote names the wallet contract as recipient and
refund address; for a withdrawal to another chain the recipient is the
address the operation names and the refund address is the wallet contract.
The wallet contract funds the quote with one `mt_transfer` to its deposit
address. A withdrawal on NEAR is `ft_withdraw`. Each is one
request under two signatures.

The signing standard also implements the off-chain side of the contract
(`verify_offchain_msg`, behind `w_resolve_auth`, NEP-641): the same pair
authorizes an off-chain message under the same two signatures, with nothing
to add on the wallet's side.

## 10. What the agent keeps: every other part of OutLayer

The wallet contract holds the agent's main balance. Everything else an agent
does with OutLayer stays as it is, under the same owner and the working
account's policy:

- **TEE custody, the working account.** Its keys live in the enclave. It signs
  on NEAR, in NEAR Intents, on EVM chains and Solana, holds a confidential
  balance, and needs neither a key on the agent's side nor a transaction per
  move. It is the right tool for a balance that works all day, and it is what
  relays the wallet contract's requests.
- **Connectors to web2 and venues.** A bank account, a mailbox, a GitHub
  organisation, a trading venue: the credential is a secret that opens only
  inside the enclave, the connector's own rules and the owner's approvals
  apply, and the agent never receives the key.
- **Programs.** Any WASI program runs in the enclave next to the keys. Run
  with `use_bound_identity`, it acts under the wallet contract's name, so an
  agent has one identity for its funds and for everything it does with them.
- **The owner's inbox.** What the agent may not do alone it prepares, and the
  owner approves the exact action with one wallet signature.

### A working balance and a main balance

Not every operation needs a transaction on NEAR. The two modes work together
the way an exchange runs a hot and a cold wallet:

1. The main balance stands in the wallet contract, under two signatures.
2. For work that needs speed or another chain, the agent moves an amount out
   of the wallet contract to its working account: one operation, under both
   signatures and the wallet contract's policy.
3. On the working account the enclave signs by itself, within the working
   account's policy. A connector trades on Hyperliquid or Polymarket, the agent pays on
   an EVM chain or Solana, places limit orders, holds a confidential balance:
   no transaction on NEAR and no gas per move.
4. When the work is done the agent sends what is left, and what it earned,
   back to the wallet contract.

Each side has its own policy. The wallet contract's limits are how much the
agent may take out per period; the working account's govern what the enclave
signs there alone. The site's protected start of the working account's
policy marks the wallet contract exempt (`rules.recipients`), so a return to
it of NEAR, or of a token inside NEAR Intents, is never stopped by the working
account's daily limit. It is still held to the token list: under the
protected start, NEAR and the tokens with a limit row, so a token without one
cannot be returned until the owner adds a row. A token on the working
account's NEAR account returns by an `ft_transfer` call, which is counted and
needs calls allowed. The owner decides how much the agent may take out and keep at work;
the rest stays where the chain requires two signatures.

The two modes of custody solve different problems, and an agent uses both.

## 11. An agent at work

A live agent, set up as this page describes. Its owner is `coin-toss.testnet`;
its wallet contract is the named form,
[`test-agent.coin-toss.testnet`](https://testnet.nearblocks.io/address/test-agent.coin-toss.testnet):
the approved build, the pair `A ‖ E` as its public key, and no access key.

### On chain: moves out of the wallet contract

The agent asks for an operation with a request it signs with its key, gets
back the wallet contract's request with the enclave's signature, checks it,
adds its own and hands both to be relayed:

```http
POST /wallet/contract/v1/operations
{ "id": "pay-daniel-1", "op": { "kind": "transfer", "to": "outlayer-daniel.testnet", "amount": "10000000000000000000000" } }

POST /wallet/contract/v1/operations/pay-daniel-1/relay
{ "agent_half": { "public_key": "<the agent's public key, base64>", "signature": "<its signature over the request, base64>" } }
```

| Operation | On chain |
|---|---|
| A transfer of 0.01 NEAR to `outlayer-daniel.testnet` | [`7h2BqFei…`](https://testnet.nearblocks.io/txns/7h2BqFeiYfwSB9fiMuqxX6MRiJsw4Zv4oGzHMp8X3qGM) |
| A contract call: `storage_deposit` on `wrap.testnet`, 0.00125 NEAR attached | [`62JmnoEX…`](https://testnet.nearblocks.io/txns/62JmnoEX1E75Qas92kxoTnGYxzGFuyjfjPsjkW8h7AM8) |

Each transaction reads the same way. Its signer is the agent's working
account, which only relays and pays the gas. Its one action is
`w_execute_signed` on the wallet contract, with the request and the proof of
two signatures. The transfer or the call that follows is the wallet
contract's own: the receiver sees `test-agent.coin-toss.testnet` as its
caller, and the funds leave that account.

### Off chain: work under the wallet contract's name

The same agent runs programs in the enclave, and with `use_bound_identity`
they act as its wallet contract. A program that answers with the account it
runs as, called through `request_execution`:

| Run | Result |
|---|---|
| [`G9xTvnhp…`](https://testnet.nearblocks.io/txns/G9xTvnhp1fzspmkN5UjGZu9kkYBVBMeS7BHYiLS6HnaB), attested: [job 382593](https://app.outlayer.ai/attestation/382593?network=testnet) | `test-agent.coin-toss.testnet said "design-doc-134045 chain" at block 279568920` |

The same program is called over HTTPS with no transaction at all, paid by the
agent's payment key:

```http
POST /call/{owner}/{project}
X-Payment-Key: <the agent's payment key>
{ "input": "hello", "use_bound_identity": true, "response_format": "Text" }
```

Before the program is given the name, the enclave confirms on chain that the
caller's wallet holds that wallet contract. The name gives a program no
signature of the wallet contract: funds move only by the operations above.
Connectors work the same way, so what an agent does at a bank, in a mailbox
or on a venue carries the identity that holds its funds.

## Reference

- [ON_CHAIN_CUSTODY.md](ON_CHAIN_CUSTODY.md): the setup, the routes, statuses, limits, byte formats
- [OWNER_EXIT.md](OWNER_EXIT.md): the owner exit
- [`wallet-two-key-ml-dsa-65`](https://github.com/out-layer/intents/tree/d2e004de9c5bfbb9f5e2a01bdd17127a3620c405/contracts/wallet/signatures/two-key-ml-dsa-65): the signing standard and its tests
- [`contracts/wallet`](https://github.com/near/intents/tree/main/contracts/wallet): the NEAR Intents wallet contract
