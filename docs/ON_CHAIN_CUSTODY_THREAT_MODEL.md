# Agent On-chain custody: threat model

What each failure reaches, what it costs an attacker, how much money it puts
at risk, and what the owner does about it. The design itself is in
[ON_CHAIN_CUSTODY_DESIGN.md](ON_CHAIN_CUSTODY_DESIGN.md).

## The answers

| Threat | What the attacker needs | Funds at risk | What the owner does |
|---|---|---|---|
| The server that operates the service goes down | nothing | **none** | waits, or leaves through the owner exit with no OutLayer service |
| The server is compromised from outside | a remote exploit of the API host | **none** | nothing |
| The TEE is read at the hardware level (DRAM interposer) | physical access to a powered-off keystore server, its root | **none** | nothing |
| NEAR MPC is compromised | 11 of the 16 mainnet nodes | **none** | nothing |
| OutLayer's governance is used against its users | a quorum of the keystore DAO's members | **none** | leaves through the owner exit (24 to 48 hours on mainnet) before a change of the DAO contract's code or a new approved build takes effect (72 hours after its vote, the DAO's delay as it is set) |
| The agent's machine or model is compromised | the agent's host, or a prompt injection | **what the policy allows** without the owner; with no policy stored, everything on the wallet contract | freezes both policies — the wallet contract's is the one that stops moves made with the agent's key; then sets up a new agent key and wallet contract, allows that account in the policy, unfreezes and moves the funds, or leaves through the exit; replaces the agent's API and payment keys |
| The wallet's API key (`wk_`) is stolen | the `wk_` key | **none** of what the wallet contract holds. The key does not move the record of a wallet that has a wallet contract: `PUT /wallet/v1/contract` names only the account on record, and a setup of such a wallet is finished only with the owner's signature of the hand-over. Of a wallet with no contract yet, the key opens and finishes a setup alone: the thief names a `0s` wallet contract of their own agent key and this wallet's TEE key, and what is sent to that address afterwards is **what the policy allows**. If the owner also signs on a setup link the thief opened, the page makes the agent's key again and seals it to the thief: then as for a compromised agent (with no policy stored, everything on the wallet contract) | checks the address against their own agent's before sending funds; signs only on a link their own agent gave them; replaces the API key (a policy naming `authorized_key_hashes`) and sets the agent up again |
| The owner's session (`os_`) is taken from the browser | the session token | **none** of the funds: the session reads the policies of every wallet the account owns (rules, addresses, the webhook URL) and prepares a policy, which the keystore signs for the owner's own account as caller alone and only the owner's transaction stores; it files changes of a locked policy for the approvers (three at a time, apart from the agent's), and reaches no operation | withdraws the device on the inbox's devices page (at once), or removes the signing key from the account (its sessions end within about two rechecks) |
| The owner's key is stolen, policy locked | the owner's key | **what the policy allows** per period, on a wallet contract account with no access key | freezes both policies in one transaction, one `freeze_wallet` action per key; under a lock the stolen key cannot lift either freeze. The approvers lift it with a policy that pays only an account the thief does not hold, and the lock stays. The thief can freeze again: the funds are safe but stuck until the key is the owner's alone |
| A relayer, proxy or RPC on the path | a position on the network | **none** | nothing |
| A quantum computer | one that inverts elliptic-curve derivations | **none** on an account with no access key, while the agent's key is the agent's alone and the owner's signature that makes it has not leaked, for every move but a swap or a withdrawal to another chain (2.10, row "TLS"); with the agent's key as well, everything, past the policy | keeps the agent's seed outside OutLayer; uses a `0s` account or a sub-account the setup made |

**What the policy allows** is the owner's choice: the kinds of operation,
the tokens, limits per transaction and per period (hour, day and month),
receivers on an allowlist, and approvals by M of N above a threshold. "The
policy" in this model is the wallet contract's own policy (`wallet_contract`):
the enclave judges every operation from the wallet contract by it. The
agent's working account has a policy of its own (`agent`), with its own
limits, approvers and lock; section 4 and section 2.7 say where the two meet.

On a wallet contract account with no access key (the `0s…` default and a
sub-account the setup made), nothing leaves the wallet contract without both
signatures, and the enclave gives its own only to an operation the owner's
policy allows. None of the systems in the table moves funds alone.

**Funds at risk** means funds in the wallet contract, here and in section 2;
the hot wallet of [section 4](#4-a-cold-wallet-and-a-hot-wallet) is a
separate, optional balance.

## 1. The path the money takes

The agent's balance sits in its NEAR Intents wallet contract. The chain
executes a move only with two ML-DSA-65 signatures:

* **A, the agent's key.** An ML-DSA-65 key, made from one signature of the owner's own key
  (NEP-413), and kept by the agent. No OutLayer service holds it; the owner
  makes it again by signing again with the same key of their account that
  signed at setup.
* **E, the enclave's key.** An ML-DSA-65 key, derived inside the OutLayer keystore enclave
  (Intel TDX) from the owner's master, at the moment of signing. NEAR MPC
  gives the master secret only to an enclave whose build and instance the
  keystore DAO (`dao.outlayer.near`; `dao.outlayer.testnet` on testnet) approved.

For each operation the agent signs a request; the enclave reads the owner's
policy and the wallet contract from the chain, checks the operation, builds
the wallet contract's request and adds E; the agent compares that request
with what it asked for and signs last with A. Any NEAR account relays it.

The owner's master is also escrowed in the DAO contract under a key only NEAR
MPC produces for that owner's account: the owner exit.

### The signing standard

| | |
|---|---|
| Standard | `wallet-two-key-ml-dsa-65`, on the NEAR Intents wallet contract |
| Signature | ML-DSA-65 (FIPS 204), verified by the chain's `ml_dsa_verify`; a public key is 1952 bytes, a signature 3309 |
| What the contract holds | `hash(A) ‖ hash(E)`, each `SHA3-256("near:ml-dsa-65-pubkey-hash:v1" ‖ key)` |
| A proof | each signature beside its public key, each over the request's hash under its own role prefix; the contract takes a key only when it hashes to its half of the pair |
| Who checks a key against its hash | the contract, for both; the enclave, for the agent's key, at the same final block it reads the build at; the agent, for the enclave's key, against the hash the keystore stated and the chain confirmed at setup; the owner's page builds the state from hashes only |
| The owner's signature on its way to the agent | sealed with X-Wing (ML-KEM-768 and X25519) to a one-time key of the agent, whose hash the owner got from the agent in the setup link |
| Root of the enclave's key | `ckd-bls12-381:0`, named in the keystore's signed statement beside the standard; the page and the agent refuse a root or a standard outside their own lists |

## 2. Each threat

### 2.1 The service goes down

OutLayer's API, keystore or servers stop, for an hour or for good.

* **Funds at risk:** none. The balance stays in the wallet contract; nothing
  signs.
* **What stops:** the agent's operations, until the service is back.
* **The owner** leaves alone through the owner exit: they start it from their
  own account on the DAO contract, wait the window they chose (24 to 48
  hours), and claim the master within 7 days. From it they derive E, their
  wallet repeats one signature, with the same key of the owner's account that
  signed at setup, and gives A, and an offline tool builds a request with
  both halves that any NEAR account relays. NEAR and NEAR MPC are
  enough; no OutLayer service takes part.

### 2.2 A server is compromised from outside

An attacker holds the API host: the coordinator, its database, its queue.

* **Funds at risk:** none. The server holds neither key and can produce
  neither signature.
* **Operations.** The enclave signs only an operation the agent signed, held
  to the policy the enclave reads from the chain itself. The agent checks
  what comes back before it signs: the receiver, method, arguments and
  amount of the request; for a swap or a withdrawal to another chain, the
  1Click deposit address, which the agent looks up at 1Click itself (the
  recipient, the refund address, the assets and the amounts of that quote).
* **Setup.** The page seals the owner's signature to a key that is in the
  link the agent gave its owner, so it reaches the agent and no one else.
  That the link is the agent's is the owner's to know: a link made by
  someone else, signed by the owner, gives that someone the agent's key.
  The agent verifies that signature, reads on chain that it was made by a
  full-access key of its owner, derives A from it itself, and takes the
  account only when the chain shows it holds A and E. The page and the agent
  take E only with a statement signed by a keystore key the keystore DAO
  approved, checked on chain.
* **Cost:** a remote exploit of an internet-facing service, the cheapest
  attack on any provider. That is why the funds do not depend on that server.

### 2.3 The TEE is read at the hardware level

A DRAM bus interposer reads an enclave's memory
([TEE.fail](https://tee.fail), 2025: DDR5, Intel TDX and AMD SEV-SNP).

**This is a property of the hardware, not of a design.** It applies to every
system under consideration that relies on a TEE: a policy co-signer in a TEE,
the NEAR MPC network (its 16 mainnet nodes run in TEEs), and the OutLayer
keystore alike. What a design controls is what one TEE break reaches.

* **What it needs:** physical access to the specific server in its data
  centre and root on its host.
* **It cannot be done to a running enclave.** The interposer goes between a
  memory module and its slot, with the server powered off, and powering off
  erases the master: it lives only in the enclave's memory.
* **What it yields by itself:** nothing. The keystore that starts after the
  power cycle is a new instance with no master. NEAR MPC gives it the master
  only after a DAO vote that names its key, so the attack works only if the
  DAO approves an instance on a server that went down for no known reason.
  In that case the attacker reads the master, and so E.
* **Funds at risk:** none. A is not in the enclave, and the agent signs last:
  the enclave's half exists only for an operation that passed the policy, and
  no half-signed move waits anywhere to be completed.
* **A forged attestation** made with keys extracted this way from the
  attacker's own machine does not get the master: a keystore instance needs a
  DAO vote that names its key.

### 2.4 NEAR MPC is compromised

An attacker controls the threshold of the NEAR MPC network: 11 of its 16
mainnet nodes (read from `v1.signer`, 2026-11-28).

* **What it yields:** the master MPC derives for the DAO contract, so E.
* **Funds at risk:** none. A comes from the owner's own signature, not from
  MPC.
* **Cost:** eleven independent operators, each in a TEE: their collusion, or
  the attack of 2.3 eleven times.
* **NEAR MPC unavailable:** running keystores keep working; a new keystore
  instance, an owner's first wallet (its escrow is written with MPC) and the
  owner exit wait for MPC.

### 2.5 OutLayer's governance is used against its users

A build that leaks the master is approved through the keystore DAO.

* **What it needs:** the keys of a quorum of the DAO's members; the DAO
  contract changes only by their vote.
* **What it yields:** E at most.
* **Funds at risk:** none. E moves nothing without A.
* **The owner can leave before a change is in force.** A change of the DAO
  contract's code or a new approved build takes effect 72 hours after its
  vote on mainnet, in the open, on chain: that is the DAO's delay as it is set, itself
  changed only by a vote under the delay in force. A build is taken off the
  list at once, which stops signing for it and moves nothing. The owner exit takes 24 to 48 hours on mainnet, so an
  owner who does not accept a change leaves with both keys before it is in
  force.

### 2.6 The agent's machine or model is compromised

Malware on the agent's host, a stolen key A, or a prompt injection.

* **Funds at risk:** what the policy allows without the owner. A wallet contract with no
  policy of its own is judged by the built-in default, whatever the working account's
  policy says: every operation but a call to the intents contract. At the start the
  agent holds no money and the owner is not asked; the owner sets both policies when
  the agent gets money, and the site says so where a wallet contract is funded and
  where its setup ends. Until the owner stores the wallet contract's policy, a
  compromised agent moves everything the wallet contract holds. Every operation passes the enclave's
  policy: the kinds of operation the owner allowed, the limits per
  transaction and per period, the allowlist of receivers, approvals above the
  threshold. An injected request is judged like any other.
* **Cost:** the cheapest of all; a prompt injection is free. This is what the
  policy is for.
* **The owner** freezes both policies with one transaction from their own
  wallet, straight to the contract. Each policy has its own freeze:
  `freeze_wallet` freezes the entry it names, and nothing links the two. The
  wallet contract's entry (`contract_policy_pubkey`) is the one that stops
  moves made with the agent's key; the agent's entry stops the working
  account. Freezing one leaves the other running. The site's freeze on
  Wallets freezes both in one transaction; from anywhere else the owner sends
  one `freeze_wallet` action per key in one transaction. A freeze stops new
  requests at once; a request prepared in the last ten minutes can still
  execute. The owner then sets up
  a new agent key and wallet contract, allows that account in the policy,
  unfreezes and moves the funds, or leaves through the owner exit. Under a
  lock the change of the policy and the unfreeze are one write, under that
  policy's approvers' quorum: a write carrying `unfreeze` and that policy's
  `policy_of` lifts that policy's freeze alone. The agent's API key and payment key were on the same host, so the
  owner replaces them too.

### 2.7 The owner's key is stolen

* **With a locked policy**, on a wallet contract account that has no access
  key: what the policy allows per period. A change of the policy, its unlock,
  lifting a freeze and the owner exit each need the approvers' quorum, and the
  owner is not one of the approvers: the keystore refuses a lock that names
  the account storing it (the policy's controller), so the owner's account has
  no vote. The keystore checks this at every write, not on the lock already
  stored: a lock already on chain keeps its approvers until its next write.
  The approvers and the owner then move the funds out, and the owner replaces
  the key. A wallet contract installed on the owner's own account is under
  that account's keys.
* **A freeze the stolen key cannot lift.** The owner freezes both policies
  with one transaction from their account: one `freeze_wallet` action per key,
  as the site's freeze on Wallets sends them. Each policy is frozen, locked and
  unlocked on its own; a policy that is left unfrozen, or unlocked, keeps
  running under the stolen key. While a policy is locked the contract
  does not lift that freeze for the owner's account: a policy write lifts it
  only when its signature carries `unfreeze`, which the enclave gives only
  with the approvers' quorum, and the lock stays. The freeze moves the
  policy's version on, so nothing signed before it can lift it, and votes
  are bound to the state of the policy they were cast over, so votes cast
  before it do not count for any later change. A freeze written into the
  policy itself is a policy change, set and lifted with the quorum.
* **The approvers lift the freeze without giving up the lock.** They lift it
  together with a policy that pays only an account the thief does not hold
  and lets nothing leave any other way (no swap, no withdrawal to another
  chain, no call), and the owner moves the funds there. An unlock would hand the policy back to
  the owner's account, the thief's key included: the approvers' page says when
  a change unlocks the policy or lifts the owner's freeze.
* **The stolen key can freeze too.** It can freeze again after the approvers
  lift a freeze, and a freeze voids a write they approved but nobody stored
  yet; only the owner's account sends that write and the exit. A thief who
  keeps the key, or removes the owner's other keys, can hold the wallet frozen
  for as long as they hold it: nothing leaves, and nothing moves out to the
  owner either. The funds are safe and stuck until the account is the owner's
  alone again.
* **The freeze is the owner's transaction.** It holds once sent; until then the
  wallet runs within the policy. A thief who first removes the owner's keys
  from the account leaves the owner unable to send it, and the approvers have
  no brake of their own: what leaves is still what the policy allows per
  period.
* **Both policies, or the weaker one.** The wallet contract's policy and the
  working account's are two entries, each with its own lock and approvers.
  The owner's page writes the same approvers and lock into both and stores
  them in one transaction. Below the page a locked policy must name the
  owner's exit approvers and threshold in force, so two locked policies
  stored together have the same approvers; nothing makes both locked. With the working account's policy unlocked and the wallet
  contract's locked, a thief of the owner's key rewrites the working account's
  policy at once and reaches the working account's balance plus what the
  wallet contract's policy lets move to the working account per period.
* **Approvers are keys the owner's key does not reach.** Which keys an
  approver account holds is the owner's choice and is not checked: an approver
  account the owner's key controls (a sub-account, an account under the same
  seed phrase) votes with the thief.
* **The owner exit** takes the window the owner set, and any single approver
  cancels it.
* The lock is the owner's choice; the approvers can be a Ledger, a second
  person or a DAO.

### 2.8 The owner's key is stolen: without a lock, with a lock, and what a delay would add

* **Without a lock** the owner's key is the whole authority over the policy:
  one transaction replaces it, and the new policy allows what the thief wants.
  The lock is the owner's choice because it needs approvers who are not the
  owner and cannot be undone without them: a policy locked under approvers who
  are gone stays locked, and a freeze under it stays.
* **With a lock** a change of the policy, its unlock, its delete, lifting the
  owner's freeze and the owner exit need the approvers' quorum, and the
  owner's account has no vote. The owner freezes both policies in one transaction; the
  stolen key gets what the policy allows until the freeze lands. Its limits
  are those of section 2.7: the approvers must be keys the owner's key does
  not reach, which nothing checks; the thief can freeze again, which leaves
  the funds safe and stuck; a thief who removes the owner's keys first leaves
  no brake; a wallet contract on the owner's own account is under that
  account's keys.
* **An owner alone** locks the policy under a second key of their own, kept
  on another device: a Ledger, or a passkey on a phone. The stolen key then
  changes nothing without that device, and nothing waits. The second key must
  be one the first does not reach; nothing checks that.
* **A delay on the owner's actions** (a timelock) turns "at once" into "after
  N days unless cancelled" and needs no second key. It holds only while the
  owner learns of the change over a channel the thief does not control and
  answers within the delay; the key that cancels is the stolen one, so the
  thief files again and cancels the owner's own changes, the replacement of
  the key included; and every change the owner wants waits the same days. A
  lock decides up front, with a key the thief lacks. The policy has no delay
  rule: its answers to an operation are allow, deny and ask the approvers.

### 2.9 The relayer or the network

The signed request covers the chain, the wallet contract, the nonce, its
creation time and the single promise with all its fields. A relayer, a proxy
or an RPC on the way can hold it back for at most its 10-minute timeout; it
cannot change it.

### 2.10 A quantum computer

Every move out of an agent's wallet contract needs a post-quantum (ML-DSA-65)
signature of the agent's key; a quantum computer that breaks the enclave's key
still moves nothing.

* **What it yields:** E. The enclave's signature is ML-DSA-65, but its key is
  derived from the owner's master, and under the root `ckd-bls12-381:0` the
  master comes from a derivation on an elliptic curve, which a quantum
  computer inverts. The owner's escrow is computable the same way.
* **What it does not yield:** A, or a signature by it. A's seed is an HMAC of
  the owner's NEP-413 signature. Breaking the owner's Ed25519 key gives its
  scalar, not the signature: the signature's nonce comes from a prefix (the
  second half of SHA-512 of the key's seed, RFC 8032) the scalar does not
  give, so a signature forged with the scalar makes another agent key, whose
  hash is not in the contract.
* **Funds at risk:** none on an account with no access key, while the
  owner's signature that makes the agent's key has not leaked, for every move
  but a swap or a withdrawal to another chain (row "TLS" below). With E the
  owner's policy is no barrier, so an attacker who also holds A (2.6) moves
  everything; the policy limits a stolen agent key only against an attacker
  without a quantum computer.
* **What stays classical,** and what each reaches:

| Part | What a quantum computer gets by breaking it |
|---|---|
| The root of the enclave's key and of the owner's escrow, until NEAR MPC offers a domain it does not invert | E, and the owner's master |
| The keystore's Ed25519 registration key | a forged statement of the enclave's key hash at a setup: a wallet contract made with it holds a key the enclave does not sign for, or one the attacker holds. The agent's half is still required for every move |
| The owner's NEAR account, whose full-access key is Ed25519 (the agent's seed needs its deterministic signature) | the owner's rights: the policy, a freeze, the exit; and everything on a wallet contract account the owner kept a key on |
| The wallet's NEAR key in the enclave and its `wk_` API key | the working account, and the name of the wallet contract's account for a program that runs under it (section 9 of the reference) |
| TLS, and the delivery of the setup page's JavaScript | a setup page that seals to another key or creates another contract; the 1Click deposit address of a swap or a withdrawal to another chain, which the agent reads over TLS |
| NEAR's consensus, `intents.near`, the bridges | what they hold |
| The 160-bit `0s` address | a second `StateInit` at the same address: a wallet contract is funded only after it exists and its pair was read from the chain |

## 3. UX and DevX

| | |
|---|---|
| What one operation depends on | one NEAR transaction with two ML-DSA-65 checks by the chain's host function. No signing round of NEAR MPC: operations go on while MPC is unavailable |
| Who signs an operation | the agent, by itself, inside the policy. The owner signs nothing per operation; they are asked only above the limits they set |
| Code under the funds | one signing standard with no state and no clock, on the NEAR Intents wallet contract |
| Beyond the chain | connectors to web2 services and venues, and the secrets they use; the connector's own rules and the owner's approvals apply |
| Setup by the owner | one signature and one transaction in their own wallet for the wallet contract (about 0.0074 NEAR of gas), and for a wallet that already has a wallet contract one more signature, of the hand-over; before it the owner registers once for the exit (0.05 NEAR), and after it stores a policy before funding the wallet; the agent's working account keeps 0.5 NEAR for relays; by default the wallet contract has no access key and holds no NEAR for storage |
| The agent's key | made by the owner's signature, again whenever needed with the same key of the owner's account that signed at setup; nothing to back up |
| One operation | two HTTPS calls, each signed by the agent's key, and the agent's signature on the move; one NEAR transaction, relayed by any account. A signature is 3309 bytes: 4412 characters in a header, about 7 KB in the relay's body |
| Chains | NEAR and NEAR Intents; other chains through 1Click swaps and withdrawals |
| The owner's controls | policy, approvals in their own wallet, freeze, lock, exit |
| Integration | the OutLayer JS SDK, the CLI's local signer, or any ML-DSA-65 library with the reference's byte formats; agent skills; nothing to deploy, no contract of one's own |

## 4. A cold wallet and a hot wallet

The agent works the way an exchange runs its wallets:

* **The cold wallet** is the wallet contract: everything above. The main
  balance stays there, under two signatures.
* **The hot wallet** is the agent's TEE custody account, OutLayer's
  enclave-held account, signed by the enclave alone under its own policy:
  one API call per move and no NEAR transaction per move, on EVM chains,
  Solana, trading venues, a confidential balance, and connectors to web2
  services.

For work that needs the hot wallet, the agent moves the amount the operation
needs out of the cold wallet, as one operation under both signatures and the
policy, does the work, and sends everything back to the cold wallet when it
is done: its OutLayer skills instruct it to. Each wallet has its own policy:
the cold wallet's limits are how much may leave it, the hot wallet's govern
what the enclave signs alone, and the owner's page writes the same approvers
and lock into both (section 2.7). Returning to the cold wallet is not stopped
by the hot wallet's limits when its policy marks the cold wallet exempt, as
the page's protected start does; the hot wallet's token list still holds
(under the protected start, NEAR and the tokens with a limit row).

## 5. What is already running

Nothing in this model waits to be built:

* **The OutLayer keystore** on OutLayer's own TDX servers, its builds and
  instances approved by the keystore DAO, its master from NEAR MPC.
* **The DAO contract** `dao.outlayer.near` (`dao.outlayer.testnet` on testnet): approved builds, the master by
  MPC CKD, and the owner exit, live on mainnet.
* **The policy engine**: limits, allowlists, M-of-N approvals, freeze and the
  policy lock, on mainnet.
* **Agent On-chain custody**: the two-key ML-DSA-65 signing standard on the
  NEAR Intents wallet contract, the enclave's side, the API, the JS SDK and the
  owner's setup page, running end to end on testnet.

On chain, the code under the funds is the NEAR Intents wallet contract and
one signing standard of about two hundred lines with no state and no clock.
No OutLayer contract sits on the path of the money, and none that OutLayer
can upgrade.
