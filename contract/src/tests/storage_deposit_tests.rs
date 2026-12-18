//! Storage deposits against the bytes the runtime counts.
//!
//! Every write path of a secret, a payment key and a wallet policy is driven
//! through the contract's own methods while a model of the chain keeps two
//! books: what the contract KEPT (everything attached, less everything it sent
//! back) and what it WROTE (`env::storage_usage`). After every call:
//!
//! * the contract keeps exactly the deposits its rows hold, and those deposits
//!   cover every byte written — it never pays for storage itself;
//! * what it keeps above the bytes written is exactly the model's slack: the
//!   owner index record each later row pays again, an account quoted at its
//!   longest, a payment key's ledger quoted closing;
//! * the estimate view is what the row then holds;
//! * an excess of an attachment comes back to the account that attached it (a
//!   policy's to its beneficiary); what a secret row holds above its new price
//!   comes back to the row's owner, whoever sends the write; a delete returns
//!   exactly the deposit held, to the row's owner, and frees every byte; and a
//!   short deposit is refused with nothing written.
//!
//! The mocked chain keeps its storage from one contract instance to the next,
//! so `fresh` empties it: every case starts from nothing.

use crate::payment::DeletePaymentKeyResult;
use crate::*;
use ed25519_dalek::{Signer, SigningKey};
use near_sdk::json_types::{U128, U64};
use near_sdk::mock::MockAction;
use near_sdk::test_utils::{accounts, get_created_receipts, VMContextBuilder};
use near_sdk::{testing_env, NearToken, PromiseOrValue};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

type Condition = types::AccessCondition;

const PRICE: u128 = STORAGE_PRICE_PER_BYTE;
const VALID_UNTIL: u64 = 4_102_444_800;
/// A thousand million NEAR: about the whole supply, the most any account can
/// attach.
const HUGE: u128 = 1_000_000_000 * 10u128.pow(24);
/// The contract's balance in every context: enough for any refund here.
const BALANCE: u128 = HUGE;
/// The most the mocked runtime lets a call attach: balance plus attachment
/// must fit a `u128`.
const MOST: u128 = u128::MAX - BALANCE;
/// The longest account id, in bytes.
const LONGEST: i128 = 64;

// ── the chain ────────────────────────────────────────────────────────────────

/// A context for `caller` attaching `deposit`, keeping the storage count the
/// calls before it reached.
fn ctx(caller: &AccountId, deposit: u128) -> VMContextBuilder {
    let mut b = VMContextBuilder::new();
    b.current_account_id(accounts(0))
        .signer_account_id(caller.clone())
        .predecessor_account_id(caller.clone())
        .attached_deposit(NearToken::from_yoctonear(deposit))
        .account_balance(NearToken::from_yoctonear(BALANCE))
        .storage_usage(env::storage_usage());
    b
}

fn call(caller: &AccountId, deposit: u128) {
    testing_env!(ctx(caller, deposit).build());
}

/// A contract on an empty chain.
fn fresh() -> Contract {
    near_sdk::mock::with_mocked_blockchain(|b| {
        b.take_storage();
    });
    testing_env!(VMContextBuilder::new()
        .current_account_id(accounts(0))
        .predecessor_account_id(accounts(0))
        .storage_usage(0)
        .build());
    Contract::new(accounts(0), Some(accounts(0)), None, None)
}

/// The project every `Project` accessor here names.
const PROJECT: &str = "bob/app";

/// A contract on an empty chain with `bob/app` on it.
fn fresh_with_project() -> Contract {
    let mut c = fresh();
    call(&accounts(1), 10u128.pow(25));
    c.create_project(
        "app".to_string(),
        CodeSource::WasmUrl {
            url: "https://example.invalid/app.wasm".to_string(),
            hash: "ab".repeat(32),
            build_target: None,
        },
    );
    c
}

fn used() -> i128 {
    env::storage_usage() as i128
}

/// The NEAR transfers the last call created, in order.
fn transfers() -> Vec<(AccountId, u128)> {
    get_created_receipts()
        .into_iter()
        .flat_map(|r| {
            let to = r.receiver_id.clone();
            r.actions.into_iter().filter_map(move |a| match a {
                MockAction::Transfer { deposit, .. } => Some((to.clone(), deposit.as_yoctonear())),
                _ => None,
            })
        })
        .collect()
}

/// What `f` panicked with; fails the test when it went through.
fn refusal(f: impl FnOnce()) -> String {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(()) => panic!("the call went through; a refusal was expected"),
        Err(e) => e
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default(),
    }
}

fn bytes(yocto: i128) -> i128 {
    assert_eq!(yocto % PRICE as i128, 0, "a deposit of whole bytes");
    yocto / PRICE as i128
}

// ── accounts and keys ────────────────────────────────────────────────────────

/// An account id of exactly `len` bytes.
fn account_of_len(len: usize, c: char) -> AccountId {
    match len {
        2 => format!("{c}{c}").parse().unwrap(),
        13 => format!("{}.near", c.to_string().repeat(8)).parse().unwrap(),
        n => c.to_string().repeat(n).parse().unwrap(),
    }
}

struct Agent {
    signing: SigningKey,
    pubkey: String,
    account: AccountId,
}

fn agent(seed: u8) -> Agent {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let pubkey = format!("ed25519:{}", hex::encode(signing.verifying_key().to_bytes()));
    let account = crate::wallet::implicit_account_of(&pubkey);
    Agent { signing, pubkey, account }
}

fn sign(signing: &SigningKey, message: &str) -> String {
    let hash: [u8; 32] = Sha256::digest(message.as_bytes()).into();
    hex::encode(signing.sign(&hash).to_bytes())
}

/// Owners at the lengths an account id takes: the shortest, an ordinary named
/// account, the longest, and an implicit account (64 hex).
fn owners() -> Vec<AccountId> {
    vec![account_of_len(2, 'a'), account_of_len(13, 'n'), account_of_len(64, 'o'), agent(40).account]
}

// ── accessors and conditions ─────────────────────────────────────────────────

fn repo(len: usize, branch: Option<usize>) -> SecretAccessor {
    SecretAccessor::Repo { repo: "r".repeat(len), branch: branch.map(|b| "b".repeat(b)) }
}

fn wasm(n: u8) -> SecretAccessor {
    SecretAccessor::WasmHash { hash: format!("{n:02x}").repeat(32) }
}

fn project() -> SecretAccessor {
    SecretAccessor::Project { project_id: PROJECT.to_string() }
}

/// Every accessor an ordinary secret takes, at the repository's bounds.
fn accessors() -> Vec<SecretAccessor> {
    vec![
        repo(1, None),
        repo(1, Some(1)),
        repo(255, None),
        repo(255, Some(255)),
        repo(256, None),
        repo(256, Some(1)),
        repo(256, Some(255)),
        wasm(0xab),
        project(),
    ]
}

fn whitelist(n: usize) -> Condition {
    Condition::Whitelist { accounts: (0..n).map(|i| format!("{i:0>64}").parse().unwrap()).collect() }
}

fn hex_hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// A condition at every bound the contract sets on one: sixteen
/// `AccountPattern` leaves holding 4096 bytes between them, five leaves that
/// ask the chain, every other leaf kind, `Not` and `Predecessor` wrappers, and
/// `Logic` three levels deep.
fn condition_at_the_bounds() -> Condition {
    let pattern = |i: usize| Condition::AccountPattern { pattern: format!("{i:x}").repeat(256)[..256].to_string() };
    let chain_reads = vec![
        Condition::NearBalance { operator: types::ComparisonOperatorV1::Gte, value: NearToken::from_near(1) },
        Condition::FtBalance {
            contract: "usdc.near".parse().unwrap(),
            operator: types::ComparisonOperatorV1::Gt,
            value: NearToken::from_yoctonear(u128::MAX),
        },
        Condition::NftOwned { contract: account_of_len(64, 'n'), token_id: Some("t".repeat(200)) },
        Condition::NftOwned { contract: "nft.near".parse().unwrap(), token_id: None },
        Condition::DaoMember { dao_contract: account_of_len(64, 'd'), role: "council".repeat(20) },
    ];
    Condition::Logic {
        operator: types::LogicOperatorV1::And,
        conditions: vec![
            Condition::Logic { operator: types::LogicOperatorV1::Or, conditions: (0..8).map(pattern).collect() },
            Condition::Not {
                condition: Box::new(Condition::Predecessor {
                    condition: Box::new(Condition::Logic {
                        operator: types::LogicOperatorV1::Or,
                        conditions: (8..16).map(pattern).chain([whitelist(3)]).collect(),
                    }),
                }),
            },
            Condition::Logic { operator: types::LogicOperatorV1::Or, conditions: chain_reads },
            Condition::ValidUntil { until_ns: U64(u64::MAX) },
            Condition::WasmHash { hash: hex_hash(0xcd) },
            Condition::AllowAll,
        ],
    }
}

/// `AllowAll` under `depth` alternating `Not` and `Predecessor` wrappers.
fn wrapped(depth: usize) -> Condition {
    (0..depth).fold(Condition::AllowAll, |inner, i| {
        if i % 2 == 0 {
            Condition::Not { condition: Box::new(inner) }
        } else {
            Condition::Predecessor { condition: Box::new(inner) }
        }
    })
}

fn conditions() -> Vec<Condition> {
    vec![
        Condition::AllowAll,
        whitelist(0),
        whitelist(1),
        whitelist(100),
        condition_at_the_bounds(),
        wrapped(64),
    ]
}

// ── layout ───────────────────────────────────────────────────────────────────

/// Bytes of an owner's index record (`user_secrets_index` or
/// `wallet_owner_index`): the record overhead, the map's one-byte prefix and
/// the borsh owner (`4 + L`), and the `UnorderedSet` value — its index prefix
/// (`prefix ++ 'i'`) as a `Vec<u8>` and its `Vector` (a `u64` length and
/// `prefix ++ 'e'`). The set's prefix is a one-byte `StorageKey` tag and the
/// borsh owner, `5 + L`.
fn index_record(owner: &AccountId) -> i128 {
    let l = owner.as_str().len() as i128;
    let set_prefix = 5 + l;
    40 + (1 + 4 + l) + (4 + set_prefix + 1) + (8 + 4 + set_prefix + 1)
}

/// Bytes of a secret's vault binding as it would be priced: the key once
/// more and a vault account at its longest.
fn priced_binding(key: &SecretKey) -> i128 {
    40 + 1 + borsh_len(key) as i128 + 4 + LONGEST
}

/// Bytes of a payment key owner's nonce floor entry (`AccountId → u32`).
fn floor_record(owner: &AccountId) -> i128 {
    40 + 1 + 4 + owner.as_str().len() as i128 + 4
}

/// Bytes of a wallet's version record (`String → PolicyMeta { u64, bool }`).
fn meta_record(wallet_pubkey: &str) -> i128 {
    40 + 1 + 4 + wallet_pubkey.len() as i128 + 8 + 1
}

/// A payment key's ledger is priced with its closing time present (an
/// `Option<u64>` of 9 bytes) and written without it (1 byte).
const LEDGER_SLACK: i128 = 8;

// ── secrets: the model ───────────────────────────────────────────────────────

/// Who writes a secret, and who pays.
#[derive(Clone)]
enum Door {
    /// `store_secrets` / `delete_secrets`: the caller owns and pays.
    Own(AccountId),
    /// `store_agent_secret` / `delete_agent_secret`: the agent of `seed` owns,
    /// `payer` submits and pays — the agent's own account, or anyone else.
    Agent { seed: u8, payer: AccountId },
}

impl Door {
    fn owner(&self) -> AccountId {
        match self {
            Door::Own(a) => a.clone(),
            Door::Agent { seed, .. } => agent(*seed).account,
        }
    }

    fn payer(&self) -> AccountId {
        match self {
            Door::Own(a) => a.clone(),
            Door::Agent { payer, .. } => payer.clone(),
        }
    }
}

/// What a write attaches, given the estimate and the deposit the row holds.
#[derive(Clone, Copy, Debug)]
enum Attach {
    /// The whole estimate: on an existing row the held deposit comes back.
    Estimate,
    /// The estimate less what the row holds, or nothing when it holds more.
    Difference,
    /// The difference and this much more.
    DifferencePlus(u128),
    /// Exactly this.
    Exact(u128),
}

impl Attach {
    fn amount(self, estimate: u128, held: u128) -> u128 {
        let difference = estimate.saturating_sub(held);
        match self {
            Attach::Estimate => estimate,
            Attach::Difference => difference,
            Attach::DifferencePlus(x) => difference + x,
            Attach::Exact(x) => x,
        }
    }
}

#[derive(Clone)]
struct Row {
    door: Door,
    key: SecretKey,
    data: String,
    /// The length of the vault the row is bound to on chain.
    vault: Option<i128>,
    /// The held deposit counts a binding.
    priced_bound: bool,
    held: u128,
    /// The held deposit was set by hand, as an older formula left it.
    legacy: bool,
}

/// A contract and the model of what it holds.
struct Secrets {
    c: Contract,
    base: i128,
    /// yoctoNEAR the contract kept: attached, less everything sent back.
    kept: i128,
    rows: Vec<Row>,
    /// The most a single write charged above the bytes it wrote.
    max_over: i128,
}

impl Secrets {
    fn new(c: Contract) -> Self {
        Secrets { c, base: used(), kept: 0, rows: vec![], max_over: i128::MIN }
    }

    fn row(&self, key: &SecretKey) -> Option<&Row> {
        self.rows.iter().find(|r| &r.key == key)
    }

    fn key(door: &Door, accessor: &SecretAccessor, profile: &str) -> SecretKey {
        SecretKey { accessor: accessor.clone(), profile: profile.to_string(), owner: door.owner() }
    }

    fn estimate(
        &self,
        door: &Door,
        accessor: &SecretAccessor,
        profile: &str,
        data: &str,
        access: &Condition,
        vault: &Option<AccountId>,
    ) -> u128 {
        self.c
            .estimate_storage_cost(
                accessor.clone(),
                profile.to_string(),
                door.owner(),
                data.to_string(),
                access.clone(),
                vault.clone(),
            )
            .0
    }

    fn invoke_store(
        &mut self,
        door: &Door,
        accessor: &SecretAccessor,
        profile: &str,
        data: &str,
        access: &Condition,
        vault: &Option<AccountId>,
    ) {
        match door {
            Door::Own(_) => self.c.store_secrets(
                accessor.clone(),
                profile.to_string(),
                data.to_string(),
                access.clone(),
                vault.clone(),
            ),
            Door::Agent { seed, payer } => {
                let a = agent(*seed);
                let message = crate::secrets::secret_store_message(
                    &a.pubkey,
                    accessor,
                    profile,
                    data,
                    payer,
                    vault.as_ref(),
                    access,
                );
                self.c.store_agent_secret(
                    a.pubkey,
                    accessor.clone(),
                    profile.to_string(),
                    data.to_string(),
                    access.clone(),
                    vault.clone(),
                    sign(&a.signing, &message),
                )
            }
        }
    }

    /// A store through `door` attaching `attach`; checks the charge, the
    /// refunds and every invariant.
    ///
    /// The deposit the row holds is the owner's: the payer gets back what it
    /// attached above what the write needs, the owner what the row held above
    /// its new price, and one transfer carries both when they are one account.
    fn store(
        &mut self,
        door: &Door,
        accessor: SecretAccessor,
        profile: &str,
        data: &str,
        access: Condition,
        vault: Option<AccountId>,
        attach: Attach,
    ) {
        let estimate = self.estimate(door, &accessor, profile, data, &access, &vault);
        let key = Self::key(door, &accessor, profile);
        let held_before = self.row(&key).map_or(0, |r| r.held);
        let attached = attach.amount(estimate, held_before);
        assert!(attached + held_before >= estimate, "{attach:?} is short of the estimate");
        let (to_payer, to_owner) = if estimate > held_before {
            (attached - (estimate - held_before), 0)
        } else {
            (attached, held_before - estimate)
        };

        call(&door.payer(), attached);
        let before = used();
        self.invoke_store(door, &accessor, profile, data, &access, &vault);
        let written = used() - before;

        let expected: Vec<(AccountId, u128)> = if door.payer() == door.owner() {
            let refund = to_payer + to_owner;
            if refund == 0 { vec![] } else { vec![(door.owner(), refund)] }
        } else {
            [(door.payer(), to_payer), (door.owner(), to_owner)].into_iter().filter(|(_, v)| *v > 0).collect()
        };
        assert_eq!(
            transfers(),
            expected,
            "the payer gets the excess of its attachment, the owner the surplus the row held"
        );
        let held = self.c.secrets_storage.get(&key).unwrap().storage_deposit;
        assert_eq!(held, estimate, "the row holds what the estimate quoted");

        let charged = estimate as i128 - held_before as i128;
        self.kept += charged;
        let over = bytes(charged) - written;
        self.max_over = self.max_over.max(over);

        let bound = self.c.secret_vault_bindings.get(&key).map(|v| v.as_str().len() as i128);
        match self.rows.iter_mut().find(|r| r.key == key) {
            Some(r) => {
                r.data = data.to_string();
                r.vault = bound;
                r.priced_bound = bound.is_some();
                r.held = held;
                r.legacy = false;
            }
            None => self.rows.push(Row {
                door: door.clone(),
                key,
                data: data.to_string(),
                vault: bound,
                priced_bound: bound.is_some(),
                held,
                legacy: false,
            }),
        }
        self.check();
    }

    /// `store` attaching the estimate, through the owner's own door.
    fn put(&mut self, owner: &AccountId, accessor: SecretAccessor, profile: &str, data: &str, access: Condition) {
        self.store(&Door::Own(owner.clone()), accessor, profile, data, access, None, Attach::Estimate);
    }

    /// A store attaching `attached`, which must be refused for want of
    /// deposit with nothing written and nothing sent.
    fn refused_store(
        &mut self,
        door: &Door,
        accessor: SecretAccessor,
        profile: &str,
        data: &str,
        access: Condition,
        vault: Option<AccountId>,
        attached: u128,
    ) {
        let key = Self::key(door, &accessor, profile);
        let row_before = self.c.secrets_storage.get(&key).map(|r| (r.encrypted_secrets, r.storage_deposit));
        let binding_before = self.c.secret_vault_bindings.get(&key);
        call(&door.payer(), attached);
        let before = used();
        let why = refusal(|| self.invoke_store(door, &accessor, profile, data, &access, &vault));
        assert!(why.contains("Insufficient"), "refused for want of deposit, got: {why}");
        assert_eq!(used(), before, "a refused store writes nothing");
        assert!(transfers().is_empty(), "a refused store sends nothing");
        let row_after = self.c.secrets_storage.get(&key).map(|r| (r.encrypted_secrets, r.storage_deposit));
        assert_eq!(row_after, row_before);
        assert_eq!(self.c.secret_vault_bindings.get(&key), binding_before);
        self.check();
    }

    /// `update_access` by the row's owner attaching `attach`.
    fn update_access(&mut self, owner: &AccountId, accessor: SecretAccessor, profile: &str, access: Condition, attach: Attach) {
        let door = Door::Own(owner.clone());
        let key = Self::key(&door, &accessor, profile);
        let row = self.row(&key).expect("a row to update").clone();
        let estimate = self.estimate(&door, &accessor, profile, &row.data, &access, &None);
        let attached = attach.amount(estimate, row.held);
        let refund = attached + row.held - estimate;

        call(owner, attached);
        let before = used();
        self.c.update_access(accessor, profile.to_string(), access);
        let written = used() - before;

        let expected: Vec<(AccountId, u128)> = if refund == 0 { vec![] } else { vec![(owner.clone(), refund)] };
        assert_eq!(transfers(), expected, "the excess, and only it, goes back to the owner");
        let held = self.c.secrets_storage.get(&key).unwrap().storage_deposit;
        assert_eq!(held, estimate, "the row holds what the estimate for the new condition quoted");

        let charged = estimate as i128 - row.held as i128;
        self.kept += charged;
        self.max_over = self.max_over.max(bytes(charged) - written);
        let r = self.rows.iter_mut().find(|r| r.key == key).unwrap();
        r.held = held;
        r.priced_bound = r.vault.is_some();
        r.legacy = false;
        self.check();
    }

    fn refused_update(&mut self, owner: &AccountId, accessor: SecretAccessor, profile: &str, access: Condition, attached: u128) {
        let key = SecretKey { accessor: accessor.clone(), profile: profile.to_string(), owner: owner.clone() };
        let before_row = self.c.secrets_storage.get(&key).map(|r| (r.storage_deposit, borsh_len(&r.access)));
        call(owner, attached);
        let before = used();
        let why = refusal(|| self.c.update_access(accessor, profile.to_string(), access));
        assert!(why.contains("Insufficient deposit"), "refused for want of deposit, got: {why}");
        assert_eq!(used(), before);
        assert!(transfers().is_empty());
        assert_eq!(self.c.secrets_storage.get(&key).map(|r| (r.storage_deposit, borsh_len(&r.access))), before_row);
        self.check();
    }

    /// A delete through the row's own door: `delete_secrets` by its owner, or
    /// `delete_agent_secret` submitted by `submitter` (the payer when `None`).
    /// The deposit held goes to the row's owner, whoever submits.
    fn delete(&mut self, key: &SecretKey, submitter: Option<AccountId>) {
        let row = self.row(key).expect("a row to delete").clone();
        let before = match &row.door {
            Door::Own(owner) => {
                call(owner, 0);
                let before = used();
                self.c.delete_secrets(key.accessor.clone(), key.profile.clone());
                before
            }
            Door::Agent { seed, payer } => {
                let submitter = submitter.unwrap_or_else(|| payer.clone());
                let a = agent(*seed);
                let message = crate::secrets::secret_delete_message(&a.pubkey, &key.accessor, &key.profile, &submitter);
                call(&submitter, 0);
                let before = used();
                self.c.delete_agent_secret(a.pubkey, key.accessor.clone(), key.profile.clone(), sign(&a.signing, &message));
                before
            }
        };
        let freed = before - used();
        assert_eq!(
            transfers(),
            vec![(key.owner.clone(), row.held)],
            "a delete returns exactly the deposit held, to the row's owner"
        );
        assert!(self.c.secrets_storage.get(key).is_none());
        assert!(self.c.secret_vault_bindings.get(key).is_none());
        self.kept -= row.held as i128;
        self.rows.retain(|r| &r.key != key);
        assert!(freed > 0);
        self.check();
    }

    fn unbind(&mut self, key: &SecretKey) {
        call(&key.owner, 0);
        let before = used();
        self.c.unbind_secret_vault(key.accessor.clone(), key.profile.clone());
        assert!(used() <= before);
        assert!(transfers().is_empty(), "an unbind refunds nothing: the next write settles the binding");
        let r = self.rows.iter_mut().find(|r| &r.key == key).unwrap();
        r.vault = None;
        self.check();
    }

    /// Set the deposit a row holds, as an older formula left it. The contract
    /// is taken to have kept exactly that.
    fn set_held(&mut self, key: &SecretKey, held: u128) {
        let mut stored = self.c.secrets_storage.get(key).unwrap();
        let r = self.rows.iter_mut().find(|r| &r.key == key).unwrap();
        self.kept += held as i128 - r.held as i128;
        r.held = held;
        r.legacy = true;
        stored.storage_deposit = held;
        let before = used();
        self.c.secrets_storage.insert(key, &stored);
        assert_eq!(used(), before, "the deposit is fixed-width: setting it writes no byte");
        self.check();
    }

    /// Bytes the contract keeps above what it wrote, as the model has it.
    fn model_over(&self) -> i128 {
        let mut per_owner: BTreeMap<AccountId, i128> = BTreeMap::new();
        let mut over = 0;
        for r in &self.rows {
            *per_owner.entry(r.key.owner.clone()).or_default() += 1;
            match (r.priced_bound, r.vault) {
                (true, Some(len)) => over += LONGEST - len,
                (true, None) => over += priced_binding(&r.key),
                (false, None) => {}
                (false, Some(_)) => panic!("a bound row whose deposit leaves the binding out"),
            }
        }
        for (owner, n) in per_owner {
            over += (n - 1) * index_record(&owner);
        }
        over
    }

    fn check(&self) {
        let held: u128 = self.rows.iter().map(|r| r.held).sum();
        assert_eq!(self.kept, held as i128, "the contract keeps exactly the deposits its rows hold");
        for r in &self.rows {
            assert_eq!(self.c.secrets_storage.get(&r.key).unwrap().storage_deposit, r.held);
        }
        if self.rows.iter().any(|r| r.legacy) {
            return;
        }
        let written = used() - self.base;
        assert!(
            written * PRICE as i128 <= self.kept,
            "the contract pays for {} bytes",
            written - bytes(self.kept)
        );
        assert_eq!(bytes(self.kept) - written, self.model_over(), "kept above written: exactly the model's slack");
    }

    /// Delete every row, through its own door, and land on the empty state.
    fn delete_all(&mut self) {
        while let Some(r) = self.rows.first().cloned() {
            self.delete(&r.key, None);
        }
        assert_eq!(used(), self.base, "every byte a row wrote is freed");
        assert_eq!(self.kept, 0);
    }
}

// ── the price ────────────────────────────────────────────────────────────────

/// The price the formulas multiply by is the protocol's, and a record costs
/// its key, its value and the 40 bytes the protocol adds — measured, not
/// assumed.
#[test]
fn the_price_and_the_record_overhead_are_the_protocols() {
    let _c = fresh();
    assert_eq!(STORAGE_PRICE_PER_BYTE, env::storage_byte_cost().as_yoctonear());
    assert_eq!(STORAGE_RECORD_OVERHEAD, 40);
    let before = used();
    env::storage_write(b"k", b"");
    assert_eq!(used() - before, 40 + 1);
    env::storage_write(b"kk", &[0u8; 100]);
    assert_eq!(used() - before, 40 + 1 + 40 + 2 + 100);
}

// ── secrets: one row ─────────────────────────────────────────────────────────

/// Every accessor kind at the repository's bounds (1, 255, 256 bytes, with no
/// branch, the shortest and the longest), every owner length and both profile
/// bounds: a first row is charged exactly the bytes it writes, and its delete
/// frees them all and returns the deposit.
#[test]
fn a_first_row_of_every_accessor_and_owner_is_charged_exactly_its_bytes() {
    let mut cases = 0;
    for owner in owners() {
        for accessor in accessors() {
            for profile in ["p".to_string(), "p".repeat(64)] {
                let mut s = Secrets::new(fresh_with_project());
                s.put(&owner, accessor.clone(), &profile, "c", Condition::AllowAll);
                assert_eq!(s.max_over, 0, "{owner} {accessor:?} {profile}: charged exactly the bytes written");
                s.delete_all();
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 4 * 9 * 2);
}

/// Ciphertexts from one byte to past nine kilobytes, for every owner length.
#[test]
fn a_ciphertext_of_any_size_is_charged_exactly_its_bytes() {
    for owner in owners() {
        for size in [1usize, 2, 63, 64, 65, 1000, 4096, 9216, 9217, 20_000] {
            let mut s = Secrets::new(fresh());
            s.put(&owner, wasm(1), "default", &"c".repeat(size), Condition::AllowAll);
            assert_eq!(s.max_over, 0, "{owner}, {size} B");
            s.delete_all();
        }
    }
}

/// Access conditions by their borsh size: `AllowAll`, whitelists of 0, 1 and
/// 100 accounts, one at every bound the contract sets, and `AllowAll` under 64
/// wrappers.
#[test]
fn an_access_condition_is_charged_exactly_its_bytes() {
    for owner in owners() {
        for access in conditions() {
            let mut s = Secrets::new(fresh_with_project());
            s.put(&owner, project(), "default", "c", access.clone());
            assert_eq!(s.max_over, 0, "{owner}, condition of {} B", borsh_len(&access));
            s.delete_all();
        }
    }
}

/// The contract's own repository bound: 256 bytes is stored, 257 and more is
/// neither quoted nor stored, and a branch past 255 bytes is not stored.
#[test]
fn a_repository_past_its_bound_is_neither_quoted_nor_stored() {
    for len in [257usize, 258, 1000] {
        let mut c = fresh();
        let why = refusal(|| {
            c.estimate_storage_cost(repo(len, None), "p".into(), accounts(1), "c".into(), Condition::AllowAll, None);
        });
        assert!(why.contains(&format!("Repository too long: {len} bytes, at most 256")), "{why}");
        call(&accounts(1), HUGE);
        let before = used();
        let why = refusal(|| c.store_secrets(repo(len, Some(1)), "p".into(), "c".into(), Condition::AllowAll, None));
        assert!(why.contains(&format!("Repository too long: {len} bytes, at most 256")), "{why}");
        assert_eq!(used(), before);
        assert!(transfers().is_empty());
    }
    let mut c = fresh();
    call(&accounts(1), HUGE);
    let why = refusal(|| c.store_secrets(repo(1, Some(256)), "p".into(), "c".into(), Condition::AllowAll, None));
    assert!(why.contains("Branch name too long"), "{why}");
}

/// Every `Repo` accessor the store refuses — an empty repository, one past
/// 256 bytes, an empty branch, a branch past 255 — the estimate refuses with
/// the same words, and the store writes nothing.
#[test]
fn a_repo_accessor_the_store_refuses_is_not_quoted() {
    let cases = [
        (repo(0, None), "Repository cannot be empty"),
        (repo(0, Some(1)), "Repository cannot be empty"),
        (repo(257, None), "Repository too long: 257 bytes, at most 256"),
        (repo(1, Some(0)), "Branch name cannot be empty if provided"),
        (repo(1, Some(256)), "Branch name too long (max 255 chars)"),
        (repo(256, Some(256)), "Branch name too long (max 255 chars)"),
    ];
    for (accessor, words) in cases {
        let mut c = fresh();
        let why = refusal(|| {
            c.estimate_storage_cost(accessor.clone(), "p".into(), accounts(1), "c".into(), Condition::AllowAll, None);
        });
        assert!(why.contains(words), "estimate of {accessor:?}: {why}");
        call(&accounts(1), HUGE);
        let before = used();
        let why = refusal(|| c.store_secrets(accessor.clone(), "p".into(), "c".into(), Condition::AllowAll, None));
        assert!(why.contains(words), "store of {accessor:?}: {why}");
        assert_eq!(used(), before);
        assert!(transfers().is_empty());
    }
    let c = fresh();
    c.estimate_storage_cost(repo(256, Some(255)), "p".into(), accounts(1), "c".into(), Condition::AllowAll, None);
}

/// A condition past a bound is refused by the estimate and by the store with
/// the same words, and the store writes nothing.
#[test]
fn a_condition_past_its_bounds_is_neither_quoted_nor_stored() {
    let pattern = |n: usize| Condition::AccountPattern { pattern: "x".repeat(n) };
    let or = |conditions: Vec<Condition>| Condition::Logic { operator: types::LogicOperatorV1::Or, conditions };
    let read = || Condition::NearBalance { operator: types::ComparisonOperatorV1::Gte, value: NearToken::from_near(1) };
    let cases = vec![
        or((0..17).map(|_| pattern(1)).collect()),
        or(vec![pattern(4096), pattern(1)]),
        or((0..6).map(|_| read()).collect()),
        Condition::Not { condition: Box::new(or(vec![])) },
        Condition::Predecessor { condition: Box::new(Condition::WasmHash { hash: "AB".repeat(32) }) },
    ];
    for access in cases {
        let mut c = fresh();
        let quoted = refusal(|| {
            c.estimate_storage_cost(wasm(1), "p".into(), accounts(1), "c".into(), access.clone(), None);
        });
        call(&accounts(1), HUGE);
        let before = used();
        let stored = refusal(|| c.store_secrets(wasm(1), "p".into(), "c".into(), access.clone(), None));
        assert_eq!(quoted, stored);
        assert_eq!(used(), before);
        assert!(transfers().is_empty());
    }
}

// ── secrets: the owner's index ───────────────────────────────────────────────

/// Each later row of an owner pays the index record again — the whole of its
/// margin — and the index record goes with the last row, whichever that is.
#[test]
fn later_rows_pay_the_index_record_again_and_the_last_delete_frees_it() {
    let mut most = i128::MIN;
    for owner in owners() {
        for delete_order in [[0usize, 1, 2, 3, 4], [4, 3, 2, 1, 0], [2, 0, 4, 1, 3]] {
            let mut s = Secrets::new(fresh_with_project());
            let accessors = [wasm(1), wasm(2), repo(256, Some(255)), project(), repo(1, None)];
            for (i, accessor) in accessors.iter().enumerate() {
                s.max_over = i128::MIN;
                s.put(&owner, accessor.clone(), &format!("p{i}"), &"c".repeat(100 * (i + 1)), whitelist(i));
                let expected = if i == 0 { 0 } else { index_record(&owner) };
                assert_eq!(s.max_over, expected, "{owner}, row {i}");
                most = most.max(s.max_over);
            }
            let keys: Vec<SecretKey> = s.rows.iter().map(|r| r.key.clone()).collect();
            for i in delete_order {
                s.delete(&keys[i], None);
            }
            assert_eq!(used(), s.base);
            assert!(s.c.user_secrets_index.get(&owner).is_none(), "the index record is gone with the last row");
        }
    }
}

/// A row stored again after its owner's last row went pays the index record
/// as a first row does.
#[test]
fn a_row_after_the_last_was_deleted_is_a_first_row_again() {
    let owner = account_of_len(64, 'o');
    let mut s = Secrets::new(fresh());
    s.put(&owner, wasm(1), "a", "c", Condition::AllowAll);
    s.put(&owner, wasm(2), "b", "c", Condition::AllowAll);
    let keys: Vec<SecretKey> = s.rows.iter().map(|r| r.key.clone()).collect();
    s.delete(&keys[0], None);
    s.delete(&keys[1], None);
    s.max_over = i128::MIN;
    s.put(&owner, wasm(3), "c", "c", Condition::AllowAll);
    assert_eq!(s.max_over, 0);
    s.delete_all();
}

/// Owners of every length, own and agent secrets, interleaved over a long
/// generated run of stores, re-stores, access edits, binds, unbinds and
/// deletes: after every call the contract keeps exactly what its rows hold and
/// that covers every byte written; at the end every byte is freed and every
/// deposit returned.
#[test]
fn many_owners_interleaved_never_cost_the_contract() {
    let mut s = Secrets::new(fresh_with_project());
    let author = account_of_len(13, 'u');
    let mut doors: Vec<Door> = owners().into_iter().map(Door::Own).collect();
    doors.push(Door::Agent { seed: 50, payer: author.clone() });
    doors.push(Door::Agent { seed: 51, payer: agent(51).account });
    let vaults = [None, Some(account_of_len(2, 'v')), Some(account_of_len(64, 'v'))];
    let datas = [1usize, 300, 9217];

    let mut seed: u64 = 0x5eed;
    let mut next = |n: usize| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((seed >> 33) as usize) % n
    };
    for step in 0..400 {
        let door = doors[next(doors.len())].clone();
        let is_agent = matches!(door, Door::Agent { .. });
        let accessor = match next(3) {
            0 => wasm(next(4) as u8),
            1 if !is_agent => repo(1 + next(256), Some(1 + next(255))),
            _ => project(),
        };
        let profile = format!("p{}", next(3));
        let key = Secrets::key(&door, &accessor, &profile);
        let exists = s.row(&key).is_some();
        match next(10) {
            0..=4 => {
                let attach = [Attach::Estimate, Attach::Difference, Attach::DifferencePlus(7 * PRICE + 3)][next(3)];
                let data = "c".repeat(datas[next(3)] + step);
                let vault = vaults[next(3)].clone();
                s.store(&door, accessor, &profile, &data, conditions()[next(6)].clone(), vault, attach);
            }
            5 | 6 if exists && !is_agent => {
                let attach = [Attach::Estimate, Attach::Difference][next(2)];
                s.update_access(&door.owner(), accessor, &profile, conditions()[next(6)].clone(), attach);
            }
            7 if exists && !is_agent => s.unbind(&key),
            _ if exists => s.delete(&key, None),
            _ => {}
        }
    }
    assert!(s.rows.len() > 3, "the run ends with rows of several owners");
    s.delete_all();
}

// ── secrets: the vault binding ───────────────────────────────────────────────

/// A binding is charged its key and a vault at the longest account: the
/// margin is that account's slack, 0 for a vault of 64 bytes.
#[test]
fn a_vault_binding_is_charged_at_the_longest_account() {
    for owner in owners() {
        for vault_len in [2usize, 13, 64] {
            let vault = account_of_len(vault_len, 'v');
            let mut s = Secrets::new(fresh());
            s.store(&Door::Own(owner.clone()), wasm(1), "p", "c", Condition::AllowAll, Some(vault), Attach::Estimate);
            assert_eq!(s.max_over, LONGEST - vault_len as i128, "{owner}, vault of {vault_len}");
            s.delete_all();
        }
    }
}

/// A store without a vault keeps the binding and its price; a rebind to a
/// vault of another length changes nothing priced; an unbind leaves the
/// deposit until the next write settles it, which then refunds the binding.
#[test]
fn a_binding_stays_funded_through_rebinds_and_is_settled_after_an_unbind() {
    let owner = account_of_len(13, 'n');
    let door = Door::Own(owner.clone());
    let mut s = Secrets::new(fresh());
    s.store(&door, wasm(1), "p", "c", Condition::AllowAll, Some(account_of_len(2, 'v')), Attach::Estimate);
    s.store(&door, wasm(1), "p", "cc", Condition::AllowAll, None, Attach::Difference);
    assert!(s.c.secret_vault_bindings.get(&s.rows[0].key).is_some(), "a store without a vault keeps the binding");
    s.store(&door, wasm(1), "p", "cc", Condition::AllowAll, Some(account_of_len(64, 'v')), Attach::Difference);
    s.store(&door, wasm(1), "p", "c", Condition::AllowAll, Some(account_of_len(13, 'v')), Attach::Estimate);
    let key = s.rows[0].key.clone();
    s.unbind(&key);
    let held_before = s.rows[0].held;
    s.update_access(&owner, wasm(1), "p", Condition::AllowAll, Attach::Difference);
    assert_eq!(held_before - s.rows[0].held, priced_binding(&key) as u128 * PRICE, "the binding's price comes back");
    s.delete_all();
}

// ── secrets: writing over a row ──────────────────────────────────────────────

/// A store over an existing row — bigger, smaller, the same, with every
/// attachment — settles against the deposit held: the row ends holding the
/// estimate, and whatever was attached above the difference comes back.
#[test]
fn a_re_store_settles_against_the_held_deposit() {
    for owner in owners() {
        for (from, to) in [(100usize, 5000usize), (5000, 100), (700, 700), (1, 9217), (9217, 1)] {
            for attach in [Attach::Estimate, Attach::Difference, Attach::DifferencePlus(1), Attach::DifferencePlus(HUGE)] {
                let mut s = Secrets::new(fresh());
                s.put(&owner, wasm(1), "other", "c", Condition::AllowAll);
                s.put(&owner, wasm(1), "p", &"c".repeat(from), whitelist(2));
                s.max_over = i128::MIN;
                s.store(&Door::Own(owner.clone()), wasm(1), "p", &"d".repeat(to), whitelist(2), None, attach);
                assert_eq!(s.max_over, 0, "a re-store is charged exactly what it adds");
                s.delete_all();
            }
        }
    }
}

/// `update_access` growing and shrinking the condition, each step settled
/// against the deposit held, with the difference attached or the whole
/// estimate.
#[test]
fn an_access_update_grows_and_shrinks_against_the_held_deposit() {
    let steps = [whitelist(0), whitelist(1), whitelist(100), whitelist(1), Condition::AllowAll, condition_at_the_bounds(), wrapped(64), whitelist(100)];
    for owner in owners() {
        for attach in [Attach::Difference, Attach::Estimate, Attach::DifferencePlus(PRICE)] {
            let mut s = Secrets::new(fresh());
            s.store(&Door::Own(owner.clone()), wasm(1), "p", "c", Condition::AllowAll, Some(account_of_len(13, 'v')), Attach::Estimate);
            for access in steps.iter() {
                s.max_over = i128::MIN;
                s.update_access(&owner, wasm(1), "p", access.clone(), attach);
                assert_eq!(s.max_over, 0, "an access edit is charged exactly what it adds");
            }
            s.delete_all();
        }
    }
}

/// One yoctoNEAR short is refused, on every write path, with nothing written,
/// nothing sent and the row as it was.
#[test]
fn a_deposit_one_yocto_short_is_refused_on_every_secret_write() {
    for owner in owners() {
        let door = Door::Own(owner.clone());
        let mut s = Secrets::new(fresh());

        // A first row, and one with a binding.
        let e = s.estimate(&door, &wasm(1), "p", "cc", &whitelist(3), &None);
        s.refused_store(&door, wasm(1), "p", "cc", whitelist(3), None, e - 1);
        s.refused_store(&door, wasm(1), "p", "cc", whitelist(3), None, 0);
        let vault = Some(account_of_len(64, 'v'));
        let e = s.estimate(&door, &wasm(1), "p", "cc", &whitelist(3), &vault);
        s.refused_store(&door, wasm(1), "p", "cc", whitelist(3), vault.clone(), e - 1);

        // A re-store that grows.
        s.put(&owner, wasm(1), "p", "cc", whitelist(3));
        let held = s.rows[0].held;
        let e = s.estimate(&door, &wasm(1), "p", &"c".repeat(500), &whitelist(3), &None);
        s.refused_store(&door, wasm(1), "p", &"c".repeat(500), whitelist(3), None, e - held - 1);
        let e = s.estimate(&door, &wasm(1), "p", "cc", &whitelist(3), &vault);
        s.refused_store(&door, wasm(1), "p", "cc", whitelist(3), vault, e - held - 1);

        // An access update that grows.
        let e = s.estimate(&door, &wasm(1), "p", "cc", &whitelist(4), &None);
        s.refused_update(&owner, wasm(1), "p", whitelist(4), e - held - 1);
        s.delete_all();
    }

    // An agent's secret, paid by an author.
    let mut s = Secrets::new(fresh_with_project());
    let door = Door::Agent { seed: 60, payer: accounts(2) };
    let e = s.estimate(&door, &project(), "p", "cc", &Condition::AllowAll, &None);
    s.refused_store(&door, project(), "p", "cc", Condition::AllowAll, None, e - 1);
}

/// Arithmetic at the edges: exactly the price takes it whole, nothing at all
/// settles a write that does not grow, and a deposit the size of the supply or
/// the most the runtime admits — on a first row and on a held one — comes
/// back less the price, without overflowing.
#[test]
fn a_secret_deposit_at_the_price_or_far_above_settles_exactly() {
    let owner = account_of_len(64, 'o');
    let door = Door::Own(owner.clone());
    let mut s = Secrets::new(fresh());
    let e = s.estimate(&door, &wasm(1), "p", "c", &Condition::AllowAll, &None);
    s.store(&door, wasm(1), "p", "c", Condition::AllowAll, None, Attach::Exact(e));
    s.store(&door, wasm(1), "p", "c", Condition::AllowAll, None, Attach::Exact(0));
    s.store(&door, wasm(1), "p", "cc", Condition::AllowAll, None, Attach::Exact(PRICE));
    s.store(&door, wasm(1), "p", "c", Condition::AllowAll, None, Attach::Exact(HUGE));
    s.update_access(&owner, wasm(1), "p", whitelist(5), Attach::Exact(HUGE));
    s.update_access(&owner, wasm(1), "p", whitelist(5), Attach::Exact(0));
    s.store(&door, wasm(1), "p", "c", Condition::AllowAll, None, Attach::Exact(MOST));
    s.update_access(&owner, wasm(1), "p", whitelist(9), Attach::Exact(MOST));
    s.store(&door, wasm(2), "p", "c", Condition::AllowAll, None, Attach::Exact(MOST));
    s.delete_all();
}

// ── secrets: rows priced by an older formula ─────────────────────────────────

/// A row holding a deposit an older formula set — far lower, a byte lower, a
/// byte higher, far higher, nothing at all — keeps it until its next write,
/// which counts it toward the new price: an access edit, a re-store bigger,
/// smaller or the same, with the difference or the whole estimate attached.
/// A delete returns exactly what the row holds.
#[test]
fn a_row_priced_by_an_older_formula_is_settled_on_its_next_write() {
    #[derive(Clone, Copy, Debug)]
    enum Next {
        Access,
        Bigger,
        Smaller,
        Same,
        Delete,
    }
    for owner in [account_of_len(2, 'a'), account_of_len(64, 'o')] {
        for legacy in [Some(-300i128), Some(-1), Some(1), Some(1000), None] {
            for next in [Next::Access, Next::Bigger, Next::Smaller, Next::Same, Next::Delete] {
                for attach in [Attach::Difference, Attach::Estimate] {
                    let door = Door::Own(owner.clone());
                    let mut s = Secrets::new(fresh());
                    s.put(&owner, wasm(1), "keep", "c", Condition::AllowAll);
                    s.store(&door, wasm(1), "old", &"c".repeat(400), whitelist(2), Some(account_of_len(13, 'v')), Attach::Estimate);
                    let key = s.rows[1].key.clone();
                    let held = match legacy {
                        Some(delta) => (s.rows[1].held as i128 + delta * PRICE as i128) as u128,
                        None => 0,
                    };
                    s.set_held(&key, held);
                    match next {
                        Next::Access => s.update_access(&owner, wasm(1), "old", whitelist(2), attach),
                        Next::Bigger => s.store(&door, wasm(1), "old", &"c".repeat(900), whitelist(2), None, attach),
                        Next::Smaller => s.store(&door, wasm(1), "old", "c", whitelist(2), None, attach),
                        Next::Same => s.store(&door, wasm(1), "old", &"c".repeat(400), whitelist(2), None, attach),
                        Next::Delete => {
                            if held == 0 {
                                // Nothing held, nothing to send: the delete frees the bytes alone.
                                call(&owner, 0);
                                s.c.delete_secrets(wasm(1), "old".into());
                                assert!(transfers().is_empty(), "{legacy:?}");
                                s.rows.retain(|r| r.key != key);
                                s.check();
                            } else {
                                s.delete(&key, None);
                            }
                        }
                    }
                    s.delete_all();
                }
            }
        }
    }
}

// ── agent secrets ────────────────────────────────────────────────────────────

/// An agent's secret paid by the wallet itself — the agent's own account
/// submits — and by an author: a project or a wasm hash, an ordinary profile
/// or the agent's own account as profile, with and without a vault. A first
/// row is charged exactly its bytes, the excess goes back to whoever paid, a
/// smaller store over it returns the row's surplus to the agent's account, and
/// `delete_agent_secret` returns the deposit held to the agent's account.
#[test]
fn an_agent_secret_is_charged_exactly_its_bytes_whoever_pays() {
    let author = account_of_len(64, 'u');
    for payer_is_wallet in [true, false] {
        for accessor in [project(), wasm(9)] {
            for own_profile in [false, true] {
                for vault in [None, Some(account_of_len(64, 'v'))] {
                    for attach in [Attach::Estimate, Attach::Exact(HUGE)] {
                        let a = agent(70);
                        let payer = if payer_is_wallet { a.account.clone() } else { author.clone() };
                        let door = Door::Agent { seed: 70, payer };
                        let profile = if own_profile { a.account.to_string() } else { "default".to_string() };
                        let mut s = Secrets::new(fresh_with_project());
                        s.store(&door, accessor.clone(), &profile, &"c".repeat(600), whitelist(1), vault.clone(), attach);
                        assert_eq!(s.max_over, 0, "payer is wallet: {payer_is_wallet}, {accessor:?}");
                        s.store(&door, accessor.clone(), &profile, &"c".repeat(60), whitelist(1), None, Attach::Difference);
                        s.delete_all();
                    }
                }
            }
        }
    }
}

/// The deposit of an agent's secret goes back to the agent's account, whoever
/// submits the delete: the author who paid it, or another account the agent's
/// key names. The submitter gets nothing.
#[test]
fn an_agent_secret_delete_returns_the_deposit_to_the_agent_whoever_submits() {
    let author = account_of_len(13, 'u');
    let other = account_of_len(2, 'z');
    let a = agent(71);
    let mut s = Secrets::new(fresh_with_project());
    let door = Door::Agent { seed: 71, payer: author };
    s.store(&door, project(), "a", "c", Condition::AllowAll, None, Attach::Estimate);
    s.store(&door, wasm(3), "b", "c", Condition::AllowAll, None, Attach::Estimate);
    let rows: Vec<(SecretKey, u128)> = s.rows.iter().map(|r| (r.key.clone(), r.held)).collect();

    // Stored by the author, deleted by the author.
    s.delete(&rows[0].0, None);
    assert_eq!(transfers(), vec![(a.account.clone(), rows[0].1)], "the author's delete pays the agent's account");

    // Deleted by an account that paid nothing.
    s.delete(&rows[1].0, Some(other));
    assert_eq!(transfers(), vec![(a.account.clone(), rows[1].1)], "a third submitter's delete pays the agent's account");
    assert_eq!(used(), s.base);
}

/// The wallet pays the stake of its agent's secret; a third account then sends
/// a smaller store over it, signed for that account, attaching nothing. The
/// third account gets nothing back, and the agent's account gets what the row
/// held above its new price.
#[test]
fn a_wallet_paid_agent_secret_overwritten_by_a_third_payer_returns_the_surplus_to_the_agent() {
    let a = agent(73);
    let third = account_of_len(13, 't');
    let mut s = Secrets::new(fresh_with_project());
    let wallet = Door::Agent { seed: 73, payer: a.account.clone() };
    let by_third = Door::Agent { seed: 73, payer: third.clone() };
    s.store(&wallet, project(), "p", &"c".repeat(5000), whitelist(2), None, Attach::Estimate);
    let held = s.rows[0].held;
    let estimate = s.estimate(&by_third, &project(), "p", "c", &whitelist(2), &None);
    assert!(held > estimate, "the overwrite must shrink the row for this to mean anything");

    s.store(&by_third, project(), "p", "c", whitelist(2), None, Attach::Exact(0));
    assert_eq!(transfers(), vec![(a.account.clone(), held - estimate)], "the payer gets 0, the agent the surplus");
    assert_eq!(s.rows[0].held, estimate, "the row holds exactly its price");

    // Attaching something on a shrink: the attachment back to the third
    // account, the surplus to the agent's.
    let held = s.rows[0].held;
    s.store(&by_third, project(), "p", "c", whitelist(0), None, Attach::Exact(7 * PRICE));
    let estimate = s.rows[0].held;
    assert_eq!(transfers(), vec![(third.clone(), 7 * PRICE), (a.account.clone(), held - estimate)]);

    // A growth: the third account pays the difference out of its attachment
    // and gets the rest back; the agent's account gets nothing.
    s.store(&by_third, project(), "p", &"c".repeat(900), whitelist(2), None, Attach::DifferencePlus(3 * PRICE));
    assert_eq!(transfers(), vec![(third, 3 * PRICE)]);
    s.delete_all();
}

/// A store over a row by its own owner — `store_secrets`, and an agent's
/// secret paid by the agent's own account — settles as it always has: one
/// transfer to the owner of the attachment plus the held deposit, less the new
/// price.
#[test]
fn a_re_store_by_the_owner_itself_is_one_transfer_of_attached_plus_held_less_price() {
    let a = agent(74);
    let owner = account_of_len(13, 'n');
    for door in [Door::Own(owner.clone()), Door::Agent { seed: 74, payer: a.account.clone() }] {
        for (from, to, attach) in [
            (5000usize, 1usize, HUGE),
            (5000, 1, 0),
            (1, 5000, HUGE),
            (700, 700, PRICE),
        ] {
            let accessor = match door {
                Door::Own(_) => wasm(1),
                Door::Agent { .. } => project(),
            };
            let mut s = Secrets::new(fresh_with_project());
            s.store(&door, accessor.clone(), "p", &"c".repeat(from), whitelist(2), None, Attach::Estimate);
            let held = s.rows[0].held;
            let estimate = s.estimate(&door, &accessor, "p", &"d".repeat(to), &whitelist(2), &None);
            s.store(&door, accessor, "p", &"d".repeat(to), whitelist(2), None, Attach::Exact(attach));
            let refund = attach + held - estimate;
            let expected = if refund == 0 { vec![] } else { vec![(door.owner(), refund)] };
            assert_eq!(transfers(), expected, "{from} -> {to}, attached {attach}");
            s.delete_all();
        }
    }
}

/// A store over an agent's secret by any payer — the wallet itself, the
/// author who paid it, an account that paid nothing — bigger, smaller or the
/// same, with every attachment: charged exactly what it adds, and the contract
/// keeps exactly the deposits its rows hold and never pays for a byte.
#[test]
fn an_agent_secret_re_store_by_any_payer_keeps_the_storage_books() {
    let a = agent(75);
    let author = account_of_len(64, 'u');
    let third = account_of_len(2, 'z');
    for second in [a.account.clone(), author.clone(), third] {
        for (from, to) in [(100usize, 5000usize), (5000, 100), (700, 700)] {
            for attach in [Attach::Estimate, Attach::Difference, Attach::DifferencePlus(1), Attach::DifferencePlus(HUGE)] {
                let mut s = Secrets::new(fresh_with_project());
                let first = Door::Agent { seed: 75, payer: author.clone() };
                s.store(&first, wasm(1), "other", "c", Condition::AllowAll, None, Attach::Estimate);
                s.store(&first, project(), "p", &"c".repeat(from), whitelist(2), Some(account_of_len(13, 'v')), Attach::Estimate);
                s.max_over = i128::MIN;
                let door = Door::Agent { seed: 75, payer: second.clone() };
                s.store(&door, project(), "p", &"d".repeat(to), whitelist(2), None, attach);
                assert_eq!(s.max_over, 0, "a re-store is charged exactly what it adds");
                s.delete_all();
            }
        }
    }
}

/// An agent's account holds secrets through both doors at once — its own
/// `store_secrets` and `store_agent_secret` paid by an author — in one owner
/// index, charged once for its record.
#[test]
fn own_and_agent_secrets_of_one_owner_share_one_index() {
    let a = agent(72);
    let mut s = Secrets::new(fresh_with_project());
    let author = Door::Agent { seed: 72, payer: account_of_len(64, 'u') };
    let own = Door::Own(a.account.clone());
    s.store(&author, project(), "a", "c", Condition::AllowAll, None, Attach::Estimate);
    s.max_over = i128::MIN;
    s.store(&own, wasm(4), "b", "c", Condition::AllowAll, None, Attach::Estimate);
    assert_eq!(s.max_over, index_record(&a.account));
    s.max_over = i128::MIN;
    s.store(&author, wasm(5), "c", "c", Condition::AllowAll, Some(account_of_len(64, 'v')), Attach::Estimate);
    assert_eq!(s.max_over, index_record(&a.account));
    s.delete_all();
}

// ── payment keys ─────────────────────────────────────────────────────────────

fn payment_key() -> SecretAccessor {
    SecretAccessor::System(SystemSecretType::PaymentKey)
}

/// `owner` stores payment key `nonce` attaching the estimate; the bytes the
/// call charged above what it wrote, and the deposit the key holds.
fn store_payment_key(c: &mut Contract, owner: &AccountId, nonce: u32) -> (i128, u128) {
    let estimate = c
        .estimate_storage_cost(payment_key(), nonce.to_string(), owner.clone(), "blob".into(), Condition::AllowAll, None)
        .0;
    call(owner, estimate);
    let before = used();
    c.store_secrets(payment_key(), nonce.to_string(), "blob".into(), Condition::AllowAll, None);
    let written = used() - before;
    assert!(transfers().is_empty());
    let held = c.secrets_storage.get(&SecretKey { accessor: payment_key(), profile: nonce.to_string(), owner: owner.clone() })
        .unwrap()
        .storage_deposit;
    (bytes(estimate as i128) - written, held)
}

/// A payment key is charged its row, its index element, its ledger and, on
/// the owner's first key, its index record and the nonce floor entry (kept
/// apart from the key's refundable deposit). The margin is the ledger's
/// closing time, priced present and written absent; later keys add the index
/// record.
#[test]
fn a_payment_key_is_charged_its_bytes_plus_the_ledger_slack() {
    for owner in owners() {
        let mut c = fresh();
        let base = used();
        let (over, first_held) = store_payment_key(&mut c, &owner, 1);
        assert_eq!(over, LEDGER_SLACK, "{owner}: first key");
        let (over, second_held) = store_payment_key(&mut c, &owner, 2);
        assert_eq!(over, LEDGER_SLACK + index_record(&owner), "{owner}: second key");
        assert_eq!(first_held, second_held, "the floor entry is not in a key's deposit");
        let kept = bytes((first_held + second_held) as i128) + floor_record(&owner);
        assert!(kept >= used() - base);
    }
}

/// A delete answered by the worker returns exactly the deposit the key holds
/// to its owner and frees every byte the key wrote; the floor entry stays.
#[test]
fn a_deleted_payment_key_returns_its_deposit_and_leaves_the_floor() {
    for owner in owners() {
        let mut c = fresh();
        let base = used();
        let (_, held1) = store_payment_key(&mut c, &owner, 1);
        let (_, held2) = store_payment_key(&mut c, &owner, 2);
        for (nonce, held) in [(2u32, held2), (1, held1)] {
            call(&accounts(0), 0);
            c.on_delete_payment_key_response(owner.clone(), nonce, Ok(DeletePaymentKeyResult::Success));
            assert_eq!(transfers(), vec![(owner.clone(), held)]);
        }
        assert_eq!(used() - base, floor_record(&owner), "only the floor entry is left");
    }
}

/// Bytes of a payment key's in-flight record (`PaymentKeyId → KeyFlight`):
/// the key's owner and nonce, a `u32`, four `u64`s and two `bool`s.
fn flight_record(owner: &AccountId) -> i128 {
    40 + 1 + (4 + owner.as_str().len() as i128 + 4) + (4 + 8 + 1 + 8 + 8 + 1 + 8)
}

/// Bytes of an owner's count of closing keys (`AccountId → u32`).
fn closing_count_record(owner: &AccountId) -> i128 {
    40 + 1 + 4 + owner.as_str().len() as i128 + 4
}

/// A key closed and claimed with nothing to pay is retired: its deposit comes
/// back to its owner and every byte the close wrote is freed, the floor entry
/// left.
///
/// Through the close the contract funds two records no deposit covers: the
/// key's in-flight record, written when the close is asked and kept (its
/// block height set) until the key is retired, and, once the close is
/// confirmed, the owner's count of closing keys. The ledger's closing time is
/// prepaid. The cost is accepted rather than charged: it is transient —
/// settled when the key is retired, which its owner does to get the deposit
/// back — it is at most one flight record per key and one count per owner,
/// and the key's own deposit, held all along, is about three times what the
/// contract funds (404 B against 140 B for the shortest owner, 962 B against
/// 264 B for the longest). The test pins that bound; a close that funds more
/// fails it.
#[test]
fn a_closed_payment_key_funds_at_most_its_close_records_and_returns_its_deposit() {
    for owner in owners() {
        let mut c = fresh();
        let base = used();
        let (_, held) = store_payment_key(&mut c, &owner, 1);
        let kept = bytes(held as i128) + floor_record(&owner);
        let unfunded = || (used() - base - kept).max(0);

        testing_env!(ctx(&owner, 1).block_height(100).build());
        c.close_payment_key(1);
        let pending = unfunded();

        testing_env!(ctx(&accounts(0), 0).block_height(101).block_timestamp(1_000_000_000_000).build());
        c.on_close_payment_key_response(owner.clone(), 1, Ok(DeletePaymentKeyResult::Success));
        let closing = unfunded();

        testing_env!(ctx(&accounts(0), 0)
            .block_height(200)
            .block_timestamp(1_000_000_000_000 + crate::refunds::REFUND_SETTLE_DELAY_NS + 1)
            .build());
        let answer =
            c.on_payment_key_refund_response(owner.clone(), 1, Ok(DeletePaymentKeyResult::Refund { amount: U128(0) }));
        assert!(matches!(answer, PromiseOrValue::Value(U128(0))));
        assert_eq!(transfers(), vec![(owner.clone(), held)]);
        assert_eq!(used() - base, floor_record(&owner), "retired: only the floor entry is left");

        let flight = flight_record(&owner);
        let count = closing_count_record(&owner);
        assert!(pending <= flight, "{owner}: answer pending, {pending} B unfunded, bound {flight} B");
        assert!(closing <= flight + count, "{owner}: closing, {closing} B unfunded, bound {} B", flight + count);
        assert!(bytes(held as i128) >= 2 * closing, "{owner}: the key's deposit is a multiple of what the contract funds");
    }
}

// ── wallet policies: the model ───────────────────────────────────────────────

fn wallet(seed: u8) -> (SigningKey, String) {
    let a = agent(seed);
    (a.signing, a.pubkey)
}

#[derive(Clone)]
struct Policy {
    pubkey: String,
    owner: AccountId,
    beneficiary: Option<AccountId>,
    held: u128,
    legacy: bool,
}

/// A contract and the model of its wallet policies. The version records are
/// kept apart: charged on a wallet's first write and never refunded, they are
/// checked by `a_first_policy_write_pays_for_its_version_record`.
struct Policies {
    c: Contract,
    base: i128,
    /// yoctoNEAR kept for policies: attached, less what was sent back, less
    /// the version records' charges.
    kept: i128,
    /// Bytes of the version records written.
    meta_bytes: i128,
    rows: Vec<Policy>,
    max_over: i128,
}

impl Policies {
    fn new(c: Contract) -> Self {
        Policies { c, base: used(), kept: 0, meta_bytes: 0, rows: vec![], max_over: i128::MIN }
    }

    fn row(&self, pubkey: &str) -> Option<&Policy> {
        self.rows.iter().find(|p| p.pubkey == pubkey)
    }

    /// The estimate a client asks for this write: on an update, with the
    /// beneficiary the policy already has.
    fn estimate(&self, pubkey: &str, data: &str, beneficiary: &Option<AccountId>) -> u128 {
        let quoted = match self.row(pubkey) {
            Some(p) => p.beneficiary.clone(),
            None => beneficiary.clone(),
        };
        self.c.estimate_wallet_policy_cost(pubkey.to_string(), data.to_string(), quoted).0
    }

    fn invoke(&mut self, owner: &AccountId, seed: u8, data: &str, beneficiary: &Option<AccountId>) {
        let (signing, pubkey) = wallet(seed);
        let version = self.c.get_wallet_policy_version(pubkey.clone()) + 1;
        let message = crate::wallet::policy_store_message(&pubkey, version, false, false, VALID_UNTIL, data, owner);
        self.c.store_wallet_policy(
            pubkey,
            data.to_string(),
            sign(&signing, &message),
            version,
            false,
            VALID_UNTIL,
            beneficiary.clone(),
            None,
        );
    }

    /// `store_wallet_policy` by `owner` for the wallet of `seed`, naming
    /// `beneficiary` (a create only), attaching `attach`.
    fn store(&mut self, owner: &AccountId, seed: u8, data: &str, beneficiary: Option<AccountId>, attach: Attach) {
        let (_, pubkey) = wallet(seed);
        let estimate = self.estimate(&pubkey, data, &beneficiary);
        let existing = self.row(&pubkey).cloned();
        let held_before = existing.as_ref().map_or(0, |p| p.held);
        let meta_new = !self.c.policy_meta.contains_key(&pubkey);
        let attached = attach.amount(estimate, held_before);
        let refund = attached + held_before - estimate;
        let refund_to = existing
            .as_ref()
            .map_or(beneficiary.clone(), |p| p.beneficiary.clone())
            .unwrap_or_else(|| owner.clone());

        call(owner, attached);
        let before = used();
        self.invoke(owner, seed, data, &beneficiary);
        let written = used() - before;

        let expected: Vec<(AccountId, u128)> = if refund == 0 { vec![] } else { vec![(refund_to, refund)] };
        assert_eq!(transfers(), expected, "the excess goes back to the beneficiary, or the owner without one");
        let held = self.c.wallet_policies.get(&pubkey).unwrap().storage_deposit;
        let meta_charge = estimate - held;
        if meta_new {
            assert_eq!(meta_charge, meta_record(&pubkey) as u128 * PRICE, "a wallet's first write charges its version record");
            self.meta_bytes += meta_record(&pubkey);
        } else {
            assert_eq!(meta_charge, 0, "the estimate is what the policy holds");
        }
        let charged = held as i128 - held_before as i128;
        self.kept += charged;
        let meta_written = if meta_new { meta_record(&pubkey) } else { 0 };
        self.max_over = self.max_over.max(bytes(charged) - (written - meta_written));

        match self.rows.iter_mut().find(|p| p.pubkey == pubkey) {
            Some(p) => {
                p.held = held;
                p.legacy = false;
            }
            None => self.rows.push(Policy { pubkey, owner: owner.clone(), beneficiary, held, legacy: false }),
        }
        self.check();
    }

    fn refused(&mut self, owner: &AccountId, seed: u8, data: &str, beneficiary: Option<AccountId>, attached: u128) {
        let (_, pubkey) = wallet(seed);
        let held_before = self.c.wallet_policies.get(&pubkey).map(|e| (e.storage_deposit, e.encrypted_data));
        let version = self.c.get_wallet_policy_version(pubkey.clone());
        call(owner, attached);
        let before = used();
        let why = refusal(|| self.invoke(owner, seed, data, &beneficiary));
        assert!(why.contains("Insufficient"), "refused for want of deposit, got: {why}");
        assert!(transfers().is_empty());
        assert_eq!(self.c.wallet_policies.get(&pubkey).map(|e| (e.storage_deposit, e.encrypted_data)), held_before);
        assert_eq!(self.c.get_wallet_policy_version(pubkey.clone()), version);
        // A create naming a beneficiary records it before the deposit check;
        // the refusal reverts the whole receipt on chain, which the mock does
        // not do, so the record is taken back here by hand.
        if held_before.is_none() && beneficiary.is_some() {
            self.c.storage_refund_to.remove(&crate::wallet::StorageItem::WalletPolicy { wallet_pubkey: pubkey });
        }
        assert_eq!(used(), before, "a refused write leaves nothing behind");
        self.check();
    }

    fn delete(&mut self, pubkey: &str) {
        let p = self.row(pubkey).expect("a policy to delete").clone();
        let version = self.c.get_wallet_policy_version(pubkey.to_string());
        call(&p.owner, 0);
        let before = used();
        self.c.delete_wallet_policy(pubkey.to_string());
        assert!(used() < before);
        let to = p.beneficiary.clone().unwrap_or_else(|| p.owner.clone());
        assert_eq!(transfers(), vec![(to, p.held)], "a delete returns exactly the deposit held");
        assert!(self.c.wallet_policies.get(&pubkey.to_string()).is_none());
        assert_eq!(self.c.get_wallet_policy_version(pubkey.to_string()), version + 1, "the version record stays and moves on");
        self.kept -= p.held as i128;
        self.rows.retain(|r| r.pubkey != pubkey);
        self.check();
    }

    fn set_held(&mut self, pubkey: &str, held: u128) {
        let mut entry = self.c.wallet_policies.get(&pubkey.to_string()).unwrap();
        let p = self.rows.iter_mut().find(|p| p.pubkey == pubkey).unwrap();
        self.kept += held as i128 - p.held as i128;
        p.held = held;
        p.legacy = true;
        entry.storage_deposit = held;
        self.c.wallet_policies.insert(&pubkey.to_string(), &entry);
        self.check();
    }

    /// Per policy, the owner quoted at 64 bytes in its entry and both records
    /// of its index element, and a beneficiary quoted at 64; per owner, the
    /// index record each policy pays (quoted for a 64-byte owner) against the
    /// one written.
    fn model_over(&self) -> i128 {
        let mut per_owner: BTreeMap<AccountId, i128> = BTreeMap::new();
        let mut over = 0;
        for p in &self.rows {
            let slack = LONGEST - p.owner.as_str().len() as i128;
            over += 3 * slack;
            if let Some(b) = &p.beneficiary {
                over += LONGEST - b.as_str().len() as i128;
            }
            *per_owner.entry(p.owner.clone()).or_default() += 1;
        }
        let longest_index = index_record(&account_of_len(64, 'x'));
        for (owner, n) in per_owner {
            over += n * longest_index - index_record(&owner);
        }
        over
    }

    fn check(&self) {
        let held: u128 = self.rows.iter().map(|p| p.held).sum();
        assert_eq!(self.kept, held as i128, "the contract keeps exactly the deposits its policies hold");
        if self.rows.iter().any(|p| p.legacy) {
            return;
        }
        let written = used() - self.base - self.meta_bytes;
        assert!(written * PRICE as i128 <= self.kept, "the contract pays for {} bytes", written - bytes(self.kept));
        assert_eq!(bytes(self.kept) - written, self.model_over(), "kept above written: exactly the model's slack");
    }

    fn delete_all(&mut self) {
        while let Some(p) = self.rows.first().cloned() {
            self.delete(&p.pubkey);
        }
        assert_eq!(used() - self.base, self.meta_bytes, "only the version records are left");
        assert_eq!(self.kept, 0);
    }
}

// ── wallet policies ──────────────────────────────────────────────────────────

/// A first policy for every owner length, policy size and beneficiary: the
/// charge covers every byte, its margin is the owner's slack at six places
/// and the beneficiary's at one, the estimate is the charge, and a delete
/// returns the deposit and frees everything but the version record.
#[test]
fn a_first_policy_is_charged_its_bytes_plus_the_account_slack() {
    let mut most = i128::MIN;
    for owner in owners() {
        for size in [1usize, 100, 2000, 9216, 9217] {
            for beneficiary in [None, Some(account_of_len(2, 'b')), Some(account_of_len(64, 'b'))] {
                let mut p = Policies::new(fresh());
                p.store(&owner, 11, &"A".repeat(size), beneficiary.clone(), Attach::Estimate);
                let expected = 6 * (LONGEST - owner.as_str().len() as i128)
                    + beneficiary.as_ref().map_or(0, |b| LONGEST - b.as_str().len() as i128);
                assert_eq!(p.max_over, expected, "{owner}, {size} B, {beneficiary:?}");
                most = most.max(p.max_over);
                p.delete_all();
            }
        }
    }
}

/// An owner's later policies each pay the index record again; owners of every
/// length interleaved, deleted in another order, then stored again under the
/// same wallets: version records are not charged twice.
#[test]
fn later_policies_of_an_owner_pay_the_index_record_again() {
    let mut most = i128::MIN;
    let mut p = Policies::new(fresh());
    let owners = owners();
    let mut seed = 100u8;
    for round in 0..3 {
        for owner in owners.iter() {
            let beneficiary = if round == 1 { Some(account_of_len(13, 'b')) } else { None };
            p.max_over = i128::MIN;
            p.store(owner, seed, &"A".repeat(50 + seed as usize), beneficiary.clone(), Attach::Estimate);
            let slack = LONGEST - owner.as_str().len() as i128;
            let bene = beneficiary.map_or(0, |b| LONGEST - b.as_str().len() as i128);
            let expected = if round == 0 {
                6 * slack + bene
            } else {
                3 * slack + index_record(&account_of_len(64, 'x')) + bene
            };
            assert_eq!(p.max_over, expected, "{owner}, round {round}");
            if round > 0 {
                most = most.max(p.max_over);
            }
            seed += 1;
        }
    }
    let order: Vec<String> = p.rows.iter().rev().step_by(2).chain(p.rows.iter().step_by(2)).map(|r| r.pubkey.clone()).collect();
    let mut seen = std::collections::HashSet::new();
    for pubkey in order {
        if seen.insert(pubkey.clone()) {
            p.delete(&pubkey);
        }
    }
    assert_eq!(used() - p.base, p.meta_bytes);
    let metas = p.meta_bytes;
    for s in 100..seed {
        let owner = owners[(s - 100) as usize % owners.len()].clone();
        p.store(&owner, s, "B", None, Attach::Estimate);
    }
    assert_eq!(p.meta_bytes, metas, "a wallet's version record is charged once, ever");
    p.delete_all();
}

/// An update settles against the deposit held — growing, shrinking, the
/// same — with the difference, the whole estimate or more attached; the
/// excess goes to the beneficiary when there is one.
#[test]
fn a_policy_update_settles_against_the_held_deposit() {
    for owner in owners() {
        for beneficiary in [None, Some(account_of_len(64, 'b'))] {
            for attach in [Attach::Difference, Attach::Estimate, Attach::DifferencePlus(HUGE)] {
                let mut p = Policies::new(fresh());
                p.store(&owner, 12, "A", beneficiary.clone(), Attach::Estimate);
                for size in [5000usize, 10, 10, 9217, 1] {
                    p.store(&owner, 12, &"B".repeat(size), None, attach);
                }
                p.delete_all();
            }
        }
    }
}

/// A delete returns the deposit to the owner or the beneficiary and keeps the
/// version record; the same wallet stored again continues the versions and
/// is charged as a first policy, without its version record.
#[test]
fn a_policy_delete_returns_its_deposit_and_keeps_the_version_record() {
    for beneficiary in [None, Some(account_of_len(2, 'b'))] {
        let owner = account_of_len(13, 'n');
        let mut p = Policies::new(fresh());
        p.store(&owner, 13, "A", beneficiary.clone(), Attach::Estimate);
        let (_, pubkey) = wallet(13);
        p.delete(&pubkey);
        assert_eq!(p.c.get_wallet_policy_version(pubkey.clone()), 2);
        assert_eq!(used() - p.base, meta_record(&pubkey));
        p.max_over = i128::MIN;
        p.store(&owner, 13, "A", beneficiary.clone(), Attach::Estimate);
        assert_eq!(p.c.get_wallet_policy_version(pubkey.clone()), 3);
        assert_eq!(p.max_over, 6 * (LONGEST - 13) + beneficiary.map_or(0, |b| LONGEST - b.as_str().len() as i128));
        p.delete_all();
    }
}

/// One yoctoNEAR short is refused on a create (with and without a
/// beneficiary) and on an update that grows, with nothing written.
#[test]
fn a_policy_deposit_one_yocto_short_is_refused() {
    for owner in owners() {
        for beneficiary in [None, Some(account_of_len(64, 'b'))] {
            let mut p = Policies::new(fresh());
            let (_, pubkey) = wallet(14);
            let e = p.estimate(&pubkey, "A", &beneficiary);
            p.refused(&owner, 14, "A", beneficiary.clone(), e - 1);
            p.refused(&owner, 14, "A", beneficiary.clone(), 0);
            p.store(&owner, 14, "A", beneficiary.clone(), Attach::Exact(e));
            let e = p.estimate(&pubkey, &"A".repeat(3000), &None);
            let held = p.rows[0].held;
            p.refused(&owner, 14, &"A".repeat(3000), None, e - held - 1);
            p.store(&owner, 14, &"A".repeat(3000), None, Attach::Exact(e - held));
            p.delete_all();
        }
    }
}

/// Arithmetic at the edges for a policy: the exact price, zero on a shrink, a
/// deposit the size of the supply, the most the runtime admits on a create
/// and on an update.
#[test]
fn a_policy_deposit_at_the_price_or_far_above_settles_exactly() {
    let owner = account_of_len(64, 'o');
    let mut p = Policies::new(fresh());
    let (_, pubkey) = wallet(15);
    let e = p.estimate(&pubkey, "AAAA", &None);
    p.store(&owner, 15, "AAAA", None, Attach::Exact(e));
    p.store(&owner, 15, "A", None, Attach::Exact(0));
    p.store(&owner, 15, "AA", None, Attach::Exact(PRICE));
    p.store(&owner, 15, "A", None, Attach::Exact(HUGE));
    p.store(&owner, 15, "AAA", None, Attach::Exact(MOST));
    p.store(&owner, 16, "A", Some(account_of_len(2, 'b')), Attach::Exact(MOST));
    p.delete_all();
}

/// A policy holding a deposit an older formula set — lower, higher, none —
/// keeps it until its next write, which counts it, and a delete returns
/// exactly what it holds.
#[test]
fn a_policy_priced_by_an_older_formula_is_settled_on_its_next_write() {
    for owner in [account_of_len(2, 'a'), account_of_len(64, 'o')] {
        for beneficiary in [None, Some(account_of_len(13, 'b'))] {
            for legacy in [Some(-400i128), Some(-1), Some(1), Some(700), None] {
                for update in [true, false] {
                    let mut p = Policies::new(fresh());
                    p.store(&owner, 17, &"A".repeat(300), beneficiary.clone(), Attach::Estimate);
                    let (_, pubkey) = wallet(17);
                    let held = match legacy {
                        Some(d) => (p.rows[0].held as i128 + d * PRICE as i128) as u128,
                        None => 0,
                    };
                    p.set_held(&pubkey, held);
                    if update {
                        p.store(&owner, 17, &"A".repeat(300), None, Attach::Difference);
                        p.delete_all();
                    } else if held == 0 {
                        call(&owner, 0);
                        p.c.delete_wallet_policy(pubkey.clone());
                        assert!(transfers().is_empty());
                        p.rows.clear();
                        p.check();
                    } else {
                        p.delete(&pubkey);
                    }
                }
            }
        }
    }
}

/// The estimate is the charge on a create, on an update and on a store after
/// a delete; a secp256k1 wallet is quoted for its longer key everywhere the
/// key is stored — the entry, both records of its index element, the
/// beneficiary record, the version record.
#[test]
fn the_policy_estimate_is_the_charge() {
    let owner = account_of_len(13, 'n');
    let mut p = Policies::new(fresh());
    // `store` asserts the estimate is what the policy holds on every write.
    p.store(&owner, 18, "A", None, Attach::Estimate);
    p.store(&owner, 18, &"A".repeat(900), None, Attach::Estimate);
    p.store(&owner, 19, "A", Some(account_of_len(64, 'b')), Attach::Estimate);
    p.store(&owner, 19, &"A".repeat(900), None, Attach::Estimate);
    let (_, pubkey) = wallet(18);
    p.delete(&pubkey);
    p.store(&owner, 18, "A", None, Attach::Estimate);
    p.delete_all();

    let ed = format!("ed25519:{}", "11".repeat(32));
    let secp = format!("secp256k1:02{}", "11".repeat(32));
    let longer = (secp.len() - ed.len()) as u128;
    for (beneficiary, places) in [(None, 4u128), (Some(accounts(2)), 5)] {
        let a = p.c.estimate_wallet_policy_cost(ed.clone(), "A".into(), beneficiary.clone()).0;
        let b = p.c.estimate_wallet_policy_cost(secp.clone(), "A".into(), beneficiary).0;
        assert_eq!(b - a, places * longer * PRICE);
    }
}

// ── findings ─────────────────────────────────────────────────────────────────

/// A wallet's first write charges its version record and the record is
/// written: the charge must cover every byte of it, as of the rest of the
/// write. With an owner at the longest account id there is no slack
/// elsewhere to hide a shortfall.
#[test]
fn a_first_policy_write_pays_for_its_version_record() {
    let owner = account_of_len(64, 'o');
    let mut c = fresh();
    let (signing, pubkey) = wallet(20);
    let estimate = c.estimate_wallet_policy_cost(pubkey.clone(), "A".into(), None).0;
    let message = crate::wallet::policy_store_message(&pubkey, 1, false, false, VALID_UNTIL, "A", &owner);
    call(&owner, estimate);
    let before = used();
    c.store_wallet_policy(pubkey.clone(), "A".into(), sign(&signing, &message), 1, false, VALID_UNTIL, None, None);
    let written = used() - before;
    assert!(
        bytes(estimate as i128) >= written,
        "the contract pays for {} B of the write",
        written - bytes(estimate as i128)
    );
}

/// An update of a sponsored policy may not name the beneficiary, and is
/// charged for its record; the estimate for that update, asked as the store
/// is called — without a beneficiary — must quote what the store charges, as
/// the secrets estimate reads a row's existing vault binding.
#[test]
fn the_estimate_for_an_update_of_a_sponsored_policy_is_the_charge() {
    let owner = account_of_len(13, 'n');
    let sponsor = account_of_len(64, 'b');
    let mut p = Policies::new(fresh());
    p.store(&owner, 21, "A", Some(sponsor), Attach::Estimate);
    let (_, pubkey) = wallet(21);
    let quoted = p.c.estimate_wallet_policy_cost(pubkey.clone(), "A".repeat(500), None).0;
    p.store(&owner, 21, &"A".repeat(500), None, Attach::Estimate);
    let held = p.rows[0].held;
    assert_eq!(quoted, held, "quoted {} B, charged {} B", bytes(quoted as i128), bytes(held as i128));
}
