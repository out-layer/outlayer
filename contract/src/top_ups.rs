//! Every payment-key top-up the contract admits, by its yield's `data_id`, and
//! what its callback made of it. The coordinator credits a top-up only as this
//! record states it — the key and the amount the chain took — so the relaying
//! worker names the yield and nothing else.
//!
//! The callback's arguments are fixed before `promise_yield_create` hands out
//! the `data_id`, so the callback carries a sequence number instead, and the
//! number leads to the `data_id` (`top_up_by_seq`). The maps live outside the
//! root struct, under their own prefixes.
//!
//! No NEAR comes with a top-up to pay for its record, so a record lives
//! [`TOP_UP_RECORD_TTL_NS`] from its admission: each admission removes up to
//! [`TOP_UPS_PRUNED_PER_ADMISSION`] of the oldest records past it, in the
//! order they were admitted. After that `get_top_up` answers `null`, and a
//! credit that never came is reconciled by hand.

use crate::*;
use near_sdk::collections::LazyOption;

/// How long a top-up's record is kept after its admission: 30 days. A credit
/// relayed later than this is no longer read off the chain.
pub const TOP_UP_RECORD_TTL_NS: u64 = 30 * 24 * 60 * 60 * 1_000_000_000;

/// Records past their time one admission removes.
pub const TOP_UPS_PRUNED_PER_ADMISSION: u32 = 2;

/// Where a top-up stands.
#[near(serializers = [borsh, json])]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopUpState {
    /// Admitted; its callback has not run.
    Pending,
    /// The callback stored the key's new balance and kept the tokens.
    Accepted,
    /// The callback returned the tokens: the worker reported an error, the
    /// key was closing or gone, or the yield timed out.
    Refused,
}

/// One admitted top-up.
#[near(serializers = [borsh])]
#[derive(Clone, Debug, PartialEq)]
pub struct TopUpRecord {
    pub owner: AccountId,
    pub nonce: u32,
    pub amount: u128,
    pub state: TopUpState,
    /// Block timestamp of the admission (ns): when the record expires from.
    pub admitted_at: u64,
}

/// `get_top_up`'s answer.
#[near(serializers = [json])]
#[derive(Debug, PartialEq)]
pub struct TopUpView {
    pub owner: AccountId,
    pub nonce: u32,
    pub amount: U128,
    pub state: TopUpState,
}

fn top_ups() -> LookupMap<CryptoHash, TopUpRecord> {
    LookupMap::new(StorageKey::TopUps)
}

fn top_up_by_seq() -> LookupMap<u64, CryptoHash> {
    LookupMap::new(StorageKey::TopUpBySeq)
}

fn seq_counter() -> LazyOption<u64> {
    LazyOption::new(StorageKey::TopUpSeq, None)
}

/// The oldest sequence number whose record may still be held.
fn prune_cursor() -> LazyOption<u64> {
    LazyOption::new(StorageKey::TopUpPruneCursor, None)
}

/// The next top-up's sequence number.
pub(crate) fn next_top_up_seq() -> u64 {
    let mut counter = seq_counter();
    let seq = counter.get().unwrap_or(0);
    counter.set(&(seq + 1));
    seq
}

/// The yield of top-up `seq` is `data_id`: recorded as pending.
pub(crate) fn open_top_up(seq: u64, data_id: CryptoHash, owner: &AccountId, nonce: u32, amount: u128) {
    top_up_by_seq().insert(&seq, &data_id);
    top_ups().insert(
        &data_id,
        &TopUpRecord {
            owner: owner.clone(),
            nonce,
            amount,
            state: TopUpState::Pending,
            admitted_at: env::block_timestamp(),
        },
    );
}

/// Top-up `seq`'s callback answered `refunded` to the payer: accepted when
/// it kept everything, refused otherwise. Only a pending record is settled,
/// once. `None` is a yield admitted before top-ups were recorded; it has no
/// record to settle.
pub(crate) fn settle_top_up(seq: Option<u64>, refunded: u128) {
    let Some(data_id) = seq.and_then(|seq| top_up_by_seq().get(&seq)) else {
        return;
    };
    let mut records = top_ups();
    if let Some(mut record) = records.get(&data_id).filter(|r| r.state == TopUpState::Pending) {
        record.state = if refunded == 0 { TopUpState::Accepted } else { TopUpState::Refused };
        records.insert(&data_id, &record);
    }
}

/// Removes up to [`TOP_UPS_PRUNED_PER_ADMISSION`] of the oldest records past
/// [`TOP_UP_RECORD_TTL_NS`], whatever their state: a record still pending
/// that long belongs to a callback that will never run.
pub(crate) fn prune_top_ups() {
    let next = seq_counter().get().unwrap_or(0);
    let mut cursor = prune_cursor();
    let mut at = cursor.get().unwrap_or(0);
    let (mut by_seq, mut records) = (top_up_by_seq(), top_ups());
    let now = env::block_timestamp();
    for _ in 0..TOP_UPS_PRUNED_PER_ADMISSION {
        if at >= next {
            break;
        }
        if let Some(data_id) = by_seq.get(&at) {
            if records.get(&data_id).is_some_and(|r| now.saturating_sub(r.admitted_at) < TOP_UP_RECORD_TTL_NS) {
                break;
            }
            records.remove(&data_id);
            by_seq.remove(&at);
        }
        at += 1;
    }
    if cursor.get() != Some(at) {
        cursor.set(&at);
    }
}

#[near_bindgen]
impl Contract {
    /// The top-up whose yield is `data_id` (hex, as `resume_topup` takes it):
    /// its key, its amount and whether the chain kept it. `null` for a yield
    /// that is not a recorded top-up, or whose record is past
    /// [`TOP_UP_RECORD_TTL_NS`] and removed.
    pub fn get_top_up(&self, data_id: String) -> Option<TopUpView> {
        let data_id: CryptoHash = hex::decode(&data_id)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .unwrap_or_else(|| env::panic_str("Invalid data_id: 32 bytes as hex"));
        top_ups().get(&data_id).map(|r| TopUpView {
            owner: r.owner,
            nonce: r.nonce,
            amount: U128(r.amount),
            state: r.state,
        })
    }
}
