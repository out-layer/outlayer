//! Every subscription the contract sells, under the payment key it was sold
//! for. The coordinator grants a subscription only as these records state it
//! — the plan and the money — so the worker's relay of the sale says which
//! key to look at and nothing more.
//!
//! No NEAR comes with a purchase to pay for its record. Each sale on a key
//! drops the key's records older than [`PURCHASE_RECORD_TTL_NS`]; until the
//! key's next sale they stay. A key holds at most [`MAX_PURCHASES_PER_KEY`]
//! within that time, which bounds what one sale reads and writes.

use crate::refunds::PaymentKeyId;
use crate::*;
use near_sdk::collections::LazyOption;

/// How long a sale's record is kept at least: 30 days. The key's next sale
/// after that drops it.
pub const PURCHASE_RECORD_TTL_NS: u64 = 30 * 24 * 60 * 60 * 1_000_000_000;

/// Sales one key may hold within [`PURCHASE_RECORD_TTL_NS`]. One more is
/// refused, and NEP-141 returns its payment: dropping an older record instead
/// could drop a sale not granted yet.
pub const MAX_PURCHASES_PER_KEY: usize = 100;

/// One sale.
#[near(serializers = [borsh, json])]
#[derive(Clone, Debug, PartialEq)]
pub struct PurchaseRecord {
    /// Unique across the contract: what a grant is recorded once by.
    pub seq: u64,
    pub plan: u8,
    /// What the contract kept, in minimal units.
    pub paid_usd: U128,
    pub payer: AccountId,
    /// Block timestamp of the sale (ns).
    pub sold_at: u64,
}

fn purchases() -> LookupMap<PaymentKeyId, Vec<PurchaseRecord>> {
    LookupMap::new(StorageKey::SubscriptionPurchases)
}

/// Records a sale on `(owner, nonce)`, dropping the key's records past
/// [`PURCHASE_RECORD_TTL_NS`].
pub(crate) fn record_purchase(owner: &AccountId, nonce: u32, plan: u8, paid_usd: u128, payer: &AccountId) {
    let mut counter: LazyOption<u64> = LazyOption::new(StorageKey::SubscriptionPurchaseSeq, None);
    let seq = counter.get().unwrap_or(0);
    counter.set(&(seq + 1));

    let now = env::block_timestamp();
    let id = PaymentKeyId { owner: owner.clone(), nonce };
    let mut map = purchases();
    let mut records = map.get(&id).unwrap_or_default();
    records.retain(|r| now.saturating_sub(r.sold_at) < PURCHASE_RECORD_TTL_NS);
    if records.len() >= MAX_PURCHASES_PER_KEY {
        env::panic_str(&format!(
            "Payment key {}:{} has {} subscriptions bought in the last 30 days, the most it takes; buy again later.",
            owner, nonce, MAX_PURCHASES_PER_KEY
        ));
    }
    records.push(PurchaseRecord { seq, plan, paid_usd: U128(paid_usd), payer: payer.clone(), sold_at: now });
    map.insert(&id, &records);
}

#[near_bindgen]
impl Contract {
    /// The subscriptions sold on payment key `(owner, nonce)` that the
    /// contract still keeps: every one of the last [`PURCHASE_RECORD_TTL_NS`],
    /// and older ones until the key's next sale drops them.
    pub fn get_subscription_purchases(&self, owner: AccountId, nonce: u32) -> Vec<PurchaseRecord> {
        purchases().get(&PaymentKeyId { owner, nonce }).unwrap_or_default()
    }
}
