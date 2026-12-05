//! What the keystore states about a payment key.
//!
//! A payment key is a row on the contract (`System::PaymentKey`, the owner's
//! account, the nonce as its profile) whose blob holds the key itself and its
//! limits. The coordinator authenticates a call by the SHA-256 of the key, so
//! whoever tells the coordinator a key's hash decides who may call as its
//! owner. A worker relays the events that create and top up a key; its word
//! alone must not be that.
//!
//! So the name comes with a statement: the keystore reads the row from the
//! contract itself — never a blob it was handed, which anyone can seal to a
//! payment key's seed — and signs what it found with its registration key, the
//! key the keystore DAO approved. The coordinator checks the signature and asks
//! the DAO whether that key is a keystore's before it records the name.
//!
//! ```text
//! OUTLAYER_PAYMENT_KEY/V1
//! dao:<keystore DAO account>
//! owner:<owner account>
//! nonce:<nonce>
//! key:<SHA-256 of the key, hex>
//! limits:<SHA-256, hex, of the JSON array [project_ids, max_per_call]>
//! ```
//!
//! One field per line, joined by `\n`, no newline at the end. The limits are
//! named by a hash because the blob is the owner's text and may hold anything,
//! a newline included.
//!
//! The registration key signs NEAR transactions too. The statement is text far
//! longer than 32 bytes, so it is never a transaction hash or a NEP-413 hash
//! that key could be asked to sign elsewhere.

use sha2::{Digest, Sha256};

/// The first line of [`statement`].
pub const STATEMENT_TAG: &str = "OUTLAYER_PAYMENT_KEY/V1";

/// The hash a statement names a key's limits by.
pub fn limits_hash(project_ids: &[String], max_per_call: Option<&str>) -> String {
    let limits = serde_json::to_vec(&(project_ids, max_per_call)).expect("strings serialize");
    hex::encode(Sha256::digest(limits))
}

/// The statement over the payment key `owner`:`nonce`.
pub fn statement(dao: &str, owner: &str, nonce: u32, key_hash: &str, project_ids: &[String], max_per_call: Option<&str>) -> String {
    [
        STATEMENT_TAG.to_string(),
        format!("dao:{dao}"),
        format!("owner:{owner}"),
        format!("nonce:{nonce}"),
        format!("key:{key_hash}"),
        format!("limits:{}", limits_hash(project_ids, max_per_call)),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes the coordinator rebuilds and verifies: pinned, because the
    /// two are written apart.
    #[test]
    fn the_statement_is_these_bytes() {
        let projects = vec!["a.near/p".to_string(), "b.near/q".to_string()];
        assert_eq!(
            statement("dao.outlayer.near", "alice.near", 3, &"ab".repeat(32), &projects, Some("500")),
            format!(
                "OUTLAYER_PAYMENT_KEY/V1\ndao:dao.outlayer.near\nowner:alice.near\nnonce:3\nkey:{}\nlimits:{}",
                "ab".repeat(32),
                hex::encode(Sha256::digest(br#"[["a.near/p","b.near/q"],"500"]"#))
            )
        );
        assert_eq!(limits_hash(&[], None), hex::encode(Sha256::digest(b"[[],null]")));
    }

    /// A limit that holds a newline cannot add a line to the statement.
    #[test]
    fn the_owners_text_adds_no_line() {
        let injected = vec!["a\nkey:00".to_string()];
        let said = statement("dao.near", "alice.near", 0, "aa", &injected, Some("1\nowner:victim.near"));
        assert_eq!(said.lines().count(), 6);
    }
}
