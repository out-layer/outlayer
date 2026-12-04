//! Minimal mock of `keystore-dao-contract` for vault-contract integration
//! tests. Only exposes the surface that vault-contract actually
//! cross-contracts to: `is_ceased() -> bool`, backed by a flag a test
//! sets between scenarios. Keeps the vault-contract test suite
//! self-contained — no need to deploy the real keystore-dao contract
//! just to exercise vault flows.

use near_sdk::borsh::{BorshDeserialize, BorshSerialize};
use near_sdk::{env, near_bindgen, PanicOnDefault};

#[near_bindgen]
#[derive(BorshSerialize, BorshDeserialize, PanicOnDefault)]
#[borsh(crate = "near_sdk::borsh")]
pub struct MockKeystoreDao {
    pub ceased: bool,
}

#[near_bindgen]
impl MockKeystoreDao {
    #[init]
    pub fn new() -> Self {
        Self { ceased: false }
    }

    // ===== Vault-facing API (matches the real keystore-dao surface) =====

    pub fn is_ceased(&self) -> bool {
        self.ceased
    }

    // ===== Test-only setter =====
    //
    // MOCK-ONLY: the real `keystore-dao-contract` flips cessation through
    // its DAO members. This setter exists so vault integration tests can
    // flip the gate between scenarios.

    pub fn set_ceased(&mut self, value: bool) {
        self.ceased = value;
        env::log_str(&format!("mock_set_ceased {}", value));
    }
}
