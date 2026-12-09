//! Defense-in-depth re-verification of vault state, called from
//! `/sign-vault-verification` before the worker submits
//! `mark_vault_verified` on chain.
//!
//! **Why this duplicates `wasi-examples/vault-checker/src/verify.rs`**:
//! the vault-checker WASI agent runs checks 1–5 first and is the
//! agent the customer pays to verify. But `mark_vault_verified` lands
//! on chain via the keystore-worker's approved access key — so a bug
//! in vault-checker that let a malicious vault through would let the
//! worker mark it verified, locking in the lie. Defense-in-depth:
//! the worker runs them again, and two of its own, before signing the tx.
//!
//! These two implementations are intentionally INDEPENDENT (not a
//! shared crate). Different parsing approaches (typed NEAR primitives
//! here vs raw JSON in vault-checker) reduce the chance of a common
//! bug hiding in shared code. The trade-off — ~150 lines of duplicated
//! validation — is acceptable for custody-grade defense in depth.
//!
//! Checks (short-circuit on first failure):
//!
//! 1. `keystore_dao.is_vault_banned(vault_id)` → fast deny.
//! 2. `view_account(vault_id)` → extract `code_hash`.
//! 3. `keystore_dao.is_vault_code_approved(code_hash)` → must be true.
//! 4. `view_access_key_list(vault_id)` → must contain exactly one key,
//!    function-call-restricted to the vault itself + method
//!    `request_master`. **No FullAccess keys allowed**;
//!    scan-then-count ordering matches vault-checker exactly so a
//!    `[FullAccess, FunctionCall]` vault surfaces the right error.
//! 5. `vault.get_state()` → must report `unlocked == false`,
//!    `recovery == None`, `keystore_dao` matching the configured DAO id.
//! 6. The one access key AND `get_state().initial_tee_key` are the key this
//!    keystore derives for the vault. A vault under any other key cannot be
//!    served; a vault whose `initial_tee_key` names a key that is not on the
//!    account cannot exit, because its recovery swap deletes that key.
//!    Only the keystore runs this one: the vault-checker holds no master to
//!    derive the key from.
//!
//! 7. `get_state()` is a state the vault's own `new()` accepts: `parent` is
//!    the account the vault is a direct sub-account of, the exit window is
//!    within the contract's bounds and no lowering of it is pending.
//!    The keystore alone runs this one too.
//!
//! Checks 2, 4, 5, 6 and 7 read the vault account at ONE final block: the
//! code hash, the key list and `get_state` are one state of the account.

use near_primitives::types::{AccountId, BlockId, BlockReference};
use near_primitives::views::{AccessKeyInfoView, AccessKeyPermissionView};
use serde_json::json;

use crate::near::NearClient;

/// Failure modes — kept structurally close to
/// `wasi-examples/vault-checker/src/verify.rs::VerifyError` so logs
/// and error strings are recognisable across the two layers, but
/// re-declared here so the two crates evolve independently.
#[derive(Debug)]
pub enum VerifyError {
    AlreadyBanned,
    KeystoreDaoMalformed { method: String },
    KeystoreDaoUnreachable(anyhow::Error),
    AccountNotFound(anyhow::Error),
    CodeHashMissing,
    CodeHashNotApproved { code_hash: String },
    AccessKeyListUnreachable(anyhow::Error),
    UnexpectedAccessKeyCount { expected: usize, got: usize },
    /// A FullAccess key was found — the most dangerous failure mode.
    /// Any party holding that key can subvert the vault's security.
    FullAccessKeyPresent,
    /// A function-call key was found whose receiver / method-list does
    /// not match `(the vault, [request_master])`.
    FunctionCallKeyMisconfigured {
        receiver: String,
        methods: Vec<String>,
    },
    VaultStateUnreachable(anyhow::Error),
    VaultStateInvalid(String),
    KeystoreDaoMismatch {
        configured: String,
        on_chain: String,
    },
    /// State's `mpc_contract` field does not match the worker's
    /// configured MPC contract id. Defense in
    /// depth on top of the access-key-receiver check, catches a vault
    /// whose state advertises one MPC but whose access key targets
    /// another (a misconfigured deploy that vault-checker's
    /// access-key-only check would miss).
    MpcContractMismatch {
        configured: String,
        on_chain: String,
    },
    VaultUnlocked,
    VaultRecoveryInProgress,
    /// The access key on the vault account (`field == "access key"`) or the
    /// state's `initial_tee_key` is not the key this keystore derives for the
    /// vault.
    TeeKeyMismatch {
        field: &'static str,
        expected: String,
        found: String,
    },
    /// `get_state()` holds a value the vault's `new()` does not accept.
    VaultStateOutOfBounds(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::AlreadyBanned => write!(f, "vault is currently banned by the keystore DAO"),
            VerifyError::KeystoreDaoMalformed { method } => write!(
                f,
                "keystore-dao returned malformed response for {method} (expected bool)"
            ),
            VerifyError::KeystoreDaoUnreachable(e) => write!(f, "keystore-dao RPC failed: {e}"),
            VerifyError::AccountNotFound(e) => write!(f, "vault account RPC failed: {e}"),
            VerifyError::CodeHashMissing => write!(f, "vault account has no code_hash (not deployed?)"),
            VerifyError::CodeHashNotApproved { code_hash } => {
                write!(f, "vault code hash {code_hash} is not approved by the DAO")
            }
            VerifyError::AccessKeyListUnreachable(e) => {
                write!(f, "view_access_key_list RPC failed: {e}")
            }
            VerifyError::UnexpectedAccessKeyCount { expected, got } => write!(
                f,
                "vault must have exactly {expected} access key(s); found {got}"
            ),
            VerifyError::FullAccessKeyPresent => write!(
                f,
                "vault has a FullAccess key — security invariant broken"
            ),
            VerifyError::FunctionCallKeyMisconfigured { receiver, methods } => write!(
                f,
                "TEE function-call key has wrong scope: receiver={receiver}, methods={methods:?}"
            ),
            VerifyError::VaultStateUnreachable(e) => write!(f, "vault.get_state RPC failed: {e}"),
            VerifyError::VaultStateInvalid(e) => write!(f, "vault.get_state response invalid: {e}"),
            VerifyError::KeystoreDaoMismatch { configured, on_chain } => write!(
                f,
                "vault's on-chain keystore_dao={on_chain} does not match configured {configured}"
            ),
            VerifyError::MpcContractMismatch { configured, on_chain } => write!(
                f,
                "vault's on-chain mpc_contract={on_chain} does not match configured {configured}"
            ),
            VerifyError::VaultUnlocked => write!(
                f,
                "vault is already unlocked — recovery happened; not eligible for verification"
            ),
            VerifyError::VaultRecoveryInProgress => write!(
                f,
                "vault has a recovery in progress; verification deferred"
            ),
            VerifyError::VaultStateOutOfBounds(what) => write!(
                f,
                "vault state is outside what the vault's `new` accepts: {what}"
            ),
            VerifyError::TeeKeyMismatch { field, expected, found } => write!(
                f,
                "vault's {field} is {found}, not the keystore's key for this vault ({expected}); \
                 deploy a new vault with the key /customer/derive-tee-key returns, as both \
                 `initial_tee_pubkey` and the AddKey action"
            ),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Run every check the module doc lists. Returns `Ok(())` only if
/// every check passes; otherwise returns the first failure.
///
/// The caller (`/sign-vault-verification` handler) MUST refuse to
/// sign `mark_vault_verified` unless this function returns `Ok(())`.
pub async fn verify_vault_for_signing(
    near_client: &NearClient,
    keystore_dao: &AccountId,
    mpc_contract: &AccountId,
    vault_id: &AccountId,
    expected_tee_key: &near_crypto::PublicKey,
) -> Result<(), VerifyError> {
    // 0. Banned check — fast deny.
    let is_banned = view_call_bool(
        near_client,
        keystore_dao,
        "is_vault_banned",
        json!({ "vault_id": vault_id }),
    )
    .await?;
    if is_banned {
        return Err(VerifyError::AlreadyBanned);
    }

    // 1. Account → code_hash.
    //    Read at a final block; every later read of the vault is pinned to it.
    let (code_hash, block_hash) = near_client
        .view_account_code_hash_at_final(vault_id)
        .await
        .map_err(VerifyError::AccountNotFound)?;
    let code_hash = code_hash.ok_or(VerifyError::CodeHashMissing)?;
    let at_block = || BlockReference::BlockId(BlockId::Hash(block_hash));

    // 1b. Code hash whitelist check on the DAO.
    let approved = view_call_bool(
        near_client,
        keystore_dao,
        "is_vault_code_approved",
        json!({ "hash": &code_hash }),
    )
    .await?;
    if !approved {
        return Err(VerifyError::CodeHashNotApproved { code_hash });
    }

    // 2. Access key list — scan for FullAccess BEFORE counting.
    //    Order matters: a vault with [FullAccess, FunctionCall] would
    //    pass a naive count check first and surface the wrong error.
    //    The security-critical signal is "any FullAccess at all".
    let keys = near_client
        .view_access_key_list_typed(vault_id, at_block())
        .await
        .map_err(VerifyError::AccessKeyListUnreachable)?;
    if keys
        .iter()
        .any(|k| matches!(k.access_key.permission, AccessKeyPermissionView::FullAccess))
    {
        return Err(VerifyError::FullAccessKeyPresent);
    }
    if keys.len() != 1 {
        return Err(VerifyError::UnexpectedAccessKeyCount {
            expected: 1,
            got: keys.len(),
        });
    }
    // The TEE key calls vault's own `request_master` proxy (not MPC
    // directly), because FC keys can't attach the 1 yocto MPC's
    // `assert_one_yocto` requires.
    check_function_call_key(&keys[0], vault_id)?;

    // 3. Vault state — keystore_dao binding, mpc_contract binding,
    //    locked, no recovery.
    //
    // Cross-check `state.mpc_contract` against
    // the worker's configured MPC contract. The access-key-receiver
    // check above enforces "TEE key targets X"; this enforces "vault
    // state advertises X" — together they catch a misdeployed vault
    // whose state lies about which MPC backs it. End-users reading
    // `state.mpc_contract` would otherwise be misled if those two
    // diverged.
    let state = near_client
        .view_call_json_at(vault_id, "get_state", json!({}), at_block())
        .await
        .map_err(VerifyError::VaultStateUnreachable)?
        .value;
    let parsed = parse_vault_state(&state)?;
    if parsed.keystore_dao != keystore_dao.as_str() {
        return Err(VerifyError::KeystoreDaoMismatch {
            configured: keystore_dao.to_string(),
            on_chain: parsed.keystore_dao,
        });
    }
    if parsed.mpc_contract != mpc_contract.as_str() {
        return Err(VerifyError::MpcContractMismatch {
            configured: mpc_contract.to_string(),
            on_chain: parsed.mpc_contract,
        });
    }
    if parsed.unlocked {
        return Err(VerifyError::VaultUnlocked);
    }
    if parsed.recovery_in_progress {
        return Err(VerifyError::VaultRecoveryInProgress);
    }

    check_state_bounds(vault_id, &parsed, keystore_dao)?;

    // 4. Both places that name the TEE key name the keystore's own.
    check_tee_key(
        &keys[0].public_key.to_string(),
        parsed.initial_tee_key.as_deref(),
        &expected_tee_key.to_string(),
    )?;

    // Triage breadcrumb (debug-level) — surfaces the parent so an
    // operator looking at logs after a verification PASS can correlate
    // the vault back to a customer NEAR account without an extra RPC.
    // Intentionally `debug` (not `info`) to avoid noisy steady-state
    // logging; flip the env-filter when investigating.
    tracing::debug!(
        vault_id = %vault_id,
        parent = %parsed.parent,
        "vault verification PASSED"
    );

    Ok(())
}

// ===== helpers =====

async fn view_call_bool(
    near_client: &NearClient,
    contract_id: &AccountId,
    method: &str,
    args: serde_json::Value,
) -> Result<bool, VerifyError> {
    let response = near_client
        .view_call_json(contract_id, method, args)
        .await
        .map_err(VerifyError::KeystoreDaoUnreachable)?;
    response
        .as_bool()
        .ok_or_else(|| VerifyError::KeystoreDaoMalformed { method: method.to_string() })
}

fn check_function_call_key(
    key: &AccessKeyInfoView,
    vault_id: &AccountId,
) -> Result<(), VerifyError> {
    match &key.access_key.permission {
        AccessKeyPermissionView::FullAccess => {
            // Unreachable in production because we scanned for FullAccess
            // first; kept as defense-in-depth in case the caller refactors.
            Err(VerifyError::FullAccessKeyPresent)
        }
        AccessKeyPermissionView::FunctionCall {
            allowance: _, // allowance not part of the security invariant
            receiver_id,
            method_names,
        } => {
            // The TEE key MUST be a self-call on the vault's
            // `request_master` proxy. Direct calls to MPC's
            // `request_app_private_key` are blocked by FC-key deposit
            // rules (assert_one_yocto requires 1 yocto, FC keys can
            // attach only 0). The proxy method on the vault contract
            // adds the yocto from the vault's balance.
            let methods_ok =
                method_names.len() == 1 && method_names[0] == "request_master";
            if receiver_id != vault_id.as_str() || !methods_ok {
                return Err(VerifyError::FunctionCallKeyMisconfigured {
                    receiver: receiver_id.to_string(),
                    methods: method_names.clone(),
                });
            }
            Ok(())
        }
        // near-primitives 0.37 added gas-key permissions. A gas key with full access is just
        // as dangerous as FullAccess; a gas function-call key is not the exact self-call
        // grant we require. Both are rejected.
        AccessKeyPermissionView::GasKeyFullAccess { .. } => {
            Err(VerifyError::FullAccessKeyPresent)
        }
        AccessKeyPermissionView::GasKeyFunctionCall {
            receiver_id,
            method_names,
            ..
        } => Err(VerifyError::FunctionCallKeyMisconfigured {
            receiver: receiver_id.to_string(),
            methods: method_names.clone(),
        }),
    }
}

/// The DAO whose vaults may run the vault build with test windows.
const TEST_WINDOWS_DAO: &str = "dao.outlayer.testnet";

/// The shortest exit window the vault contract accepts: a day, and a minute
/// in the build with test windows. Which one holds is read from the DAO the
/// keystore is registered with — the master it holds is that DAO's — and
/// from nothing an operator sets.
fn min_exit_window_secs(keystore_dao: &AccountId) -> u64 {
    if keystore_dao.as_str() == TEST_WINDOWS_DAO { 60 } else { 24 * 60 * 60 }
}

/// The longest exit window the vault contract accepts.
const MAX_EXIT_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;

/// The state holds what the vault's `new()` would have accepted.
fn check_state_bounds(vault_id: &AccountId, state: &ParsedVaultState, keystore_dao: &AccountId) -> Result<(), VerifyError> {
    let namespace_parent = vault_id.as_str().split_once('.').map(|(_, parent)| parent);
    if namespace_parent != Some(state.parent.as_str()) {
        return Err(VerifyError::VaultStateOutOfBounds(format!(
            "parent is {}, and the vault is not its direct sub-account; deploy a new vault",
            state.parent
        )));
    }
    let min = min_exit_window_secs(keystore_dao);
    if state.exit_window_secs < min || state.exit_window_secs > MAX_EXIT_WINDOW_SECS {
        return Err(VerifyError::VaultStateOutOfBounds(format!(
            "the exit window is {} s, outside {min}..={MAX_EXIT_WINDOW_SECS}; deploy a new vault",
            state.exit_window_secs
        )));
    }
    if state.pending_exit_window {
        return Err(VerifyError::VaultStateOutOfBounds(
            "a lowering of the exit window is pending; verify once it is in force".to_string(),
        ));
    }
    Ok(())
}

/// The key on the vault account and the state's `initial_tee_key` are both
/// `expected`, the key the keystore derives for this vault.
fn check_tee_key(
    access_key: &str,
    initial_tee_key: Option<&str>,
    expected: &str,
) -> Result<(), VerifyError> {
    if access_key != expected {
        return Err(VerifyError::TeeKeyMismatch {
            field: "access key",
            expected: expected.to_string(),
            found: access_key.to_string(),
        });
    }
    if initial_tee_key != Some(expected) {
        return Err(VerifyError::TeeKeyMismatch {
            field: "initial_tee_key",
            expected: expected.to_string(),
            found: initial_tee_key.unwrap_or("absent").to_string(),
        });
    }
    Ok(())
}

/// Parsed view of `vault.get_state()`.
///
/// `parent` must be the account the vault is a direct sub-account of
/// ([`check_state_bounds`]); it also names, in the log, whose vault a
/// verification was for.
#[derive(Debug)]
struct ParsedVaultState {
    parent: String,
    keystore_dao: String,
    mpc_contract: String,
    unlocked: bool,
    recovery_in_progress: bool,
    initial_tee_key: Option<String>,
    exit_window_secs: u64,
    pending_exit_window: bool,
}

fn parse_vault_state(payload: &serde_json::Value) -> Result<ParsedVaultState, VerifyError> {
    let parent = payload
        .get("parent")
        .and_then(|x| x.as_str())
        .ok_or_else(|| VerifyError::VaultStateInvalid("missing parent".to_string()))?
        .to_string();
    let keystore_dao = payload
        .get("keystore_dao")
        .and_then(|x| x.as_str())
        .ok_or_else(|| VerifyError::VaultStateInvalid("missing keystore_dao".to_string()))?
        .to_string();
    let mpc_contract = payload
        .get("mpc_contract")
        .and_then(|x| x.as_str())
        .ok_or_else(|| VerifyError::VaultStateInvalid("missing mpc_contract".to_string()))?
        .to_string();
    let unlocked = payload
        .get("unlocked")
        .and_then(|x| x.as_bool())
        .ok_or_else(|| VerifyError::VaultStateInvalid("missing unlocked".to_string()))?;
    let recovery_in_progress = payload
        .get("recovery")
        .map(|r| !r.is_null())
        .unwrap_or(false);
    let initial_tee_key = payload
        .get("initial_tee_key")
        .and_then(|x| x.as_str())
        .map(str::to_string);
    let exit_window_secs = payload
        .get("unilateral_exit_window_secs")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| VerifyError::VaultStateInvalid("missing unilateral_exit_window_secs".to_string()))?;
    let pending_exit_window = payload
        .get("pending_exit_window")
        .map(|p| !p.is_null())
        .unwrap_or(false);
    Ok(ParsedVaultState {
        parent,
        keystore_dao,
        mpc_contract,
        unlocked,
        recovery_in_progress,
        initial_tee_key,
        exit_window_secs,
        pending_exit_window,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn dao() -> AccountId {
        AccountId::from_str("keystore-dao.testnet").unwrap()
    }

    fn mpc() -> AccountId {
        AccountId::from_str("v1.signer.testnet").unwrap()
    }

    fn vault() -> AccountId {
        AccountId::from_str("vault.alice.testnet").unwrap()
    }

    const TEE_KEY: &str = "ed25519:FbGkzT6Q4pQcNmvGihsn8xeRJKKsG44Ssj9mCvFC4359";
    const OTHER_KEY: &str = "ed25519:9ZrDj9Nwcay9FeQmarrWmJQSZNVCU5eDdQqvYAAcxEo5";

    #[test]
    fn tee_key_in_both_places_passes() {
        assert!(check_tee_key(TEE_KEY, Some(TEE_KEY), TEE_KEY).is_ok());
    }

    #[test]
    fn another_access_key_is_refused() {
        let err = check_tee_key(OTHER_KEY, Some(TEE_KEY), TEE_KEY).unwrap_err();
        assert!(matches!(err, VerifyError::TeeKeyMismatch { field: "access key", .. }));
    }

    #[test]
    fn an_absent_initial_tee_key_is_refused() {
        let err = check_tee_key(TEE_KEY, None, TEE_KEY).unwrap_err();
        assert!(matches!(err, VerifyError::TeeKeyMismatch { field: "initial_tee_key", .. }));
    }

    #[test]
    fn an_initial_tee_key_other_than_the_access_key_is_refused() {
        let err = check_tee_key(TEE_KEY, Some(OTHER_KEY), TEE_KEY).unwrap_err();
        assert!(matches!(err, VerifyError::TeeKeyMismatch { field: "initial_tee_key", .. }));
    }

    #[test]
    fn parse_vault_state_reads_the_initial_tee_key() {
        assert_eq!(parse_vault_state(&full_state(false, false)).unwrap().initial_tee_key.as_deref(), Some(TEE_KEY));
        let mut state = full_state(false, false);
        state["initial_tee_key"] = serde_json::Value::Null;
        assert_eq!(parse_vault_state(&state).unwrap().initial_tee_key, None);
    }

    /// The final block the mock chain answers `view_account` at.
    const PINNED_BLOCK: &str = "9ZrDj9Nwcay9FeQmarrWmJQSZNVCU5eDdQqvYAAcxEo5";
    /// A block hash that is not `PINNED_BLOCK`.
    const TEE_KEY_HASH: &str = "FbGkzT6Q4pQcNmvGihsn8xeRJKKsG44Ssj9mCvFC4359";

    /// A chain with one well-formed vault whose access key is `key_on_account`,
    /// recording the params of every `query`.
    async fn chain(key_on_account: &'static str) -> (NearClient, std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        chain_with(key_on_account, 86400).await
    }

    async fn chain_with(
        key_on_account: &'static str,
        exit_window_secs: u64,
    ) -> (NearClient, std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let log = log.clone();
                async move {
                    let params = body["params"].clone();
                    log.lock().unwrap().push(params.clone());
                    // The DAO's answers come from another block: only the account
                    // view's hash may pin the reads of the vault.
                    let call = |value: serde_json::Value| {
                        let block = if params["account_id"] == "vault.alice.testnet" { PINNED_BLOCK } else { TEE_KEY_HASH };
                        json!({"block_hash": block, "block_height": 9, "logs": [],
                               "result": value.to_string().into_bytes()})
                    };
                    let result = match (params["request_type"].as_str().unwrap(), params["method_name"].as_str()) {
                        ("view_account", _) => json!({
                            "amount": "1", "locked": "0", "storage_usage": 1, "storage_paid_at": 0,
                            "code_hash": "11111111111111111111111111111111",
                            "global_contract_hash": "G7ktGSeAkG6Q8YKZY3S8AKEYUMk9msdZbuFEGn4qaFJZ",
                            "block_hash": PINNED_BLOCK, "block_height": 9}),
                        ("view_access_key_list", _) => json!({
                            "block_hash": PINNED_BLOCK, "block_height": 9,
                            "keys": [{"public_key": key_on_account, "access_key": {"nonce": 0, "permission": {
                                "FunctionCall": {"allowance": null, "receiver_id": "vault.alice.testnet",
                                                 "method_names": ["request_master"]}}}}]}),
                        ("call_function", Some("is_vault_banned")) => call(json!(false)),
                        ("call_function", Some("is_vault_code_approved")) => call(json!(true)),
                        ("call_function", Some("get_state")) => {
                            let mut state = full_state(false, false);
                            state["unilateral_exit_window_secs"] = json!(exit_window_secs);
                            call(state)
                        }
                        other => panic!("unexpected query {other:?}"),
                    };
                    axum::Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (NearClient::new(&url, "outlayer.testnet").unwrap(), seen)
    }

    /// The code hash, the key list and `get_state` are read at one final block.
    #[tokio::test]
    async fn the_vault_is_read_at_one_final_block() {
        let (client, seen) = chain(TEE_KEY).await;
        verify_vault_for_signing(&client, &dao(), &mpc(), &vault(), &TEE_KEY.parse().unwrap())
            .await
            .expect("a well-formed vault passes");

        let seen = seen.lock().unwrap();
        let of = |request_type: &str, method: Option<&str>| {
            seen.iter()
                .find(|p| p["request_type"] == request_type && p["method_name"].as_str() == method)
                .unwrap_or_else(|| panic!("no {request_type} {method:?} query"))
                .clone()
        };
        assert_eq!(of("view_account", None)["finality"], "final");
        assert_eq!(of("view_access_key_list", None)["block_id"], PINNED_BLOCK);
        assert_eq!(of("call_function", Some("get_state"))["block_id"], PINNED_BLOCK);
    }

    /// The bounds are held on the way to `mark_vault_verified`, not only in their own function.
    #[tokio::test]
    async fn a_vault_with_a_short_exit_window_is_not_verified() {
        let (client, _) = chain_with(TEE_KEY, 60).await;
        let err = verify_vault_for_signing(&client, &dao(), &mpc(), &vault(), &TEE_KEY.parse().unwrap())
            .await
            .unwrap_err();
        assert!(matches!(&err, VerifyError::VaultStateOutOfBounds(what) if what.contains("exit window")), "{err}");
    }

    /// A vault under a key that is not the keystore's is refused, whatever its state names.
    #[tokio::test]
    async fn a_vault_under_another_key_is_not_verified() {
        let (client, _) = chain(OTHER_KEY).await;
        let err = verify_vault_for_signing(&client, &dao(), &mpc(), &vault(), &TEE_KEY.parse().unwrap())
            .await
            .unwrap_err();
        assert!(matches!(err, VerifyError::TeeKeyMismatch { field: "access key", .. }), "{err}");
    }

    fn bounds_on(dao: &str, vault: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Result<(), VerifyError> {
        let mut state = full_state(false, false);
        edit(&mut state);
        check_state_bounds(
            &AccountId::from_str(vault).unwrap(),
            &parse_vault_state(&state).unwrap(),
            &AccountId::from_str(dao).unwrap(),
        )
    }

    /// Under the DAO whose vaults may run the build with test windows.
    fn bounds_of(vault: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Result<(), VerifyError> {
        bounds_on(TEST_WINDOWS_DAO, vault, edit)
    }

    #[test]
    fn a_state_new_would_write_is_within_bounds() {
        assert!(bounds_of("vault.alice.testnet", |_| {}).is_ok());
        assert!(bounds_of("vault.alice.testnet", |s| s["unilateral_exit_window_secs"] = json!(60)).is_ok());
    }

    #[test]
    fn an_exit_window_outside_the_contracts_bounds_is_refused() {
        const MONTH: u64 = 30 * 24 * 60 * 60;
        for secs in [0u64, 59, MONTH + 1] {
            let err = bounds_of("vault.alice.testnet", |s| s["unilateral_exit_window_secs"] = json!(secs)).unwrap_err();
            assert!(matches!(&err, VerifyError::VaultStateOutOfBounds(what) if what.contains("exit window")), "{secs}: {err}");
        }
        assert!(bounds_of("vault.alice.testnet", |s| s["unilateral_exit_window_secs"] = json!(MONTH)).is_ok());

        // Under every other DAO no vault takes a window under a day, whatever
        // its account is named and whatever network the DAO's name suggests.
        for dao in ["dao.outlayer.near", "keystore-dao.testnet", "dao.outlayer.testnet.near"] {
            for (vault, parent) in [("vault.alice.near", "alice.near"), ("vault.alice.tg", "alice.tg")] {
                let window = |secs: u64| {
                    move |s: &mut serde_json::Value| {
                        s["parent"] = json!(parent);
                        s["unilateral_exit_window_secs"] = json!(secs);
                    }
                };
                let err = bounds_on(dao, vault, window(24 * 60 * 60 - 1)).unwrap_err();
                assert!(matches!(&err, VerifyError::VaultStateOutOfBounds(what) if what.contains("exit window")), "{dao} {vault}: {err}");
                assert!(bounds_on(dao, vault, window(24 * 60 * 60)).is_ok(), "{dao} {vault}");
            }
        }
    }

    #[test]
    fn a_pending_lowering_is_refused() {
        let err = bounds_of("vault.alice.testnet", |s| {
            s["pending_exit_window"] = json!({"secs": 60, "effective_at": 1});
        })
        .unwrap_err();
        assert!(matches!(err, VerifyError::VaultStateOutOfBounds(_)), "{err}");
    }

    #[test]
    fn a_parent_the_vault_is_not_a_sub_account_of_is_refused() {
        for parent in ["bob.testnet", "testnet", "vault.alice.testnet"] {
            let err = bounds_of("vault.alice.testnet", |s| s["parent"] = json!(parent)).unwrap_err();
            assert!(matches!(err, VerifyError::VaultStateOutOfBounds(_)), "{parent}: {err}");
        }
    }

    // Pure parsers — testable without a NearClient.

    fn full_state(unlocked: bool, recovery_present: bool) -> serde_json::Value {
        json!({
            "parent": "alice.testnet",
            "keystore_dao": "keystore-dao.testnet",
            "mpc_contract": "v1.signer.testnet",
            "initial_tee_key": TEE_KEY,
            "registered_tee_keys": [],
            "unlocked": unlocked,
            "recovery": if recovery_present {
                json!({ "initiated_at": 0, "finalize_after": 0, "finalize_before": 0, "trigger": "Cessation" })
            } else {
                serde_json::Value::Null
            },
            "unilateral_exit_window_secs": 86400,
            "pending_exit_window": serde_json::Value::Null,
        })
    }

    #[test]
    fn parse_vault_state_locked_no_recovery() {
        let parsed = parse_vault_state(&full_state(false, false)).unwrap();
        assert_eq!(parsed.keystore_dao, "keystore-dao.testnet");
        assert_eq!(parsed.mpc_contract, "v1.signer.testnet");
        assert!(!parsed.unlocked);
        assert!(!parsed.recovery_in_progress);
    }

    #[test]
    fn parse_vault_state_recovery_in_progress() {
        let parsed = parse_vault_state(&full_state(false, true)).unwrap();
        assert!(parsed.recovery_in_progress, "non-null recovery must flag");
    }

    #[test]
    fn parse_vault_state_unlocked_flag() {
        let parsed = parse_vault_state(&full_state(true, false)).unwrap();
        assert!(parsed.unlocked);
    }

    #[test]
    fn parse_vault_state_missing_keystore_dao_errors() {
        let mut p = full_state(false, false);
        p.as_object_mut().unwrap().remove("keystore_dao");
        let err = parse_vault_state(&p).unwrap_err();
        assert!(matches!(err, VerifyError::VaultStateInvalid(_)));
    }

    #[test]
    fn parse_vault_state_missing_mpc_contract_errors() {
        // Missing mpc_contract must surface, not
        // be silently treated as "matches anything".
        let mut p = full_state(false, false);
        p.as_object_mut().unwrap().remove("mpc_contract");
        let err = parse_vault_state(&p).unwrap_err();
        assert!(matches!(err, VerifyError::VaultStateInvalid(_)));
    }

    #[test]
    fn parse_vault_state_missing_unlocked_errors() {
        let mut p = full_state(false, false);
        p.as_object_mut().unwrap().remove("unlocked");
        let err = parse_vault_state(&p).unwrap_err();
        assert!(matches!(err, VerifyError::VaultStateInvalid(_)));
    }

    #[test]
    fn check_function_call_key_happy_path() {
        let key = AccessKeyInfoView {
            public_key: "ed25519:11111111111111111111111111111111".parse().unwrap(),
            access_key: near_primitives::views::AccessKeyView {
                nonce: 0,
                permission: AccessKeyPermissionView::FunctionCall {
                    allowance: None,
                    receiver_id: vault().to_string(),
                    method_names: vec!["request_master".to_string()],
                },
            },
        };
        check_function_call_key(&key, &vault()).expect("self-call to vault.request_master");
    }

    #[test]
    fn check_function_call_key_wrong_receiver() {
        let key = AccessKeyInfoView {
            public_key: "ed25519:11111111111111111111111111111111".parse().unwrap(),
            access_key: near_primitives::views::AccessKeyView {
                nonce: 0,
                permission: AccessKeyPermissionView::FunctionCall {
                    allowance: None,
                    receiver_id: "bogus.testnet".to_string(),
                    method_names: vec!["request_master".to_string()],
                },
            },
        };
        let err = check_function_call_key(&key, &vault()).unwrap_err();
        assert!(matches!(err, VerifyError::FunctionCallKeyMisconfigured { .. }));
    }

    #[test]
    fn check_function_call_key_extra_method() {
        // Even one extra method breaks the security invariant.
        let key = AccessKeyInfoView {
            public_key: "ed25519:11111111111111111111111111111111".parse().unwrap(),
            access_key: near_primitives::views::AccessKeyView {
                nonce: 0,
                permission: AccessKeyPermissionView::FunctionCall {
                    allowance: None,
                    receiver_id: vault().to_string(),
                    method_names: vec![
                        "request_master".to_string(),
                        "evil".to_string(),
                    ],
                },
            },
        };
        let err = check_function_call_key(&key, &vault()).unwrap_err();
        assert!(matches!(err, VerifyError::FunctionCallKeyMisconfigured { .. }));
    }

    #[test]
    fn check_function_call_key_wrong_method() {
        let key = AccessKeyInfoView {
            public_key: "ed25519:11111111111111111111111111111111".parse().unwrap(),
            access_key: near_primitives::views::AccessKeyView {
                nonce: 0,
                permission: AccessKeyPermissionView::FunctionCall {
                    allowance: None,
                    receiver_id: vault().to_string(),
                    method_names: vec!["request_app_private_key".to_string()],
                },
            },
        };
        let err = check_function_call_key(&key, &vault()).unwrap_err();
        assert!(matches!(err, VerifyError::FunctionCallKeyMisconfigured { .. }));
    }

    #[test]
    fn check_function_call_key_full_access_returns_error() {
        let key = AccessKeyInfoView {
            public_key: "ed25519:11111111111111111111111111111111".parse().unwrap(),
            access_key: near_primitives::views::AccessKeyView {
                nonce: 0,
                permission: AccessKeyPermissionView::FullAccess,
            },
        };
        let err = check_function_call_key(&key, &vault()).unwrap_err();
        assert!(matches!(err, VerifyError::FullAccessKeyPresent));
    }

    // sanity: keystore_dao mismatch case
    #[test]
    fn keystore_dao_mismatch_is_distinct_error() {
        let mut p = full_state(false, false);
        p["keystore_dao"] = json!("other-dao.testnet");
        let parsed = parse_vault_state(&p).unwrap();
        assert_ne!(parsed.keystore_dao, dao().as_str());
    }

    // state.mpc_contract must drive its own
    // mismatch surface, distinct from keystore_dao.
    #[test]
    fn mpc_contract_mismatch_surfaces_distinct_field() {
        let mut p = full_state(false, false);
        p["mpc_contract"] = json!("scam.testnet");
        let parsed = parse_vault_state(&p).unwrap();
        assert_eq!(parsed.mpc_contract, "scam.testnet");
        assert_ne!(parsed.mpc_contract, mpc().as_str());
    }
}
