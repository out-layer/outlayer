//! What the two doors of a wallet's own key answer for each policy, operation
//! and usage of a table: `/wallet/sign` and `/wallet/check-policy`.
//!
//! The table is held to `fixtures/policy_decisions_wallet_key.json`. Owners'
//! stored policies were written against these answers, so a change of the
//! code that judges an operation shows here as a changed cell and is a
//! decision, not a side effect. `UPDATE_POLICY_DECISIONS=1 cargo test
//! policy_decisions` rewrites the file; the diff is what is reviewed.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::{extract::State, http::HeaderMap, routing::post, Json, Router};
use serde_json::{json, Value};

use super::*;
use crate::crypto::Keystore;

const WALLET: &str = "9c3c9e10-1c1f-4f5e-9c4a-1d7b9a8f3c20";

/// What the chain answers `get_wallet_policy` with: `None` is no policy row.
#[derive(Clone, Default)]
struct OnChain {
    /// `(frozen on the contract, the policy)`.
    policy: Option<(bool, Value)>,
}

struct Stand {
    state: AppState,
    chain: Arc<Mutex<OnChain>>,
}

/// A keystore over a chain that answers the policy a case names, the wallet's
/// access key and a final block, and an error for anything else: a door that
/// asks for more is recorded with that error, not hidden by a panic.
async fn stand() -> Stand {
    let keystore = Keystore::from_master_secret(&[0x11; 32]).unwrap();
    let chain = Arc::new(Mutex::new(OnChain::default()));
    let encrypt = {
        let keystore = keystore.clone();
        move |policy: &Value| {
            let sealed = keystore
                .encrypt(None, &format!("wallet-policy:{WALLET}"), policy.to_string().as_bytes())
                .unwrap();
            ::base64::Engine::encode(&::base64::engine::general_purpose::STANDARD, sealed)
        }
    };
    let answers = chain.clone();
    let app = Router::new().route(
        "/",
        post(move |Json(body): Json<Value>| {
            let chain = answers.lock().unwrap().clone();
            let encrypt = encrypt.clone();
            async move {
                let (id, params) = (body["id"].clone(), body["params"].clone());
                if body["method"] == "block" {
                    let block: Value = serde_json::from_str(include_str!("fixtures/final_block.json")).unwrap();
                    return Json(json!({"jsonrpc": "2.0", "id": id, "result": block}));
                }
                if params["request_type"] == "view_access_key" {
                    return Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                        "nonce": 41, "permission": "FullAccess",
                        "block_hash": "11111111111111111111111111111111", "block_height": 9}}));
                }
                if params["method_name"] == "get_wallet_policy" {
                    let view = match &chain.policy {
                        None => Value::Null,
                        Some((frozen, policy)) => {
                            json!({ "owner": "owner.testnet", "frozen": frozen, "encrypted_data": encrypt(policy) })
                        }
                    };
                    return Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                        "block_hash": "11111111111111111111111111111111", "block_height": 9, "logs": [],
                        "result": view.to_string().into_bytes()}}));
                }
                Json(json!({"jsonrpc": "2.0", "id": id, "error": {
                    "name": "HANDLER_ERROR", "cause": {"name": "UNKNOWN_ACCOUNT"},
                    "code": -32000, "message": "Server error", "data": "the table's chain does not answer this"}}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let config = crate::config::Config {
        server_addr: "127.0.0.1:0".parse().unwrap(),
        near_network: "testnet".into(),
        near_rpc_url: url.clone().into(),
        allowed_worker_token_hashes: vec![],
        allowed_coordinator_token_hashes: vec![],
        job_ticket_public_keys: vec![],
        tee_mode: crate::config::TeeMode::None,
        operator_account_id: None,
        near_contract_id: None,
        keystore_key_type: near_crypto::KeyType::ED25519,
        tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
    };
    let near_client = crate::near::NearClient::new(&url, "outlayer.testnet").unwrap();
    Stand { state: AppState::new(keystore, config, Some(near_client)), chain }
}

/// The policies of the table: no policy, the empty one, the example the
/// documentation gives (owners copied it), and one policy for each rule of
/// the engine, set so that some operation of the table falls on each side of it.
pub(crate) fn policies() -> Vec<(&'static str, Option<(bool, Value)>)> {
    let p = |policy: Value| Some((false, policy));
    vec![
        ("no policy", None),
        ("empty", p(json!({}))),
        (
            "docs example",
            p(json!({"rules": {
                "transaction_types": ["transfer", "call", "withdraw", "swap", "delete"],
                "allowed_tokens": ["*"],
                "addresses": {"mode": "whitelist", "list": ["bob.near", "dex.near"]},
                "limits": {
                    "per_transaction": {"native": "10000000000000000000000000"},
                    "daily": {"native": "50000000000000000000000000"},
                    "hourly_tx_count": 20
                }
            }})),
        ),
        ("types: transfer only", p(json!({"rules": {"transaction_types": ["transfer"]}}))),
        ("types: intents kinds", p(json!({"rules": {"transaction_types": ["withdraw", "intents_transfer", "swap", "cross_chain_withdraw"]}}))),
        ("tokens: wrap only", p(json!({"rules": {"allowed_tokens": ["nep141:wrap.near"]}}))),
        ("tokens: native only", p(json!({"rules": {"allowed_tokens": ["native"]}}))),
        ("whitelist", p(json!({"rules": {"addresses": {"mode": "whitelist", "list": ["bob.near"]}}}))),
        ("whitelist, legacy name", p(json!({"rules": {"whitelist": {"mode": "whitelist", "list": ["bob.near"]}}}))),
        ("whitelist, unlisted ask", p(json!({"rules": {"addresses": {"mode": "whitelist", "list": ["bob.near"], "unlisted": "ask"}}}))),
        ("blacklist", p(json!({"rules": {"addresses": {"mode": "blacklist", "list": ["mallory.near"]}}}))),
        ("per transaction", p(json!({"rules": {"limits": {"per_transaction": {"native": "100", "nep141:wrap.near": "100"}}}}))),
        ("daily", p(json!({"rules": {"limits": {"daily": {"native": "100", "nep141:wrap.near": "100"}}}}))),
        ("hourly and monthly", p(json!({"rules": {"limits": {"hourly": {"native": "100"}, "monthly": {"native": "100"}}}}))),
        ("hourly count", p(json!({"rules": {"limits": {"hourly_tx_count": 3}}}))),
        ("rate limit", p(json!({"rules": {"rate_limit": {"max_per_hour": 3}}}))),
        // Hours are `[start, end)`, each 0..23. The windows below answer the same at any
        // time of day, so the table does not depend on the clock; a window that holds some
        // hours and not others is the engine's own tests', which set the time.
        ("hours [0, 24], as the form once offered", p(json!({"rules": {"time_restrictions": {"timezone": "UTC", "allowed_hours": [0, 24]}}}))),
        ("hours [2, 2], an empty window", p(json!({"rules": {"time_restrictions": {"timezone": "UTC", "allowed_hours": [2, 2]}}}))),
        ("hours as a list of hours", p(json!({"rules": {"time_restrictions": {"timezone": "UTC", "allowed_hours": [9, 10, 11]}}}))),
        ("every day allowed", p(json!({"rules": {"time_restrictions": {"timezone": "UTC", "allowed_days": [1, 2, 3, 4, 5, 6, 7]}}}))),
        ("no day allowed", p(json!({"rules": {"time_restrictions": {"timezone": "UTC", "allowed_days": []}}}))),
        ("another timezone", p(json!({"rules": {"time_restrictions": {"timezone": "Europe/Berlin", "allowed_days": [1, 2, 3, 4, 5, 6, 7]}}}))),
        ("threshold 2", p(json!({"approval": {"threshold": 2, "approvers": [
            {"id": "carol.near", "role": "signer", "pubkey": "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp"},
            {"id": "dave.near", "role": "signer", "pubkey": "ed25519:8hSHprDq2StXwMtNd43wDTXQYsjXcD4MJTXQYsjXcc"}]}}))),
        ("threshold object", p(json!({"approval": {"threshold": {"required": 1}, "approvers": [
            {"id": "carol.near", "role": "signer", "pubkey": "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp"}]}}))),
        ("threshold, transfer excluded", p(json!({"approval": {"threshold": 1, "excluded_types": ["transfer"], "approvers": [
            {"id": "carol.near", "role": "signer", "pubkey": "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp"}]}}))),
        ("threshold, auto up to 100 a day", p(json!({"approval": {"threshold": 1, "auto_up_to": {"daily": {"native": "100", "nep141:wrap.near": "100"}}, "approvers": [
            {"id": "carol.near", "role": "signer", "pubkey": "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp"}]}}))),
        ("locked", p(json!({"approval": {"threshold": 1, "locked": true, "approvers": [
            {"id": "carol.near", "role": "signer", "pubkey": "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp"}]}}))),
        ("frozen in the policy", p(json!({"frozen": true}))),
        ("frozen on the contract", Some((true, json!({})))),
        ("capabilities: all allowed", p(json!({"capabilities": {
            "raw_sign": {"allowed": true}, "confidential": {"allowed": true}, "sign_message": {"allowed": true},
            "payment_check": {"allowed": true}, "swap": {"allowed": true}, "cross_chain_withdraw": {"allowed": true},
            "limit_order": {"allowed": true}, "intents_call": {"allowed": true}}}))),
        ("capabilities: all refused", p(json!({"capabilities": {
            "raw_sign": {"allowed": false}, "confidential": {"allowed": false}, "sign_message": {"allowed": false},
            "payment_check": {"allowed": false}, "swap": {"allowed": false}, "cross_chain_withdraw": {"allowed": false},
            "limit_order": {"allowed": false}, "intents_call": {"allowed": false}}}))),
        ("capabilities: swap asks", p(json!({"capabilities": {"swap": {"allowed": true, "requires_approval": true}},
            "approval": {"approvers": [{"id": "carol.near", "role": "signer", "pubkey": "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp"}]}}))),
        ("with a webhook", p(json!({"webhook_url": "https://hook.example/1", "rules": {"transaction_types": ["transfer"]}}))),
        // Shapes owners store on mainnet (2026-12), and rules of the engine no policy above reaches.
        ("the common template: transfer and call, one address refused, intents_call opened", p(json!({
            "version": 1, "frozen": false, "approval": null, "webhook_url": null, "authorized_key_hashes": [],
            "rules": {"transaction_types": ["transfer", "call"], "addresses": {"mode": "blacklist", "list": ["mallory.near"]}},
            "capabilities": {"intents_call": {"allowed": true}}}))),
        ("kinds under their earlier names", p(json!({"rules": {"transaction_types": ["intents_swap", "intents_withdraw", "intents_deposit", "nft_transfer", "delete"]}}))),
        ("no kind at all", p(json!({"rules": {"transaction_types": []}}))),
        ("addresses: mode none", p(json!({"rules": {"addresses": {"mode": "none", "list": ["bob.near"]}}}))),
        ("addresses: a mode that is no mode", p(json!({"rules": {"addresses": {"mode": "allowlist", "list": ["bob.near"]}}}))),
        ("whitelist, unlisted ask, one approver", p(json!({"rules": {"addresses": {"mode": "whitelist", "list": ["bob.near"], "unlisted": "ask"}},
            "approval": {"threshold": {"required": 1}, "approvers": [{"id": "carol.near", "role": "admin"}], "excluded_types": ["transfer", "intents_transfer", "withdraw"]}}))),
        ("limits under the * key", p(json!({"rules": {"limits": {"per_transaction": {"*": "100"}, "daily": {"*": "100"}}}}))),
        ("a monthly limit alone", p(json!({"rules": {"limits": {"monthly": {"native": "100", "nep141:wrap.near": "100"}}}}))),
        ("a limit that is no whole number", p(json!({"rules": {"limits": {"per_transaction": {"native": "0.2"}}}}))),
        ("execution deposits up to 100", p(json!({"rules": {"execution_deposits": {"per_transaction": {"*": "100"}, "daily": {"native": "100"}}}}))),
        ("types: call only", p(json!({"rules": {"transaction_types": ["call"]}}))),
        ("the stricter of two hourly counts", p(json!({"rules": {"limits": {"hourly_tx_count": 10}, "rate_limit": {"max_per_hour": 3}}}))),
        ("raw_sign on base only", p(json!({"capabilities": {"raw_sign": {"allowed": true, "chains": ["base"]}}}))),
        ("raw_sign naming near", p(json!({"capabilities": {"raw_sign": {"allowed": true, "chains": ["near", "ethereum"]}}}))),
        ("a capability that asks, with an approver", p(json!({"capabilities": {"swap": {"allowed": true, "requires_approval": true}, "cross_chain_withdraw": {"allowed": true, "requires_approval": true}},
            "approval": {"threshold": {"required": 1}, "approvers": [{"id": "carol.near", "role": "admin"}], "excluded_types": ["transfer", "call", "delete", "withdraw", "intents_transfer"]}}))),
        ("intents_call that asks", p(json!({"capabilities": {"intents_call": {"allowed": true, "requires_approval": true}},
            "approval": {"threshold": {"required": 1}, "approvers": [{"id": "carol.near", "role": "admin"}], "excluded_types": ["call"]}}))),
        ("one approver, above_usd as stored", p(json!({"approval": {"threshold": {"required": 1}, "above_usd": 0, "approvers": [{"id": "carol.near", "role": "admin"}]}}))),
        ("a threshold with nobody to ask", p(json!({"approval": {"threshold": {"required": 1}, "approvers": []}}))),
        ("auto up to 100 an hour and a month", p(json!({"approval": {"threshold": 1, "auto_up_to": {"hourly": {"native": "100"}, "monthly": {"native": "100"}},
            "approvers": [{"id": "carol.near", "role": "admin"}]}}))),
        ("auto up to something that is no number", p(json!({"approval": {"threshold": 1, "auto_up_to": {"daily": {"native": "a lot"}},
            "approvers": [{"id": "carol.near", "role": "admin"}]}}))),
        ("sign_message to one recipient", p(json!({"capabilities": {"sign_message": {"allowed": true, "allowed_recipients": ["app.near"]}}}))),
        ("sign_message to another recipient", p(json!({"capabilities": {"sign_message": {"allowed": true, "allowed_recipients": ["other.near"]}}}))),
    ]
}

/// The operations of the table: every kind, in the spellings a caller can
/// send, with amounts on both sides of the table's limits.
fn operations() -> Vec<(&'static str, Value)> {
    let call = |to: &str, method: &str, deposit: &str| {
        json!({"kind": "call", "to": to, "method": method, "args_base64": "e30=", "gas": "30000000000000", "deposit": deposit})
    };
    vec![
        ("transfer 5 to bob", json!({"kind": "transfer", "to": "bob.near", "amount": "5"})),
        ("transfer 500 to bob", json!({"kind": "transfer", "to": "bob.near", "amount": "500"})),
        ("transfer 5 to mallory", json!({"kind": "transfer", "to": "mallory.near", "amount": "5"})),
        ("transfer 0", json!({"kind": "transfer", "to": "bob.near", "amount": "0"})),
        ("transfer +5", json!({"kind": "transfer", "to": "bob.near", "amount": "+5"})),
        ("transfer 05", json!({"kind": "transfer", "to": "bob.near", "amount": "05"})),
        ("transfer words", json!({"kind": "transfer", "to": "bob.near", "amount": "five"})),
        ("call bob, no deposit", call("bob.near", "ping", "0")),
        ("call bob, deposit 500", call("bob.near", "ping", "500")),
        ("call a token: ft_transfer", call("wrap.near", "ft_transfer", "1")),
        ("call intents: add_public_key", call("intents.near", "add_public_key", "1")),
        ("call intents: execute_intents", call("intents.near", "execute_intents", "0")),
        ("call intents: cross_chain_deposit", call("intents.near", "cross_chain_deposit", "0")),
        ("call the dao", call("dao.outlayer.near", "act_proposal", "0")),
        ("call outlayer: store_wallet_policy", call("outlayer.testnet", "store_wallet_policy", "0")),
        ("call w_execute_extension", call("trader.near", "w_execute_extension", "1")),
        ("call outlayer: top_up_payment_key_with_near", call("outlayer.testnet", "top_up_payment_key_with_near", "5")),
        ("call a token: ft_transfer_call to outlayer", json!({"kind": "call", "to": "usdc.near", "method": "ft_transfer_call",
            "args_base64": base64::encode(br#"{"receiver_id":"outlayer.testnet","amount":"5","msg":"{\"action\":\"top_up_payment_key\",\"nonce\":1}"}"#),
            "gas": "30000000000000", "deposit": "1"})),
        ("execution deposit 5 wrap", json!({"kind": "execution_deposit", "contract_id": "outlayer.testnet", "token": "nep141:wrap.near", "amount": "5", "nonce": 1})),
        ("execution deposit 500 native", json!({"kind": "execution_deposit", "contract_id": "outlayer.testnet", "token": "native", "amount": "500", "nonce": 1})),
        ("delete to bob", json!({"kind": "delete", "beneficiary": "bob.near"})),
        ("withdraw 5 wrap, prefixed", json!({"kind": "withdraw", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near"})),
        ("withdraw 5 wrap, bare", json!({"kind": "withdraw", "to": "bob.near", "amount": "5", "token": "wrap.near"})),
        ("withdraw 500 wrap", json!({"kind": "withdraw", "to": "bob.near", "amount": "500", "token": "nep141:wrap.near"})),
        ("withdraw native", json!({"kind": "withdraw", "to": "bob.near", "amount": "5", "token": "native"})),
        ("intents transfer 5 wrap, prefixed", json!({"kind": "intents_transfer", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near"})),
        ("intents transfer 5 wrap, bare", json!({"kind": "intents_transfer", "to": "bob.near", "amount": "5", "token": "wrap.near"})),
        ("intents transfer to mallory", json!({"kind": "intents_transfer", "to": "mallory.near", "amount": "5", "token": "nep141:wrap.near"})),
        ("intents storage deposit", json!({"kind": "intents_storage_deposit", "contract_id": "wrap.near", "account_id": "bob.near", "amount": "1250000000000000000000"})),
        ("swap 5 wrap", json!({"kind": "swap", "token_in": "nep141:wrap.near", "amount_in": "5", "token_out": "nep141:usdt.tether-token.near", "min_out": "1"})),
        ("swap 500 wrap", json!({"kind": "swap", "token_in": "nep141:wrap.near", "amount_in": "500", "token_out": "nep141:usdt.tether-token.near", "min_out": "1"})),
        ("cross-chain withdraw", json!({"kind": "cross_chain_withdraw", "to": "0x0000000000000000000000000000000000000001", "amount": "5", "token": "nep141:wrap.near", "chain": "base"})),
        ("confidential withdraw", json!({"kind": "confidential", "flow": "withdraw", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near", "chain": "near"})),
        ("limit order", json!({"kind": "limit_order", "to": "bob.near", "to_type": "intents", "amount": "5", "token": "nep141:wrap.near", "token_out": "nep141:usdt.tether-token.near", "min_amount_out": "1"})),
        ("payment check", json!({"kind": "payment_check", "amount": "5", "token": "nep141:wrap.near"})),
        ("raw on near", json!({"kind": "raw", "chain": "near", "payload_hash": "00".repeat(32)})),
        ("raw on ethereum", json!({"kind": "raw", "chain": "ethereum", "payload_hash": "00".repeat(32)})),
        ("sign message", json!({"kind": "sign_message", "message_hash": "00".repeat(32), "recipient": "app.near"})),
        ("auth", json!({"kind": "auth", "purpose": "bearer", "seed": "s"})),
        ("policy update", json!({"kind": "policy_update", "wallet_pubkey": "ed25519:w", "policy_hash": "00".repeat(32), "version": 1,
            "locked": false, "unfreeze": false, "replaces_updated_at": "0", "caller": "owner.testnet"})),
    ]
}

/// What the coordinator may send as the usage of the wallet.
pub(crate) fn usages() -> Vec<(&'static str, Option<Value>)> {
    vec![
        ("no usage", None),
        ("nothing spent", Some(json!({"hourly": {}, "daily": {}, "monthly": {}, "hourly_tx_count": 0}))),
        (
            "98 spent, 3 sent this hour",
            Some(json!({
                "hourly": {"native": "98", "nep141:wrap.near": "98"},
                "daily": {"native": "98", "nep141:wrap.near": "98"},
                "monthly": {"native": "98", "nep141:wrap.near": "98"},
                "hourly_tx_count": 3
            })),
        ),
        ("only a daily window", Some(json!({"daily": {"native": "98"}}))),
        // What the coordinator sends when its usage read failed.
        ("a failed read", Some(Value::Null)),
        ("an amount that is no number", Some(json!({"hourly": {"native": "lots"}, "daily": {"native": "lots"}, "monthly": {}, "hourly_tx_count": 0}))),
    ]
}

/// A request body with `usage` as the coordinator sends it: absent when there
/// is none, never `null` — a present `null` is counters that could not be read.
fn with_usage(mut body: Value, usage: &Option<Value>) -> Value {
    if let Some(usage) = usage {
        body["usage"] = usage.clone();
    }
    body
}

/// The pre-flight of the wallet's own key for `op`, asked about the policy
/// `of` by name, as a test elsewhere in the crate asks it: the door itself is
/// this module's parent's own.
pub(crate) async fn pre_flight(
    state: &AppState,
    headers: HeaderMap,
    of: PolicyOf,
    wallet_id: &str,
    op: &Value,
    usage: &Option<Value>,
) -> Result<WalletCheckPolicyResponse, ApiError> {
    let req: WalletCheckPolicyRequest =
        serde_json::from_value(with_usage(json!({"wallet_id": wallet_id, "op": op, "policy_of": of}), usage)).unwrap();
    wallet_check_policy_handler(State(state.clone()), headers, Json(req)).await.map(|Json(answer)| answer)
}

/// What `/wallet/sign` answers for `op` on the wallet, with `usage` and
/// the ballot `approval_info`: the door of the wallet's own key.
pub(crate) async fn sign(
    state: &AppState,
    headers: HeaderMap,
    wallet_id: &str,
    op: &Value,
    usage: &Value,
    approval_info: &Option<Value>,
) -> Result<WalletSignResponse, ApiError> {
    let req: WalletSignRequest = serde_json::from_value(
        json!({"wallet_id": wallet_id, "op": op, "usage": usage, "approval_info": approval_info}),
    )
    .unwrap();
    wallet_sign_handler(State(state.clone()), headers, Json(req)).await.map(|Json(answer)| answer)
}

/// One line for an answer: the class and the text of a refusal, the fields
/// of a decision, or what kind of thing was signed. Nothing that changes
/// between two runs (a signature, a hash of a transaction) is in it.
fn refusal(error: ApiError) -> String {
    match error {
        ApiError::BadRequest(m) => format!("400 {m}"),
        ApiError::Unauthorized(m) => format!("401 {m}"),
        ApiError::Forbidden(m) => format!("403 {m}"),
        ApiError::InternalError(m) => format!("500 {m}"),
        other => format!("{other:?}"),
    }
}

async fn sign_cell(stand: &Stand, op: &Value, usage: &Option<Value>) -> String {
    let op: shared_tee_helpers::wallet_policy::Op = match serde_json::from_value(op.clone()) {
        Ok(op) => op,
        Err(e) => return format!("not an operation: {e}"),
    };
    let req: WalletSignRequest = serde_json::from_value(with_usage(json!({"wallet_id": WALLET, "op": op}), usage)).unwrap();
    match wallet_sign_handler(State(stand.state.clone()), HeaderMap::new(), Json(req)).await {
        Ok(Json(resp)) => {
            let signed = serde_json::to_value(&resp).unwrap();
            let fields: Vec<&str> = signed.as_object().unwrap().iter().filter(|(_, v)| !v.is_null()).map(|(k, _)| k.as_str()).collect();
            format!("signed [{}]", fields.join(" "))
        }
        Err(e) => refusal(e),
    }
}

async fn check_cell(stand: &Stand, op: &Value, usage: &Option<Value>) -> String {
    let op: shared_tee_helpers::wallet_policy::Op = match serde_json::from_value(op.clone()) {
        Ok(op) => op,
        Err(e) => return format!("not an operation: {e}"),
    };
    let req: WalletCheckPolicyRequest = serde_json::from_value(with_usage(json!({"wallet_id": WALLET, "op": op}), usage)).unwrap();
    match wallet_check_policy_handler(State(stand.state.clone()), HeaderMap::new(), Json(req)).await {
        Ok(Json(resp)) => {
            let mut answer = serde_json::to_value(&resp).unwrap();
            // the hash of the operation is the same in every policy's row: named once is enough
            if let Some(hash) = answer.get_mut("request_hash") {
                *hash = json!(hash.is_string());
            }
            answer.to_string()
        }
        Err(e) => refusal(e),
    }
}

/// An answer with the moment it was given taken out: a refusal by the hour or
/// the day names the hour or the weekday it was asked at, and the table is
/// the same at any time.
pub(crate) fn timeless(answer: String) -> String {
    let mut out = answer;
    for (before, after) in [("at this hour (", " UTC)"), ("on weekday ", "")] {
        if let Some(start) = out.find(before).map(|at| at + before.len()) {
            let digits = out[start..].chars().take_while(char::is_ascii_digit).count();
            if digits > 0 && out[start + digits..].starts_with(after) {
                out.replace_range(start..start + digits, "N");
            }
        }
    }
    out
}

/// The whole table for the wallet's own key, as `policy / usage / operation`
/// to `{sign, check}`.
async fn table() -> BTreeMap<String, BTreeMap<String, String>> {
    let stand = stand().await;
    let mut cells = BTreeMap::new();
    for (policy_name, policy) in policies() {
        stand.chain.lock().unwrap().policy = policy;
        for (usage_name, usage) in usages() {
            for (op_name, op) in operations() {
                let mut cell = BTreeMap::new();
                cell.insert("sign".to_string(), timeless(sign_cell(&stand, &op, &usage).await));
                cell.insert("check".to_string(), timeless(check_cell(&stand, &op, &usage).await));
                cells.insert(format!("{policy_name} / {usage_name} / {op_name}"), cell);
            }
        }
    }
    cells
}

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/fixtures/policy_decisions_wallet_key.json");

/// The table as the file keeps it: each distinct answer once, and for each
/// case the numbers of its two answers. The answers repeat a great deal, and
/// written out in full the file is several megabytes.
#[derive(serde::Serialize, serde::Deserialize)]
struct Kept {
    answers: Vec<String>,
    /// `case` → `[sign, check]`, each an index into `answers`.
    cells: BTreeMap<String, [usize; 2]>,
}

fn keep(table: &BTreeMap<String, BTreeMap<String, String>>) -> Kept {
    let answers: Vec<String> =
        table.values().flat_map(|cell| cell.values().cloned()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let at = |answer: &String| answers.binary_search(answer).expect("an answer of the table");
    let cells = table.iter().map(|(case, cell)| (case.clone(), [at(&cell["sign"]), at(&cell["check"])])).collect();
    Kept { answers, cells }
}

/// The table on record, written out.
fn on_record() -> BTreeMap<String, BTreeMap<String, String>> {
    let kept: Kept = serde_json::from_str(&std::fs::read_to_string(FIXTURE).expect("the table on record")).unwrap();
    kept.cells
        .into_iter()
        .map(|(case, [sign, check])| {
            let cell = [("sign", sign), ("check", check)]
                .into_iter()
                .map(|(door, n)| (door.to_string(), kept.answers[n].clone()))
                .collect();
            (case, cell)
        })
        .collect()
}

/// The table is the one on record: every cell, for both doors.
#[tokio::test]
async fn the_decisions_for_the_wallets_own_key_are_the_ones_on_record() {
    let now = table().await;
    if std::env::var_os("UPDATE_POLICY_DECISIONS").is_some() {
        std::fs::write(FIXTURE, format!("{}\n", serde_json::to_string_pretty(&keep(&now)).unwrap())).unwrap();
    }
    let recorded = on_record();

    let mut changed = Vec::new();
    for (case, cell) in &now {
        match recorded.get(case) {
            None => changed.push(format!("NEW CASE {case}: {cell:?}")),
            Some(was) if was != cell => changed.push(format!("{case}\n    was {was:?}\n    now {cell:?}")),
            Some(_) => {}
        }
    }
    for case in recorded.keys().filter(|case| !now.contains_key(*case)) {
        changed.push(format!("CASE GONE {case}"));
    }
    assert!(
        changed.is_empty(),
        "{} of {} cells differ from the table on record:\n{}",
        changed.len(),
        now.len(),
        changed.join("\n")
    );
    assert!(now.len() > 9000, "the table holds {} cells: this reads nothing", now.len());
}

#[test]
fn an_answer_is_recorded_without_its_hour_and_weekday() {
    assert_eq!(
        timeless("403 Operation not allowed at this hour (13 UTC). Allowed: 2-2".to_string()),
        "403 Operation not allowed at this hour (N UTC). Allowed: 2-2"
    );
    assert_eq!(timeless("403 Operation not allowed on weekday 7".to_string()), "403 Operation not allowed on weekday N");
    assert_eq!(timeless("403 Per-transaction limit exceeded: 500 > 100".to_string()), "403 Per-transaction limit exceeded: 500 > 100");
}

/// The table says something: each door allows, refuses, asks for approvers
/// and answers frozen somewhere in it.
#[tokio::test]
async fn the_table_on_record_covers_every_answer() {
    let recorded = on_record();
    let any = |door: &str, part: &str| recorded.values().any(|cell| cell[door].contains(part));
    for (door, part) in [
        ("sign", "signed ["),
        ("sign", "403 Wallet is frozen"),
        ("sign", "403 "),
        ("sign", "400 "),
        ("check", r#""allowed":true"#),
        ("check", r#""allowed":false"#),
        ("check", r#""frozen":true"#),
        ("check", r#""requires_approval":true"#),
        ("check", r#""webhook_url":"https://hook.example/1""#),
    ] {
        assert!(any(door, part), "no cell of the table has `{part}` at the {door} door");
    }
}

/// Each rule of the engine through `/wallet/check-policy`, by hand: one
/// operation it lets through and one it refuses, with the reason the owner
/// reads. The recorded table holds every cell; these say what each rule is
/// meant to do, so a wrong cell recorded into the table does not pass here.
#[tokio::test]
async fn each_rule_lets_one_operation_through_and_refuses_another() {
    #[derive(Debug)]
    enum Want {
        Allowed,
        Refused(&'static str),
        Asks,
    }
    let stand = stand().await;
    let usage = |count: i64| json!({"hourly": {}, "daily": {}, "monthly": {}, "hourly_tx_count": count});
    let transfer = |to: &str, amount: &str| json!({"kind": "transfer", "to": to, "amount": amount});
    let call = json!({"kind": "call", "to": "bob.near", "method": "ping", "args_base64": "e30=", "gas": "30000000000000", "deposit": "0"});
    let withdraw_wrap = json!({"kind": "withdraw", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near"});
    let approver = json!([{"id": "carol.near", "role": "signer", "pubkey": "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp"}]);
    // a window of two hours from this one holds now and the next hour; one from three hours on holds neither
    let hour = (crate::types::now_ns().unwrap() / 1_000_000_000 / 3600 % 24) as i64;
    let open = json!([hour, (hour + 2) % 24]);
    let shut = json!([(hour + 3) % 24, (hour + 5) % 24]);

    let cases: Vec<(&str, Value, Value, Value, Want)> = vec![
        ("transaction_types: a transfer", json!({"rules": {"transaction_types": ["transfer"]}}), transfer("bob.near", "5"), usage(0), Want::Allowed),
        ("transaction_types: a call", json!({"rules": {"transaction_types": ["transfer"]}}), call.clone(), usage(0),
            Want::Refused("Transaction type 'call' is not allowed by policy")),
        ("allowed_tokens: the token named", json!({"rules": {"allowed_tokens": ["nep141:wrap.near"]}}), withdraw_wrap.clone(), usage(0), Want::Allowed),
        ("allowed_tokens: NEAR", json!({"rules": {"allowed_tokens": ["nep141:wrap.near"]}}), transfer("bob.near", "5"), usage(0),
            Want::Refused("Token 'native' is not allowed by policy")),
        ("whitelist: a listed address", json!({"rules": {"addresses": {"mode": "whitelist", "list": ["bob.near"]}}}), transfer("bob.near", "5"), usage(0), Want::Allowed),
        ("whitelist: another address", json!({"rules": {"addresses": {"mode": "whitelist", "list": ["bob.near"]}}}), transfer("mallory.near", "5"), usage(0),
            Want::Refused("Address 'mallory.near' is not in whitelist")),
        ("hourly_tx_count: under the count", json!({"rules": {"limits": {"hourly_tx_count": 3}}}), transfer("bob.near", "5"), usage(2), Want::Allowed),
        ("hourly_tx_count: at the count", json!({"rules": {"limits": {"hourly_tx_count": 3}}}), transfer("bob.near", "5"), usage(3),
            Want::Refused("Rate limit exceeded: 3 this hour (max: 3)")),
        ("time_restrictions: inside the hours", json!({"rules": {"time_restrictions": {"timezone": "UTC", "allowed_hours": open}}}), transfer("bob.near", "5"), usage(0), Want::Allowed),
        ("time_restrictions: outside the hours", json!({"rules": {"time_restrictions": {"timezone": "UTC", "allowed_hours": shut}}}), transfer("bob.near", "5"), usage(0),
            Want::Refused("Operation not allowed at this hour")),
        ("excluded_types: an excluded kind runs", json!({"approval": {"threshold": 1, "excluded_types": ["transfer"], "approvers": approver}}), transfer("bob.near", "5"), usage(0), Want::Allowed),
        ("excluded_types: another kind asks", json!({"approval": {"threshold": 1, "excluded_types": ["transfer"], "approvers": approver}}), call.clone(), usage(0), Want::Asks),
    ];
    for (case, policy, op, usage, want) in cases {
        stand.chain.lock().unwrap().policy = Some((false, policy));
        let answer = pre_flight(&stand.state, HeaderMap::new(), PolicyOf::Agent, WALLET, &op, &Some(usage))
            .await
            .unwrap_or_else(|e| panic!("{case}: the pre-flight failed: {e:?}"));
        match want {
            Want::Allowed => assert!(answer.allowed && answer.requires_approval != Some(true), "{case}: {:?}", answer.reason),
            Want::Asks => assert_eq!(answer.requires_approval, Some(true), "{case}: {:?}", answer.reason),
            Want::Refused(why) => {
                assert!(!answer.allowed && answer.requires_approval != Some(true), "{case}: let through");
                let reason = answer.reason.unwrap_or_default();
                assert!(reason.contains(why), "{case}: {reason}");
            }
        }
    }
}
