use axum::{extract::State, http::HeaderMap, Json};
use shared_tee_helpers::custody_core::keys::{tee_key as tee_key_of_master, tee_key_seed};

use super::*;
use crate::crypto::Keystore;

const WALLET: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

fn state() -> AppState {
    let config = crate::config::Config {
        server_addr: "127.0.0.1:0".parse().unwrap(),
        near_network: "testnet".into(),
        near_rpc_url: "http://127.0.0.1:1".into(),
        allowed_worker_token_hashes: vec![],
        allowed_coordinator_token_hashes: vec![],
        allowed_ops_token_hashes: vec![],
        job_ticket_public_keys: vec![],
        tee_mode: crate::config::TeeMode::None,
        operator_account_id: None,
        near_contract_id: None,
        keystore_key_type: near_crypto::KeyType::ED25519,
        tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
    };
    AppState::new(Keystore::from_master_secret(&[0x11; 32]).unwrap(), config, None)
}

fn scope(value: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(value) = value {
        headers.insert("X-Customer-Vault", value.parse().unwrap());
    }
    headers
}

/// The key the enclave signs with is the key an owner who has left derives
/// from their master with `custody_core`: the same function of the owner
/// master and the wallet's id.
#[test]
fn the_tee_key_is_the_one_the_owner_derives_after_an_exit() {
    let keystore = Keystore::from_master_secret(&[0x11; 32]).unwrap();
    let account: AccountId = "alice.near".parse().unwrap();
    let generation = 2;
    keystore.load_owner(&account, generation, [0; 32]);
    let owner = Customer::Owner { account: account.clone(), generation };

    let (in_enclave, _) = keystore.derive_keypair(Some(&owner), &tee_key_seed(WALLET)).unwrap();
    let after_exit = tee_key_of_master(&keystore.owner_master(&account, generation), WALLET);
    assert_eq!(in_enclave.to_bytes(), after_exit.to_bytes());

    // another generation of the same owner is another key
    keystore.load_owner(&account, generation + 1, [0; 32]);
    let next = Customer::Owner { account, generation: generation + 1 };
    let (rotated, _) = keystore.derive_keypair(Some(&next), &tee_key_seed(WALLET)).unwrap();
    assert_ne!(rotated.to_bytes(), in_enclave.to_bytes());
}

/// A wallet under the default master or under a vault's has no wallet
/// contract: each route refuses before anything is derived or read.
#[tokio::test]
async fn only_a_wallet_with_an_owner_is_served() {
    for value in [None, Some("vault.alice.near")] {
        let refused = key_handler(
            State(state()),
            scope(value),
            Json(KeyRequest { wallet_id: WALLET.to_string() }),
        )
        .await;
        assert!(
            matches!(&refused, Err(ApiError::BadRequest(reason)) if reason.contains("with an owner")),
            "{value:?}: {refused:?}"
        );
        assert!(matches!(owner_scope(&state(), &scope(value), WALLET).await, Err(ApiError::BadRequest(_))));
    }
}

/// An owner scope is loaded from the chain before it is served: with no way
/// to read the owner's record, nothing is derived.
#[tokio::test]
async fn an_owner_scope_that_cannot_be_loaded_is_refused() {
    let refused = owner_scope(&state(), &scope(Some("owner:alice.near:1")), WALLET).await;
    assert!(refused.is_err(), "{refused:?}");
}

/// The statement over a TEE key, for fixed inputs, is this text, and the
/// test key of the vector signs it into the vector's signature: the vector
/// the owner's page and the SDK check their own reading against.
#[test]
fn the_tee_key_statement_is_the_vectors() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/tee_key_statement_vector.json")).unwrap();
    let field = |name: &str| vector[name].as_str().unwrap_or_else(|| panic!("no `{name}` in the vector")).to_string();
    let tee: [u8; 32] = hex::decode(field("tee")).unwrap().try_into().unwrap();

    let statement = tee_key_statement(&field("dao"), &field("scope"), &field("wallet"), &tee);
    assert_eq!(
        statement,
        "OUTLAYER_WALLET_CONTRACT_TEE_KEY/V1\n\
         dao:dao.outlayer.testnet\n\
         scope:owner:alice.testnet:1\n\
         wallet:7c9e6679-7425-40de-944b-e07fc1f90ae7\n\
         tee:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    );
    assert_eq!(statement, field("statement"));
    assert!(statement.len() > 32 && !statement.ends_with('\n'));

    let seed: [u8; 32] = hex::decode(field("secret_seed")).unwrap().try_into().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public_key =
        near_crypto::PublicKey::ED25519(near_crypto::ED25519PublicKey(key.verifying_key().to_bytes())).to_string();
    let signature = hex::encode(ed25519_dalek::Signer::sign(&key, statement.as_bytes()).to_bytes());
    assert_eq!(public_key, field("public_key"));
    assert_eq!(hex::encode(key.verifying_key().to_bytes()), field("public_key_hex"));
    assert_eq!(signature, field("signature"));
}

/// A wallet id the statement's lines could be bent by gets no statement:
/// only 1 to 64 of `[A-Za-z0-9_-]`.
#[test]
fn a_statement_names_only_a_plain_wallet_id() {
    for ok in [WALLET, "a", "wallet_1-B", &"x".repeat(64)] {
        assert!(is_statement_wallet_id(ok), "{ok:?}");
    }
    let long = "x".repeat(65);
    for refused in [
        "",
        long.as_str(),
        "w\ntee:00",
        "w\rx",
        "owner:alice.near:1",
        "a.b",
        "a b",
        "é",
        "w/1",
    ] {
        assert!(!is_statement_wallet_id(refused), "{refused:?}");
    }
}

/// A keystore with no registration key in the DAO states no TEE key.
#[test]
fn no_statement_without_a_registration_key() {
    let refused = statement_signer(&state(), "its TEE key");
    assert!(
        matches!(&refused, Err(ApiError::InternalError(reason)) if reason.contains("cannot state its TEE key")),
        "{:?}",
        refused.map(|_| ())
    );
}

/// The statement over a wallet's policy, for fixed inputs, is this text, and
/// the test key of the vector signs it into the vector's signature: the
/// vector the owner's page and the SDK check their own reading against.
#[test]
fn the_policy_statement_is_the_vectors() {
    use sha2::{Digest, Sha256};
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/policy_statement_vector.json")).unwrap();
    let field = |name: &str| vector[name].as_str().unwrap_or_else(|| panic!("no `{name}` in the vector")).to_string();
    let blob = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, field("encrypted_base64")).unwrap();
    let plaintext = field("policy_json");
    assert_eq!(hex::encode(Sha256::digest(&blob)), field("blob_sha256"));
    assert_eq!(hex::encode(Sha256::digest(plaintext.as_bytes())), field("policy_sha256"));

    // the vote line is the hash `sign-policy` builds `Op::PolicyUpdate` with
    let parsed: serde_json::Value = serde_json::from_str(&plaintext).unwrap();
    assert_eq!(shared_tee_helpers::wallet_policy::policy_canonical_hash_hex(&parsed), field("policy_hash"));
    assert_eq!(policy_vote_hash(plaintext.as_bytes()).unwrap(), field("policy_hash"));

    let statement = policy_statement(&field("dao"), &field("wallet"), &blob, plaintext.as_bytes(), &field("policy_hash"));
    assert_eq!(
        statement,
        "OUTLAYER_WALLET_POLICY/V1\n\
         dao:dao.outlayer.testnet\n\
         wallet:ed25519:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c\n\
         blob:c9f1a5f79d7bea01a54f4edb41673722f627ee2e82dda324946b63cf4b9b16af\n\
         policy:002fe573075e40d38573f78c351d185d9e44cea84776dd6b00d1ab0210705a65\n\
         vote:d085bb86de50d4c0e5814673d5c35f6718b05ea5bb92e29647ecb19005a905c7"
    );
    assert_eq!(statement, field("statement"));
    assert!(statement.len() > 32 && !statement.ends_with('\n'));

    let seed: [u8; 32] = hex::decode(field("secret_seed")).unwrap().try_into().unwrap();
    let signer = PolicyStatementSigner { dao: field("dao"), registration: ed25519_dalek::SigningKey::from_bytes(&seed) };
    let stated = signer.state(&field("wallet"), &blob, plaintext.as_bytes()).unwrap();
    assert_eq!(stated.keystore_public_key, field("public_key"));
    assert_eq!(stated.policy_statement_signature, field("signature"));
    assert_eq!(stated.policy_hash, field("policy_hash"));

    // one byte of either side, or another vote, is another statement
    let mut other = blob.clone();
    other[0] ^= 1;
    let vote = field("policy_hash");
    assert_ne!(policy_statement(&field("dao"), &field("wallet"), &other, plaintext.as_bytes(), &vote), statement);
    assert_ne!(policy_statement(&field("dao"), &field("wallet"), &blob, format!("{plaintext} ").as_bytes(), &vote), statement);
    assert_ne!(policy_statement(&field("dao"), &field("wallet"), &blob, plaintext.as_bytes(), &"00".repeat(32)), statement);

    // the same policy spelled with a space is other bytes and the same vote
    let spaced = format!("{plaintext} ");
    let restated = signer.state(&field("wallet"), &blob, spaced.as_bytes()).unwrap();
    assert_eq!(restated.policy_hash, field("policy_hash"));
    assert_ne!(restated.policy_statement_signature, field("signature"));

    // a plaintext that is not JSON has no vote, and no statement
    for not_json in [&b"not json"[..], b"", b"{\"a\":1"] {
        assert!(matches!(signer.state(&field("wallet"), &blob, not_json), Err(ApiError::BadRequest(_))), "{not_json:?}");
    }
}

/// A keystore with no registration key in the DAO states no policy, so it
/// neither encrypts one nor opens one.
#[tokio::test]
async fn no_policy_is_encrypted_or_opened_without_a_registration_key() {
    let refused = policy_statement_signer(&state()).map(|_| ());
    assert!(
        matches!(&refused, Err(ApiError::InternalError(reason)) if reason.contains("cannot state a wallet's policy")),
        "{refused:?}"
    );
    let encrypted = crate::api::wallet_encrypt_policy_handler(
        State(state()),
        scope(None),
        Json(serde_json::from_value(serde_json::json!({"wallet_id": WALLET, "policy_json": "{}"})).unwrap()),
    )
    .await;
    assert!(
        matches!(&encrypted, Err(ApiError::InternalError(reason)) if reason.contains("cannot state a wallet's policy")),
        "{:?}",
        encrypted.map(|_| ())
    );
    let opened = crate::api::wallet_open_policy_handler(
        State(state()),
        scope(None),
        Json(serde_json::from_value(serde_json::json!({"wallet_id": WALLET, "encrypted_data": "AAAA"})).unwrap()),
    )
    .await;
    assert!(
        matches!(&opened, Err(ApiError::InternalError(reason)) if reason.contains("cannot state a wallet's policy")),
        "{:?}",
        opened.map(|_| ())
    );
}

fn source() -> &'static str {
    let source = include_str!("custody.rs");
    &source[..source.find("#[cfg(test)]").expect("the tests' mount")]
}

fn body_of<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("no `{signature}`"));
    let body = &source[start..];
    &body[..body.find("\n}\n").expect("the function's end")]
}

/// The TEE's private key is derived in one function, which `prepare` alone
/// calls, and the one thing made with it is a half over the message built
/// there.
#[test]
fn the_tee_key_signs_in_prepare_only() {
    let source = source();
    assert_eq!(source.matches(" tee_key(&state").count(), 1);
    assert_eq!(source.matches("sign_half(").count(), 1);
    assert_eq!(source.matches(".derive_keypair(").count(), 1);

    let prepare = body_of(source, "async fn prepare_handler(");
    assert!(prepare.contains("tee_key(&state") && prepare.contains("sign_half(Role::Tee, &tee, &message)"));
    assert!(body_of(source, "async fn tee_key(").contains(".derive_keypair(Some(customer), &tee_key_seed(wallet_id))"));
}

#[test]
fn the_chain_is_read_from_the_contract_served() {
    let with = |contract: &str| {
        let mut state = state();
        state.near_client = Some(std::sync::Arc::new(
            crate::near::NearClient::new("http://127.0.0.1:1", contract).unwrap(),
        ));
        chain_id(&state).ok()
    };
    assert_eq!(with("outlayer.near"), Some("mainnet"));
    assert_eq!(with("outlayer.testnet"), Some("testnet"));
    assert_eq!(with("outlayer.test"), None);
}

#[test]
fn the_request_bodies_take_no_field_they_do_not_name() {
    let op = r#"{"kind":"transfer","to":"bob.near","amount":"1"}"#;
    assert!(serde_json::from_str::<OperationBody>(&format!(r#"{{"id":"1","op":{op}}}"#)).is_ok());
    assert!(serde_json::from_str::<OperationBody>(&format!(r#"{{"id":"1","op":{op},"deposit_address":"x"}}"#)).is_err());
    assert!(serde_json::from_str::<OperationBody>(&format!(r#"{{"op":{op}}}"#)).is_err());
    assert!(serde_json::from_str::<KeyRequest>(r#"{"wallet_id":"w","seed":"x"}"#).is_err());
}

/// The handlers against a chain that answers what a scenario says: the
/// owner's record in the DAO, the wallet contract's account and views, and
/// the wallet's policy.
mod at_the_door {
    use std::sync::{Arc, Mutex};

    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use shared_tee_helpers::custody_core::{
        agent_request::{AgentRequest, SignedAgentRequest},
        halves::{proof, sign_half, verify_half, PublicKeyPair, Role},
        refusal,
        message::{Action, Promise},
    };

    use super::*;

    const OWNER: &str = "alice.testnet";
    const SCOPE: &str = "owner:alice.testnet:1";
    const CONTRACT: &str = "trader.alice.testnet";
    const CODE_HASH: [u8; 32] = [0xc0; 32];
    const ESCROW_CHECK: [u8; 32] = [0xe5; 32];

    /// What the chain says. Each test changes one thing.
    #[derive(Clone)]
    struct Chain {
        code_hash: [u8; 32],
        /// The builds the keystore DAO approved, as it lists them.
        approved: Vec<String>,
        /// The DAO's list cannot be read: the node answers that view with an error.
        approved_unreadable: bool,
        public_key: String,
        extensions: Vec<String>,
        signature_allowed: bool,
        /// `(stored by, frozen, the policy)`; `None` is no policy on chain.
        policy: Option<(String, bool, serde_json::Value)>,
        /// The wallet contract's views that were asked for, each with the
        /// block it was asked at.
        views_asked: Vec<(String, serde_json::Value)>,
    }

    /// The final block the chain answers `view_account` from.
    const BLOCK: [u8; 32] = [0xb1; 32];

    struct Stand {
        state: AppState,
        chain: Arc<Mutex<Chain>>,
        agent: SigningKey,
        tee: ed25519_dalek::VerifyingKey,
    }

    fn agent_key() -> SigningKey {
        SigningKey::from_bytes(&[0xa1; 32])
    }

    async fn stand() -> Stand {
        stand_registered_with(near_crypto::SecretKey::from_random(near_crypto::KeyType::ED25519)).await
    }

    /// The stand, with `secret_key` as the keystore's registration key.
    async fn stand_registered_with(secret_key: near_crypto::SecretKey) -> Stand {
        let keystore = Keystore::from_master_secret(&[0x11; 32]).unwrap();
        let owner: AccountId = OWNER.parse().unwrap();
        keystore.load_owner(&owner, 1, ESCROW_CHECK);
        let customer = Customer::Owner { account: owner, generation: 1 };
        let tee = keystore.get_public_key_for_seed(Some(&customer), &tee_key_seed(WALLET)).unwrap();
        let pair = PublicKeyPair { agent: agent_key().verifying_key().to_bytes(), tee: tee.to_bytes() };
        let chain = Arc::new(Mutex::new(Chain {
            code_hash: CODE_HASH,
            approved: vec![bs58::encode(CODE_HASH).into_string()],
            approved_unreadable: false,
            public_key: pair.to_string(),
            extensions: Vec::new(),
            signature_allowed: true,
            policy: Some((OWNER.to_string(), false, json!({}))),
            views_asked: Vec::new(),
        }));

        let encrypt = {
            let keystore = keystore.clone();
            move |policy: &serde_json::Value| {
                let sealed = keystore
                    .encrypt(Some(&customer), &format!("wallet-policy:{WALLET}"), policy.to_string().as_bytes())
                    .unwrap();
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sealed)
            }
        };
        let answers = chain.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(body): Json<serde_json::Value>| {
                let chain = answers.lock().unwrap().clone();
                let answers = answers.clone();
                let encrypt = encrypt.clone();
                async move {
                    let (id, params) = (body["id"].clone(), body["params"].clone());
                    if body["method"] == "block" {
                        // a final block of testnet, without its chunks
                        let block: serde_json::Value = serde_json::from_str(include_str!("fixtures/final_block.json")).unwrap();
                        return Json(json!({"jsonrpc": "2.0", "id": id, "result": block}));
                    }
                    if params["request_type"] == "view_account" {
                        return Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                            "code_hash": "11111111111111111111111111111111",
                            "global_contract_hash": bs58::encode(chain.code_hash).into_string(),
                            "block_hash": bs58::encode(BLOCK).into_string(), "block_height": 9}}));
                    }
                    if params["request_type"] == "view_access_key" {
                        // the working account's key, for the relaying transaction
                        return Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                            "nonce": 41, "permission": "FullAccess",
                            "block_hash": bs58::encode(BLOCK).into_string(), "block_height": 9}}));
                    }
                    let method = params["method_name"].as_str().unwrap_or_default();
                    if method.starts_with("w_") {
                        answers.lock().unwrap().views_asked.push((method.to_string(), params["block_id"].clone()));
                    }
                    if method == "get_approved_wallet_contracts" && chain.approved_unreadable {
                        return Json(json!({"jsonrpc": "2.0", "id": id, "error": {
                            "name": "HANDLER_ERROR", "cause": {"name": "UNKNOWN_ACCOUNT"},
                            "code": -32000, "message": "Server error", "data": "the account does not exist"}}));
                    }
                    let view = match method {
                        "get_exit_owner" => json!({
                            "generation": 1, "claim_in_flight": false,
                            "escrow_check": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ESCROW_CHECK)}),
                        "get_approved_wallet_contracts" => json!(chain.approved),
                        "w_public_key" => json!(chain.public_key),
                        "w_extensions" => json!(chain.extensions),
                        "w_is_signature_allowed" => json!(chain.signature_allowed),
                        "get_wallet_policy" => match &chain.policy {
                            None => serde_json::Value::Null,
                            Some((owner, frozen, policy)) => {
                                json!({ "owner": owner, "frozen": frozen, "encrypted_data": encrypt(policy) })
                            }
                        },
                        other => panic!("the chain is not asked for {other}: {params}"),
                    };
                    Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                        "block_hash": "11111111111111111111111111111111", "block_height": 9, "logs": [],
                        "result": view.to_string().into_bytes()}}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let config = crate::config::Config {
            near_rpc_url: url.clone().into(),
            ..state().config
        };
        let near_client = crate::near::NearClient::new(&url, "outlayer.testnet").unwrap();
        let state = AppState::new(keystore, config, Some(near_client));
        state.set_mpc_context(
            crate::mpc_ckd::MpcCkdConfig {
                mpc_contract_id: "v1.signer.test".parse().unwrap(),
                mpc_domain_id: 2,
                mpc_public_key: "unused".into(),
                near_rpc_url: url,
                keystore_dao_id: "dao.test".parse().unwrap(),
            },
            near_crypto::InMemorySigner { account_id: "dao.test".parse().unwrap(), public_key: secret_key.public_key(), secret_key },
        );
        Stand { state, chain, agent: agent_key(), tee }
    }

    fn now() -> u64 {
        crate::types::now_ns().unwrap() / 1_000_000_000
    }

    const TRANSFER: &str = r#"{"id":"pay-1","op":{"kind":"transfer","to":"bob.testnet","amount":"5"}}"#;

    /// The coordinator's `prepare` request for `body`, signed by `key` at
    /// `timestamp`, as it is on the wire: nothing spent yet.
    fn wire_request(key: &SigningKey, body: &str, timestamp: u64) -> serde_json::Value {
        let nonce = [7; 16];
        let signature = AgentRequest {
            wallet_contract: CONTRACT,
            method: OPERATION_METHOD,
            path: OPERATION_PATH,
            body: body.as_bytes(),
            timestamp,
            nonce,
        }
        .sign(key);
        json!({
            "wallet_id": WALLET,
            "wallet_contract": CONTRACT,
            "agent_request": {
                "method": OPERATION_METHOD, "path": OPERATION_PATH, "body": body,
                "timestamp": timestamp, "nonce": hex::encode(nonce), "signature": hex::encode(signature),
            },
            "nonce": 3,
            "usage": {"hourly": {}, "daily": {}, "monthly": {}, "hourly_tx_count": 0},
        })
    }

    fn prepare_request(key: &SigningKey, body: &str, timestamp: u64) -> PrepareRequest {
        serde_json::from_value(wire_request(key, body, timestamp)).unwrap()
    }

    async fn prepare(stand: &Stand, req: PrepareRequest) -> Result<PrepareResponse, ApiError> {
        prepare_handler(State(stand.state.clone()), scope(Some(SCOPE)), Json(req)).await.map(|Json(r)| r)
    }

    fn refusal(result: Result<PrepareResponse, ApiError>) -> String {
        match result {
            Err(ApiError::Forbidden(reason)) | Err(ApiError::BadRequest(reason)) => reason,
            Err(ApiError::Refused { message, .. }) => message,
            Err(other) => panic!("refused for another class of reason: {other:?}"),
            Ok(_) => panic!("a request was built and the TEE's half made"),
        }
    }

    #[tokio::test]
    async fn an_allowed_operation_comes_back_as_its_request_with_the_tees_half() {
        let stand = stand().await;
        let prepared = prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.unwrap();

        let msg = &prepared.message;
        assert_eq!((msg.chain_id.as_str(), msg.signer_id.as_str(), msg.nonce), ("testnet", CONTRACT, 3));
        assert_eq!(
            msg.promise,
            Promise { receiver_id: "bob.testnet".to_string(), action: Action::Transfer { amount: 5 } }
        );
        assert_eq!(prepared.message_hash, hex::encode(msg.hash()));
        let created_s = msg.created_at_ns / 1_000_000_000;
        assert!((now() - 62..=now() - 59).contains(&created_s), "dated a minute back: {created_s}");

        let tee_half: [u8; 64] = hex::decode(&prepared.tee_half).unwrap().try_into().unwrap();
        assert!(verify_half(Role::Tee, stand.tee.as_bytes(), msg, &tee_half));
        // with the agent's half the wallet contract accepts it
        let pair = PublicKeyPair { agent: stand.agent.verifying_key().to_bytes(), tee: stand.tee.to_bytes() };
        assert!(pair.verify(msg, &proof(&sign_half(Role::Agent, &stand.agent, msg), &tee_half)));
    }

    #[tokio::test]
    async fn the_request_has_to_be_the_agents_for_this_route_and_now() {
        let stand = stand().await;

        let other = SigningKey::from_bytes(&[0xb2; 32]);
        assert!(refusal(prepare(&stand, prepare_request(&other, TRANSFER, now())).await).contains("not signed by the agent"));

        for timestamp in [now() - 600, now() + 600] {
            let stale = prepare_request(&stand.agent, TRANSFER, timestamp);
            assert!(refusal(prepare(&stand, stale).await).contains("not signed by the agent"));
        }

        // the body changed after it was signed: another amount is another request
        let mut tampered = prepare_request(&stand.agent, TRANSFER, now());
        tampered.agent_request.body = TRANSFER.replace(r#""amount":"5""#, r#""amount":"500""#);
        assert!(refusal(prepare(&stand, tampered).await).contains("not signed by the agent"));

        // a request signed for another route is not an operation
        let mut elsewhere = prepare_request(&stand.agent, TRANSFER, now());
        elsewhere.agent_request.path = format!("{OPERATION_PATH}/pay-1/relay");
        assert!(refusal(prepare(&stand, elsewhere).await).contains("an operation is asked for by"));
    }

    #[tokio::test]
    async fn nothing_is_signed_without_the_owners_policy_passing() {
        let stand = stand().await;
        let ask = || async { refusal(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await) };
        let set = |policy| stand.chain.lock().unwrap().policy = policy;

        set(None);
        assert!(ask().await.contains("no policy on chain"));

        set(Some(("mallory.testnet".to_string(), false, json!({}))));
        assert!(ask().await.contains("not stored by its owner"));

        set(Some((OWNER.to_string(), true, json!({}))));
        assert!(ask().await.contains("frozen"));

        let approvers = json!({
            "approval": { "threshold": { "required": 1 }, "approvers": [{ "id": "a.testnet", "role": "admin" }] }
        });
        set(Some((OWNER.to_string(), false, approvers)));
        assert!(ask().await.to_lowercase().contains("approval"));
    }

    #[tokio::test]
    async fn only_an_admitted_wallet_contract_is_served() {
        let stand = stand().await;
        let honest = stand.chain.lock().unwrap().clone();
        let cases = [
            (Chain { code_hash: [0; 32], ..honest.clone() }, "published build"),
            // the DAO took the build off its list, or never approved one
            (Chain { approved: Vec::new(), ..honest.clone() }, "published build"),
            (Chain { approved: vec![bs58::encode([7u8; 32]).into_string()], ..honest.clone() }, "published build"),
            (Chain { extensions: vec![OWNER.to_string()], ..honest.clone() }, "extension"),
            (Chain { signature_allowed: false, ..honest.clone() }, "does not accept signatures"),
            (Chain { public_key: "not a pair".to_string(), ..honest.clone() }, "not a pair of keys"),
            (
                Chain {
                    public_key: PublicKeyPair {
                        agent: stand.agent.verifying_key().to_bytes(),
                        tee: SigningKey::from_bytes(&[0xee; 32]).verifying_key().to_bytes(),
                    }
                    .to_string(),
                    ..honest.clone()
                },
                "another wallet's",
            ),
        ];
        for (chain, why) in cases {
            *stand.chain.lock().unwrap() = chain;
            let reason = refusal(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await);
            assert!(reason.contains(why), "{why}: {reason}");

            let identity = identity_handler(
                State(stand.state.clone()),
                scope(Some(SCOPE)),
                Json(IdentityRequest {
                    wallet_id: WALLET.to_string(),
                    wallet_contract: CONTRACT.to_string(),
                    caller: wallet_account(&stand).await,
                }),
            )
            .await;
            assert!(
                matches!(identity, Err(ApiError::Refused { code: refusal::WALLET_CONTRACT_REFUSED, .. })),
                "{why}"
            );
        }
    }

    /// The DAO's list that cannot be read is not an empty list: nothing is refused
    /// as unapproved and nothing is signed; the caller is told to come again.
    #[tokio::test]
    async fn an_unreadable_list_of_builds_is_unavailable_not_a_refusal() {
        let stand = stand().await;
        stand.chain.lock().unwrap().approved_unreadable = true;
        match prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await {
            Err(ApiError::Unavailable(why)) => assert!(why.contains("approved wallet contracts"), "{why}"),
            Err(other) => panic!("answered as {other:?}"),
            Ok(_) => panic!("a request was prepared with the list unread"),
        }
    }

    /// An account stays on the build it was installed with, so the DAO lists a
    /// later build beside it and both are served.
    #[tokio::test]
    async fn a_build_is_served_while_it_is_one_of_the_approved() {
        let stand = stand().await;
        stand.chain.lock().unwrap().approved =
            vec![bs58::encode([7u8; 32]).into_string(), bs58::encode(CODE_HASH).into_string()];
        prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.expect("one of the approved builds");
    }

    #[tokio::test]
    async fn an_operation_a_wallet_contract_does_not_do_is_refused_after_the_policy() {
        let stand = stand().await;
        for (body, why) in [
            (r#"{"id":"x","op":{"kind":"delete","beneficiary":"bob.testnet"}}"#, "does not do `delete`"),
            (
                r#"{"id":"x","op":{"kind":"intents_transfer","to":"bob.testnet","amount":"1","token":"nep141:wrap.near"}}"#,
                "mainnet only",
            ),
            (r#"{"id":"x","op":{"kind":"transfer","to":"trader.alice.testnet","amount":"1"}}"#, "to itself"),
            (
                r#"{"id":"x","op":{"kind":"call","to":"outlayer.testnet","method":"store_wallet_policy","args_base64":"e30=","gas":"30000000000000","deposit":"0"}}"#,
                "to the OutLayer contract",
            ),
            (
                r#"{"id":"x","op":{"kind":"call","to":"outlayer.testnet","method":"delete_wallet_policy","args_base64":"e30=","gas":"30000000000000","deposit":"0"}}"#,
                "to the OutLayer contract",
            ),
            (r#"{"id":"x","op":{"kind":"transfer","to":"bob.testnet","amount":"1"},"extra":1}"#, "not an operation"),
            // the wallet contract's own operations: an extension, the signature mode
            (r#"{"id":"x","op":{"kind":"add_extension","account_id":"bob.testnet"}}"#, "not an operation"),
            (r#"{"id":"x","op":{"kind":"remove_extension","account_id":"bob.testnet"}}"#, "not an operation"),
            (r#"{"id":"x","op":{"kind":"set_signature_mode","enable":false}}"#, "not an operation"),
            (r#"{"id":"x","op":{"internal":[{"op":"add_extension","account_id":"bob.testnet"}]}}"#, "not an operation"),
        ] {
            let reason = refusal(prepare(&stand, prepare_request(&stand.agent, body, now())).await);
            assert!(reason.contains(why), "{why}: {reason}");
        }
    }

    /// `prepare` takes an operation, never a request to sign: a body that
    /// carries a request, a proof or a half of its own is not a `prepare`
    /// request at all.
    #[test]
    fn prepare_takes_no_request_from_its_caller() {
        let stand_free = |extra: serde_json::Value| {
            let mut req = json!({
                "wallet_id": WALLET, "wallet_contract": CONTRACT, "nonce": 3, "usage": {},
                "agent_request": { "method": OPERATION_METHOD, "path": OPERATION_PATH, "body": TRANSFER,
                    "timestamp": 1, "nonce": hex::encode([7u8; 16]), "signature": hex::encode([0u8; 64]) },
            });
            req.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<PrepareRequest>(req)
        };
        assert!(stand_free(json!({})).is_ok());
        for extra in [
            json!({ "message": { "chain_id": "testnet" } }),
            json!({ "message_hash": "00" }),
            json!({ "proof": "00" }),
            json!({ "tee_half": "00" }),
        ] {
            assert!(stand_free(extra.clone()).is_err(), "{extra}");
        }
    }

    /// What is admitted is one state of the account: the three views are
    /// asked at the block the account's code was read at.
    #[tokio::test]
    async fn the_wallet_contract_is_read_at_one_block() {
        let stand = stand().await;
        prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.unwrap();

        let asked = stand.chain.lock().unwrap().views_asked.clone();
        let block = json!(bs58::encode(BLOCK).into_string());
        assert_eq!(
            asked,
            [
                ("w_public_key".to_string(), block.clone()),
                ("w_extensions".to_string(), block.clone()),
                ("w_is_signature_allowed".to_string(), block),
            ]
        );
    }

    /// An account that runs another build is refused before any of its
    /// methods is called.
    #[tokio::test]
    async fn no_method_of_an_unapproved_build_is_called() {
        let stand = stand().await;
        stand.chain.lock().unwrap().code_hash = [0; 32];
        refusal(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await);
        assert!(stand.chain.lock().unwrap().views_asked.is_empty());
    }

    /// `prepare` is one path in one order: with two things wrong, the earlier
    /// gate is the one that refuses. The wallet contract is admitted, then the
    /// request is shown to be the agent's, then the owner's policy is read
    /// and judged, and only then is the operation turned into a move.
    #[tokio::test]
    async fn the_earlier_gate_refuses() {
        let stand = stand().await;
        let honest = stand.chain.lock().unwrap().clone();
        let other = SigningKey::from_bytes(&[0xb2; 32]);
        let to_itself = r#"{"id":"x","op":{"kind":"transfer","to":"trader.alice.testnet","amount":"1"}}"#;

        // not admitted, and not the agent's
        *stand.chain.lock().unwrap() = Chain { extensions: vec![OWNER.to_string()], ..honest.clone() };
        let reason = refusal(prepare(&stand, prepare_request(&other, TRANSFER, now())).await);
        assert!(reason.contains("extension"), "{reason}");

        // not the agent's, and no policy
        *stand.chain.lock().unwrap() = Chain { policy: None, ..honest.clone() };
        let reason = refusal(prepare(&stand, prepare_request(&other, TRANSFER, now())).await);
        assert!(reason.contains("not signed by the agent"), "{reason}");

        // not the agent's, and a body that is no operation: nothing is read
        // from bytes the agent did not sign
        let reason = refusal(prepare(&stand, prepare_request(&other, r#"{"nonsense":1}"#, now())).await);
        assert!(reason.contains("not signed by the agent"), "{reason}");

        // no policy, and an operation a wallet contract does not do
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, to_itself, now())).await);
        assert!(reason.contains("no policy on chain"), "{reason}");

        // a frozen wallet, and an operation a wallet contract does not do
        *stand.chain.lock().unwrap() = Chain { policy: Some((OWNER.to_string(), true, json!({}))), ..honest };
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, to_itself, now())).await);
        assert!(reason.contains("frozen"), "{reason}");
    }

    /// The handed-on request is read strictly: bytes in another spelling are
    /// refused as malformed before any signature is checked.
    #[tokio::test]
    async fn the_signed_request_has_one_spelling() {
        let stand = stand().await;
        let honest = prepare_request(&stand.agent, TRANSFER, now());
        for (nonce, signature) in [
            (honest.agent_request.nonce.replace('7', "A"), honest.agent_request.signature.clone()),
            (honest.agent_request.nonce.clone(), honest.agent_request.signature.to_uppercase()),
            (honest.agent_request.nonce.clone(), format!("0x{}", &honest.agent_request.signature[2..])),
        ] {
            let mut req = prepare_request(&stand.agent, TRANSFER, now());
            req.agent_request = SignedAgentRequest { nonce, signature, ..req.agent_request };
            let refused = prepare(&stand, req).await;
            assert!(
                matches!(&refused, Err(ApiError::BadRequest(reason)) if reason.contains("lowercase hex")),
                "{refused:?}"
            );
        }
    }

    /// The relaying transaction is one call of `w_execute_signed` with the
    /// request and its proof, and it carries no deposit.
    #[tokio::test]
    async fn the_relaying_transaction_is_one_call_with_no_deposit() {
        use near_primitives::transaction::Action;

        let stand = stand().await;
        let prepared = prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.unwrap();
        let tee_half: [u8; 64] = hex::decode(&prepared.tee_half).unwrap().try_into().unwrap();
        let proof = proof(&sign_half(Role::Agent, &stand.agent, &prepared.message), &tee_half);

        let actions = relay_actions(&prepared.message, &proof);
        let [Action::FunctionCall(call)] = actions.as_slice() else {
            panic!("not one call: {actions:?}");
        };
        assert_eq!(call.method_name, "w_execute_signed");
        assert_eq!(call.deposit, near_primitives::types::Balance::from_yoctonear(0));
        assert_eq!(call.gas, near_primitives::types::Gas::from_gas(RELAY_GAS));
        assert_eq!(call.args, prepared.message.execute_signed_args(&proof));
    }

    /// A refusal that is not the policy's says which it is, so the API in
    /// front answers a freeze as a freeze and a bad signature as one; a
    /// denial by the policy carries no code.
    #[tokio::test]
    async fn a_refusal_that_is_not_the_policys_names_itself() {
        let stand = stand().await;
        let honest = stand.chain.lock().unwrap().clone();
        let code = |result: Result<PrepareResponse, ApiError>| match result {
            Err(ApiError::Refused { code, .. }) => Some(code),
            Err(ApiError::Forbidden(_)) => None,
            other => panic!("not a refusal: {:?}", other.map(|r| r.request_hash)),
        };

        let other = SigningKey::from_bytes(&[0xb2; 32]);
        assert_eq!(code(prepare(&stand, prepare_request(&other, TRANSFER, now())).await), Some(refusal::INVALID_SIGNATURE));

        *stand.chain.lock().unwrap() = Chain { policy: Some((OWNER.to_string(), true, json!({}))), ..honest.clone() };
        assert_eq!(code(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await), Some(refusal::WALLET_FROZEN));

        *stand.chain.lock().unwrap() = Chain { extensions: vec![OWNER.to_string()], ..honest.clone() };
        assert_eq!(
            code(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await),
            Some(refusal::WALLET_CONTRACT_REFUSED)
        );

        *stand.chain.lock().unwrap() = Chain { policy: None, ..honest };
        assert_eq!(code(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await), None);
    }

    /// In an owner's scope a policy is the owner's to store. One that another
    /// account stored earlier stays that account's to change, and nobody
    /// else's: the contract takes a change from the account that stored it.
    #[tokio::test]
    async fn a_policy_is_the_owners_to_store_and_its_first_authors_to_change() {
        let stand = stand().await;
        let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
        let may = |caller: &'static str| {
            let state = stand.state.clone();
            let customer = customer.clone();
            async move { crate::api::policy_is_the_callers_to_store(&state, Some(&customer), WALLET, caller).await }
        };

        // stored by the owner, or not stored yet: the owner alone
        assert!(may(OWNER).await.is_ok());
        assert!(matches!(may("mallory.testnet").await, Err(ApiError::Forbidden(reason)) if reason.contains(OWNER)));
        stand.chain.lock().unwrap().policy = None;
        assert!(may(OWNER).await.is_ok());
        assert!(matches!(may("mallory.testnet").await, Err(ApiError::Forbidden(_))));

        // stored by another account earlier: that account still changes it, and no third one
        stand.chain.lock().unwrap().policy = Some(("carol.testnet".to_string(), false, json!({})));
        assert!(may("carol.testnet").await.is_ok());
        assert!(may(OWNER).await.is_ok());
        assert!(matches!(may("mallory.testnet").await, Err(ApiError::Forbidden(_))));

        // a wallet outside an owner's scope: the rule is the contract's alone
        assert!(crate::api::policy_is_the_callers_to_store(&stand.state, None, WALLET, "anyone.testnet").await.is_ok());
    }

    /// The statement `answer` carries verifies as the registration key's
    /// over `blob` and `plaintext`, for the wallet's own key, with the vote
    /// `sign-policy` would build for that plaintext.
    fn assert_states(stand: &Stand, answer: &PolicyStatement, blob: &[u8], plaintext: &[u8]) {
        let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
        let wallet = stand
            .state
            .keystore
            .try_read()
            .unwrap()
            .get_public_key_for_seed(Some(&customer), &crate::api::wallet_seed(WALLET, "near"))
            .unwrap();
        let vote = shared_tee_helpers::wallet_policy::policy_canonical_hash_hex(&serde_json::from_slice(plaintext).unwrap());
        assert_eq!(answer.policy_hash, vote);
        let statement = policy_statement(
            "dao.test",
            &format!("ed25519:{}", hex::encode(wallet.as_bytes())),
            blob,
            plaintext,
            &vote,
        );
        let registered = &stand.state.mpc_context.get().unwrap().keystore_dao_signer.public_key;
        assert_eq!(answer.keystore_public_key, registered.to_string());
        let public_key: near_crypto::PublicKey = answer.keystore_public_key.parse().unwrap();
        let signature = near_crypto::Signature::ED25519(ed25519_dalek::Signature::from_bytes(
            &hex::decode(&answer.policy_statement_signature).unwrap().try_into().unwrap(),
        ));
        assert!(signature.verify(statement.as_bytes(), &public_key), "the statement is not this one:\n{statement}");
    }

    fn decoded(blob: &str) -> Vec<u8> {
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, blob).unwrap()
    }

    /// A policy is encrypted as the bytes it arrived in, with the
    /// registration key's statement over the ciphertext and those bytes; and
    /// a ciphertext opens to the same bytes, with the same statement.
    #[tokio::test]
    async fn a_policy_is_encrypted_and_opened_with_the_statement_over_its_bytes() {
        let stand = stand().await;
        // spaces, an order of keys and a number's spelling that a parse would not keep
        let policy_json = r#"{ "rules": {"z": 1.0, "a": [1,2]},  "version": 1 }"#;
        let Json(encrypted) = crate::api::wallet_encrypt_policy_handler(
            State(stand.state.clone()),
            scope(Some(SCOPE)),
            Json(serde_json::from_value(json!({"wallet_id": WALLET, "policy_json": policy_json})).unwrap()),
        )
        .await
        .unwrap();
        let blob = decoded(&encrypted.encrypted_base64);
        assert_states(&stand, &encrypted.statement, &blob, policy_json.as_bytes());

        let Json(opened) = crate::api::wallet_open_policy_handler(
            State(stand.state.clone()),
            scope(Some(SCOPE)),
            Json(serde_json::from_value(json!({"wallet_id": WALLET, "encrypted_data": encrypted.encrypted_base64})).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(opened.policy_json, policy_json);
        assert_states(&stand, &opened.statement, &blob, policy_json.as_bytes());

        // the answers carry the statement's two fields beside their own
        let wire = serde_json::to_value(&opened).unwrap();
        let mut names: Vec<_> = wire.as_object().unwrap().keys().cloned().collect();
        names.sort();
        assert_eq!(names, ["keystore_public_key", "policy_hash", "policy_json", "policy_statement_signature"]);
        let wire = serde_json::to_value(&encrypted).unwrap();
        let mut names: Vec<_> = wire.as_object().unwrap().keys().cloned().collect();
        names.sort();
        assert_eq!(names, ["encrypted_base64", "keystore_public_key", "policy_hash", "policy_statement_signature"]);
    }

    /// A `policy_json` that is not JSON has no hash its approvers could vote
    /// on: it is not encrypted, and a ciphertext of one is not opened.
    #[tokio::test]
    async fn a_policy_that_is_not_json_is_neither_encrypted_nor_opened() {
        let stand = stand().await;
        for not_json in ["not json", "", "{\"version\":1"] {
            let refused = crate::api::wallet_encrypt_policy_handler(
                State(stand.state.clone()),
                scope(Some(SCOPE)),
                Json(serde_json::from_value(json!({"wallet_id": WALLET, "policy_json": not_json})).unwrap()),
            )
            .await
            .map(|_| ());
            assert!(matches!(&refused, Err(ApiError::BadRequest(reason)) if reason.contains("not JSON")), "{not_json:?}: {refused:?}");
        }

        // a ciphertext of a plaintext that is not JSON, made as encrypt-policy makes one
        let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
        let blob = stand
            .state
            .keystore
            .try_read()
            .unwrap()
            .encrypt(Some(&customer), &format!("wallet-policy:{WALLET}"), b"not json")
            .unwrap();
        let refused = crate::api::wallet_open_policy_handler(
            State(stand.state.clone()),
            scope(Some(SCOPE)),
            Json(
                serde_json::from_value(
                    json!({"wallet_id": WALLET, "encrypted_data": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &blob)}),
                )
                .unwrap(),
            ),
        )
        .await
        .map(|_| ());
        assert!(matches!(&refused, Err(ApiError::BadRequest(reason)) if reason.contains("not JSON")), "{refused:?}");
    }

    /// Nothing is stated for bytes that are not this wallet's policy: another
    /// wallet's ciphertext, a changed one, or no ciphertext at all.
    #[tokio::test]
    async fn only_this_wallets_policy_ciphertext_is_opened() {
        let stand = stand().await;
        let encrypt = |wallet_id: &'static str| {
            let state = stand.state.clone();
            async move {
                crate::api::wallet_encrypt_policy_handler(
                    State(state),
                    scope(Some(SCOPE)),
                    Json(serde_json::from_value(json!({"wallet_id": wallet_id, "policy_json": "{}"})).unwrap()),
                )
                .await
                .unwrap()
                .0
                .encrypted_base64
            }
        };
        let open = |encrypted_data: String| {
            let state = stand.state.clone();
            async move {
                crate::api::wallet_open_policy_handler(
                    State(state),
                    scope(Some(SCOPE)),
                    Json(serde_json::from_value(json!({"wallet_id": WALLET, "encrypted_data": encrypted_data})).unwrap()),
                )
                .await
                .map(|_| ())
            }
        };
        let own = encrypt(WALLET).await;
        assert!(open(own.clone()).await.is_ok());

        let mut changed = decoded(&own);
        *changed.last_mut().unwrap() ^= 1;
        let changed = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, changed);
        for refused in [encrypt("another-wallet").await, changed, "not base64 !".to_string(), String::new()] {
            assert!(matches!(open(refused.clone()).await, Err(ApiError::BadRequest(_))), "{refused:?}");
        }
        assert!(serde_json::from_value::<crate::api::WalletOpenPolicyRequest>(
            json!({"wallet_id": WALLET, "encrypted_data": own, "policy_json": "{}"})
        )
        .is_err());
    }

    /// A keystore registered with ml-dsa-65 encrypts and opens no policy:
    /// nobody could check its statement.
    #[tokio::test]
    async fn a_keystore_registered_with_ml_dsa_states_no_policy() {
        let stand = stand_registered_with(near_crypto::SecretKey::from_random(near_crypto::KeyType::MLDSA65)).await;
        let refused = crate::api::wallet_encrypt_policy_handler(
            State(stand.state.clone()),
            scope(Some(SCOPE)),
            Json(serde_json::from_value(json!({"wallet_id": WALLET, "policy_json": "{}"})).unwrap()),
        )
        .await;
        assert!(
            matches!(&refused, Err(ApiError::InternalError(reason))
                if reason.contains("cannot state a wallet's policy") && reason.contains("ml-dsa-65")),
            "{:?}",
            refused.map(|_| ())
        );
    }

    /// `prepare` judges an operation against what the wallet has spent, so a
    /// request that names no usage is not a request.
    #[test]
    fn prepare_takes_no_request_without_the_usage() {
        let with_usage = serde_json::to_value(wire_request(&agent_key(), TRANSFER, now())).unwrap();
        assert!(serde_json::from_value::<PrepareRequest>(with_usage.clone()).is_ok());
        let mut without = with_usage;
        without.as_object_mut().unwrap().remove("usage");
        let refused = serde_json::from_value::<PrepareRequest>(without).unwrap_err().to_string();
        assert!(refused.contains("missing field `usage`"), "{refused}");
    }

    /// A spent amount that could not be read is not "nothing spent": inside a
    /// whole usage document, an amount that is not a decimal is marked
    /// unreadable, and a policy with a limit over that window and token
    /// refuses — the policy's refusal, not the shape check's.
    #[tokio::test]
    async fn an_unreadable_usage_refuses_under_a_window_limit() {
        let stand = stand().await;
        stand.chain.lock().unwrap().policy = Some((
            OWNER.to_string(),
            false,
            json!({"rules": {"limits": {"daily": {"native": "1000"}}}}),
        ));
        let usage = |daily_native: &str| {
            json!({"hourly": {}, "daily": {"native": daily_native}, "monthly": {}, "hourly_tx_count": 0})
        };
        for amount in ["1e3", "-1", "0x10", "", "12.5"] {
            let mut wire = wire_request(&stand.agent, TRANSFER, now());
            wire["usage"] = usage(amount);
            let refused = prepare(&stand, serde_json::from_value(wire).unwrap()).await;
            assert!(
                matches!(&refused, Err(ApiError::Forbidden(reason))
                    if reason.contains("daily spend for native could not be read")),
                "{amount:?}: {:?}",
                refused.map(|_| ())
            );
        }
        // the same document with the amount read is allowed
        let mut wire = wire_request(&stand.agent, TRANSFER, now());
        wire["usage"] = usage("0");
        assert!(prepare(&stand, serde_json::from_value(wire).unwrap()).await.is_ok());
    }

    /// The usage is the coordinator's whole document or nothing: a window
    /// left out would read as nothing spent in it, and a count that is not a
    /// whole number as no transaction this hour. Refused even under a policy
    /// with no limits, before anything is read.
    #[tokio::test]
    async fn a_partial_usage_is_refused() {
        let stand = stand().await;
        let whole = json!({"hourly": {"native": "7"}, "daily": {}, "monthly": {}, "hourly_tx_count": 2});
        let mut partials = Vec::new();
        for window in ["hourly", "daily", "monthly", "hourly_tx_count"] {
            let mut partial = whole.clone();
            partial.as_object_mut().unwrap().remove(window);
            partials.push((format!("no `{window}`"), partial));
        }
        for (name, count) in [("a fractional count", json!(1.5)), ("a count as text", json!("2")), ("a negative count", json!(-1)), ("a null count", json!(null))] {
            let mut partial = whole.clone();
            partial["hourly_tx_count"] = count;
            partials.push((name.to_string(), partial));
        }
        let mut amount = whole.clone();
        amount["daily"] = json!({"native": 7});
        partials.push(("an amount that is not text".to_string(), amount));
        let mut window = whole.clone();
        window["monthly"] = json!(null);
        partials.push(("a window that is not a map".to_string(), window));
        let mut extra = whole.clone();
        extra["weekly"] = json!({});
        partials.push(("a window it does not send".to_string(), extra));
        partials.push(("an empty document".to_string(), json!({})));
        partials.push(("a null usage".to_string(), json!(null)));

        for (name, usage) in partials {
            let mut wire = wire_request(&stand.agent, TRANSFER, now());
            wire["usage"] = usage;
            let refused = prepare(&stand, serde_json::from_value(wire).unwrap()).await;
            assert!(
                matches!(&refused, Err(ApiError::BadRequest(reason)) if reason.contains("not a whole current_usage document")),
                "{name}: {:?}",
                refused.map(|_| ())
            );
        }
        // the whole document is taken
        let mut wire = wire_request(&stand.agent, TRANSFER, now());
        wire["usage"] = whole;
        assert!(prepare(&stand, serde_json::from_value(wire).unwrap()).await.is_ok());
    }

    async fn key(stand: &Stand) -> Result<KeyResponse, ApiError> {
        key_handler(State(stand.state.clone()), scope(Some(SCOPE)), Json(KeyRequest { wallet_id: WALLET.to_string() }))
            .await
            .map(|Json(answer)| answer)
    }

    /// The TEE key comes with the statement over it, signed by the
    /// registration key the DAO approved, in the scope the coordinator named.
    #[tokio::test]
    async fn the_tee_key_comes_with_the_registration_keys_statement() {
        let stand = stand().await;
        let answer = key(&stand).await.unwrap();
        assert_eq!(answer.tee_public_key, hex::encode(stand.tee.to_bytes()));
        assert_eq!(answer.scope, SCOPE);
        let registered = &stand.state.mpc_context.get().unwrap().keystore_dao_signer.public_key;
        assert_eq!(answer.keystore_public_key, registered.to_string());
        assert!(answer.keystore_public_key.starts_with("ed25519:"));
        assert_eq!(answer.tee_key_signature.len(), 128);
        assert_eq!(answer.tee_key_signature, answer.tee_key_signature.to_lowercase());

        let statement = format!(
            "OUTLAYER_WALLET_CONTRACT_TEE_KEY/V1\ndao:dao.test\nscope:{SCOPE}\nwallet:{WALLET}\ntee:{}",
            answer.tee_public_key
        );
        let public_key: near_crypto::PublicKey = answer.keystore_public_key.parse().unwrap();
        let signature = near_crypto::Signature::ED25519(ed25519_dalek::Signature::from_bytes(
            &hex::decode(&answer.tee_key_signature).unwrap().try_into().unwrap(),
        ));
        assert!(signature.verify(statement.as_bytes(), &public_key));
        // the TEE key itself did not sign it
        let tee = near_crypto::PublicKey::ED25519(near_crypto::ED25519PublicKey(stand.tee.to_bytes()));
        assert!(!signature.verify(statement.as_bytes(), &tee));
    }

    /// The route states nothing for a wallet id outside the statement's set,
    /// before it reads the owner scope.
    #[tokio::test]
    async fn no_statement_for_a_wallet_id_with_a_newline() {
        let stand = stand().await;
        let refused = key_handler(
            State(stand.state.clone()),
            scope(Some(SCOPE)),
            Json(KeyRequest { wallet_id: format!("{WALLET}\ntee:{}", "00".repeat(32)) }),
        )
        .await;
        assert!(
            matches!(&refused, Err(ApiError::BadRequest(reason)) if reason.contains("1 to 64 characters")),
            "{:?}",
            refused.map(|_| ())
        );
    }

    /// A keystore registered with ml-dsa-65 answers the route with an error
    /// rather than a key nobody can check.
    #[tokio::test]
    async fn a_keystore_registered_with_ml_dsa_states_no_tee_key() {
        let stand = stand_registered_with(near_crypto::SecretKey::from_random(near_crypto::KeyType::MLDSA65)).await;
        let refused = key(&stand).await;
        assert!(
            matches!(&refused, Err(ApiError::InternalError(reason))
                if reason.contains("cannot state its TEE key") && reason.contains("ml-dsa-65")),
            "{refused:?}"
        );
    }

    async fn wallet_account(stand: &Stand) -> String {
        let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
        let key = stand.state.keystore.read().await.get_public_key_for_seed(Some(&customer), &wallet_seed(WALLET, "near")).unwrap();
        hex::encode(key.as_bytes())
    }

    #[tokio::test]
    async fn a_program_runs_as_the_account_for_its_own_wallet_only() {
        let stand = stand().await;
        let ask = |caller: String| {
            identity_handler(
                State(stand.state.clone()),
                scope(Some(SCOPE)),
                Json(IdentityRequest { wallet_id: WALLET.to_string(), wallet_contract: CONTRACT.to_string(), caller }),
            )
        };
        let Json(served) = ask(wallet_account(&stand).await).await.unwrap();
        assert_eq!(served.account_id, CONTRACT);

        assert!(matches!(ask("f".repeat(64)).await, Err(ApiError::Forbidden(_))));
        assert!(matches!(ask(OWNER.to_string()).await, Err(ApiError::Forbidden(_))));

        // a caller that is not the wallet is refused before the account is read
        stand.chain.lock().unwrap().views_asked.clear();
        stand.chain.lock().unwrap().code_hash = [0; 32];
        let refused = ask("f".repeat(64)).await;
        assert!(
            matches!(&refused, Err(ApiError::Forbidden(reason)) if reason.contains("not the account of the wallet")),
            "{refused:?}"
        );
    }

    /// A proven request is relayed as the working account's transaction to the
    /// wallet contract: the one call, the next nonce, and nothing else in it.
    #[tokio::test]
    async fn a_proven_request_is_signed_as_one_call_to_the_wallet_contract() {
        use near_primitives::transaction::{Action as TxAction, SignedTransaction};

        let stand = stand().await;
        let prepared = prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.unwrap();
        let tee_half: [u8; 64] = hex::decode(&prepared.tee_half).unwrap().try_into().unwrap();
        let whole = proof(&sign_half(Role::Agent, &stand.agent, &prepared.message), &tee_half);
        let Json(signed) = relay_handler(
            State(stand.state.clone()),
            scope(Some(SCOPE)),
            Json(RelayRequest {
                wallet_id: WALLET.to_string(),
                wallet_contract: CONTRACT.to_string(),
                message: prepared.message.clone(),
                proof: whole.clone(),
            }),
        )
        .await
        .expect("a proven request");

        let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, signed.signed_tx_base64.as_deref().expect("a signed transaction")).unwrap();
        let tx: SignedTransaction = borsh::from_slice(&bytes).unwrap();
        assert_eq!(tx.transaction.receiver_id().as_str(), CONTRACT);
        assert_eq!(tx.transaction.signer_id().as_str(), wallet_account(&stand).await);
        assert_eq!(
            tx.transaction.nonce(),
            near_primitives::transaction::TransactionNonce::Nonce { nonce: 42 },
            "the key's nonce and one"
        );
        let block: serde_json::Value = serde_json::from_str(include_str!("fixtures/final_block.json")).unwrap();
        assert_eq!(tx.transaction.block_hash().to_string(), block["header"]["hash"].as_str().unwrap());
        let [TxAction::FunctionCall(call)] = tx.transaction.actions() else {
            panic!("not one call: {:?}", tx.transaction.actions());
        };
        assert_eq!(call.method_name, "w_execute_signed");
        assert_eq!(call.args, prepared.message.execute_signed_args(&whole));
    }

    #[tokio::test]
    async fn relay_signs_nothing_for_a_request_that_is_not_proven() {
        let stand = stand().await;
        let prepared = prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.unwrap();
        let msg = prepared.message;
        let tee_half: [u8; 64] = hex::decode(&prepared.tee_half).unwrap().try_into().unwrap();
        let agent_half = sign_half(Role::Agent, &stand.agent, &msg);
        let relay = |message: RequestMessage, proof: String| {
            relay_handler(
                State(stand.state.clone()),
                scope(Some(SCOPE)),
                Json(RelayRequest {
                    wallet_id: WALLET.to_string(),
                    wallet_contract: CONTRACT.to_string(),
                    message,
                    proof,
                }),
            )
        };

        for unproven in [hex::encode(tee_half), hex::encode(agent_half), proof(&tee_half, &agent_half), proof(&tee_half, &tee_half)] {
            assert!(matches!(
                relay(msg.clone(), unproven).await,
                Err(ApiError::Refused { code: refusal::INVALID_SIGNATURE, .. })
            ));
        }

        // the proof of one request does not relay another
        let mut another = msg.clone();
        another.promise.action = Action::Transfer { amount: 500 };
        assert!(matches!(
            relay(another, proof(&agent_half, &tee_half)).await,
            Err(ApiError::Refused { code: refusal::INVALID_SIGNATURE, .. })
        ));

        // past its time, a whole proof relays nothing
        let mut old = msg.clone();
        old.created_at_ns -= u64::from(TIMEOUT_SECS) * 1_000_000_000;
        let old_proof = proof(&sign_half(Role::Agent, &stand.agent, &old), &{
            let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
            let (tee, _) = stand.state.keystore.read().await.derive_keypair(Some(&customer), &tee_key_seed(WALLET)).unwrap();
            sign_half(Role::Tee, &tee, &old)
        });
        assert!(matches!(relay(old, old_proof).await, Err(ApiError::BadRequest(reason)) if reason.contains("past the time")));

        let mut elsewhere = msg.clone();
        elsewhere.signer_id = "other.alice.testnet".to_string();
        assert!(matches!(relay(elsewhere, proof(&agent_half, &tee_half)).await, Err(ApiError::BadRequest(_))));
    }
}
