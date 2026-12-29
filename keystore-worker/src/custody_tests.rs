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

    let hash_of = |key: &Key| key_hash(&public_key(key));
    let in_enclave = shared_tee_helpers::custody_core::keys::key(
        &keystore.derive_seed(Some(&owner), &tee_key_seed(WALLET)).unwrap(),
    );
    let after_exit = tee_key_of_master(&keystore.owner_master(&account, generation), WALLET);
    assert_eq!(hash_of(&in_enclave), hash_of(&after_exit));
    // pinned: a change of the derivation moves the TEE key of every wallet
    // contract, whose state holds this hash
    assert_eq!(hex::encode(hash_of(&in_enclave)), "f2736910dfdf020d4bb86d85f7d7fd555eca095471c4c3d625e1ce6a5cd1e3d4");

    // another generation of the same owner is another key
    keystore.load_owner(&account, generation + 1, [0; 32]);
    let next = Customer::Owner { account, generation: generation + 1 };
    let rotated = shared_tee_helpers::custody_core::keys::key(
        &keystore.derive_seed(Some(&next), &tee_key_seed(WALLET)).unwrap(),
    );
    assert_ne!(hash_of(&rotated), hash_of(&in_enclave));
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
    let bytes = |name: &str| hex::decode(field(name)).unwrap();
    let (dao, scope, wallet_id) = (field("dao"), field("scope"), field("wallet_id"));

    let statement = Statement {
        dao: &dao,
        scope: &scope,
        wallet_id: &wallet_id,
        standard: WalletStandard::parse(&field("standard")).unwrap(),
        root: KeyRoot::parse(&field("root")).unwrap(),
        tee_hash: bytes("tee_hash").try_into().unwrap(),
    };
    let text = statement.text().unwrap();
    assert_eq!(text, field("text"));
    assert!(text.starts_with("OUTLAYER_WALLET_CONTRACT_TEE_KEY/V2\ndao:"));
    assert!(text.len() > 32 && !text.ends_with('\n'));
    assert!(statement.verify(
        &bytes("keystore_public_key").try_into().unwrap(),
        &bytes("signature").try_into().unwrap()
    ));
    // what this keystore states is of this standard and this root
    assert_eq!((STANDARD.name(), ROOT.name()), (field("standard").as_str(), field("root").as_str()));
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

/// Every `.rs` file under `src/` that is not a test file (`*_tests.rs`), by
/// its file name, as it is on disk when the test runs.
fn served_sources() -> Vec<(String, String)> {
    fn read(dir: &std::path::Path, into: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("the directory of sources") {
            let path = entry.expect("an entry of it").path();
            let name = path.file_name().expect("a file name").to_string_lossy().into_owned();
            if path.is_dir() {
                read(&path, into);
            } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
                into.push((name, std::fs::read_to_string(&path).expect("a source file")));
            }
        }
    }
    let mut files = Vec::new();
    read(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")), &mut files);
    files
}

/// How many times `text` has `name` as a whole identifier, not as a part of a longer one.
fn named(text: &str, name: &str) -> usize {
    let part_of_a_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(name)
        .filter(|(at, _)| {
            !text[..*at].chars().next_back().is_some_and(part_of_a_name)
                && !text[at + name.len()..].chars().next().is_some_and(part_of_a_name)
        })
        .count()
}

/// Whether `text` has `name` as a whole identifier, not as a part of a longer one.
fn names(text: &str, name: &str) -> bool {
    named(text, name) > 0
}

/// A guard against an accidental second use of the TEE's private key. It
/// matches names and call texts in the source, so it catches a use written
/// in the words it knows; an edit made to get past it (a renamed binding, a
/// method reached under another name) is not stopped by it.
///
/// What it checks. In `custody.rs`: `.derive_seed(` appears once, in
/// `tee_key`; the call texts `tee_key(state, customer, wallet_id)` and
/// ` tee_key(&state` appear once each, the first in `tee_key_hash`, which
/// hashes the public half and has no `sign` in its body, the second in
/// `prepare_handler`, which has the file's one `sign_tee_half(`;
/// `sign_agent_half(` and `.derive_keypair(` do not appear; every `::sign(`
/// is `ed25519_dalek::Signer::sign(`, and `.sign(` does not appear; every
/// `to_bytes` is of a `verifying_key()` or of a `signature`. In every file
/// of `src/` that is not a test file: no `.derive_seed(` outside
/// `custody.rs`, none of the listed names of the ML-DSA key's signing
/// methods and secret readers as a whole identifier, and no
/// `NEAR_WALLET_TWO_KEY_ML_DSA_65`, the text both signing prefixes start with.
#[test]
fn the_tee_key_signs_in_prepare_only() {
    let source = source();
    assert_eq!(source.matches(" tee_key(&state").count(), 1);
    assert_eq!(source.matches("sign_tee_half(").count(), 1);
    assert_eq!(source.matches("sign_agent_half(").count(), 0);
    assert_eq!(source.matches(".derive_seed(").count(), 1);
    assert_eq!(source.matches(".derive_keypair(").count(), 0);
    // the one other caller of `tee_key` hashes its public half and signs nothing
    assert_eq!(source.matches("tee_key(state, customer, wallet_id)").count(), 1);
    let hash = body_of(source, "async fn tee_key_hash(");
    assert!(hash.contains("key_hash(&public_key(&tee_key(state, customer, wallet_id).await?))") && !hash.contains("sign"));

    let prepare = body_of(source, "async fn prepare_handler(");
    assert!(prepare.contains("tee_key(&state") && prepare.contains("sign_tee_half(&tee, &built, &rnd)"));
    // the random bytes are drawn
    assert!(prepare.contains("rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);"));
    // every `sign` call in `custody.rs` is the Ed25519 registration key's, by its full path
    assert_eq!(source.matches("::sign(").count(), source.matches("ed25519_dalek::Signer::sign(").count());
    assert!(!source.contains(".sign("));
    // `to_bytes` of the ML-DSA key returns its seed. Other key types in the
    // keystore have a `to_bytes` of their own, so it is checked in
    // `custody.rs` only, where each one is of a `verifying_key()` or of a
    // `signature`.
    assert_eq!(
        named(source, "to_bytes"),
        source.matches("verifying_key().to_bytes()").count() + source.matches("signature.to_bytes()").count()
    );
    // every file of `src/` that is not a test file, whole
    let files = served_sources();
    for known in ["custody.rs", "api.rs", "api_support.rs", "main.rs", "crypto.rs"] {
        assert!(files.iter().any(|(name, _)| name == known), "{known} was not read");
    }
    // no other file derives the seed
    for (name, text) in &files {
        assert_eq!(text.matches(".derive_seed(").count(), usize::from(name == "custody.rs"), "{name}");
    }
    // the ML-DSA key's signing methods, the readers of its secret and the
    // TEE's prefix, each as a whole name: `registry_signer`,
    // `entry_signature`, `crypto_seed` and `as_seed_str` are other things
    for banned in [
        "expanded_key",
        "sign_internal",
        "sign_deterministic",
        "sign_randomized",
        "to_seed",
        "as_seed",
        "TEE_PREFIX",
        "sign_mu_deterministic",
        "sign_mu_randomized",
        "to_expanded",
        "try_sign",
        "multipart_sign",
        "sign_with_rng",
        "sign_digest",
        "try_sign_digest",
        "try_multipart_sign",
    ] {
        for (name, text) in &files {
            assert!(!names(text, banned), "{banned} in {name}");
        }
    }
    assert!(names("key.as_seed()", "as_seed") && !names("kind.as_seed_str()", "as_seed"));
    assert!(names("key.try_sign(msg)", "try_sign") && !names("registry_signer", "try_sign"));
    assert!(names("key.try_sign(msg)", "try_sign") && !names("key.try_sign_digest(d)", "try_sign"));
    // the text both signing prefixes start with
    for (name, text) in &files {
        assert!(!text.contains("NEAR_WALLET_TWO_KEY_ML_DSA_65"), "the signing prefix in {name}");
    }
    assert!(body_of(source, "async fn tee_key(").contains(".derive_seed(Some(customer), &tee_key_seed(wallet_id))"));
}

#[test]
fn the_chain_is_read_from_the_contract_served() {
    let with = |contract: &str| {
        let mut state = state();
        state.near_client = Some(std::sync::Arc::new(
            crate::near::NearClient::new("http://127.0.0.1:1", contract).unwrap(),
        ));
        chain(&state).ok()
    };
    assert_eq!(with("outlayer.near"), Some(Chain::Mainnet));
    assert_eq!(with("outlayer.testnet"), Some(Chain::Testnet));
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

    use serde_json::json;
    use shared_tee_helpers::custody_core::{
        agent_request::{AgentRequest, SignedAgentRequest},
        halves::{proof, sign_agent_half, verify_half, KeyHashPair, Role, DETERMINISTIC},
        keys::key as key_of_seed,
        refusal,
        message::{Action, Promise},
        moves::{Built, Chain as ChainOfRequest},
    };

    use super::*;

    const OWNER: &str = "alice.testnet";
    const SCOPE: &str = "owner:alice.testnet:1";
    const CONTRACT: &str = "trader.alice.testnet";
    /// The build the chain runs: one this code knows the standard of.
    fn code_hash() -> [u8; 32] {
        *WalletStandard::TwoKeyMlDsa65.builds().next().unwrap()
    }

    fn base64(bytes: impl AsRef<[u8]>) -> String {
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
    }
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
        /// The wallet contract's policy, the entry filed under the key of
        /// `contract-policy:{wallet}`.
        policy: Entry,
        /// The agent's own policy, the entry filed under the wallet's NEAR key.
        agent_policy: Entry,
        /// The `wallet_pubkey` of every `get_wallet_policy` asked.
        policies_asked: Vec<String>,
        /// The wallet contract's views that were asked for, each with the
        /// block it was asked at.
        views_asked: Vec<(String, serde_json::Value)>,
        /// The block each read of the DAO's list of builds was asked at.
        builds_asked_at: Vec<serde_json::Value>,
    }

    /// A policy entry on chain: `(stored by, frozen, the policy)`; `None` is
    /// no policy on chain.
    type Entry = Option<(String, bool, serde_json::Value)>;

    /// The entry of the policy `of` on the stand's chain.
    fn entry_of(chain: &mut Chain, of: PolicyOf) -> &mut Entry {
        match of {
            PolicyOf::Agent => &mut chain.agent_policy,
            PolicyOf::WalletContract => &mut chain.policy,
        }
    }

    /// The wallet contract's policy and the agent's, stored on the stand's chain.
    fn store(stand: &Stand, contract: Entry, agent: Entry) {
        let mut chain = stand.chain.lock().unwrap();
        (chain.policy, chain.agent_policy) = (contract, agent);
    }

    /// The key the policy `of` of the stand's wallet is filed under, in the
    /// owner's scope.
    fn filed_under(keystore: &Keystore, of: PolicyOf) -> String {
        let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
        let key = keystore.get_public_key_for_seed(Some(&customer), &crate::api::policy_seeds(of, WALLET).signing).unwrap();
        format!("ed25519:{}", hex::encode(key.as_bytes()))
    }

    /// The final block the chain answers `view_account` from.
    const BLOCK: [u8; 32] = [0xb1; 32];

    struct Stand {
        state: AppState,
        chain: Arc<Mutex<Chain>>,
        agent: Key,
        /// The hash of the TEE's key of the wallet.
        tee: [u8; 32],
    }

    fn agent_key() -> Key {
        key_of_seed(&[0xa1; 32])
    }

    fn pair_of(stand: &Stand) -> KeyHashPair {
        KeyHashPair { agent: key_hash(&public_key(&stand.agent)), tee: stand.tee }
    }

    async fn stand() -> Stand {
        stand_registered_with(near_crypto::SecretKey::from_random(near_crypto::KeyType::ED25519)).await
    }

    /// The stand, with `secret_key` as the keystore's registration key.
    async fn stand_registered_with(secret_key: near_crypto::SecretKey) -> Stand {
        stand_on("outlayer.testnet", secret_key).await
    }

    /// The stand of a keystore whose OutLayer contract is `outlayer_contract`:
    /// the network every request is built for follows from it.
    async fn stand_on(outlayer_contract: &str, secret_key: near_crypto::SecretKey) -> Stand {
        let keystore = Keystore::from_master_secret(&[0x11; 32]).unwrap();
        let owner: AccountId = OWNER.parse().unwrap();
        keystore.load_owner(&owner, 1, ESCROW_CHECK);
        let customer = Customer::Owner { account: owner, generation: 1 };
        let tee = key_hash(&public_key(&key_of_seed(
            &keystore.derive_seed(Some(&customer), &tee_key_seed(WALLET)).unwrap(),
        )));
        let pair = KeyHashPair { agent: key_hash(&public_key(&agent_key())), tee };
        let chain = Arc::new(Mutex::new(Chain {
            code_hash: code_hash(),
            approved: vec![bs58::encode(code_hash()).into_string()],
            approved_unreadable: false,
            public_key: pair.to_string(),
            extensions: Vec::new(),
            signature_allowed: true,
            policy: Some((OWNER.to_string(), false, json!({}))),
            agent_policy: Some((OWNER.to_string(), false, json!({}))),
            policies_asked: Vec::new(),
            views_asked: Vec::new(),
            builds_asked_at: Vec::new(),
        }));

        // each entry under the key it is filed under, encrypted to its own seed
        let (contract_entry, agent_entry) = (filed_under(&keystore, PolicyOf::WalletContract), filed_under(&keystore, PolicyOf::Agent));
        let encrypt = {
            let keystore = keystore.clone();
            move |of: PolicyOf, policy: &serde_json::Value| {
                let sealed = keystore
                    .encrypt(Some(&customer), &crate::api::policy_seeds(of, WALLET).encryption, policy.to_string().as_bytes())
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
                let (contract_entry, agent_entry) = (contract_entry.clone(), agent_entry.clone());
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
                    if method == "get_approved_wallet_contracts" {
                        answers.lock().unwrap().builds_asked_at.push(params["block_id"].clone());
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
                        "get_wallet_policy" => {
                            let args = base64::Engine::decode(
                                &base64::engine::general_purpose::STANDARD,
                                params["args_base64"].as_str().unwrap(),
                            )
                            .unwrap();
                            let asked = serde_json::from_slice::<serde_json::Value>(&args).unwrap()["wallet_pubkey"]
                                .as_str()
                                .unwrap()
                                .to_string();
                            answers.lock().unwrap().policies_asked.push(asked.clone());
                            let (of, entry) = if asked == contract_entry {
                                (PolicyOf::WalletContract, &chain.policy)
                            } else if asked == agent_entry {
                                (PolicyOf::Agent, &chain.agent_policy)
                            } else {
                                panic!("the chain is asked for a policy filed under no key of this wallet: {asked}")
                            };
                            match entry {
                                None => serde_json::Value::Null,
                                Some((owner, frozen, policy)) => {
                                    json!({ "owner": owner, "frozen": frozen, "encrypted_data": encrypt(of, policy) })
                                }
                            }
                        }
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
        let near_client = crate::near::NearClient::new(&url, outlayer_contract).unwrap();
        let state = AppState::new(keystore, config, Some(near_client));
        state.set_mpc_context(
            crate::mpc_ckd::MpcCkdConfig {
                mpc_contract_id: "v1.signer.test".parse().unwrap(),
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
    fn wire_request(key: &Key, body: &str, timestamp: u64) -> serde_json::Value {
        let nonce = [7; 16];
        let signature = AgentRequest {
            wallet_contract: CONTRACT,
            method: OPERATION_METHOD,
            path: OPERATION_PATH,
            body: body.as_bytes(),
            timestamp,
            nonce,
        }
        .sign(key, &DETERMINISTIC);
        json!({
            "wallet_id": WALLET,
            "wallet_contract": CONTRACT,
            "agent_public_key": base64(public_key(key)),
            "agent_request": {
                "method": OPERATION_METHOD, "path": OPERATION_PATH, "body": body,
                "timestamp": timestamp, "nonce": hex::encode(nonce), "signature": base64(signature),
            },
            "nonce": 3,
            "usage": {"hourly": {}, "daily": {}, "monthly": {}, "hourly_tx_count": 0},
        })
    }

    fn prepare_request(key: &Key, body: &str, timestamp: u64) -> PrepareRequest {
        serde_json::from_value(wire_request(key, body, timestamp)).unwrap()
    }

    async fn prepare(stand: &Stand, req: PrepareRequest) -> Result<PrepareResponse, ApiError> {
        prepare_handler(State(stand.state.clone()), scope(Some(SCOPE)), Json(req)).await.map(|Json(r)| r)
    }

    /// `msg`, a transfer of NEAR, as `build` makes it: the TEE's half is
    /// signed over a `Built` only. The move and the context are read from the
    /// message.
    fn rebuilt(msg: &RequestMessage) -> Built {
        let Action::Transfer { amount } = msg.promise.action else {
            panic!("not a transfer of NEAR: {msg:?}");
        };
        let built = build(
            &Move::NearTransfer { to: msg.promise.receiver_id.clone(), amount },
            &Context {
                chain: ChainOfRequest::parse(&msg.chain_id).expect("a chain"),
                wallet_contract: msg.signer_id.clone(),
                intents_contract: INTENTS_CONTRACT.to_string(),
                nonce: msg.nonce,
                created_at_ns: msg.created_at_ns,
            },
        )
        .expect("the request builds");
        assert_eq!(built.message(), msg);
        built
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
        let created_s = msg.created_at_ns / 1_000_000_000;
        assert!((now() - 62..=now() - 59).contains(&created_s), "dated a minute back: {created_s}");

        let tee_half = &prepared.tee_half;
        assert!(verify_half(Role::Tee, &stand.tee, msg, tee_half));
        // with the agent's half the wallet contract accepts it
        assert!(pair_of(&stand)
            .verify(msg, &proof(&sign_agent_half(&stand.agent, msg, &DETERMINISTIC), tee_half)));
        // the half is hedged: it is not the signature the same key makes
        // with no random bytes
        let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
        let tee = key_of_seed(
            &stand.state.keystore.read().await.derive_seed(Some(&customer), &tee_key_seed(WALLET)).unwrap(),
        );
        assert_ne!(tee_half.signature, sign_tee_half(&tee, &rebuilt(msg), &DETERMINISTIC).signature);
        // and a hedged request of the agent's is the agent's
        let mut hedged = prepare_request(&stand.agent, TRANSFER, now());
        hedged.agent_request.signature = base64(
            AgentRequest {
                wallet_contract: CONTRACT,
                method: OPERATION_METHOD,
                path: OPERATION_PATH,
                body: TRANSFER.as_bytes(),
                timestamp: hedged.agent_request.timestamp,
                nonce: [7; 16],
            }
            .sign(&stand.agent, &[9; 32]),
        );
        prepare(&stand, hedged).await.expect("a hedged request signature");
    }

    #[tokio::test]
    async fn the_request_has_to_be_the_agents_for_this_route_and_now() {
        let stand = stand().await;

        // another key, sent as the agent's: its hash is not the one on chain
        let other = key_of_seed(&[0xb2; 32]);
        assert!(refusal(prepare(&stand, prepare_request(&other, TRANSFER, now())).await)
            .contains("not the agent's key of this wallet contract"));
        // the agent's key named, another key's signature under it
        let mut forged = prepare_request(&other, TRANSFER, now());
        forged.agent_public_key = base64(public_key(&stand.agent));
        assert!(refusal(prepare(&stand, forged).await).contains("not signed by the agent"));
        // a key in another spelling is no key
        let mut misspelt = prepare_request(&stand.agent, TRANSFER, now());
        misspelt.agent_public_key = hex::encode(public_key(&stand.agent));
        assert!(refusal(prepare(&stand, misspelt).await).contains("agent_public_key is not 1952 bytes"));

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

    /// A wallet with no policy works: it is judged by the stand-in the wallet's
    /// own key is judged by, which leaves a call to the Intents contract closed.
    #[tokio::test]
    async fn a_wallet_with_no_policy_is_judged_by_the_stand_in() {
        let stand = stand().await;
        stand.chain.lock().unwrap().policy = None;
        let prepared = prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.expect("no policy");
        assert!(verify_half(Role::Tee, &stand.tee, &prepared.message, &prepared.tee_half));

        let call = |to: &str, method: &str| {
            format!(
                r#"{{"id":"x","op":{{"kind":"call","to":"{to}","method":"{method}","args_base64":"e30=","gas":"30000000000000","deposit":"1"}}}}"#
            )
        };
        prepare(&stand, prepare_request(&stand.agent, &call("app.testnet", "do"), now())).await.expect("a call");
        for (to, method) in [("intents.near", "add_public_key"), ("intents.near", "cross_chain_deposit"), ("intents.far", "ft_withdraw")] {
            let reason = refusal(prepare(&stand, prepare_request(&stand.agent, &call(to, method), now())).await);
            assert!(reason.contains("NEAR Intents contract"), "{to} {method}: {reason}");
        }
    }

    /// A call to the keystore DAO this keystore answers to is refused by the
    /// account it is configured with, whatever that account is called.
    #[tokio::test]
    async fn a_call_to_the_configured_keystore_dao_is_refused() {
        let stand = stand().await;
        stand.chain.lock().unwrap().policy = None;
        let body = r#"{"id":"x","op":{"kind":"call","to":"dao.test","method":"initiate_exit","args_base64":"e30=","gas":"30000000000000","deposit":"1"}}"#;
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, body, now())).await);
        assert!(reason.contains("keystore DAO contract"), "{reason}");
    }

    /// A vault's parent-only methods are refused under the default a wallet
    /// with no policy is judged by, on any receiver: a wallet contract on a
    /// vault's parent account would call them as the parent. A method that only
    /// resembles one is a call like any other.
    #[tokio::test]
    async fn a_vault_parent_method_is_never_prepared() {
        let stand = stand().await;
        stand.chain.lock().unwrap().policy = None;
        let call = |to: &str, method: &str| {
            format!(
                r#"{{"id":"x","op":{{"kind":"call","to":"{to}","method":"{method}","args_base64":"e30=","gas":"30000000000000","deposit":"1"}}}}"#
            )
        };
        for to in ["vault.alice.testnet", "app.testnet"] {
            for method in shared_tee_helpers::custody_op::VAULT_PARENT_METHODS {
                let reason = refusal(prepare(&stand, prepare_request(&stand.agent, &call(to, method), now())).await);
                assert!(reason.contains("only a vault's parent calls"), "{to} {method}: {reason}");
            }
        }
        for method in ["finalize_recovery_x", "Finalize_recovery", "initiate_recovery"] {
            prepare(&stand, prepare_request(&stand.agent, &call("vault.alice.testnet", method), now()))
                .await
                .unwrap_or_else(|e| panic!("{method}: {e:?}"));
        }
    }

    /// A call to the Intents contract is refused whatever the policy opens:
    /// it would speak as the wallet contract's account inside NEAR Intents and
    /// could register a key that moves its balance with no enclave.
    #[tokio::test]
    async fn a_policy_does_not_open_a_call_to_the_intents_contract() {
        let stand = stand().await;
        let open = json!({"capabilities": {"intents_call": {"allowed": true}}});
        stand.chain.lock().unwrap().policy = Some((OWNER.to_string(), false, open));
        for method in ["add_public_key", "ft_withdraw", "mt_transfer", "cross_chain_deposit"] {
            let body = format!(
                r#"{{"id":"x","op":{{"kind":"call","to":"intents.near","method":"{method}","args_base64":"e30=","gas":"30000000000000","deposit":"1"}}}}"#
            );
            let reason = refusal(prepare(&stand, prepare_request(&stand.agent, &body, now())).await);
            assert!(reason.contains("NEAR Intents contract"), "{method}: {reason}");
        }
    }

    #[tokio::test]
    async fn nothing_is_signed_without_the_owners_policy_passing() {
        let stand = stand().await;
        let ask = || async { refusal(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await) };
        let set = |policy| stand.chain.lock().unwrap().policy = policy;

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

    /// The two ways of custody judge alike under the same policy. For every
    /// policy of the table the wallet's own key is held to, stored as the
    /// wallet contract's policy and as the agent's, and every operation a
    /// wallet contract makes on this network, `prepare` answers what the
    /// pre-flight of the wallet's own key answers for the same wallet:
    /// allowed, frozen, refused for the same reason, or waiting for the
    /// approvers.
    #[tokio::test]
    async fn a_wallet_contract_is_judged_as_the_wallets_own_key_is() {
        let stand = stand().await;
        let call = |to: &str, method: &str, deposit: &str| {
            json!({"kind": "call", "to": to, "method": method, "args_base64": "e30=", "gas": "30000000000000", "deposit": deposit})
        };
        // what a wallet contract does off mainnet, in the one spelling it takes
        let operations = [
            ("transfer 5 to bob", json!({"kind": "transfer", "to": "bob.near", "amount": "5"})),
            ("transfer 500 to bob", json!({"kind": "transfer", "to": "bob.near", "amount": "500"})),
            ("transfer 5 to mallory", json!({"kind": "transfer", "to": "mallory.near", "amount": "5"})),
            ("call bob, no deposit", call("bob.near", "ping", "0")),
            ("call bob, deposit 500", call("bob.near", "ping", "500")),
            ("call a token: ft_transfer", call("wrap.near", "ft_transfer", "1")),
        ];
        let compared = judged_alike(&stand, &operations, None).await;
        assert!(compared > 900, "{compared} cases compared: the table was not read");
    }

    /// One NEP-413 vote of `key` over `message`, as an approver's wallet signs
    /// it for this keystore's contract, in the shape a ballot carries it.
    fn nep413_vote(approver: &str, key: &[u8; 32], message: &str, recipient: &str) -> serde_json::Value {
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};
        let sk = ed25519_dalek::SigningKey::from_bytes(key);
        let nonce = [9u8; 32];
        let string = |text: &str| [(text.len() as u32).to_le_bytes().to_vec(), text.as_bytes().to_vec()].concat();
        // NEP-413: the tag, then the payload in borsh: message, nonce, recipient, no callback
        let mut signed = 2147484061u32.to_le_bytes().to_vec();
        signed.extend(string(message));
        signed.extend(nonce);
        signed.extend(string(recipient));
        signed.push(0);
        let signature = sk.sign(&Sha256::digest(&signed));
        json!({
            "approver_id": approver,
            "public_key": format!("ed25519:{}", bs58::encode(sk.verifying_key().to_bytes()).into_string()),
            "signature": base64(signature.to_bytes()),
            "nonce": base64(nonce),
        })
    }

    /// The approvers of [`an_operation_is_prepared_over_its_votes_as_the_wallets_own_key_signs`]
    /// and the next tests: a, b and c pinned to their keys, two of them a quorum.
    const A: [u8; 32] = [0xa1; 32];
    const B: [u8; 32] = [0xb1; 32];
    const C: [u8; 32] = [0xc1; 32];

    fn two_of_three() -> serde_json::Value {
        let pinned = |key: &[u8; 32]| {
            format!("ed25519:{}", bs58::encode(ed25519_dalek::SigningKey::from_bytes(key).verifying_key().to_bytes()).into_string())
        };
        json!({"approval": {"threshold": {"required": 2}, "approvers": [
            {"id": "a.testnet", "role": "signer", "pubkey": pinned(&A)},
            {"id": "b.testnet", "role": "signer", "pubkey": pinned(&B)},
            {"id": "c.testnet", "role": "signer", "pubkey": pinned(&C)}]}})
    }

    /// One approver's YES, as its wallet signs it, over the operation of
    /// `hash` on the policy filed under `wallet_pubkey`.
    fn approve(who: &str, key: &[u8; 32], wallet_pubkey: &str, hash: &str, until: u64) -> serde_json::Value {
        use shared_tee_helpers::contract_vote::{vote_message, VoteVerb};
        nep413_vote(who, key, &vote_message(VoteVerb::Approve, "ap-1", wallet_pubkey, hash, until), "outlayer.testnet")
    }

    fn ballot(approvals: Vec<serde_json::Value>, rejections: Vec<serde_json::Value>, until: u64) -> serde_json::Value {
        json!({"approval_id": "ap-1", "recipient": "outlayer.testnet", "valid_until": until, "approvals": approvals, "rejections": rejections})
    }

    /// A wallet contract's operation the policy sends to the approvers is
    /// prepared over the votes exactly as the wallet's own key signs over
    /// them, the same policy stored as each: the quorum carries it; one vote
    /// short, a veto, a ballot past its end, votes over another operation, a
    /// stranger's vote and one approver counted twice do not. Each door takes
    /// the votes over the key its own policy is filed under; for each ballot
    /// `prepare` and `/wallet/sign` answer alike.
    #[tokio::test]
    async fn an_operation_is_prepared_over_its_votes_as_the_wallets_own_key_signs() {
        use shared_tee_helpers::contract_vote::{vote_message, VoteVerb};
        let stand = stand().await;
        let (a, b, c, stranger) = (A, B, C, [0xd1u8; 32]);
        store(&stand, Some((OWNER.to_string(), false, two_of_three())), Some((OWNER.to_string(), false, two_of_three())));

        let op = json!({"kind": "transfer", "to": "bob.testnet", "amount": "5"});
        let other_op = json!({"kind": "transfer", "to": "bob.testnet", "amount": "6"});
        let hash_of = |op: &serde_json::Value| {
            shared_tee_helpers::wallet_policy::request_hash(&serde_json::from_value(op.clone()).unwrap())
        };
        let recipient = "outlayer.testnet";
        let until = now() + 3600;
        let reject = |who: &str, key: &[u8; 32], wallet_pubkey: &str, hash: &str| {
            nep413_vote(who, key, &vote_message(VoteVerb::Reject, "ap-1", wallet_pubkey, hash, until), recipient)
        };
        let hash = hash_of(&op);
        let other = hash_of(&other_op);

        // the same ballots, each over the key of the policy it is shown to
        let cases = |w: &str| -> Vec<(&'static str, Option<serde_json::Value>, Option<&'static str>)> {
            vec![
                ("no ballot", None, Some("approv")),
                ("the quorum", Some(ballot(vec![approve("a.testnet", &a, w, &hash, until), approve("b.testnet", &b, w, &hash, until)], vec![], until)), None),
                ("one vote short", Some(ballot(vec![approve("a.testnet", &a, w, &hash, until)], vec![], until)), Some("1 of 2")),
                (
                    "the quorum and a veto",
                    Some(ballot(
                        vec![approve("a.testnet", &a, w, &hash, until), approve("b.testnet", &b, w, &hash, until)],
                        vec![reject("c.testnet", &c, w, &hash)],
                        until,
                    )),
                    Some("vetoed by approver c.testnet"),
                ),
                (
                    "a ballot past its end",
                    Some(ballot(vec![approve("a.testnet", &a, w, &hash, now() - 1), approve("b.testnet", &b, w, &hash, now() - 1)], vec![], now() - 1)),
                    Some("expired"),
                ),
                (
                    "votes over another operation",
                    Some(ballot(vec![approve("a.testnet", &a, w, &other, until), approve("b.testnet", &b, w, &other, until)], vec![], until)),
                    Some("0 of 2"),
                ),
                (
                    "a stranger's vote",
                    Some(ballot(vec![approve("a.testnet", &a, w, &hash, until), approve("d.testnet", &stranger, w, &hash, until)], vec![], until)),
                    Some("1 of 2"),
                ),
                (
                    "one approver twice",
                    Some(ballot(vec![approve("a.testnet", &a, w, &hash, until), approve("a.testnet", &a, w, &hash, until)], vec![], until)),
                    Some("1 of 2"),
                ),
                (
                    "an approver's vote by another key",
                    Some(ballot(vec![approve("a.testnet", &a, w, &hash, until), approve("b.testnet", &c, w, &hash, until)], vec![], until)),
                    Some("1 of 2"),
                ),
            ]
        };
        let (contract_key, agent_key) = {
            let keystore = stand.state.keystore.read().await;
            (filed_under(&keystore, PolicyOf::WalletContract), filed_under(&keystore, PolicyOf::Agent))
        };
        for ((case, for_contract, refused), (_, for_own_key, _)) in cases(&contract_key).into_iter().zip(cases(&agent_key)) {
            let body = json!({"id": "x", "op": op}).to_string();
            let mut request = wire_request(&stand.agent, &body, now());
            if let Some(info) = &for_contract {
                request["approval_info"] = info.clone();
            }
            let contract = prepare(&stand, serde_json::from_value(request).unwrap()).await;

            let usage = json!({"hourly": {}, "daily": {}, "monthly": {}, "hourly_tx_count": 0});
            let own_key = crate::api::policy_decisions_tests::sign(&stand.state, scope(Some(SCOPE)), WALLET, &op, &usage, &for_own_key).await;

            match refused {
                None => {
                    assert!(contract.is_ok(), "{case}: the wallet contract was refused: {:?}", contract.err());
                    assert!(own_key.is_ok(), "{case}: the wallet's own key was refused: {:?}", own_key.err());
                }
                Some(why) => {
                    let said = |e: ApiError| match e {
                        ApiError::Forbidden(m) | ApiError::BadRequest(m) => m,
                        other => panic!("{case}: refused for another class of reason: {other:?}"),
                    };
                    let contract = said(contract.err().unwrap_or_else(|| panic!("{case}: the wallet contract was served")));
                    let own_key = said(own_key.err().unwrap_or_else(|| panic!("{case}: the wallet's own key signed")));
                    assert!(contract.contains(why), "{case}: {contract}");
                    assert_eq!(contract, own_key, "{case}: the two doors refused for different reasons");
                }
            }
        }
    }

    /// A vote is for one door. The quorum over an operation on the agent's
    /// own policy, its votes bound to the key that policy is filed under,
    /// releases nothing from the wallet contract, whose policy is filed under
    /// another key; and the quorum over the contract's releases nothing from
    /// the wallet's own key.
    #[tokio::test]
    async fn a_vote_over_the_agents_policy_releases_no_contract_operation() {
        let stand = stand().await;
        store(&stand, Some((OWNER.to_string(), false, two_of_three())), Some((OWNER.to_string(), false, two_of_three())));
        let op = json!({"kind": "transfer", "to": "bob.testnet", "amount": "5"});
        let hash = shared_tee_helpers::wallet_policy::request_hash(&serde_json::from_value(op.clone()).unwrap());
        let until = now() + 3600;
        let quorum_over = |wallet_pubkey: &str| {
            ballot(vec![approve("a.testnet", &A, wallet_pubkey, &hash, until), approve("b.testnet", &B, wallet_pubkey, &hash, until)], vec![], until)
        };
        let (contract_key, agent_key) = {
            let keystore = stand.state.keystore.read().await;
            (filed_under(&keystore, PolicyOf::WalletContract), filed_under(&keystore, PolicyOf::Agent))
        };
        assert_ne!(contract_key, agent_key, "the two policies are filed under one key");

        let prepared = |info: serde_json::Value| {
            let mut request = wire_request(&stand.agent, &json!({"id": "x", "op": op}).to_string(), now());
            request["approval_info"] = info;
            let stand = &stand;
            async move { prepare(stand, serde_json::from_value(request).unwrap()).await }
        };
        let usage = json!({"hourly": {}, "daily": {}, "monthly": {}, "hourly_tx_count": 0});
        let signed = |info: serde_json::Value| {
            let (state, op, usage) = (stand.state.clone(), op.clone(), usage.clone());
            async move { crate::api::policy_decisions_tests::sign(&state, scope(Some(SCOPE)), WALLET, &op, &usage, &Some(info)).await }
        };

        let refused = refusal(prepared(quorum_over(&agent_key)).await);
        assert!(refused.contains("0 of 2"), "the agent's votes released a contract operation: {refused}");
        assert!(prepared(quorum_over(&contract_key)).await.is_ok(), "the contract's own quorum is refused");

        match signed(quorum_over(&contract_key)).await {
            Err(ApiError::Forbidden(why)) => assert!(why.contains("0 of 2"), "{why}"),
            other => panic!("the contract's votes released the wallet's own key: {:?}", other.map(|_| ())),
        }
        assert!(signed(quorum_over(&agent_key)).await.is_ok(), "the agent's own quorum is refused");
    }

    /// A wallet contract's operation is judged by the contract's policy and
    /// by no other: the agent's own policy, whatever it says, neither refuses
    /// nor allows it; and the contract's policy says nothing of the wallet's
    /// own key.
    #[tokio::test]
    async fn a_contract_operation_is_judged_by_the_contract_policy_alone() {
        let stand = stand().await;
        let transfers_only_to = |to: &str| json!({"rules": {"addresses": {"mode": "whitelist", "list": [to]}}});
        let set = |contract: serde_json::Value, agent: serde_json::Value| {
            store(&stand, Some((OWNER.to_string(), false, contract)), Some((OWNER.to_string(), false, agent)));
        };
        let op = json!({"kind": "transfer", "to": "bob.testnet", "amount": "5"});
        let body = json!({"id": "x", "op": op}).to_string();
        let usage = json!({"hourly": {}, "daily": {}, "monthly": {}, "hourly_tx_count": 0});
        let own_key = || async { crate::api::policy_decisions_tests::sign(&stand.state, scope(Some(SCOPE)), WALLET, &op, &usage, &None).await };

        let checked = |of: PolicyOf| {
            let (state, op) = (stand.state.clone(), op.clone());
            async move {
                crate::api::policy_decisions_tests::pre_flight(&state, scope(Some(SCOPE)), of, WALLET, &op, &None)
                    .await
                    .unwrap()
                    .allowed
            }
        };

        // the contract's policy allows bob, the agent's refuses him
        set(transfers_only_to("bob.testnet"), transfers_only_to("carol.testnet"));
        prepare(&stand, prepare_request(&stand.agent, &body, now())).await.expect("allowed by the contract's policy");
        assert!(matches!(own_key().await, Err(ApiError::Forbidden(_))), "the wallet's own key was judged by the contract's policy");
        // and the pre-flight answers each door by its own policy
        assert!(checked(PolicyOf::WalletContract).await && !checked(PolicyOf::Agent).await);

        // the agent's allows bob, the contract's refuses him
        set(transfers_only_to("carol.testnet"), transfers_only_to("bob.testnet"));
        let refused = refusal(prepare(&stand, prepare_request(&stand.agent, &body, now())).await);
        assert!(refused.contains("bob.testnet"), "{refused}");
        own_key().await.expect("allowed by the agent's own policy");
        assert!(!checked(PolicyOf::WalletContract).await && checked(PolicyOf::Agent).await);

        // a frozen agent policy freezes the working account, not the contract
        store(&stand, Some((OWNER.to_string(), false, json!({}))), Some((OWNER.to_string(), true, json!({}))));
        prepare(&stand, prepare_request(&stand.agent, &body, now())).await.expect("the contract is not frozen");

        // and the entry `prepare` read is the contract's, never the agent's
        let (contract_key, agent_key) = {
            let keystore = stand.state.keystore.read().await;
            (filed_under(&keystore, PolicyOf::WalletContract), filed_under(&keystore, PolicyOf::Agent))
        };
        stand.chain.lock().unwrap().policies_asked.clear();
        prepare(&stand, prepare_request(&stand.agent, &body, now())).await.unwrap();
        let asked = stand.chain.lock().unwrap().policies_asked.clone();
        assert_eq!(asked, [contract_key]);
        assert!(!asked.contains(&agent_key));
    }

    /// A wallet contract whose own policy is not stored yet is judged by the
    /// stand-in for a wallet with no policy, whatever the agent's policy says:
    /// the agent's is not borrowed for it.
    #[tokio::test]
    async fn a_contract_with_no_policy_of_its_own_is_judged_by_the_stand_in() {
        let stand = stand().await;
        // the agent's own policy would refuse everything
        store(&stand, None, Some((OWNER.to_string(), true, json!({}))));
        let prepared = prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.expect("the stand-in allows a transfer");
        assert!(verify_half(Role::Tee, &stand.tee, &prepared.message, &prepared.tee_half));
        // the stand-in's own closures hold, as for a wallet with no policy
        let intents = r#"{"id":"x","op":{"kind":"call","to":"intents.near","method":"add_public_key","args_base64":"e30=","gas":"30000000000000","deposit":"1"}}"#;
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, intents, now())).await);
        assert!(reason.contains("NEAR Intents contract"), "{reason}");
    }

    /// The same on mainnet, for the moves inside NEAR Intents: a withdrawal,
    /// a transfer inside Intents, a swap and a withdrawal to another chain,
    /// the last two to the 1Click deposit address of their quote. Each is
    /// judged as the wallet's own key judges the same operation: the
    /// capabilities, the auto-approval window and the recipient rules
    /// included.
    #[tokio::test]
    async fn a_move_inside_intents_is_judged_as_the_wallets_own_key_judges_it() {
        let stand = stand_on("outlayer.near", near_crypto::SecretKey::from_random(near_crypto::KeyType::ED25519)).await;
        let inside = [
            ("withdraw 5 wrap", json!({"kind": "withdraw", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near"})),
            ("withdraw 500 wrap", json!({"kind": "withdraw", "to": "bob.near", "amount": "500", "token": "nep141:wrap.near"})),
            ("withdraw 5 wrap to mallory", json!({"kind": "withdraw", "to": "mallory.near", "amount": "5", "token": "nep141:wrap.near"})),
            ("intents transfer 5 wrap", json!({"kind": "intents_transfer", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near"})),
            ("intents transfer 500 wrap", json!({"kind": "intents_transfer", "to": "bob.near", "amount": "500", "token": "nep141:wrap.near"})),
            ("intents transfer to mallory", json!({"kind": "intents_transfer", "to": "mallory.near", "amount": "5", "token": "nep141:wrap.near"})),
        ];
        let quoted = [
            ("swap 5 wrap", json!({"kind": "swap", "token_in": "nep141:wrap.near", "amount_in": "5", "token_out": "nep141:usdt.tether-token.near", "min_out": "1"})),
            ("swap 500 wrap", json!({"kind": "swap", "token_in": "nep141:wrap.near", "amount_in": "500", "token_out": "nep141:usdt.tether-token.near", "min_out": "1"})),
            ("cross-chain withdraw 5", json!({"kind": "cross_chain_withdraw", "to": "0x0000000000000000000000000000000000000001", "amount": "5", "token": "nep141:wrap.near", "chain": "base"})),
            ("cross-chain withdraw 500", json!({"kind": "cross_chain_withdraw", "to": "0x0000000000000000000000000000000000000001", "amount": "500", "token": "nep141:wrap.near", "chain": "base"})),
        ];
        let deposit = "d4c0000000000000000000000000000000000000000000000000000000000001";
        let compared = judged_alike(&stand, &inside, None).await + judged_alike(&stand, &quoted, Some(deposit)).await;
        assert!(compared > 1500, "{compared} cases compared: the table was not read");
    }

    /// For every policy and every whole usage of the recorded table, and each
    /// of `operations`, with the policy stored as the wallet contract's and as
    /// the agent's: what `prepare` answers is what the pre-flight of the
    /// wallet's own key answers. The number of cases compared.
    async fn judged_alike(stand: &Stand, operations: &[(&str, serde_json::Value)], deposit_address: Option<&str>) -> usize {
        use crate::api::policy_decisions_tests as table;

        // `prepare` takes the whole usage document only
        let whole = |usage: &Option<serde_json::Value>| {
            usage.as_ref().is_some_and(|u| ["hourly", "daily", "monthly", "hourly_tx_count"].iter().all(|k| u.get(k).is_some()))
        };

        let mut compared = 0;
        for (policy_name, policy) in table::policies() {
            let stored = policy.map(|(frozen, policy)| (OWNER.to_string(), frozen, policy));
            store(stand, stored.clone(), stored);
            for (usage_name, usage) in table::usages().into_iter().filter(|(_, usage)| whole(usage)) {
                for (op_name, op) in operations {
                    let case = format!("{policy_name} / {usage_name} / {op_name}");
                    let own_key = table::pre_flight(&stand.state, scope(Some(SCOPE)), PolicyOf::Agent, WALLET, op, &usage)
                        .await
                        .unwrap_or_else(|e| panic!("{case}: the pre-flight failed: {e:?}"));

                    let body = json!({"id": "x", "op": op}).to_string();
                    let mut request = wire_request(&stand.agent, &body, now());
                    request["usage"] = usage.clone().unwrap();
                    if let Some(deposit_address) = deposit_address {
                        request["deposit_address"] = json!(deposit_address);
                    }
                    let contract = prepare(stand, serde_json::from_value(request).unwrap()).await;

                    if own_key.requires_approval == Some(true) {
                        // no vote is carried: the approvers are what is missing, for both
                        let why = match contract {
                            Err(ApiError::Forbidden(why)) | Err(ApiError::BadRequest(why)) => why,
                            other => panic!("{case}: the wallet's own key waits for approvers, the wallet contract: {:?}", other.map(|r| r.request_hash)),
                        };
                        assert!(why.to_lowercase().contains("approv"), "{case}: {why}");
                    } else if own_key.allowed {
                        assert!(contract.is_ok(), "{case}: allowed for the wallet's own key, refused for the wallet contract: {:?}", contract.err());
                    } else if own_key.frozen {
                        assert!(
                            matches!(&contract, Err(ApiError::Refused { code, .. }) if *code == refusal::WALLET_FROZEN),
                            "{case}: frozen for the wallet's own key, the wallet contract: {:?}", contract.map(|r| r.request_hash)
                        );
                    } else {
                        match contract {
                            // the two are asked a moment apart: the hour a refusal names may have turned
                            Err(ApiError::Forbidden(why)) => {
                                assert_eq!(Some(table::timeless(why)), own_key.reason.map(table::timeless), "{case}")
                            }
                            other => panic!("{case}: refused for the wallet's own key ({:?}), the wallet contract: {:?}", own_key.reason, other.map(|r| r.request_hash)),
                        }
                    }
                    compared += 1;
                }
            }
        }
        compared
    }

    /// The policy is judged where the wallet's own key is judged: this file
    /// asks the engine nothing and reads no policy of its own.
    #[test]
    fn prepare_judges_through_the_one_judgement() {
        let src = include_str!("custody.rs");
        let code: String = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
        assert_eq!(code.matches("policy_verdict(").count(), 1, "prepare does not go through the one judgement once");
        for own in ["wallet_policy::evaluate(", "evaluate(", "load_wallet_policy"] {
            assert!(!code.contains(own), "custody.rs has `{own}` of its own");
        }
    }

    #[tokio::test]
    async fn only_an_admitted_wallet_contract_is_served() {
        let stand = stand().await;
        let honest = stand.chain.lock().unwrap().clone();
        let cases = [
            (Chain { code_hash: [0; 32], ..honest.clone() }, "approved build"),
            // the DAO took the build off its list, or never approved one
            (Chain { approved: Vec::new(), ..honest.clone() }, "approved build"),
            (Chain { approved: vec![bs58::encode([7u8; 32]).into_string()], ..honest.clone() }, "approved build"),
            (Chain { extensions: vec![OWNER.to_string()], ..honest.clone() }, "extension"),
            (Chain { signature_allowed: false, ..honest.clone() }, "does not accept signatures"),
            (Chain { public_key: "not a pair".to_string(), ..honest.clone() }, "not a pair of key hashes"),
            (
                Chain {
                    public_key: KeyHashPair {
                        agent: key_hash(&public_key(&stand.agent)),
                        tee: key_hash(&public_key(&key_of_seed(&[0xee; 32]))),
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
            vec![bs58::encode([7u8; 32]).into_string(), bs58::encode(code_hash()).into_string()];
        prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.expect("one of the approved builds");
    }

    #[tokio::test]
    async fn an_operation_a_wallet_contract_does_not_do_is_refused() {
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
                "agent_public_key": "",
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

    /// What is admitted is one state of the chain: the DAO's list of builds
    /// and the three views are asked at the block the account's code was read
    /// at.
    #[tokio::test]
    async fn the_wallet_contract_is_read_at_one_block() {
        let stand = stand().await;
        prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await.unwrap();

        let asked = stand.chain.lock().unwrap().views_asked.clone();
        let block = json!(bs58::encode(BLOCK).into_string());
        assert_eq!(stand.chain.lock().unwrap().builds_asked_at, [block.clone()]);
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

        // a build the DAO approved and this release has no standard for
        {
            let mut chain = stand.chain.lock().unwrap();
            chain.code_hash = [0xc0; 32];
            chain.approved = vec![bs58::encode([0xc0u8; 32]).into_string()];
        }
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await);
        assert!(reason.contains("knows no signing standard"), "{reason}");
        assert!(stand.chain.lock().unwrap().views_asked.is_empty());
    }

    /// `prepare` is one path in one order: with two things wrong, the earlier
    /// gate is the one that refuses. The wallet contract is admitted, then the
    /// request is shown to be the agent's, then the operation is turned into
    /// the request a wallet contract makes for it, and only then is the
    /// owner's policy read and judged: nobody is asked whether an operation
    /// may be done that a wallet contract does not do.
    #[tokio::test]
    async fn the_earlier_gate_refuses() {
        let stand = stand().await;
        let honest = stand.chain.lock().unwrap().clone();
        let other = key_of_seed(&[0xb2; 32]);
        let to_itself = r#"{"id":"x","op":{"kind":"transfer","to":"trader.alice.testnet","amount":"1"}}"#;

        // not admitted, and not the agent's
        *stand.chain.lock().unwrap() = Chain { extensions: vec![OWNER.to_string()], ..honest.clone() };
        let reason = refusal(prepare(&stand, prepare_request(&other, TRANSFER, now())).await);
        assert!(reason.contains("extension"), "{reason}");

        // not the agent's, and no policy
        *stand.chain.lock().unwrap() = Chain { policy: None, ..honest.clone() };
        let reason = refusal(prepare(&stand, prepare_request(&other, TRANSFER, now())).await);
        assert!(reason.contains("not the agent's key of this wallet contract"), "{reason}");

        // not the agent's, and a body that is no operation: nothing is read
        // from bytes the agent did not sign
        let reason = refusal(prepare(&stand, prepare_request(&other, r#"{"nonsense":1}"#, now())).await);
        assert!(reason.contains("not the agent's key of this wallet contract"), "{reason}");

        // no policy, and an operation a wallet contract does not do
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, to_itself, now())).await);
        assert!(reason.contains("does not send a request to itself"), "{reason}");

        // a frozen wallet, and an operation a wallet contract does not do
        *stand.chain.lock().unwrap() = Chain { policy: Some((OWNER.to_string(), true, json!({}))), ..honest.clone() };
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, to_itself, now())).await);
        assert!(reason.contains("does not send a request to itself"), "{reason}");

        // a frozen wallet, and an operation a wallet contract does: the freeze is what refuses
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await);
        assert!(reason.contains("frozen"), "{reason}");

        // a policy that asks for approvers, and an operation a wallet contract
        // does not do: refused for what it is, with no vote asked for
        let asks = json!({"approval": {"threshold": 1, "approvers": [
            {"id": "carol.testnet", "role": "signer", "pubkey": "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp"}]}});
        *stand.chain.lock().unwrap() = Chain { policy: Some((OWNER.to_string(), false, asks)), ..honest };
        let delete = r#"{"id":"x","op":{"kind":"delete","beneficiary":"bob.testnet"}}"#;
        let reason = refusal(prepare(&stand, prepare_request(&stand.agent, delete, now())).await);
        assert!(reason.contains("does not do `delete`"), "{reason}");
    }

    /// The handed-on request is read strictly: bytes in another spelling are
    /// refused as malformed before any signature is checked.
    #[tokio::test]
    async fn the_signed_request_has_one_spelling() {
        let stand = stand().await;
        let honest = prepare_request(&stand.agent, TRANSFER, now());
        for (nonce, signature) in [
            (honest.agent_request.nonce.replace('7', "A"), honest.agent_request.signature.clone()),
            (honest.agent_request.nonce.clone(), format!("{} ", honest.agent_request.signature)),
            (honest.agent_request.nonce.clone(), honest.agent_request.signature[4..].to_string()),
            (honest.agent_request.nonce.clone(), hex::encode([0u8; 64])),
        ] {
            let mut req = prepare_request(&stand.agent, TRANSFER, now());
            req.agent_request = SignedAgentRequest { nonce, signature, ..req.agent_request };
            let refused = prepare(&stand, req).await;
            assert!(
                matches!(&refused, Err(ApiError::BadRequest(reason)) if reason.contains("lowercase hex") || reason.contains("base64 with padding")),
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
        let proof = proof(
            &sign_agent_half(&stand.agent, &prepared.message, &DETERMINISTIC),
            &prepared.tee_half,
        );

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

        let other = key_of_seed(&[0xb2; 32]);
        assert_eq!(code(prepare(&stand, prepare_request(&other, TRANSFER, now())).await), Some(refusal::INVALID_SIGNATURE));

        *stand.chain.lock().unwrap() = Chain { policy: Some((OWNER.to_string(), true, json!({}))), ..honest.clone() };
        assert_eq!(code(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await), Some(refusal::WALLET_FROZEN));

        *stand.chain.lock().unwrap() = Chain { extensions: vec![OWNER.to_string()], ..honest.clone() };
        assert_eq!(
            code(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await),
            Some(refusal::WALLET_CONTRACT_REFUSED)
        );

        // a policy another account stored: the policy's kind of refusal, with no code of its own
        *stand.chain.lock().unwrap() =
            Chain { policy: Some(("stranger.testnet".to_string(), false, json!({}))), ..honest };
        assert_eq!(code(prepare(&stand, prepare_request(&stand.agent, TRANSFER, now())).await), None);
    }

    /// In an owner's scope a policy is the owner's to store. One that another
    /// account stored earlier stays that account's to change, and nobody
    /// else's: the contract takes a change from the account that stored it.
    /// Each of the wallet's two policies is held to its own entry.
    #[tokio::test]
    async fn a_policy_is_the_owners_to_store_and_its_first_authors_to_change() {
        let stand = stand().await;
        let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
        for of in [PolicyOf::Agent, PolicyOf::WalletContract] {
            let may = |caller: &'static str| {
                let state = stand.state.clone();
                let customer = customer.clone();
                async move { crate::api::policy_is_the_callers_to_store(&state, Some(&customer), of, WALLET, caller).await }
            };
            let other_of = match of {
                PolicyOf::Agent => PolicyOf::WalletContract,
                PolicyOf::WalletContract => PolicyOf::Agent,
            };
            let put = |which: PolicyOf, entry: Entry| *entry_of(&mut stand.chain.lock().unwrap(), which) = entry;
            let set = |entry: Entry| put(of, entry);
            let other = |entry: Entry| put(other_of, entry);
            set(Some((OWNER.to_string(), false, json!({}))));
            other(Some((OWNER.to_string(), false, json!({}))));

            // stored by the owner, or not stored yet: the owner alone
            assert!(may(OWNER).await.is_ok(), "{of:?}");
            assert!(matches!(may("mallory.testnet").await, Err(ApiError::Forbidden(reason)) if reason.contains(OWNER)), "{of:?}");
            set(None);
            assert!(may(OWNER).await.is_ok(), "{of:?}");
            assert!(matches!(may("mallory.testnet").await, Err(ApiError::Forbidden(_))), "{of:?}");

            // stored by another account earlier: that account still changes it, and no third one
            set(Some(("carol.testnet".to_string(), false, json!({}))));
            assert!(may("carol.testnet").await.is_ok(), "{of:?}");
            assert!(may(OWNER).await.is_ok(), "{of:?}");
            assert!(matches!(may("mallory.testnet").await, Err(ApiError::Forbidden(_))), "{of:?}");

            // the other policy's author is no author of this one
            set(Some((OWNER.to_string(), false, json!({}))));
            other(Some(("carol.testnet".to_string(), false, json!({}))));
            assert!(matches!(may("carol.testnet").await, Err(ApiError::Forbidden(_))), "{of:?}");
            other(Some((OWNER.to_string(), false, json!({}))));

            // a wallet outside an owner's scope: the rule is the contract's alone
            assert!(crate::api::policy_is_the_callers_to_store(&stand.state, None, of, WALLET, "anyone.testnet").await.is_ok());
        }
    }

    /// The statement `answer` carries verifies as the registration key's
    /// over `blob` and `plaintext`, for the key the policy `of` is filed
    /// under, with the vote `sign-policy` would build for that plaintext.
    fn assert_states(stand: &Stand, of: PolicyOf, answer: &PolicyStatement, blob: &[u8], plaintext: &[u8]) {
        let wallet = filed_under(&stand.state.keystore.try_read().unwrap(), of);
        let vote = shared_tee_helpers::wallet_policy::policy_canonical_hash_hex(&serde_json::from_slice(plaintext).unwrap());
        assert_eq!(answer.policy_hash, vote);
        let statement = policy_statement(
            "dao.test",
            &wallet,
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
        assert_states(&stand, PolicyOf::Agent, &encrypted.statement, &blob, policy_json.as_bytes());

        let Json(opened) = crate::api::wallet_open_policy_handler(
            State(stand.state.clone()),
            scope(Some(SCOPE)),
            Json(serde_json::from_value(json!({"wallet_id": WALLET, "encrypted_data": encrypted.encrypted_base64})).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(opened.policy_json, policy_json);
        assert_states(&stand, PolicyOf::Agent, &opened.statement, &blob, policy_json.as_bytes());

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

    /// Each of the wallet's policies is encrypted to its own key and stated
    /// for the key its entry is filed under: `encrypt-policy`, `open-policy`
    /// and `decrypt-policy` with `wallet_contract` use the contract policy's
    /// seeds, absent `policy_of` the agent's; and a ciphertext of one policy
    /// opens as neither the other's nor through the other's door.
    #[tokio::test]
    async fn each_policy_is_encrypted_opened_and_stated_under_its_own_keys() {
        let stand = stand().await;
        let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
        let policy_json = r#"{"rules": {"transaction_types": ["transfer"]}}"#;
        let with = |of: Option<&str>, mut body: serde_json::Value| {
            if let Some(of) = of {
                body["policy_of"] = json!(of);
            }
            body
        };
        let encrypt = |of: Option<&'static str>| {
            let state = stand.state.clone();
            let body = with(of, json!({"wallet_id": WALLET, "policy_json": policy_json}));
            async move {
                crate::api::wallet_encrypt_policy_handler(State(state), scope(Some(SCOPE)), Json(serde_json::from_value(body).unwrap()))
                    .await
                    .unwrap()
                    .0
            }
        };
        let open = |of: Option<&'static str>, encrypted_data: String| {
            let state = stand.state.clone();
            let body = with(of, json!({"wallet_id": WALLET, "encrypted_data": encrypted_data}));
            async move {
                crate::api::wallet_open_policy_handler(State(state), scope(Some(SCOPE)), Json(serde_json::from_value(body).unwrap()))
                    .await
                    .map(|Json(answer)| answer)
            }
        };
        let decrypt = |of: Option<&'static str>, encrypted_policy_data: String| {
            let state = stand.state.clone();
            let body = with(of, json!({"wallet_id": WALLET, "encrypted_policy_data": encrypted_policy_data}));
            async move {
                crate::api::wallet_decrypt_policy_handler(State(state), scope(Some(SCOPE)), Json(serde_json::from_value(body).unwrap()))
                    .await
                    .map(|Json(answer)| answer.policy)
            }
        };
        let opens_under = |seed: String, blob: &[u8]| {
            stand.state.keystore.try_read().unwrap().decrypt(Some(&customer), &seed, blob).is_ok()
        };

        let contract = encrypt(Some("wallet_contract")).await;
        let agent = encrypt(Some("agent")).await;
        let unnamed = encrypt(None).await;
        let (contract_blob, agent_blob) = (decoded(&contract.encrypted_base64), decoded(&agent.encrypted_base64));

        // to the contract policy's own encryption key, and to no other
        assert!(opens_under(format!("contract-policy-data:{WALLET}"), &contract_blob));
        assert!(!opens_under(format!("wallet-policy:{WALLET}"), &contract_blob));
        assert!(!opens_under(format!("contract-policy:{WALLET}"), &contract_blob));
        assert!(opens_under(format!("wallet-policy:{WALLET}"), &agent_blob));
        assert!(!opens_under(format!("contract-policy-data:{WALLET}"), &agent_blob));
        // stated for the key each entry is filed under
        assert_states(&stand, PolicyOf::WalletContract, &contract.statement, &contract_blob, policy_json.as_bytes());
        assert_states(&stand, PolicyOf::Agent, &agent.statement, &agent_blob, policy_json.as_bytes());
        assert_states(&stand, PolicyOf::Agent, &unnamed.statement, &decoded(&unnamed.encrypted_base64), policy_json.as_bytes());

        // each opens through its own door, stated for its own key
        let opened = open(Some("wallet_contract"), contract.encrypted_base64.clone()).await.unwrap();
        assert_eq!(opened.policy_json, policy_json);
        assert_states(&stand, PolicyOf::WalletContract, &opened.statement, &contract_blob, policy_json.as_bytes());
        let opened = open(None, agent.encrypted_base64.clone()).await.unwrap();
        assert_states(&stand, PolicyOf::Agent, &opened.statement, &agent_blob, policy_json.as_bytes());
        assert_eq!(decrypt(Some("wallet_contract"), contract.encrypted_base64.clone()).await.unwrap(), serde_json::from_str::<serde_json::Value>(policy_json).unwrap());
        assert!(decrypt(None, agent.encrypted_base64.clone()).await.is_ok());

        // and through neither of the other's
        assert!(matches!(open(Some("wallet_contract"), agent.encrypted_base64.clone()).await, Err(ApiError::BadRequest(_))));
        assert!(matches!(open(None, contract.encrypted_base64.clone()).await, Err(ApiError::BadRequest(_))));
        assert!(decrypt(Some("wallet_contract"), agent.encrypted_base64.clone()).await.is_err());
        assert!(decrypt(Some("agent"), contract.encrypted_base64.clone()).await.is_err());

        // a word that names no policy is no request
        for body in [
            json!({"wallet_id": WALLET, "policy_json": "{}", "policy_of": "contract"}),
            json!({"wallet_id": WALLET, "policy_json": "{}", "policy_of": "WalletContract"}),
        ] {
            assert!(serde_json::from_value::<crate::api::WalletEncryptPolicyRequest>(body.clone()).is_err(), "{body}");
        }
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
        let paid = json!({"hourly": {"native": "5"}, "daily": {"native": "5"}, "monthly": {"native": "5"}, "hourly_tx_count": 1});
        for field in ["hourly", "daily", "monthly", "hourly_tx_count"] {
            let mut partial = whole.clone();
            let mut entry = paid.clone();
            entry.as_object_mut().unwrap().remove(field);
            partial["by_recipient"] = json!({"0scold": entry});
            partials.push((format!("a recipient with no `{field}`"), partial));
        }
        let mut not_map = whole.clone();
        not_map["by_recipient"] = json!([]);
        partials.push(("a breakdown that is not a map".to_string(), not_map));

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
        // the whole document is taken, with its breakdown by recipient or without one
        let mut with_breakdown = whole.clone();
        with_breakdown["by_recipient"] = json!({"0scold": paid});
        for usage in [whole, with_breakdown] {
            let mut wire = wire_request(&stand.agent, TRANSFER, now());
            wire["usage"] = usage;
            assert!(prepare(&stand, serde_json::from_value(wire).unwrap()).await.is_ok());
        }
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
        assert_eq!(answer.tee_key_hash, hex::encode(stand.tee));
        assert_eq!((answer.standard, answer.root), ("wallet-two-key-ml-dsa-65", "ckd-bls12-381:0"));
        assert_eq!(answer.scope, SCOPE);
        let registered = &stand.state.mpc_context.get().unwrap().keystore_dao_signer.public_key;
        assert_eq!(answer.keystore_public_key, registered.to_string());
        assert!(answer.keystore_public_key.starts_with("ed25519:"));
        assert_eq!(answer.tee_key_signature.len(), 128);
        assert_eq!(answer.tee_key_signature, answer.tee_key_signature.to_lowercase());

        let statement = Statement {
            dao: "dao.test",
            scope: SCOPE,
            wallet_id: WALLET,
            standard: WalletStandard::TwoKeyMlDsa65,
            root: KeyRoot::CkdBls12381Epoch0,
            tee_hash: stand.tee,
        };
        let near_crypto::PublicKey::ED25519(registration) = registered else {
            panic!("the stand's registration key is Ed25519");
        };
        let signature: [u8; 64] = hex::decode(&answer.tee_key_signature).unwrap().try_into().unwrap();
        assert!(statement.verify(&registration.0, &signature));
        // a statement of another hash, standard's wallet or scope is not what was signed
        assert!(!Statement { tee_hash: [0; 32], ..statement.clone() }.verify(&registration.0, &signature));
        assert!(!Statement { scope: "owner:alice.testnet:2", ..statement }.verify(&registration.0, &signature));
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
        let whole = proof(
            &sign_agent_half(&stand.agent, &prepared.message, &DETERMINISTIC),
            &prepared.tee_half,
        );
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
        let tee_half = prepared.tee_half;
        let agent_half = sign_agent_half(&stand.agent, &msg, &DETERMINISTIC);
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

        // a stranger's valid half in the TEE's place, and in the agent's: each
        // verifies under the key it carries
        let strangers_tee = sign_tee_half(&key_of_seed(&[0xb2; 32]), &rebuilt(&msg), &DETERMINISTIC);
        let strangers = sign_agent_half(&key_of_seed(&[0xb2; 32]), &msg, &DETERMINISTIC);
        for unproven in [
            tee_half.to_json(),
            agent_half.to_json(),
            proof(&tee_half, &agent_half),
            proof(&tee_half, &tee_half),
            proof(&strangers, &tee_half),
            proof(&agent_half, &strangers_tee),
            format!("{} ", proof(&agent_half, &tee_half)),
        ] {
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
        let old_proof = proof(&sign_agent_half(&stand.agent, &old, &DETERMINISTIC), &{
            let customer = Customer::Owner { account: OWNER.parse().unwrap(), generation: 1 };
            let tee = key_of_seed(
                &stand.state.keystore.read().await.derive_seed(Some(&customer), &tee_key_seed(WALLET)).unwrap(),
            );
            sign_tee_half(&tee, &rebuilt(&old), &DETERMINISTIC)
        });
        assert!(matches!(relay(old, old_proof).await, Err(ApiError::BadRequest(reason)) if reason.contains("past the time")));

        let mut elsewhere = msg.clone();
        elsewhere.signer_id = "other.alice.testnet".to_string();
        assert!(matches!(relay(elsewhere, proof(&agent_half, &tee_half)).await, Err(ApiError::BadRequest(_))));
    }
}
