//! Agent On-chain custody: the TEE's side of a wallet contract.
//!
//! A wallet with an owner may have a wallet contract: an account that runs
//! the two-key ML-DSA-65 standard, whose state holds the hashes of two keys,
//! the agent's and this wallet's TEE key. Nothing moves out of it without a
//! signature of each. This file is
//! the four things the keystore does for it:
//!
//! * `key`: says what the hash of the TEE's key of a wallet is, for the
//!   setup, in a statement the keystore's registration key signs;
//! * `prepare`: judges an operation the agent asked for by the wallet
//!   contract's own policy (`PolicyOf::WalletContract`, an entry of its own
//!   beside the agent's, under its own key), builds the wallet contract's
//!   request for it and signs the TEE's half;
//! * `relay`: signs, with the wallet's own NEAR key, the transaction that
//!   carries a request with both halves to the wallet contract;
//! * `identity`: tells a worker whether a caller's wallet is the one an
//!   account is the wallet contract of, before a program runs as that account.
//!
//! The byte formats and the pure rules are `custody_core`'s; which move an
//! operation is, `shared_tee_helpers::custody_op`'s. The TEE's key is derived
//! in [`tee_key`]: every route derives it for its hash, and it signs in
//! `prepare` alone, over a message built there.

use axum::{extract::State, http::HeaderMap, routing::post, Json, Router};
use near_primitives::types::AccountId;
use serde::{Deserialize, Serialize};
use shared_tee_helpers::{
    custody_core::{
        admit::{admit, Admitted, Fault, Observed},
        agent_request::{NotSigned, SignedAgentRequest, OPERATION_METHOD, OPERATION_PATH},
        halves::{sign_tee_half, Half},
        keys::{key_hash, public_key, tee_key_seed, Key, PUBLIC_KEY_LEN},
        refusal,
        standard::{KeyRoot, WalletStandard},
        statement::Statement,
        message::RequestMessage,
        moves::{build, Chain, Context, Move},
        TIMEOUT_SECS,
    },
    custody_op::move_for,
    wallet_policy::{self, Decision, Op, PolicyOf},
};

use crate::{
    api::{
        extract_customer_from_header, policy_pubkey, policy_to_judge_by, policy_verdict, sign_near_transaction, validate_wallet_id,
        verify_approvals, wallet_seed, ApiError, AppState, ApprovalInfo, PolicyVerdict, WalletSignResponse,
    },
    crypto::Customer,
};

/// The Intents contract a move inside NEAR Intents is sent to. NEAR Intents
/// is on mainnet only.
const INTENTS_CONTRACT: &str = "intents.near";

/// The gas of the relaying transaction: all a transaction can carry. The
/// request names the exact gas of its own call; the rest is the wallet
/// contract's execution, and what is unused returns to the relaying account.
const RELAY_GAS: u64 = 300_000_000_000_000;

/// How far before the keystore's clock a request is dated, in nanoseconds:
/// the contract refuses a request from its future, and a block's time lags.
const CREATED_AT_LAG_NS: u64 = 60_000_000_000;

/// The route a worker asks, merged into the worker-token group.
pub fn custody_worker_routes() -> Router<AppState> {
    Router::new().route("/wallet/contract/identity", post(identity_handler))
}

/// The routes the coordinator asks, merged into the coordinator-token group.
pub fn custody_routes() -> Router<AppState> {
    Router::new()
        .route("/wallet/contract/key", post(key_handler))
        .route("/wallet/contract/prepare", post(prepare_handler))
        .route("/wallet/contract/relay", post(relay_handler))
}

/// The owner scope a wallet contract's wallet is in, loaded: the scope, and
/// the owner's account.
///
/// A wallet contract is for a wallet with an owner. The owner's master is the
/// one the owner can leave with, and the TEE's key under it is the key the
/// owner then holds.
async fn owner_scope(
    state: &AppState,
    headers: &HeaderMap,
    wallet_id: &str,
) -> Result<(Customer, AccountId), ApiError> {
    if !state.is_ready() {
        return Err(ApiError::Unauthorized("Keystore not ready.".to_string()));
    }
    validate_wallet_id(wallet_id)?;
    let Some(customer @ Customer::Owner { .. }) = extract_customer_from_header(headers)? else {
        return Err(ApiError::BadRequest(
            "On-chain custody is for a wallet with an owner: register the owner's exit first"
                .to_string(),
        ));
    };
    let owner = state
        .ensure_customer_loaded(Some(&customer))
        .await
        .map_err(ApiError::from_customer_load)?
        .ok_or_else(|| ApiError::InternalError("an owner scope has no owner".to_string()))?;
    Ok((customer, owner))
}

/// The TEE's key of the wallet contract of `wallet_id`, in the owner scope
/// `customer` that [`owner_scope`] loaded.
///
/// This key signs one thing: the TEE's half in `prepare_handler`, over a
/// request built there from the operation the agent signed. No other route
/// derives it, and nothing a caller sends is signed with it as it came
/// (`custody_tests::the_tee_key_signs_in_prepare_only`). A second use of it, a
/// message to sign passed in, or a request of another shape is what would let
/// someone add an extension to the wallet contract and move its funds past
/// both signatures.
///
/// What it returns is a full ML-DSA key, which can sign any bytes with its
/// own methods. The library's `sign_tee_half` takes a `Built`, which `build`
/// holds to one promise to another account, never the wallet contract
/// itself, with account ids, method and gas within their rules and a
/// transfer of an amount that is not zero. No type holds the `Built` to the
/// operation the policy judged, or the key to `sign_tee_half`: both are what
/// this file's code does, in `prepare_handler`. The test named above matches
/// names in the source and catches an accidental second use of the key; an
/// edit made to get past it is not stopped by it.
async fn tee_key(state: &AppState, customer: &Customer, wallet_id: &str) -> Result<Key, ApiError> {
    let seed = state
        .keystore
        .read()
        .await
        .derive_seed(Some(customer), &tee_key_seed(wallet_id))
        .map_err(|e| ApiError::InternalError(format!("Failed to derive the TEE key: {e}")))?;
    Ok(shared_tee_helpers::custody_core::keys::key(&seed))
}

/// The hash of the public half of [`tee_key`]: the second half of the pair
/// in the wallet contract's state.
async fn tee_key_hash(state: &AppState, customer: &Customer, wallet_id: &str) -> Result<[u8; 32], ApiError> {
    Ok(key_hash(&public_key(&tee_key(state, customer, wallet_id).await?)))
}

/// The chain, by the contract this keystore serves.
fn chain(state: &AppState) -> Result<Chain, ApiError> {
    let contract = near_client(state)?.contract_id().as_str();
    if contract.ends_with(".near") {
        Ok(Chain::Mainnet)
    } else if contract.ends_with(".testnet") {
        Ok(Chain::Testnet)
    } else {
        Err(ApiError::InternalError(format!(
            "the chain of `{contract}` is not known, so no request can be built for it"
        )))
    }
}

fn near_client(state: &AppState) -> Result<&crate::near::NearClient, ApiError> {
    state
        .near_client
        .as_deref()
        .ok_or_else(|| ApiError::InternalError("NEAR client not configured".to_string()))
}

/// Read `account` from the chain and admit it as the wallet contract whose
/// TEE key hashes to `tee`. Every request about a wallet contract passes here first.
///
/// The account's code and the three views of it are read at one final
/// block, so what is admitted is one state of the account: the pair, the
/// extensions and the signature switch are answers of the code whose hash
/// was checked.
async fn load_admitted(
    state: &AppState,
    account: &str,
    tee: &[u8; 32],
) -> Result<(AccountId, Admitted), ApiError> {
    use near_primitives::types::{BlockId, BlockReference};

    let account: AccountId = account
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("`{account}` is not a NEAR account id")))?;
    let near = near_client(state)?;
    let unread =
        |e: anyhow::Error| ApiError::InternalError(format!("Failed to read the wallet contract: {e:#}"));

    let (code_hash, block) = near.view_account_code_hash_at_final(&account).await.map_err(unread)?;
    let code_hash = code_hash
        .and_then(|b58| shared_tee_helpers::code_hash::parse_code_hash_base58(&b58))
        .ok_or_else(|| not_admitted(format!("`{account}` runs no contract, so it is not a wallet contract")))?;
    let at = BlockReference::BlockId(BlockId::Hash(block));
    // An account that runs anything but an approved build is refused before
    // any of its methods is called.
    let approved = approved_builds(state, near, at.clone()).await?;
    if !approved.contains(&code_hash) {
        return Err(not_admitted(format!("`{account}`: {}", Fault::CodeHash)));
    }
    // A build the DAO approved and this release has no standard for: its
    // methods are not called either, since what they answer has no meaning
    // here yet.
    if WalletStandard::of_build(&code_hash).is_none() {
        return Err(not_admitted(format!(
            "`{account}` runs a build the keystore DAO approved, and this keystore release knows no signing \
             standard for it"
        )));
    }

    let view = |method: &'static str| near.view_call_json_at(&account, method, serde_json::json!({}), at.clone());
    fn shaped<T: serde::de::DeserializeOwned>(method: &str, answer: crate::near::ViewAt) -> Result<T, ApiError> {
        serde_json::from_value(answer.value).map_err(|_| {
            ApiError::InternalError(format!("the wallet contract's `{method}` answered in another shape"))
        })
    }
    let observed = Observed {
        code_hash,
        public_key: shaped("w_public_key", view("w_public_key").await.map_err(unread)?)?,
        extensions: shaped("w_extensions", view("w_extensions").await.map_err(unread)?)?,
        signature_allowed: shaped(
            "w_is_signature_allowed",
            view("w_is_signature_allowed").await.map_err(unread)?,
        )?,
    };

    let admitted = admit(&approved, tee, &observed)
        .map_err(|fault| not_admitted(format!("`{account}`: {fault}")))?;
    Ok((account, admitted))
}

/// The keystore DAO this keystore is registered with.
fn keystore_dao(state: &AppState) -> Result<AccountId, ApiError> {
    Ok(state
        .mpc_context
        .get()
        .ok_or_else(|| ApiError::InternalError("MPC CKD context not configured".to_string()))?
        .mpc_ckd_config
        .keystore_dao_id
        .clone())
}

/// The account is not served as this wallet's wallet contract.
fn not_admitted(message: String) -> ApiError {
    ApiError::Refused { code: refusal::WALLET_CONTRACT_REFUSED, message }
}

/// The builds this keystore signs for: the keystore DAO's list, read on
/// every request at the block the account was read at, so a build the DAO
/// took off it is refused from the first request that reads a final block
/// with the removal.
async fn approved_builds(
    state: &AppState,
    near: &crate::near::NearClient,
    at: near_primitives::types::BlockReference,
) -> Result<Vec<[u8; 32]>, ApiError> {
    let dao = &keystore_dao(state)?;
    let listed: Vec<String> = serde_json::from_value(
        near.view_call_json_at(dao, "get_approved_wallet_contracts", serde_json::json!({}), at)
            .await
            .map_err(|e| {
                ApiError::Unavailable(format!("the approved wallet contracts could not be read from {dao}: {e:#}"))
            })?
            .value,
    )
    .map_err(|_| {
        ApiError::InternalError(format!("`get_approved_wallet_contracts` on {dao} answered in another shape"))
    })?;
    Ok(listed.iter().filter_map(|b58| shared_tee_helpers::code_hash::parse_code_hash_base58(b58)).collect())
}

// ---------------------------------------------------------------------------
// key
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRequest {
    wallet_id: String,
}

#[derive(Debug, Serialize)]
struct KeyResponse {
    /// The hash of the TEE's public key of this wallet's wallet contract, in
    /// hex: the second half of the pair the contract is created with.
    tee_key_hash: String,
    /// The standard of the wallet contract the key is for.
    standard: &'static str,
    /// The root the key comes from.
    root: &'static str,
    /// The owner scope the key is in, `owner:<account>:<generation>`.
    scope: String,
    /// The keystore's registration key, `ed25519:<base58>`: the key the
    /// keystore DAO approved, which `is_keystore_approved` takes.
    keystore_public_key: String,
    /// The registration key's Ed25519 signature over the statement of this
    /// answer (`custody_core::statement`), in hex.
    tee_key_signature: String,
}

/// The standard and the root of a wallet contract this keystore gives a TEE
/// key for: the one of each that a new wallet contract is created with.
///
/// The coordinator carries the hash of the TEE's key from here to the
/// owner's page and to the agent, and a coordinator that put its own there
/// would hold the enclave's half of every wallet contract set up meanwhile.
/// So the hash comes with the statement, signed by the keystore's
/// registration key. The TEE key itself signs nothing here: it signs in
/// `prepare` alone.
const STANDARD: WalletStandard = WalletStandard::TwoKeyMlDsa65;
const ROOT: KeyRoot = KeyRoot::CkdBls12381Epoch0;

/// The keystore DAO and the Ed25519 half of the keystore's registration key:
/// what signs a statement of `what` (`custody_core::statement`,
/// [`policy_statement`], `payment_key::statement`). A keystore registered with another scheme, or not
/// registered, states nothing.
pub(crate) fn statement_signer(state: &AppState, what: &str) -> Result<(String, ed25519_dalek::SigningKey), ApiError> {
    let context = state.mpc_context.get().ok_or_else(|| {
        ApiError::InternalError(format!(
            "This keystore cannot state {what}: it has no registration key in the keystore DAO"
        ))
    })?;
    let near_crypto::SecretKey::ED25519(secret) = &context.keystore_dao_signer.secret_key else {
        return Err(ApiError::InternalError(format!(
            "This keystore cannot state {what}: its registration key is {}, and the statement is signed with ed25519 only",
            context.keystore_dao_signer.secret_key.key_type()
        )));
    };
    let key = ed25519_dalek::SigningKey::from_keypair_bytes(&secret.0).map_err(|_| {
        ApiError::InternalError(format!("This keystore cannot state {what}: its registration key is malformed"))
    })?;
    Ok((context.mpc_ckd_config.keystore_dao_id.to_string(), key))
}

/// The registration key, `ed25519:<base58>`, as `is_keystore_approved` takes it.
pub(crate) fn registration_public_key(registration: &ed25519_dalek::SigningKey) -> String {
    near_crypto::PublicKey::ED25519(near_crypto::ED25519PublicKey(registration.verifying_key().to_bytes())).to_string()
}

// ---------------------------------------------------------------------------
// the statement over a wallet's policy
// ---------------------------------------------------------------------------

/// The first line of [`policy_statement`].
pub const POLICY_STATEMENT_TAG: &str = "OUTLAYER_WALLET_POLICY/V1";

/// What the keystore states about a wallet's policy: that the ciphertext
/// `blob` is the encryption of exactly the bytes `plaintext`, as the policy of
/// the wallet whose key the contract stores as `wallet_pubkey`
/// (`ed25519:<hex>`), said by a keystore of the DAO `dao`; and that
/// `policy_hash` is the hash the approvers of a locked policy vote on for that
/// plaintext ([`policy_vote_hash`]). The ciphertext and the plaintext are each
/// named by their SHA-256 in hex. One field per line, joined by `\n`, with no
/// newline at the end.
///
/// The owner signs a policy's ciphertext into `store_wallet_policy` and reads
/// a stored policy back, both through the coordinator, and can decrypt
/// neither. A coordinator that swapped the ciphertext, or showed another
/// plaintext for it, would have the owner store or trust a policy they never
/// saw. So every ciphertext the owner is given comes with this statement,
/// signed by the keystore's registration key; the owner's page hashes the
/// bytes it holds, checks the signature and asks the DAO
/// (`is_keystore_approved`) whether that key is a keystore's.
///
/// The `vote` line is what an approver of a locked policy holds the text to:
/// a vote signs `Op::PolicyUpdate`, which names the new policy by that hash
/// alone, and the approver's page shows the new policy's text only when this
/// statement ties that text to the hash in the vote.
///
/// The plaintext is hashed as bytes, never as parsed JSON: what the page
/// hashes is the text it was given, and it reads the policy from that text.
///
/// The registration key signs NEAR transactions too. The statement is text
/// far longer than 32 bytes, so it is never a transaction hash or a NEP-413
/// hash that key could be asked to sign elsewhere.
pub fn policy_statement(dao: &str, wallet_pubkey: &str, blob: &[u8], plaintext: &[u8], policy_hash: &str) -> String {
    use sha2::{Digest, Sha256};
    [
        POLICY_STATEMENT_TAG.to_string(),
        format!("dao:{dao}"),
        format!("wallet:{wallet_pubkey}"),
        format!("blob:{}", hex::encode(Sha256::digest(blob))),
        format!("policy:{}", hex::encode(Sha256::digest(plaintext))),
        format!("vote:{policy_hash}"),
    ]
    .join("\n")
}

/// The hash the approvers of a locked policy vote on for the policy
/// `plaintext` (`Op::PolicyUpdate.policy_hash`): the plaintext parsed as JSON,
/// as `sign-policy` parses the plaintext it decrypts, and hashed in its
/// canonical form (`policy_canonical_hash_hex`). A plaintext that is not JSON
/// has no such hash, and no statement is made for it.
pub fn policy_vote_hash(plaintext: &[u8]) -> Result<String, ApiError> {
    let policy: serde_json::Value = serde_json::from_slice(plaintext).map_err(|e| {
        ApiError::BadRequest(format!("the policy is not JSON, so it has no hash its approvers could vote on: {e}"))
    })?;
    Ok(shared_tee_helpers::wallet_policy::policy_canonical_hash_hex(&policy))
}

/// [`policy_statement`], signed: what an answer that carries a policy's
/// ciphertext carries with it.
#[derive(Debug, Serialize)]
pub struct PolicyStatement {
    /// The keystore's registration key, `ed25519:<base58>`: the key the
    /// keystore DAO approved, which `is_keystore_approved` takes.
    pub keystore_public_key: String,
    /// The registration key's Ed25519 signature over [`policy_statement`], in hex.
    pub policy_statement_signature: String,
    /// The statement's `vote` line: [`policy_vote_hash`] of the plaintext.
    pub policy_hash: String,
}

/// What signs [`policy_statement`]: taken before a policy is encrypted or
/// opened, so a keystore that cannot state it does neither.
pub(crate) struct PolicyStatementSigner {
    dao: String,
    registration: ed25519_dalek::SigningKey,
}

pub(crate) fn policy_statement_signer(state: &AppState) -> Result<PolicyStatementSigner, ApiError> {
    let (dao, registration) = statement_signer(state, "a wallet's policy")?;
    Ok(PolicyStatementSigner { dao, registration })
}

impl PolicyStatementSigner {
    /// The statement over `blob` and `plaintext`, its `vote` line computed
    /// here from `plaintext`; refused for a plaintext that is not JSON.
    pub(crate) fn state(&self, wallet_pubkey: &str, blob: &[u8], plaintext: &[u8]) -> Result<PolicyStatement, ApiError> {
        let policy_hash = policy_vote_hash(plaintext)?;
        let statement = policy_statement(&self.dao, wallet_pubkey, blob, plaintext, &policy_hash);
        let signature = ed25519_dalek::Signer::sign(&self.registration, statement.as_bytes());
        Ok(PolicyStatement {
            keystore_public_key: registration_public_key(&self.registration),
            policy_statement_signature: hex::encode(signature.to_bytes()),
            policy_hash,
        })
    }
}

/// Whether `wallet_id` may stand in the statement of a TEE key: 1 to 64 of
/// `[A-Za-z0-9_-]`. The statement is lines of text, so a wallet id with a
/// newline, a colon or anything else outside that set could make the text say
/// another wallet, scope or key than the fields it was built from; such an id
/// gets no statement. Other routes keep their own rule (`validate_wallet_id`).
fn is_statement_wallet_id(wallet_id: &str) -> bool {
    (1..=64).contains(&wallet_id.len())
        && wallet_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

async fn key_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<KeyRequest>,
) -> Result<Json<KeyResponse>, ApiError> {
    if !is_statement_wallet_id(&req.wallet_id) {
        return Err(ApiError::BadRequest(
            "wallet_id is 1 to 64 characters of A-Z, a-z, 0-9, '_' and '-': the TEE key is stated for no other".to_string(),
        ));
    }
    let (customer, _) = owner_scope(&state, &headers, &req.wallet_id).await?;
    let (dao, registration) = statement_signer(&state, "its TEE key")?;
    let tee_hash = tee_key_hash(&state, &customer, &req.wallet_id).await?;
    let scope = customer.to_string();
    let statement = Statement {
        dao: &dao,
        scope: &scope,
        wallet_id: &req.wallet_id,
        standard: STANDARD,
        root: ROOT,
        tee_hash,
    }
    .text()
    .ok_or_else(|| ApiError::InternalError("the TEE key's statement holds a line break".to_string()))?;
    let signature = ed25519_dalek::Signer::sign(&registration, statement.as_bytes());
    let keystore_public_key = registration_public_key(&registration);
    Ok(Json(KeyResponse {
        tee_key_hash: hex::encode(tee_hash),
        standard: STANDARD.name(),
        root: ROOT.name(),
        scope,
        keystore_public_key,
        tee_key_signature: hex::encode(signature.to_bytes()),
    }))
}

// ---------------------------------------------------------------------------
// prepare
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrepareRequest {
    wallet_id: String,
    /// The account of the wallet contract.
    wallet_contract: String,
    /// The agent's public key, 1952 bytes in base64 with padding: the
    /// coordinator's copy of it. It is held to the hash in the wallet
    /// contract's state before anything is checked under it.
    agent_public_key: String,
    /// The agent's request, as it arrived.
    agent_request: SignedAgentRequest,
    /// The nonce of the wallet contract's request: the coordinator's counter
    /// for this wallet contract.
    nonce: u32,
    /// The 1Click deposit address of the quote made for a swap or a
    /// cross-chain withdrawal.
    #[serde(default)]
    deposit_address: Option<String>,
    /// What the wallet has spent, in the coordinator's `current_usage` shape.
    /// Required: a request that names no usage would be judged as if the
    /// wallet had spent nothing, and every limit over a window would pass.
    usage: serde_json::Value,
    #[serde(default)]
    approval_info: Option<ApprovalInfo>,
}

/// The coordinator's `current_usage` document, held to the one shape it
/// sends: every window, each a map of token to amount text, and the hour's
/// transaction count as a whole number. Read only to refuse any other shape:
/// [`wallet_policy::Usage::from_current_usage`] reads a missing window as
/// nothing spent and a missing or fractional count as 0, so a partial
/// document would pass every limit over what it leaves out.
///
/// `by_recipient` is the same shape per recipient: the payments on NEAR to it,
/// which the engine takes off the totals when the recipient is exempt. Absent,
/// nothing is taken off (stricter).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct CurrentUsage {
    daily: std::collections::BTreeMap<String, String>,
    hourly: std::collections::BTreeMap<String, String>,
    monthly: std::collections::BTreeMap<String, String>,
    hourly_tx_count: u32,
    by_recipient: Option<std::collections::BTreeMap<String, PaidTo>>,
}

/// One recipient's part of [`CurrentUsage`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct PaidTo {
    daily: std::collections::BTreeMap<String, String>,
    hourly: std::collections::BTreeMap<String, String>,
    monthly: std::collections::BTreeMap<String, String>,
    hourly_tx_count: u32,
}

/// Refuses a usage document that is not the coordinator's whole shape, before
/// the policy is judged against it.
fn whole_usage(document: &serde_json::Value) -> Result<(), ApiError> {
    CurrentUsage::deserialize(document).map(|_| ()).map_err(|e| {
        ApiError::BadRequest(format!(
            "the usage is not a whole current_usage document (`daily`, `hourly` and `monthly` maps of amount text, \
             and a whole `hourly_tx_count`): {e}"
        ))
    })
}

/// The body of the agent's request for an operation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationBody {
    /// The agent's own id of the operation; the coordinator's to use.
    #[allow(dead_code)]
    id: String,
    op: Op,
}

#[derive(Debug, Serialize)]
struct PrepareResponse {
    /// The hash of the operation that was judged.
    request_hash: String,
    /// The wallet contract's request for it.
    message: RequestMessage,
    /// The TEE's half: its public key and its signature.
    tee_half: Half,
}

/// One linear path: the wallet contract is admitted, the request is the
/// agent's, the operation is read from the signed bytes, the request a wallet
/// contract makes for it is built, the wallet contract's policy allows it, and
/// only then the TEE's half is made.
async fn prepare_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PrepareRequest>,
) -> Result<Json<PrepareResponse>, ApiError> {
    whole_usage(&req.usage)?;
    let (customer, owner) = owner_scope(&state, &headers, &req.wallet_id).await?;
    let tee_hash = tee_key_hash(&state, &customer, &req.wallet_id).await?;
    let (wallet_contract, admitted) = load_admitted(&state, &req.wallet_contract, &tee_hash).await?;
    let agent = agent_key_on_chain(&req.agent_public_key, &admitted)?;
    let now_ns = crate::types::now_ns()
        .map_err(|e| ApiError::InternalError(format!("the clock cannot be read: {e}")))?;

    // The request is the agent's: signed by the key whose hash is in the
    // contract's pair, for this wallet contract, to the operation route, now.
    let signed = &req.agent_request;
    if signed.method != OPERATION_METHOD || signed.path != OPERATION_PATH {
        return Err(ApiError::BadRequest(format!(
            "an operation is asked for by {OPERATION_METHOD} {OPERATION_PATH}"
        )));
    }
    let agent_request = signed
        .verified(wallet_contract.as_str(), &admitted.pair.agent, &agent, now_ns / 1_000_000_000)
        .map_err(|why| match why {
            NotSigned::Field(_) => ApiError::BadRequest(why.to_string()),
            NotSigned::Signature => ApiError::Refused { code: refusal::INVALID_SIGNATURE, message: why.to_string() },
        })?;

    // The operation judged is the one in the bytes the agent signed.
    let OperationBody { op, .. } = serde_json::from_slice(agent_request.body)
        .map_err(|e| ApiError::BadRequest(format!("the request's body is not an operation: {e}")))?;
    let request_hash = wallet_policy::request_hash(&op);

    // What the wallet contract would do for it, before anyone is asked whether
    // it may: the move and the request for it. An operation a wallet contract
    // does not do, or a field it does not take, is refused here, so the
    // approvers are never asked about one, and nothing below reads a vote for it.
    let mv = move_for(&op, req.deposit_address.as_deref())
        .map_err(|refusal| ApiError::BadRequest(refusal.to_string()))?;
    // The contract that holds the policies takes its caller for the account
    // that acts: a wallet contract installed on the owner's own account would
    // store, replace or delete a policy as the owner.
    if matches!(&mv, Move::Call { to, .. } if to == near_client(&state)?.contract_id().as_str()) {
        return Err(ApiError::BadRequest(
            "A wallet contract does not make this call: it is to the OutLayer contract, which takes \
             its caller for the owner"
                .to_string(),
        ));
    }
    // The keystore DAO this keystore answers to, by its configured account:
    // where an owner leaves with their wallets. The move's own rule names the
    // DAO's two known accounts; this holds for a DAO under any other.
    if matches!(&mv, Move::Call { to, .. } if to == keystore_dao(&state)?.as_str()) {
        return Err(ApiError::BadRequest(
            "A wallet contract does not make this call: it is to the keystore DAO contract".to_string(),
        ));
    }
    let chain = chain(&state)?;
    if chain != Chain::Mainnet && matches!(mv, Move::IntentsTransfer { .. } | Move::IntentsWithdraw { .. }) {
        return Err(ApiError::BadRequest("NEAR Intents is on mainnet only".to_string()));
    }
    let built = build(
        &mv,
        &Context {
            chain,
            wallet_contract: wallet_contract.to_string(),
            intents_contract: INTENTS_CONTRACT.to_string(),
            nonce: req.nonce,
            created_at_ns: now_ns.saturating_sub(CREATED_AT_LAG_NS),
        },
    )
    .map_err(|refusal| ApiError::BadRequest(refusal.to_string()))?;

    // What the wallet contract's policy says of it: the one judgement
    // (`policy_verdict`) under `wallet_contract`, the entry the owner stores
    // for the contract beside the agent's own. The agent's policy governs
    // the working account and is not read here. A contract with no policy is
    // judged by the stand-in for a wallet with none.
    match policy_verdict(
        &state,
        Some(&customer),
        Some(&owner),
        PolicyOf::WalletContract,
        &req.wallet_id,
        &op,
        Some(&req.usage),
        None,
        None,
    )
    .await?
    {
        PolicyVerdict::Refused(reason) => return Err(ApiError::Forbidden(reason)),
        PolicyVerdict::Judged { stated, stored_by, decision } => {
            // A wallet contract is served under a policy its owner stored. A
            // policy another account stored is that account's to change or
            // to remove, and the owner cannot take it back.
            if stated.is_some() && stored_by.as_deref() != Some(owner.as_str()) {
                return Err(ApiError::Forbidden(format!(
                    "This wallet contract's policy was not stored by its owner `{owner}`, so nothing is signed under it"
                )));
            }
            match decision {
                Decision::Frozen => {
                    return Err(ApiError::Refused {
                        code: refusal::WALLET_FROZEN,
                        message: "Wallet is frozen".to_string(),
                    })
                }
                Decision::Deny { reason } => return Err(ApiError::Forbidden(reason)),
                Decision::RequiresApproval { threshold } => {
                    // The votes are bound to the key the contract policy is
                    // filed under: a vote over an operation of the agent's
                    // own policy releases nothing here.
                    let wallet_pubkey =
                        policy_pubkey(&state, Some(&customer), PolicyOf::WalletContract, &req.wallet_id).await?;
                    verify_approvals(
                        &state,
                        policy_to_judge_by(stated.as_ref()).as_ref(),
                        &wallet_pubkey,
                        &request_hash,
                        req.approval_info.as_ref(),
                        threshold.max(1) as usize,
                    )
                    .await?;
                }
                Decision::Allow => {}
            }
        }
    }

    // The policy passed. The one signature of the TEE's key: over `built`.
    // The library signs the TEE's half over a `Built` only, and only `build`
    // makes one (custody-core `moves::build`), which guarantees this much:
    // one promise to another account, never to the wallet contract itself;
    // account ids, and a call's method and gas, within their rules; a
    // transfer of an amount that is not zero. It does not check a call's
    // deposit, the chain, the nonce or the time.
    // That `built` is the operation the policy judged is this function's
    // code, not the type: `mv` is `move_for` of the operation the agent
    // signed and of `req.deposit_address`, `built` is `build` of `mv`, and
    // the policy above was asked about that operation. For a transfer, a
    // call, a withdrawal and a transfer inside NEAR Intents, `move_for`
    // refuses a deposit address, and every field of the move is read from
    // the agent's signed operation. For a swap and a cross-chain withdrawal the token and
    // the amount are the agent's, and the receiver is `req.deposit_address`:
    // the coordinator sends it, the agent's signature does not cover it, and
    // the policy, which is asked about the operation, does not see it. No
    // request message is taken from a caller in place of `built`.
    // The key signs here, after every check has passed, and is dropped with
    // this function.
    let tee = tee_key(&state, &customer, &req.wallet_id).await?;
    let mut rnd = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
    let tee_half = sign_tee_half(&tee, &built, &rnd);

    Ok(Json(PrepareResponse {
        request_hash,
        tee_half,
        message: built.into_message(),
    }))
}

/// The agent's public key a caller sent, when it is the key whose hash the
/// wallet contract's state holds. A key that is not is nobody's here: the
/// coordinator's record of it is a copy, the chain is the original.
fn agent_key_on_chain(sent: &str, admitted: &Admitted) -> Result<[u8; PUBLIC_KEY_LEN], ApiError> {
    let key = shared_tee_helpers::custody_core::text::base64::<PUBLIC_KEY_LEN>(sent).ok_or_else(|| {
        ApiError::BadRequest("agent_public_key is not 1952 bytes in base64 with padding".to_string())
    })?;
    if key_hash(&key) != admitted.pair.agent {
        return Err(ApiError::Refused {
            code: refusal::INVALID_SIGNATURE,
            message: "agent_public_key is not the agent's key of this wallet contract: its hash is not the one in the contract's state".to_string(),
        });
    }
    Ok(key)
}

// ---------------------------------------------------------------------------
// relay
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayRequest {
    wallet_id: String,
    wallet_contract: String,
    /// The request `prepare` returned.
    message: RequestMessage,
    /// The proof in its one text: `{"agent":<half>,"tee":<half>}`.
    proof: String,
}

/// What the relaying transaction does: one call of `w_execute_signed` with
/// the request and both halves, and no deposit.
fn relay_actions(message: &RequestMessage, proof: &str) -> Vec<near_primitives::transaction::Action> {
    use near_primitives::transaction::{Action, FunctionCallAction};
    use near_primitives::types::{Balance, Gas};

    vec![Action::FunctionCall(Box::new(FunctionCallAction {
        method_name: "w_execute_signed".to_string(),
        args: message.execute_signed_args(proof),
        gas: Gas::from_gas(RELAY_GAS),
        deposit: Balance::from_yoctonear(0),
    }))]
}

/// The wallet's own NEAR account pays the gas of a request that the wallet
/// contract will accept: one call of `w_execute_signed` on the admitted
/// account, with both halves valid for the message. The transaction comes
/// back signed; the coordinator sends it.
async fn relay_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RelayRequest>,
) -> Result<Json<WalletSignResponse>, ApiError> {
    let (customer, _) = owner_scope(&state, &headers, &req.wallet_id).await?;
    let tee = tee_key_hash(&state, &customer, &req.wallet_id).await?;
    let (wallet_contract, admitted) = load_admitted(&state, &req.wallet_contract, &tee).await?;

    if req.message.signer_id != wallet_contract.as_str() || req.message.chain_id != chain(&state)?.as_str() {
        return Err(ApiError::BadRequest(
            "the request is for another wallet contract or another chain".to_string(),
        ));
    }
    // A request past the wallet contract's timeout is refused there: the
    // working account pays for no transaction that can only fail.
    let now_ns = crate::types::now_ns()
        .map_err(|e| ApiError::InternalError(format!("the clock cannot be read: {e}")))?;
    let expires_ns = req.message.created_at_ns.saturating_add(u64::from(TIMEOUT_SECS) * 1_000_000_000);
    if now_ns >= expires_ns {
        return Err(ApiError::BadRequest(
            "the request is past the time the wallet contract accepts it for".to_string(),
        ));
    }
    if !admitted.pair.verify(&req.message, &req.proof) {
        return Err(ApiError::Refused {
            code: refusal::INVALID_SIGNATURE,
            message: "The proof is not the halves of the agent's key and of the TEE's key of this wallet contract over this request".to_string(),
        });
    }

    let actions = relay_actions(&req.message, &req.proof);
    let response = sign_near_transaction(
        &state,
        Some(&customer),
        &req.wallet_id,
        hex::encode(req.message.hash()),
        move |_| Ok((wallet_contract, actions)),
    )
    .await?;
    Ok(Json(response))
}

// ---------------------------------------------------------------------------
// identity
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRequest {
    wallet_id: String,
    /// The account a program is asked to run as.
    wallet_contract: String,
    /// The NEAR account that called: the wallet's own.
    caller: String,
}

#[derive(Debug, Serialize)]
struct IdentityResponse {
    /// The account the program may run as.
    account_id: String,
}

/// A program runs as an account only when its caller is the wallet that
/// account is the wallet contract of: the caller is the NEAR account of
/// `wallet_id`, and the account is admitted with that wallet's TEE key in its
/// pair. The wallet's id and its scope are the coordinator's word; a wrong
/// one derives another account or another key, and is refused here.
async fn identity_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IdentityRequest>,
) -> Result<Json<IdentityResponse>, ApiError> {
    let (customer, _) = owner_scope(&state, &headers, &req.wallet_id).await?;
    let near_key = state
        .keystore
        .read()
        .await
        .get_public_key_for_seed(Some(&customer), &wallet_seed(&req.wallet_id, "near"))
        .map_err(|e| ApiError::InternalError(format!("Failed to derive the wallet's key: {e}")))?;
    if hex::encode(near_key.as_bytes()) != req.caller {
        return Err(ApiError::Forbidden(format!(
            "`{}` is not the account of the wallet it is said to be",
            req.caller
        )));
    }
    let tee = tee_key_hash(&state, &customer, &req.wallet_id).await?;
    let (wallet_contract, _) = load_admitted(&state, &req.wallet_contract, &tee).await?;
    Ok(Json(IdentityResponse { account_id: wallet_contract.to_string() }))
}

#[cfg(test)]
#[path = "custody_tests.rs"]
mod tests;
