//! The ticket of a job: whose secrets, keys and storage a worker's request is for.
//!
//! A worker's token and TEE session say which instance is calling, not for
//! whom. The coordinator dispatches the jobs, so it signs each execute job's
//! facts — the user, the predecessor, the project — and the worker sends that
//! ticket, in `X-Job-Ticket`, with every request it makes for the job. The
//! routes behind [`door`] take those facts from the ticket: a request that
//! names another user, predecessor or project than its ticket is refused. A
//! worker then opens what the jobs dispatched to it are owed, and nothing of
//! an account whose job runs elsewhere.
//!
//! The ticket pins WHO runs WHAT, not which rows. The rows a run opens are
//! named by its caller and by the artefact's manifest; each is still judged by
//! its own access condition on chain, for the ticket's user.
//!
//! Wire form: `base64url(payload) "." base64url(signature)`, no padding. The
//! payload is the JSON of [`Ticket`]; the signature is Ed25519 over [`LABEL`],
//! a newline and the payload bytes as received, under one of
//! `JOB_TICKET_PUBLIC_KEYS`. The bytes are verified first and parsed after.
//!
//! A ticket is not single-use and names no worker: it fixes what an answer may
//! contain, so a second read returns what the worker already holds.
//!
//! Every refusal is counted ([`Counts`]). An honest worker never causes one
//! other than `expired` — it sends the ticket it was given and names what its
//! job carries — so a count above zero is the signal an operator acts on.

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::api::{ApiError, AppState};
use crate::api::SecretAccessor;

/// The first line of the signed bytes: the scheme and its version.
pub const LABEL: &str = "OUTLAYER_JOB_TICKET/V1";

/// The header a worker sends the ticket in.
pub const HEADER: &str = "x-job-ticket";

/// Where a job's request came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Https,
    Onchain,
}

/// What a ticket says: who runs what, and until when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticket {
    pub v: u8,
    pub job_id: i64,
    pub kind: Kind,
    pub request_id: u64,
    /// The project the job runs; absent for a run of a bare wasm URL or repository.
    pub project_id: Option<String>,
    pub project_uuid: Option<String>,
    /// The code of a run with no project, as the contract resolved it: a
    /// repository, or the SHA-256 of the wasm. Absent on a project's ticket.
    #[serde(default)]
    pub code_repo: Option<String>,
    #[serde(default)]
    pub code_wasm_hash: Option<String>,
    /// The proven sender: the payment key's owner, or the transaction's signer.
    pub user_account_id: Option<String>,
    /// What a `Predecessor` condition is judged against.
    pub predecessor_id: Option<String>,
    /// The account a VRF alpha of this job is bound to.
    pub vrf_sender: Option<String>,
    /// Unix seconds.
    pub not_before: u64,
    pub expires_at: u64,
}

/// Why a request did not pass the door, or a route behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No `X-Job-Ticket`.
    Missing,
    /// Not `payload.signature` in base64url, or a payload that is not a ticket.
    Malformed,
    /// Signed by none of `JOB_TICKET_PUBLIC_KEYS`.
    Signature,
    /// Used before `not_before`.
    NotYetValid,
    /// Used after `expires_at`: a job that outran its limit does this honestly.
    Expired,
    /// The request names a user, predecessor, project, storage cell or VRF
    /// alpha the ticket does not carry.
    Scope,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Missing => "job_ticket_missing",
            Refusal::Malformed => "job_ticket_malformed",
            Refusal::Signature => "job_ticket_signature",
            Refusal::NotYetValid => "job_ticket_not_yet_valid",
            Refusal::Expired => "job_ticket_expired",
            Refusal::Scope => "job_ticket_scope",
        }
    }
}

/// The public keys tickets are verified under: the value of
/// `JOB_TICKET_PUBLIC_KEYS`, a comma-separated list of Ed25519 public keys of
/// 32 bytes as 64 hex characters (several while the coordinator's key rotates).
pub fn public_keys_from_env(value: &str) -> anyhow::Result<Vec<[u8; 32]>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(|key| {
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(key, &mut bytes).map_err(|_| {
                anyhow::anyhow!("JOB_TICKET_PUBLIC_KEYS: each key is 64 hex characters (an Ed25519 public key of 32 bytes)")
            })?;
            VerifyingKey::from_bytes(&bytes)
                .map_err(|_| anyhow::anyhow!("JOB_TICKET_PUBLIC_KEYS: a key is not an Ed25519 public key"))?;
            Ok(bytes)
        })
        .collect()
}

/// The ticket in `wire`, if one of `keys` signed it and `now` (unix seconds)
/// is inside its time.
pub fn verify(wire: &str, keys: &[[u8; 32]], now: u64) -> Result<Ticket, Refusal> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (payload, signature) = wire.split_once('.').ok_or(Refusal::Malformed)?;
    let payload = b64.decode(payload).map_err(|_| Refusal::Malformed)?;
    let signature = b64.decode(signature).map_err(|_| Refusal::Malformed)?;
    let signature = Signature::from_slice(&signature).map_err(|_| Refusal::Malformed)?;

    let mut signed = Vec::with_capacity(LABEL.len() + 1 + payload.len());
    signed.extend_from_slice(LABEL.as_bytes());
    signed.push(b'\n');
    signed.extend_from_slice(&payload);
    let signed_by_one = keys.iter().any(|key| {
        VerifyingKey::from_bytes(key).is_ok_and(|key| key.verify_strict(&signed, &signature).is_ok())
    });
    if !signed_by_one {
        return Err(Refusal::Signature);
    }

    let ticket: Ticket = serde_json::from_slice(&payload).map_err(|_| Refusal::Malformed)?;
    if ticket.v != 1 {
        return Err(Refusal::Malformed);
    }
    if now < ticket.not_before {
        return Err(Refusal::NotYetValid);
    }
    if now > ticket.expires_at {
        return Err(Refusal::Expired);
    }
    Ok(ticket)
}

impl Ticket {
    /// A `/decrypt` request: its user and predecessor are the ticket's, and so
    /// is its project.
    ///
    /// `run_project` is how the request says which project it runs:
    /// `Keyed(project_id)` for a keyed request, whose `project_id` — present or
    /// absent — is what its keys are bound by, and must be the ticket's exactly
    /// (a keyed request with no project derives the keys of a bare wasm run,
    /// which a project's ticket is not for); `ByRow` for a request that names a
    /// row and no project of its own. With a project the row is named through
    /// it, and a run without one has no project's rows.
    ///
    /// A run without a project names rows by its code, and the code is the
    /// ticket's — the repository or the wasm hash the contract resolved for
    /// the request — never the worker's word: a secret bound to code is opened
    /// for a request to run that code, and a ticket that carries no code opens
    /// none. `executed_wasm_sha256`, what a `wasm`-bound key derives from, is
    /// held to the ticket's hash the same way.
    ///
    /// The row's owner and profile are not the ticket's to say: the caller and
    /// the manifest name rows, and the row's access condition judges each for
    /// this user. `accessor` is absent on a keyed request that names no row.
    pub fn admits_decrypt(
        &self,
        user_account_id: &str,
        predecessor_id: Option<&str>,
        run_project: RunProject<'_>,
        accessor: Option<&SecretAccessor>,
        executed_wasm_sha256: Option<&str>,
    ) -> bool {
        if self.user_account_id.as_deref() != Some(user_account_id) {
            return false;
        }
        if predecessor_id.is_some_and(|p| self.predecessor_id.as_deref() != Some(p)) {
            return false;
        }
        if let RunProject::Keyed(project_id) = run_project {
            if project_id != self.project_id.as_deref() {
                return false;
            }
        }
        // The bytes a bare run's keys derive from are the ticket's wasm. A
        // keyed request of a run with no project derives `wasm`-bound keys
        // from the hash it sends, so the ticket must name that hash: a run of
        // a repository, whose compiled hash the contract cannot know, has no
        // ticket to derive such keys by. A request that only names a row is
        // held to the ticket's hash where it sends one.
        if self.project_id.is_none() {
            let matches_mine = match (self.code_wasm_hash.as_deref(), executed_wasm_sha256) {
                (Some(mine), Some(executed)) => mine.eq_ignore_ascii_case(executed),
                (_, None) | (None, Some(_)) => !matches!(run_project, RunProject::Keyed(_)),
            };
            if !matches_mine {
                return false;
            }
        }
        match (accessor, self.project_id.as_deref()) {
            (None, _) => matches!(run_project, RunProject::Keyed(_)),
            (Some(SecretAccessor::Project { project_id }), Some(mine)) => project_id == mine,
            // A run of a project names its rows through the project, and a run
            // without one has no project's rows.
            (Some(_), Some(_)) | (Some(SecretAccessor::Project { .. }), None) => false,
            // A bare wasm URL or repository: the row's code is the ticket's.
            (Some(SecretAccessor::Repo { repo, .. }), None) => self
                .code_repo
                .as_deref()
                .is_some_and(|mine| same_repository(mine, repo)),
            (Some(SecretAccessor::WasmHash { hash }), None) => {
                self.code_wasm_hash.as_deref().is_some_and(|mine| mine.eq_ignore_ascii_case(hash))
            }
            // A payment key's blob is not a run's row.
            (Some(SecretAccessor::System { .. }), None) => false,
        }
    }

    /// A storage cell: the ticket's project, and one of the accounts a run's
    /// cell can be — its user, its predecessor, the project's own `@worker`,
    /// or `anonymous` for a run with no user.
    pub fn admits_storage(&self, project_uuid: Option<&str>, account_id: &str) -> bool {
        let Some(project) = project_uuid else {
            // Storage is a project's: a run without one has none.
            return false;
        };
        if self.project_uuid.as_deref() != Some(project) {
            return false;
        }
        account_id == "@worker"
            || self.user_account_id.as_deref() == Some(account_id)
            || self.predecessor_id.as_deref() == Some(account_id)
            || (self.user_account_id.is_none() && account_id == "anonymous")
    }

    /// A VRF alpha: `vrf:{request_id}:{sender}:…` of this job.
    pub fn admits_vrf(&self, alpha: &str) -> bool {
        let Some(sender) = self.vrf_sender.as_deref() else {
            return false;
        };
        alpha.starts_with(&format!("vrf:{}:{}:", self.request_id, sender))
    }
}

/// How a `/decrypt` request says which project it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunProject<'a> {
    /// A keyed request: its `project_id`, present or absent.
    Keyed(Option<&'a str>),
    /// A request that names a secret row and carries no project of its own.
    ByRow,
}

/// What the door found, for the handler behind it: the job's ticket, or
/// `None` when this keystore holds no ticket keys (a keystore outside the TEE,
/// for development; `Config::validate` refuses that in `outlayer_tee` mode).
#[derive(Debug, Clone)]
pub struct Scope(pub Option<Ticket>);

impl Scope {
    /// `admitted` is what the ticket says of this request; a `false` is
    /// counted and refused.
    pub fn hold(&self, state: &AppState, admitted: impl FnOnce(&Ticket) -> bool) -> Result<(), ApiError> {
        match &self.0 {
            Some(ticket) if !admitted(ticket) => {
                state.ticket_counts.refused(Refusal::Scope);
                tracing::warn!(job_id = ticket.job_id, "{}: the request names what its job's ticket does not carry", Refusal::Scope.code());
                Err(ApiError::Forbidden(format!(
                    "{}: the request names a user, a project or a cell its job's ticket does not carry",
                    Refusal::Scope.code()
                )))
            }
            _ => Ok(()),
        }
    }
}

/// The door of the routes a job is served through: the request carries a
/// valid ticket, which is handed to the handler as [`Scope`].
pub async fn door(State(state): State<AppState>, mut req: Request, next: Next) -> Result<Response, ApiError> {
    let keys = &state.config.job_ticket_public_keys;
    if keys.is_empty() {
        req.extensions_mut().insert(Scope(None));
        return Ok(next.run(req).await);
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let verdict = match req.headers().get(HEADER).and_then(|v| v.to_str().ok()) {
        Some(wire) => verify(wire, keys, now),
        None => Err(Refusal::Missing),
    };
    match verdict {
        Ok(ticket) => {
            state.ticket_counts.served();
            req.extensions_mut().insert(Scope(Some(ticket)));
            Ok(next.run(req).await)
        }
        Err(refusal) => {
            state.ticket_counts.refused(refusal);
            tracing::warn!(path = %req.uri().path(), "{}: a worker request was refused at the ticket door", refusal.code());
            Err(ApiError::Forbidden(format!("{}: this route serves a job, and takes its ticket in X-Job-Ticket", refusal.code())))
        }
    }
}

/// How many requests the door served and refused since this keystore started.
#[derive(Debug, Default)]
pub struct Counts {
    served: AtomicU64,
    missing: AtomicU64,
    malformed: AtomicU64,
    signature: AtomicU64,
    not_yet_valid: AtomicU64,
    expired: AtomicU64,
    scope: AtomicU64,
}

/// [`Counts`] as `/admin/loaded-vaults` answers them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CountsView {
    /// Requests that passed the door.
    pub served: u64,
    /// Refusals an honest worker never causes: any value above zero is an attempt.
    pub refused_missing: u64,
    pub refused_malformed: u64,
    pub refused_signature: u64,
    pub refused_not_yet_valid: u64,
    pub refused_scope: u64,
    /// A ticket used past its time: a job that outran its limit.
    pub expired: u64,
}

impl Counts {
    fn served(&self) {
        self.served.fetch_add(1, Ordering::Relaxed);
    }

    pub fn refused(&self, refusal: Refusal) {
        let counter = match refusal {
            Refusal::Missing => &self.missing,
            Refusal::Malformed => &self.malformed,
            Refusal::Signature => &self.signature,
            Refusal::NotYetValid => &self.not_yet_valid,
            Refusal::Expired => &self.expired,
            Refusal::Scope => &self.scope,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn view(&self) -> CountsView {
        let read = |c: &AtomicU64| c.load(Ordering::Relaxed);
        CountsView {
            served: read(&self.served),
            refused_missing: read(&self.missing),
            refused_malformed: read(&self.malformed),
            refused_signature: read(&self.signature),
            refused_not_yet_valid: read(&self.not_yet_valid),
            refused_scope: read(&self.scope),
            expired: read(&self.expired),
        }
    }
}

/// Two spellings of one GitHub repository. The contract keeps a request's
/// repository as the caller wrote it, `owner/repo` included, and the
/// coordinator queues that short form as `https://github.com/owner/repo`, which
/// is what the worker names a row by.
fn same_repository(a: &str, b: &str) -> bool {
    let spelled = |repo: &str| {
        let repo = crate::utils::normalize_repo_url(repo);
        match repo.split_once('/') {
            Some((owner, name)) if !owner.contains('.') && !name.contains('/') => format!("github.com/{repo}"),
            _ => repo,
        }
    };
    spelled(a) == spelled(b)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// A ticket for (`dev.near/app`, `alice.near`), valid at 1000.
    pub(crate) fn ticket() -> Ticket {
        Ticket {
            v: 1,
            job_id: 7,
            kind: Kind::Https,
            request_id: 42,
            project_id: Some("dev.near/app".to_string()),
            project_uuid: Some("p0000000000000001".to_string()),
            code_repo: None,
            code_wasm_hash: None,
            user_account_id: Some("alice.near".to_string()),
            predecessor_id: Some("alice.near".to_string()),
            vrf_sender: Some("alice.near".to_string()),
            not_before: 900,
            expires_at: 1_100,
        }
    }

    /// `ticket` in its wire form under `key`, as the coordinator issues it.
    pub(crate) fn issue(key: &SigningKey, ticket: &Ticket) -> String {
        let payload = serde_json::to_vec(ticket).unwrap();
        let mut signed = format!("{LABEL}\n").into_bytes();
        signed.extend_from_slice(&payload);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!("{}.{}", b64.encode(&payload), b64.encode(key.sign(&signed).to_bytes()))
    }

    pub(crate) fn key() -> SigningKey {
        SigningKey::from_bytes(&rand::random::<[u8; 32]>())
    }

    #[test]
    fn a_ticket_is_verified_by_its_signature_and_its_time() {
        let (signer, stranger) = (key(), key());
        let keys = [signer.verifying_key().to_bytes()];
        let wire = issue(&signer, &ticket());

        assert_eq!(verify(&wire, &keys, 1_000), Ok(ticket()));
        // A rotation: the signing key is one of several.
        assert_eq!(verify(&wire, &[stranger.verifying_key().to_bytes(), keys[0]], 1_000), Ok(ticket()));
        assert_eq!(verify(&wire, &[stranger.verifying_key().to_bytes()], 1_000), Err(Refusal::Signature));
        assert_eq!(verify(&wire, &[], 1_000), Err(Refusal::Signature));
        assert_eq!(verify(&wire, &keys, 899), Err(Refusal::NotYetValid));
        assert_eq!(verify(&wire, &keys, 1_101), Err(Refusal::Expired));
        assert_eq!(verify(&wire, &keys, 1_100), Ok(ticket()), "the last second is inside");
    }

    #[test]
    fn a_changed_payload_or_a_signature_without_the_label_does_not_verify() {
        let signer = key();
        let keys = [signer.verifying_key().to_bytes()];
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;

        // Another user under the first ticket's signature.
        let wire = issue(&signer, &ticket());
        let signature = wire.split_once('.').unwrap().1;
        let mut other = ticket();
        other.user_account_id = Some("victim.near".to_string());
        let forged = format!("{}.{}", b64.encode(serde_json::to_vec(&other).unwrap()), signature);
        assert_eq!(verify(&forged, &keys, 1_000), Err(Refusal::Signature));

        // The payload alone signed, with no label before it.
        let payload = serde_json::to_vec(&ticket()).unwrap();
        let bare = format!("{}.{}", b64.encode(&payload), b64.encode(signer.sign(&payload).to_bytes()));
        assert_eq!(verify(&bare, &keys, 1_000), Err(Refusal::Signature));

        for malformed in ["", "no-dot", "a.b", "!!.!!"] {
            assert_eq!(verify(malformed, &keys, 1_000), Err(Refusal::Malformed), "{malformed:?}");
        }
    }

    #[test]
    fn a_decrypt_is_the_tickets_user_predecessor_and_project() {
        use RunProject::{ByRow, Keyed};
        let t = ticket();
        let project = SecretAccessor::Project { project_id: "dev.near/app".to_string() };
        assert!(t.admits_decrypt("alice.near", Some("alice.near"), Keyed(Some("dev.near/app")), Some(&project), None));
        assert!(t.admits_decrypt("alice.near", None, ByRow, Some(&project), None));
        assert!(t.admits_decrypt("alice.near", None, Keyed(Some("dev.near/app")), None, None), "a keyed request that names no row");

        assert!(!t.admits_decrypt("victim.near", Some("alice.near"), Keyed(Some("dev.near/app")), Some(&project), None));
        assert!(!t.admits_decrypt("alice.near", Some("victim.near"), Keyed(Some("dev.near/app")), Some(&project), None));
        assert!(!t.admits_decrypt("alice.near", None, Keyed(Some("other.near/app")), None, None));
        let other = SecretAccessor::Project { project_id: "other.near/app".to_string() };
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&other), None));
        // A project's run names rows through the project only.
        let by_hash = SecretAccessor::WasmHash { hash: "ab".repeat(32) };
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_hash), None));
        // A keyed request that leaves the project out asks for the keys of a
        // bare wasm run: not this ticket's, with a row or without.
        assert!(!t.admits_decrypt("alice.near", None, Keyed(None), None, None));
        assert!(!t.admits_decrypt("alice.near", None, Keyed(None), Some(&project), None));
        // And a request with neither a row nor keys names nothing to serve.
        assert!(!t.admits_decrypt("alice.near", None, ByRow, None, None));
    }

    #[test]
    fn a_run_without_a_project_names_rows_by_the_tickets_code_and_never_a_projects() {
        use RunProject::{ByRow, Keyed};
        let (mine, other) = ("ab".repeat(32), "cd".repeat(32));
        let mut t = ticket();
        t.project_id = None;
        t.project_uuid = None;
        t.code_wasm_hash = Some(mine.clone());
        let by_hash = |hash: &str| SecretAccessor::WasmHash { hash: hash.to_string() };
        let by_repo = |repo: &str| SecretAccessor::Repo { repo: repo.to_string(), branch: None };
        let project = SecretAccessor::Project { project_id: "dev.near/app".to_string() };

        assert!(t.admits_decrypt("alice.near", None, ByRow, Some(&by_hash(&mine)), Some(&mine)));
        assert!(t.admits_decrypt("alice.near", None, ByRow, Some(&by_hash(&mine.to_uppercase())), None));
        assert!(t.admits_decrypt("alice.near", None, Keyed(None), None, Some(&mine)), "the keys of this wasm");
        // Another wasm's row, another wasm's keys, a repository's row.
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_hash(&other)), Some(&mine)));
        assert!(!t.admits_decrypt("alice.near", None, Keyed(None), None, Some(&other)));
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_hash(&mine)), Some(&other)));
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_repo("github.com/a/b")), None));
        // Another user, a project's row, a keyed request naming a project.
        assert!(!t.admits_decrypt("victim.near", None, ByRow, Some(&by_hash(&mine)), None));
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&project), None));
        assert!(!t.admits_decrypt("alice.near", None, Keyed(Some("dev.near/app")), None, None));

        // Keys are derived from the hash the request sends, so a keyed request
        // must send the ticket's.
        assert!(!t.admits_decrypt("alice.near", None, Keyed(None), None, None));

        // A repository's run: its repository, however the URL is spelled.
        t.code_wasm_hash = None;
        t.code_repo = Some("github.com/a/b".to_string());
        assert!(t.admits_decrypt("alice.near", None, ByRow, Some(&by_repo("https://github.com/a/b.git")), None));
        // The request written `owner/repo`: the contract keeps it so, the worker names the row in full.
        t.code_repo = Some("a/b".to_string());
        assert!(t.admits_decrypt("alice.near", None, ByRow, Some(&by_repo("https://github.com/a/b")), None));
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_repo("https://github.com/a/c")), None));
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_repo("https://gitlab.com/a/b")), None));
        t.code_repo = Some("github.com/a/b".to_string());
        assert!(t.admits_decrypt("alice.near", None, ByRow, Some(&by_repo("github.com/a/b")), Some(&mine)), "a row, whatever the build hashed to");
        // The contract names no hash for a repository, so its ticket derives no
        // `wasm`-bound key — for any hash, with a row or without.
        assert!(!t.admits_decrypt("alice.near", None, Keyed(None), None, Some(&mine)));
        assert!(!t.admits_decrypt("alice.near", None, Keyed(None), Some(&by_repo("github.com/a/b")), Some(&other)));
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_repo("github.com/victim/b")), None));
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_hash(&mine)), None));

        // A ticket that carries no code opens no code-bound row at all.
        t.code_repo = None;
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_repo("github.com/a/b")), None));
        assert!(!t.admits_decrypt("alice.near", None, ByRow, Some(&by_hash(&mine)), None));
    }

    #[test]
    fn a_storage_cell_is_the_projects_and_one_of_the_runs_accounts() {
        let mut t = ticket();
        t.predecessor_id = Some("dao.near".to_string());
        let project = Some("p0000000000000001");
        for account in ["alice.near", "dao.near", "@worker"] {
            assert!(t.admits_storage(project, account), "{account}");
        }
        assert!(!t.admits_storage(project, "victim.near"));
        assert!(!t.admits_storage(project, "anonymous"), "a run with a user has no anonymous cell");
        assert!(!t.admits_storage(Some("p0000000000000002"), "alice.near"));
        assert!(!t.admits_storage(Some("p0000000000000002"), "@worker"));
        assert!(!t.admits_storage(None, "alice.near"));

        t.user_account_id = None;
        assert!(t.admits_storage(project, "anonymous"));
    }

    #[test]
    fn a_vrf_alpha_is_this_jobs() {
        let t = ticket();
        assert!(t.admits_vrf("vrf:42:alice.near:seed"));
        assert!(t.admits_vrf("vrf:42:alice.near:"));
        assert!(!t.admits_vrf("vrf:43:alice.near:seed"));
        assert!(!t.admits_vrf("vrf:42:victim.near:seed"));
        assert!(!t.admits_vrf("vrf:42:alice.near"), "the prefix ends at its separator");
        assert!(!t.admits_vrf("vrf:421:alice.near:seed"));
    }

    #[test]
    fn the_keys_are_read_from_a_list_and_a_bad_one_is_refused() {
        let (a, b) = (hex::encode(key().verifying_key().to_bytes()), hex::encode(key().verifying_key().to_bytes()));
        assert_eq!(public_keys_from_env("").unwrap().len(), 0);
        assert_eq!(public_keys_from_env(&format!("{a}, {b},")).unwrap().len(), 2);
        assert!(public_keys_from_env("abc").is_err());
        assert!(public_keys_from_env(&format!("{a},zz")).is_err());
    }

    /// The wire form of a fixed ticket under a fixed key, as the coordinator
    /// issues it (`job_ticket_vector.json`, the same file in its fixtures):
    /// it verifies here and reads as the same ticket.
    #[test]
    fn the_coordinators_ticket_vector_verifies_and_reads() {
        let vector: serde_json::Value = serde_json::from_str(include_str!("fixtures/job_ticket_vector.json")).unwrap();
        let keys = public_keys_from_env(vector["public_key_hex"].as_str().unwrap()).unwrap();
        let expected: Ticket = serde_json::from_value(vector["ticket"].clone()).unwrap();
        let read = verify(vector["wire"].as_str().unwrap(), &keys, vector["valid_at"].as_u64().unwrap());
        assert_eq!(read, Ok(expected.clone()));
        assert_eq!((expected.kind, expected.code_wasm_hash.as_deref()), (Kind::Onchain, Some("ab".repeat(32).as_str())));
        assert_eq!((expected.user_account_id.as_deref(), expected.predecessor_id.as_deref()), (Some("alice.near"), Some("dao.near")));
    }

    /// A ticket of another version is not one this keystore reads, however it is signed.
    #[test]
    fn a_ticket_of_another_version_is_malformed() {
        let signer = key();
        let later = Ticket { v: 2, ..ticket() };
        assert_eq!(verify(&issue(&signer, &later), &[signer.verifying_key().to_bytes()], 1_000), Err(Refusal::Malformed));
    }

    /// A ticket that binds no account to a VRF alpha signs none.
    #[test]
    fn a_ticket_with_no_vrf_sender_admits_no_alpha() {
        let t = Ticket { vrf_sender: None, ..ticket() };
        assert!(!t.admits_vrf("vrf:42:alice.near:seed"));
        assert!(!t.admits_vrf("vrf:42::seed"));
    }
}
