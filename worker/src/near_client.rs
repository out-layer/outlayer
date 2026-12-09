use anyhow::{Context, Result};
use near_crypto::InMemorySigner;
use near_jsonrpc_client::errors::JsonRpcError;
use near_jsonrpc_client::{methods, JsonRpcClient};
use near_primitives::transaction::{Action, FunctionCallAction, Transaction, TransactionV0};
use near_primitives::types::{AccountId, Balance, BlockReference, Finality, Gas};
use near_primitives::views::{ExecutionStatusView, FinalExecutionOutcomeView};
use serde_json::{json, Value};
use tracing::{debug, info, warn};

use crate::api_client::{ExecutionOutput, ExecutionResult};

/// What `resume_topup` and `resume_delete_payment_key` say when the yield
/// they were to resume is gone (`contract/src/payment.rs`): the start of their
/// panic message, and of the log a contract that does not panic writes.
const NO_YIELD_LOGS: [&str; 2] = ["TopUp yield resume failed", "DeletePaymentKey yield resume failed"];

/// A transaction of the worker's that executed and that the contract did not
/// take. Nothing it was to settle is settled, so nothing may be reported as
/// done.
#[derive(Debug)]
pub struct ChainRefused {
    pub method: String,
    pub tx_hash: String,
    pub reason: Refusal,
}

/// Why the contract did not take a transaction.
#[derive(Debug)]
pub enum Refusal {
    /// The transaction failed; the contract's panic or the runtime's error.
    Failed(String),
    /// The contract found no yield to resume: its timeout callback has already
    /// settled the request, and no resume — success or error — can reach it.
    NoYield(String),
    /// The outcome says the transaction has not finished executing.
    Unfinished,
}

impl std::fmt::Display for ChainRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the chain did not take {} (tx {}): ", self.method, self.tx_hash)?;
        match &self.reason {
            Refusal::Failed(why) => write!(f, "the transaction failed: {}", why),
            Refusal::NoYield(log) => write!(f, "the contract found no yield to resume: {}", log),
            Refusal::Unfinished => write!(f, "the transaction has not finished executing"),
        }
    }
}

impl std::error::Error for ChainRefused {}

/// A send the chain refused for a transaction it does not know, so one that
/// never executed and never will: a transaction the chain knows is followed to
/// its execution instead, whatever a resend of it is answered. `ak_nonce` is
/// the chain's current nonce when the refusal was for the nonce; the caller
/// moves [`NearClient`]'s counter up to it and signs once more.
#[derive(Debug)]
pub(crate) struct SendRefused {
    pub tx_hash: String,
    pub reason: String,
    pub ak_nonce: Option<u64>,
}

impl std::fmt::Display for SendRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the chain refused transaction {}: {}", self.tx_hash, self.reason)
    }
}

impl std::error::Error for SendRefused {}

/// The chain's refusal of one `send_tx`: its text; for a nonce refusal the
/// chain's current nonce; and whether the nonce was refused as too LARGE —
/// the one refusal that says the counter itself is wrong.
#[derive(Debug, Clone)]
struct SendRefusal {
    reason: String,
    ak_nonce: Option<u64>,
    nonce_too_large: bool,
}

/// What one `send_tx` came back with.
#[derive(Debug, Clone)]
enum Sent {
    /// The node took the transaction into its pool: it knows the hash.
    Accepted,
    /// The chain refused it; only this decides anything.
    Refused(SendRefusal),
    /// No answer, or a late one: nothing is known about where it is.
    NoAnswer,
}

/// How a follow starts: with its own first send, or after the caller sent the
/// transaction once already (under the nonce lock) and brings that send's
/// answer.
enum FirstRound {
    /// Tests follow a transaction they signed themselves.
    #[allow(dead_code)]
    Send,
    Sent(Sent),
}

/// Where a transaction stands when looked up by hash.
enum Seen {
    /// Executed (whatever its status): the follow is over.
    Executed(FinalExecutionOutcomeView),
    /// The chain has it and has not finished it; the text says where it is.
    Known(String),
    /// The chain has never seen it.
    Unknown,
    /// The lookup gave no answer about it; the text says why.
    Unanswered(String),
}

/// NEAR blockchain client for worker operations
#[derive(Clone)]
pub struct NearClient {
    client: JsonRpcClient,
    signer: InMemorySigner,
    contract_id: AccountId,
    /// Kept for the one read the typed client cannot express: NEP-591
    /// `global_contract_hash` in view_account (see [`Self::fetch_code_hash`]).
    rpc_url: String,
    /// For that same read. Built once, with its own timeouts, so a stalled RPC
    /// cannot hold a job open — and so the read does not pay for a fresh TLS
    /// setup every time.
    http: reqwest::Client,
    /// The last nonce this signer's key was given, shared by every clone of the
    /// client (the callback loop and the execution path each hold one). Every
    /// transaction takes the next number here, under this lock, together with
    /// its signature and its first send — so two signers never carry one nonce
    /// and never reach the node in reverse order. `None` until the first
    /// transaction seeds it from the chain; it moves UP to the chain's
    /// `ak_nonce` on a nonce refusal and never down (a lower value would hand
    /// out numbers already taken by a transaction in flight); a `NonceTooLarge`
    /// refusal drops it back to `None`, the one way down, since it means the
    /// counter stands above anything the chain has.
    nonce: std::sync::Arc<tokio::sync::Mutex<Option<u64>>>,
}

/// What a NEAR RPC call fails with.
///
/// `near-jsonrpc-client` wraps a transport failure as `PayloadSendError(reqwest::Error)` with no
/// `source()`, so the only text it can show is reqwest's kind alone — "error sending request" —
/// with the request URL, which can carry an API key. The transport arm carries instead
/// [`crate::transport_error::reason`]: URL stripped, every cause kept (DNS, refused, timed out,
/// TLS, a body that did not parse). What the server answered stays typed, for the callers that
/// match on it ([`RpcError::rpc`]).
#[derive(Debug)]
pub enum RpcError<E> {
    /// The request never got a JSON-RPC answer; the text names why, never where.
    Transport(String),
    /// The server's answer, as the crate types it.
    Rpc(JsonRpcError<E>),
}

impl<E> RpcError<E> {
    /// The server's error, if the server answered at all.
    pub fn rpc(&self) -> Option<&JsonRpcError<E>> {
        match self {
            RpcError::Rpc(e) => Some(e),
            RpcError::Transport(_) => None,
        }
    }
}

impl<E> std::fmt::Display for RpcError<E>
where
    JsonRpcError<E>: std::fmt::Display,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Transport(reason) => write!(f, "RPC transport error: {reason}"),
            RpcError::Rpc(e) => write!(f, "{e}"),
        }
    }
}

impl<E> std::error::Error for RpcError<E>
where
    E: std::fmt::Debug,
    JsonRpcError<E>: std::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RpcError::Transport(_) => None,
            RpcError::Rpc(e) => e.source(),
        }
    }
}

/// A failed [`JsonRpcClient::call`] as [`RpcError`]: a transport failure as its reason without
/// the URL. For every client built with `JsonRpcClient::connect`, not only [`NearClient`]'s.
pub(crate) fn rpc_call_error<E>(e: JsonRpcError<E>) -> RpcError<E> {
    use near_jsonrpc_client::errors::{
        JsonRpcTransportRecvError as Recv, JsonRpcTransportSendError as Send,
        RpcTransportError as Transport,
    };
    match e {
        JsonRpcError::TransportError(Transport::SendError(Send::PayloadSendError(e)))
        | JsonRpcError::TransportError(Transport::RecvError(Recv::PayloadRecvError(e))) => {
            RpcError::Transport(crate::transport_error::reason(e))
        }
        other => RpcError::Rpc(other),
    }
}

impl NearClient {
    /// [`JsonRpcClient::call`]; a transport failure comes back as its reason without the URL.
    pub(crate) async fn rpc<M>(&self, method: M) -> Result<M::Response, RpcError<M::Error>>
    where
        M: methods::RpcMethod,
    {
        self.client.call(method).await.map_err(rpc_call_error)
    }

    /// Create a new NEAR client
    ///
    /// # Arguments
    /// * `rpc_url` - NEAR RPC endpoint URL
    /// * `signer` - Signer for transactions
    /// * `contract_id` - OffchainVM contract account ID
    pub fn new(rpc_url: String, signer: InMemorySigner, contract_id: AccountId) -> Result<Self> {
        let client = JsonRpcClient::connect(&rpc_url);
        let http = reqwest::Client::builder()
            .timeout(Self::RPC_TIMEOUT)
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .context("Failed to build the view_account HTTP client")?;

        Ok(Self {
            client,
            signer,
            contract_id,
            rpc_url,
            http,
            nonce: std::sync::Arc::new(tokio::sync::Mutex::new(None)),
        })
    }

    /// RPC call timeout to prevent hanging on unresponsive RPC nodes
    const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    /// How long a sent transaction is followed before the send is called
    /// failed: past the contract's yield window of 200 blocks with room to
    /// spare, so a result the contract can still take is delivered.
    const TX_FOLLOW: std::time::Duration = std::time::Duration::from_secs(300);

    /// The pause between two looks at a sent transaction: a few blocks. With
    /// one send and one look per round, it bounds one send to about two
    /// hundred RPC requests at worst.
    const TX_POLL_PAUSE: std::time::Duration = std::time::Duration::from_secs(3);

    /// How many rounds a nonce refusal is looked at again before it fails the
    /// send. A resend of a transaction that is already in a block is refused
    /// for its nonce, and the node asked for its status may not have that
    /// block yet.
    const NONCE_REFUSAL_ROUNDS: u32 = 3;

    /// The longest one contract call can take: the access-key and block
    /// queries, then the send followed to its execution. The worker's
    /// iteration timeout includes it, so a send is never cut off mid-follow.
    pub const CALL_BUDGET: std::time::Duration =
        std::time::Duration::from_secs(2 * Self::RPC_TIMEOUT.as_secs() + Self::TX_FOLLOW.as_secs());

    /// Send a signed transaction and follow it by hash until it executes.
    ///
    /// A slow or silent RPC must not fail a send the chain will still execute
    /// while the contract holds a yield open for it. The transaction is looked
    /// up by hash until it has executed or [`Self::TX_FOLLOW`] has passed, and
    /// the SAME signed transaction is sent again on every round: one hash, one
    /// nonce, so it executes at most once, and a copy the chain already has is
    /// dropped. No RPC request outlives the window.
    ///
    /// A transaction the chain refused and does not know fails at once — a
    /// nonce refusal after [`Self::NONCE_REFUSAL_ROUNDS`] rounds, since a
    /// resend of a transaction already in a block is refused the same way. A
    /// round whose look the node did not answer neither counts nor clears the
    /// count: only a node that knows the transaction does.
    ///
    /// Errors name what happened, never the RPC's own text: a transport error
    /// quotes the endpoint URL, and this text reaches the job's error details.
    ///
    /// `Ok` means EXECUTED, not succeeded: the outcome may be a failure, or a
    /// resume the contract could not deliver. A caller that reports the call
    /// as done anywhere else checks [`Self::require_taken`] first.
    #[allow(dead_code)]
    async fn send_and_follow_within(
        &self,
        signed_transaction: near_primitives::transaction::SignedTransaction,
        follow: std::time::Duration,
        pause: std::time::Duration,
    ) -> Result<FinalExecutionOutcomeView> {
        self.follow_within(signed_transaction, FirstRound::Send, follow, pause).await
    }

    /// One `send_tx` without waiting. Only a refusal decides anything; an
    /// acceptance says the node has the hash, and no answer says nothing —
    /// the look that follows says where the transaction is.
    async fn send_once(
        &self,
        signed_transaction: &near_primitives::transaction::SignedTransaction,
        wait: std::time::Duration,
    ) -> Sent {
        use near_jsonrpc_primitives::types::transactions::RpcTransactionError;
        use near_primitives::errors::InvalidTxError;
        use near_primitives::views::TxExecutionStatus;

        let send = methods::send_tx::RpcSendTransactionRequest {
            signed_transaction: signed_transaction.clone(),
            wait_until: TxExecutionStatus::None,
        };
        match tokio::time::timeout(wait, self.rpc(send)).await {
            Ok(Ok(_)) => Sent::Accepted,
            Ok(Err(e)) => match e.rpc().and_then(|e| e.handler_error()) {
                Some(RpcTransactionError::InvalidTransaction { context }) => {
                    let ak_nonce = match context {
                        InvalidTxError::InvalidNonce { ak_nonce, .. } => Some(*ak_nonce),
                        _ => None,
                    };
                    Sent::Refused(SendRefusal {
                        reason: format!("{context:?}"),
                        ak_nonce,
                        nonce_too_large: matches!(context, InvalidTxError::NonceTooLarge { .. }),
                    })
                }
                _ => {
                    debug!("send_tx of {} gave no verdict: {}", signed_transaction.get_hash(), e);
                    Sent::NoAnswer
                }
            },
            Err(_) => Sent::NoAnswer,
        }
    }

    /// Where a sent transaction stands. Asked first with `wait_until: None`,
    /// which the node answers at once — `UNKNOWN_TRANSACTION` for a hash it
    /// has never seen, the outcome for one it has — and does not depend on how
    /// the node shapes a timeout (FastNEAR answers an `ExecutedOptimistic` wait
    /// for an unknown hash with HTTP 408 after ten seconds, which the client
    /// reads as a transport error, not as an answer). A transaction the chain
    /// knows and has not finished is then waited for within this round.
    /// `quick` — after a refused or unanswered send, when "does the chain know
    /// this hash at all?" is the question — asks first with `wait_until: None`
    /// as described; after an ACCEPTED send the node has the hash, so the wait
    /// for its execution is asked straight away: one request, one or two
    /// blocks, no round spent on a question already answered.
    async fn look(&self, hash: near_primitives::hash::CryptoHash, sender: &AccountId, wait: std::time::Duration, quick: bool) -> Seen {
        use near_jsonrpc_primitives::types::transactions::{RpcTransactionError, TransactionInfo};
        use near_primitives::views::{FinalExecutionStatus, TxExecutionStatus};

        let status = |wait_until| methods::tx::RpcTransactionStatusRequest {
            transaction_info: TransactionInfo::TransactionId { tx_hash: hash, sender_account_id: sender.clone() },
            wait_until,
        };
        // An outcome whose receipts have not all run yet is not an answer:
        // reading it as one would refuse a transaction the chain is still
        // executing.
        let read = |response: near_jsonrpc_primitives::types::transactions::RpcTransactionResponse| {
            match response.final_execution_outcome.map(|o| o.into_outcome()) {
                Some(outcome) if matches!(outcome.status, FinalExecutionStatus::NotStarted | FinalExecutionStatus::Started) => {
                    Seen::Known("executing, not finished yet".to_string())
                }
                Some(outcome) => Seen::Executed(outcome),
                None => Seen::Known("sent, not executed yet".to_string()),
            }
        };
        let started = tokio::time::Instant::now();
        if quick {
            match tokio::time::timeout(wait, self.rpc(status(TxExecutionStatus::None))).await {
                Ok(Ok(response)) => match read(response) {
                    Seen::Known(_) => {}
                    seen => return seen,
                },
                Ok(Err(e)) => {
                    return match e.rpc().and_then(|e| e.handler_error()) {
                        Some(RpcTransactionError::UnknownTransaction { .. }) => Seen::Unknown,
                        Some(other) => Seen::Unanswered(format!("status answered {}", tx_error_name(other))),
                        None => Seen::Unanswered(format!("status: the RPC did not answer: {e}")),
                    }
                }
                Err(_) => return Seen::Unanswered("status: the RPC did not answer in time".to_string()),
            }
            // Known, not executed: wait for the execution with what is left
            // of this round's budget. Whatever this wait says, the chain has it.
            let left = wait.saturating_sub(started.elapsed());
            return match tokio::time::timeout(left, self.rpc(status(TxExecutionStatus::ExecutedOptimistic))).await {
                Ok(Ok(response)) => read(response),
                Ok(Err(e)) => Seen::Known(format!("known to the chain, not executed yet; status: {e}")),
                Err(_) => Seen::Known("known to the chain, not executed in time".to_string()),
            };
        }
        match tokio::time::timeout(wait, self.rpc(status(TxExecutionStatus::ExecutedOptimistic))).await {
            Ok(Ok(response)) => read(response),
            Ok(Err(e)) => match e.rpc().and_then(|e| e.handler_error()) {
                Some(RpcTransactionError::UnknownTransaction { .. }) => Seen::Unknown,
                Some(other) => Seen::Unanswered(format!("status answered {}", tx_error_name(other))),
                None => Seen::Unanswered(format!("status: the RPC did not answer: {e}")),
            },
            Err(_) => Seen::Unanswered("status: the RPC did not answer in time".to_string()),
        }
    }

    /// Where the chain has `hash`, asked with `wait_until: None`, which a node
    /// answers at once: executed (a finished outcome), known, or unknown.
    /// `Unanswered` when the node gives no answer in `wait`.
    async fn known_to_chain(&self, hash: near_primitives::hash::CryptoHash, sender: &AccountId, wait: std::time::Duration) -> Seen {
        use near_jsonrpc_primitives::types::transactions::{RpcTransactionError, TransactionInfo};
        use near_primitives::views::{FinalExecutionStatus, TxExecutionStatus};

        let status = methods::tx::RpcTransactionStatusRequest {
            transaction_info: TransactionInfo::TransactionId { tx_hash: hash, sender_account_id: sender.clone() },
            wait_until: TxExecutionStatus::None,
        };
        match tokio::time::timeout(wait, self.rpc(status)).await {
            Ok(Ok(response)) => match response.final_execution_outcome.map(|o| o.into_outcome()) {
                Some(outcome) if !matches!(outcome.status, FinalExecutionStatus::NotStarted | FinalExecutionStatus::Started) => {
                    Seen::Executed(outcome)
                }
                _ => Seen::Known("known to the chain, not executed yet".to_string()),
            },
            Ok(Err(e)) => match e.rpc().and_then(|e| e.handler_error()) {
                Some(RpcTransactionError::UnknownTransaction { .. }) => Seen::Unknown,
                _ => Seen::Unanswered(String::new()),
            },
            Err(_) => Seen::Unanswered(String::new()),
        }
    }

    /// Whether the chain has EXECUTED `hash`, waited for: `ExecutedOptimistic`
    /// with a full RPC timeout, which a node that has the block answers at
    /// once and a node that does not holds for its own limit (FastNEAR ~10 s).
    /// The slow look, for the moment a verdict is about to be acted on.
    async fn look_executed(&self, hash: near_primitives::hash::CryptoHash, sender: &AccountId) -> Option<FinalExecutionOutcomeView> {
        use near_jsonrpc_primitives::types::transactions::TransactionInfo;
        use near_primitives::views::{FinalExecutionStatus, TxExecutionStatus};

        let status = methods::tx::RpcTransactionStatusRequest {
            transaction_info: TransactionInfo::TransactionId { tx_hash: hash, sender_account_id: sender.clone() },
            wait_until: TxExecutionStatus::ExecutedOptimistic,
        };
        match tokio::time::timeout(Self::RPC_TIMEOUT, self.rpc(status)).await {
            Ok(Ok(response)) => match response.final_execution_outcome.map(|o| o.into_outcome()) {
                Some(outcome) if !matches!(outcome.status, FinalExecutionStatus::NotStarted | FinalExecutionStatus::Started) => Some(outcome),
                _ => None,
            },
            _ => None,
        }
    }

    async fn follow_within(
        &self,
        signed_transaction: near_primitives::transaction::SignedTransaction,
        first: FirstRound,
        follow: std::time::Duration,
        pause: std::time::Duration,
    ) -> Result<FinalExecutionOutcomeView> {
        let hash = signed_transaction.get_hash();
        let sender = signed_transaction.transaction.signer_id().clone();
        let deadline = tokio::time::Instant::now() + follow;
        // One RPC request's wait: its own timeout, or what is left of the window.
        let wait = || Self::RPC_TIMEOUT.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        let mut first = Some(first);
        let mut sends = 0u32;
        let mut nonce_refusals = 0u32;
        let mut last: String;
        // Rounds in a row in which the node took the send and the chain did
        // not know the hash. A node takes a transaction after its own checks;
        // a chunk producer can still drop it, and nothing reports that drop.
        // One such round can be a lagging node behind the balancer; two in a
        // row name the drop.
        let mut taken_unseen: bool;
        let mut taken_unseen_rounds = 0u32;
        loop {
            // (Re)send without waiting — or take the first send's answer from
            // the caller. Only a refusal by the chain decides anything; a node
            // that does not answer, or answers late, does not, and the look
            // that follows says where the transaction is.
            sends += 1;
            let mut answered = true;
            let sent = match first.take() {
                Some(FirstRound::Sent(answer)) => answer,
                _ => self.send_once(&signed_transaction, wait()).await,
            };
            let refused = match &sent {
                Sent::Refused(refusal) => Some(refusal.clone()),
                _ => None,
            };

            let taken = matches!(sent, Sent::Accepted);
            taken_unseen = false;
            let unknown = match self.look(hash, &sender, wait(), !taken).await {
                Seen::Executed(outcome) => {
                    if sends > 1 {
                        info!("Transaction {} executed after {} sends", hash, sends);
                    }
                    return Ok(outcome);
                }
                Seen::Known(where_) => {
                    last = where_;
                    false
                }
                Seen::Unknown => {
                    // "Refused for its nonce and unknown" is the verdict that
                    // gets this transaction replaced, and it is also exactly
                    // what OUR OWN transaction looks like from a node behind
                    // the balancer that has not seen its block yet: resent, it
                    // is refused (the nonce is now spent — by it), and looked
                    // up, it is unknown there. So before this round counts,
                    // the slow look gives such a node its time (FastNEAR holds
                    // the wait ~10 s): three rounds are ~40 s of "unknown", not
                    // ten. A transaction nobody refused is not waited for.
                    if matches!(refused, Some(SendRefusal { ak_nonce: Some(_), .. })) {
                        if let Some(outcome) = self.look_executed(hash, &sender).await {
                            info!("Transaction {} executed after {} sends (seen on the slow look)", hash, sends);
                            return Ok(outcome);
                        }
                    }
                    taken_unseen = taken;
                    last = if taken {
                        "the RPC took it, the chain has not seen it".to_string()
                    } else {
                        "the chain has not seen it".to_string()
                    };
                    true
                }
                Seen::Unanswered(why) => {
                    answered = false;
                    // A taken send whose wait for the execution ran out: does
                    // the chain have the hash at all? Text only — the round
                    // still decides nothing.
                    last = if taken {
                        match self.known_to_chain(hash, &sender, std::time::Duration::from_secs(10).min(wait())).await {
                            Seen::Executed(outcome) => {
                                info!("Transaction {} executed after {} sends (seen on the quick look)", hash, sends);
                                return Ok(outcome);
                            }
                            Seen::Unknown => {
                                taken_unseen = true;
                                "the RPC took it, the chain has not seen it".to_string()
                            }
                            Seen::Known(where_) => where_,
                            Seen::Unanswered(_) => why,
                        }
                    } else {
                        why
                    };
                    false
                }
            };

            // The send's own verdict is in this round's line whatever the look
            // said: the status problem alone would hide the refusal.
            if let Some(SendRefusal { reason, .. }) = &refused {
                if !unknown {
                    last = format!("{last}; send refused: {reason}");
                }
            }
            match refused {
                Some(SendRefusal { reason, ak_nonce, .. }) if unknown => {
                    let nonce = ak_nonce.is_some();
                    nonce_refusals = if nonce { nonce_refusals + 1 } else { 0 };
                    if !nonce || nonce_refusals >= Self::NONCE_REFUSAL_ROUNDS {
                        return Err(SendRefused { tx_hash: hash.to_string(), reason, ak_nonce }.into());
                    }
                    last = format!("send refused: {reason}");
                }
                // A look the node did not answer decides nothing: the refusals
                // counted so far stand, and only a node that KNOWS the
                // transaction clears them.
                _ if !answered => {}
                _ => nonce_refusals = 0,
            }
            taken_unseen_rounds = if taken_unseen { taken_unseen_rounds + 1 } else { 0 };
            if deadline.saturating_duration_since(tokio::time::Instant::now()) < pause {
                if taken_unseen_rounds >= 2 {
                    anyhow::bail!(
                        "transaction {hash} was taken by the RPC and not seen by the chain in the last {taken_unseen_rounds} rounds \
                         within {}s ({sends} sends): the RPC does not report a transaction dropped after its own checks — \
                         check the signer's balance (for a function-call key, its allowance)",
                        follow.as_secs()
                    );
                }
                anyhow::bail!(
                    "transaction {hash} was not seen executed within {}s after {sends} sends ({last})",
                    follow.as_secs()
                );
            }
            warn!("Transaction {} not executed yet ({}); looking again", hash, last);
            tokio::time::sleep(pause).await;
        }
    }

    /// Ok only when the contract TOOK this transaction of the worker's.
    ///
    /// A mined transaction is not a successful one: [`Self::follow_within`]
    /// returns once the transaction executed, whatever its status. Every call
    /// whose success is reported anywhere else — to the coordinator, to a
    /// ledger, to a user — is checked here first. A resume that reached the
    /// contract after the yield's 200 blocks is the case this exists for: the
    /// timeout callback has already settled the request (refunded the top-up,
    /// refunded the execution, kept the key), and reporting the late resume as
    /// done credits what the chain gave back.
    pub(crate) fn require_taken(method: &str, outcome: &FinalExecutionOutcomeView) -> std::result::Result<(), ChainRefused> {
        use near_primitives::views::FinalExecutionStatus;

        let refused = |reason: Refusal| ChainRefused {
            method: method.to_string(),
            tx_hash: outcome.transaction_outcome.id.to_string(),
            reason,
        };
        match &outcome.status {
            FinalExecutionStatus::SuccessValue(_) => {}
            // The contract refuses a resume whose yield is gone by panicking
            // with the same words it logs where it does not panic.
            FinalExecutionStatus::Failure(err) => {
                let why = err.to_string();
                return Err(refused(if NO_YIELD_LOGS.iter().any(|marker| why.contains(marker)) {
                    Refusal::NoYield(why)
                } else {
                    Refusal::Failed(why)
                }));
            }
            FinalExecutionStatus::NotStarted | FinalExecutionStatus::Started => {
                return Err(refused(Refusal::Unfinished))
            }
        }
        // `resume_topup` and `resume_delete_payment_key` return normally when
        // the yield is gone and say so only in a log; the status alone does not
        // show it. Only the contract's own receipts are read, and the marker
        // must start the log.
        let contract_id = &outcome.transaction.receiver_id;
        for receipt in &outcome.receipts_outcome {
            if &receipt.outcome.executor_id != contract_id {
                continue;
            }
            if let Some(log) = receipt
                .outcome
                .logs
                .iter()
                .find(|log| NO_YIELD_LOGS.iter().any(|marker| log.starts_with(marker)))
            {
                return Err(refused(Refusal::NoYield(log.clone())));
            }
        }
        Ok(())
    }

    /// Extract cost from transaction logs (parses [[yNEAR charged: "..."]] or estimated_cost)
    /// Parses the "Resolving execution" log from contract which contains estimated_cost
    /// Returns 0 if not found (will show as 0 NEAR in dashboard)
    ///
    /// Only logs written by the contract the transaction called are read, and
    /// each marker must START its log: the contract's other logs carry
    /// caller-supplied text, which may itself contain a marker.
    #[allow(dead_code)]
    pub fn extract_payment_from_logs(outcome: &FinalExecutionOutcomeView) -> u128 {
        // Collect all logs from transaction and receipt outcomes
        let mut all_logs = Vec::new();

        info!("📋 Extracting estimated_cost from transaction logs...");

        let contract_id = &outcome.transaction.receiver_id;

        // Logs from the receipts the contract executed
        info!("   Receipt outcomes: {}", outcome.receipts_outcome.len());
        for (i, receipt_outcome) in outcome.receipts_outcome.iter().enumerate() {
            if &receipt_outcome.outcome.executor_id != contract_id {
                continue;
            }
            // A failed receipt keeps its logs and loses its state: nothing it
            // says was charged.
            if !matches!(
                receipt_outcome.outcome.status,
                ExecutionStatusView::SuccessValue(_) | ExecutionStatusView::SuccessReceiptId(_)
            ) {
                info!("   Receipt #{} did not commit; its logs are not read", i);
                continue;
            }
            info!("   Receipt #{} executor: {}, logs: {}",
                i,
                receipt_outcome.outcome.executor_id,
                receipt_outcome.outcome.logs.len()
            );
            for (j, log) in receipt_outcome.outcome.logs.iter().enumerate() {
                let preview = if log.len() > 300 {
                    format!("{}...", head(log, 300))
                } else {
                    log.clone()
                };
                info!("      Receipt #{} Log #{}: {}", i, j, preview);
            }
            all_logs.extend(receipt_outcome.outcome.logs.clone());
        }

        info!("   Total logs to parse: {}", all_logs.len());

        // Try to find "[[yNEAR charged: \"...\"]]" log (most reliable, set after refund calculation)
        for (i, log) in all_logs.iter().enumerate() {
            info!("   Log #{}: {}", i, head(log, 200));

            // Parse log format: [[yNEAR charged: "123456789"]] (exact final cost after refunds)
            if let Some(after_prefix) = log.strip_prefix("[[yNEAR charged: \"") {
                info!("   ✓ Found '[[yNEAR charged]]' log");

                // Find closing quote
                if let Some(quote_end) = after_prefix.find('"') {
                    let cost_str = &after_prefix[..quote_end];

                    match cost_str.parse::<u128>() {
                        Ok(cost) => {
                            info!("💰 Successfully extracted yNEAR charged: {} yoctoNEAR ({:.6} NEAR)",
                                cost, cost as f64 / 1e24);
                            return cost;
                        }
                        Err(e) => {
                            warn!("   ❌ Failed to parse yNEAR charged '{}' as u128: {}", cost_str, e);
                        }
                    }
                }
            }

            // Fallback: Parse "estimated_cost" from resolve_execution log (before callback)
            if log.starts_with("Resolving execution") && log.contains("estimated_cost:") {
                info!("   ✓ Found 'Resolving execution' log with estimated_cost");

                // Extract the cost value using string parsing
                // Format: "estimated_cost: 12345678 yoctoNEAR"
                if let Some(cost_start) = log.find("estimated_cost: ") {
                    let after_prefix = &log[cost_start + "estimated_cost: ".len()..];
                    if let Some(space_pos) = after_prefix.find(' ') {
                        let cost_str = &after_prefix[..space_pos];
                        match cost_str.parse::<u128>() {
                            Ok(cost) => {
                                info!("💰 Successfully extracted estimated_cost: {} yoctoNEAR ({:.6} NEAR)",
                                    cost, cost as f64 / 1e24);
                                return cost;
                            }
                            Err(e) => {
                                warn!("   ❌ Failed to parse estimated_cost '{}' as u128: {}", cost_str, e);
                            }
                        }
                    }
                }
            }

            // Fallback: Also try EVENT_JSON for backwards compatibility
            if let Some(event_json) = log.strip_prefix("EVENT_JSON:") {
                info!("   ✓ Found EVENT_JSON, parsing...");

                match serde_json::from_str::<Value>(event_json) {
                    Ok(event) => {
                        if let Some(event_type) = event.get("event").and_then(|e| e.as_str()) {
                            if event_type == "execution_completed" {
                                info!("   ✓ Found execution_completed event!");

                                if let Some(data) = event.get("data").and_then(|d| d.as_array()) {
                                    if let Some(first_data) = data.first() {
                                        if let Some(payment_str) = first_data.get("payment_charged").and_then(|p| p.as_str()) {
                                            info!("   ✓ Found payment_charged: {}", payment_str);

                                            match payment_str.parse::<u128>() {
                                                Ok(payment) => {
                                                    info!("💰 Successfully extracted payment_charged from event: {} yoctoNEAR ({:.6} NEAR)",
                                                        payment, payment as f64 / 1e24);
                                                    return payment;
                                                }
                                                Err(e) => {
                                                    warn!("   ❌ Failed to parse payment_charged: {}", e);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!("   ❌ Failed to parse EVENT_JSON: {}", e);
                    }
                }
            }
        }

        warn!("⚠️  Contract did not provide estimated_cost in logs - will record as 0 NEAR");
        0
    }

    /// Submit execution result using optimized 1-transaction flow
    ///
    /// This method handles large outputs efficiently by calling the combined
    /// submit_execution_output_and_resolve method which:
    /// 1. Stores large output in contract storage
    /// 2. Creates internal promise to resolve_execution
    ///
    /// This saves ~1-2 seconds compared to two separate transactions.
    ///
    /// # Arguments
    /// * `request_id` - Request ID from the contract
    /// * `result` - Execution result with large output
    async fn submit_result_two_call_flow(
        &self,
        request_id: u64,
        result: &ExecutionResult,
    ) -> Result<(String, FinalExecutionOutcomeView)> {
        let output = result.output.as_ref().unwrap();

        // Prepare arguments for submit_execution_output_and_resolve
        let args = json!({
            "request_id": request_id,
            "output": output,
            "success": result.success,
            "error": result.error,
            "resources_used": {
                "instructions": result.instructions,
                "time_ms": result.execution_time_ms,
                "compile_time_ms": result.compile_time_ms,
            },
            "compilation_note": result.compilation_note,
            "refund_usd": result.refund_usd,
        });

        let args_json = serde_json::to_string(&args)
            .context("Failed to serialize submit_execution_output_and_resolve args")?;

        info!(
            "📤 Submitting large output + resolve in ONE transaction (size: {} bytes)",
            args_json.len()
        );

        // Call the combined method (400 TGas: 100 for submit + 300 for internal resolve)
        let outcome = self
            .call_contract_method(
                "submit_execution_output_and_resolve",
                args_json.into_bytes(),
                300_000_000_000_000, // 300 TGas total
                0,
            )
            .await
            .context("Failed to call submit_execution_output_and_resolve")?;

        info!("✅ Combined transaction complete: {:?}", outcome.status);
        info!("   Transaction ID: {}", outcome.transaction_outcome.id);
        info!("   Receipt outcomes: {}", outcome.receipts_outcome.len());

        // No need to fetch nested receipts - submit_execution_output_and_resolve
        // is synchronous (no Promise), all logs are in the initial outcome

        Self::require_taken("submit_execution_output_and_resolve", &outcome)?;

        // Return transaction hash and outcome
        let tx_hash = format!("{}", outcome.transaction_outcome.id);
        Ok((tx_hash, outcome))
    }

    /// Submit large execution output separately (legacy 2-call flow)
    ///
    /// This is kept as a fallback option. The recommended approach is to use
    /// submit_execution_output_and_resolve for better performance.
    ///
    /// # Arguments
    /// * `request_id` - Request ID from the contract
    /// * `output` - Execution output (bytes, text, or JSON)
    ///
    /// # Returns
    /// * `Ok(tx_hash)` - Transaction hash as hex string
    #[allow(dead_code)]
    async fn submit_execution_output(
        &self,
        request_id: u64,
        output: &ExecutionOutput,
    ) -> Result<String> {
        info!(
            "📤 Submitting large execution output separately: request_id={}",
            request_id
        );

        // Prepare method arguments matching contract signature:
        // submit_execution_output(request_id: u64, output: ExecutionOutput)
        let args = json!({
            "request_id": request_id,
            "output": output,
        });

        let args_json = serde_json::to_string(&args).context("Failed to serialize args")?;
        info!("📤 Full args for submit_execution_output (size: {} bytes)", args_json.len());

        // Send transaction (no deposit needed)
        let outcome = self
            .call_contract_method(
                "submit_execution_output",
                args_json.into_bytes(),
                100_000_000_000_000, // 100 TGas
                0, // No deposit
            )
            .await
            .context("Failed to call submit_execution_output")?;

        info!("✅ submit_execution_output transaction outcome status: {:?}", outcome.status);
        info!("   Transaction ID: {}", outcome.transaction_outcome.id);

        // Return transaction hash as hex string
        let tx_hash = format!("{}", outcome.transaction_outcome.id);
        Ok(tx_hash)
    }

    /// Submit execution result back to the NEAR contract
    ///
    /// Automatically decides between 1-call or 2-call flow based on payload size:
    /// - If payload < 1024 bytes: calls `resolve_execution` directly (1-call)
    /// - If payload >= 1024 bytes: calls `submit_execution_output_and_resolve` (optimized 1-transaction flow)
    ///
    /// # Arguments
    /// * `request_id` - Request ID from the contract
    /// * `result` - Execution result from WASM executor
    ///
    /// # Returns
    /// * `Ok((tx_hash, outcome))` - Transaction hash and full execution outcome
    pub async fn submit_execution_result(
        &self,
        request_id: u64,
        result: &ExecutionResult,
    ) -> Result<(String, FinalExecutionOutcomeView)> {
        info!(
            "📡 Submitting execution result: request_id={}, success={}",
            request_id, result.success
        );

        // Check payload size to decide between 1-call or 2-call flow
        // Build full ExecutionResponse to estimate payload size
        let full_response = json!({
            "success": result.success,
            "output": result.output,
            "error": result.error,
            "resources_used": {
                "instructions": result.instructions,
                "time_ms": result.execution_time_ms,
                "compile_time_ms": result.compile_time_ms,
            },
            "compilation_note": result.compilation_note,
            "refund_usd": result.refund_usd,
        });

        let response_json = serde_json::to_string(&full_response)
            .context("Failed to serialize response")?;

        const PAYLOAD_LIMIT: usize = 1024;
        let payload_size = response_json.len();

        info!("📊 Response payload size: {} bytes (limit: {} bytes)", payload_size, PAYLOAD_LIMIT);
        info!("   result.success={}, result.output.is_some()={}, result.error.is_some()={}",
            result.success, result.output.is_some(), result.error.is_some());

        // Check if payload exceeds limit
        if payload_size >= PAYLOAD_LIMIT {
            // Payload too large - need to use 2-call flow
            if result.success && result.output.is_some() {
                // Success case: use optimized 2-call flow (submit_execution_output_and_resolve)
                info!("⚠️  Payload exceeds limit ({} >= {}), using 2-call flow (submit_execution_output_and_resolve)",
                    payload_size, PAYLOAD_LIMIT);
                return self.submit_result_two_call_flow(request_id, result).await;
            } else {
                // Error case: truncate error message to fit in 1024 byte limit
                // This prevents transaction failure due to large error messages
                info!("⚠️  Payload exceeds limit ({} >= {}) but execution failed - truncating error message",
                    payload_size, PAYLOAD_LIMIT);

                let truncated_result = if let Some(ref error_msg) = result.error {
                    if error_msg.len() > MAX_ERROR_SIZE {
                        info!("   Truncated error from {} to {} bytes", error_msg.len(), MAX_ERROR_SIZE);
                        let mut new_result = result.clone();
                        new_result.error = Some(truncate_error_for_chain(error_msg));
                        new_result
                    } else {
                        result.clone()
                    }
                } else {
                    result.clone()
                };

                // Continue with 1-call flow using truncated result
                return self.submit_small_result(request_id, &truncated_result).await;
            }
        } else {
            info!("✅ Payload size OK, using 1-call flow (resolve_execution only)");
        }

        // Use standard 1-call flow
        self.submit_small_result(request_id, result).await
    }

    /// Submit small execution result using 1-call flow (resolve_execution only)
    ///
    /// This method is used when the payload fits within the 1024 byte limit.
    async fn submit_small_result(
        &self,
        request_id: u64,
        result: &ExecutionResult,
    ) -> Result<(String, FinalExecutionOutcomeView)> {
        // 1-call flow: Prepare method arguments for resolve_execution with output
        let args = json!({
            "request_id": request_id,
            "response": {
                "success": result.success,
                "output": result.output,
                "error": result.error,
                "resources_used": {
                    "instructions": result.instructions,
                    "time_ms": result.execution_time_ms,
                    "compile_time_ms": result.compile_time_ms,
                },
                "compilation_note": result.compilation_note,
                "refund_usd": result.refund_usd,
            }
        });

        let args_json = serde_json::to_string(&args).context("Failed to serialize args")?;
        info!("📤 resolve_execution args (1-call flow, with output): size={} bytes", args_json.len());

        info!("   Args preview (first 500 bytes): {}", head(&args_json, 500));

        // Send transaction
        info!("🔗 Sending resolve_execution transaction:");
        info!("   Contract: {}", self.contract_id);
        info!("   Signer: {}", self.signer.account_id);
        info!("   Method: resolve_execution");
        info!("   Gas: 300 TGas");

        let outcome = self
            .call_contract_method(
                "resolve_execution",
                args_json.into_bytes(),
                300_000_000_000_000, // 300 TGas (increased for yield resume)
                0,                    // No attached deposit
            )
            .await
            .context("Failed to call resolve_execution")?;

        info!("✅ Transaction outcome status: {:?}", outcome.status);
        info!("   Transaction ID: {}", outcome.transaction_outcome.id);
        info!("   Receipt outcomes: {}", outcome.receipts_outcome.len());

        // Log receipt details for debugging
        for (i, receipt) in outcome.receipts_outcome.iter().enumerate() {
            info!("   Receipt #{}: executor={}, logs={}",
                i, receipt.outcome.executor_id, receipt.outcome.logs.len());
            for (j, log) in receipt.outcome.logs.iter().enumerate() {
                info!("      Log #{}: {}", j, log);
            }
        }

        Self::require_taken("resolve_execution", &outcome)?;

        // Return transaction hash and outcome with receipt logs
        // Note: The estimated_cost is in the resolve_execution receipt logs
        let tx_hash = format!("{}", outcome.transaction_outcome.id);
        Ok((tx_hash, outcome))
    }
    /// Call a method of any contract, signed by this client's signer, and
    /// follow the transaction for `follow` rather than [`Self::TX_FOLLOW`]:
    /// for a call no yield is waiting on (the worker's registration), where
    /// the caller would rather hear early that the transaction did not land.
    /// Returns the outcome once the transaction executed, whatever its status.
    pub async fn call_contract_within(
        &self,
        contract_id: &AccountId,
        method_name: &str,
        args: Vec<u8>,
        gas: u64,
        deposit: u128,
        follow: std::time::Duration,
    ) -> Result<FinalExecutionOutcomeView> {
        self.call_contract_method_internal(contract_id, method_name, args, gas, deposit, follow).await
    }

    /// Call a contract method (internal - uses default contract_id)
    async fn call_contract_method(
        &self,
        method_name: &str,
        args: Vec<u8>,
        gas: u64,
        deposit: u128,
    ) -> Result<FinalExecutionOutcomeView> {
        self.call_contract_method_internal(&self.contract_id, method_name, args, gas, deposit, Self::TX_FOLLOW).await
    }

    /// Call a contract method (internal implementation)
    ///
    /// The block hash is read before the nonce lock; number, signature and
    /// the first send happen under it ([`Self::sign_and_send_once`]); the
    /// follow runs without it. A nonce refusal of a transaction the chain does
    /// not know — our counter was behind the chain's — moves the counter up
    /// and signs ONCE more; the refused transaction can never execute (its
    /// nonce is not above the chain's), so the repeat is one transaction, not
    /// two.
    async fn call_contract_method_internal(
        &self,
        contract_id: &AccountId,
        method_name: &str,
        args: Vec<u8>,
        gas: u64,
        deposit: u128,
        follow: std::time::Duration,
    ) -> Result<FinalExecutionOutcomeView> {
        let block_hash = self.final_block_hash().await?;
        let actions = vec![Action::FunctionCall(Box::new(FunctionCallAction {
            method_name: method_name.to_string(),
            args,
            gas: Gas::from_gas(gas),
            deposit: Balance::from_yoctonear(deposit),
        }))];

        let (signed, first) = self.sign_and_send_once(contract_id, actions.clone(), block_hash, None).await?;
        let hash = signed.get_hash();
        let sender = self.signer.account_id.clone();
        match self.send_and_follow_first(signed, first, follow).await {
            Ok(outcome) => Ok(outcome),
            Err(e) => match e.downcast_ref::<SendRefused>().and_then(|r| r.ak_nonce) {
                Some(ak_nonce) => {
                    warn!(
                        "Transaction {} was refused for its nonce (the chain is at {}); signing {} once more",
                        hash, ak_nonce, method_name
                    );
                    let (signed, first) = self.sign_and_send_once(contract_id, actions, block_hash, Some(ak_nonce)).await?;
                    let second = self.send_and_follow_first(signed, first, follow).await;
                    // The verdict that replaced the first transaction can be
                    // wrong in one way: it was ours, in a block a lagging node
                    // had not seen. Then the second one finds the contract's
                    // yield gone — it was resumed by the first — and reporting
                    // THAT would count an accepted top-up or close as refused.
                    // A second that the contract did not take for a gone yield,
                    // or that failed to send, is checked against the first: if
                    // the first executed after all, its outcome is the answer.
                    let first_resumed_it = match &second {
                        Ok(outcome) => matches!(
                            Self::require_taken(method_name, outcome),
                            Err(ChainRefused { reason: Refusal::NoYield(_), .. })
                        ),
                        Err(_) => true,
                    };
                    if first_resumed_it {
                        if let Some(outcome) = self.look_executed(hash, &sender).await {
                            warn!(
                                "Transaction {} had executed after all; its replacement is disregarded and its own outcome is the answer",
                                hash
                            );
                            return Ok(outcome);
                        }
                    }
                    second
                }
                None => Err(e),
            },
        }
    }

    async fn send_and_follow_first(
        &self,
        signed: near_primitives::transaction::SignedTransaction,
        first: Sent,
        follow: std::time::Duration,
    ) -> Result<FinalExecutionOutcomeView> {
        let hash = signed.get_hash();
        let outcome = self.follow_within(signed, FirstRound::Sent(first), follow, Self::TX_POLL_PAUSE).await?;
        debug!("Transaction executed: {:?}", hash);
        Ok(outcome)
    }

    /// The hash of a final block, for a transaction to be signed against.
    async fn final_block_hash(&self) -> Result<near_primitives::hash::CryptoHash> {
        let block_query = methods::block::RpcBlockRequest {
            block_reference: BlockReference::Finality(Finality::Final),
        };
        let block = tokio::time::timeout(Self::RPC_TIMEOUT, self.rpc(block_query))
            .await
            .context("NEAR RPC block query timed out")?
            .context("Failed to query block")?;
        Ok(block.header.hash)
    }

    /// The signer's key nonce as the chain has it, for seeding the counter.
    async fn access_key_nonce(&self) -> Result<u64> {
        let access_key_query = methods::query::RpcQueryRequest {
            block_reference: BlockReference::Finality(Finality::Final),
            request: near_primitives::views::QueryRequest::ViewAccessKey {
                account_id: self.signer.account_id.clone(),
                public_key: self.signer.public_key(),
            },
        };
        let access_key_response = tokio::time::timeout(Self::RPC_TIMEOUT, self.rpc(access_key_query))
            .await
            .context("NEAR RPC access key query timed out")?
            .context("Failed to query access key")?;
        match access_key_response.kind {
            near_jsonrpc_primitives::types::query::QueryResponseKind::AccessKey(access_key) => Ok(access_key.nonce),
            _ => anyhow::bail!("Unexpected query response"),
        }
    }

    /// Take the next nonce, sign, and send once — all under the nonce lock, so
    /// that two signers never share a number and reach the node in nonce
    /// order (B with N+2 landing before A with N+1 would refuse A). The lock
    /// covers one `send_tx` without waiting, not the follow. `reseed_from` is
    /// the chain's `ak_nonce` from a refusal: the counter moves up to it,
    /// never down. The first send's own nonce refusal moves it up the same
    /// way, here, before the next signer takes a number.
    async fn sign_and_send_once(
        &self,
        receiver_id: &AccountId,
        actions: Vec<Action>,
        block_hash: near_primitives::hash::CryptoHash,
        reseed_from: Option<u64>,
    ) -> Result<(near_primitives::transaction::SignedTransaction, Sent)> {
        let mut slot = self.nonce.lock().await;
        if let Some(ak_nonce) = reseed_from {
            *slot = Some(slot.map_or(ak_nonce, |n| n.max(ak_nonce)));
        }
        let last = match *slot {
            Some(n) => n,
            None => self.access_key_nonce().await?,
        };
        let nonce = last + 1;
        *slot = Some(nonce);

        let transaction = Transaction::V0(TransactionV0 {
            signer_id: self.signer.account_id.clone(),
            public_key: self.signer.public_key(),
            nonce,
            receiver_id: receiver_id.clone(),
            block_hash,
            actions,
        });
        let signature = self.signer.sign(transaction.get_hash_and_size().0.as_ref());
        let signed = near_primitives::transaction::SignedTransaction::new(signature, transaction);
        debug!("Sending transaction {:?} (nonce {})", signed.get_hash(), nonce);
        let sent = self.send_once(&signed, Self::RPC_TIMEOUT).await;
        match &sent {
            Sent::Refused(SendRefusal { ak_nonce: Some(ak_nonce), .. }) => {
                *slot = Some(slot.map_or(*ak_nonce, |n| n.max(*ak_nonce)));
            }
            // The counter is above the chain's bound: it was seeded or moved
            // up from an `ak_nonce` the chain never had — an RPC that lied, or
            // broke. The counter only ever moves up, so without this it would
            // stay wrong until a restart and every signature would be refused.
            // Dropped, it is seeded from the chain again by the next signer.
            Sent::Refused(SendRefusal { nonce_too_large: true, .. }) => {
                warn!(
                    "Transaction {} refused: nonce {} is above the chain's bound; the nonce counter is dropped and reseeded from the chain",
                    signed.get_hash(), nonce
                );
                *slot = None;
            }
            _ => {}
        }
        Ok((signed, sent))
    }

    /// Resume a TopUp yield promise
    ///
    /// # Arguments
    /// * `data_id` - CryptoHash from the yield promise (hex encoded)
    /// * `new_encrypted_data` - New encrypted secret with updated balance (base64)
    ///
    /// # Returns
    /// * `Ok(tx_hash)` - Transaction hash
    pub async fn resume_topup(
        &self,
        data_id: &str,
        new_encrypted_data: &str,
    ) -> Result<String> {
        info!("📤 Resuming TopUp: data_id={}", data_id);

        // Build TopUpResult::Success
        let args = json!({
            "data_id": data_id,
            "result": {
                "Success": {
                    "new_encrypted_data": new_encrypted_data
                }
            }
        });

        let args_json = serde_json::to_string(&args)
            .context("Failed to serialize resume_topup args")?;

        let outcome = self
            .call_contract_method(
                "resume_topup",
                args_json.into_bytes(),
                100_000_000_000_000, // 100 TGas
                0,                    // No deposit
            )
            .await
            .context("Failed to call resume_topup")?;
        Self::require_taken("resume_topup", &outcome)?;

        let tx_hash = format!("{}", outcome.transaction_outcome.id);
        info!("✅ TopUp resumed: data_id={} tx={}", data_id, tx_hash);

        Ok(tx_hash)
    }

    /// Resume a TopUp yield promise with error
    ///
    /// # Arguments
    /// * `data_id` - CryptoHash from the yield promise (hex encoded)
    /// * `error_message` - Error message
    ///
    /// # Returns
    /// * `Ok(tx_hash)` - Transaction hash
    pub async fn resume_topup_error(
        &self,
        data_id: &str,
        error_message: &str,
    ) -> Result<String> {
        let error_message = &bounded_reason(error_message);
        info!("📤 Resuming TopUp with error: data_id={} error={}", data_id, error_message);

        // Build TopUpResult::Error
        let args = json!({
            "data_id": data_id,
            "result": {
                "Error": {
                    "message": error_message
                }
            }
        });

        let args_json = serde_json::to_string(&args)
            .context("Failed to serialize resume_topup args")?;

        let outcome = self
            .call_contract_method(
                "resume_topup",
                args_json.into_bytes(),
                100_000_000_000_000, // 100 TGas
                0,                    // No deposit
            )
            .await
            .context("Failed to call resume_topup")?;
        Self::require_taken("resume_topup", &outcome)?;

        let tx_hash = format!("{}", outcome.transaction_outcome.id);
        info!("✅ TopUp error resumed: data_id={} tx={}", data_id, tx_hash);

        Ok(tx_hash)
    }

    /// Resume a DeletePaymentKey yield promise with success
    ///
    /// Called after successfully deleting the payment key from coordinator PostgreSQL.
    ///
    /// # Arguments
    /// * `data_id` - CryptoHash from the yield promise (hex encoded)
    ///
    /// # Returns
    /// * `Ok(tx_hash)` - Transaction hash
    pub async fn resume_delete_payment_key(&self, data_id: &str) -> Result<String> {
        info!("📤 Resuming DeletePaymentKey: data_id={}", data_id);

        // Build DeletePaymentKeyResult::Success
        let args = json!({
            "data_id": data_id,
            "result": "Success"
        });

        let args_json = serde_json::to_string(&args)
            .context("Failed to serialize resume_delete_payment_key args")?;

        let outcome = self
            .call_contract_method(
                "resume_delete_payment_key",
                args_json.into_bytes(),
                100_000_000_000_000, // 100 TGas
                0,                    // No deposit
            )
            .await
            .context("Failed to call resume_delete_payment_key")?;
        Self::require_taken("resume_delete_payment_key", &outcome)?;

        let tx_hash = format!("{}", outcome.transaction_outcome.id);
        info!("✅ DeletePaymentKey resumed: data_id={} tx={}", data_id, tx_hash);

        Ok(tx_hash)
    }

    /// Resume a payment-key refund claim with the coordinator's quote.
    ///
    /// Through `resume_delete_payment_key`, the method the worker's access key
    /// is scoped to: the contract's three payment-key yields (delete, close,
    /// refund) all take `DeletePaymentKeyResult`, and the refund callback
    /// reads the `Refund` variant. `amount` is a decimal string of stablecoin
    /// minimal units; the contract pays at most its own cap of it.
    ///
    /// # Returns
    /// * `Ok(tx_hash)` - Transaction hash
    pub async fn resume_payment_key_refund(&self, data_id: &str, amount: &str) -> Result<String> {
        info!("📤 Resuming PaymentKeyRefund: data_id={} amount={}", data_id, amount);

        let args = json!({
            "data_id": data_id,
            "result": {
                "Refund": {
                    "amount": amount
                }
            }
        });

        let args_json = serde_json::to_string(&args)
            .context("Failed to serialize resume_delete_payment_key args")?;

        let outcome = self
            .call_contract_method(
                "resume_delete_payment_key",
                args_json.into_bytes(),
                100_000_000_000_000, // 100 TGas
                0,                    // No deposit
            )
            .await
            .context("Failed to call resume_delete_payment_key (refund)")?;
        Self::require_taken("resume_delete_payment_key", &outcome)?;

        let tx_hash = format!("{}", outcome.transaction_outcome.id);
        info!("✅ PaymentKeyRefund resumed: data_id={} amount={} tx={}", data_id, amount, tx_hash);

        Ok(tx_hash)
    }

    /// Resume a DeletePaymentKey yield promise with error
    ///
    /// # Arguments
    /// * `data_id` - CryptoHash from the yield promise (hex encoded)
    /// * `error_message` - Error message
    ///
    /// # Returns
    /// * `Ok(tx_hash)` - Transaction hash
    pub async fn resume_delete_payment_key_error(
        &self,
        data_id: &str,
        error_message: &str,
    ) -> Result<String> {
        let error_message = &bounded_reason(error_message);
        info!(
            "📤 Resuming DeletePaymentKey with error: data_id={} error={}",
            data_id, error_message
        );

        // Build DeletePaymentKeyResult::Error
        let args = json!({
            "data_id": data_id,
            "result": {
                "Error": {
                    "message": error_message
                }
            }
        });

        let args_json = serde_json::to_string(&args)
            .context("Failed to serialize resume_delete_payment_key args")?;

        let outcome = self
            .call_contract_method(
                "resume_delete_payment_key",
                args_json.into_bytes(),
                100_000_000_000_000, // 100 TGas
                0,                    // No deposit
            )
            .await
            .context("Failed to call resume_delete_payment_key")?;
        Self::require_taken("resume_delete_payment_key", &outcome)?;

        let tx_hash = format!("{}", outcome.transaction_outcome.id);
        info!(
            "✅ DeletePaymentKey error resumed: data_id={} tx={}",
            data_id, tx_hash
        );

        Ok(tx_hash)
    }

    /// Fetch project info from contract by project_id
    ///
    /// Returns project with active version info (repo, commit, build_target)
    /// Used for HTTPS API calls where coordinator passes project_id instead of code_source
    pub async fn fetch_project(&self, project_id: &str) -> Result<Option<ProjectInfo>> {
        info!("📦 Fetching project from contract: {}", project_id);

        let request = methods::query::RpcQueryRequest {
            block_reference: BlockReference::Finality(Finality::Final),
            request: near_primitives::views::QueryRequest::CallFunction {
                account_id: self.contract_id.clone(),
                method_name: "get_project".to_string(),
                args: json!({ "project_id": project_id }).to_string().into_bytes().into(),
            },
        };

        let response = tokio::time::timeout(Self::RPC_TIMEOUT, self.rpc(request))
            .await
            .context("NEAR RPC get_project timed out")?
            .context("Failed to call get_project")?;

        if let near_jsonrpc_primitives::types::query::QueryResponseKind::CallResult(result) = response.kind {
            let Some(project) = view_or_none::<ProjectInfo>(&result.result).context(UnreadableView("get_project"))? else {
                debug!("Project not found: {}", project_id);
                return Ok(None);
            };

            info!("✅ Project found: {} (active_version: {})", project.project_id, project.active_version);
            Ok(Some(project))
        } else {
            return Err(anyhow::Error::new(UnreadableView("get_project")));
        }
    }

    /// `get_request(request_id)` at the final block: the request the contract
    /// holds as pending under that id, as JSON, or `None` when it holds none
    /// (resolved, timed out and refunded, or never made).
    pub async fn fetch_pending_request(&self, request_id: u64) -> Result<Option<serde_json::Value>> {
        let request = methods::query::RpcQueryRequest {
            block_reference: BlockReference::Finality(Finality::Final),
            request: near_primitives::views::QueryRequest::CallFunction {
                account_id: self.contract_id.clone(),
                method_name: "get_request".to_string(),
                args: json!({ "request_id": request_id }).to_string().into_bytes().into(),
            },
        };

        let response = tokio::time::timeout(Self::RPC_TIMEOUT, self.rpc(request))
            .await
            .context("NEAR RPC get_request timed out")?
            .context("Failed to call get_request")?;

        match response.kind {
            near_jsonrpc_primitives::types::query::QueryResponseKind::CallResult(result) => {
                view_or_none::<serde_json::Value>(&result.result).context(UnreadableView("get_request"))
            }
            _ => Err(anyhow::Error::new(UnreadableView("get_request"))),
        }
    }

    /// `hos_agent_status(extension)` on an Agent Connect asset account.
    ///
    /// Read from the CHAIN rather than taken from the task: the value decides an
    /// identity — whether this job may run under the asset account's name —
    /// and a value supplied by whoever queued the job would let the asker
    /// pick it. The verdict on the answer is
    /// `shared_tee_helpers::hos::assess_binding`, shared with the
    /// coordinator so the two cannot read the same response differently.
    pub async fn fetch_hos_agent_status(
        &self,
        asset_account_id: &str,
        executor_account_id: &str,
    ) -> Result<shared_tee_helpers::hos::AgentStatusView> {
        let asset: AccountId = asset_account_id
            .parse()
            .with_context(|| format!("Invalid asset account id: {}", asset_account_id))?;

        let request = methods::query::RpcQueryRequest {
            block_reference: BlockReference::Finality(Finality::Final),
            request: near_primitives::views::QueryRequest::CallFunction {
                account_id: asset,
                method_name: "hos_agent_status".to_string(),
                args: json!({ "extension": executor_account_id })
                    .to_string()
                    .into_bytes()
                    .into(),
            },
        };

        let response = tokio::time::timeout(Self::RPC_TIMEOUT, self.rpc(request))
            .await
            .context("NEAR RPC hos_agent_status timed out")?
            .context("Failed to call hos_agent_status")?;

        if let near_jsonrpc_primitives::types::query::QueryResponseKind::CallResult(result) =
            response.kind
        {
            serde_json::from_slice(&result.result)
                .context("Failed to parse hos_agent_status response")
        } else {
            anyhow::bail!("Unexpected response kind from hos_agent_status");
        }
    }

    /// `w_is_extension_enabled(executor)` on a personal_account-bound account —
    /// the membership half of that mode's evidence; the other half is
    /// [`Self::fetch_code_hash`]. Same chain-not-task rationale as
    /// [`Self::fetch_hos_agent_status`].
    pub async fn fetch_extension_enabled(
        &self,
        account_id: &str,
        executor_account_id: &str,
    ) -> Result<bool> {
        let account: AccountId = account_id
            .parse()
            .with_context(|| format!("Invalid account id: {}", account_id))?;

        let request = methods::query::RpcQueryRequest {
            block_reference: BlockReference::Finality(Finality::Final),
            request: near_primitives::views::QueryRequest::CallFunction {
                account_id: account,
                method_name: "w_is_extension_enabled".to_string(),
                args: json!({ "account_id": executor_account_id })
                    .to_string()
                    .into_bytes()
                    .into(),
            },
        };

        let response = tokio::time::timeout(Self::RPC_TIMEOUT, self.rpc(request))
            .await
            .context("NEAR RPC w_is_extension_enabled timed out")?
            .context("Failed to call w_is_extension_enabled")?;

        if let near_jsonrpc_primitives::types::query::QueryResponseKind::CallResult(result) =
            response.kind
        {
            serde_json::from_slice(&result.result)
                .context("Failed to parse w_is_extension_enabled response")
        } else {
            anyhow::bail!("Unexpected response kind from w_is_extension_enabled");
        }
    }

    /// The hash of the code the account RUNS, raw 32 bytes: `code_hash` for
    /// an inline deploy, `global_contract_hash` for a NEP-591 global
    /// reference (the recommended install path, where `code_hash` stays at
    /// the zero sentinel). Raw JSON-RPC on purpose: the typed `AccountView`
    /// of this near-primitives has no NEP-591 field and would silently drop
    /// it — refusing every properly installed wallet. An account that does
    /// not exist is an error; an account with NO code answers all-zeros —
    /// both directions end in refusal at the caller.
    pub async fn fetch_code_hash(&self, account_id: &str) -> Result<[u8; 32]> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": "view_account",
            "method": "query",
            "params": {
                "request_type": "view_account",
                "finality": "final",
                "account_id": account_id,
            },
        });
        // The timeout covers the BODY too. Wrapping `send()` alone bounds the
        // headers and leaves the read after them unbounded, so an RPC that
        // answers and then stalls holds the job forever — the one failure a
        // timeout is there to prevent.
        let resp: serde_json::Value = tokio::time::timeout(Self::RPC_TIMEOUT, async {
            self.http
                .post(&self.rpc_url)
                .json(&body)
                .send()
                .await
                .with_context(|| format!("Failed to view account {}", account_id))?
                .json::<serde_json::Value>()
                .await
                .context("view_account response is not JSON")
        })
        .await
        .context("NEAR RPC view_account timed out")??;

        if let Some(err) = resp.get("error") {
            anyhow::bail!("view_account({}) RPC error: {}", account_id, err);
        }
        let code_hash = resp["result"]["code_hash"].as_str();
        let global = resp["result"]["global_contract_hash"].as_str();
        if code_hash.is_none() && global.is_none() {
            anyhow::bail!("Missing code_hash in view_account for {}", account_id);
        }
        let effective =
            shared_tee_helpers::binding::effective_code_hash_b58(code_hash, global)
                .unwrap_or_else(|| {
                    shared_tee_helpers::binding::NO_CODE_HASH_B58.to_string()
                });
        shared_tee_helpers::binding::parse_code_hash_base58(&effective)
            .with_context(|| format!("Unparseable code hash '{}' for {}", effective, account_id))
    }

    /// Fetch project version (code source) from contract
    pub async fn fetch_project_version(&self, project_id: &str, version_key: &str) -> Result<Option<VersionView>> {
        info!("📦 Fetching project version: {} @ {}", project_id, version_key);

        let request = methods::query::RpcQueryRequest {
            block_reference: BlockReference::Finality(Finality::Final),
            request: near_primitives::views::QueryRequest::CallFunction {
                account_id: self.contract_id.clone(),
                method_name: "get_version".to_string(),
                args: json!({
                    "project_id": project_id,
                    "version_key": version_key
                }).to_string().into_bytes().into(),
            },
        };

        let response = tokio::time::timeout(Self::RPC_TIMEOUT, self.rpc(request))
            .await
            .context("NEAR RPC get_version timed out")?
            .context("Failed to call get_version")?;

        if let near_jsonrpc_primitives::types::query::QueryResponseKind::CallResult(result) = response.kind {
            let Some(version_view) = view_or_none::<VersionView>(&result.result).context(UnreadableView("get_version"))? else {
                debug!("Project version not found: {} @ {}", project_id, version_key);
                return Ok(None);
            };

            info!("✅ Project version found: source={:?}", version_view.source);
            Ok(Some(version_view))
        } else {
            return Err(anyhow::Error::new(UnreadableView("get_version")));
        }
    }
}

/// The contract answered a view with something that is not its answer's
/// shape. Unlike an RPC that did not answer, asking again gets the same bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadableView(pub &'static str);

impl std::fmt::Display for UnreadableView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the contract's answer to {} could not be read", self.0)
    }
}

impl std::error::Error for UnreadableView {}

/// A view's answer that is `Option<T>` on the contract: no bytes and `null`
/// are both "none" — the contract answers a missing project or version with
/// `null` — and only bytes that are neither `null` nor a `T` are an error.
fn view_or_none<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<Option<T>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice::<Option<T>>(bytes)
}

/// Project info from contract
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProjectInfo {
    pub uuid: String,
    pub owner: String,
    pub name: String,
    pub project_id: String,
    pub active_version: String,
}

/// Version view from contract (matches contract's VersionView)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VersionView {
    pub wasm_hash: String,
    pub source: ContractCodeSource,
    pub added_at: u64,
    pub is_active: bool,
}

/// Code source from contract (matches contract's CodeSource enum)
/// Uses serde default (externally tagged) to match NEAR SDK serialization:
/// {"GitHub": {"repo": "...", "commit": "...", "build_target": "..."}}
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ContractCodeSource {
    GitHub {
        repo: String,
        commit: String,
        build_target: Option<String>,
    },
    WasmUrl {
        url: String,
        hash: String,
        build_target: Option<String>,
    },
}

/// The most of an error message that fits the 1-call flow's 1024-byte
/// payload beside its JSON envelope.
const MAX_ERROR_SIZE: usize = 512;

/// An error message cut to fit the chain, saying it was cut. Cut on a
/// character boundary: the text is whatever a guest or a refusal wrote,
/// multi-byte letters included, and a byte index inside one of them is a
/// panic — in the worker's own loop, which ends the process.
fn truncate_error_for_chain(error_msg: &str) -> String {
    format!(
        "{}... (truncated, original size: {} bytes)",
        head(error_msg, MAX_ERROR_SIZE),
        error_msg.len()
    )
}

/// The first `max` bytes of `s`, never cutting a character: every preview of
/// text this worker did not write — a guest's output, a contract's log, an
/// RPC body — goes through here rather than through `&s[..n]`.
pub(crate) fn head(s: &str, max: usize) -> &str {
    &s[..s.floor_char_boundary(max)]
}


/// The name of a transaction RPC error, without its text.
fn tx_error_name(e: &near_jsonrpc_primitives::types::transactions::RpcTransactionError) -> &'static str {
    use near_jsonrpc_primitives::types::transactions::RpcTransactionError as E;
    match e {
        E::InvalidTransaction { .. } => "INVALID_TRANSACTION",
        E::DoesNotTrackShard => "DOES_NOT_TRACK_SHARD",
        E::RequestRouted { .. } => "REQUEST_ROUTED",
        E::UnknownTransaction { .. } => "UNKNOWN_TRANSACTION",
        E::InternalError { .. } => "INTERNAL_ERROR",
        E::TimeoutError => "TIMEOUT_ERROR",
    }
}

#[cfg(test)]
mod text_this_worker_did_not_write_is_cut_on_a_character_boundary {
    use super::{head, truncate_error_for_chain, MAX_ERROR_SIZE};

    #[test]
    fn a_multibyte_error_straddling_the_limit_does_not_panic() {
        // 600 two-byte letters: byte 512 falls inside the 257th.
        let msg = "ж".repeat(600);
        let cut = truncate_error_for_chain(&msg);
        assert!(cut.ends_with("(truncated, original size: 1200 bytes)"), "{cut}");
        assert!(cut.starts_with(&"ж".repeat(256)) && !cut.starts_with(&"ж".repeat(257)));
        let payload = cut.len() - "... (truncated, original size: 1200 bytes)".len();
        assert!(payload <= MAX_ERROR_SIZE);
    }

    #[test]
    fn head_never_splits_a_character() {
        assert_eq!(head("abc", 10), "abc");
        assert_eq!(head("abcdef", 3), "abc");
        assert_eq!(head("жж", 1), "");
        assert_eq!(head("жж", 2), "ж");
        assert_eq!(head("жж", 3), "ж");
        assert_eq!(head("", 5), "");
    }
}

#[cfg(test)]
mod only_a_committed_receipt_says_what_was_charged {
    use super::NearClient;
    use near_primitives::views::FinalExecutionOutcomeView;
    use serde_json::{json, Value};

    const CONTRACT: &str = "outlayer.testnet";
    /// 32 zero bytes, base58.
    const ZERO_HASH: &str = "11111111111111111111111111111111";

    fn committed() -> Value {
        json!({ "SuccessValue": "" })
    }

    fn panicked() -> Value {
        json!({ "Failure": { "ActionError": { "index": 0, "kind": {
            "FunctionCallError": { "ExecutionError": "Smart contract panicked: after the log" } } } } })
    }

    fn receipt(executor: &str, status: Value, logs: &[&str]) -> Value {
        json!({
            "proof": [], "block_hash": ZERO_HASH, "id": ZERO_HASH,
            "outcome": {
                "logs": logs, "receipt_ids": [], "gas_burnt": 0, "tokens_burnt": "0",
                "executor_id": executor, "status": status,
                "metadata": { "version": 1, "gas_profile": null }
            }
        })
    }

    /// The worker's own transaction to the contract, as the RPC's `tx` answers it.
    fn outcome(receipts: Vec<Value>) -> FinalExecutionOutcomeView {
        serde_json::from_value(json!({
            "status": { "SuccessValue": "" },
            "transaction": {
                "signer_id": "worker.testnet",
                "public_key": format!("ed25519:{ZERO_HASH}"),
                "nonce": 1,
                "receiver_id": CONTRACT,
                "actions": [],
                "signature": format!("ed25519:{}", "1".repeat(64)),
                "hash": ZERO_HASH
            },
            "transaction_outcome": receipt("worker.testnet", json!({ "SuccessReceiptId": ZERO_HASH }), &[]),
            "receipts_outcome": receipts
        }))
        .expect("the outcome must parse as the RPC serves it")
    }

    #[test]
    fn a_failed_receipts_charge_is_not_read_and_the_committed_one_is() {
        let o = outcome(vec![
            receipt(CONTRACT, panicked(), &["[[yNEAR charged: \"999000\"]]"]),
            receipt(CONTRACT, committed(), &["[[yNEAR charged: \"123000\"]]"]),
        ]);
        assert_eq!(NearClient::extract_payment_from_logs(&o), 123_000);
    }

    #[test]
    fn a_charge_only_in_a_failed_receipt_reads_as_nothing_charged() {
        let o = outcome(vec![receipt(CONTRACT, panicked(), &["[[yNEAR charged: \"999000\"]]"])]);
        assert_eq!(NearClient::extract_payment_from_logs(&o), 0);
    }
}

#[cfg(test)]
mod only_a_taken_transaction_is_reported_as_done {
    //! A late resume executes and settles nothing: the yield timed out and the
    //! chain already refunded. Reported as done, it would credit a refunded
    //! top-up (refund + balance) and write earnings for a refunded execution.
    use super::NearClient;
    use near_primitives::views::FinalExecutionOutcomeView;
    use serde_json::{json, Value};

    const CONTRACT: &str = "outlayer.testnet";
    /// 32 zero bytes, base58.
    const ZERO_HASH: &str = "11111111111111111111111111111111";
    const DATA_ID: &str = "ab12";

    fn receipt(executor: &str, logs: &[&str]) -> Value {
        json!({
            "proof": [], "block_hash": ZERO_HASH, "id": ZERO_HASH,
            "outcome": {
                "logs": logs, "receipt_ids": [], "gas_burnt": 0, "tokens_burnt": "0",
                "executor_id": executor, "status": { "SuccessValue": "" },
                "metadata": { "version": 1, "gas_profile": null }
            }
        })
    }

    fn outcome(status: Value, receipts: Vec<Value>) -> FinalExecutionOutcomeView {
        serde_json::from_value(json!({
            "status": status,
            "transaction": {
                "signer_id": "worker.testnet",
                "public_key": format!("ed25519:{ZERO_HASH}"),
                "nonce": 1,
                "receiver_id": CONTRACT,
                "actions": [],
                "signature": format!("ed25519:{}", "1".repeat(64)),
                "hash": ZERO_HASH
            },
            "transaction_outcome": receipt("worker.testnet", &[]),
            "receipts_outcome": receipts
        }))
        .expect("the outcome must parse as the RPC serves it")
    }

    fn succeeded(logs: &[&str]) -> FinalExecutionOutcomeView {
        outcome(json!({ "SuccessValue": "" }), vec![receipt(CONTRACT, logs)])
    }

    fn refusal(o: &FinalExecutionOutcomeView) -> String {
        NearClient::require_taken("resume_topup", o)
            .expect_err("the chain did not take this transaction")
            .to_string()
    }

    #[test]
    fn a_resume_the_contract_delivered_is_taken() {
        let log = format!("TopUp yield resumed: data_id={DATA_ID}");
        assert!(NearClient::require_taken("resume_topup", &succeeded(&[&log])).is_ok());
    }

    #[test]
    fn a_top_up_resume_that_found_no_yield_is_refused() {
        let log = format!("TopUp yield resume failed (timeout?): data_id={DATA_ID}");
        assert!(refusal(&succeeded(&[&log])).contains("no yield to resume"));
    }

    #[test]
    fn a_delete_resume_that_found_no_yield_is_refused() {
        let log = format!("DeletePaymentKey yield resume failed (timeout?): data_id={DATA_ID}");
        assert!(refusal(&succeeded(&[&log])).contains("no yield to resume"));
    }

    #[test]
    fn a_failed_transaction_is_refused_with_the_contracts_reason() {
        let o = outcome(
            json!({ "Failure": { "ActionError": { "index": 0, "kind": {
                "FunctionCallError": { "ExecutionError": "Smart contract panicked: Execution request not found" } } } } }),
            vec![receipt(CONTRACT, &[])],
        );
        assert!(refusal(&o).contains("Execution request not found"));
    }

    /// The contract that panics on a gone yield is told apart the same way.
    #[test]
    fn a_resume_the_contract_panicked_on_for_no_yield_is_a_gone_yield() {
        let o = outcome(
            json!({ "Failure": { "ActionError": { "index": 0, "kind": {
                "FunctionCallError": { "ExecutionError": format!(
                    "Smart contract panicked: TopUp yield resume failed: no yield for data_id={DATA_ID} (timed out and refunded, or already resumed)"
                ) } } } } }),
            vec![receipt(CONTRACT, &[])],
        );
        let refused = NearClient::require_taken("resume_topup", &o).unwrap_err();
        assert!(matches!(refused.reason, super::Refusal::NoYield(_)), "{refused}");
    }

    /// The outcome testnet returned for a second `resume_topup` of a yield the
    /// worker had already resumed (tx in the file): the contract's panic, read
    /// as a gone yield.
    #[test]
    fn the_chains_own_answer_to_a_resume_with_no_yield_is_a_gone_yield() {
        let o: FinalExecutionOutcomeView =
            serde_json::from_str(include_str!("testdata/resume_topup_no_yield_testnet.json")).unwrap();
        let refused = NearClient::require_taken("resume_topup", &o).unwrap_err();
        assert!(matches!(refused.reason, super::Refusal::NoYield(_)), "{refused}");
    }

    #[test]
    fn an_unfinished_transaction_is_refused() {
        assert!(refusal(&outcome(json!("Started"), vec![])).contains("not finished"));
    }

    /// The marker is read only from the contract's own receipts and only at
    /// the start of a log: anything else may carry text a caller wrote.
    #[test]
    fn a_marker_outside_the_contracts_own_log_start_is_not_a_refusal() {
        let quoted = format!("note: TopUp yield resume failed (timeout?): data_id={DATA_ID}");
        let elsewhere = format!("TopUp yield resume failed (timeout?): data_id={DATA_ID}");
        let o = outcome(
            json!({ "SuccessValue": "" }),
            vec![receipt(CONTRACT, &[&quoted]), receipt("someone.testnet", &[&elsewhere])],
        );
        assert!(NearClient::require_taken("resume_topup", &o).is_ok());
    }

    /// The TopUp handler tells a gone yield from any other failure through the
    /// context `process_topup_task` wraps around it.
    #[test]
    fn a_refusal_is_still_told_apart_under_its_context() {
        let log = format!("TopUp yield resume failed (timeout?): data_id={DATA_ID}");
        let refused = NearClient::require_taken("resume_topup", &succeeded(&[&log])).unwrap_err();
        let e = anyhow::Error::from(refused).context("Failed to resume TopUp on contract");
        assert!(matches!(
            e.downcast_ref::<super::ChainRefused>().map(|r| &r.reason),
            Some(super::Refusal::NoYield(_))
        ));
    }

    /// Every send of a method that settles a yield is followed by the check
    /// naming it. A new send of one of these, or a new settling method, is
    /// added here with its check.
    #[test]
    fn every_settling_send_is_checked() {
        let src = include_str!("near_client.rs");
        let (src, _) = src.split_once("#[cfg(test)]").expect("tests sit last");
        for method in ["resume_topup", "resume_delete_payment_key", "resolve_execution", "submit_execution_output_and_resolve"] {
            let sends = src.lines().filter(|l| l.trim() == format!("\"{method}\",")).count();
            let checks = src.matches(&format!("require_taken(\"{method}\"")).count();
            assert!(sends > 0, "{method} is no longer sent from here; update this list");
            assert_eq!(sends, checks, "every send of {method} must be followed by require_taken");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use near_crypto::SecretKey;

    /// A JSON-RPC node that answers each method from its own script, one entry
    /// per request (the last entry repeats), and counts the requests.
    fn scripted_rpc(
        send_tx: Vec<String>,
        tx: Vec<String>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<(u32, u32)>>) {
        let (url, counts, _) = scripted_node(send_tx, tx, 0);
        (url, counts)
    }

    type Nonces = std::sync::Arc<std::sync::Mutex<Vec<u64>>>;

    /// `scripted_rpc` that also answers `query` (the signer's access key at
    /// `access_key_nonce`) and `block` (a real final block), and records the
    /// nonce of every transaction sent, in the order the node received them.
    /// An answer starting with `RAW:` is written as the whole HTTP response.
    fn scripted_node(
        send_tx: Vec<String>,
        tx: Vec<String>,
        access_key_nonce: u64,
    ) -> (String, std::sync::Arc<std::sync::Mutex<(u32, u32)>>, Nonces) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let counts = std::sync::Arc::new(std::sync::Mutex::new((0u32, 0u32)));
        let sent: Nonces = Default::default();
        let seen = counts.clone();
        let record = sent.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = vec![0u8; 65536];
                let mut got = 0;
                // Read until the JSON body is complete (headers + Content-Length).
                loop {
                    let n = stream.read(&mut buf[got..]).unwrap_or(0);
                    if n == 0 { break; }
                    got += n;
                    let text = String::from_utf8_lossy(&buf[..got]);
                    if let Some(h) = text.find("\r\n\r\n") {
                        let len = text[..h].lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if got >= h + 4 + len { break; }
                    }
                }
                let text = String::from_utf8_lossy(&buf[..got]).into_owned();
                let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
                let request = serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
                let method = request["method"].as_str().unwrap_or_default().to_string();
                let answer = {
                    let mut c = seen.lock().unwrap();
                    match method.as_str() {
                        "send_tx" => {
                            c.0 += 1;
                            if let Some(b64) = request["params"]["signed_tx_base64"].as_str() {
                                use base64::Engine;
                                let bytes = base64::engine::general_purpose::STANDARD.decode(b64).expect("base64");
                                let signed: near_primitives::transaction::SignedTransaction = borsh::from_slice(&bytes).expect("borsh");
                                record.lock().unwrap().push(signed.transaction.nonce().nonce());
                            }
                            send_tx[(c.0 as usize - 1).min(send_tx.len() - 1)].clone()
                        }
                        "tx" => { c.1 += 1; tx[(c.1 as usize - 1).min(tx.len() - 1)].clone() }
                        "query" => format!(
                            r#"{{"jsonrpc":"2.0","id":"dontcare","result":{{"nonce":{access_key_nonce},"permission":"FullAccess","block_height":1,"block_hash":"11111111111111111111111111111111"}}}}"#
                        ),
                        "block" => BLOCK.to_string(),
                        _ => r#"{"jsonrpc":"2.0","id":"dontcare","error":{"name":"REQUEST_VALIDATION_ERROR","cause":{"name":"METHOD_NOT_FOUND","info":{"method_name":"?"}},"code":-32601,"message":"Method not found","data":"?"}}"#.to_string(),
                    }
                };
                let response = match answer.strip_prefix("RAW:") {
                    Some(raw) => raw.to_string(),
                    None => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        answer.len(), answer),
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (url, counts, sent)
    }

    fn handler_error(cause: &str) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":"dontcare","error":{{"name":"HANDLER_ERROR","cause":{},"code":-32000,"message":"Server error","data":"x"}}}}"#, cause)
    }

    const EXECUTED: &str = include_str!("testdata/tx_executed.json");
    /// A final block of testnet, as the `block` method answers it.
    const BLOCK: &str = include_str!("testdata/block_final.json");
    const ACCEPTED: &str = r#"{"jsonrpc":"2.0","id":"dontcare","result":{"final_execution_status":"NONE"}}"#;

    fn client_at(url: &str) -> NearClient {
        let secret_key = SecretKey::from_random(near_crypto::KeyType::ED25519);
        let signer = InMemorySigner {
            account_id: "worker.testnet".parse().unwrap(),
            public_key: secret_key.public_key(),
            secret_key,
        };
        NearClient::new(url.to_string(), signer, "outlayer.testnet".parse().unwrap()).unwrap()
    }

    fn a_signed_transaction(client: &NearClient) -> near_primitives::transaction::SignedTransaction {
        let transaction = Transaction::V0(TransactionV0 {
            signer_id: client.signer.account_id.clone(),
            public_key: client.signer.public_key(),
            nonce: 7,
            receiver_id: client.contract_id.clone(),
            block_hash: near_primitives::hash::CryptoHash::default(),
            actions: vec![],
        });
        let signature = client.signer.sign(transaction.get_hash_and_size().0.as_ref());
        near_primitives::transaction::SignedTransaction::new(signature, transaction)
    }

    /// W1: the RPC loses the send and the chain has not seen the transaction
    /// yet. The same signed transaction is sent again and followed to its
    /// execution, instead of the send being called failed while the contract
    /// still waits for it.
    #[tokio::test]
    async fn a_send_the_rpc_lost_is_sent_again_and_followed_to_its_execution() {
        let (url, counts) = scripted_rpc(
            vec![handler_error(r#"{"name":"TIMEOUT_ERROR"}"#), r#"{"jsonrpc":"2.0","id":"dontcare","result":{"final_execution_status":"NONE"}}"#.to_string()],
            vec![
                handler_error(r#"{"name":"UNKNOWN_TRANSACTION","info":{"requested_transaction_hash":"11111111111111111111111111111111"}}"#),
                EXECUTED.to_string(),
            ],
        );
        let client = client_at(&url);
        let outcome = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect("followed to its execution");
        assert_eq!(outcome.transaction_outcome.id.to_string(), "BsishL8AARtgjDigfrGCXbnaJ5h98vvuTHJodBrv6fUv");
        let (sends, looks) = *counts.lock().unwrap();
        assert_eq!((sends, looks), (2, 2), "sent again after the chain did not know it");
    }

    /// A transaction the node takes and the chain never sees fails once the
    /// window has passed, and the error names what happened — a drop after
    /// the RPC's checks — never the RPC URL.
    #[tokio::test]
    async fn a_transaction_the_chain_never_sees_fails_after_the_window() {
        let unknown = handler_error(r#"{"name":"UNKNOWN_TRANSACTION","info":{"requested_transaction_hash":"11111111111111111111111111111111"}}"#);
        let (url, counts) = scripted_rpc(
            vec![r#"{"jsonrpc":"2.0","id":"dontcare","result":{"final_execution_status":"NONE"}}"#.to_string()],
            vec![unknown],
        );
        let client = client_at(&url);
        let err = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_millis(300), std::time::Duration::from_millis(50))
            .await
            .expect_err("never executed");
        let text = format!("{err:#}");
        assert!(text.contains("taken by the RPC and not seen by the chain"), "{text}");
        assert!(!text.contains("127.0.0.1") && !text.contains("http"), "the error must not carry the RPC URL: {text}");
        assert!(counts.lock().unwrap().0 >= 2, "sent again while the chain did not know it");
    }

    fn invalid_tx(info: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":"dontcare","error":{{"name":"HANDLER_ERROR","cause":{{"name":"INVALID_TRANSACTION","info":{info}}},"code":-32000,"message":"Server error","data":{{"TxExecutionError":{{"InvalidTxError":{info}}}}}}}}}"#
        )
    }

    const NONCE_USED: &str = r#"{"InvalidNonce":{"tx_nonce":7,"ak_nonce":7}}"#;

    fn unknown_tx() -> String {
        handler_error(r#"{"name":"UNKNOWN_TRANSACTION","info":{"requested_transaction_hash":"11111111111111111111111111111111"}}"#)
    }

    /// An RPC that takes every request and never answers: no request may
    /// outlive the window, so the send fails when the window ends — not a
    /// full RPC timeout per request later, past the worker's iteration budget.
    #[tokio::test]
    async fn a_silent_rpc_fails_the_send_when_the_window_ends() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                held.push(stream);
            }
        });
        let client = client_at(&url);
        let started = std::time::Instant::now();
        let err = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(2), std::time::Duration::from_millis(100))
            .await
            .expect_err("nothing answered");
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(4), "the send outlived its window: {took:?}");
        assert!(format!("{err:#}").contains("did not answer in time"), "{err:#}");
    }

    /// A refusal that is not about the nonce, for a transaction the chain does
    /// not know, fails the send at once.
    #[tokio::test]
    async fn a_refused_transaction_the_chain_does_not_know_fails_at_once() {
        let (url, counts) = scripted_rpc(
            vec![invalid_tx(r#"{"NotEnoughBalance":{"signer_id":"worker.testnet","balance":"1","cost":"2"}}"#)],
            vec![unknown_tx()],
        );
        let client = client_at(&url);
        let err = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect_err("refused");
        assert!(format!("{err:#}").contains("refused") && format!("{err:#}").contains("NotEnoughBalance"), "{err:#}");
        assert_eq!(*counts.lock().unwrap(), (1, 1), "one send, one look");
    }

    /// A resend of a transaction already in a block is refused for its nonce,
    /// and the node asked for its status may not have that block yet. The
    /// refusal is looked at again, and the executed transaction is returned.
    #[tokio::test]
    async fn a_nonce_refusal_is_looked_at_again_before_it_fails_the_send() {
        let (url, counts) = scripted_rpc(
            vec![invalid_tx(NONCE_USED)],
            vec![unknown_tx(), EXECUTED.to_string()],
        );
        let client = client_at(&url);
        let outcome = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect("the transaction was the one in the block");
        assert_eq!(outcome.transaction_outcome.id.to_string(), "BsishL8AARtgjDigfrGCXbnaJ5h98vvuTHJodBrv6fUv");
        assert_eq!(*counts.lock().unwrap(), (1, 2), "one send; the quick look said unknown, the slow look found it executed");
    }

    /// A nonce taken by another transaction: the refusal holds round after
    /// round, and the send fails after the set number of rounds.
    #[tokio::test]
    async fn a_nonce_taken_by_another_transaction_fails_the_send() {
        let (url, counts) = scripted_rpc(vec![invalid_tx(NONCE_USED)], vec![unknown_tx()]);
        let client = client_at(&url);
        let err = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect_err("the nonce is not ours");
        assert!(format!("{err:#}").contains("InvalidNonce"), "{err:#}");
        let rounds = NearClient::NONCE_REFUSAL_ROUNDS;
        assert_eq!(*counts.lock().unwrap(), (rounds, 2 * rounds), "each refused round looks twice: quick, then slow");
    }

    /// A look the node does not answer (FastNEAR: HTTP 408 after its wait)
    /// between two that say "unknown" neither counts as a refusal nor clears
    /// the ones counted: the send still fails after the set number of refused
    /// rounds, one round later, not at the end of the follow window.
    #[tokio::test]
    async fn a_nonce_refusal_count_survives_an_unanswered_look() {
        let body = r#"{"jsonrpc":"2.0","error":{"name":"HANDLER_ERROR","cause":{"info":{"cause":"NOT_OBSERVED"},"name":"TIMEOUT_ERROR"},"code":-32000,"message":"Server error","data":"Timeout"},"id":"dontcare"}"#;
        let raw = format!("RAW:HTTP/1.1 408 Request Timeout\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        // Round 1: quick look unknown, slow look unknown (counted). Round 2: the
        // quick look is not answered (no slow look). Rounds 3 and 4: as round 1.
        let (url, counts) = scripted_rpc(
            vec![invalid_tx(NONCE_USED)],
            vec![unknown_tx(), unknown_tx(), raw, unknown_tx()],
        );
        let client = client_at(&url);
        let err = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect_err("the nonce is not ours");
        assert!(format!("{err:#}").contains("InvalidNonce"), "{err:#}");
        let rounds = NearClient::NONCE_REFUSAL_ROUNDS;
        assert_eq!(
            *counts.lock().unwrap(),
            (rounds + 1, 2 * rounds + 1),
            "one unanswered round in the middle costs one extra send and one look, not the count"
        );
    }

    /// When the node answers no look at all, the follow still ends with the
    /// send's verdict in its text: the refusal is not hidden behind the
    /// status problem.
    #[tokio::test]
    async fn a_refusal_under_an_unanswered_look_is_named_in_the_error() {
        let body = r#"{"jsonrpc":"2.0","error":{"name":"HANDLER_ERROR","cause":{"info":{"cause":"NOT_OBSERVED"},"name":"TIMEOUT_ERROR"},"code":-32000,"message":"Server error","data":"Timeout"},"id":"dontcare"}"#;
        let raw = format!("RAW:HTTP/1.1 408 Request Timeout\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        let (url, _counts) = scripted_rpc(vec![invalid_tx(NONCE_USED)], vec![raw]);
        let client = client_at(&url);
        let err = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_millis(300), std::time::Duration::from_millis(50))
            .await
            .expect_err("never executed");
        let text = format!("{err:#}");
        assert!(text.contains("the RPC did not answer") && text.contains("send refused") && text.contains("InvalidNonce"), "{text}");
    }

    /// A transport failure names its cause and never the endpoint, whose URL can carry a key:
    /// the crate's own error shows only "error sending request" (its reqwest error has no
    /// `source()`), so `NearClient::rpc` renders the reason itself.
    #[tokio::test]
    async fn an_rpc_transport_error_keeps_its_cause_and_drops_the_url() {
        let client = client_at("http://127.0.0.1:9/?apiKey=SECRET");
        let err = client.fetch_project("p").await.expect_err("nothing listens on port 9");
        let text = format!("{err:#} {err:?}");
        assert!(!text.contains("apiKey") && !text.contains("SECRET"), "{text}");
        assert!(text.contains("refused"), "the cause was dropped with the URL: {text}");
    }

    #[test]
    fn test_near_client_creation() {
        let secret_key = "ed25519:3D4YudUahN1nawWvHfEKBGpmJLfbCTbvdXDJKqfLhQ98XewyWK4tEDWvmAYPZqcgz7qfkCEHyWD15m8JVVWJ3LXD"
            .parse::<SecretKey>()
            .unwrap();
        let signer = InMemorySigner {
            account_id: "worker.testnet".parse().unwrap(),
            public_key: secret_key.public_key(),
            secret_key,
        };

        let client = NearClient::new(
            "https://rpc.testnet.near.org".to_string(),
            signer,
            "outlayer.testnet".parse().unwrap(),
        );

        assert!(client.is_ok());
    }
    fn nonce_refused(ak_nonce: u64) -> String {
        invalid_tx(&format!(r#"{{"InvalidNonce":{{"tx_nonce":1,"ak_nonce":{ak_nonce}}}}}"#))
    }

    /// Two signers on one client — the callback loop holds a clone of the
    /// execution path's — take different nonces, in the order the node
    /// receives them. The chain's own nonce is read once; a per-transaction
    /// read at Final would give both the same number, and the chain would
    /// drop one of them unseen.
    #[tokio::test]
    async fn two_signers_sharing_one_client_take_different_nonces_in_order() {
        let (url, _, sent) = scripted_node(vec![ACCEPTED.to_string()], vec![EXECUTED.to_string()], 40);
        let a = client_at(&url);
        let b = a.clone();
        let (ra, rb) = tokio::join!(
            a.call_contract_method("resume_a", vec![], 1, 0),
            b.call_contract_method("resume_b", vec![], 1, 0),
        );
        ra.expect("a executed");
        rb.expect("b executed");
        assert_eq!(*sent.lock().unwrap(), vec![41, 42], "one counter, one number each, in order");
    }

    /// The counter is behind the chain (another process signed with the key):
    /// the refusal names the chain's nonce, the counter moves up to it, and the
    /// transaction is signed once more — above the chain, not above the old
    /// counter.
    #[tokio::test]
    async fn a_nonce_refusal_moves_the_counter_up_to_the_chain_and_signs_once_more() {
        let rounds = NearClient::NONCE_REFUSAL_ROUNDS as usize;
        let mut sends = vec![nonce_refused(50); rounds];
        sends.push(ACCEPTED.to_string());
        // Two looks per refused round (quick, then slow), one for the repeat.
        let mut looks = vec![unknown_tx(); 2 * rounds];
        looks.push(EXECUTED.to_string());
        let (url, _, sent) = scripted_node(sends, looks, 40);
        let client = client_at(&url);
        client.call_contract_method("resume", vec![], 1, 0).await.expect("signed again and executed");
        assert_eq!(*sent.lock().unwrap(), vec![41, 41, 41, 51], "the refused 41 resent per round, then 51 = chain 50 + 1");
    }

    /// A refusal naming a nonce BELOW the counter does not lower it: a lower
    /// value would hand out numbers already given to transactions in flight.
    /// The repeat takes the counter's next number.
    #[tokio::test]
    async fn a_nonce_refusal_below_the_counter_does_not_lower_it() {
        let rounds = NearClient::NONCE_REFUSAL_ROUNDS as usize;
        let mut sends = vec![ACCEPTED.to_string(), ACCEPTED.to_string()];
        sends.extend(vec![nonce_refused(30); rounds]);
        sends.push(ACCEPTED.to_string());
        let mut looks = vec![EXECUTED.to_string(), EXECUTED.to_string()];
        looks.extend(vec![unknown_tx(); 2 * rounds]);
        looks.push(EXECUTED.to_string());
        let (url, _, sent) = scripted_node(sends, looks, 40);
        let client = client_at(&url);
        for _ in 0..3 {
            client.call_contract_method("resume", vec![], 1, 0).await.expect("executed");
        }
        let got = sent.lock().unwrap().clone();
        assert_eq!(got, vec![41, 42, 43, 43, 43, 44], "43 refused with ak_nonce 30 → the counter stays at 43, the repeat is 44: {got:?}");
    }

    /// A second nonce refusal is final: the counter was moved up once, and a
    /// chain still refusing is not ours to outrun.
    #[tokio::test]
    async fn a_second_nonce_refusal_fails_the_call() {
        let (url, _, sent) = scripted_node(vec![nonce_refused(50)], vec![unknown_tx()], 40);
        let client = client_at(&url);
        let err = client.call_contract_method("resume", vec![], 1, 0).await.expect_err("refused twice");
        assert!(format!("{err:#}").contains("InvalidNonce"), "{err:#}");
        // (The first hash is checked once more before the failure is reported — unknown still.)
        let got = sent.lock().unwrap().clone();
        let rounds = NearClient::NONCE_REFUSAL_ROUNDS as usize;
        assert_eq!(got.len(), 2 * rounds, "two transactions, each resent per round: {got:?}");
        assert_eq!((got[0], got[rounds]), (41, 51));
    }

    /// The verdict "dead" was wrong: our first transaction WAS in a block, a
    /// node behind the balancer just had not seen it (refused on resend —
    /// the nonce was spent by it — and unknown there). The replacement then
    /// finds the yield gone. The first hash is checked, found executed, and
    /// ITS outcome is the answer: the top-up it resumed is reported as taken,
    /// never as refused.
    #[tokio::test]
    async fn a_replacement_that_finds_no_yield_yields_to_the_first_transaction_if_it_executed() {
        // The testnet outcome of a resume that found no yield, as the `tx`
        // method would answer it.
        let mut no_yield: serde_json::Value = serde_json::from_str(include_str!("testdata/resume_topup_no_yield_testnet.json")).unwrap();
        no_yield["final_execution_status"] = json!("FINAL");
        let no_yield = json!({ "jsonrpc": "2.0", "id": "dontcare", "result": no_yield }).to_string();
        let rounds = NearClient::NONCE_REFUSAL_ROUNDS as usize;
        let mut sends = vec![nonce_refused(41); rounds];
        sends.push(ACCEPTED.to_string());
        let mut looks = vec![unknown_tx(); 2 * rounds];
        looks.push(no_yield); // the replacement: executed, the contract found no yield
        looks.push(EXECUTED.to_string()); // the first hash, checked once more: it had executed
        let (url, counts, sent) = scripted_node(sends, looks, 40);
        let client = client_at(&url);
        let outcome = client.call_contract_method("resume_topup", vec![], 1, 0).await.expect("the first transaction's outcome");
        assert_eq!(outcome.transaction_outcome.id.to_string(), "BsishL8AARtgjDigfrGCXbnaJ5h98vvuTHJodBrv6fUv", "the first, not the replacement");
        assert!(NearClient::require_taken("resume_topup", &outcome).is_ok());
        assert_eq!(*sent.lock().unwrap(), vec![41, 41, 41, 42]);
        assert_eq!(counts.lock().unwrap().1 as usize, 2 * rounds + 2);
    }

    /// An RPC that answers a nonce refusal with an `ak_nonce` the chain never
    /// had moves the counter far up; the chain then refuses the next number as
    /// too large. That refusal drops the counter, and the signer after it
    /// seeds from the chain again — the worker does not stay unable to sign
    /// until a restart.
    #[tokio::test]
    async fn a_nonce_too_large_refusal_drops_the_counter_and_the_next_signature_reseeds() {
        let rounds = NearClient::NONCE_REFUSAL_ROUNDS as usize;
        let lie = 9_000_000_000_000u64;
        let mut sends = vec![nonce_refused(lie); rounds];
        sends.push(invalid_tx(&format!(r#"{{"NonceTooLarge":{{"tx_nonce":{},"upper_bound":1000041}}}}"#, lie + 1)));
        sends.push(ACCEPTED.to_string());
        // The refused rounds (two looks each), the too-large replacement once, and
        // the first hash checked once more before the failure is reported — all unknown.
        let mut looks = vec![unknown_tx(); 2 * rounds + 2];
        looks.push(EXECUTED.to_string());
        let (url, _, sent) = scripted_node(sends, looks, 40);
        let client = client_at(&url);
        let err = client.call_contract_method("resume", vec![], 1, 0).await.expect_err("the replacement is refused as too large");
        assert!(format!("{err:#}").contains("NonceTooLarge"), "{err:#}");
        client.call_contract_method("resume", vec![], 1, 0).await.expect("the next call signs from a fresh seed");
        assert_eq!(*sent.lock().unwrap(), vec![41, 41, 41, lie + 1, 41], "{:?}", sent.lock().unwrap());
    }

    /// The node answers the status lookup with something that is not a
    /// JSON-RPC verdict — HTTP 408 with a timeout body, as FastNEAR does for
    /// a hash it never saw under an `ExecutedOptimistic` wait. The follow
    /// reads it as no answer, and the error that ends the window carries the
    /// node's text, not only "did not answer".
    #[tokio::test]
    async fn an_unanswered_status_keeps_the_nodes_text_in_the_error() {
        let body = r#"{"jsonrpc":"2.0","error":{"name":"HANDLER_ERROR","cause":{"info":{"cause":"NOT_OBSERVED"},"name":"TIMEOUT_ERROR"},"code":-32000,"message":"Server error","data":"Timeout"},"id":"dontcare"}"#;
        let raw = format!("RAW:HTTP/1.1 408 Request Timeout\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        let (url, counts) = scripted_rpc(vec![ACCEPTED.to_string()], vec![raw]);
        let client = client_at(&url);
        let err = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_millis(300), std::time::Duration::from_millis(50))
            .await
            .expect_err("never executed");
        let text = format!("{err:#}");
        assert!(text.contains("the RPC did not answer: ") && text.contains("timeout"), "the node's own words are kept: {text}");
        assert!(counts.lock().unwrap().1 >= 2);
    }

    /// The node takes every send, its wait for the execution runs out every
    /// round (FastNEAR mainnet holds it past our timeout), and the quick
    /// question says the chain does not know the hash: after two such rounds
    /// the error names a transaction dropped after the RPC's checks, not an
    /// RPC that did not answer. Every round goes through the quick question.
    #[tokio::test]
    async fn a_send_the_rpc_took_and_the_chain_never_saw_is_named_so() {
        let body = r#"{"jsonrpc":"2.0","error":{"name":"HANDLER_ERROR","cause":{"info":{"cause":"NOT_OBSERVED"},"name":"TIMEOUT_ERROR"},"code":-32000,"message":"Server error","data":"Timeout"},"id":"dontcare"}"#;
        let raw = format!("RAW:HTTP/1.1 408 Request Timeout\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        let looks: Vec<String> = (0..40).flat_map(|_| [raw.clone(), unknown_tx()]).collect();
        let (url, counts) = scripted_rpc(vec![ACCEPTED.to_string()], looks);
        let client = client_at(&url);
        let err = client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_millis(300), std::time::Duration::from_millis(50))
            .await
            .expect_err("never included");
        let text = format!("{err:#}");
        assert!(text.contains("taken by the RPC and not seen by the chain"), "{text}");
        assert!(text.contains("balance"), "the first thing to check is named: {text}");
        let (sends, looks) = *counts.lock().unwrap();
        assert_eq!(looks, 2 * sends, "each round: the wait, then the quick question");
    }

    /// The wait for the execution runs out, and the quick question finds the
    /// transaction executed: that is the answer, not "not executed yet".
    #[tokio::test]
    async fn an_execution_the_quick_question_finds_is_the_answer() {
        let body = r#"{"jsonrpc":"2.0","error":{"name":"HANDLER_ERROR","cause":{"info":{"cause":"NOT_OBSERVED"},"name":"TIMEOUT_ERROR"},"code":-32000,"message":"Server error","data":"Timeout"},"id":"dontcare"}"#;
        let raw = format!("RAW:HTTP/1.1 408 Request Timeout\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        let (url, counts) = scripted_rpc(vec![ACCEPTED.to_string()], vec![raw, EXECUTED.to_string()]);
        let client = client_at(&url);
        client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect("executed, found by the quick question");
        assert_eq!(*counts.lock().unwrap(), (1, 2), "one send; the wait, then the quick question");
    }

    /// A call followed for its own window gives up inside it: the
    /// registration's two minutes, not a yield's five.
    #[tokio::test]
    async fn call_contract_within_keeps_to_its_window() {
        let (url, _, sent) = scripted_node(vec![ACCEPTED.to_string()], vec![unknown_tx()], 40);
        let client = client_at(&url);
        let started = std::time::Instant::now();
        let err = client
            .call_contract_within(&"worker.outlayer.testnet".parse().unwrap(), "register_worker_key", vec![], 1, 0, std::time::Duration::from_millis(400))
            .await
            .expect_err("never included");
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(format!("{err:#}").contains("the RPC took it, the chain has not seen it"), "{err:#}");
        assert_eq!(sent.lock().unwrap().first(), Some(&41));
    }

    /// An accepted send is followed with one wait for its execution per round
    /// — no "does the chain know it" question, the node that took it does. A
    /// wait that ends with the transaction still unfinished is looked at again
    /// next round.
    #[tokio::test]
    async fn an_accepted_send_waits_for_its_execution_and_a_pending_one_is_looked_at_again() {
        let pending = r#"{"jsonrpc":"2.0","id":"dontcare","result":{"final_execution_status":"INCLUDED"}}"#;
        let (url, counts) = scripted_rpc(vec![ACCEPTED.to_string()], vec![pending.to_string(), EXECUTED.to_string()]);
        let client = client_at(&url);
        client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect("executed on the second look");
        assert_eq!(*counts.lock().unwrap(), (2, 2), "one wait per round, no quick question after an accepted send");
    }

    /// The common case costs one send and one wait: accepted, then executed.
    #[tokio::test]
    async fn an_accepted_and_executed_send_costs_one_send_and_one_look() {
        let (url, counts) = scripted_rpc(vec![ACCEPTED.to_string()], vec![EXECUTED.to_string()]);
        let client = client_at(&url);
        client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect("executed");
        assert_eq!(*counts.lock().unwrap(), (1, 1));
    }

    /// A send the node did not answer leaves the question open, and the quick
    /// look asks it: unknown → sent again next round.
    #[tokio::test]
    async fn an_unanswered_send_asks_whether_the_chain_knows_the_hash() {
        let (url, counts) = scripted_rpc(
            vec![handler_error(r#"{"name":"TIMEOUT_ERROR"}"#), ACCEPTED.to_string()],
            vec![unknown_tx(), EXECUTED.to_string()],
        );
        let client = client_at(&url);
        client
            .send_and_follow_within(a_signed_transaction(&client), std::time::Duration::from_secs(20), std::time::Duration::from_millis(10))
            .await
            .expect("executed after the resend");
        assert_eq!(*counts.lock().unwrap(), (2, 2));
    }

}

/// The most bytes a reason relayed into a yield's `Error { message }` may
/// take ONCE JSON-ESCAPED, which is how it travels: the contract serialises
/// the result with `serde_json` before `promise_yield_resume`, whose payload
/// is capped at 1024 bytes, and the envelope `{"Error":{"message":""}}` takes
/// 24 of them. A quote or a backslash in the reason costs two bytes, a control
/// character six, so the raw length says nothing; the escaped one is what is
/// bounded, with room left. Over the budget the resume fails, the yield times
/// out, and a refund claim waits a day to be made again.
pub const MAX_RELAYED_REASON_JSON_BYTES: usize = 960;

/// The yield payload's cap, and the envelope's share of it: what the tests hold
/// [`MAX_RELAYED_REASON_JSON_BYTES`] to.
#[cfg(test)]
const YIELD_PAYLOAD_CAP_BYTES: usize = 1024;
#[cfg(test)]
const YIELD_ERROR_ENVELOPE_BYTES: usize = r#"{"Error":{"message":""}}"#.len();

/// The bytes `s` takes inside a JSON string, quotes not counted.
fn json_escaped_len(s: &str) -> usize {
    serde_json::to_string(s).map(|j| j.len() - 2).unwrap_or(usize::MAX)
}

/// `reason` with its JSON-escaped form within
/// [`MAX_RELAYED_REASON_JSON_BYTES`], marked `…` when cut; cut on a char
/// boundary, never inside an escape.
pub fn bounded_reason(reason: &str) -> String {
    if json_escaped_len(reason) <= MAX_RELAYED_REASON_JSON_BYTES {
        return reason.to_string();
    }
    let budget = MAX_RELAYED_REASON_JSON_BYTES - json_escaped_len("…");
    let mut kept = 0usize;
    let mut used = 0usize;
    for (i, c) in reason.char_indices() {
        let cost = json_escaped_len(c.encode_utf8(&mut [0u8; 4]));
        if used + cost > budget {
            break;
        }
        used += cost;
        kept = i + c.len_utf8();
    }
    format!("{}…", &reason[..kept])

}

#[cfg(test)]
mod bounded_reason_tests {
    use super::{bounded_reason, json_escaped_len, MAX_RELAYED_REASON_JSON_BYTES, YIELD_ERROR_ENVELOPE_BYTES, YIELD_PAYLOAD_CAP_BYTES};

    /// The payload the contract builds from the bounded reason, as it goes
    /// into `promise_yield_resume`.
    fn payload(reason: &str) -> usize {
        serde_json::to_vec(&serde_json::json!({ "Error": { "message": reason } })).unwrap().len()
    }

    #[test]
    fn the_budget_leaves_room_for_the_envelope() {
        assert_eq!(YIELD_ERROR_ENVELOPE_BYTES, 24);
        assert!(MAX_RELAYED_REASON_JSON_BYTES + YIELD_ERROR_ENVELOPE_BYTES < YIELD_PAYLOAD_CAP_BYTES);
        assert_eq!(payload(""), YIELD_ERROR_ENVELOPE_BYTES);
    }

    #[test]
    fn a_short_reason_is_untouched_and_a_long_one_is_cut_on_a_char_boundary() {
        assert_eq!(bounded_reason("in_flight: 1 call pending"), "in_flight: 1 call pending");
        let long = "é".repeat(2000); // 2 bytes a char, no escaping
        let cut = bounded_reason(&long);
        assert!(json_escaped_len(&cut) <= MAX_RELAYED_REASON_JSON_BYTES, "{}", cut.len());
        assert!(cut.ends_with('…'));
        assert!(payload(&cut) <= YIELD_PAYLOAD_CAP_BYTES);
        let html = "<html>".repeat(500);
        assert!(payload(&bounded_reason(&html)) <= YIELD_PAYLOAD_CAP_BYTES);
    }

    /// What is bounded is the escaped size: 800 quotes are 1600 bytes on the
    /// wire, 300 control characters 1800, and both must still fit the yield.
    #[test]
    fn escaping_counts_against_the_budget() {
        let quotes = "\"".repeat(800);
        let cut = bounded_reason(&quotes);
        assert!(cut.len() < 800, "{}", cut.len());
        assert!(payload(&cut) <= YIELD_PAYLOAD_CAP_BYTES, "{}", payload(&cut));
        let control = "\u{1}".repeat(300);
        let cut = bounded_reason(&control);
        assert!(cut.chars().filter(|c| *c == '\u{1}').count() < 300);
        assert!(payload(&cut) <= YIELD_PAYLOAD_CAP_BYTES, "{}", payload(&cut));
        let backslashes = "\\".repeat(700);
        assert!(payload(&bounded_reason(&backslashes)) <= YIELD_PAYLOAD_CAP_BYTES);
        // Just inside the budget: untouched.
        let fits = "\"".repeat(MAX_RELAYED_REASON_JSON_BYTES / 2);
        assert_eq!(bounded_reason(&fits), fits);
    }
}

#[cfg(test)]
mod a_missing_project_is_none {
    use super::view_or_none;

    /// The contract answers a missing project or version with `null`; that is
    /// an answer, not a failure — a failure is retried as one the RPC had.
    #[test]
    fn null_and_nothing_are_none_and_only_garbage_is_an_error() {
        #[derive(serde::Deserialize, Debug, PartialEq)]
        struct V {
            uuid: String,
        }
        assert_eq!(view_or_none::<V>(b"").unwrap(), None);
        assert_eq!(view_or_none::<V>(b"null").unwrap(), None);
        assert_eq!(view_or_none::<V>(br#"{"uuid":"u"}"#).unwrap(), Some(V { uuid: "u".into() }));
        assert!(view_or_none::<V>(b"not json").is_err());
        assert!(view_or_none::<V>(br#"{"other":1}"#).is_err());
    }
}
