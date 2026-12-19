//! A WASI P2 guest's outbound HTTP: the hooks the worker links over the
//! runtime's own `wasi:http` (`p2_host::link_imports`).
//!
//! Every request a guest makes passes, in this order:
//!
//! 1. **The timeout penalty.** After [`HTTP_TIMEOUT_ABORT_THRESHOLD`] requests
//!    timed out, every new request is refused and the run is stopped.
//! 2. **The outbound allowlist** (§C3, `connector_manifest::decide_egress`),
//!    before the name is looked up: a refused host is never resolved, since a
//!    DNS query is itself a channel out. Every attempt goes to the egress
//!    audit log.
//! 3. **The SSRF filter** (`net_guard`): the name is resolved once, inside one
//!    of the run's connection slots and the request's timeout
//!    ([`resolve_in_slot`]), and every address checked; internal, private,
//!    link-local and metadata addresses are refused.
//! 4. **The connection** goes to a checked address (`pinned_http`), never to a
//!    second resolution of the name.
//!
//! What a run's HTTP can make the worker hold is bounded: at most
//! [`MAX_OPEN_CONNECTIONS`] lookups and connections at once (a request waits
//! for a free one, within its own timeout); outgoing bodies against a fixed
//! budget ([`OutgoingBodies`]); a response head of at most
//! `pinned_http::MAX_RESPONSE_HEAD_BYTES`; and the response heads of one run
//! together held to the run's memory limit.
//!
//! A request gets its host's timeout from the manifest (or the default), cut
//! to what is left of the run. A request, and the body read after it, ends
//! when the run is cancelled.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use defuse_outlayer_vm_runner::CancelToken;
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wasmtime_wasi_http::{Error, RequestOptions, WasiBody, WasiHttpHooks};

use super::pinned_http::{self, Sent};
use super::run_stop::{RunStop, StopReason};
use crate::connector_manifest::{EgressLog, NetworkPolicy};

/// Connections one run may hold open at once, its names' lookups among them.
/// Each is a socket, a TLS session and a read buffer in the worker, kept until
/// its response body is read or dropped; a lookup is a thread of tokio's
/// blocking pool, kept until the resolver answers.
pub(crate) const MAX_OPEN_CONNECTIONS: usize = 16;

/// Writes an outgoing body buffers: the crate's channel for a body holds this
/// many plus one (`HostOutgoingBody::new`, wasmtime-wasi-http 51.0.1). Before
/// `handle` nothing takes writes out of the channel, and `blocking-flush` and
/// `blocking-write-and-flush` return only once it has a free slot again: a
/// client that flushes after each write gets this many writes in before
/// `handle`, and the next one waits for it.
const OUTGOING_BODY_BUFFER_CHUNKS: usize = 16;

/// The largest write a body accepts while the run's bodies fit
/// [`OUTGOING_BODIES_BUDGET_BYTES`]: a client that writes as much as
/// `check-write` permits sends a large upload in few writes.
const OUTGOING_BODY_CHUNK_BYTES: usize = 1024 * 1024;

/// The write a body made past the run's budget accepts. A client that writes a
/// small body before `handle` gets it into the channel's writes, with room
/// left: wasi-http-client 0.2.1 writes its whole body in one
/// `blocking-write-and-flush` (at most 4096 bytes), which waits for that room
/// before it returns. A larger body is sent in writes of this size once the
/// request is handed over.
const OVER_BUDGET_CHUNK_BYTES: usize = 4 * 1024;

/// What hyper's HTTP/1 connection holds of a body before it stops taking
/// more: it takes another write only while what it has not yet written is
/// under this (`DEFAULT_MAX_BUFFER_SIZE` and `WriteBuf::can_buffer` in hyper
/// 1.12's `proto/h1/io.rs`; `pinned_http` leaves the limit at its default).
const HYPER_WRITE_BUFFER_BYTES: usize = 8192 + 4096 * 100;

/// The most one body holds in the worker when its writes are at most `chunk`
/// bytes: the writes in its channel ([`OUTGOING_BODY_BUFFER_CHUNKS`] + 1) and
/// what the connection that sends it holds. The connection keeps each write as
/// it comes, without a copy (`pinned_http` sets `writev`, hyper's queue
/// strategy): the write it is in the middle of, held whole until its last byte
/// is out (at most `chunk`), the writes queued behind it (under
/// [`HYPER_WRITE_BUFFER_BYTES`], or it would not have taken another), and the
/// one it took last (at most `chunk`).
const fn body_worst_bytes(chunk: usize) -> usize {
    (OUTGOING_BODY_BUFFER_CHUNKS + 1 + 2) * chunk + HYPER_WRITE_BUFFER_BYTES
}

/// The share of the run's budget every body takes: the most a body granted the
/// full write holds.
const OUTGOING_BODY_WORST_BYTES: usize = body_worst_bytes(OUTGOING_BODY_CHUNK_BYTES);

/// What a run's outgoing bodies granted the full write hold in the worker
/// together: three such bodies at once. It is a fixed amount, not the run's
/// memory limit: the bodies are held outside the guest's memory, beside it,
/// and a worker machine is sized for the guest's memory and little more
/// (`DEFAULT_MEMORY_CEILING_MB`).
const OUTGOING_BODIES_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// A run's outgoing bodies against its budget, [`OUTGOING_BODIES_BUDGET_BYTES`].
/// A body's bytes are held in the worker, outside the guest's memory, from its
/// first write until the connection that sends it ends: its response read to
/// the end or dropped.
///
/// Every body takes a share of [`OUTGOING_BODY_WORST_BYTES`] when the crate
/// makes it: wasmtime-wasi-http 51.0.1 asks
/// `WasiHttpHooks::p2_outgoing_body_chunk_size` once for each body it is asked
/// for (`[method]outgoing-request.body`, `[method]outgoing-response.body`),
/// before its own checks. The body is granted [`OUTGOING_BODY_CHUNK_BYTES`]
/// only while the shares of every body still alive, its own included, fit the
/// budget; past it, [`OVER_BUDGET_CHUNK_BYTES`]. A share is given back by the
/// [`BodyReservation`] made in `send_request` for the request that carries the
/// body: when that request is refused there or dropped before a connection, or
/// when the connection that sent it ends (`pinned_http::send_to` holds it in
/// the connection's task, which owns the body and hyper's write buffer).
/// Shares are not told apart: a body of either grant takes one and gives one
/// back. So the bodies granted the full write that are alive at any moment are
/// at most the budget over the share, and hold no more than the budget.
///
/// A share taken for a body that never reaches `send_request` is not given
/// back before the run ends: the crate's second `body()` of a request, a
/// request whose `content-length` it refuses, a request it refuses in `handle`
/// before `send_request`, a response's body, a request the guest drops. Such a
/// share costs the guest only: its later bodies are granted
/// [`OVER_BUDGET_CHUNK_BYTES`] sooner, and still send.
///
/// A body past the budget is held through an entry of the run's resource
/// table — its request, or the response it awaits once sent — so at most the
/// run's resources (`wasi_p2::STORE_LIMITS`, 1,000) of them are alive, each
/// holding its channel, and at most [`MAX_OPEN_CONNECTIONS`] are in a
/// connection. The run's outgoing bodies therefore hold at most the budget,
/// plus [`MAX_OPEN_CONNECTIONS`] × `body_worst_bytes(OVER_BUDGET_CHUNK_BYTES)`
/// (16 × 484 KiB, 7.6 MiB), plus 1,000 × ([`OUTGOING_BODY_BUFFER_CHUNKS`] + 1) ×
/// [`OVER_BUDGET_CHUNK_BYTES`] (66.4 MiB): the budget and under 75 MiB, under
/// 139 MiB in all.
pub(crate) struct OutgoingBodies {
    /// The shares of the bodies made and not given back.
    reserved: AtomicUsize,
    /// [`OUTGOING_BODIES_BUDGET_BYTES`], or a test's own.
    budget: usize,
}

impl OutgoingBodies {
    fn new(budget: usize) -> Arc<Self> {
        Arc::new(Self { reserved: AtomicUsize::new(0), budget })
    }

    /// A new body's share taken, and the write it is granted.
    fn open(&self) -> usize {
        let before = self
            .reserved
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |r| Some(r.saturating_add(OUTGOING_BODY_WORST_BYTES)))
            .unwrap_or_else(|r| r);
        if before.saturating_add(OUTGOING_BODY_WORST_BYTES) <= self.budget {
            OUTGOING_BODY_CHUNK_BYTES
        } else {
            OVER_BUDGET_CHUNK_BYTES
        }
    }
}

/// One body's share of [`OutgoingBodies`], given back when this is dropped.
pub(crate) struct BodyReservation(Arc<OutgoingBodies>);

impl Drop for BodyReservation {
    fn drop(&mut self) {
        let _ = self.0.reserved.try_update(Ordering::Relaxed, Ordering::Relaxed, |r| {
            Some(r.saturating_sub(OUTGOING_BODY_WORST_BYTES))
        });
    }
}

/// A name's addresses as the system resolver gives them: `getaddrinfo` (musl's
/// in the worker's image), which blocks its thread until it answers.
fn system_lookup(host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs as _;
    (host, port).to_socket_addrs().map(Iterator::collect)
}

/// Looks `host` up on tokio's blocking pool while holding `slot`, one of the
/// run's [`MAX_OPEN_CONNECTIONS`], and gives the slot back with the addresses
/// for the connection to keep.
///
/// A blocking lookup cannot be cancelled: dropping the request's future (its
/// timeout, the guest dropping the response) leaves the lookup running until
/// the resolver answers. The slot is owned by the closure on the pool, so it
/// is held until then: a run has at most [`MAX_OPEN_CONNECTIONS`] lookups and
/// connections in flight together, whatever it drops, and no lookup outlives
/// its slot.
async fn resolve_in_slot(
    slot: OwnedSemaphorePermit,
    host: String,
    port: u16,
    lookup: impl FnOnce(&str, u16) -> std::io::Result<Vec<std::net::SocketAddr>> + Send + 'static,
) -> Result<(OwnedSemaphorePermit, Vec<std::net::SocketAddr>), Error> {
    let failed = |reason: String| Error::InternalError(Some(reason));
    match tokio::task::spawn_blocking(move || {
        let addrs = lookup(&host, port);
        (slot, addrs)
    })
    .await
    {
        Ok((slot, Ok(addrs))) => Ok((slot, addrs)),
        Ok((_, Err(e))) => Err(failed(format!("dns resolution failed: {e}"))),
        Err(_) => Err(failed("dns resolution failed: the lookup did not complete".to_string())),
    }
}

/// After this many timed-out HTTP requests the run is stopped, with a penalty.
pub(crate) const HTTP_TIMEOUT_ABORT_THRESHOLD: u32 = 2;

/// What the run's outbound HTTP is held to, and what it records.
pub(crate) struct GuestHttp {
    network_policy: NetworkPolicy,
    egress_log: Arc<Mutex<EgressLog>>,
    /// When the run's time is up: no request is given more than what is left.
    run_deadline: std::time::Instant,
    timeouts: Arc<AtomicU32>,
    counted: Arc<Counted>,
    stop: RunStop,
    cancel: CancelToken,
    /// What is left of the bytes the run's response heads may hold in the
    /// worker: its memory limit, spent and never returned.
    head_bytes: Arc<AtomicUsize>,
    /// The run's lookups and open connections, at most
    /// [`MAX_OPEN_CONNECTIONS`]: a request waits for a free one within its own
    /// timeout, holds it through its name's lookup ([`resolve_in_slot`]), and
    /// its connection keeps it until it ends (`pinned_http::send_to`).
    connections: Arc<Semaphore>,
    /// The run's outgoing bodies, held to [`OUTGOING_BODIES_BUDGET_BYTES`].
    bodies: Arc<OutgoingBodies>,
}

impl GuestHttp {
    pub(crate) fn new(
        network_policy: NetworkPolicy,
        egress_log: Arc<Mutex<EgressLog>>,
        run_deadline: std::time::Instant,
        stop: RunStop,
        cancel: CancelToken,
        head_bytes: usize,
    ) -> Self {
        Self {
            network_policy,
            egress_log,
            run_deadline,
            timeouts: Arc::new(AtomicU32::new(0)),
            counted: Arc::new(Counted::default()),
            stop,
            cancel,
            head_bytes: Arc::new(AtomicUsize::new(head_bytes)),
            connections: Arc::new(Semaphore::new(MAX_OPEN_CONNECTIONS)),
            bodies: OutgoingBodies::new(OUTGOING_BODIES_BUDGET_BYTES),
        }
    }

    /// How many of the run's requests timed out.
    pub(crate) fn timeouts(&self) -> Arc<AtomicU32> {
        self.timeouts.clone()
    }
}

/// Which guest-HTTP ops codes a run has counted: each once per run, so a
/// guest looping on a refused request costs one event, not one per request.
#[derive(Default)]
struct Counted {
    private_destination: AtomicBool,
    egress_not_allowed: AtomicBool,
}

impl Counted {
    /// Records `code` the first time a run meets it; true that first time.
    fn once(flag: &AtomicBool, code: crate::ops_events::Code) -> bool {
        let first = !flag.swap(true, Ordering::Relaxed);
        if first {
            crate::ops_events::record(code, crate::ops_events::Route::GuestHttp);
        }
        first
    }
}

type SendFuture = Box<dyn Future<Output = Result<Sent, Error>> + Send>;

fn refused(error: Error) -> SendFuture {
    Box::new(std::future::ready(Err(error)))
}

impl WasiHttpHooks for GuestHttp {
    fn send_request(
        &mut self,
        request: hyper::Request<WasiBody>,
        options: Option<RequestOptions>,
        _request_body_result: Box<dyn Future<Output = Result<(), Error>> + Send>,
    ) -> SendFuture {
        // The share of the request's body, given back when the request is
        // dropped or the connection that sends it ends. A request made with no
        // body is sent with the crate's empty one, which is at its end from the
        // start and took no share.
        let body_share = (!request.body().is_end_stream()).then(|| BodyReservation(self.bodies.clone()));
        let current = self.timeouts.load(Ordering::Relaxed);
        if current >= HTTP_TIMEOUT_ABORT_THRESHOLD {
            tracing::warn!("WASI HTTP aborted: {} requests timed out, refusing new requests", current);
            return refused(Error::InternalError(Some(format!(
                "Execution aborted: {current} HTTP requests exceeded their timeout"
            ))));
        }

        // For the log only: see `loggable_uri`.
        let url = loggable_uri(request.uri());
        let Some(host) = request.uri().host().map(str::to_string) else {
            return refused(Error::InternalError(Some("request has no host".to_string())));
        };
        let port = request
            .uri()
            .port_u16()
            .unwrap_or(if request.uri().scheme_str() == Some("http") { 80 } else { 443 });
        let timeout_secs = request_timeout_secs(
            self.network_policy.timeout_for(&host),
            self.run_deadline.saturating_duration_since(std::time::Instant::now()),
        );
        // Body size as the guest declared it, for the audit line only: an
        // absent Content-Length is recorded as unknown, not guessed.
        let declared_bytes = request
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        if let Some(reason) = crate::connector_manifest::decide_egress(
            &self.network_policy,
            Some(&host),
            declared_bytes,
            timeout_secs,
            &self.egress_log,
        ) {
            // Logged once a run, with the reason (which names a host of at most
            // a DNS name's length); every refusal is in the egress audit.
            if Counted::once(&self.counted.egress_not_allowed, crate::ops_events::Code::GuestEgressNotAllowed) {
                tracing::warn!("WASI HTTP blocked: {reason}; later refusals of this run are in its egress audit only");
            }
            return refused(Error::InternalError(Some(reason)));
        }

        let counted = self.counted.clone();
        let timeouts = self.timeouts.clone();
        let stop = self.stop.clone();
        let cancel = self.cancel.clone();
        let head_bytes = self.head_bytes.clone();
        let connections = self.connections.clone();
        let send = async move {
            let limit = std::time::Duration::from_secs(timeout_secs);
            // Everything from here counts against the request's own timeout:
            // waiting for a free connection, the name's lookup, the connection.
            let connect_and_send = async {
                // The slot is taken before the name is looked up: the lookup
                // holds it until it returns (`resolve_in_slot`), and the
                // connection keeps it.
                let slot = connections
                    .acquire_owned()
                    .await
                    .map_err(|_| Error::InternalError(Some("the run's connections are closed".to_string())))?;
                // An IPv6 literal comes bracketed in the URI; the lookup takes it bare.
                let name = host.trim_start_matches('[').trim_end_matches(']').to_string();
                let (slot, addrs) = resolve_in_slot(slot, name, port, system_lookup).await?;
                let Some(addrs) = crate::net_guard::checked_addresses(addrs) else {
                    if Counted::once(&counted.private_destination, crate::ops_events::Code::GuestPrivateDestination) {
                        tracing::warn!("WASI HTTP blocked (internal/private destination), logged once a run: {:?}", url);
                    }
                    return Err(Error::InternalError(Some(
                        "destination blocked: internal/private/link-local address".to_string(),
                    )));
                };
                pinned_http::send_to(request, options, &host, &addrs, (slot, body_share)).await
            };
            match tokio::time::timeout(limit, connect_and_send).await {
                Ok(Ok((response, io))) => {
                    take_head(&head_bytes, response.headers())?;
                    let body_cancel = cancel.clone();
                    Ok((response.map(|body| UntilCancelled::new(body, body_cancel).boxed_unsync()), io))
                }
                Ok(Err(e)) => Err(e),
                Err(_) => {
                    let count = timeouts.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::warn!(
                        "WASI HTTP request timed out after {}s: {} (timeout count: {}/{})",
                        timeout_secs, url, count, HTTP_TIMEOUT_ABORT_THRESHOLD
                    );
                    if count == HTTP_TIMEOUT_ABORT_THRESHOLD {
                        // Once per run: the request that reaches the threshold ends it.
                        crate::ops_events::record(crate::ops_events::Code::GuestHttpTimeouts, crate::ops_events::Route::GuestHttp);
                        tracing::error!("HTTP abuse detected: stopping the run");
                        stop.stop(StopReason::HttpTimeouts);
                    }
                    Err(Error::ConnectionTimeout)
                }
            }
        };
        let cancel = self.cancel.clone();
        Box::new(async move {
            tokio::select! {
                result = send => result,
                () = cancel.cancelled() => Err(Error::InternalError(Some("execution cancelled".to_string()))),
            }
        })
    }

    fn p2_outgoing_body_buffer_chunks(&mut self) -> usize {
        OUTGOING_BODY_BUFFER_CHUNKS
    }

    /// Asked once for each body the crate makes: the body's share of the run's
    /// budget is taken here (see [`OutgoingBodies`]).
    fn p2_outgoing_body_chunk_size(&mut self) -> usize {
        self.bodies.open()
    }
}

/// Takes a response head's bytes from what the run has left, or refuses the
/// response. A head stays in the worker, outside the guest's memory, for as
/// long as the guest keeps the response, so the heads of one run together are
/// held to the run's memory limit.
fn take_head(left: &AtomicUsize, headers: &hyper::HeaderMap) -> Result<(), Error> {
    // Each header's name and value, plus the `": "` and CRLF around them.
    let head: usize = headers.iter().map(|(name, value)| name.as_str().len() + value.len() + 4).sum();
    left.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(head))
        .map(|_| ())
        .map_err(|_| Error::InternalError(Some("the run's HTTP response heads exceed its memory limit".to_string())))
}

/// A response body that ends with an error once the run is cancelled, so a
/// guest reading a slow body never holds the run past its end.
struct UntilCancelled {
    body: WasiBody,
    cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl UntilCancelled {
    fn new(body: WasiBody, cancel: CancelToken) -> Self {
        Self { body, cancelled: Box::pin(cancel.cancelled()) }
    }
}

impl Body for UntilCancelled {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(Error::InternalError(Some("execution cancelled".to_string())))));
        }
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// What one outbound request is given: its host's entry in the manifest, or
/// the default, and never more than what is left of the run. At least one
/// second, so a request made at the run's end still times out rather than
/// never starting.
fn request_timeout_secs(configured: Option<u64>, left: std::time::Duration) -> u64 {
    configured
        .unwrap_or(crate::connector_manifest::DEFAULT_HTTP_TIMEOUT_SECS)
        .min(left.as_secs())
        .max(1)
}

/// A guest request's URI as the worker log shows it: scheme, host, port and
/// path, never the query — a guest's query string is where an API key or a
/// user's decrypted secret travels (`?apikey=…`), and the log is read on the
/// host. Telegram's Bot API carries the bot token in the path
/// (`/bot<TOKEN>/sendMessage`), so for it the path goes too.
fn loggable_uri(uri: &hyper::Uri) -> String {
    let scheme = uri.scheme_str().unwrap_or("https");
    let authority = uri.authority().map(|a| a.as_str()).unwrap_or("");
    // Userinfo (`user:pass@host`) is a credential as well.
    let authority = authority.rsplit('@').next().unwrap_or("");
    let telegram = uri
        .host()
        .is_some_and(|h| h.trim_end_matches('.').eq_ignore_ascii_case("api.telegram.org"));
    if telegram {
        return format!("{scheme}://{authority}");
    }
    format!("{scheme}://{authority}{}", uri.path())
}

#[cfg(test)]
mod request_timeout_tests {
    use super::request_timeout_secs;
    use std::time::Duration;

    #[test]
    fn a_request_gets_its_hosts_time_cut_to_what_is_left_of_the_run() {
        let plenty = Duration::from_secs(170);
        assert_eq!(request_timeout_secs(None, plenty), 30, "no entry: the default");
        assert_eq!(request_timeout_secs(Some(120), plenty), 120, "the entry's time");
        assert_eq!(request_timeout_secs(Some(120), Duration::from_secs(40)), 40, "never past the run's end");
        assert_eq!(request_timeout_secs(None, Duration::from_secs(10)), 10, "the default is cut the same way");
        assert_eq!(request_timeout_secs(Some(120), Duration::ZERO), 1, "at the end: one second, then it times out");
    }
}

#[cfg(test)]
mod loggable_uri_tests {
    use super::loggable_uri;

    fn log(uri: &str) -> String {
        loggable_uri(&uri.parse::<hyper::Uri>().unwrap())
    }

    #[test]
    fn the_log_keeps_the_path_and_never_the_query() {
        assert_eq!(log("https://api.example.com/v1/quote?apikey=SECRET&x=1"), "https://api.example.com/v1/quote");
        assert_eq!(log("http://10.0.0.1:8080/admin"), "http://10.0.0.1:8080/admin");
        assert_eq!(log("https://user:pass@host.io/p?q=1"), "https://host.io/p");
    }

    #[test]
    fn telegram_loses_its_path_where_the_bot_token_is() {
        assert_eq!(log("https://api.telegram.org/bot123:ABC/sendMessage?chat_id=1"), "https://api.telegram.org");
        // Any spelling of the host the guest may use.
        for uri in [
            "https://API.TELEGRAM.ORG/bot123:ABC/sendMessage",
            "https://api.telegram.org./bot123:ABC/sendMessage",
            "https://Api.Telegram.Org:443/bot123:ABC/getMe",
        ] {
            assert!(!log(uri).contains("bot123"), "{uri} -> {}", log(uri));
        }
    }
}

#[cfg(test)]
mod hook_tests {
    use super::*;
    use crate::connector_manifest::AllowedHost;

    fn hooks(policy: NetworkPolicy) -> (GuestHttp, Arc<Mutex<EgressLog>>, RunStop) {
        let (stop, cancel) = RunStop::new();
        let log = Arc::new(Mutex::new(EgressLog::default()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        (GuestHttp::new(policy, log.clone(), deadline, stop.clone(), cancel, usize::MAX), log, stop)
    }

    async fn send(hooks: &mut GuestHttp, uri: &str) -> Error {
        let body = http_body_util::Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync();
        let request = hyper::Request::builder().uri(uri).body(body).unwrap();
        match Pin::from(hooks.send_request(request, None, Box::new(async { Ok(()) }))).await {
            Err(e) => e,
            Ok(_) => panic!("{uri} must not be sent"),
        }
    }

    fn message(error: &Error) -> String {
        match error {
            Error::InternalError(Some(m)) => m.clone(),
            other => panic!("expected an internal error with a message, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_host_outside_the_allowlist_is_refused_before_it_is_looked_up_and_audited() {
        let policy = NetworkPolicy::Allowlist(vec![AllowedHost { host: "api.example.com".into(), timeout_secs: None }]);
        let (mut hooks, log, _stop) = hooks(policy);
        let error = send(&mut hooks, "https://evil.example.net/x").await;
        assert!(message(&error).contains("not in the project's manifest network allowlist"), "{error:?}");
        let log = log.lock().unwrap();
        let records = log.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].host, "evil.example.net");
        assert!(!records[0].allowed);
    }

    #[tokio::test]
    async fn a_private_destination_is_refused() {
        let (mut hooks, log, _stop) = hooks(NetworkPolicy::Unrestricted);
        for uri in ["http://127.0.0.1:1/", "http://10.0.0.1/", "http://169.254.169.254/latest/meta-data", "http://[::1]:8080/"] {
            let error = send(&mut hooks, uri).await;
            assert!(message(&error).contains("destination blocked"), "{uri}: {error:?}");
        }
        assert!(log.lock().unwrap().records().iter().all(|r| r.allowed), "the allowlist passed them; the SSRF filter refused");
    }

    #[tokio::test]
    async fn a_request_of_a_stopped_run_fails_at_once() {
        let (mut hooks, _log, stop) = hooks(NetworkPolicy::Unrestricted);
        stop.stop(StopReason::TimeLimit);
        // A name that never resolves fast: only cancellation ends this in time.
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            send(&mut hooks, "https://example.com/"),
        )
        .await
        .expect("a stopped run's request ends at once");
        assert_eq!(message(&error), "execution cancelled");
    }

    #[tokio::test]
    async fn after_the_threshold_every_request_is_refused() {
        let (mut hooks, _log, _stop) = hooks(NetworkPolicy::Unrestricted);
        hooks.timeouts.store(HTTP_TIMEOUT_ABORT_THRESHOLD, Ordering::Relaxed);
        let error = send(&mut hooks, "https://example.com/").await;
        assert!(message(&error).contains("HTTP requests exceeded their timeout"), "{error:?}");
    }

    /// Response heads take the run's bytes: a head past what is left is
    /// refused, and refusing it takes nothing.
    #[test]
    fn response_heads_take_the_runs_bytes() {
        let mut head = hyper::HeaderMap::new();
        head.insert("x-a", hyper::header::HeaderValue::from_static("12345")); // 3 + 5 + 4 = 12
        let left = AtomicUsize::new(30);
        take_head(&left, &head).expect("the first head fits");
        take_head(&left, &head).expect("the second head fits");
        assert_eq!(left.load(Ordering::Relaxed), 6);
        let error = take_head(&left, &head).expect_err("a third is past what is left");
        assert!(message(&error).contains("response heads exceed its memory limit"), "{error:?}");
        assert_eq!(left.load(Ordering::Relaxed), 6, "a refused head takes nothing");
    }

    /// A run's budget grants three bodies the full write, whatever its memory
    /// limit; a fourth alive at once is made past it.
    #[test]
    fn a_runs_budget_is_three_full_bodies() {
        let bodies = OutgoingBodies::new(OUTGOING_BODIES_BUDGET_BYTES);
        for i in 0..3 {
            assert_eq!(bodies.open(), OUTGOING_BODY_CHUNK_BYTES, "body {i}");
        }
        assert_eq!(bodies.open(), OVER_BUDGET_CHUNK_BYTES, "the fourth body");
    }

    /// Shares are given back by the requests that carry the bodies, whichever
    /// grant each had: once they are, a new body gets the full write again.
    #[test]
    fn a_share_given_back_makes_room_for_a_full_body() {
        let bodies = OutgoingBodies::new(OUTGOING_BODY_WORST_BYTES);
        assert_eq!(bodies.open(), OUTGOING_BODY_CHUNK_BYTES);
        assert_eq!(bodies.open(), OVER_BUDGET_CHUNK_BYTES, "past the budget");
        drop(BodyReservation(bodies.clone()));
        assert_eq!(bodies.open(), OVER_BUDGET_CHUNK_BYTES, "two bodies alive, one share's room");
        drop(BodyReservation(bodies.clone()));
        drop(BodyReservation(bodies.clone()));
        assert_eq!(bodies.reserved.load(Ordering::Relaxed), 0);
        assert_eq!(bodies.open(), OUTGOING_BODY_CHUNK_BYTES);
    }

    /// Requests dropped while a resolver that does not answer looks their names
    /// up: only [`MAX_OPEN_CONNECTIONS`] lookups ever start, each holds its slot
    /// past its request's drop until the resolver answers, the requests still
    /// waiting for a slot never look anything up, and every slot is back once
    /// the resolver answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropped_requests_leave_at_most_the_runs_slots_in_lookups() {
        use std::sync::RwLock;
        let slots = Arc::new(Semaphore::new(MAX_OPEN_CONNECTIONS));
        let gate = Arc::new(RwLock::new(()));
        let held = gate.write().unwrap();
        let started = Arc::new(AtomicUsize::new(0));
        let (began_tx, mut began) = tokio::sync::mpsc::unbounded_channel();
        let mut requests = Vec::new();
        for _ in 0..4 * MAX_OPEN_CONNECTIONS {
            let (slots, gate, started, began_tx) = (slots.clone(), gate.clone(), started.clone(), began_tx.clone());
            requests.push(tokio::spawn(async move {
                let slot = slots.acquire_owned().await.expect("the run's slots are open");
                resolve_in_slot(slot, "slow.example".to_string(), 443, move |_, _| {
                    started.fetch_add(1, Ordering::SeqCst);
                    let _ = began_tx.send(());
                    drop(gate.read().unwrap());
                    Err(std::io::Error::other("the resolver gave up"))
                })
                .await
            }));
        }
        for _ in 0..MAX_OPEN_CONNECTIONS {
            began.recv().await.expect("a lookup started");
        }
        assert_eq!(slots.available_permits(), 0, "every slot is in a lookup");
        for request in &requests {
            request.abort();
        }
        for request in requests {
            assert!(request.await.expect_err("dropped").is_cancelled());
        }
        assert_eq!(slots.available_permits(), 0, "a dropped request's lookup still holds its slot");
        assert_eq!(started.load(Ordering::SeqCst), MAX_OPEN_CONNECTIONS, "no lookup past the run's slots");
        drop(held);
        let all = tokio::time::timeout(std::time::Duration::from_secs(10), slots.acquire_many(MAX_OPEN_CONNECTIONS as u32))
            .await
            .expect("every slot is back once the resolver answers")
            .unwrap();
        drop(all);
        assert_eq!(started.load(Ordering::SeqCst), MAX_OPEN_CONNECTIONS, "and none started after");
    }

    /// A lookup's addresses come back with its slot, for the connection to
    /// keep; a failed lookup is the request's error, and its slot is free.
    #[tokio::test]
    async fn a_lookup_gives_its_slot_back_with_the_addresses() {
        let slots = Arc::new(Semaphore::new(1));
        let addr: std::net::SocketAddr = "93.184.215.14:443".parse().unwrap();
        let slot = slots.clone().acquire_owned().await.unwrap();
        let (slot, addrs) = resolve_in_slot(slot, "a.example".to_string(), 443, move |host, port| {
            assert_eq!((host, port), ("a.example", 443));
            Ok(vec![addr])
        })
        .await
        .expect("resolved");
        assert_eq!(addrs, vec![addr]);
        assert_eq!(slots.available_permits(), 0, "the slot comes back held");
        drop(slot);
        let slot = slots.clone().acquire_owned().await.unwrap();
        let err = resolve_in_slot(slot, "b.example".to_string(), 443, |_, _| Err(std::io::Error::other("nxdomain")))
            .await
            .expect_err("a failed lookup");
        assert!(message(&err).contains("dns resolution failed: nxdomain"), "{err:?}");
        assert_eq!(slots.available_permits(), 1);
    }
}

#[cfg(test)]
mod outgoing_body_budget_tests {
    use std::time::Duration;

    use wasmtime_wasi_http::p2::body::{HostOutgoingBody, StreamContext};
    use wasmtime_wasi_io::streams::OutputStream;

    use super::*;
    use crate::connector_manifest::AllowedHost;

    /// A body as the crate makes it for `[method]outgoing-request.body`: the
    /// hooks asked, then `HostOutgoingBody::new` with what they answered.
    fn make_body(bodies: &OutgoingBodies, size: Option<u64>) -> (HostOutgoingBody, WasiBody) {
        let chunk = bodies.open();
        HostOutgoingBody::new(StreamContext::Request, size, OUTGOING_BODY_BUFFER_CHUNKS, chunk)
    }

    /// Writes into `stream`, without waiting, as much as it accepts. Returns
    /// the bytes accepted.
    fn fill(stream: &mut Box<dyn OutputStream>, data: &Bytes) -> usize {
        let mut accepted = 0;
        loop {
            let permit = stream.check_write().expect("the stream is open");
            if permit == 0 {
                return accepted;
            }
            let n = permit.min(data.len());
            stream.write(data.slice(..n)).expect("a write within the permit");
            accepted += n;
        }
    }

    /// A guest that makes body after body and writes each as full as it goes
    /// without ever sending one: the bodies granted the full write are the
    /// budget over the share and hold no more than the budget; each of the
    /// rest holds its channel's writes of [`OVER_BUDGET_CHUNK_BYTES`].
    #[test]
    fn unsent_bodies_past_the_budget_hold_their_channels_small_writes() {
        let budget = 4 * OUTGOING_BODY_WORST_BYTES;
        let bodies = OutgoingBodies::new(budget);
        let data = Bytes::from(vec![0_u8; OUTGOING_BODY_CHUNK_BYTES]);
        let mut kept = Vec::new();
        let (mut full, mut held_full) = (0, 0);
        let (mut over, mut held_over) = (0, 0);
        for _ in 0..1_000 {
            let (mut body, hyper_body) = make_body(&bodies, None);
            let mut stream = body.take_output_stream().expect("a new body's stream");
            let accepted = fill(&mut stream, &data);
            if accepted > (OUTGOING_BODY_BUFFER_CHUNKS + 1) * OVER_BUDGET_CHUNK_BYTES {
                full += 1;
                held_full += accepted;
            } else {
                over += 1;
                held_over += accepted;
            }
            kept.push((body, hyper_body, stream));
        }
        assert_eq!(full, 4, "the budget over the share");
        assert!(held_full <= budget, "{held_full} bytes held under a budget of {budget}");
        assert_eq!(held_full, 4 * (OUTGOING_BODY_BUFFER_CHUNKS + 1) * OUTGOING_BODY_CHUNK_BYTES);
        assert_eq!(
            held_over,
            over * (OUTGOING_BODY_BUFFER_CHUNKS + 1) * OVER_BUDGET_CHUNK_BYTES,
            "an over-budget body's channel holds its small writes"
        );
    }

    /// A request carrying a body takes the share back when it is refused before
    /// any connection; a request with no body never touches the budget.
    #[tokio::test]
    async fn a_refused_request_gives_its_bodys_share_back_and_an_empty_one_takes_none() {
        let (stop, cancel) = RunStop::new();
        let log = Arc::new(Mutex::new(EgressLog::default()));
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let policy = NetworkPolicy::Allowlist(vec![AllowedHost { host: "api.example.com".into(), timeout_secs: None }]);
        let mut hooks = GuestHttp::new(policy, log, deadline, stop, cancel, usize::MAX);
        let bodies = hooks.bodies.clone();

        let empty = http_body_util::Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync();
        let request = hyper::Request::builder().uri("https://evil.example.net/").body(empty).unwrap();
        assert!(Pin::from(hooks.send_request(request, None, Box::new(async { Ok(()) }))).await.is_err());
        assert_eq!(bodies.reserved.load(Ordering::Relaxed), 0, "an empty request took no share");

        let chunk = hooks.p2_outgoing_body_chunk_size();
        assert_eq!(chunk, OUTGOING_BODY_CHUNK_BYTES);
        assert_eq!(bodies.reserved.load(Ordering::Relaxed), OUTGOING_BODY_WORST_BYTES, "the body took its share");
        let (_body, hyper_body) = HostOutgoingBody::new(StreamContext::Request, None, OUTGOING_BODY_BUFFER_CHUNKS, chunk);
        let request = hyper::Request::builder().uri("https://evil.example.net/").body(hyper_body).unwrap();
        assert!(Pin::from(hooks.send_request(request, None, Box::new(async { Ok(()) }))).await.is_err());
        assert_eq!(bodies.reserved.load(Ordering::Relaxed), 0, "the refused request gave its body's share back");
    }

    /// A server on 127.0.0.1 that reads one request's body to its
    /// `content-length` and answers with the bytes it read in `x-received`.
    async fn counting_server() -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                    return;
                }
                head.push(byte[0]);
            }
            let length = String::from_utf8_lossy(&head)
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().to_string()))
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let mut received = 0;
            let mut buf = vec![0_u8; 1 << 16];
            while received < length {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received += n,
                }
            }
            let answer = format!("HTTP/1.1 200 OK\r\nx-received: {received}\r\ncontent-length: 0\r\n\r\n");
            let _ = stream.write_all(answer.as_bytes()).await;
            // The connection stays open until the client ends it.
            while stream.read(&mut buf).await.unwrap_or(0) > 0 {}
        });
        addr
    }

    fn plain_http(addr: std::net::SocketAddr, len: usize, body: WasiBody) -> hyper::Request<WasiBody> {
        hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(format!("http://{addr}/upload"))
            .header(hyper::header::HOST, addr.to_string())
            .header(hyper::header::CONTENT_LENGTH, len.to_string())
            .body(body)
            .unwrap()
    }

    fn options() -> Option<RequestOptions> {
        Some(RequestOptions {
            connect_timeout: Some(Duration::from_secs(5)),
            first_byte_timeout: Some(Duration::from_secs(30)),
            between_bytes_timeout: Some(Duration::from_secs(30)),
        })
    }

    fn slot() -> OwnedSemaphorePermit {
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()
    }

    /// An upload of `len` bytes written after the request is handed over, as a
    /// client writes it — as much as each `check-write` permits — and sent
    /// whole over a pinned connection; the share is given back when the
    /// connection ends. `write` is the grant the body is expected to get.
    async fn upload_after_handle(bodies: Arc<OutgoingBodies>, len: usize, write: usize) {
        let (mut body, hyper_body) = make_body(&bodies, Some(len as u64));
        let mut stream = body.take_output_stream().expect("a new body's stream");
        assert_eq!(stream.check_write().unwrap(), write, "the body's grant");
        let writer = tokio::spawn(async move {
            let data = Bytes::from(vec![7_u8; OUTGOING_BODY_CHUNK_BYTES]);
            let mut left = len;
            while left > 0 {
                stream.ready().await;
                let permit = stream.check_write().expect("the stream is open");
                let n = permit.min(left).min(data.len());
                if n > 0 {
                    stream.write(data.slice(..n)).expect("a write within the permit");
                    left -= n;
                }
            }
            drop(stream);
            body.finish(None).expect("the body is as long as it said");
        });

        let reserved_before = bodies.reserved.load(Ordering::Relaxed);
        let addr = counting_server().await;
        let share = BodyReservation(bodies.clone());
        let (response, io) = pinned_http::send_to(plain_http(addr, len, hyper_body), options(), "127.0.0.1", &[addr], (slot(), share))
            .await
            .expect("the upload is sent");
        writer.await.expect("the writer finished");
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-received"], len.to_string().as_str(), "the server read every byte");
        assert_eq!(bodies.reserved.load(Ordering::Relaxed), reserved_before, "held while the connection is open");

        drop(response);
        Pin::from(io).await.expect("the connection ends cleanly");
        assert_eq!(
            bodies.reserved.load(Ordering::Relaxed),
            reserved_before - OUTGOING_BODY_WORST_BYTES,
            "given back when it ends"
        );
    }

    /// A 40 MiB upload under a budget of one share is granted the full write
    /// and sent whole; once its share is back, the next body has the full
    /// write again.
    #[tokio::test]
    async fn a_large_upload_within_the_limit_is_sent_whole_and_gives_its_share_back() {
        let bodies = OutgoingBodies::new(OUTGOING_BODY_WORST_BYTES);
        upload_after_handle(bodies.clone(), 40 * 1024 * 1024, OUTGOING_BODY_CHUNK_BYTES).await;
        assert_eq!(bodies.reserved.load(Ordering::Relaxed), 0);
        assert_eq!(bodies.open(), OUTGOING_BODY_CHUNK_BYTES, "and the next body has the full write");
    }

    /// An upload made past the budget is sent whole in writes of
    /// [`OVER_BUDGET_CHUNK_BYTES`].
    #[tokio::test]
    async fn a_large_upload_past_the_limit_is_sent_whole_in_small_writes() {
        let bodies = OutgoingBodies::new(OUTGOING_BODY_WORST_BYTES);
        assert_eq!(bodies.open(), OUTGOING_BODY_CHUNK_BYTES, "the budget's one full body");
        upload_after_handle(bodies.clone(), 8 * 1024 * 1024, OVER_BUDGET_CHUNK_BYTES).await;
    }

    /// A body written as a client that flushes each write writes it —
    /// [`OUTGOING_BODY_BUFFER_CHUNKS`] `blocking-write-and-flush` calls of 4096
    /// bytes (wasi-http-client 0.2.1 makes one), then `finish`, all before
    /// `handle` — is written without waiting on a connection, whether the body
    /// was granted the full write or made past the budget, and sent whole once
    /// the request is handed over.
    #[tokio::test]
    async fn flushed_writes_before_handle_fill_the_channel_and_are_sent() {
        const WRITE: usize = 4096;
        const LEN: usize = OUTGOING_BODY_BUFFER_CHUNKS * WRITE;
        for past_budget in [false, true] {
            let bodies = OutgoingBodies::new(OUTGOING_BODY_WORST_BYTES);
            if past_budget {
                assert_eq!(bodies.open(), OUTGOING_BODY_CHUNK_BYTES, "the budget's one full body");
            }
            let (mut body, hyper_body) = make_body(&bodies, Some(LEN as u64));
            let mut stream = body.take_output_stream().expect("a new body's stream");
            let grant = if past_budget { OVER_BUDGET_CHUNK_BYTES } else { OUTGOING_BODY_CHUNK_BYTES };
            assert_eq!(stream.check_write().unwrap(), grant);
            for i in 0..OUTGOING_BODY_BUFFER_CHUNKS {
                tokio::time::timeout(Duration::from_secs(5), stream.blocking_write_and_flush(Bytes::from(vec![7_u8; WRITE])))
                    .await
                    .unwrap_or_else(|_| panic!("write {i} (past the budget: {past_budget}) waited on a connection"))
                    .expect("the write is accepted");
            }
            drop(stream);
            body.finish(None).expect("the body is as long as it said");

            let addr = counting_server().await;
            let (response, _io) = pinned_http::send_to(
                plain_http(addr, LEN, hyper_body),
                options(),
                "127.0.0.1",
                &[addr],
                (slot(), BodyReservation(bodies.clone())),
            )
            .await
            .expect("the request is sent");
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["x-received"], LEN.to_string().as_str(), "the server read every byte");
        }
    }
}
