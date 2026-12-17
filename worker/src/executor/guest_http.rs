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
//! 3. **The SSRF filter** (`net_guard`): the name is resolved once and every
//!    address checked; internal, private, link-local and metadata addresses
//!    are refused.
//! 4. **The connection** goes to a checked address (`pinned_http`), never to a
//!    second resolution of the name.
//!
//! What a run's HTTP can make the worker hold is bounded: at most
//! [`MAX_OPEN_CONNECTIONS`] connections at once (a request waits for a free
//! one, within its own timeout); a response head of at most
//! `pinned_http::MAX_RESPONSE_HEAD_BYTES`; and the request bodies and response
//! heads of one run together held to the run's memory limit.
//!
//! A request gets its host's timeout from the manifest (or the default), cut
//! to what is left of the run. A request, and the body read after it, ends
//! when the run is cancelled.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use tokio::sync::Semaphore;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use defuse_outlayer_vm_runner::CancelToken;
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use wasmtime_wasi_http::{Error, RequestOptions, WasiBody, WasiHttpHooks};
use wasmtime_wasi_io::poll::Pollable;
use wasmtime_wasi_io::streams::{DynOutputStream, OutputStream, StreamError, StreamResult};

use super::pinned_http::{self, Sent};
use super::run_stop::{RunStop, StopReason};
use crate::connector_manifest::{EgressRecord, NetworkPolicy};

/// Connections one run may hold open at once. Each is a socket, a TLS session
/// and a read buffer in the worker, kept until its response body is read or
/// dropped.
pub(crate) const MAX_OPEN_CONNECTIONS: usize = 16;

/// After this many timed-out HTTP requests the run is stopped, with a penalty.
pub(crate) const HTTP_TIMEOUT_ABORT_THRESHOLD: u32 = 2;

/// What the run's outbound HTTP is held to, and what it records.
pub(crate) struct GuestHttp {
    network_policy: NetworkPolicy,
    egress_log: Arc<Mutex<Vec<EgressRecord>>>,
    /// When the run's time is up: no request is given more than what is left.
    run_deadline: std::time::Instant,
    timeouts: Arc<AtomicU32>,
    counted: Arc<Counted>,
    stop: RunStop,
    cancel: CancelToken,
    /// What is left of the bytes the run's request bodies and response heads
    /// may hold in the worker: its memory limit, spent and never returned.
    held_bytes: Arc<AtomicUsize>,
    connections: Arc<Semaphore>,
}

impl GuestHttp {
    pub(crate) fn new(
        network_policy: NetworkPolicy,
        egress_log: Arc<Mutex<Vec<EgressRecord>>>,
        run_deadline: std::time::Instant,
        stop: RunStop,
        cancel: CancelToken,
        held_bytes: usize,
    ) -> Self {
        Self {
            network_policy,
            egress_log,
            run_deadline,
            timeouts: Arc::new(AtomicU32::new(0)),
            counted: Arc::new(Counted::default()),
            stop,
            cancel,
            held_bytes: Arc::new(AtomicUsize::new(held_bytes)),
            connections: Arc::new(Semaphore::new(MAX_OPEN_CONNECTIONS)),
        }
    }

    /// `stream`, a request body's, held to what is left of the run's held
    /// bytes.
    pub(crate) fn budgeted(&self, stream: DynOutputStream) -> DynOutputStream {
        Box::new(BudgetedBody { inner: stream, left: self.held_bytes.clone() })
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
    fn once(flag: &AtomicBool, code: crate::ops_events::Code) {
        if !flag.swap(true, Ordering::Relaxed) {
            crate::ops_events::record(code, crate::ops_events::Route::GuestHttp);
        }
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
            Counted::once(&self.counted.egress_not_allowed, crate::ops_events::Code::GuestEgressNotAllowed);
            tracing::warn!(reason = %reason, "WASI HTTP blocked (not in manifest allowlist)");
            return refused(Error::InternalError(Some(reason)));
        }

        let counted = self.counted.clone();
        let timeouts = self.timeouts.clone();
        let stop = self.stop.clone();
        let cancel = self.cancel.clone();
        let held = self.held_bytes.clone();
        let connections = self.connections.clone();
        let send = async move {
            // An IPv6 literal comes bracketed in the URI; the lookup takes it bare.
            let name = host.trim_start_matches('[').trim_end_matches(']');
            let addrs = match tokio::net::lookup_host((name, port)).await {
                Ok(addrs) => match crate::net_guard::checked_addresses(addrs.collect()) {
                    Some(addrs) => addrs,
                    None => {
                        Counted::once(&counted.private_destination, crate::ops_events::Code::GuestPrivateDestination);
                        tracing::warn!("WASI HTTP blocked (internal/private destination): {:?}", url);
                        return Err(Error::InternalError(Some(
                            "destination blocked: internal/private/link-local address".to_string(),
                        )));
                    }
                },
                Err(e) => return Err(Error::InternalError(Some(format!("dns resolution failed: {e}")))),
            };

            let limit = std::time::Duration::from_secs(timeout_secs);
            // Waiting for a free connection counts against the request's own
            // timeout.
            let connect_and_send = async {
                let slot = connections
                    .acquire_owned()
                    .await
                    .map_err(|_| Error::InternalError(Some("the run's connections are closed".to_string())))?;
                pinned_http::send_to(request, options, &host, &addrs, slot).await
            };
            match tokio::time::timeout(limit, connect_and_send).await {
                Ok(Ok((response, io))) => {
                    take_head(&held, response.headers())?;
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

    /// More buffered chunks than the crate's default of one: an HTTP client
    /// guest commonly writes a whole body in one call.
    fn p2_outgoing_body_buffer_chunks(&mut self) -> usize {
        16
    }

    fn p2_outgoing_body_chunk_size(&mut self) -> usize {
        16 * 1024 * 1024
    }
}

/// Takes a response head's bytes from what the run has left, or refuses the
/// response. A head stays in the worker, outside the guest's memory, for as
/// long as the guest keeps the response, so the heads of one run share the
/// run's held bytes with its request bodies.
fn take_head(left: &AtomicUsize, headers: &hyper::HeaderMap) -> Result<(), Error> {
    // Each header's name and value, plus the `": "` and CRLF around them.
    let head: usize = headers.iter().map(|(name, value)| name.as_str().len() + value.len() + 4).sum();
    left.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(head))
        .map(|_| ())
        .map_err(|_| Error::InternalError(Some("the run's HTTP response heads exceed its memory limit".to_string())))
}

/// A request body's stream that takes no more bytes than the run has left.
///
/// A body's bytes wait in the worker, outside the guest's memory, until the
/// request is sent and the far side reads them. So the bytes of all the
/// request bodies of one run, together with its response heads, are held to
/// the run's memory limit, and a write past it fails: what a run can make the
/// worker hold is bounded by the number it runs under.
struct BudgetedBody {
    inner: DynOutputStream,
    left: Arc<AtomicUsize>,
}

/// The error of a write past the run's request-body bytes.
fn over_the_body_limit() -> StreamError {
    StreamError::LastOperationFailed(wasmtime::format_err!(
        "the run's HTTP request bodies exceed its memory limit"
    ))
}

#[async_trait::async_trait]
impl Pollable for BudgetedBody {
    async fn ready(&mut self) {
        self.inner.ready().await;
    }
}

#[async_trait::async_trait]
impl OutputStream for BudgetedBody {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        let taken = self.left.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(bytes.len()));
        if taken.is_err() {
            return Err(over_the_body_limit());
        }
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> StreamResult<()> {
        self.inner.flush()
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        let permitted = self.inner.check_write()?;
        let left = self.left.load(Ordering::Relaxed);
        if permitted > 0 && left == 0 {
            return Err(over_the_body_limit());
        }
        Ok(permitted.min(left))
    }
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

    fn hooks(policy: NetworkPolicy) -> (GuestHttp, Arc<Mutex<Vec<EgressRecord>>>, RunStop) {
        let (stop, cancel) = RunStop::new();
        let log = Arc::new(Mutex::new(Vec::new()));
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
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].host, "evil.example.net");
        assert!(!log[0].allowed);
    }

    #[tokio::test]
    async fn a_private_destination_is_refused() {
        let (mut hooks, log, _stop) = hooks(NetworkPolicy::Unrestricted);
        for uri in ["http://127.0.0.1:1/", "http://10.0.0.1/", "http://169.254.169.254/latest/meta-data", "http://[::1]:8080/"] {
            let error = send(&mut hooks, uri).await;
            assert!(message(&error).contains("destination blocked"), "{uri}: {error:?}");
        }
        assert!(log.lock().unwrap().iter().all(|r| r.allowed), "the allowlist passed them; the SSRF filter refused");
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

    /// Response heads take the run's held bytes, the same count request bodies
    /// take: a head past what is left is refused, and refusing it takes nothing.
    #[test]
    fn response_heads_take_the_runs_held_bytes() {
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

    /// A run's request bodies take its bytes and no more: writes share one
    /// count across bodies, and the write past it fails without reaching the
    /// body.
    #[test]
    fn request_bodies_are_held_to_the_runs_bytes() {
        let (hooks, _, _) = {
            let (stop, cancel) = RunStop::new();
            let log = Arc::new(Mutex::new(Vec::new()));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            (GuestHttp::new(NetworkPolicy::Unrestricted, log.clone(), deadline, stop.clone(), cancel, 10), log, stop)
        };
        let first = wasmtime_wasi::p2::pipe::MemoryOutputPipe::new(1024);
        let second = wasmtime_wasi::p2::pipe::MemoryOutputPipe::new(1024);
        let mut a = hooks.budgeted(Box::new(first.clone()));
        let mut b = hooks.budgeted(Box::new(second.clone()));

        assert_eq!(a.check_write().unwrap(), 10);
        a.write(Bytes::from_static(b"123456")).unwrap();
        assert_eq!(b.check_write().unwrap(), 4, "what the first body took is gone for the second");
        assert!(b.write(Bytes::from_static(b"12345")).is_err(), "one byte past the run's count");
        assert!(second.contents().is_empty(), "a refused write reaches nothing");
        b.write(Bytes::from_static(b"1234")).unwrap();
        assert!(a.check_write().is_err(), "nothing is left");
        assert_eq!(first.contents().len() + second.contents().len(), 10);
    }
}
