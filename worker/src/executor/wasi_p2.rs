//! WASI Preview 2 (Component Model) executor
//!
//! Executes WASM components compiled with wasm32-wasip2 target.
//!
//! ## Features
//! - Component model with typed interfaces
//! - HTTP/HTTPS requests via wasi-http
//! - NEAR RPC proxy via host functions `near:rpc/api@0.1.0` (when ExecutionContext is provided)
//! - Advanced filesystem operations
//! - Async execution
//!
//! ## Requirements
//! - wasmtime 36 (LTS)
//! - WASM component format (not core module)
//! - wasi:cli/run interface

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::debug;
use wasmtime::component::{Component, Linker};
use wasmtime::*;

/// Global WASM engine for WASI P2 components (component model)
///
/// IMPORTANT: This engine is ONLY for P2 components. P1 modules have their own engine.
///
/// Configuration:
/// - wasm_component_model = true (required for P2)
/// - async_support = true (required for wasi-http)
/// - consume_fuel = true (instruction metering)
///
/// Creating Engine is expensive (~50-100ms). By reusing a single instance,
/// we avoid this overhead on every execution.
///
/// Note: CompiledCache entries are tied to this Engine configuration.
/// If config changes, cached entries will fail to deserialize and be recompiled.
static WASM_ENGINE_P2: OnceLock<Engine> = OnceLock::new();

/// Get or initialize the global P2 engine
///
/// This engine has component_model=true and is NOT compatible with P1 modules.
fn get_p2_engine() -> &'static Engine {
    WASM_ENGINE_P2.get_or_init(|| {
        tracing::info!("⚡ Initialized global WASM engine for P2 (component model)");
        Engine::new(&p2_engine_config()).expect("Failed to create P2 WASM engine")
    })
}

/// The configuration of the P2 engine: the one the compiled cache's artifacts
/// are made with and checked against.
pub(crate) fn p2_engine_config() -> Config {
    let mut config = Config::new();
    config.wasm_component_model(true); // P2 ONLY: component model
    config.async_support(true);        // Required for wasi-http
    config.consume_fuel(true);         // Instruction metering
    config.epoch_interruption(true);   // Allow interrupting host calls (wasi-http)
    // No shared memories: a store's limiter is never asked about them
    // (`sandbox::RunLimits`).
    config.wasm_threads(false);
    config
}
use wasmtime_wasi::{DirPerms, FilePerms, ResourceTable, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wasi::p2::bindings::CommandPre;
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpView};
use wasmtime_wasi_http::body::HyperOutgoingBody;
use wasmtime_wasi_http::types::{HostFutureIncomingResponse, OutgoingRequestConfig};

use crate::api_client::ResourceLimits;
use crate::compiled_cache::{CompiledCache, ContentKey};
use crate::connector_manifest::{EgressLog, NetworkPolicy};
use crate::outlayer_rpc::RpcHostState;
use crate::outlayer_storage::{StorageClient, StorageHostState, add_storage_to_linker};
use crate::outlayer_payment::{PaymentHostState, add_payment_to_linker};
use crate::outlayer_vrf::{VrfHostState, add_vrf_to_linker};
use crate::outlayer_wallet::{WalletHostState, add_wallet_to_linker};
use crate::signing_keys::{SigningKeys, SigningKeysHostState, add_signing_keys_to_linker};
use crate::encryption_keys::{EncryptionKeys, EncryptionKeysHostState, add_encryption_keys_to_linker};
use crate::tasks::{add_tasks_to_linker, TasksHostState};

use super::ExecutionContext;

/// After this many timed-out HTTP requests, WASI execution is aborted
const HTTP_TIMEOUT_ABORT_THRESHOLD: u32 = 2;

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

/// Which guest-HTTP ops codes a run has counted (see `HostState::ops_guest_counted`).
#[derive(Default)]
struct GuestHttpCounted {
    private_destination: std::sync::atomic::AtomicBool,
    egress_not_allowed: std::sync::atomic::AtomicBool,
}

impl GuestHttpCounted {
    /// Count `code` unless this run already did. True the first time: the
    /// one time this run's refusal of that kind is written to the log.
    fn once(flag: &std::sync::atomic::AtomicBool, code: crate::ops_events::Code) -> bool {
        let first = !flag.swap(true, std::sync::atomic::Ordering::Relaxed);
        if first {
            crate::ops_events::record(code, crate::ops_events::Route::GuestHttp);
        }
        first
    }
}

/// Host state for WASI P2 execution
///
/// Contains WASI context, HTTP context, and optionally RPC proxy, storage, payment, VRF, and wallet state.
struct HostState {
    wasi_ctx: WasiCtx,
    /// Holds every `fields` resource to [`MAX_FIELDS_BYTES`] (`run_http_ctx`).
    wasi_http_ctx: WasiHttpCtx,
    table: ResourceTable,
    /// RPC proxy state (only present if ExecutionContext has outlayer_rpc)
    rpc_state: Option<RpcHostState>,
    /// Storage state (only present if ExecutionContext has storage_config)
    storage_state: Option<StorageHostState>,
    /// Payment state (only present if attached_usd > 0)
    payment_state: Option<PaymentHostState>,
    /// VRF state (only present if keystore configured + request_id available)
    vrf_state: Option<VrfHostState>,
    /// Wallet state (only present if wallet_id in execution request)
    wallet_state: Option<WalletHostState>,
    /// This run's signing keys (only present if the component imports
    /// `outlayer:signing-keys/api`). Dropped with the store, at the end of the run.
    signing_keys_state: Option<SigningKeysHostState>,
    /// This run's encryption keys (only present if the component imports
    /// `outlayer:encryption-keys/api`). Dropped with the store, at the end of the run.
    encryption_keys_state: Option<EncryptionKeysHostState>,
    /// This run's tasks (only present if the component imports
    /// `outlayer:tasks/api`). Dropped with the store, at the end of the run.
    tasks_state: Option<TasksHostState>,
    /// Counter for timed-out HTTP requests (shared with spawned tasks)
    http_timeout_count: Arc<std::sync::atomic::AtomicU32>,
    /// The guest-HTTP ops codes this run has already counted: each is counted once per run, so a
    /// guest looping on a refused request costs one event, not one per request.
    ops_guest_counted: Arc<GuestHttpCounted>,
    /// Engine handle to force epoch interrupt when aborting due to HTTP abuse (Engine::clone is Arc)
    engine_handle: &'static Engine,
    /// Outbound-domain allowlist for this execution (§C3). Layered ON TOP of
    /// the SSRF filter, never instead of it.
    network_policy: NetworkPolicy,
    /// Every outbound request this run attempted, allowed or refused: the
    /// first `MAX_EGRESS_RECORDS` recorded, the rest counted. Read back by the
    /// caller after the guest finishes and submitted to the audit.
    egress_log: Arc<Mutex<EgressLog>>,
    /// The run's bounds (`sandbox::store_limits`), consulted by wasmtime on
    /// every growth of a memory or a table.
    limits: super::sandbox::RunLimits,
    /// When the run's time is up: an outbound request is never given more
    /// than what is left.
    run_deadline: std::time::Instant,
    /// The run's outbound lookups and open connections, at most
    /// [`MAX_OPEN_CONNECTIONS`]: a request waits for a free one within its own
    /// timeout, holds it through its name's lookup (`resolve_in_slot`), and
    /// its connection keeps it until it ends (`pinned_http::send_to`).
    http_connections: Arc<tokio::sync::Semaphore>,
    /// What is left of the bytes the run's response heads may hold in the
    /// worker: its memory limit, spent and never returned.
    http_head_bytes: Arc<std::sync::atomic::AtomicUsize>,
    /// The run's outgoing bodies, held to [`OUTGOING_BODIES_BUDGET_BYTES`].
    http_bodies: Arc<OutgoingBodies>,
}

/// Writes an outgoing body buffers: the crate's channel for a body holds
/// this many plus one (`HostOutgoingBody::new`, wasmtime-wasi-http 36.0.20).
/// Before `handle` nothing takes writes out of the channel, and
/// `blocking-flush` and `blocking-write-and-flush` return only once it has a
/// free slot again: a client that flushes after each write gets this many
/// writes in before `handle`, and the next one waits for it.
const OUTGOING_BODY_BUFFER_CHUNKS: usize = 16;

/// The largest write a body accepts while the run's bodies fit
/// [`OUTGOING_BODIES_BUDGET_BYTES`]: a client that writes as much as
/// `check-write` permits sends a large upload in few writes.
const OUTGOING_BODY_CHUNK_BYTES: usize = 1024 * 1024;

/// The write a body made past the run's budget accepts. A client that writes
/// a small body before `handle` gets it into the channel's writes, with room
/// left: wasi-http-client 0.2.1 writes its whole body in one
/// `blocking-write-and-flush` (at most 4096 bytes), which waits for that room
/// before it returns. A larger body is sent in writes of this size once the
/// request is handed over.
const OVER_BUDGET_CHUNK_BYTES: usize = 4 * 1024;

/// What hyper's HTTP/1 connection holds of a body before it stops taking more:
/// it takes another write only while what it has not yet written is under
/// this (`DEFAULT_MAX_BUFFER_SIZE` and `WriteBuf::can_buffer` in hyper 1.12's
/// `proto/h1/io.rs`; `pinned_http` leaves the limit at its default).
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

/// The share of the run's budget every body takes: the most a body granted
/// the full write holds.
const OUTGOING_BODY_WORST_BYTES: usize = body_worst_bytes(OUTGOING_BODY_CHUNK_BYTES);

/// What a run's outgoing bodies granted the full write hold in the worker
/// together: three such bodies at once. It is a fixed amount, not the run's
/// memory limit: the bodies are held outside the guest's memory, beside it,
/// and a worker machine is sized for the guest's memory and little more
/// (`DEFAULT_MEMORY_CEILING_MB`).
const OUTGOING_BODIES_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// The resources one run's table holds at once (wasmtime's default is
/// 1,000,000): requests, bodies, streams, fields, pollables, descriptors.
/// Every host object a guest keeps is one entry, so this bounds how many it
/// keeps — the bodies past the run's budget among them (see
/// [`OutgoingBodies`]). A request in flight takes about a dozen, and at most
/// [`MAX_OPEN_CONNECTIONS`] are connected at once; a call that would make one
/// past the bound traps the run.
const MAX_LIVE_RESOURCES: usize = 1_000;

/// A run's resource table, held to [`MAX_LIVE_RESOURCES`].
fn run_table() -> ResourceTable {
    let mut table = ResourceTable::new();
    table.set_max_capacity(MAX_LIVE_RESOURCES);
    table
}

/// The bytes one `fields` resource a guest builds may hold, as
/// wasmtime-wasi-http 36.0.20 counts them (`FieldMap`): each name's bytes plus
/// the size of a `HeaderName` (32 B) once per distinct name, and each value's
/// bytes plus the size of a `HeaderValue` (40 B) for every value. The same as a
/// response head's bound ([`super::pinned_http::MAX_RESPONSE_HEAD_BYTES`]). A
/// guest's header and trailer bytes are copied into the worker, outside its
/// memory; a `fields.from-list`, `set` or `append` that would take one past
/// this traps the run (the crate's default is 2 GiB a resource).
///
/// `from-list` builds the whole `http::HeaderMap` before it counts it, and
/// the map panics past 24,576 distinct names (its capacity, 32,768, at a load
/// of three quarters): a list of that many names ends the run as a failure
/// (`sandbox::await_run`), before the count would have trapped it.
///
/// Every `fields` resource of a run is held to about this. A guest's own are
/// refused past it; `fields.clone` copies one without the check, but it is no
/// larger than what it copies and shares its names' and values' bytes; a
/// response's head arrives under [`super::pinned_http::MAX_RESPONSE_HEAD_BYTES`]
/// and its trailers under 16 KiB, each with at most 100 headers (hyper 1.12's
/// defaults, which `pinned_http` keeps), at most about 71 KiB counted. With at
/// most [`MAX_LIVE_RESOURCES`] resources alive, a run's fields hold at most
/// 1,000 × 71 KiB as the crate counts them: under 70 MiB. The count is not the
/// memory: a header map keeps each entry in a bucket larger than the 72 B
/// counted for it, an index, room it grew into, and an allocation for each
/// name and each value that has bytes. A resource at the limit made of headers of a few bytes
/// holds about 170 KiB of heap (http 1.5, measured for 860 distinct names or
/// 1,600 values of one name), so a run's guest-built fields can hold about
/// 1,000 × 170 KiB, about 166 MiB, outside its memory limit. These figures are
/// what a run keeps. While a `fields` call runs, the crate first copies the
/// guest's whole argument and builds the map before it counts, a transient peak
/// several times the guest's list that only running guests in a process with a
/// memory limit bounds.
const MAX_FIELDS_BYTES: usize = super::pinned_http::MAX_RESPONSE_HEAD_BYTES;

/// A run's `wasi:http` context: every `fields` resource held to
/// [`MAX_FIELDS_BYTES`].
fn run_http_ctx() -> WasiHttpCtx {
    let mut ctx = WasiHttpCtx::new();
    ctx.set_field_size_limit(MAX_FIELDS_BYTES);
    ctx
}

/// A run's outgoing bodies against its budget,
/// [`OUTGOING_BODIES_BUDGET_BYTES`]. A body's bytes are held in the worker,
/// outside the guest's memory, from its first write until the connection that
/// sends it ends: its response read to the end or dropped.
///
/// Every body takes a share of [`OUTGOING_BODY_WORST_BYTES`] when the crate
/// makes it: wasmtime-wasi-http 36.0.20 asks
/// `WasiHttpView::outgoing_body_chunk_size` once for each body it is asked for
/// (`[method]outgoing-request.body`, `[method]outgoing-response.body`), before
/// its own checks. The body is granted [`OUTGOING_BODY_CHUNK_BYTES`] only while
/// the shares of every body still alive, its own included, fit the budget;
/// past it, [`OVER_BUDGET_CHUNK_BYTES`]. A share is given back by the
/// [`BodyReservation`] made in `send_request` for the request that carries the
/// body: when that request is refused there or dropped before a connection,
/// or when the connection that sent it ends (`pinned_http::send_to` holds it
/// in the connection's task, which owns the body and hyper's write buffer).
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
/// table — its request, or the response it awaits once sent — so at most
/// [`MAX_LIVE_RESOURCES`] of them are alive, each holding its channel, and at
/// most [`MAX_OPEN_CONNECTIONS`] are in a connection. The run's outgoing bodies
/// therefore hold at most the budget, plus [`MAX_OPEN_CONNECTIONS`] ×
/// `body_worst_bytes(OVER_BUDGET_CHUNK_BYTES)` (16 × 484 KiB, 7.6 MiB), plus
/// [`MAX_LIVE_RESOURCES`] × ([`OUTGOING_BODY_BUFFER_CHUNKS`] + 1) ×
/// [`OVER_BUDGET_CHUNK_BYTES`] (1,000 × 17 × 4 KiB, 66.4 MiB): the budget and
/// under 75 MiB, under 139 MiB in all. Headers and trailers are held apart
/// from the bodies (see [`MAX_FIELDS_BYTES`]).
struct OutgoingBodies {
    /// The shares of the bodies made and not given back.
    reserved: std::sync::atomic::AtomicUsize,
    /// [`OUTGOING_BODIES_BUDGET_BYTES`], or a test's own.
    budget: usize,
}

impl OutgoingBodies {
    fn new(budget: usize) -> Arc<Self> {
        Arc::new(Self { reserved: std::sync::atomic::AtomicUsize::new(0), budget })
    }

    /// A new body's share taken, and the write it is granted.
    fn open(&self) -> usize {
        use std::sync::atomic::Ordering;
        let before = self
            .reserved
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |r| Some(r.saturating_add(OUTGOING_BODY_WORST_BYTES)))
            .unwrap_or_else(|r| r);
        if before.saturating_add(OUTGOING_BODY_WORST_BYTES) <= self.budget {
            OUTGOING_BODY_CHUNK_BYTES
        } else {
            OVER_BUDGET_CHUNK_BYTES
        }
    }
}

/// One body's share of [`OutgoingBodies`], given back when this is dropped.
struct BodyReservation(Arc<OutgoingBodies>);

impl Drop for BodyReservation {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        let _ = self.0.reserved.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |r| {
            Some(r.saturating_sub(OUTGOING_BODY_WORST_BYTES))
        });
    }
}

/// Connections one run may hold open at once, its names' lookups among them.
/// Each is a socket, a TLS session and a read buffer in the worker, kept until
/// its response body is read or dropped; a lookup is a thread of tokio's
/// blocking pool, kept until the resolver answers.
const MAX_OPEN_CONNECTIONS: usize = 16;

/// A name's addresses as the system resolver gives them: `getaddrinfo`
/// (musl's in the worker's image), which blocks its thread until it answers.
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
    slot: tokio::sync::OwnedSemaphorePermit,
    host: String,
    port: u16,
    lookup: impl FnOnce(&str, u16) -> std::io::Result<Vec<std::net::SocketAddr>> + Send + 'static,
) -> Result<(tokio::sync::OwnedSemaphorePermit, Vec<std::net::SocketAddr>), wasmtime_wasi_http::bindings::http::types::ErrorCode> {
    let failed = |reason: String| wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(Some(reason));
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

/// Takes a response head's bytes from what the run has left, or refuses the
/// response. A head stays in the worker, outside the guest's memory, for as
/// long as the guest keeps the response, so the heads of one run together are
/// held to the run's memory limit.
fn take_head(
    left: &std::sync::atomic::AtomicUsize,
    headers: &hyper::HeaderMap,
) -> Result<(), wasmtime_wasi_http::bindings::http::types::ErrorCode> {
    use std::sync::atomic::Ordering;
    // Each header's name and value, plus the `": "` and CRLF around them.
    let head: usize = headers.iter().map(|(name, value)| name.as_str().len() + value.len() + 4).sum();
    left.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(head))
        .map(|_| ())
        .map_err(|_| {
            wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(Some(
                "the run's HTTP response heads exceed its memory limit".to_string(),
            ))
        })
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView { ctx: &mut self.wasi_ctx, table: &mut self.table }
    }
}

impl WasiHttpView for HostState {
    fn ctx(&mut self) -> &mut WasiHttpCtx {
        &mut self.wasi_http_ctx
    }

    fn table(&mut self) -> &mut ResourceTable {
        &mut self.table
    }

    fn outgoing_body_buffer_chunks(&mut self) -> usize {
        OUTGOING_BODY_BUFFER_CHUNKS
    }

    /// Asked once for each body the crate makes: the body's share of the
    /// run's budget is taken here (see [`OutgoingBodies`]).
    fn outgoing_body_chunk_size(&mut self) -> usize {
        self.http_bodies.open()
    }

    fn send_request(
        &mut self,
        request: hyper::Request<HyperOutgoingBody>,
        config: OutgoingRequestConfig,
    ) -> wasmtime_wasi_http::HttpResult<HostFutureIncomingResponse> {
        // The share of the request's body, given back when the request is
        // dropped or the connection that sends it ends. A request made with no
        // body is sent with the crate's empty one, which is at its end from
        // the start and took no share.
        let body_share = (!hyper::body::Body::is_end_stream(request.body()))
            .then(|| BodyReservation(self.http_bodies.clone()));
        let timeout_count = self.http_timeout_count.clone();
        let engine = self.engine_handle; // &'static Engine

        // Check if already exceeded threshold before sending
        let current = timeout_count.load(std::sync::atomic::Ordering::Relaxed);
        if current >= HTTP_TIMEOUT_ABORT_THRESHOLD {
            tracing::warn!("WASI HTTP aborted: {} requests timed out, refusing new requests", current);
            return Ok(HostFutureIncomingResponse::ready(Ok(Err(
                wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(
                    Some(format!("Execution aborted: {} HTTP requests exceeded their timeout", current))
                )
            ))));
        }

        // For the log only: see `loggable_uri`.
        let url = loggable_uri(request.uri());
        let host = request.uri().host().map(|h| h.to_string());
        let port = request
            .uri()
            .port_u16()
            .unwrap_or(if request.uri().scheme_str() == Some("http") { 80 } else { 443 });
        let timeout_secs = request_timeout_secs(
            host.as_deref().and_then(|h| self.network_policy.timeout_for(h)),
            self.run_deadline.saturating_duration_since(std::time::Instant::now()),
        );
        let timeout_duration = std::time::Duration::from_secs(timeout_secs);

        // Body size as the guest declared it. Only used for the audit line, so
        // an absent Content-Length is recorded as unknown rather than guessed.
        let declared_bytes = request
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        // Domain allowlist (§C3), enforced BEFORE the request leaves and
        // before DNS resolution — a refused host must not even be looked up,
        // since a DNS query is itself an exfiltration channel.
        //
        // This layer is additional to the SSRF filter below, not a replacement
        // for it: the allowlist answers "may this project talk to that party",
        // the SSRF filter answers "is that party inside our infrastructure".
        // Both must pass.
        if let Some(reason) = crate::connector_manifest::decide_egress(
            &self.network_policy,
            host.as_deref(),
            declared_bytes,
            timeout_secs,
            &self.egress_log,
        ) {
            // Logged once a run, with the reason (which names a host of at
            // most a DNS name's length); every refusal is in the egress audit.
            if GuestHttpCounted::once(&self.ops_guest_counted.egress_not_allowed, crate::ops_events::Code::GuestEgressNotAllowed) {
                tracing::warn!("WASI HTTP blocked: {reason}; later refusals of this run are in its egress audit only");
            }
            return Ok(HostFutureIncomingResponse::ready(Ok(Err(
                wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(Some(reason)),
            ))));
        }

        let ops_guest_counted = self.ops_guest_counted.clone();
        let connections = self.http_connections.clone();
        let head_bytes = self.http_head_bytes.clone();
        let handle = wasmtime_wasi::runtime::spawn(async move {
            let Some(h) = host else {
                return Ok(Err(wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(Some(
                    "request has no host".to_string(),
                ))));
            };
            // Everything from here counts against the request's own timeout:
            // waiting for a free connection, the name's lookup, the connection.
            let connect_and_send = async {
                // The slot is taken before the name is looked up: the lookup
                // holds it until it returns (`resolve_in_slot`), and the
                // connection keeps it.
                let slot = connections.acquire_owned().await.map_err(|_| {
                    wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(Some(
                        "the run's connections are closed".to_string(),
                    ))
                })?;
                let (slot, addrs) = resolve_in_slot(slot, h.clone(), port, system_lookup).await?;
                // SSRF guard: a guest component must not reach internal /
                // private / link-local / cloud-metadata addresses from inside
                // the keys-bearing TEE. The name is resolved once, every
                // address is checked, and the connection goes to the checked
                // address (`pinned_http`), never to a fresh resolution of the
                // name. Public destinations are unaffected (guest HTTP to the
                // internet still works).
                let Some(addrs) = crate::net_guard::checked_addresses(addrs) else {
                    if GuestHttpCounted::once(&ops_guest_counted.private_destination, crate::ops_events::Code::GuestPrivateDestination) {
                        tracing::warn!("WASI HTTP blocked (internal/private destination), logged once a run: {:?}", url);
                    }
                    return Err(wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(Some(
                        "destination blocked: internal/private/link-local address".to_string(),
                    )));
                };
                super::pinned_http::send_to(request, config, &h, &addrs, (slot, body_share)).await
            };
            match tokio::time::timeout(timeout_duration, connect_and_send).await {
                Ok(Ok(response)) => Ok(take_head(&head_bytes, response.resp.headers()).map(|()| response)),
                Ok(Err(e)) => Ok(Err(e)),
                Err(_) => {
                    let count = timeout_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    tracing::warn!(
                        "WASI HTTP request timed out after {}s: {} (timeout count: {}/{})",
                        timeout_secs, url, count, HTTP_TIMEOUT_ABORT_THRESHOLD
                    );
                    if count == HTTP_TIMEOUT_ABORT_THRESHOLD {
                        // Once per run: the request that reaches the threshold ends it.
                        crate::ops_events::record(crate::ops_events::Code::GuestHttpTimeouts, crate::ops_events::Route::GuestHttp);
                    }
                    if count >= HTTP_TIMEOUT_ABORT_THRESHOLD {
                        tracing::error!("HTTP abuse detected: forcing WASI termination via epoch interrupt");
                        // Advance epoch well past any possible deadline to trigger trap.
                        // max_execution_seconds is at most ~180, +100 for safety margin.
                        for _ in 0..300 {
                            engine.increment_epoch();
                        }
                    }
                    Ok(Err(wasmtime_wasi_http::bindings::http::types::ErrorCode::ConnectionTimeout))
                }
            }
        });

        Ok(HostFutureIncomingResponse::pending(handle))
    }
}

impl HostState {
    /// Get RPC host state (for host function callbacks)
    fn rpc_state_mut(&mut self) -> &mut RpcHostState {
        self.rpc_state.as_mut().expect("RPC state not initialized")
    }

    /// Get storage host state (for host function callbacks)
    fn storage_state_mut(&mut self) -> &mut StorageHostState {
        self.storage_state.as_mut().expect("Storage state not initialized")
    }

    /// Get payment host state (for host function callbacks)
    fn payment_state_mut(&mut self) -> &mut PaymentHostState {
        self.payment_state.as_mut().expect("Payment state not initialized")
    }

    /// Get VRF host state (for host function callbacks)
    fn vrf_state_mut(&mut self) -> &mut VrfHostState {
        self.vrf_state.as_mut().expect("VRF state not initialized")
    }

    /// Get wallet host state (for host function callbacks)
    fn wallet_state_mut(&mut self) -> &mut WalletHostState {
        self.wallet_state.as_mut().expect("Wallet state not initialized")
    }

    /// Get signing-keys host state (for host function callbacks)
    fn signing_keys_state_mut(&mut self) -> &mut SigningKeysHostState {
        self.signing_keys_state.as_mut().expect("Signing keys state not initialized")
    }

    /// Get tasks host state (for host function callbacks)
    fn tasks_state_mut(&mut self) -> &mut TasksHostState {
        self.tasks_state.as_mut().expect("Tasks state not initialized")
    }

    /// Get encryption-keys host state (for host function callbacks)
    fn encryption_keys_state_mut(&mut self) -> &mut EncryptionKeysHostState {
        self.encryption_keys_state.as_mut().expect("Encryption keys state not initialized")
    }
}

/// Execute WASI Preview 2 component
///
/// # Arguments
/// * `wasm_bytes` - WASM component binary
/// * `wasm_content_sha256` - SHA256 **of the wasm bytes themselves**, the
///   compiled cache's key. It must be the content hash and nothing else: a key
///   that names coordinates (a repo and a commit) is shared by every build made
///   from them, and the entry filed under it would then be served for bytes it
///   was not compiled from. The cache is looked up under the hash of the bytes
///   it is handed ([`ContentKey`]); a hash passed here that differs from it
///   leaves the cache unused for this run.
/// * `compiled_cache` - Optional compiled component cache for ~10x speedup
/// * `input_data` - JSON input via stdin
/// * `limits` - Resource limits (memory, instructions, time)
/// * `env_vars` - Environment variables (from encrypted secrets, includes ATTACHED_USD)
/// * `print_stderr` - Print WASM stderr to worker logs
/// * `exec_ctx` - Execution context with optional RPC proxy
/// * `keys` - This run's declared signing and encryption keys, if it declares any
///
/// # Returns
/// * `Ok((output, fuel_consumed, refund_usd))` - Execution succeeded
///   - `refund_usd` is Some if WASM called refund_usd() host function
/// * `Err(_)` - Not a valid P2 component or execution failed
pub async fn execute(
    wasm_bytes: &[u8],
    wasm_content_sha256: Option<&str>,
    compiled_cache: Option<&Arc<Mutex<CompiledCache>>>,
    input_data: &[u8],
    limits: &ResourceLimits,
    env_vars: Option<HashMap<String, String>>,
    print_stderr: bool,
    exec_ctx: Option<&ExecutionContext>,
    keys: super::RunKeys,
    max_output_bytes: usize,
) -> Result<(Vec<u8>, u64, Option<u64>)> {
    let super::RunKeys { signing: signing_keys, encryption: encryption_keys, tasks: tasks_run } = keys;
    // Use global P2 engine (avoids ~50-100ms overhead per execution)
    let engine = get_p2_engine();

    // Try to load from compiled cache first (if checksum provided)
    // Hashed outside the cache's lock; the cache files nothing under any other name.
    let content_key = compiled_cache.map(|_| ContentKey::of(wasm_bytes));
    let cache_and_key = match (wasm_content_sha256, compiled_cache, content_key) {
        (Some(checksum), Some(cache), Some(key)) if key.as_str() == checksum => Some((cache, key)),
        (Some(checksum), Some(_), Some(key)) => {
            tracing::warn!("Compiled cache not used: the job's hash {} is not the bytes' {}", checksum, key.as_str());
            None
        }
        _ => None,
    };
    let component = if let Some((cache, key)) = cache_and_key {
        // Try cache hit
        let cached = cache.lock().ok().and_then(|mut c| c.get(&key, engine));

        if let Some(cached_component) = cached {
            debug!("⚡ Using compiled cache for {}", key.as_str());
            cached_component
        } else {
            // Cache miss - compile from bytes
            debug!("🔨 Compiling component (cache miss): {}", key.as_str());
            let component = Component::from_binary(&engine, wasm_bytes)
                .context("Not a valid WASI Preview 2 component")?;

            // Store in cache for next time
            if let Ok(mut c) = cache.lock() {
                if let Err(e) = c.put(&key, &component) {
                    tracing::warn!("Failed to cache compiled component: {:#}", e);
                }
            }

            component
        }
    } else {
        // No cache available - compile directly
        Component::from_binary(&engine, wasm_bytes)
            .context("Not a valid WASI Preview 2 component")?
    };

    debug!("Loaded as WASI Preview 2 component");

    // Check which OutLayer SDK interfaces the WASM imports
    let has_storage_import = component.component_type().imports(&engine)
        .any(|(name, _)| name.contains("near:storage/api"));

    let storage_config = exec_ctx.and_then(|ctx| ctx.storage_config.as_ref());

    // If WASM imports storage but we don't have storage config, fail early with helpful message
    if has_storage_import && storage_config.is_none() {
        anyhow::bail!(
            "WASM imports `near:storage/api` but storage is not configured.\n\
            \n\
            This WASM was built with the `outlayer` crate and expects persistent storage.\n\
            \n\
            Possible causes:\n\
            1. WASM is running standalone (not as part of a project)\n\
            2. Keystore is not configured (KEYSTORE_BASE_URLS/KEYSTORE_AUTH_TOKEN)\n\
            3. Project UUID is missing from execution request\n\
            \n\
            To fix:\n\
            1. Run this WASM through a project (request_execution_version with project_id)\n\
            2. Ensure keystore is properly configured in worker environment\n\
            3. Or rebuild WASM without `outlayer` crate if you don't need storage"
        );
    }

    // Create linker with WASI and HTTP support
    let mut linker: Linker<HostState> = Linker::new(&engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
    wasmtime_wasi_http::add_only_http_to_linker_async(&mut linker)?;

    // Add NEAR RPC host functions if context has RPC proxy
    let rpc_state = if let Some(ctx) = exec_ctx {
        if let Some(outlayer_rpc) = &ctx.outlayer_rpc {
            debug!("Adding NEAR RPC host functions to linker");

            // Create sync RPC proxy for host functions
            let rpc_url = outlayer_rpc.get_rpc_url();
            let sync_proxy = crate::outlayer_rpc::host_functions_sync::RpcProxy::new(
                rpc_url,
                100, // max_calls
                true, // allow_transactions
                None, // No default signer - WASM provides signing keys
            )?;

            // Add RPC host functions to linker
            crate::outlayer_rpc::add_rpc_to_linker(&mut linker, |state: &mut HostState| {
                state.rpc_state_mut()
            })?;

            Some(RpcHostState::new(sync_proxy))
        } else {
            debug!("No RPC proxy in execution context");
            None
        }
    } else {
        debug!("No execution context provided");
        None
    };

    // Add storage host functions if context has storage config
    let storage_state = if let Some(ctx) = exec_ctx {
        if let Some(storage_config) = &ctx.storage_config {
            debug!("Adding storage host functions to linker");

            // Create storage client
            let storage_client = StorageClient::new(storage_config.clone())
                .context("Failed to create storage client")?;

            // Add storage host functions to linker
            add_storage_to_linker(&mut linker, |state: &mut HostState| {
                state.storage_state_mut()
            })?;

            Some(StorageHostState::from_client(storage_client))
        } else {
            debug!("No storage config in execution context");
            None
        }
    } else {
        None
    };

    // Extract attached_usd from env_vars for payment state
    // Must be done before env_vars is consumed by wasi_builder
    let attached_usd: u64 = env_vars
        .as_ref()
        .and_then(|env| env.get("ATTACHED_USD"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    // Check if component imports payment interface
    let has_payment_import = component.component_type().imports(&engine)
        .any(|(name, _)| name.contains("near:payment/api"));

    // Add payment host functions if WASM imports payment interface
    // Even if attached_usd=0, we add the linker so WASM doesn't crash when calling refund_usd
    // Instead, it will get an error message "Refund amount X exceeds attached USD 0"
    let payment_state = if has_payment_import {
        debug!("Adding payment host functions to linker, attached_usd={}", attached_usd);

        // Add payment host functions to linker
        add_payment_to_linker(&mut linker, |state: &mut HostState| {
            state.payment_state_mut()
        })?;

        Some(PaymentHostState::new(attached_usd))
    } else if attached_usd > 0 {
        // WASM has attached_usd but doesn't import payment interface - log warning
        debug!("WASM has attached_usd={} but doesn't import near:payment/api interface, refund not possible", attached_usd);
        None
    } else {
        None
    };

    // Check if component imports VRF interface
    let has_vrf_import = component.component_type().imports(&engine)
        .any(|(name, _)| name.contains("near:vrf/api"));

    let vrf_state = if has_vrf_import {
        if let Some(ref vrf_cfg) = exec_ctx.and_then(|ctx| ctx.vrf_config.as_ref()) {
            debug!("Adding VRF host functions to linker, request_id={}", vrf_cfg.request_id);

            add_vrf_to_linker(&mut linker, |state: &mut HostState| {
                state.vrf_state_mut()
            })?;

            Some(VrfHostState::new(
                vrf_cfg.request_id,
                &vrf_cfg.sender_id,
                &vrf_cfg.keystore_url,
                &vrf_cfg.keystore_auth_token,
                vrf_cfg.tee_session_id.clone(),
                vrf_cfg.job_ticket.clone(),
            ))
        } else {
            anyhow::bail!(
                "WASM imports near:vrf/api but VRF is not available.\n\
                VRF requires: keystore configured + blockchain execution with request_id."
            );
        }
    } else {
        None
    };

    // Check if component imports wallet interface
    let has_wallet_import = component.component_type().imports(&engine)
        .any(|(name, _)| name.contains("outlayer:wallet/api"));

    // A component that imports the wallet interface on a run that named no
    // wallet is linked to a state that holds none: every wallet function
    // answers `no_wallet` and reaches nothing. The run starts all the same —
    // a wallet connector's build serves the owner's `tasks_unlock`, which
    // needs no wallet — and nothing is reachable that a refusal before `main`
    // kept out, since the state holds no wallet id and no token.
    let wallet_state = if has_wallet_import {
        add_wallet_to_linker(&mut linker, |state: &mut HostState| {
            state.wallet_state_mut()
        })?;
        match exec_ctx.and_then(|ctx| ctx.wallet_config.as_ref()) {
            Some(wallet_cfg) => {
                debug!("Adding wallet host functions to linker, wallet_id={}", wallet_cfg.wallet_id);
                Some(WalletHostState::new(
                    &wallet_cfg.wallet_id,
                    &wallet_cfg.coordinator_url,
                    &wallet_cfg.wallet_auth_token,
                    wallet_cfg.tee_session_id.clone(),
                    wallet_cfg.connector_id.as_deref(),
                ))
            }
            None => {
                debug!("Adding wallet host functions to linker for a run with no wallet: every call answers no_wallet");
                Some(WalletHostState::absent())
            }
        }
    } else {
        None
    };

    // Signing keys: reachable only through the host functions, never through
    // the environment or stdin. A component that imports the interface without
    // declaring a key gets an empty set, so every path answers "not declared".
    let has_signing_keys_import = component.component_type().imports(&engine)
        .any(|(name, _)| name.contains("outlayer:signing-keys/api"));

    let signing_keys_state = if has_signing_keys_import {
        let keys = signing_keys.unwrap_or_else(SigningKeys::none);
        debug!("Adding signing-key host functions to linker, paths={:?}", keys.paths().collect::<Vec<_>>());
        add_signing_keys_to_linker(&mut linker, |state: &mut HostState| state.signing_keys_state_mut())?;
        Some(SigningKeysHostState::new(keys))
    } else {
        if signing_keys.as_ref().is_some_and(|k| !k.is_empty()) {
            debug!("Component declares signing keys but does not import outlayer:signing-keys/api; they go unused");
        }
        drop(signing_keys);
        None
    };

    // Encryption keys: the same, through their own interface, linked only
    // when the component imports it.
    let has_encryption_keys_import = component.component_type().imports(&engine)
        .any(|(name, _)| name.contains("outlayer:encryption-keys/api"));

    let encryption_keys_state = if has_encryption_keys_import {
        let keys = encryption_keys.unwrap_or_else(EncryptionKeys::none);
        debug!("Adding encryption-key host functions to linker, paths={:?}", keys.paths().collect::<Vec<_>>());
        add_encryption_keys_to_linker(&mut linker, |state: &mut HostState| state.encryption_keys_state_mut())?;
        Some(EncryptionKeysHostState::new(keys))
    } else {
        if encryption_keys.as_ref().is_some_and(|k| !k.is_empty()) {
            debug!("Component declares encryption keys but does not import outlayer:encryption-keys/api; they go unused");
        }
        drop(encryption_keys);
        None
    };

    // Tasks: linked only when the component imports the interface. A
    // component that imports it without declaring tasks, or on a run that
    // holds nothing for them, is told why by every call.
    let has_tasks_import = component.component_type().imports(&engine)
        .any(|(name, _)| name.contains("outlayer:tasks/api"));

    let tasks_state = if has_tasks_import {
        debug!("Adding task host functions to linker");
        add_tasks_to_linker(&mut linker, |state: &mut HostState| state.tasks_state_mut())?;
        Some(TasksHostState::new(tasks_run))
    } else {
        drop(tasks_run);
        None
    };

    // Prepare stdin/stdout/stderr pipes. stdout has a fixed capacity and a
    // write past it fails; memory is bounded separately, by the store's limits.
    let stdin_pipe = wasmtime_wasi::p2::pipe::MemoryInputPipe::new(input_data.to_vec());
    let stdout_pipe = wasmtime_wasi::p2::pipe::MemoryOutputPipe::new(max_output_bytes);
    let stderr_pipe = wasmtime_wasi::p2::pipe::MemoryOutputPipe::new(1024 * 1024);

    // Build WASI context
    let mut wasi_builder = WasiCtxBuilder::new();
    wasi_builder.stdin(stdin_pipe);
    wasi_builder.stdout(stdout_pipe.clone());
    wasi_builder.stderr(stderr_pipe.clone());

    // No raw sockets, ever. The guest's only way to the network is
    // `wasi:http`, which runs through the outbound allowlist and the egress
    // audit below; a TCP or UDP socket, or a name lookup, would be a second
    // door around both. The linker still provides `wasi:sockets` so a
    // component that merely imports it instantiates — every call on it is
    // refused.
    wasi_builder.allow_tcp(false);
    wasi_builder.allow_udp(false);
    wasi_builder.allow_ip_name_lookup(false);
    wasi_builder.socket_addr_check(|_, _| Box::pin(async { false }));

    // No directory while files are off (`sandbox::GUEST_FILES_ALLOWED`).
    // When on, the guest's one directory: its own, fresh, and gone when the
    // run ends (`sandbox::Scratch`). Never the worker's `/tmp`, where the
    // wasm cache and every earlier run's files would be in reach.
    let _scratch = if super::sandbox::GUEST_FILES_ALLOWED {
        let scratch = super::sandbox::Scratch::new().context("Failed to make the run's scratch directory")?;
        wasi_builder.preopened_dir(scratch.path(), ".", DirPerms::all(), FilePerms::all())?;
        Some(scratch)
    } else {
        None
    };

    // Add environment variables (from encrypted secrets)
    if let Some(env_map) = env_vars {
        for (key, value) in env_map {
            wasi_builder.env(&key, &value);
            debug!("Added env var: {}", key);
        }
    }

    // Add indicator that RPC proxy is available
    if rpc_state.is_some() {
        wasi_builder.env("NEAR_RPC_PROXY_AVAILABLE", "1");
        debug!("Added env var: NEAR_RPC_PROXY_AVAILABLE=1");
    }

    // Outbound-domain allowlist (§C3). An execution that arrives without a
    // network config is unrestricted at THIS layer — the SSRF filter below
    // still applies. Callers that must enforce a list always supply one; a
    // connector's is resolved fail-closed before we get here.
    let (network_policy, egress_log) = match exec_ctx.and_then(|c| c.network_config.as_ref()) {
        Some(cfg) => (cfg.policy.clone(), cfg.egress_log.clone()),
        None => (NetworkPolicy::Unrestricted, Arc::new(Mutex::new(EgressLog::default()))),
    };
    if network_policy.is_enforced() {
        debug!("🔒 Outbound allowlist active: {:?}", network_policy);
    }

    let timeout_secs = limits.max_execution_seconds.max(5);
    let host_state = HostState {
        wasi_ctx: wasi_builder.build(),
        wasi_http_ctx: run_http_ctx(),
        table: run_table(),
        rpc_state,
        storage_state,
        payment_state,
        vrf_state,
        wallet_state,
        signing_keys_state,
        encryption_keys_state,
        tasks_state,
        http_timeout_count: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        ops_guest_counted: Arc::new(GuestHttpCounted::default()),
        engine_handle: engine,
        network_policy,
        egress_log,
        limits: super::sandbox::store_limits(limits.max_memory_mb),
        run_deadline: std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs),
        http_connections: Arc::new(tokio::sync::Semaphore::new(MAX_OPEN_CONNECTIONS)),
        http_head_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(limits.max_memory_mb as usize * 1024 * 1024)),
        http_bodies: OutgoingBodies::new(OUTGOING_BODIES_BUDGET_BYTES),
    };

    // Create store with the run's bounds, the fuel limit and the epoch deadline
    let mut store = Store::new(&engine, host_state);
    store.limiter(|s| &mut s.limits);
    store.set_fuel(limits.max_instructions)?;
    // Epoch interruption: engine ticks every second, deadline = timeout_secs ticks.
    // This interrupts even during host calls (wasi-http) unlike tokio::time::timeout.
    store.set_epoch_deadline(timeout_secs);
    store.epoch_deadline_trap();
    // Note: Engine::clone() is Arc clone — epoch counter is shared across all executions.
    // This is fine because main loop executes tasks sequentially (one at a time).
    // Stopped when dropped — on every return below, an instantiation that
    // fails included: the engine is shared, and a ticker left running would
    // end the next run early.
    let _ticker = super::sandbox::Ticker::start(engine.clone(), timeout_secs + 5);

    // Linked, and checked for `wasi:cli/run`, before any of the guest's code
    // runs: a component that fails here never ran and consumed nothing.
    debug!("Linking component");
    let pre = linker
        .instantiate_pre(&component)
        .and_then(CommandPre::new)
        .map_err(|e| {
            tracing::error!("Failed to instantiate component: {:?}", e);
            e
        })
        .context("Failed to instantiate component")?;

    // The run is instantiation and `wasi:cli/run` together: the start
    // functions of the component's core modules are the guest's code like
    // `run`, metered, timed and billed the same.
    debug!("Instantiating component and running wasi:cli/run");
    let run = async {
        let command = pre.instantiate_async(&mut store).await?;
        command.wasi_cli_run().call_run(&mut store).await
    };

    // Wall-clock bound on the run itself. The epoch deadline above traps only
    // when wasm code executes: a guest suspended in a host await — a
    // `subscribe-duration` sleep, a body read on a slow server — never returns
    // to wasm, and the epoch alone cannot end it. Dropping the future cancels
    // the run (wasmtime unwinds the fiber; the store is read afterwards as
    // after any trap). Two seconds past the epoch deadline, so this fires only
    // where the epoch could not, and reports the same timeout. A panic out of
    // a host call ends the run as a failure (`sandbox::await_run`).
    let mut wall_clock_hit = false;
    let mut host_panicked = false;
    let execution_result = match super::sandbox::await_run(run, std::time::Duration::from_secs(timeout_secs + 2)).await {
        super::sandbox::Awaited::Done(result) => result,
        super::sandbox::Awaited::TimedOut => {
            wall_clock_hit = true;
            Err(anyhow::anyhow!(
                "interrupt: wall-clock limit of {}s reached while the guest waited in a host call",
                timeout_secs
            ))
        }
        super::sandbox::Awaited::Panicked => {
            host_panicked = true;
            Err(anyhow::anyhow!(super::sandbox::HOST_PANIC_REASON))
        }
    };
    // Stop epoch ticker
    drop(_ticker);

    // Get fuel consumed before checking result
    let fuel_consumed = limits.max_instructions - store.get_fuel().unwrap_or(0);
    debug!("Component consumed {} instructions", fuel_consumed);

    // A run ended by a panic in a host call: a failure of the guest's, unless
    // its requests' timeouts had already made it the timeout penalty. Its
    // store is dropped here, before anything else of it is read.
    if host_panicked {
        let http_timeouts = store.data().http_timeout_count.load(std::sync::atomic::Ordering::Relaxed);
        store.data().egress_log.clear_poison();
        drop(store);
        if http_timeouts >= HTTP_TIMEOUT_ABORT_THRESHOLD {
            return Err(super::sandbox::RunFailed {
                message: format!(
                    "Execution terminated: {} HTTP requests exceeded their timeout (penalty). \
                     Full execution cost is charged with no refund (consumed {} instructions)",
                    http_timeouts, fuel_consumed
                ),
                instructions: fuel_consumed,
                penalty: true,
            }
            .into());
        }
        return Err(super::sandbox::RunFailed {
            message: format!("{} (consumed {} instructions)", super::sandbox::HOST_PANIC_REASON, fuel_consumed),
            instructions: fuel_consumed,
            penalty: false,
        }
        .into());
    }

    // Log RPC call count if available
    if let Some(ref rpc_state) = store.data().rpc_state {
        let call_count = rpc_state.proxy.get_call_count();
        if call_count > 0 {
            debug!("Component made {} RPC calls", call_count);
        }
    }

    // Get refund_usd from payment state (if WASM called refund_usd())
    let refund_usd = store.data().payment_state.as_ref().map(|ps| {
        let refund = ps.get_refund_usd();
        if refund > 0 {
            debug!("Component requested refund of {} USD", refund);
        }
        refund
    }).filter(|&r| r > 0);

    // Check execution result
    // Read stderr for debugging (if flag is enabled)
    let stderr_contents = stderr_pipe.contents();
    if print_stderr && !stderr_contents.is_empty() {
        let stderr_str = String::from_utf8_lossy(&stderr_contents);
        tracing::info!("📝 WASM stderr output:\n{}", stderr_str);
    }

    // Check if execution was killed due to HTTP abuse (before checking result)
    let http_timeouts = store.data().http_timeout_count.load(std::sync::atomic::Ordering::Relaxed);
    if http_timeouts >= HTTP_TIMEOUT_ABORT_THRESHOLD {
        return Err(super::sandbox::RunFailed {
            message: format!(
                "Execution terminated: {} HTTP requests exceeded their timeout (penalty). \
                 Full execution cost is charged with no refund (consumed {} instructions)",
                http_timeouts, fuel_consumed
            ),
            instructions: fuel_consumed,
            penalty: true,
        }
        .into());
    }

    // An explicit exit with status 0 is a success like returning from main.
    let exited_well = matches!(&execution_result, Err(e) if matches!(super::sandbox::ended(e, false), super::sandbox::Ended::Exited(0)));
    match execution_result {
        Ok(Ok(())) => {
            debug!("Component execution completed successfully");
            let output = stdout_pipe.contents().to_vec();
            Ok((output, fuel_consumed, refund_usd))
        }
        Err(_) if exited_well => {
            debug!("Component exited with status 0");
            let output = stdout_pipe.contents().to_vec();
            Ok((output, fuel_consumed, refund_usd))
        }
        Ok(Err(_)) | Err(_) => {
            let is_epoch_timeout = matches!(&execution_result, Err(e) if matches!(super::sandbox::ended(e, wall_clock_hit), super::sandbox::Ended::TimedOut));
            if is_epoch_timeout {
                return Err(super::sandbox::RunFailed {
                    message: format!(
                        "WASM execution timed out after {} seconds (penalty). \
                         Full execution cost is charged with no refund (consumed {} instructions)",
                        timeout_secs, fuel_consumed
                    ),
                    instructions: fuel_consumed,
                    penalty: true,
                }
                .into());
            }

            // Component exited with error or trapped
            let trap_msg = match &execution_result {
                Err(e) => Some(e.to_string()),
                _ => None,
            };
            let error_msg = if !stderr_contents.is_empty() {
                let stderr_str = String::from_utf8_lossy(&stderr_contents).to_string();
                if let Some(trap) = &trap_msg {
                    format!("{}\nTrap: {}", stderr_str, trap)
                } else {
                    stderr_str
                }
            } else if let Some(trap) = trap_msg {
                format!("Component execution failed: {}", trap)
            } else {
                "Component exited with error (no details in stderr)".to_string()
            };

            debug!("Component execution failed: {}", error_msg);
            Err(super::sandbox::RunFailed { message: error_msg, instructions: fuel_consumed, penalty: false }.into())
        }
    }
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
mod response_head_budget_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::take_head;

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
        let refused = take_head(&left, &head).expect_err("a third is past what is left");
        assert!(format!("{refused:?}").contains("response heads exceed its memory limit"), "{refused:?}");
        assert_eq!(left.load(Ordering::Relaxed), 6, "a refused head takes nothing");
    }
}

#[cfg(test)]
mod fields_size_tests {
    use std::mem::size_of;

    use hyper::header::{HeaderName, HeaderValue};
    use wasmtime::component::ResourceTable;
    use wasmtime_wasi_http::bindings::http::types::HostFields;
    use wasmtime_wasi_http::types::FieldSizeLimitError;
    use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpImpl, WasiHttpView};

    use super::{run_http_ctx, run_table, MAX_FIELDS_BYTES};

    /// What the crate counts for one name or one value beside its bytes.
    const NAME_COST: usize = size_of::<HeaderName>();
    const VALUE_COST: usize = size_of::<HeaderValue>();

    struct View {
        ctx: WasiHttpCtx,
        table: ResourceTable,
    }

    impl WasiHttpView for View {
        fn ctx(&mut self) -> &mut WasiHttpCtx {
            &mut self.ctx
        }

        fn table(&mut self) -> &mut ResourceTable {
            &mut self.table
        }

        fn send_request(
            &mut self,
            _: hyper::Request<wasmtime_wasi_http::body::HyperOutgoingBody>,
            _: wasmtime_wasi_http::types::OutgoingRequestConfig,
        ) -> wasmtime_wasi_http::HttpResult<wasmtime_wasi_http::types::HostFutureIncomingResponse> {
            Err(wasmtime_wasi_http::bindings::http::types::ErrorCode::HttpRequestDenied.into())
        }
    }

    fn view() -> View {
        View { ctx: run_http_ctx(), table: run_table() }
    }

    fn is_size_limit(err: &wasmtime::Error) -> bool {
        err.downcast_ref::<FieldSizeLimitError>().is_some()
    }

    /// `from-list` takes a header of exactly [`MAX_FIELDS_BYTES`] as counted
    /// and traps on one byte more.
    #[test]
    fn a_fields_list_past_the_limit_traps() {
        let mut view = view();
        let mut http = WasiHttpImpl(&mut view);
        let at = MAX_FIELDS_BYTES - "x-a".len() - NAME_COST - VALUE_COST;
        HostFields::from_list(&mut http, vec![("x-a".into(), vec![b'a'; at])])
            .expect("no trap at the limit")
            .expect("a header at the limit");
        let err = HostFields::from_list(&mut http, vec![("x-a".into(), vec![b'a'; at + 1])])
            .expect_err("one byte past the limit traps");
        assert!(is_size_limit(&err), "{err:?}");
    }

    /// `append` grows a fields resource up to [`MAX_FIELDS_BYTES`] and traps
    /// on the value that would take it past; `set` is held to the same.
    #[test]
    fn appending_past_the_limit_traps() {
        const VALUE: usize = 1024;
        let mut view = view();
        let mut http = WasiHttpImpl(&mut view);
        let fields = HostFields::new(&mut http).unwrap();
        let mut appended = 0;
        let err = loop {
            let rep = wasmtime::component::Resource::<wasmtime_wasi_http::types::HostFields>::new_borrow(fields.rep());
            match HostFields::append(&mut http, rep, "x-a".into(), vec![b'a'; VALUE]) {
                Ok(done) => {
                    done.expect("a valid header");
                    appended += 1;
                }
                Err(err) => break err,
            }
        };
        assert!(is_size_limit(&err), "{err:?}");
        let fit = (MAX_FIELDS_BYTES - "x-a".len() - NAME_COST) / (VALUE + VALUE_COST);
        assert_eq!(appended, fit, "every value that fits, and not one more");

        let other = HostFields::new(&mut http).unwrap();
        let rep = wasmtime::component::Resource::<wasmtime_wasi_http::types::HostFields>::new_borrow(other.rep());
        let err = HostFields::set(&mut http, rep, "x-a".into(), vec![vec![b'a'; VALUE]; fit + 1])
            .expect_err("a set past the limit traps");
        assert!(is_size_limit(&err), "{err:?}");
    }
}

#[cfg(test)]
mod lookup_slot_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use super::{resolve_in_slot, MAX_OPEN_CONNECTIONS};

    /// Requests dropped while a resolver that does not answer looks their
    /// names up: only [`MAX_OPEN_CONNECTIONS`] lookups ever start, each holds
    /// its slot past its request's drop until the resolver answers, the
    /// requests still waiting for a slot never look anything up, and every
    /// slot is back once the resolver answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropped_requests_leave_at_most_the_runs_slots_in_lookups() {
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_OPEN_CONNECTIONS));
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
        let all = tokio::time::timeout(Duration::from_secs(10), slots.acquire_many(MAX_OPEN_CONNECTIONS as u32))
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
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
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
        assert!(format!("{err:?}").contains("dns resolution failed: nxdomain"), "{err:?}");
        assert_eq!(slots.available_permits(), 1);
    }
}

#[cfg(test)]
mod outgoing_body_budget_tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use hyper::body::Bytes;
    use wasmtime_wasi::p2::{OutputStream, Pollable as _};
    use wasmtime_wasi_http::body::{HostOutgoingBody, StreamContext};

    use super::{
        run_table, BodyReservation, OutgoingBodies, MAX_LIVE_RESOURCES, OUTGOING_BODIES_BUDGET_BYTES,
        OUTGOING_BODY_BUFFER_CHUNKS, OUTGOING_BODY_CHUNK_BYTES, OUTGOING_BODY_WORST_BYTES, OVER_BUDGET_CHUNK_BYTES,
    };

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

    /// A body as the crate makes it for `[method]outgoing-request.body`: the
    /// hooks asked, then `HostOutgoingBody::new` with what they answered.
    fn make_body(bodies: &OutgoingBodies, size: Option<u64>) -> (HostOutgoingBody, wasmtime_wasi_http::body::HyperOutgoingBody) {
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

    /// A run's table takes [`MAX_LIVE_RESOURCES`] entries and refuses the
    /// next; one deleted makes room for one more.
    #[test]
    fn a_runs_table_refuses_a_resource_past_its_bound() {
        let mut table = run_table();
        let mut kept = Vec::with_capacity(MAX_LIVE_RESOURCES);
        for _ in 0..MAX_LIVE_RESOURCES {
            kept.push(table.push(()).expect("within the bound"));
        }
        assert!(matches!(table.push(()), Err(wasmtime::component::ResourceTableError::Full)), "past the bound");
        table.delete(kept.pop().unwrap()).unwrap();
        table.push(()).expect("room for one after one is deleted");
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

    fn plain_http(addr: std::net::SocketAddr, len: usize, body: wasmtime_wasi_http::body::HyperOutgoingBody) -> hyper::Request<wasmtime_wasi_http::body::HyperOutgoingBody> {
        hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(format!("http://{addr}/upload"))
            .header(hyper::header::HOST, addr.to_string())
            .header(hyper::header::CONTENT_LENGTH, len.to_string())
            .body(body)
            .unwrap()
    }

    fn config() -> wasmtime_wasi_http::types::OutgoingRequestConfig {
        wasmtime_wasi_http::types::OutgoingRequestConfig {
            use_tls: false,
            connect_timeout: Duration::from_secs(5),
            first_byte_timeout: Duration::from_secs(30),
            between_bytes_timeout: Duration::from_secs(30),
        }
    }

    /// An upload of `len` bytes written after the request is handed over, as a
    /// client writes it — as much as each `check-write` permits — and sent
    /// whole over a pinned connection; the share is given back when the
    /// connection ends. `write` is the grant the body is expected to get.
    async fn upload_after_handle(bodies: std::sync::Arc<OutgoingBodies>, len: usize, write: usize) {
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
        let slot = std::sync::Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned().unwrap();
        let share = BodyReservation(bodies.clone());
        let response = crate::executor::pinned_http::send_to(plain_http(addr, len, hyper_body), config(), "127.0.0.1", &[addr], (slot, share))
            .await
            .expect("the upload is sent");
        writer.await.expect("the writer finished");
        assert_eq!(response.resp.status(), 200);
        assert_eq!(response.resp.headers()["x-received"], len.to_string().as_str(), "the server read every byte");
        assert_eq!(bodies.reserved.load(Ordering::Relaxed), reserved_before, "held while the connection is open");

        let worker = response.worker.expect("the connection's task");
        drop(response.resp);
        worker.await;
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
    /// [`OUTGOING_BODY_BUFFER_CHUNKS`] `blocking-write-and-flush` calls of
    /// 4096 bytes (wasi-http-client 0.2.1 makes one), then `finish`, all
    /// before `handle` — is written without waiting on a connection, whether
    /// the body was granted the full write or made past the budget, and sent
    /// whole once the request is handed over.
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
            let slot = std::sync::Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned().unwrap();
            let response = crate::executor::pinned_http::send_to(
                plain_http(addr, LEN, hyper_body),
                config(),
                "127.0.0.1",
                &[addr],
                (slot, BodyReservation(bodies.clone())),
            )
            .await
            .expect("the request is sent");
            assert_eq!(response.resp.status(), 200);
            assert_eq!(response.resp.headers()["x-received"], LEN.to_string().as_str(), "the server read every byte");
        }
    }
}
