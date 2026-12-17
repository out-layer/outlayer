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
    config
}
use wasmtime_wasi::{DirPerms, FilePerms, ResourceTable, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wasi::p2::bindings::Command;
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpView};
use wasmtime_wasi_http::body::HyperOutgoingBody;
use wasmtime_wasi_http::types::{HostFutureIncomingResponse, OutgoingRequestConfig};

use crate::api_client::ResourceLimits;
use crate::compiled_cache::{CompiledCache, ContentKey};
use crate::connector_manifest::{EgressRecord, NetworkPolicy};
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
    /// Count `code` unless this run already did.
    fn once(flag: &std::sync::atomic::AtomicBool, code: crate::ops_events::Code) {
        if !flag.swap(true, std::sync::atomic::Ordering::Relaxed) {
            crate::ops_events::record(code, crate::ops_events::Route::GuestHttp);
        }
    }
}

/// Host state for WASI P2 execution
///
/// Contains WASI context, HTTP context, and optionally RPC proxy, storage, payment, VRF, and wallet state.
struct HostState {
    wasi_ctx: WasiCtx,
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
    /// Every outbound request this run attempted, allowed or refused. Shared
    /// with the spawned per-request tasks; read back by the caller after the
    /// guest finishes and submitted to the audit.
    egress_log: Arc<Mutex<Vec<EgressRecord>>>,
    /// The run's bounds (`sandbox::store_limits`), consulted by wasmtime on
    /// every growth of a memory or a table.
    limits: wasmtime::StoreLimits,
    /// When the run's time is up: an outbound request is never given more
    /// than what is left.
    run_deadline: std::time::Instant,
    /// The run's open outbound connections, at most [`MAX_OPEN_CONNECTIONS`]:
    /// a request waits for a free one within its own timeout, and each
    /// connection holds its permit until it ends (`pinned_http::send_to`).
    http_connections: Arc<tokio::sync::Semaphore>,
    /// What is left of the bytes the run's response heads may hold in the
    /// worker: its memory limit, spent and never returned.
    http_head_bytes: Arc<std::sync::atomic::AtomicUsize>,
}

/// Connections one run may hold open at once. Each is a socket, a TLS session
/// and a read buffer in the worker, kept until its response body is read or
/// dropped.
const MAX_OPEN_CONNECTIONS: usize = 16;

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

    /// Increase the max chunk size for outgoing HTTP request bodies
    /// Default is too small for large attachments (wasi-http-client sends entire body in one write)
    fn outgoing_body_buffer_chunks(&mut self) -> usize {
        tracing::trace!("outgoing_body_buffer_chunks: 16");
        16 // Allow more buffered chunks (default is 1)
    }

    fn outgoing_body_chunk_size(&mut self) -> usize {
        tracing::trace!("outgoing_body_chunk_size: 16MB");
        16 * 1024 * 1024 // 16MB max per write (default might be too small)
    }

    fn send_request(
        &mut self,
        request: hyper::Request<HyperOutgoingBody>,
        config: OutgoingRequestConfig,
    ) -> wasmtime_wasi_http::HttpResult<HostFutureIncomingResponse> {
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
            GuestHttpCounted::once(&self.ops_guest_counted.egress_not_allowed, crate::ops_events::Code::GuestEgressNotAllowed);
            tracing::warn!(
                host = %host.as_deref().unwrap_or(""),
                "WASI HTTP blocked (not in manifest allowlist)"
            );
            return Ok(HostFutureIncomingResponse::ready(Ok(Err(
                wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(Some(reason)),
            ))));
        }

        let ops_guest_counted = self.ops_guest_counted.clone();
        let connections = self.http_connections.clone();
        let head_bytes = self.http_head_bytes.clone();
        let handle = wasmtime_wasi::runtime::spawn(async move {
            // SSRF guard: a guest component must not reach internal / private /
            // link-local / cloud-metadata addresses from inside the keys-bearing
            // TEE. The name is resolved once, every address is checked, and the
            // connection goes to the checked address (`pinned_http`), never to
            // a fresh resolution of the name. Public destinations are
            // unaffected (guest HTTP to the internet still works).
            let (h, addrs) = match host.as_deref() {
                Some(h) => match tokio::net::lookup_host((h, port)).await {
                    Ok(addrs) => {
                        match crate::net_guard::checked_addresses(addrs.collect()) {
                            Some(addrs) => (h.to_string(), addrs),
                            None => {
                                GuestHttpCounted::once(&ops_guest_counted.private_destination, crate::ops_events::Code::GuestPrivateDestination);
                                tracing::warn!("WASI HTTP blocked (internal/private destination): {:?}", url);
                                return Ok(Err(
                                    wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(
                                        Some("destination blocked: internal/private/link-local address".to_string()),
                                    ),
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        return Ok(Err(
                            wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(
                                Some(format!("dns resolution failed: {e}")),
                            ),
                        ));
                    }
                },
                None => {
                    return Ok(Err(
                        wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(
                            Some("request has no host".to_string()),
                        ),
                    ));
                }
            };

            // Waiting for a free connection counts against the request's own
            // timeout.
            let connect_and_send = async {
                let slot = connections.acquire_owned().await.map_err(|_| {
                    wasmtime_wasi_http::bindings::http::types::ErrorCode::InternalError(Some(
                        "the run's connections are closed".to_string(),
                    ))
                })?;
                super::pinned_http::send_to(request, config, &h, &addrs, slot).await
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
        None => (NetworkPolicy::Unrestricted, Arc::new(Mutex::new(Vec::new()))),
    };
    if network_policy.is_enforced() {
        debug!("🔒 Outbound allowlist active: {:?}", network_policy);
    }

    let timeout_secs = limits.max_execution_seconds.max(5);
    let host_state = HostState {
        wasi_ctx: wasi_builder.build(),
        wasi_http_ctx: WasiHttpCtx::new(),
        table: ResourceTable::new(),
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

    // Instantiate and execute component
    debug!("Instantiating component");
    let command = Command::instantiate_async(&mut store, &component, &linker)
        .await
        .map_err(|e| {
            tracing::error!("Failed to instantiate component: {}", e);
            tracing::error!("Error details: {:?}", e);
            e
        })
        .context("Failed to instantiate component")?;

    debug!("Running wasi:cli/run");
    // Wall-clock bound on the run itself. The epoch deadline above traps only
    // when wasm code executes: a guest suspended in a host await — a
    // `subscribe-duration` sleep, a body read on a slow server — never returns
    // to wasm, and the epoch alone cannot end it. Dropping the future cancels
    // the run (wasmtime unwinds the fiber; the store is read afterwards as
    // after any trap). Two seconds past the epoch deadline, so this fires only
    // where the epoch could not, and reports the same timeout.
    let mut wall_clock_hit = false;
    let execution_result = match tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs + 2),
        command.wasi_cli_run().call_run(&mut store),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            wall_clock_hit = true;
            Err(anyhow::anyhow!(
                "interrupt: wall-clock limit of {}s reached while the guest waited in a host call",
                timeout_secs
            ))
        }
    };
    // Stop epoch ticker
    drop(_ticker);

    // Get fuel consumed before checking result
    let fuel_consumed = limits.max_instructions - store.get_fuel().unwrap_or(0);
    debug!("Component consumed {} instructions", fuel_consumed);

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
