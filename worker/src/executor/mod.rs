//! WASM executor: WASI Preview 2 components only.
//!
//! A run is a `wasm32-wasip2` component executed by `wasi_p2` on Defuse's
//! runtime. Anything else — a WASI Preview 1 module (`wasm32-wasip1`,
//! `wasm32-wasi`), a core module, bytes that are not wasm — is refused before
//! it runs, with what to build instead ([`NOT_A_P2_COMPONENT`]).

use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tracing::{info, warn};

use crate::api_client::{ExecutionOutput, ExecutionResult, ResourceLimits, ResponseFormat};
use crate::compiled_cache::CompiledCache;
use crate::outlayer_rpc::RpcProxy;
use crate::outlayer_storage::client::StorageConfig;

pub mod sandbox;
mod wasi_p2;
#[cfg(test)]
pub(crate) use wasi_p2::runtime as p2_runtime;
mod guest_clock;
mod guest_http;
mod p2_host;
mod pinned_http;
mod run_stop;

/// VRF configuration for host functions
#[derive(Clone)]
pub struct VrfConfig {
    pub keystore_url: String,
    pub keystore_auth_token: String,
    pub tee_session_id: Option<String>,
    pub request_id: u64,
    /// Signer account ID (included in alpha for per-user VRF binding)
    pub sender_id: String,
    /// The job's ticket, sent to the keystore with every VRF request.
    pub job_ticket: Option<String>,
}

/// Outbound-network configuration for one execution (§C3).
///
/// Consumed by the P2 executor's `wasi:http`, the guest's only way to the
/// network.
#[derive(Clone)]
pub struct NetworkConfig {
    /// Domains the guest may reach, derived from the project's manifest at the
    /// pinned ref. Layered on top of the SSRF filter, never instead of it.
    pub policy: crate::connector_manifest::NetworkPolicy,
    /// Where the runtime records what the guest actually attempted. The caller
    /// owns the handle so it can read the log back after the guest exits and
    /// submit it to the audit — including for a run that trapped.
    pub egress_log: Arc<Mutex<crate::connector_manifest::EgressLog>>,
}

/// Wallet configuration for host functions
#[derive(Clone)]
pub struct WalletConfig {
    /// Wallet ID (e.g. "ed25519:abc..." from X-Wallet-Id header)
    pub wallet_id: String,
    /// Coordinator base URL for wallet API calls
    pub coordinator_url: String,
    /// Internal auth token for coordinator wallet API
    pub wallet_auth_token: String,
    /// The worker's TEE session with the coordinator, required next to the token
    pub tee_session_id: Option<String>,
    /// `connector_id` from the running artefact's verified manifest; `None`
    /// for an ordinary project. Decides whether the guest may name sub-keys,
    /// and of which connector.
    pub connector_id: Option<String>,
}

/// Execution context with optional dependencies for WASM execution
///
/// This struct holds external services that WASM code can use through host functions.
/// Currently supports:
/// - RPC Proxy: Allows WASM to make NEAR RPC calls without exposing API keys
/// - Storage: Persistent storage for projects and standalone WASM
/// - Compiled Cache: Pre-compiled WASM components for ~10x faster startup
/// - VRF: Verifiable random function via keystore
#[derive(Clone)]
pub struct ExecutionContext {
    /// RPC proxy for NEAR blockchain access (only used in WASI P2)
    pub outlayer_rpc: Option<Arc<RpcProxy>>,
    /// Storage configuration for persistent storage (only used in WASI P2)
    pub storage_config: Option<StorageConfig>,
    /// Tokio runtime handle for async operations in host functions
    pub runtime_handle: tokio::runtime::Handle,
    /// Compiled component cache for fast WASM startup
    pub compiled_cache: Option<Arc<Mutex<CompiledCache>>>,
    /// VRF configuration (only used in WASI P2, requires keystore + request_id)
    pub vrf_config: Option<VrfConfig>,
    /// Wallet configuration (only used in WASI P2, requires wallet_id in execution request)
    pub wallet_config: Option<WalletConfig>,
    /// Outbound-domain allowlist and egress audit sink (only used in WASI P2)
    pub network_config: Option<NetworkConfig>,
}

impl ExecutionContext {
    /// Create a new execution context
    #[allow(dead_code)]
    pub fn new(runtime_handle: tokio::runtime::Handle) -> Self {
        Self {
            outlayer_rpc: None,
            storage_config: None,
            runtime_handle,
            compiled_cache: None,
            vrf_config: None,
            wallet_config: None,
            network_config: None,
        }
    }

    /// Create context with RPC proxy
    #[allow(dead_code)]
    pub fn with_outlayer_rpc(mut self, proxy: RpcProxy) -> Self {
        self.outlayer_rpc = Some(Arc::new(proxy));
        self
    }

    /// Create context with storage config
    #[allow(dead_code)]
    pub fn with_storage(mut self, config: StorageConfig) -> Self {
        self.storage_config = Some(config);
        self
    }

    /// Create context with compiled cache
    #[allow(dead_code)]
    pub fn with_compiled_cache(mut self, cache: Arc<Mutex<CompiledCache>>) -> Self {
        self.compiled_cache = Some(cache);
        self
    }

    /// Check if RPC proxy is available
    #[allow(dead_code)]
    pub fn has_outlayer_rpc(&self) -> bool {
        self.outlayer_rpc.is_some()
    }

    /// Check if storage is available
    #[allow(dead_code)]
    pub fn has_storage(&self) -> bool {
        self.storage_config.is_some()
    }
}

/// The declared keys of one run: its signing keys and its encryption keys,
/// each present when the manifest declares keys of that family, and what the
/// run holds for tasks when the manifest declares them. Moved into the run
/// and dropped with it; its `Debug` prints paths and public parts only.
#[derive(Debug, Default)]
pub struct RunKeys {
    pub signing: Option<crate::signing_keys::SigningKeys>,
    pub encryption: Option<crate::encryption_keys::EncryptionKeys>,
    pub tasks: Option<crate::tasks::TasksRun>,
}

/// One execution carrying its declared keys — see [`Executor::with_keys`].
pub struct RunWithKeys<'a> {
    executor: &'a Executor,
    keys: RunKeys,
}

impl RunWithKeys<'_> {
    /// As [`Executor::execute`], with this run's declared keys.
    pub async fn execute(
        self,
        wasm_bytes: &[u8],
        wasm_content_sha256: Option<&str>,
        input_data: &[u8],
        limits: &ResourceLimits,
        env_vars: Option<HashMap<String, String>>,
        build_target: Option<&str>,
        response_format: &ResponseFormat,
        storage_config: Option<StorageConfig>,
        vrf_config: Option<VrfConfig>,
        wallet_config: Option<WalletConfig>,
        network_config: Option<NetworkConfig>,
    ) -> Result<ExecutionResult> {
        self.executor
            .execute_run(
                wasm_bytes,
                wasm_content_sha256,
                input_data,
                limits,
                env_vars,
                build_target,
                response_format,
                storage_config,
                vrf_config,
                wallet_config,
                network_config,
                self.keys,
            )
            .await
    }
}

/// The least memory a run is given, whatever it asked for: a guest that
/// declared the contract's default of 128 MB and uses more keeps running.
pub const DEFAULT_MEMORY_FLOOR_MB: u32 = 1024;
/// The most memory a run is given, whatever it asked for, all its memories
/// together (`wasi_p2::STORE_LIMITS`). A worker CVM has 2 GiB
/// (`deploy/self-hosted-tdx/40-deploy-worker.sh`): the guest's memory and what
/// the run holds in the worker beside it — its HTTP (`guest_http`: bodies
/// under 139 MiB, fields under about 166 MiB), an RPC answer being parsed (its
/// body up to 64 MiB, more as a JSON value), a task store answer (up to
/// 32 MiB), its stdout (10 MiB) and its compiled code — the worker itself and
/// the kernel have to fit it. A run given more could take the machine's
/// memory, and the kernel would end the worker with every run in it.
pub const DEFAULT_MEMORY_CEILING_MB: u32 = MAX_MEMORY_CEILING_MB;
/// The highest memory ceiling there is. The runtime is built with it, and a
/// configured ceiling above it is refused at start.
pub const MAX_MEMORY_CEILING_MB: u32 = 1024;

/// Builds the WASI P2 runtime now, so a runtime that cannot be built stops the
/// worker at start rather than inside its first job.
pub fn init_runtime() {
    wasi_p2::runtime();
}
/// The stdout capacity: a write past it fails. Set at what the coordinator
/// accepts of a worker's answer (10 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 10 * 1024 * 1024;

/// Runs WASI Preview 2 components under a job's limits
pub struct Executor {
    /// Maximum instructions allowed per execution (default)
    _default_max_instructions: u64,
    /// Print WASM stderr to worker logs
    print_wasm_stderr: bool,
    /// Execution context with optional RPC proxy and other services
    context: Option<ExecutionContext>,
    /// The bounds every run's `max_memory_mb` is held between, and the stdout
    /// capacity (`with_run_limits`).
    memory_floor_mb: u32,
    memory_ceiling_mb: u32,
    max_output_bytes: usize,
}

impl Executor {
    /// Create a new executor
    pub fn new(default_max_instructions: u64, print_wasm_stderr: bool) -> Self {
        Self {
            _default_max_instructions: default_max_instructions,
            print_wasm_stderr,
            context: None,
            memory_floor_mb: DEFAULT_MEMORY_FLOOR_MB,
            memory_ceiling_mb: DEFAULT_MEMORY_CEILING_MB,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }

    /// The bounds a run's memory is held between and its stdout capacity
    /// (`WASM_MEMORY_FLOOR_MB`, `WASM_MEMORY_CEILING_MB`, `MAX_OUTPUT_BYTES` in
    /// the worker's config, which refuses a ceiling below the floor).
    pub fn with_run_limits(mut self, memory_floor_mb: u32, memory_ceiling_mb: u32, max_output_bytes: usize) -> Self {
        self.memory_floor_mb = memory_floor_mb;
        self.memory_ceiling_mb = memory_ceiling_mb;
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Create executor with execution context
    #[allow(dead_code)]
    pub fn with_context(mut self, context: ExecutionContext) -> Self {
        self.context = Some(context);
        self
    }

    /// Execute WASM with input data
    ///
    /// Returns ExecutionResult with success/failure and optional output
    ///
    /// # Arguments
    /// * `wasm_bytes` - WASM binary to execute
    /// * `wasm_content_sha256` - SHA256 OF THE WASM BYTES, the compiled cache's key.
    ///   Never a coordinates-derived checksum: see `wasi_p2::execute`.
    /// * `input_data` - Input data passed to WASM via stdin
    /// * `limits` - Resource limits for execution
    /// * `env_vars` - Environment variables (from secrets)
    /// * `build_target` - Build target: `wasm32-wasip2`, the only one accepted
    /// * `response_format` - Output format (Bytes, Text, Json)
    /// * `storage_config` - Optional per-execution storage config (overrides context)
    /// * `vrf_config` - Optional per-execution VRF config (overrides context)
    /// * `wallet_config` - Optional per-execution wallet config (overrides context)
    /// * `network_config` - Per-execution outbound allowlist + egress audit sink
    ///
    /// A run with declared keys goes through [`Executor::with_keys`],
    /// which is how the job path calls it; this is the entry for everything
    /// else (tests, tools).
    #[allow(dead_code)]
    pub async fn execute(
        &self,
        wasm_bytes: &[u8],
        wasm_content_sha256: Option<&str>,
        input_data: &[u8],
        limits: &ResourceLimits,
        env_vars: Option<HashMap<String, String>>,
        build_target: Option<&str>,
        response_format: &ResponseFormat,
        storage_config: Option<StorageConfig>,
        vrf_config: Option<VrfConfig>,
        wallet_config: Option<WalletConfig>,
        network_config: Option<NetworkConfig>,
    ) -> Result<ExecutionResult> {
        self.execute_run(
            wasm_bytes,
            wasm_content_sha256,
            input_data,
            limits,
            env_vars,
            build_target,
            response_format,
            storage_config,
            vrf_config,
            wallet_config,
            network_config,
            RunKeys::default(),
        )
        .await
    }

    /// One run with this run's declared keys: they are moved in, reachable
    /// only through the `outlayer:signing-keys` and `outlayer:encryption-keys`
    /// host functions, and dropped with the run — never part of the long-lived
    /// execution context.
    pub fn with_keys(&self, keys: RunKeys) -> RunWithKeys<'_> {
        RunWithKeys { executor: self, keys }
    }

    async fn execute_run(
        &self,
        wasm_bytes: &[u8],
        wasm_content_sha256: Option<&str>,
        input_data: &[u8],
        limits: &ResourceLimits,
        env_vars: Option<HashMap<String, String>>,
        build_target: Option<&str>,
        response_format: &ResponseFormat,
        storage_config: Option<StorageConfig>,
        vrf_config: Option<VrfConfig>,
        wallet_config: Option<WalletConfig>,
        network_config: Option<NetworkConfig>,
        keys: RunKeys,
    ) -> Result<ExecutionResult> {
        // The memory the run is actually given: what it asked, held between
        // the worker's floor and ceiling (`DEFAULT_MEMORY_FLOOR_MB`,
        // `DEFAULT_MEMORY_CEILING_MB`), for all its memory together (one
        // memory a run, `wasi_p2::STORE_LIMITS`).
        let effective = ResourceLimits {
            max_memory_mb: limits.max_memory_mb.clamp(self.memory_floor_mb, self.memory_ceiling_mb),
            ..limits.clone()
        };
        let limits = &effective;

        info!(
            "Starting WASM execution: {} instructions, {} MB memory, {} seconds, target: {:?}, format: {:?}",
            limits.max_instructions, limits.max_memory_mb, limits.max_execution_seconds, build_target, response_format
        );

        let start = Instant::now();

        let result = self.execute_async(wasm_bytes, wasm_content_sha256, input_data, limits, env_vars, build_target, storage_config, vrf_config, wallet_config, network_config, keys).await;

        let execution_time_ms = start.elapsed().as_millis() as u64;

        match result {
            Ok((output_bytes, instructions, refund_usd)) => {
                info!(
                    "WASM execution succeeded in {} ms, consumed {} instructions",
                    execution_time_ms, instructions
                );
                info!("📦 Raw output size: {} bytes", output_bytes.len());
                if let Some(refund) = refund_usd {
                    info!("💰 WASM requested refund of {} USD", refund);
                }

                if output_bytes.is_empty() {
                    warn!("⚠️ WASM produced empty output (stdout was empty)");
                }

                // Convert output based on requested format
                let output = match response_format {
                    ResponseFormat::Bytes => {
                        Some(ExecutionOutput::Bytes(output_bytes))
                    }
                    ResponseFormat::Text => {
                        let text = String::from_utf8(output_bytes)
                            .unwrap_or_else(|e| format!("Invalid UTF-8 output: {}", e));
                        Some(ExecutionOutput::Text(text))
                    }
                    ResponseFormat::Json => {
                        // Parse output as JSON
                        match serde_json::from_slice::<serde_json::Value>(&output_bytes) {
                            Ok(json_value) => {
                                Some(ExecutionOutput::Json(json_value))
                            }
                            Err(e) => {
                                // If JSON parsing fails, return error
                                crate::ops_events::record(crate::ops_events::Code::WasmExecFailed, crate::ops_events::Route::Execute);
                                return Ok(ExecutionResult {
                                    success: false,
                                    output: None,
                                    error: Some(format!(
                                        "Failed to parse output as JSON: {}. Output was: {}",
                                        e,
                                        String::from_utf8_lossy(&output_bytes)
                                    )),
                                    execution_time_ms,
                                    instructions,
                                    compile_time_ms: None, // Compilation not tracked in executor
                                    compilation_note: None,
                                    refund_usd: None,
                                });
                            }
                        }
                    }
                };

                Ok(ExecutionResult {
                    success: true,
                    output,
                    error: None,
                    execution_time_ms,
                    instructions,
                    compile_time_ms: None, // Compilation not tracked in executor
                    compilation_note: None,
                    refund_usd,
                })
            }
            Err(e) => {
                // The whole chain: what did not load or link is in the causes.
                let error_str = format!("{e:#}");
                info!("WASM execution failed ({} bytes of error)", error_str.len());
                // Every failure leaves here as `Ok(success: false)`, so the type is read here, while
                // it is still known: a guest that ran and failed is the guest's; a binary that did
                // not load, or the host failing around the run, is not.
                crate::ops_events::record(
                    if e.downcast_ref::<sandbox::RunFailed>().is_some() {
                        crate::ops_events::Code::WasmExecFailed
                    } else {
                        crate::ops_events::Code::ExecutionError
                    },
                    crate::ops_events::Route::Execute,
                );

                // What the run consumed, as the executor counted it — never a
                // number read out of the message, which carries the guest's
                // stderr. A penalty (timeout, HTTP abuse) spends the whole
                // compute limit. A failure before the guest ran (it did not
                // load or link) consumed nothing.
                let instructions = match e.downcast_ref::<sandbox::RunFailed>() {
                    Some(run) if run.penalty => limits.max_instructions,
                    Some(run) => run.instructions,
                    None => 0,
                };

                Ok(ExecutionResult {
                    success: false,
                    output: None,
                    error: Some(error_str),
                    execution_time_ms,
                    instructions,
                    compile_time_ms: None, // Compilation not tracked in executor
                    compilation_note: None,
                    refund_usd: None, // No refund on failure
                })
            }
        }
    }

    /// Runs a WASI P2 component; refuses any other binary or build target
    /// before anything is instantiated.
    ///
    /// Returns: (output_bytes, instructions, refund_usd)
    async fn execute_async(
        &self,
        wasm_bytes: &[u8],
        wasm_content_sha256: Option<&str>,
        input_data: &[u8],
        limits: &ResourceLimits,
        env_vars: Option<HashMap<String, String>>,
        build_target: Option<&str>,
        storage_config: Option<StorageConfig>,
        vrf_config: Option<VrfConfig>,
        wallet_config: Option<WalletConfig>,
        network_config: Option<NetworkConfig>,
        keys: RunKeys,
    ) -> Result<(Vec<u8>, u64, Option<u64>)> {
        // A module runs with exactly the signing and encryption keys it
        // declares, or not at all — checked on these bytes before anything is
        // instantiated.
        crate::signing_keys::check_run_keys(wasm_bytes, keys.signing.as_ref()).map_err(anyhow::Error::msg)?;
        crate::encryption_keys::check_run_keys(wasm_bytes, keys.encryption.as_ref()).map_err(anyhow::Error::msg)?;

        // Create effective execution context with per-execution overrides
        let has_overrides = storage_config.is_some()
            || vrf_config.is_some()
            || wallet_config.is_some()
            || network_config.is_some();
        let effective_ctx: Option<ExecutionContext> = if has_overrides {
            if let Some(ref base_ctx) = self.context {
                Some(ExecutionContext {
                    outlayer_rpc: base_ctx.outlayer_rpc.clone(),
                    storage_config: storage_config.or_else(|| base_ctx.storage_config.clone()),
                    runtime_handle: base_ctx.runtime_handle.clone(),
                    compiled_cache: base_ctx.compiled_cache.clone(),
                    vrf_config: vrf_config.or_else(|| base_ctx.vrf_config.clone()),
                    wallet_config: wallet_config.or_else(|| base_ctx.wallet_config.clone()),
                    network_config: network_config.or_else(|| base_ctx.network_config.clone()),
                })
            } else {
                // No base context, create minimal one with overrides
                Some(ExecutionContext {
                    outlayer_rpc: None,
                    storage_config,
                    runtime_handle: tokio::runtime::Handle::current(),
                    compiled_cache: None,
                    vrf_config,
                    wallet_config,
                    network_config,
                })
            }
        } else {
            // No overrides, use existing context as-is
            self.context.clone()
        };

        // Get compiled cache from context
        let compiled_cache = effective_ctx.as_ref().and_then(|ctx| ctx.compiled_cache.clone());

        if let Some(target) = build_target {
            check_build_target(target)?;
        }
        if !wasmparser::Parser::is_component(wasm_bytes) {
            anyhow::bail!("{NOT_A_P2_COMPONENT}");
        }
        wasi_p2::execute(
            wasm_bytes,
            wasm_content_sha256,
            compiled_cache.as_ref(),
            input_data,
            limits,
            env_vars,
            self.print_wasm_stderr,
            effective_ctx.as_ref(),
            keys,
            self.max_output_bytes,
        )
        .await
    }
}

/// The one build target the worker compiles and runs.
pub const BUILD_TARGET: &str = "wasm32-wasip2";

/// What a binary that is not a WASI P2 component is told.
pub const NOT_A_P2_COMPONENT: &str =
    "Not supported: the binary is not a WASI Preview 2 component. OutLayer runs wasm32-wasip2 components only.";

/// Refuses a build target other than [`BUILD_TARGET`], naming it.
pub fn check_build_target(target: &str) -> Result<()> {
    if target != BUILD_TARGET {
        anyhow::bail!("Build target {target} is not supported: OutLayer runs wasm32-wasip2 components only.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A component whose `run` is the given core function body, returning
    /// `i32` (0 = ok), with a core memory of `pages` pages.
    fn component(pages: u32, body: &str) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(component
                (core module $m
                  (memory (export "memory") {pages})
                  (func (export "run") (result i32) {body}))
                (core instance $i (instantiate $m))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $iface (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $iface)))"#
        ))
        .expect("the test component assembles")
    }

    /// `(module (func (export "_start") unreachable))`: a WASI P1 module.
    const P1_MODULE: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: () -> ()
        0x03, 0x02, 0x01, 0x00, // one function of that type
        0x07, 0x0a, 0x01, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // export "_start"
        0x0a, 0x05, 0x01, 0x03, 0x00, 0x00, 0x0b, // body: unreachable, end
    ];

    fn limits(memory_mb: u32) -> ResourceLimits {
        ResourceLimits { max_instructions: 1_000_000_000, max_memory_mb: memory_mb, max_execution_seconds: 10 }
    }

    /// The refusal of a run, whether the executor answers it as an error or
    /// as a failed result.
    async fn refusal(executor: &Executor, wasm: &[u8], target: Option<&str>) -> String {
        match run(executor, wasm, target, 16).await {
            Ok(r) => {
                assert!(!r.success, "refused");
                assert_eq!(r.instructions, 0, "nothing ran");
                r.error.unwrap_or_default()
            }
            Err(e) => format!("{e:#}"),
        }
    }

    async fn run(executor: &Executor, wasm: &[u8], target: Option<&str>, memory_mb: u32) -> anyhow::Result<ExecutionResult> {
        executor
            .execute(wasm, None, b"", &limits(memory_mb), None, target, &ResponseFormat::Bytes, None, None, None, None)
            .await
    }

    /// A P1 module, or a P1 build target, is refused before it runs, and the
    /// refusal names what to build instead.
    #[tokio::test]
    async fn p1_is_refused_with_what_to_build_instead() {
        let executor = Executor::new(1_000_000_000, false);
        for target in [None, Some("wasm32-wasip2")] {
            let error = refusal(&executor, P1_MODULE, target).await;
            assert!(error.contains("wasm32-wasip2 components only"), "{error}");
        }
        let component = component(1, "(i32.const 0)");
        for target in ["wasm32-wasip1", "wasm32-wasi"] {
            let error = refusal(&executor, &component, Some(target)).await;
            assert!(error.contains(&format!("Build target {target} is not supported")), "{error}");
        }
    }

    /// A component that ran and failed is answered with its own failure.
    #[tokio::test]
    async fn a_run_that_fails_keeps_its_failure() {
        let executor = Executor::new(1_000_000_000, false);
        let failure = match run(&executor, &component(1, "unreachable"), None, 16).await {
            Ok(r) => {
                assert!(!r.success, "a trap is a failure");
                r.error.unwrap_or_default()
            }
            Err(e) => format!("{e:#}"),
        };
        assert!(!failure.contains("not a WASI Preview 2 component"), "{failure}");
        assert!(failure.contains("unreachable") || failure.contains("Trap"), "{failure}");
    }

    #[tokio::test]
    async fn test_executor_creation() {
        let executor = Executor::new(10_000_000_000, false);
        assert_eq!(executor._default_max_instructions, 10_000_000_000);
        assert_eq!(executor.print_wasm_stderr, false);
    }

    /// `max_memory_mb` bounds the guest's linear memory: growth stops at
    /// exactly the bound, the refusal is the guest's to handle, and the run
    /// reports every instruction it burned on the way. The guest burns about
    /// sixteen million instructions, grows from nothing 1 MiB at a time until
    /// refused, and succeeds only if it then holds exactly 16 MiB.
    #[tokio::test]
    async fn a_guest_is_refused_memory_at_its_limit_and_billed_for_its_work() {
        let executor = Executor::new(1_000_000_000, false).with_run_limits(16, 64, 1024 * 1024);
        let guest = component(
            0,
            r#"(local $i i32)
               (loop $burn
                 (local.set $i (i32.add (local.get $i) (i32.const 1)))
                 (br_if $burn (i32.lt_u (local.get $i) (i32.const 2000000))))
               (loop $again
                 (br_if $again (i32.ne (memory.grow (i32.const 16)) (i32.const -1))))
               (i32.ne (memory.size) (i32.const 256))"#,
        );
        let result = run(&executor, &guest, None, 16).await.expect("a result");
        assert!(result.success, "growth stopped at 16 MiB: {:?}", result.error);
        assert!(result.instructions > 8_000_000, "the burn is billed: {}", result.instructions);
    }

    /// Below the floor the request's figure is not what is enforced: a guest
    /// that asked for 16 MB and grows to about 40 MiB (one page, then forty
    /// 1 MiB grows) keeps running under a 64 MB floor.
    #[tokio::test]
    async fn the_floor_is_the_least_a_run_is_given() {
        let executor = Executor::new(1_000_000_000, false).with_run_limits(64, 4096, 1024 * 1024);
        let guest = component(
            1,
            r#"(local $i i32)
               (loop $again
                 (if (i32.eq (memory.grow (i32.const 16)) (i32.const -1)) (then unreachable))
                 (local.set $i (i32.add (local.get $i) (i32.const 1)))
                 (br_if $again (i32.lt_u (local.get $i) (i32.const 40))))
               (i32.const 0)"#,
        );
        let result = run(&executor, &guest, None, 16).await.expect("a result");
        assert!(result.success, "{:?}", result.error);
    }

    /// Writes 4 KiB to stdout over and over (`blocking-write-and-flush` takes
    /// at most 4096 bytes), stops at the first write that fails, and succeeds.
    const WRITES_UNTIL_REFUSED: &str = r#"(component
        (import "wasi:io/error@0.2.0" (instance $error (export "error" (type (sub resource)))))
        (alias export $error "error" (type $err))
        (import "wasi:io/streams@0.2.0" (instance $streams
          (alias outer 1 $err (type $e0))
          (export "error" (type $error (eq $e0)))
          (export "output-stream" (type $os (sub resource)))
          (type $sev (variant (case "last-operation-failed" (own $error)) (case "closed")))
          (export "stream-error" (type $se (eq $sev)))
          (export "[method]output-stream.blocking-write-and-flush"
            (func (param "self" (borrow $os)) (param "contents" (list u8)) (result (result (error $se)))))))
        (alias export $streams "output-stream" (type $out))
        (import "wasi:cli/stdout@0.2.0" (instance $stdout
          (alias outer 1 $out (type))
          (export "output-stream" (type (eq 0)))
          (export "get-stdout" (func (result (own 1))))))
        (core module $libc (memory (export "memory") 1))
        (core instance $libc (instantiate $libc))
        (core func $get (canon lower (func $stdout "get-stdout")))
        (core func $write (canon lower (func $streams "[method]output-stream.blocking-write-and-flush")
          (memory (core memory $libc "memory"))))
        (core instance $host (export "get" (func $get)) (export "write" (func $write)))
        (core module $m
          (import "libc" "memory" (memory 1))
          (import "host" "get" (func $get (result i32)))
          (import "host" "write" (func $write (param i32 i32 i32 i32)))
          (func (export "run") (result i32)
            (local $out i32)
            (local.set $out (call $get))
            (block $done
              (loop $again
                (call $write (local.get $out) (i32.const 64) (i32.const 4096) (i32.const 0))
                (br_if $done (i32.ne (i32.load8_u (i32.const 0)) (i32.const 0)))
                (br $again)))
            (i32.const 0)))
        (core instance $i (instantiate $m (with "libc" (instance $libc)) (with "host" (instance $host))))
        (func $run (result (result)) (canon lift (core func $i "run")))
        (instance $iface (export "run" (func $run)))
        (export "wasi:cli/run@0.2.0" (instance $iface)))"#;

    /// stdout holds exactly `max_output_bytes`, whatever memory the run has:
    /// the guest's writes fill 256 KiB and the next one fails. Under a
    /// capacity tied to `max_memory_mb` (16 MiB here) it would write far past
    /// 256 KiB.
    #[tokio::test]
    async fn stdout_holds_exactly_the_output_capacity() {
        let executor = Executor::new(1_000_000_000, false).with_run_limits(16, 64, 256 * 1024);
        let guest = wat::parse_str(WRITES_UNTIL_REFUSED).expect("the test component assembles");
        let result = run(&executor, &guest, None, 16).await.expect("a result");
        assert!(result.success, "{:?}", result.error);
        match result.output {
            Some(ExecutionOutput::Bytes(bytes)) => assert_eq!(bytes.len(), 256 * 1024),
            other => panic!("expected the bytes written, got {other:?}"),
        }
    }
}
