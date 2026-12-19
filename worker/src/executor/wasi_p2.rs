//! WASI Preview 2 (component model) executor.
//!
//! Components built for `wasm32-wasip2` run on Defuse's Outlayer runtime
//! (`defuse-outlayer-vm-runner`, wasmtime 51): its engine, its linker of WASI
//! I/O, `wasi:cli`, the wall clock and `wasi:random`, its fuel metering and its
//! cancellation. The worker adds the rest through the runtime's embedder
//! interface (`VmRuntime::with_imports`, `ExecuteOptions`): the monotonic clock,
//! `wasi:http`, `wasi:filesystem`, `wasi:sockets` and our host interfaces
//! (`p2_host`), each run's environment, memory limit and data.
//!
//! The runtime is built once per process ([`runtime`]); its engine is the one
//! the compiled cache stores components for.

use anyhow::{Context as _, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::debug;
use wasmtime::component::Component as Compiled;

use defuse_outlayer_vm_runner::host::{Context as HostContext, Host, primitives::AppId};
use defuse_outlayer_vm_runner::http::HttpConfig;
use defuse_outlayer_vm_runner::{Context, ExecuteError, ExecuteOptions, StoreLimitsConfig, VmRuntime, WasiContext};

use crate::api_client::ResourceLimits;
use crate::compiled_cache::{CompiledCache, ContentKey};
use crate::connector_manifest::NetworkPolicy;
use crate::encryption_keys::{EncryptionKeys, EncryptionKeysHostState};
use crate::outlayer_payment::PaymentHostState;
use crate::outlayer_rpc::RpcHostState;
use crate::outlayer_storage::{StorageClient, StorageHostState};
use crate::outlayer_vrf::VrfHostState;
use crate::outlayer_wallet::WalletHostState;
use crate::signing_keys::{SigningKeys, SigningKeysHostState};
use crate::tasks::TasksHostState;

use super::guest_http::{GuestHttp, HTTP_TIMEOUT_ABORT_THRESHOLD};
use super::p2_host::RunState;
use super::run_stop::{RunStop, StopReason};
use super::ExecutionContext;

/// The runtime's linear-memory ceiling (`MAX_MEMORY_CEILING_MB`). A run's own
/// limit (`max_memory_mb`, held between the executor's floor and ceiling) is
/// given per run and never above it.
const MEMORY_CEILING_BYTES: usize = (super::MAX_MEMORY_CEILING_MB as usize) << 20;

/// The bytes one `fields` resource a guest builds may hold, as the crate counts
/// them: a response head's bound (`pinned_http::MAX_RESPONSE_HEAD_BYTES`), half
/// the crate's default. With at most 1,000 resources alive (`STORE_LIMITS`), a
/// run's fields are held to about 1,000 times that.
const MAX_FIELDS_BYTES: usize = 64 * 1024;

/// Bytes a guest may hand the host in one call. wasmtime's own default: a
/// guest writes its whole output, or a large storage value, in one call.
const HOSTCALL_FUEL_BYTES: usize = 128 << 20;

/// What one run's store may create.
///
/// * One linear memory, held to the run's memory limit: the runtime bounds
///   each memory on its own, so one memory is how all of a run's memory
///   together stays within it. A component composed of two components with
///   their own memories (`wac compose`) does not instantiate; none is deployed
///   on mainnet. The runtime keeps multi-memory off with one memory, and the
///   engine has no threads proposal, so no shared memory escapes the limit.
/// * Tables: 16 of 20,000 elements each. Tables live in host memory, outside
///   the run's memory limit. Every deployed component (both networks,
///   measured) has at most 2 tables of at most 9,185 elements.
/// * Host objects (requests, bodies, streams, fields, pollables, files): 1,000
///   alive at once. Every host object a guest keeps is one entry, so this
///   bounds how many it keeps — the outgoing bodies past the run's budget
///   among them (`guest_http::OutgoingBodies`). A request in flight takes about
///   a dozen, and at most `guest_http::MAX_OPEN_CONNECTIONS` are connected at
///   once; a call that would make one past the bound traps the run.
/// * Core instances: 128. Each holds its context in host memory, outside the
///   memory limit; how large a context is depends on its module, and
///   [`check_core_modules`] bounds that. The most any deployed component
///   creates is 51 (testnet).
/// * A growth past a limit is REFUSED as the wasm spec has it — `memory.grow`
///   returns -1 and the guest's allocator fails in its own words — never
///   trapped.
pub(crate) const STORE_LIMITS: StoreLimitsConfig = StoreLimitsConfig {
    memories: 1,
    tables: 16,
    table_elements: 20_000,
    resources: 1_000,
    instances: 128,
    trap_on_grow_failure: false,
};

/// Whether a run that ended in `trap` (the runtime's text for it) is charged
/// its whole instruction limit rather than the count it reports. Compiled
/// code writes the run's fuel back to the store at calls, returns,
/// `unreachable` and the out-of-fuel check, not at a faulting instruction: a
/// run ended by any other wasm trap (a division by zero, an out-of-bounds
/// access, an exhausted stack) reports the count of an earlier point, as low
/// as zero. A guest's own failure (a panic, which is `unreachable`; an exit
/// code; `run` returning an error) and a host function's error are counted.
fn charged_whole_limit(trap: &str) -> bool {
    trap.starts_with("wasm trap: ")
        && trap != wasmtime::Trap::UnreachableCodeReached.to_string()
        && trap != wasmtime::Trap::OutOfFuel.to_string()
}

/// The process's P2 runtime, built on first use.
pub(crate) fn runtime() -> &'static VmRuntime {
    static RUNTIME: OnceLock<VmRuntime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tracing::info!("⚡ Initialized the WASI P2 runtime");
        VmRuntime::with_imports(
            MEMORY_CEILING_BYTES,
            HOSTCALL_FUEL_BYTES,
            // The runtime's own `wasi:http` is linked over (`p2_host`): its
            // limits never apply.
            HttpConfig::default(),
            STORE_LIMITS,
            super::p2_host::link_imports,
        )
        .expect("the WASI P2 runtime builds")
    })
}

/// The runtime's own host interface, `outlayer:crypto`, signs with keys
/// derived from the signer it is given. The worker serves no such interface:
/// a component that imports it is refused before it runs
/// ([`refused_import`]), and the signer here — a random seed of this process,
/// never stored — is never reached.
fn host() -> Host<'static> {
    static SIGNER: OnceLock<Arc<defuse_outlayer_signer::InMemorySigner>> = OnceLock::new();
    let signer = SIGNER.get_or_init(|| Arc::new(defuse_outlayer_signer::InMemorySigner::from_seed(&rand::random::<[u8; 32]>())));
    let app_id: AppId<'static> = "near:outlayer.near".parse().expect("a valid app id");
    Host::new(HostContext { app_id }, signer.clone())
}

/// Why a component that imports `name` cannot run here, if it cannot.
fn refused_import(name: &str, ctx: Option<&ExecutionContext>) -> Option<String> {
    if name.starts_with("outlayer:crypto/") {
        return Some(format!(
            "WASM imports `{name}`, which this worker does not serve. \
             Sign with `outlayer:signing-keys/api` instead."
        ));
    }
    if name.contains("near:storage/api") && ctx.and_then(|c| c.storage_config.as_ref()).is_none() {
        return Some(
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
                .to_string(),
        );
    }
    if name.contains("near:rpc/api") && ctx.and_then(|c| c.outlayer_rpc.as_ref()).is_none() {
        return Some("WASM imports `near:rpc/api` but the RPC proxy is not available for this run.".to_string());
    }
    if name.contains("near:vrf/api") && ctx.and_then(|c| c.vrf_config.as_ref()).is_none() {
        return Some(
            "WASM imports near:vrf/api but VRF is not available.\n\
            VRF requires: keystore configured + blockchain execution with request_id."
                .to_string(),
        );
    }
    None
}

/// Globals one core module may define: each instance of the module holds
/// them in host memory. The most any deployed module defines is 133.
const MAX_MODULE_GLOBALS: u32 = 10_000;

/// Functions one core module may define: an instance holds a reference per
/// function in host memory. The most any deployed module defines is 18,609.
const MAX_MODULE_FUNCTIONS: u32 = 200_000;

/// Refuses a component whose core modules define, or import, more globals or
/// functions than [`MAX_MODULE_GLOBALS`] / [`MAX_MODULE_FUNCTIONS`]: with up to
/// `STORE_LIMITS.instances` instances of each, their contexts would hold host
/// memory far past the run's memory limit. Read before anything is compiled,
/// with the parser version wasmtime itself uses, so a binary it cannot read is
/// one the compiler refuses too.
fn check_core_modules(wasm_bytes: &[u8]) -> Result<()> {
    for payload in wasmparser::Parser::new(0).parse_all(wasm_bytes) {
        match payload {
            Ok(wasmparser::Payload::GlobalSection(globals)) if globals.count() > MAX_MODULE_GLOBALS => anyhow::bail!(
                "Not supported: a core module of this component defines {} globals, more than {MAX_MODULE_GLOBALS}",
                globals.count()
            ),
            Ok(wasmparser::Payload::FunctionSection(functions)) if functions.count() > MAX_MODULE_FUNCTIONS => anyhow::bail!(
                "Not supported: a core module of this component defines {} functions, more than {MAX_MODULE_FUNCTIONS}",
                functions.count()
            ),
            Ok(wasmparser::Payload::ImportSection(imports)) => {
                let (mut functions, mut globals) = (0u32, 0u32);
                for import in imports.into_imports() {
                    // A binary the parser cannot read is the compiler's to refuse, in its own words.
                    let Ok(import) = import else { return Ok(()) };
                    match import.ty {
                        wasmparser::TypeRef::Func(_) => functions += 1,
                        wasmparser::TypeRef::Global(_) => globals += 1,
                        _ => {}
                    }
                }
                if functions > MAX_MODULE_FUNCTIONS {
                    anyhow::bail!("Not supported: a core module of this component imports {functions} functions, more than {MAX_MODULE_FUNCTIONS}");
                }
                if globals > MAX_MODULE_GLOBALS {
                    anyhow::bail!("Not supported: a core module of this component imports {globals} globals, more than {MAX_MODULE_GLOBALS}");
                }
            }
            // A binary the parser cannot read is the compiler's to refuse, in its own words.
            Err(_) => return Ok(()),
            _ => {}
        }
    }
    Ok(())
}

/// The compiled component for `wasm_bytes`: from the compiled cache when the
/// job's hash is the bytes' own, compiled (and stored) otherwise.
fn compile(
    wasm_bytes: &[u8],
    wasm_content_sha256: Option<&str>,
    compiled_cache: Option<&Arc<Mutex<CompiledCache>>>,
) -> Result<Compiled> {
    let engine = runtime().engine();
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
    let fresh = || Compiled::from_binary(engine, wasm_bytes).map_err(anyhow::Error::from).context("Not a valid WASI Preview 2 component");
    let Some((cache, key)) = cache_and_key else { return fresh() };
    if let Some(cached) = cache.lock().ok().and_then(|mut c| c.get(&key, engine)) {
        debug!("⚡ Using compiled cache for {}", key.as_str());
        return Ok(cached);
    }
    debug!("🔨 Compiling component (cache miss): {}", key.as_str());
    let component = fresh()?;
    if let Ok(mut c) = cache.lock() {
        if let Err(e) = c.put(&key, &component) {
            tracing::warn!("Failed to cache compiled component: {:#}", e);
        }
    }
    Ok(component)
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
#[allow(clippy::too_many_arguments)]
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
    let runtime = runtime();

    check_core_modules(wasm_bytes)?;
    let compiled = compile(wasm_bytes, wasm_content_sha256, compiled_cache)?;
    debug!("Loaded as WASI Preview 2 component");

    // Which interfaces the component imports decides what the run carries,
    // and whether it can run at all.
    let imports: Vec<String> = compiled
        .component_type()
        .imports(runtime.engine())
        .map(|(name, _)| name.to_string())
        .collect();
    let imports_any = |interface: &str| imports.iter().any(|name| name.contains(interface));
    if let Some(reason) = imports.iter().find_map(|name| refused_import(name, exec_ctx)) {
        anyhow::bail!(reason);
    }

    // Linked against the runtime's imports and ours: a component that imports
    // an interface, version or shape nobody serves stops here.
    let component = runtime.link(&compiled).map_err(|e| {
        tracing::error!("Failed to instantiate component: {:#}", e);
        e
    }).context("Failed to instantiate component")?;

    // When the run's time is up. Guest HTTP and every host call made for the
    // run wait for an answer no longer than this (`run_end`).
    let timeout_secs = limits.max_execution_seconds.max(5);
    let time_limit = std::time::Duration::from_secs(timeout_secs);
    let run_deadline = std::time::Instant::now() + time_limit;
    let run_end = crate::run_end::RunEnd::at(run_deadline);

    // Each service's client is built only for a component that imports it:
    // a client is a thread, a runtime and a TLS setup.
    let rpc_available = exec_ctx.and_then(|ctx| ctx.outlayer_rpc.as_ref()).is_some();
    let rpc = match exec_ctx.and_then(|ctx| ctx.outlayer_rpc.as_ref()) {
        Some(outlayer_rpc) if imports_any("near:rpc/api") => {
            debug!("NEAR RPC host functions available");
            let proxy = crate::outlayer_rpc::host_functions_sync::RpcProxy::new(
                outlayer_rpc.get_rpc_url(),
                100,  // max_calls
                true, // allow_transactions
                None, // No default signer - WASM provides signing keys
            )?
            .until(run_end);
            Some(RpcHostState::new(proxy))
        }
        _ => None,
    };

    let storage = match exec_ctx.and_then(|ctx| ctx.storage_config.as_ref()) {
        Some(storage_config) if imports_any("near:storage/api") => Some(StorageHostState::from_client(
            StorageClient::new(storage_config.clone()).context("Failed to create storage client")?.until(run_end),
        )),
        _ => None,
    };

    // A component that imports the payment interface gets it even with
    // nothing attached: `refund_usd` then answers that it exceeds 0.
    let attached_usd: u64 = env_vars
        .as_ref()
        .and_then(|env| env.get("ATTACHED_USD"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let payment = imports_any("near:payment/api").then(|| PaymentHostState::new(attached_usd));
    let refund = payment.as_ref().map(PaymentHostState::get_state);

    let vrf = match exec_ctx.and_then(|ctx| ctx.vrf_config.as_ref()) {
        Some(vrf_cfg) if imports_any("near:vrf/api") => Some(VrfHostState::new(
            vrf_cfg.request_id,
            &vrf_cfg.sender_id,
            &vrf_cfg.keystore_url,
            &vrf_cfg.keystore_auth_token,
            vrf_cfg.tee_session_id.clone(),
            vrf_cfg.job_ticket.clone(),
        ).until(run_end)),
        _ => None,
    };

    // A component that imports the wallet interface on a run that named no
    // wallet gets a state that holds none: every wallet function answers
    // `no_wallet` and reaches nothing. The run starts all the same — a wallet
    // connector's build serves the owner's `tasks_unlock`, which needs no
    // wallet.
    let wallet = imports_any("outlayer:wallet/api").then(|| match exec_ctx.and_then(|ctx| ctx.wallet_config.as_ref()) {
        Some(wallet_cfg) => WalletHostState::new(
            &wallet_cfg.wallet_id,
            &wallet_cfg.coordinator_url,
            &wallet_cfg.wallet_auth_token,
            wallet_cfg.tee_session_id.clone(),
            wallet_cfg.connector_id.as_deref(),
        )
        .until(run_end),
        None => WalletHostState::absent(),
    });

    // Declared keys are reachable only through their host functions, never
    // through the environment or stdin. A component that imports an interface
    // without declaring a key gets an empty set: every path answers "not
    // declared".
    let signing_keys = imports_any("outlayer:signing-keys/api")
        .then(|| SigningKeysHostState::new(signing_keys.unwrap_or_else(SigningKeys::none)));
    let encryption_keys = imports_any("outlayer:encryption-keys/api")
        .then(|| EncryptionKeysHostState::new(encryption_keys.unwrap_or_else(EncryptionKeys::none)));
    // A component that imports tasks without declaring any, or on a run that
    // holds nothing for them, is told why by every call.
    let tasks = imports_any("outlayer:tasks/api").then(|| TasksHostState::until(tasks_run, run_end));

    let mut env: Vec<(String, String)> = env_vars.into_iter().flatten().collect();
    if rpc_available {
        env.push(("NEAR_RPC_PROXY_AVAILABLE".to_string(), "1".to_string()));
    }

    // Outbound-domain allowlist (§C3). A run that arrives without a network
    // config is unrestricted at THIS layer — the SSRF filter still applies.
    // Callers that must enforce a list always supply one; a connector's is
    // resolved fail-closed before we get here.
    let (network_policy, egress_log) = match exec_ctx.and_then(|c| c.network_config.as_ref()) {
        Some(cfg) => (cfg.policy.clone(), cfg.egress_log.clone()),
        None => (NetworkPolicy::Unrestricted, Arc::new(Mutex::new(crate::connector_manifest::EgressLog::default()))),
    };
    if network_policy.is_enforced() {
        debug!("🔒 Outbound allowlist active: {:?}", network_policy);
    }

    let (stop, cancel) = RunStop::new();
    let memory_limit = limits.max_memory_mb as usize * 1024 * 1024;
    // Kept to clear a poison a panicking host call leaves, so the caller still
    // reads the run's egress audit.
    let audit = egress_log.clone();
    // The run's response heads together are held to its memory limit.
    let hooks = GuestHttp::new(network_policy, egress_log, run_deadline, stop.clone(), cancel.clone(), memory_limit);
    let http_timeouts = hooks.timeouts();

    // No raw sockets, ever: the guest's only way to the network is
    // `wasi:http`, through the allowlist and the egress audit. A component
    // that merely imports `wasi:sockets` instantiates; every call is refused.
    let mut wasi = wasmtime_wasi::WasiCtxBuilder::new();
    wasi.envs(&env)
        .allow_tcp(false)
        .allow_udp(false)
        .allow_ip_name_lookup(false)
        .socket_addr_check(|_, _| Box::pin(async { false }));
    // No directory while files are off (`sandbox::GUEST_FILES_ALLOWED`).
    // When on, the guest's one directory: its own, fresh, and gone when the
    // run ends (`sandbox::Scratch`). Never the worker's `/tmp`, where the
    // wasm cache and every earlier run's files would be in reach.
    let _scratch = if super::sandbox::GUEST_FILES_ALLOWED {
        let scratch = super::sandbox::Scratch::new().context("Failed to make the run's scratch directory")?;
        wasi.preopened_dir(scratch.path(), ".", wasmtime_wasi::FsPerms::ReadWrite)
            .map_err(anyhow::Error::from)?;
        Some(scratch)
    } else {
        None
    };
    let mut wasi = wasi.build();

    let run = RunState {
        cancel: cancel.clone(),
        cli: std::mem::take(wasi.cli()),
        filesystem: std::mem::take(wasi.filesystem()),
        sockets: std::mem::take(wasi.sockets()),
        http: {
            let mut http = wasmtime_wasi_http::WasiHttpCtx::new();
            http.set_field_size_limit(MAX_FIELDS_BYTES);
            http
        },
        hooks,
        rpc,
        storage,
        payment,
        vrf,
        wallet,
        signing_keys,
        encryption_keys,
        tasks,
    };

    // stdout has a fixed capacity and a write past it fails; memory is
    // bounded separately, by the run's memory limit.
    let stdout = wasmtime_wasi::p2::pipe::MemoryOutputPipe::new(max_output_bytes);
    let stderr = wasmtime_wasi::p2::pipe::MemoryOutputPipe::new(1024 * 1024);
    let ctx = Context {
        wasi: WasiContext {
            stdin: wasmtime_wasi::p2::pipe::MemoryInputPipe::new(input_data.to_vec()),
            stdout: stdout.clone(),
            stderr: stderr.clone(),
        },
        host: host(),
        fuel: limits.max_instructions,
        cancel,
    };
    let options = ExecuteOptions {
        ext: Some(Box::new(run)),
        memory_limit: Some(memory_limit),
    };

    // The run's time limit: at the deadline the run is cancelled — wasm traps
    // at its next epoch check, a sleep or an HTTP wait ends. Ended as soon as
    // the run returns, so a run that returned in time is never judged by it.
    let time_limit_timer = stop.after(time_limit)?;

    debug!("Running wasi:cli/run");
    // A bound past the time limit, for a host call that does not watch the
    // cancellation: dropping the run ends it once that call returns. Two
    // seconds after the deadline, so it fires only where cancellation could
    // not; the run's fuel is then unknown and the whole limit is charged. A
    // panic in a host call the guest made ends the run, not the worker
    // (`sandbox::await_run`); the runtime drops the run's store with its fuel,
    // so it is charged the whole limit, as a failure and not a penalty.
    let executed = super::sandbox::await_run(
        runtime.execute_with(ctx, &component, options),
        time_limit + std::time::Duration::from_secs(2),
    )
    .await;
    drop(time_limit_timer);
    audit.clear_poison();
    let executed = match executed {
        super::sandbox::Awaited::Done(result) => Ok(result),
        super::sandbox::Awaited::TimedOut => Err(()),
        super::sandbox::Awaited::Panicked => {
            // A run already stopped (its time, or its HTTP timeouts) is that
            // stop's penalty, whatever ended it after.
            if let Some(reason) = stop.reason() {
                return Err(penalty(reason, timeout_secs, &http_timeouts, limits.max_instructions));
            }
            return Err(super::sandbox::RunFailed {
                message: super::sandbox::HOST_PANIC_REASON.to_string(),
                instructions: limits.max_instructions,
                penalty: false,
            }
            .into());
        }
    };
    let outcome = match executed {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(ExecuteError::Instantiate(e))) => {
            // Instantiation runs the guest's `start` functions under the run's
            // fuel and time limit, and a store that fails there is dropped
            // with its fuel: whatever ran before the failure, a trap, an exit
            // or a limit the store refused, has no count. Stopped there: a
            // penalty, as anywhere else. Otherwise the run is charged its
            // whole limit: the component linked, so only its own instances
            // could fail here, and no honest component fails here.
            if let Some(reason) = stop.reason() {
                return Err(penalty(reason, timeout_secs, &http_timeouts, limits.max_instructions));
            }
            tracing::error!("Failed to instantiate component: {:#}", e);
            return Err(super::sandbox::RunFailed {
                message: format!("Failed to instantiate component: {e:#}"),
                instructions: limits.max_instructions,
                penalty: false,
            }
            .into());
        }
        Ok(Err(e)) => return Err(anyhow::Error::new(e).context("Failed to start the component")),
        Err(_) => return Err(penalty(StopReason::TimeLimit, timeout_secs, &http_timeouts, limits.max_instructions)),
    };

    // A run stopped early traps inside the runtime's epoch check, before its
    // fuel is written back, and reports less than it ran: a stopped run is a
    // penalty, charged the whole limit, and this count is not used for it.
    let fuel_consumed = outcome.details.fuel_consumed;
    debug!("Component consumed {} instructions", fuel_consumed);

    let refund_usd = refund
        .map(|state| state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).refund_usd)
        .filter(|&r| r > 0);
    if let Some(refund) = refund_usd {
        debug!("Component requested refund of {} USD", refund);
    }

    let stderr_contents = stderr.contents();
    if print_stderr && !stderr_contents.is_empty() {
        tracing::info!("📝 WASM stderr output:\n{}", String::from_utf8_lossy(&stderr_contents));
    }

    // A stopped run is a penalty whatever it returned: a guest woken from a
    // sleep by the stop may still return before wasm traps, with a sleep cut
    // short.
    if let Some(reason) = stop.reason() {
        return Err(penalty(reason, timeout_secs, &http_timeouts, limits.max_instructions));
    }

    let Some(trap) = outcome.error else {
        debug!("Component execution completed successfully");
        return Ok((stdout.contents().to_vec(), fuel_consumed, refund_usd));
    };

    // `run` returning its error is the guest's own answer, told by its stderr;
    // a trap or an exit code is named.
    let returned_error = trap == RUN_RETURNED_ERROR;
    let stderr_text = String::from_utf8_lossy(&stderr_contents);
    let message = match (stderr_contents.is_empty(), returned_error) {
        (true, true) => "Component exited with error".to_string(),
        (true, false) => format!("Component execution failed: {trap}"),
        (false, true) => stderr_text.into_owned(),
        (false, false) => format!("{stderr_text}\nTrap: {trap}"),
    };
    debug!("Component execution failed: {}", message);
    let instructions = if charged_whole_limit(&trap) { limits.max_instructions } else { fuel_consumed };
    Err(super::sandbox::RunFailed { message, instructions, penalty: false }.into())
}

/// The runtime's text for a run whose `wasi:cli/run` returned `Err`.
const RUN_RETURNED_ERROR: &str = "wasm component failed";

/// The failure of a run stopped for `reason`: the whole compute limit, no refund.
fn penalty(
    reason: StopReason,
    timeout_secs: u64,
    http_timeouts: &std::sync::atomic::AtomicU32,
    max_instructions: u64,
) -> anyhow::Error {
    let message = match reason {
        StopReason::HttpTimeouts => {
            let http_timeouts = http_timeouts.load(std::sync::atomic::Ordering::Relaxed);
            debug_assert!(http_timeouts >= HTTP_TIMEOUT_ABORT_THRESHOLD);
            format!(
                "Execution terminated: {http_timeouts} HTTP requests exceeded their timeout (penalty). \
                 Full execution cost is charged with no refund"
            )
        }
        StopReason::TimeLimit => format!(
            "WASM execution timed out after {timeout_secs} seconds (penalty). \
             Full execution cost is charged with no refund"
        ),
    };
    super::sandbox::RunFailed { message, instructions: max_instructions, penalty: true }.into()
}

#[cfg(test)]
mod link_check {
    use std::collections::BTreeMap;

    /// Every `.wasm` under `$P2_LINK_CHECK_DIR`, through the P2 path up to the
    /// run: compiled on the runtime's engine, checked for an import refused
    /// before a run (with every service present), and linked. Prints the
    /// counts and every distinct failure; fails if any P2 component does not
    /// link. Binaries that are not components are counted and skipped.
    /// With `P2_LINK_CHECK_VERBOSE` set, one line per component as well:
    /// `LINK <file> <ok | refused | the error's first line>`.
    ///
    /// ```text
    /// P2_LINK_CHECK_DIR=/path/to/wasm cargo test --lib link_check -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore]
    fn every_component_in_the_directory_links() {
        let dir = std::env::var("P2_LINK_CHECK_DIR").expect("P2_LINK_CHECK_DIR: a directory of .wasm files");
        let mut files = Vec::new();
        let mut stack = vec![std::path::PathBuf::from(dir)];
        while let Some(path) = stack.pop() {
            for entry in std::fs::read_dir(&path).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "wasm") {
                    files.push(p);
                }
            }
        }
        let verbose = std::env::var_os("P2_LINK_CHECK_VERBOSE").is_some();
        let say = |file: &std::path::Path, verdict: &str| {
            if verbose {
                let name = file.file_name().unwrap_or_default().to_string_lossy();
                println!("LINK {name} {}", verdict.lines().next().unwrap_or(""));
            }
        };
        let runtime = super::runtime();
        let (mut linked, mut not_components) = (0usize, 0usize);
        let mut refused: BTreeMap<String, usize> = BTreeMap::new();
        let mut failed: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for file in &files {
            let bytes = std::fs::read(file).unwrap();
            if !wasmparser::Parser::is_component(&bytes) {
                not_components += 1;
                continue;
            }
            let compiled = match wasmtime::component::Component::from_binary(runtime.engine(), &bytes) {
                Ok(c) => c,
                Err(e) => {
                    say(file, &format!("compile: {e}"));
                    failed.entry(format!("compile: {e}")).or_default().push(file.display().to_string());
                    continue;
                }
            };
            let refusal = compiled
                .component_type()
                .imports(runtime.engine())
                .find(|(name, _)| name.starts_with("outlayer:crypto/"))
                .map(|(name, _)| name.to_string());
            if let Some(name) = refusal {
                say(file, "refused");
                *refused.entry(name).or_default() += 1;
                continue;
            }
            match runtime.link(&compiled) {
                Ok(_) => {
                    say(file, "ok");
                    linked += 1;
                }
                Err(e) => {
                    say(file, &format!("{e:#}"));
                    failed.entry(format!("{e:#}")).or_default().push(file.display().to_string());
                }
            }
        }
        println!("files: {}, not components: {not_components}, P2 linked: {linked}", files.len());
        for (name, n) in &refused {
            println!("refused before a run ({name}): {n}");
        }
        for (error, files) in &failed {
            println!("FAILED ({}): {error}", files.len());
            for f in files.iter().take(5) {
                println!("    {f}");
            }
        }
        assert!(failed.is_empty(), "{} distinct failures", failed.len());
    }
}

#[cfg(test)]
mod run_tests {
    use crate::api_client::ResourceLimits;
    use crate::executor::RunKeys;
    use crate::executor::sandbox::RunFailed;

    fn component(core_module: &str) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(component
                (core module $m {core_module})
                (core instance $i (instantiate $m))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $iface (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $iface)))"#
        ))
        .expect("the test component assembles")
    }

    async fn run(wasm: &[u8], limits: &ResourceLimits) -> anyhow::Result<(Vec<u8>, u64, Option<u64>)> {
        super::execute(wasm, None, None, b"", limits, None, false, None, RunKeys::default(), 1024).await
    }

    fn limits(seconds: u64) -> ResourceLimits {
        ResourceLimits { max_instructions: u64::MAX / 2, max_memory_mb: 16, max_execution_seconds: seconds }
    }

    /// Succeeds only if the guest sees exactly one environment variable.
    const COUNTS_THE_ENVIRONMENT: &str = r#"
(component
  (import "wasi:cli/environment@0.2.0" (instance $env
    (export "get-environment" (func (result (list (tuple string string)))))))
  (core module $libc
    (memory (export "memory") 1)
    (global $next (mut i32) (i32.const 1024))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $ptr i32)
      global.get $next
      local.get 2
      i32.add
      i32.const 1
      i32.sub
      i32.const 0
      local.get 2
      i32.sub
      i32.and
      local.tee $ptr
      local.get 3
      i32.add
      global.set $next
      local.get $ptr))
  (core instance $libc (instantiate $libc))
  (core func $get (canon lower (func $env "get-environment")
    (memory (core memory $libc "memory")) (realloc (core func $libc "realloc"))))
  (core instance $host (export "get" (func $get)))
  (core module $m
    (import "libc" "memory" (memory 1))
    (import "env" "get" (func $get (param i32)))
    (func (export "run") (result i32)
      i32.const 0
      call $get
      i32.const 4
      i32.load
      i32.const 1
      i32.ne))
  (core instance $i (instantiate $m (with "libc" (instance $libc)) (with "env" (instance $host))))
  (func $run (result (result)) (canon lift (core func $i "run")))
  (instance $iface (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $iface))
)
"#;

    /// The run's variables reach the guest through `wasi:cli/environment`,
    /// which the worker links over the runtime's own empty one.
    #[tokio::test]
    async fn the_runs_environment_reaches_the_guest() {
        let wasm = wat::parse_str(COUNTS_THE_ENVIRONMENT).expect("the test component assembles");
        assert!(run(&wasm, &limits(5)).await.is_err(), "no variables without any given");

        let env = std::collections::HashMap::from([("NAME".to_string(), "value".to_string())]);
        super::execute(&wasm, None, None, b"", &limits(5), Some(env), false, None, RunKeys::default(), 1024)
            .await
            .expect("the guest sees its one variable");
    }

    /// A growth past the run's memory is refused, not trapped: the guest sees
    /// -1 and goes on, and every instruction it burned is counted.
    #[tokio::test]
    async fn a_refused_growth_answers_minus_one_and_the_work_is_counted() {
        let wasm = component(
            r#"(memory 1)
               (func (export "run") (result i32)
                 (local $i i32)
                 (loop $burn
                   (local.set $i (i32.add (local.get $i) (i32.const 1)))
                   (br_if $burn (i32.lt_u (local.get $i) (i32.const 2000000))))
                 (i32.ne (memory.grow (i32.const 1024)) (i32.const -1)))"#,
        );
        let (_, instructions, _) = run(&wasm, &limits(10)).await.expect("the guest handles the refusal");
        assert!(instructions > 8_000_000, "the burn is counted: {instructions}");
    }

    /// A component past its time limit is stopped with a penalty, and soon.
    #[tokio::test]
    async fn a_busy_component_is_stopped_at_its_time_limit() {
        let wasm = component(r#"(func (export "run") (result i32) (loop $l (br $l)) (i32.const 0))"#);
        let started = std::time::Instant::now();
        let error = run(&wasm, &limits(5)).await.expect_err("the run is stopped");
        let failed = error.downcast_ref::<RunFailed>().expect("a run failure");
        assert!(failed.penalty, "{}", failed.message);
        assert!(failed.message.contains("timed out after 5 seconds"), "{}", failed.message);
        assert_eq!(failed.instructions, limits(5).max_instructions, "a penalty is the whole limit");
        assert!(started.elapsed() < std::time::Duration::from_secs(7), "{:?}", started.elapsed());
    }

    /// A component asleep in the monotonic clock is woken and stopped at its
    /// time limit, not at the end of its sleep.
    #[tokio::test]
    async fn a_sleeping_component_is_stopped_at_its_time_limit() {
        let wasm = wat::parse_str(
            r#"(component
                (import "wasi:io/poll@0.2.0" (instance $poll
                  (export "pollable" (type (sub resource)))
                  (export "[method]pollable.block" (func (param "self" (borrow 0))))))
                (alias export $poll "pollable" (type $pollable))
                (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clock
                  (alias outer 1 $pollable (type))
                  (export "subscribe-duration" (func (param "when" u64) (result (own 0))))))
                (core func $subscribe (canon lower (func $clock "subscribe-duration")))
                (core func $block (canon lower (func $poll "[method]pollable.block")))
                (core instance $host (export "subscribe" (func $subscribe)) (export "block" (func $block)))
                (core module $m
                  (import "host" "subscribe" (func $subscribe (param i64) (result i32)))
                  (import "host" "block" (func $block (param i32)))
                  (func (export "run") (result i32)
                    (call $block (call $subscribe (i64.const 3600000000000)))
                    (i32.const 0)))
                (core instance $i (instantiate $m (with "host" (instance $host))))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $iface (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $iface)))"#,
        )
        .expect("the test component assembles");
        let started = std::time::Instant::now();
        let error = run(&wasm, &limits(5)).await.expect_err("the run is stopped");
        let failed = error.downcast_ref::<RunFailed>().expect("a run failure");
        assert!(failed.penalty && failed.message.contains("timed out after 5 seconds"), "{}", failed.message);
        assert!(started.elapsed() < std::time::Duration::from_secs(7), "{:?}", started.elapsed());
    }

    /// The runtime's own signing interface is not served: a component that
    /// imports it is refused before it runs.
    #[tokio::test]
    async fn a_component_importing_the_runtimes_signing_interface_is_refused() {
        let wasm = wat::parse_str(
            r#"(component
                (import "outlayer:crypto/ed25519@0.1.0" (instance))
                (core module $m (func (export "run") (result i32) (i32.const 0)))
                (core instance $i (instantiate $m))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $iface (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $iface)))"#,
        )
        .unwrap();
        let error = run(&wasm, &limits(5)).await.expect_err("refused");
        assert!(format!("{error:#}").contains("which this worker does not serve"), "{error:#}");
        assert!(error.downcast_ref::<RunFailed>().is_none(), "refused before it ran: nothing to charge");
    }

    /// A component of `extra + 1` core instances, each with one memory.
    fn memories(extra: usize) -> Vec<u8> {
        let data: String = (0..extra)
            .map(|i| format!(r#"(core module $d{i} (memory (export "m") 1)) (core instance $i{i} (instantiate $d{i}))"#))
            .collect();
        wat::parse_str(format!(
            r#"(component
                {data}
                (core module $m (memory 1) (func (export "run") (result i32) (i32.const 0)))
                (core instance $i (instantiate $m))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $iface (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $iface)))"#
        ))
        .expect("the test component assembles")
    }

    /// Two components, each with its own memory: the outer one passes a string
    /// to the inner one (through wasmtime's fused adapter, which reaches both
    /// memories) and succeeds if the inner one counts its five bytes.
    const COMPOSED: &str = r#"
(component
  (component $inner
    (core module $m
      (memory (export "memory") 1)
      (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 64)
      (func (export "len") (param i32 i32) (result i32) local.get 1))
    (core instance $i (instantiate $m))
    (func (export "len") (param "s" string) (result u32)
      (canon lift (core func $i "len")
        (memory (core memory $i "memory")) (realloc (core func $i "realloc")))))
  (instance $inner (instantiate $inner))
  (core module $libc (memory (export "memory") 1))
  (core instance $libc (instantiate $libc))
  (core func $len (canon lower (func $inner "len") (memory (core memory $libc "memory"))))
  (core instance $host (export "len" (func $len)))
  (core module $m
    (import "libc" "memory" (memory 1))
    (import "inner" "len" (func $len (param i32 i32) (result i32)))
    (data (i32.const 0) "hello")
    (func (export "run") (result i32)
      i32.const 0
      i32.const 5
      call $len
      i32.const 5
      i32.ne))
  (core instance $i (instantiate $m (with "libc" (instance $libc)) (with "inner" (instance $host))))
  (func $run (result (result)) (canon lift (core func $i "run")))
  (instance $iface (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $iface))
)
"#;

    /// A run has one memory, so all its memory together is held to its limit:
    /// a component with one runs; one composed of two components, each with
    /// its own memory, does not.
    #[tokio::test]
    async fn a_run_has_one_memory() {
        run(&memories(0), &limits(5)).await.expect("one memory runs");
        assert!(run(&memories(1), &limits(5)).await.is_err(), "a second memory is refused");
        let composed = wat::parse_str(COMPOSED).expect("the test component assembles");
        assert!(run(&composed, &limits(5)).await.is_err(), "a composed component with two memories is refused");
    }

    /// Two million loop iterations, about 16 million instructions.
    const BURN: &str = r#"(local $i i32)
        (loop $burn
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $burn (i32.lt_u (local.get $i) (i32.const 2000000))))"#;

    fn failure(result: anyhow::Result<(Vec<u8>, u64, Option<u64>)>) -> RunFailed {
        let error = result.expect_err("the run fails");
        let failed = error.downcast_ref::<RunFailed>().unwrap_or_else(|| panic!("a run failure, not {error:#}"));
        RunFailed { message: failed.message.clone(), instructions: failed.instructions, penalty: failed.penalty }
    }

    /// A component that hands `fields.from-list` 32,768 distinct names: past
    /// the crate's 4,096 names a map and past the run's field limit.
    const P2_FIELDS_PAST_HEADER_MAP: &str = r#"(component
        (import "wasi:http/types@0.2.0" (instance $http
            (export "fields" (type (sub resource)))
            (type $header-error (variant (case "invalid-syntax") (case "forbidden") (case "immutable")))
            (export "header-error" (type (eq $header-error)))
            (export "[static]fields.from-list"
                (func (param "entries" (list (tuple string (list u8)))) (result (result (own 0) (error 2)))))))
        (core module $memory (memory (export "memory") 16))
        (core instance $memory (instantiate $memory))
        (alias core export $memory "memory" (core memory $mem))
        (core func $from_list (canon lower (func $http "[static]fields.from-list") (memory $mem)))
        (core instance $host
            (export "memory" (memory $mem))
            (export "from-list" (func $from_list)))
        (core module $m
            (import "host" "memory" (memory 16))
            (import "host" "from-list" (func $from_list (param i32 i32 i32)))
            (func (export "run") (result i32)
                (local $i i32) (local $name i32) (local $entry i32)
                (loop $fill
                    ;; the name at 64 KiB + 4i: one letter a-p for each nibble of i
                    (local.set $name (i32.add (i32.const 65536) (i32.shl (local.get $i) (i32.const 2))))
                    (i32.store8 (local.get $name) (i32.add (i32.const 97) (i32.and (local.get $i) (i32.const 15))))
                    (i32.store8 offset=1 (local.get $name)
                        (i32.add (i32.const 97) (i32.and (i32.shr_u (local.get $i) (i32.const 4)) (i32.const 15))))
                    (i32.store8 offset=2 (local.get $name)
                        (i32.add (i32.const 97) (i32.and (i32.shr_u (local.get $i) (i32.const 8)) (i32.const 15))))
                    (i32.store8 offset=3 (local.get $name)
                        (i32.add (i32.const 97) (i32.and (i32.shr_u (local.get $i) (i32.const 12)) (i32.const 15))))
                    ;; the entry at 192 KiB + 16i: name (ptr, len), value (ptr, 0)
                    (local.set $entry (i32.add (i32.const 196608) (i32.shl (local.get $i) (i32.const 4))))
                    (i32.store (local.get $entry) (local.get $name))
                    (i32.store offset=4 (local.get $entry) (i32.const 4))
                    (i32.store offset=8 (local.get $entry) (i32.const 0))
                    (i32.store offset=12 (local.get $entry) (i32.const 0))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $fill (i32.lt_u (local.get $i) (i32.const 32768))))
                (call $from_list (i32.const 196608) (i32.const 32768) (i32.const 16))
                (i32.const 0)))
        (core instance $i (instantiate $m (with "host" (instance $host))))
        (func $run (result (result)) (canon lift (core func $i "run")))
        (instance $cli (export "run" (func $run)))
        (export "wasi:cli/run@0.2.0" (instance $cli)))"#;

    /// A host call the guest's arguments push past its bounds — here a header
    /// list past the map's and the run's limits — traps the run, a failure and
    /// not a penalty, and not the worker: the next run in the same process
    /// runs. (A panic in a host call takes `sandbox::await_run`, tested there.)
    #[tokio::test]
    async fn a_host_call_past_its_bounds_fails_the_run_and_not_the_worker() {
        let wasm = wat::parse_str(P2_FIELDS_PAST_HEADER_MAP).expect("the test component assembles");
        let failed = failure(run(&wasm, &limits(10)).await);
        assert!(!failed.penalty, "{}", failed.message);
        assert!(!failed.message.contains("panicked"), "the panic's own text stays in the log: {}", failed.message);

        let next = component(r#"(func (export "run") (result i32) (i32.const 0))"#);
        run(&next, &limits(5)).await.expect("the next run runs");
    }

    /// A shared memory is outside every store limit, so a component that
    /// declares one is not run: the engine is built without the threads
    /// proposal. Its twin with the same memory unshared runs.
    #[tokio::test]
    async fn a_component_with_a_shared_memory_is_not_run() {
        let unshared = component(r#"(memory 1 1) (func (export "run") (result i32) (i32.const 0))"#);
        run(&unshared, &limits(5)).await.expect("the unshared twin runs");
        let shared = wat::parse_str(
            r#"(component
                (core module $m (memory 1 1 shared) (func (export "run") (result i32) (i32.const 0)))
                (core instance $i (instantiate $m))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $iface (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $iface)))"#,
        )
        .expect("the shared twin assembles");
        let error = run(&shared, &limits(5)).await.expect_err("a shared memory is refused");
        assert!(format!("{error:#}").contains("thread"), "refused for the threads proposal: {error:#}");
    }

    /// A component that makes `count` `fields` resources and keeps them all.
    fn keeps_fields(count: u32) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(component
                (import "wasi:http/types@0.2.0" (instance $http
                    (export "fields" (type (sub resource)))
                    (export "[constructor]fields" (func (result (own 0))))))
                (core func $new (canon lower (func $http "[constructor]fields")))
                (core instance $host (export "new" (func $new)))
                (core module $m
                    (import "host" "new" (func $new (result i32)))
                    (func (export "run") (result i32)
                        (local $i i32)
                        (loop $l
                            (drop (call $new))
                            (local.set $i (i32.add (local.get $i) (i32.const 1)))
                            (br_if $l (i32.lt_u (local.get $i) (i32.const {count}))))
                        (i32.const 0)))
                (core instance $i (instantiate $m (with "host" (instance $host))))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $cli (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $cli)))"#
        ))
        .expect("the test component assembles")
    }

    /// A run keeps at most `STORE_LIMITS.resources` host objects alive: 900
    /// kept fields run, and making the 1,001st fails the run.
    #[tokio::test]
    async fn host_objects_past_the_store_limit_fail_the_run() {
        run(&keeps_fields(900), &limits(5)).await.expect("900 kept resources run");
        let failed = failure(run(&keeps_fields(super::STORE_LIMITS.resources as u32 + 1), &limits(5)).await);
        assert!(!failed.penalty, "{}", failed.message);
    }

    /// A panic (`unreachable`) writes the fuel back: the burn before it is
    /// counted as it ran.
    #[tokio::test]
    async fn a_panic_is_charged_what_it_ran() {
        let wasm = component(&format!(r#"(func (export "run") (result i32) {BURN} unreachable)"#));
        let failed = failure(run(&wasm, &limits(10)).await);
        assert!(!failed.penalty);
        assert!(failed.instructions > 8_000_000 && failed.instructions < limits(10).max_instructions, "{}", failed.instructions);
    }

    /// A trap at a faulting instruction comes before the fuel is written back:
    /// the run is charged its whole limit, not the stale count.
    #[tokio::test]
    async fn a_trap_by_signal_is_charged_the_whole_limit() {
        let divide = component(&format!(
            r#"(func (export "run") (result i32) (local $z i32) {BURN} (i32.div_u (i32.const 1) (local.get $z)))"#
        ));
        let out_of_bounds = component(&format!(r#"(memory 1) (func (export "run") (result i32) {BURN} (i32.load (i32.const -4)))"#));
        let recursion = component(r#"(func $r (result i32) (call $r)) (func (export "run") (result i32) (call $r))"#);
        for wasm in [divide, out_of_bounds, recursion] {
            let failed = failure(run(&wasm, &limits(10)).await);
            assert!(!failed.penalty, "{}", failed.message);
            assert_eq!(failed.instructions, limits(10).max_instructions, "{}", failed.message);
        }
    }

    /// The runtime's text for each trap is what the charge is decided on.
    #[test]
    fn the_charge_follows_the_trap() {
        assert!(!super::charged_whole_limit(&wasmtime::Trap::UnreachableCodeReached.to_string()));
        assert!(!super::charged_whole_limit(&wasmtime::Trap::OutOfFuel.to_string()));
        assert!(!super::charged_whole_limit(super::RUN_RETURNED_ERROR));
        assert!(!super::charged_whole_limit("component exited with code: 1"));
        assert!(super::charged_whole_limit(&wasmtime::Trap::IntegerDivisionByZero.to_string()));
        assert!(super::charged_whole_limit(&wasmtime::Trap::StackOverflow.to_string()));
    }

    /// A `start` function runs under the run's limits: a trap there is charged
    /// the whole limit, a busy loop there is stopped at the time limit with a
    /// penalty.
    #[tokio::test]
    async fn a_start_function_is_charged_and_stopped_like_the_run() {
        let traps = component(&format!(
            r#"(func $s {BURN} unreachable) (start $s) (func (export "run") (result i32) (i32.const 0))"#
        ));
        let failed = failure(run(&traps, &limits(10)).await);
        assert!(!failed.penalty, "{}", failed.message);
        assert_eq!(failed.instructions, limits(10).max_instructions, "{}", failed.message);
        assert!(failed.message.starts_with("Failed to instantiate component"), "{}", failed.message);

        // A start function that runs, then a module the store refuses without a
        // trap: the work before the refusal has no count, so the whole limit.
        let tables: String = (0..17).map(|_| "(table 1 funcref)").collect();
        let refused_after = wat::parse_str(format!(
            r#"(component
                (core module $worker (func $s {BURN}) (start $s))
                (core instance (instantiate $worker))
                (core module $m {tables} (func (export "run") (result i32) (i32.const 0)))
                (core instance $i (instantiate $m))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $iface (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $iface)))"#
        ))
        .expect("the test component assembles");
        let failed = failure(run(&refused_after, &limits(10)).await);
        assert_eq!(failed.instructions, limits(10).max_instructions, "{}", failed.message);

        let busy = component(r#"(func $s (loop $l (br $l))) (start $s) (func (export "run") (result i32) (i32.const 0))"#);
        let failed = failure(run(&busy, &limits(5)).await);
        assert!(failed.penalty, "{}", failed.message);
        assert!(failed.message.contains("timed out after 5 seconds"), "{}", failed.message);
        // A start function waiting in a host call, where no epoch check is
        // reached: the run's time limit ends it, with the penalty.
        let waits = wat::parse_str(P2_START_WAITS).expect("the test component assembles");
        let started = std::time::Instant::now();
        let failed = failure(run(&waits, &limits(5)).await);
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "ended at the run's time limit");
        assert!(failed.penalty, "{}", failed.message);
    }

    /// A component whose core module's start function blocks an hour on a
    /// `subscribe-duration` pollable.
    const P2_START_WAITS: &str = r#"(component
        (import "wasi:io/poll@0.2.0" (instance $poll
            (export "pollable" (type (sub resource)))
            (export "[method]pollable.block" (func (param "self" (borrow 0))))))
        (alias export $poll "pollable" (type $pollable))
        (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clock
            (alias outer 1 $pollable (type))
            (export "pollable" (type (eq 0)))
            (export "subscribe-duration" (func (param "when" u64) (result (own 1))))))
        (core func $subscribe (canon lower (func $clock "subscribe-duration")))
        (core func $block (canon lower (func $poll "[method]pollable.block")))
        (core instance $host
            (export "subscribe" (func $subscribe))
            (export "block" (func $block)))
        (core module $m
            (import "host" "subscribe" (func $subscribe (param i64) (result i32)))
            (import "host" "block" (func $block (param i32)))
            (func $start (call $block (call $subscribe (i64.const 3600000000000))))
            (start $start)
            (func (export "run") (result i32) (i32.const 0)))
        (core instance $i (instantiate $m (with "host" (instance $host))))
        (func $run (result (result)) (canon lift (core func $i "run")))
        (instance $cli (export "run" (func $run)))
        (export "wasi:cli/run@0.2.0" (instance $cli)))"#;

    /// A component that instantiates `extra` empty core modules besides the
    /// one that exports `run`.
    fn instances(extra: usize) -> Vec<u8> {
        let empties: String = (0..extra).map(|_| "(core instance (instantiate $empty))").collect();
        wat::parse_str(format!(
            r#"(component
                (core module $empty)
                {empties}
                (core module $m (func (export "run") (result i32) (i32.const 0)))
                (core instance $i (instantiate $m))
                (func $run (result (result)) (canon lift (core func $i "run")))
                (instance $iface (export "run" (func $run)))
                (export "wasi:cli/run@0.2.0" (instance $iface)))"#
        ))
        .expect("the test component assembles")
    }

    /// Core instances live in host memory: no more than the store limits allow.
    #[tokio::test]
    async fn core_instances_past_the_store_limit_are_refused() {
        let allowed = super::STORE_LIMITS.instances;
        run(&instances(allowed - 1), &limits(5)).await.expect("as many instances as allowed run");
        assert!(run(&instances(allowed), &limits(5)).await.is_err());
    }

    /// Sets one outgoing request's method to `len` bytes of 'A' (an `other`
    /// method) and succeeds only if the host accepted it.
    fn sets_a_method_of(len: u32) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(component
              (import "wasi:http/types@0.2.0" (instance $t
                (export "fields" (type $fields (sub resource)))
                (export "outgoing-request" (type $req (sub resource)))
                (type $m (variant (case "get") (case "head") (case "post") (case "put") (case "delete")
                  (case "connect") (case "options") (case "trace") (case "patch") (case "other" string)))
                (export "method" (type $method (eq $m)))
                (export "[constructor]fields" (func (result (own $fields))))
                (export "[constructor]outgoing-request" (func (param "headers" (own $fields)) (result (own $req))))
                (export "[method]outgoing-request.set-method"
                  (func (param "self" (borrow $req)) (param "method" $method) (result (result))))))
              (core module $libc (memory (export "memory") 192))
              (core instance $libc (instantiate $libc))
              (core func $fields (canon lower (func $t "[constructor]fields")))
              (core func $request (canon lower (func $t "[constructor]outgoing-request")))
              (core func $set (canon lower (func $t "[method]outgoing-request.set-method")
                (memory (core memory $libc "memory"))))
              (core instance $host
                (export "fields" (func $fields)) (export "request" (func $request)) (export "set" (func $set)))
              (core module $m
                (import "libc" "memory" (memory 192))
                (import "host" "fields" (func $fields (result i32)))
                (import "host" "request" (func $request (param i32) (result i32)))
                (import "host" "set" (func $set (param i32 i32 i32 i32) (result i32)))
                (func (export "run") (result i32)
                  (memory.fill (i32.const 1048576) (i32.const 65) (i32.const {len}))
                  (call $set (call $request (call $fields)) (i32.const 9) (i32.const 1048576) (i32.const {len}))))
              (core instance $i (instantiate $m (with "libc" (instance $libc)) (with "host" (instance $host))))
              (func $run (result (result)) (canon lift (core func $i "run")))
              (instance $iface (export "run" (func $run)))
              (export "wasi:cli/run@0.2.0" (instance $iface)))"#
        ))
        .expect("the test component assembles")
    }

    /// A method is a guest string held in the worker until the request is
    /// sent: a short custom one is taken, one of megabytes is refused.
    #[tokio::test]
    async fn a_method_longer_than_a_method_is_refused() {
        run(&sets_a_method_of(6), &limits(5)).await.expect("a short custom method is taken");
        assert!(run(&sets_a_method_of(8 << 20), &limits(5)).await.is_err());
    }

    /// A core module past the globals bound is refused before it is compiled,
    /// and one within it runs.
    #[tokio::test]
    async fn a_module_with_too_many_globals_is_refused() {
        let globals = |n: u32| -> String { (0..n).map(|_| "(global i32 (i32.const 0))").collect() };
        let run_ok = r#"(func (export "run") (result i32) (i32.const 0))"#;
        run(&component(&format!("{} {run_ok}", globals(super::MAX_MODULE_GLOBALS))), &limits(5))
            .await
            .expect("as many globals as allowed run");
        let error = run(&component(&format!("{} {run_ok}", globals(super::MAX_MODULE_GLOBALS + 1))), &limits(5))
            .await
            .expect_err("one more is refused");
        assert!(format!("{error:#}").contains("globals"), "{error:#}");
    }

    /// Imported globals count against the same bound, before anything is compiled.
    #[tokio::test]
    async fn a_module_importing_too_many_globals_is_refused() {
        let imports: String = (0..=super::MAX_MODULE_GLOBALS).map(|i| format!("(import \"x\" \"g{i}\" (global i32))")).collect();
        let run_ok = r#"(func (export "run") (result i32) (i32.const 0))"#;
        let error = run(&component(&format!("{imports} {run_ok}")), &limits(5))
            .await
            .expect_err("refused");
        assert!(format!("{error:#}").contains("imports"), "{error:#}");
    }

    /// Tables live outside the run's memory limit: more of them, or larger,
    /// than the store allows do not instantiate.
    #[tokio::test]
    async fn tables_past_the_store_limits_are_refused() {
        let run_ok = r#"(func (export "run") (result i32) (i32.const 0))"#;
        let fits = component(&format!("(table 20000 funcref) {run_ok}"));
        run(&fits, &limits(5)).await.expect("a table within the limit runs");
        let large = component(&format!("(table 20001 funcref) {run_ok}"));
        assert!(run(&large, &limits(5)).await.is_err());
        let many: String = (0..17).map(|_| "(table 1 funcref)").collect();
        assert!(run(&component(&format!("{many} {run_ok}")), &limits(5)).await.is_err());
    }
}
