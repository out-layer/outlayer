//! What the worker adds to Defuse's runtime for a WASI P2 guest.
//!
//! The runtime (`defuse-outlayer-vm-runner`) links WASI I/O, `wasi:cli`, the
//! wall clock, `wasi:random`, its own `wasi:http` and a trapping monotonic
//! clock. [`link_imports`] runs after it (`VmRuntime::with_imports`) and links:
//!
//! * **over the runtime's**: `wasi:cli/environment` (the run's variables),
//!   `wasi:clocks/monotonic-clock` (`guest_clock`: a
//!   real clock whose sleeps end with the run) and `wasi:http` (our hooks,
//!   `guest_http`: the outbound allowlist, the SSRF filter, a connection to
//!   the checked address, the timeout penalty, the egress audit);
//! * **beside them**: `wasi:filesystem` (no directory while
//!   `sandbox::GUEST_FILES_ALLOWED` is off) and `wasi:sockets` (every socket,
//!   connection and name lookup refused), so a component that merely imports
//!   them instantiates;
//! * **our host interfaces** (`worker/wit/`): RPC, storage, payment, VRF,
//!   wallet, signing keys, encryption keys, tasks — every published version.
//!
//! One run's data is a [`RunState`], handed to the runtime as the run's
//! `ExecuteOptions::ext` and reached from every function above through
//! `State::ext_mut` / `State::ext_and_table`. The linker is built once; which
//! interfaces a run may use is decided per run, before it starts
//! (`wasi_p2::execute`): a component that imports an interface the run has
//! no state for is refused there, so the getters below never find one
//! missing.

use defuse_outlayer_vm_runner::{CancelToken, State};
use wasmtime::component::{Linker, Resource, ResourceTable};
use wasmtime_wasi::cli::{WasiCli, WasiCliCtx, WasiCliCtxView};
use wasmtime_wasi::filesystem::{WasiFilesystem, WasiFilesystemCtx, WasiFilesystemCtxView};
use wasmtime_wasi::sockets::{WasiSockets, WasiSocketsCtx, WasiSocketsCtxView};
use wasmtime_wasi_http::p2::bindings::http::types::Method;
use wasmtime_wasi_http::p2::body::HostOutgoingBody;
use wasmtime_wasi_http::p2::types::HostOutgoingRequest;
use wasmtime_wasi_http::{WasiHttp, WasiHttpCtx, WasiHttpCtxView};

use super::guest_clock::{GuestClock, HasGuestClock};
use super::guest_http::GuestHttp;
use crate::encryption_keys::{EncryptionKeysHostState, add_encryption_keys_to_linker};
use crate::outlayer_payment::{PaymentHostState, add_payment_to_linker};
use crate::outlayer_rpc::RpcHostState;
use crate::outlayer_storage::{StorageHostState, add_storage_to_linker};
use crate::outlayer_vrf::{VrfHostState, add_vrf_to_linker};
use crate::outlayer_wallet::{WalletHostState, add_wallet_to_linker};
use crate::signing_keys::{SigningKeysHostState, add_signing_keys_to_linker};
use crate::tasks::{TasksHostState, add_tasks_to_linker};

/// One run's data: the WASI contexts the worker links itself, the HTTP
/// hooks, and the state of each host interface the run may use.
pub(crate) struct RunState {
    pub(crate) cancel: CancelToken,
    /// The guest's environment variables; nothing else of it is linked.
    pub(crate) cli: WasiCliCtx,
    pub(crate) filesystem: WasiFilesystemCtx,
    pub(crate) sockets: WasiSocketsCtx,
    pub(crate) http: WasiHttpCtx,
    pub(crate) hooks: GuestHttp,
    pub(crate) rpc: Option<RpcHostState>,
    pub(crate) storage: Option<StorageHostState>,
    pub(crate) payment: Option<PaymentHostState>,
    pub(crate) vrf: Option<VrfHostState>,
    pub(crate) wallet: Option<WalletHostState>,
    pub(crate) signing_keys: Option<SigningKeysHostState>,
    pub(crate) encryption_keys: Option<EncryptionKeysHostState>,
    pub(crate) tasks: Option<TasksHostState>,
}

/// The message of a getter that finds no `RunState` or no state for an
/// interface: `wasi_p2::execute` refuses such a run before it starts, so this
/// is a worker bug, never a guest's doing.
const UNREACHABLE: &str = "every P2 run carries its RunState, with a state for each interface it imports";

fn run(state: &mut State) -> &mut RunState {
    state.ext_mut::<RunState>().expect(UNREACHABLE)
}

fn run_and_table(state: &mut State) -> (&mut RunState, &mut ResourceTable) {
    state.ext_and_table::<RunState>().expect(UNREACHABLE)
}

fn clock(state: &mut State) -> GuestClock<'_> {
    let (run, table) = run_and_table(state);
    GuestClock { table, cancel: &run.cancel }
}

fn http(state: &mut State) -> WasiHttpCtxView<'_> {
    let (run, table) = run_and_table(state);
    WasiHttpCtxView { ctx: &mut run.http, table, hooks: &mut run.hooks }
}

fn cli(state: &mut State) -> WasiCliCtxView<'_> {
    let (run, table) = run_and_table(state);
    WasiCliCtxView { ctx: &mut run.cli, table }
}

fn filesystem(state: &mut State) -> WasiFilesystemCtxView<'_> {
    let (run, table) = run_and_table(state);
    WasiFilesystemCtxView { ctx: &mut run.filesystem, table }
}

fn sockets(state: &mut State) -> WasiSocketsCtxView<'_> {
    let (run, table) = run_and_table(state);
    WasiSocketsCtxView { ctx: &mut run.sockets, table }
}

/// The `wasi:http/types` instance as `wasmtime-wasi-http` links it.
const HTTP_TYPES: &str = "wasi:http/types@0.2.12";

/// The longest method a guest may set: the longest standard one is 7 bytes.
const MAX_METHOD_BYTES: usize = 32;

/// The longest authority a guest may set: a DNS name, a colon and a port.
const MAX_AUTHORITY_BYTES: usize = 253 + 6;

/// Links what the worker adds to the runtime; see the module docs.
pub(crate) fn link_imports(linker: &mut Linker<State>) -> anyhow::Result<()> {
    use wasmtime_wasi::p2::bindings::{cli::environment, clocks::monotonic_clock, filesystem as fs, sockets as net};
    use wasmtime_wasi_http::p2::bindings::{LinkOptions, http as wasi_http};

    // Over the runtime's own: the runtime defines these first, and its linker
    // refuses a second definition unless shadowing is on.
    linker.allow_shadowing(true);
    environment::add_to_linker::<State, WasiCli>(linker, cli)?;
    monotonic_clock::add_to_linker::<State, HasGuestClock>(linker, clock)?;
    wasi_http::outgoing_handler::add_to_linker::<State, WasiHttp>(linker, http)?;
    wasi_http::types::add_to_linker::<State, WasiHttp>(linker, &LinkOptions::default().into(), http)?;
    // A request body's stream, held to the run's request-body bytes
    // (`guest_http::BudgetedBody`): the one function of `wasi:http/types`
    // defined again, under the name the bindings above gave it.
    // A request's method and authority are strings the guest chooses, held
    // in the worker until the request is sent: no longer than a method or a
    // host name can be. Defined again over the bindings' own, which they then
    // call.
    linker.instance(HTTP_TYPES)?.func_wrap(
        "[method]outgoing-request.set-method",
        |mut store: wasmtime::StoreContextMut<'_, State>, (request, method): (Resource<HostOutgoingRequest>, Method)| {
            use wasi_http::types::HostOutgoingRequest as _;
            if matches!(&method, Method::Other(name) if name.len() > MAX_METHOD_BYTES) {
                return Ok((Err(()),));
            }
            Ok((http(store.data_mut()).set_method(request, method)?,))
        },
    )?;
    linker.instance(HTTP_TYPES)?.func_wrap(
        "[method]outgoing-request.set-authority",
        |mut store: wasmtime::StoreContextMut<'_, State>, (request, authority): (Resource<HostOutgoingRequest>, Option<String>)| {
            use wasi_http::types::HostOutgoingRequest as _;
            if authority.as_ref().is_some_and(|a| a.len() > MAX_AUTHORITY_BYTES) {
                return Ok((Err(()),));
            }
            Ok((http(store.data_mut()).set_authority(request, authority)?,))
        },
    )?;
    linker.instance(HTTP_TYPES)?.func_wrap(
        "[method]outgoing-body.write",
        |mut store: wasmtime::StoreContextMut<'_, State>, (body,): (Resource<HostOutgoingBody>,)| {
            use wasi_http::types::HostOutgoingBody as _;
            let (run, table) = run_and_table(store.data_mut());
            let mut view = WasiHttpCtxView { ctx: &mut run.http, table, hooks: &mut run.hooks };
            let stream = view.write(body)?;
            if let Ok(stream) = &stream {
                let slot = table.get_mut(stream)?;
                let inner = std::mem::replace(slot, Box::new(wasmtime_wasi::p2::pipe::ClosedOutputStream));
                *slot = run.hooks.budgeted(inner);
            }
            Ok((stream,))
        },
    )?;

    // Nothing below replaces anything: a second definition of a name is a
    // mistake from here on, and the linker says so.
    linker.allow_shadowing(false);

    // Beside them.
    fs::types::add_to_linker::<State, WasiFilesystem>(linker, filesystem)?;
    fs::preopens::add_to_linker::<State, WasiFilesystem>(linker, filesystem)?;
    net::tcp::add_to_linker::<State, WasiSockets>(linker, sockets)?;
    net::tcp_create_socket::add_to_linker::<State, WasiSockets>(linker, sockets)?;
    net::udp::add_to_linker::<State, WasiSockets>(linker, sockets)?;
    net::udp_create_socket::add_to_linker::<State, WasiSockets>(linker, sockets)?;
    net::ip_name_lookup::add_to_linker::<State, WasiSockets>(linker, sockets)?;
    net::instance_network::add_to_linker::<State, WasiSockets>(linker, sockets)?;
    net::network::add_to_linker::<State, WasiSockets>(linker, &Default::default(), sockets)?;

    // Our host interfaces.
    crate::outlayer_rpc::add_rpc_to_linker(linker, |s: &mut State| run(s).rpc.as_mut().expect(UNREACHABLE))?;
    add_storage_to_linker(linker, |s| run(s).storage.as_mut().expect(UNREACHABLE))?;
    add_payment_to_linker(linker, |s| run(s).payment.as_mut().expect(UNREACHABLE))?;
    add_vrf_to_linker(linker, |s| run(s).vrf.as_mut().expect(UNREACHABLE))?;
    add_wallet_to_linker(linker, |s| run(s).wallet.as_mut().expect(UNREACHABLE))?;
    add_signing_keys_to_linker(linker, |s| run(s).signing_keys.as_mut().expect(UNREACHABLE))?;
    add_encryption_keys_to_linker(linker, |s| run(s).encryption_keys.as_mut().expect(UNREACHABLE))?;
    add_tasks_to_linker(linker, |s| run(s).tasks.as_mut().expect(UNREACHABLE))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `HTTP_TYPES` is the name `wasmtime-wasi-http` links `wasi:http/types`
    /// under: with shadowing off, defining the body's `write` there a second
    /// time is refused. Under any other name it would be accepted, and the
    /// budgeted stream would never be reached.
    #[test]
    fn the_body_stream_is_defined_over_the_bindings_own() {
        use wasmtime_wasi_http::p2::bindings::{LinkOptions, http as wasi_http};
        use wasmtime_wasi_io::streams::DynOutputStream;

        let mut linker = Linker::<State>::new(super::super::wasi_p2::runtime().engine());
        wasi_http::types::add_to_linker::<State, WasiHttp>(&mut linker, &LinkOptions::default().into(), http).unwrap();
        let again = linker.instance(HTTP_TYPES).unwrap().func_wrap(
            "[method]outgoing-body.write",
            |_: wasmtime::StoreContextMut<'_, State>, _: (Resource<HostOutgoingBody>,)| -> wasmtime::Result<(Result<Resource<DynOutputStream>, ()>,)> {
                unreachable!()
            },
        );
        assert!(again.is_err());
    }
}
