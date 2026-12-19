# Executor Module

Runs a guest with resource limits: a WASI Preview 2 component on Defuse's
Outlayer runtime (`defuse-outlayer-vm-runner`, wasmtime 51) with our host
interfaces linked into it. Nothing else runs: a WASI Preview 1 module
(`wasm32-wasip1`, `wasm32-wasi`), a core module or bytes that are not wasm are
refused before anything is instantiated (`NOT_A_P2_COMPONENT`).

## Files

```
executor/
├── mod.rs           - Executor, the build target and component check, run limits
├── wasi_p2.rs       - WASI P2 executor: the runtime, the compiled cache, what a run may import, the run and its outcome
├── p2_host.rs       - what the worker links into the runtime, and one run's data (`RunState`)
├── guest_http.rs    - a P2 guest's outbound HTTP: allowlist, SSRF filter, timeouts, penalty, egress audit
├── pinned_http.rs   - guest HTTP connected to the address the SSRF filter checked
├── guest_clock.rs   - the monotonic clock: real time, sleeps that end with the run
├── run_stop.rs      - how a P2 run is stopped early (time limit, HTTP timeouts), and why
└── sandbox.rs       - preopens and scratch directories, `RunFailed`, `await_run`
```

## The run

- **Target**: `wasm32-wasip2`, component model, entry `wasi:cli/run`
- **Runtime**: Defuse's `VmRuntime`, built once per process
  (`wasi_p2::runtime`). It links WASI I/O, `wasi:cli`, the wall clock,
  `wasi:random`, and its own `wasi:http` and monotonic clock.
  `p2_host::link_imports` runs after it (`VmRuntime::with_imports`) and links:
  - over the runtime's own: `wasi:cli/environment` (the run's variables),
    `wasi:clocks/monotonic-clock` (`guest_clock`) and `wasi:http` (`guest_http`);
  - beside them: `wasi:filesystem` and `wasi:sockets`;
  - the OutLayer host interfaces in `worker/wit/` (RPC, storage, payment, VRF,
    wallet, signing keys, encryption keys, tasks), every published version.
- **Per run** (`ExecuteOptions`): the memory limit (`max_memory_mb`) and a
  `RunState` with the environment and the state of every interface the
  component imports.
- **Refused before it runs** (`wasi_p2::refused_import`): a component that
  imports `outlayer:crypto/*` (the runtime's own signing interface, not served
  here), `near:storage/api` without storage, `near:rpc/api` without the RPC
  proxy, `near:vrf/api` without VRF. A component that imports anything else
  no one serves fails at linking: `Failed to instantiate component`.
- **Files**: no directory is preopened while `sandbox::GUEST_FILES_ALLOWED` is
  false; every file call answers an error
- **Network**: no raw sockets (TCP, UDP and name lookup denied); outbound HTTP
  only through `wasi:http`, the outbound allowlist and the egress audit; a
  host whose addresses include one `net_guard::is_blocked_ip` blocks is
  refused (internal IPv4 ranges, and in IPv6 loopback, ULA, link-local,
  site-local, multicast, Teredo, NAT64 `64:ff9b::/32`, discard-only
  `100::/64`, documentation `2001:db8::/32` and `3fff::/20`, and a 6to4,
  IPv4-mapped, IPv4-compatible or IPv4-translated `::ffff:0:a.b.c.d` form of
  a blocked IPv4 address)
- **Connections**: at most 16 a run, its names' lookups among them: a
  request takes its slot before its host is looked up, the lookup runs inside
  the request's timeout and keeps the slot until the resolver answers, even
  when the request is dropped, and the connection keeps it until it ends
  (`guest_http::resolve_in_slot`)
- **Response heads**: at most 64 KiB each (`pinned_http`: hyper's read buffer
  is exactly that size, so a larger head is refused while it is parsed), and
  the run's heads together held to its memory limit
- **Fields** (a guest's own headers and trailers): at most 64 KiB each as the
  crate counts them; a `from-list`, `set` or `append` past it traps the run.
  A panic in a host call ends the run as a failure, not the worker
  (`sandbox::await_run`)
- **Request bodies**: each body takes a share of about 19.4 MiB of the run's
  64 MiB budget for bodies and is granted 1 MiB a write while the shares of
  the bodies alive fit it — three at once — and 4 KiB a write past it; a
  share is held until the connection that sends the body ends (its response
  read to the end or dropped). A body holds 17 writes before `handle`: 16
  flushed writes go in without waiting. Past the budget, unsent bodies hold
  at most 1,000 × 17 × 4 KiB (66.4 MiB) and connected ones 16 × 484 KiB
  (7.6 MiB): the budget and under 75 MiB more, under 139 MiB whatever the
  run's memory limit (`guest_http::OutgoingBodies`)
- **Requests and hosts**: a method of at most 32 bytes, an authority of at
  most 259; a host over 253 bytes is refused; the egress audit sends one
  record per host and decision, up to 1,000, each with the number of
  requests it stands for, and the count of requests past them. Every host
  call (RPC, storage, wallet, VRF, tasks) waits no longer than the run has
  left; an RPC answer is read up to 64 MiB
- **Store** (`wasi_p2::STORE_LIMITS`): one linear memory, held to the run's
  memory limit (a component composed of two with their own memories does not
  instantiate; no shared memory compiles); 16 tables of 20,000 elements;
  1,000 host objects alive at once; 128 core instances, and no core module
  with more than 10,000 globals or 200,000 functions (`check_core_modules`,
  before compiling); a growth past a limit is refused (`memory.grow` returns
  -1), never trapped
- **Instructions charged**: the count the run reports when it returns, panics
  (`unreachable`), exits or runs out of fuel. A run ended by any other wasm
  trap (division by zero, out-of-bounds access, stack overflow), by a panic
  in a host call, or that fails during instantiation (after its `start`
  functions may have run), is charged its whole instruction limit: compiled
  code writes its fuel back only at calls, returns, `unreachable` and the
  out-of-fuel check, and the runtime drops a failed run's store with its
  fuel, so the count it would report is that of an earlier point or none
- **Time limit**: at `max_execution_seconds` the run is cancelled
  (`run_stop`, a timer on its own OS thread): wasm traps at its next epoch
  check, a sleep or an HTTP wait ends. Two timed-out HTTP requests stop the
  run the same way. A stopped run is a penalty whatever it returned: the whole
  compute limit is charged.

JSON input on stdin, output from stdout (capacity `MAX_OUTPUT_BYTES`;
a write past it fails), secrets as environment variables, fuel metering for
instructions, and linear memory between `WASM_MEMORY_FLOOR_MB` and
`WASM_MEMORY_CEILING_MB` (1024 MB both by default: every run is given 1024 MB,
whatever it asked, so that the guest and what its HTTP holds beside it fit a
2 GiB worker CVM).

## Dispatch

`Executor::execute` → `execute_async`:

1. A module that declares signing or encryption keys runs only with exactly
   those keys (`check_run_keys`); otherwise it is refused before
   instantiation.
2. A `build_target` other than `wasm32-wasip2` is refused
   (`check_build_target`), and so is a binary that is not a component.
3. `wasi_p2::execute` runs it.

## Building

The worker depends on Defuse's runtime crates (`defuse-outlayer-vm-runner`
and `defuse-outlayer-signer`), pinned in `worker/Cargo.toml`. wasmtime is
pinned to the runtime's exact version with its default features off; the
toolchain is in `worker/rust-toolchain.toml`.

## Adding a host interface

1. Its WIT under `worker/wit/` and its bindings and state in its own module,
   with an `add_<name>_to_linker(linker, getter)` like the others.
2. Its state as a field of `p2_host::RunState`, its `add_*_to_linker` call in
   `p2_host::link_imports`.
3. In `wasi_p2::execute`, the state built when the component imports the
   interface; if a run can lack what it needs, a refusal in
   `refused_import`.

## Testing

```bash
cargo test --lib executor
```

Integration tests and the fixtures they need: [worker/TESTING.md](../../TESTING.md).

## Common errors

| Error | Cause |
|---|---|
| `Not supported: the binary is not a WASI Preview 2 component` | A P1 module, a core module or not wasm: build with `wasm32-wasip2` |
| `Not a valid WASI Preview 2 component: …` | A component the runtime cannot compile |
| `Failed to instantiate component: … no exported instance named wasi:cli/run…` | A `[lib]` crate: build a binary (`fn main`) |
| `Failed to instantiate component: link imports: …` | The component imports an interface version or shape the worker does not serve ([wit/README.md](../../wit/README.md)) |
| `WASM imports \`outlayer:crypto/...\`, which this worker does not serve` | Sign with `outlayer:signing-keys/api` |
| `WASM imports \`near:rpc/api\` but the RPC proxy is not available` | The run has no RPC proxy (the worker's `NEAR_RPC_URL` setup) |

## See also

- [WASI Tutorial](../../../wasi-examples/WASI_TUTORIAL.md)
- [Worker README](../../README.md)
