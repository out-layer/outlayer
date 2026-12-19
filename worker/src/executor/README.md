# Executor Module

Runs a guest wasm with resource limits, on wasmtime, for WASI Preview 1
modules and Preview 2 components.

## Files

```
executor/
├── mod.rs           - Executor, format dispatch, run limits
├── wasi_p1.rs       - WASI P1 executor (wasm32-wasip1 / wasm32-wasi)
├── wasi_p2.rs       - WASI P2 executor (wasm32-wasip2) and host-interface linking
├── sandbox.rs       - what a run gets of the host: preopens, store limits, epoch ticker
└── pinned_http.rs   - guest HTTP connected to the address the SSRF filter checked
```

## Formats

### WASI Preview 2 (P2)
- **Target**: `wasm32-wasip2`, component model, entry `wasi:cli/run`
- **Host**: `wasi:http` and the OutLayer host interfaces in `worker/wit/`
  (RPC, storage, payment, VRF, wallet, signing keys, encryption keys, tasks)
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
- **Response heads**: at most 64 KiB each, and the run's heads together held
  to a budget of their own equal to its memory limit, apart from the request
  bodies' budget below
- **Fields** (a guest's own headers and trailers; one `fields` resource can
  hold either): at most 64 KiB each as the crate counts them — each name's
  bytes plus 32 B once per distinct name, each value's bytes plus 40 B per
  value; a `from-list`, `set` or `append` past it traps the run. A
  `from-list` of more than 24,576 distinct names, past what `http::HeaderMap`
  can build, panics in the crate before it counts; the panic ends the run as
  a failure, billed what it consumed, and not the worker
  (`sandbox::await_run`). Counted, a run's 1,000 resources hold under 70 MiB
  of fields; in memory a resource at the limit made of headers of a few
  bytes takes about 170 KiB of heap, so up to about 166 MiB a run, outside
  its memory limit. These figures are what a run keeps; while a `fields`
  call runs, the crate copies the guest's whole argument and builds the map
  before counting, a transient peak several times the guest's list
- **Request bodies**: each body takes a share of about 19.4 MiB of the run's
  64 MiB budget for bodies and is granted 1 MiB a write while the shares of
  the bodies alive fit it — three at once — and 4 KiB a write past it; a
  share is held until the connection that sends the body ends (its response
  read to the end or dropped). A body holds 17 writes before `handle`: 16
  flushed writes go in without waiting.
  Past the budget, unsent bodies hold at most 1,000 × 17 × 4 KiB (66.4 MiB)
  and connected ones 16 × 484 KiB (7.6 MiB): the budget and under 75 MiB
  more, under 139 MiB whatever the run's memory limit. The heads' budget is
  the run's memory limit (`max_memory_mb` clamped), counted apart from the
  bodies'.
- **Resources and hosts**: at most 1,000 live resources a run; a host over
  253 bytes is refused; the egress audit sends one record per host and
  decision, up to 1,000, each with the number of requests it stands for, and
  the count of requests past them

### WASI Preview 1 (P1)
- **Target**: `wasm32-wasip1`, `wasm32-wasi`, core module, entry `_start`
  (`fn main()`)
- **Host**: stdin, stdout, stderr, environment, clock, random; no host
  interfaces, no network, no declared keys

Both: JSON input on stdin, output from stdout (capacity `MAX_OUTPUT_BYTES`;
a write past it fails), secrets as environment variables, fuel metering for
instructions, the epoch ticker for the time limit, and linear memory between
`WASM_MEMORY_FLOOR_MB` and `WASM_MEMORY_CEILING_MB` (1024 MB both by default:
every run is given 1024 MB, whatever it asked, so that the guest and what its
HTTP holds beside it fit a 2 GiB worker CVM). The run is instantiation
and the entry point together: a start function is metered, timed and billed
like `_start` or `run`, and a trap or timeout in it is charged the same. A
panic in a host call is caught where the run is awaited
(`sandbox::await_run`) and ends the run as a failure: billed what it
consumed, no penalty, the caller told only that a host call could not be
completed, the panic's text in the worker's log. An allocation failure aborts
the process without unwinding; only running guests in processes of their own
would contain it.

## Dispatch

`Executor::execute` → `execute_async`:

1. A module that declares signing or encryption keys runs only with exactly
   those keys (`check_run_keys`); otherwise it is refused before
   instantiation.
2. With a known `build_target`, the matching executor runs and its error is
   returned as is: `wasm32-wasip2` → `wasi_p2::execute`,
   `wasm32-wasip1` / `wasm32-wasi` → `wasi_p1::execute`.
3. With none, P2 is tried, then P1; a binary that is neither fails.

## Adding a target

1. A module `src/executor/<name>.rs` with an `execute` that takes the bytes,
   input, `ResourceLimits`, env vars and returns output and instructions used,
   like `wasi_p1::execute`.
2. A match arm in `execute_async()` and a step in the fallback order.
3. The compiler side ([compiler README](../compiler/README.md)).
4. Tests in `worker/tests/` with a fixture in `wasi-examples/`.

## Testing

```bash
cargo test --lib executor
```

Integration tests and the fixtures they need: [worker/TESTING.md](../../TESTING.md).

## Common errors

| Error | Cause |
|---|---|
| `Not a valid WASI Preview 2 component` | Not a component: build with `wasm32-wasip2` |
| `Failed to find _start function` | A `[lib]` crate: build a binary (`fn main`) |
| `Failed to instantiate component` | The component imports an interface version or shape the worker does not serve ([wit/README.md](../../wit/README.md)) |

## See also

- [WASI Tutorial](../../../wasi-examples/WASI_TUTORIAL.md)
- [Worker README](../../README.md)
