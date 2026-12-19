# Worker Testing

Tests of the worker itself: no coordinator, keystore or chain needed unless a
test says so. Live end-to-end suites against a deployed stack are in
[`tests/`](../tests/README.md).

## Building

The worker builds against Defuse's runtime crates (`defuse-outlayer-vm-runner`
and its siblings), pinned in `Cargo.toml`; the toolchain is in
`rust-toolchain.toml`. wasmtime's own default features are off in the build,
so a test that hands wasmtime WAT text gets the `wat` feature from
`[dev-dependencies]` only.

## Unit tests

```bash
cd worker
cargo test --lib
```

The P2 executor's own tests (`executor::wasi_p2::run_tests`,
`executor::guest_http::hook_tests`, `executor::guest_clock`,
`executor::run_stop`) run guest components assembled from WAT: a refused
memory growth, a busy and a sleeping guest stopped at their time limit (5 s
each), a refused import, one memory a run, and the HTTP hooks (allowlist, private
destinations, a stopped run, the timeout threshold). They need no network.

## Every deployed component links

Before a worker release that changes the runtime, its wasmtime, or a host
interface, every P2 component that may run on it is compiled on the runtime's
engine and linked against the worker's imports, offline:

```bash
P2_LINK_CHECK_DIR=/path/to/wasm cargo test --lib link_check -- --ignored --nocapture
```

It reads every `.wasm` under the directory (recursively), counts binaries
that are not components and skips them, prints each distinct failure with up to five files, and fails
if any component does not link. A component refused before a run (it imports
`outlayer:crypto/*`) is counted apart.

## The runtime's embedder interface

The slots the worker uses in Defuse's runtime (`with_imports`, `RunOptions`,
`StoreLimitsConfig`, `engine`, `link`) are tested in the runtime's own
repository:

```bash
cargo test -p defuse-outlayer-vm-runner --test embedder
```

## Integration tests (`tests/*.rs`)

Most run a real wasm through the executor; build the fixture first. A test
whose fixture is missing either panics with the build command or says so and
checks nothing (`wallet_absent`).

| Test | Fixture to build first | Run |
|---|---|---|
| `test_wasm_execution` | `cd ../wasi-examples/random-example && cargo build --release --target wasm32-wasip2` (a submodule: `git submodule update --init wasi-examples/random-example` first in a fresh checkout) | `cargo test --test test_wasm_execution` |
| `component_tests` | none | `cargo test --test component_tests` |
| `caller_gate_probe` | `../wasi-examples/caller-gate-probe/build.sh` | `cargo test --test caller_gate_probe` |
| `signing_key_probe` | `../wasi-examples/signing-key-probe/build.sh` | `cargo test --test signing_key_probe` |
| `encryption_key_probe` | `../wasi-examples/signing-key-probe/build.sh` | `cargo test --test encryption_key_probe`; the storage cases need `--release` |
| `tasks_probe` | `../connectors/tasks-probe/build.sh` | `cargo test --release --test tasks_probe` |
| `wallet_absent` | `../wasi-examples/wallet-probe/build.sh` | `cargo test --test wallet_absent` |
| `outlayer_rpc_test` | none; reaches NEAR testnet | `TESTNET_NEAR_RPC_URL=<keyed FastNEAR URL> cargo test --test outlayer_rpc_test -- --ignored --nocapture` |

`encryption_key_probe` (storage cases) and `tasks_probe` need a release
build: their store client is reqwest's blocking one, which asserts in a debug
build that it is not inside a tokio runtime — and a wasmtime run always is.

`outlayer_rpc_test` compares the worker's RPC proxy against a direct RPC
call. Give it a keyed RPC URL in `TESTNET_NEAR_RPC_URL` (see the root
`CLAUDE.md`, "Live tests: a keyed RPC, always"); unkeyed, rate limits read as
proxy failures. Never paste the keyed URL into a command that is logged.

## Checking a wasm by hand

```bash
wasm-tools component wit your-app.wasm   # a P2 component's imports and exports
```

[`wasi-examples/wasi-test-runner`](../wasi-examples/wasi-test-runner/README.md)
runs a P2 component locally with an input.

## Execution model the tests assume

- A WASI P2 component (`wasm32-wasip2`, entry `wasi:cli/run`) on Defuse's
  runtime with the worker's imports, with fuel metering. Anything else, a WASI
  P1 module included, is refused before it runs.
- Input on stdin, output from stdout (flush it), secrets as environment
  variables.
- No raw sockets; outbound HTTP only through `wasi:http`.
