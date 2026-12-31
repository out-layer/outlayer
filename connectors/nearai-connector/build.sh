#!/bin/bash
# Builds the NEAR AI connector for wasm32-wasip2 and checks the artefact: the
# manifest is embedded (it is the outbound allowlist and declares the enclave
# key), the module imports outlayer:encryption-keys, the manifest and
# the code name the same operations, and it fits FastFS.
set -e

cd "$(dirname "$0")"

WASM_FILE="target/wasm32-wasip2/release/nearai-connector.wasm"
MAX_SIZE=$((2 * 1024 * 1024))  # 2MB in bytes

echo "Building WASI module (wasm32-wasip2)..."
rustup target add wasm32-wasip2 2>/dev/null || true

# The SDK's copy of the encryption-keys interface must be the worker's, or this
# module is generated against an interface the host does not implement.
if ! diff -q ../../worker/wit/deps/encryption-keys.wit ../../sdk/outlayer/wit/deps/encryption-keys.wit >/dev/null; then
    echo "ERROR: sdk/outlayer/wit/deps/encryption-keys.wit has drifted from worker/wit/deps/encryption-keys.wit"
    exit 1
fi

# Panic locations carry source paths into the artefact. They are rewritten to
# fixed prefixes, so the wasm — and its sha256, which every OutLayer
# attestation names — does not depend on who built it or
# where the repository lives: the same toolchain (rust-toolchain.toml) and
# Cargo.lock give the same bytes.
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
REPO_ROOT="$(cd ../.. && pwd)"
RUSTFLAGS="--remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$REPO_ROOT=/outlayer" \
    cargo build --target wasm32-wasip2 --release --locked
echo ""

SIZE=$(stat -f%z "$WASM_FILE" 2>/dev/null || stat -c%s "$WASM_FILE" 2>/dev/null)
echo "WASM module: $WASM_FILE"
echo "Size: $((SIZE / 1024)) KB"

# The manifest must be in the artefact: it is the outbound allowlist the worker
# enforces, and it is covered by the SHA256 below. A build that dropped it would
# publish with no allowlist and, being a connector, be refused all network.
if ! grep -qa 'outlayer.manifest' "$WASM_FILE"; then
    echo "ERROR: outlayer.manifest custom section is missing from $WASM_FILE"
    echo "See docs/CONNECTORS.md"
    exit 1
fi
echo "Manifest section: present"

if ! command -v strings >/dev/null 2>&1; then
    echo "ERROR: strings is not installed; it checks that $WASM_FILE carries no local paths"
    exit 1
fi
if grep -q -e "$HOME" -e "$REPO_ROOT" <<<"$(strings "$WASM_FILE")"; then
    echo "ERROR: $WASM_FILE still carries local paths"
    exit 1
fi
echo "OK: no local paths"

if ! command -v wasm-tools >/dev/null 2>&1; then
    echo "ERROR: wasm-tools is not installed; it checks that $WASM_FILE imports outlayer:encryption-keys"
    exit 1
fi
if ! wasm-tools component wit "$WASM_FILE" 2>/dev/null | grep -q "outlayer:encryption-keys"; then
    echo "ERROR: $WASM_FILE does not import outlayer:encryption-keys"
    exit 1
fi
echo "OK: outlayer:encryption-keys is imported"

# The manifest's operations must be exactly the ones the code dispatches on;
# `describe` is held to the code the same way; the one encryption key is
# `inbox`; NEAR AI's entry names its request time.
python3 - manifest.json src/main.rs <<'PY'
import json, re, sys
m = json.load(open(sys.argv[1]))
src = open(sys.argv[2]).read()
declared = m["operations"]
advertised = re.findall(r'"([a-z_]+)"', re.search(r'pub const OPERATIONS.*?\];', src, re.S).group(0))
dispatched = re.findall(r'^\s*"([a-z_]+)" => ', re.search(r'fn run\(.*?\n\}\n', src, re.S).group(0), re.M)
bad = []
if declared != advertised:
    bad.append(f"manifest {declared} vs the OPERATIONS list {advertised}")
if declared != dispatched:
    bad.append(f"manifest {declared} vs dispatched {dispatched}")
desc = m.get("describe") or {}
described = set((desc.get("operations") or {}).keys())
if described != set(dispatched):
    bad.append(f"describe.operations {sorted(described)} vs dispatched {sorted(dispatched)}")
if not isinstance(desc.get("summary"), str) or not desc.get("summary", "").strip():
    bad.append("describe.summary is missing")
fields = set()
for body in re.findall(r'struct \w*Input(?:<[^>]*>)?\s*\{(.*?)\n\s*\}', src, re.S):
    fields |= set(re.findall(r'^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([a-z]+\))? )?([a-z_][a-z0-9_]*)\s*:', body, re.M))
for name, o in (desc.get("operations") or {}).items():
    if o.get("class") not in {"read", "write"}:
        bad.append(f"describe.{name}.class {o.get('class')!r}")
    if not isinstance(o.get("doc"), str) or not o["doc"].strip():
        bad.append(f"describe.{name}.doc is missing")
    for prm in o.get("params", []):
        if prm.get("name") not in fields:
            bad.append(f"describe.{name}: parameter {prm.get('name')!r} is not a field of the input struct")
        if not isinstance(prm.get("type"), str):
            bad.append(f"describe.{name}.{prm.get('name')}: no type")
keys = m.get("encryption_keys") or []
if keys != [{"path": "inbox"}]:
    bad.append('encryption_keys must be exactly [{"path": "inbox"}]')
if m.get("callers") != {"contract": "deny", "meta_tx": "allow"}:
    bad.append('callers must be exactly {"contract": "deny", "meta_tx": "allow"}')
nearai = [h for h in m["capabilities"]["network"] if isinstance(h, dict) and h.get("host") == "cloud-api.near.ai"]
if not nearai or nearai[0].get("timeout_secs") != 120:
    bad.append("the manifest gives cloud-api.near.ai no 120 s entry")
if bad:
    print("ERROR:"); [print("  -", b) for b in bad]; sys.exit(1)
print(f"Manifest: {len(declared)} operations agree with the code")
PY

HASH=$(shasum -a 256 "$WASM_FILE" | cut -d' ' -f1)
echo "SHA256: $HASH"

if [ "$SIZE" -gt "$MAX_SIZE" ]; then
    echo "ERROR: Size exceeds the 2MB FastFS limit"
    exit 1
fi
echo "OK: Size is within 2MB limit for FastFS"
