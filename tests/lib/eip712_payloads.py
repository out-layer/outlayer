#!/usr/bin/env python3
"""EIP-712 typed-data objects for wallet_evm_sign_e2e.sh: real payloads that must sign, and
payloads past the keystore's limits (keystore-worker/src/eip712.rs) that must be refused.

  eip712_payloads.py real  <permit2_batch_witness|seaport_order|safe_tx|eip2612_permit>
  eip712_payloads.py limit <name>
  eip712_payloads.py list
  eip712_payloads.py caps <body-bytes>
  eip712_payloads.py caps-stats <body-file>

Prints one typed-data object (`{domain, types, primaryType, message}`) as compact JSON. Every
`limit` payload is a well-formed object that one rule alone refuses; its `_at` twin sits exactly
on that rule's bound and must sign. `caps` prints a whole sign-typed-data request body of at most
<body-bytes> that sits on every bound at once (see `caps`); `caps-stats` describes one.
"""
import json
import sys
import time

MAX_STRUCT_TYPES = 64
MAX_TYPE_NAME_LEN = 256
MAX_TOTAL_FIELDS = 1024

DOMAIN_4 = [
    {"name": "name", "type": "string"},
    {"name": "version", "type": "string"},
    {"name": "chainId", "type": "uint256"},
    {"name": "verifyingContract", "type": "address"},
]


# ---- real payloads ---------------------------------------------------------------------------

def permit2_batch_witness():
    # Permit2 permitWitnessTransferFrom, batch form, with the witness type of Permit2's own tests:
    # "PermitBatchWitnessTransferFrom(TokenPermissions[] permitted,address spender,uint256 nonce,
    #  uint256 deadline,MockWitness witness)MockWitness(uint256 value,address person,bool test)
    #  TokenPermissions(address token,uint256 amount)".
    return {
        "domain": {"name": "Permit2", "chainId": 1,
                   "verifyingContract": "0x000000000022D473030F116dDEE9F6B43aC78BA3"},
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "TokenPermissions": [
                {"name": "token", "type": "address"},
                {"name": "amount", "type": "uint256"},
            ],
            "MockWitness": [
                {"name": "value", "type": "uint256"},
                {"name": "person", "type": "address"},
                {"name": "test", "type": "bool"},
            ],
            "PermitBatchWitnessTransferFrom": [
                {"name": "permitted", "type": "TokenPermissions[]"},
                {"name": "spender", "type": "address"},
                {"name": "nonce", "type": "uint256"},
                {"name": "deadline", "type": "uint256"},
                {"name": "witness", "type": "MockWitness"},
            ],
        },
        "primaryType": "PermitBatchWitnessTransferFrom",
        "message": {
            "permitted": [
                {"token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "amount": "1000000"},
                {"token": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "amount": "500000000000000000"},
            ],
            "spender": "0x6000da47483062A0D734Ba3dc7576Ce6A0B645C4",
            "nonce": "1993350745823232",
            "deadline": "1893456000",
            "witness": {"value": "42", "person": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB", "test": True},
        },
    }


def seaport_order():
    # Seaport 1.5 OrderComponents: an ERC-721 listed for ETH, with a fee consideration.
    item = [
        {"name": "itemType", "type": "uint8"},
        {"name": "token", "type": "address"},
        {"name": "identifierOrCriteria", "type": "uint256"},
        {"name": "startAmount", "type": "uint256"},
        {"name": "endAmount", "type": "uint256"},
    ]
    return {
        "domain": {"name": "Seaport", "version": "1.5", "chainId": 1,
                   "verifyingContract": "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC"},
        "types": {
            "EIP712Domain": DOMAIN_4,
            "OrderComponents": [
                {"name": "offerer", "type": "address"},
                {"name": "zone", "type": "address"},
                {"name": "offer", "type": "OfferItem[]"},
                {"name": "consideration", "type": "ConsiderationItem[]"},
                {"name": "orderType", "type": "uint8"},
                {"name": "startTime", "type": "uint256"},
                {"name": "endTime", "type": "uint256"},
                {"name": "zoneHash", "type": "bytes32"},
                {"name": "salt", "type": "uint256"},
                {"name": "conduitKey", "type": "bytes32"},
                {"name": "counter", "type": "uint256"},
            ],
            "OfferItem": item,
            "ConsiderationItem": item + [{"name": "recipient", "type": "address"}],
        },
        "primaryType": "OrderComponents",
        "message": {
            "offerer": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826",
            "zone": "0x0000000000000000000000000000000000000000",
            "offer": [{"itemType": 2, "token": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
                       "identifierOrCriteria": "1234", "startAmount": "1", "endAmount": "1"}],
            "consideration": [
                {"itemType": 0, "token": "0x0000000000000000000000000000000000000000",
                 "identifierOrCriteria": "0", "startAmount": "975000000000000000",
                 "endAmount": "975000000000000000",
                 "recipient": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
                {"itemType": 0, "token": "0x0000000000000000000000000000000000000000",
                 "identifierOrCriteria": "0", "startAmount": "25000000000000000",
                 "endAmount": "25000000000000000",
                 "recipient": "0x0000a26b00c1F0DF003000390027140000fAa719"},
            ],
            "orderType": 0,
            "startTime": "1700000000",
            "endTime": "1900000000",
            "zoneHash": "0x" + "00" * 32,
            "salt": "24446860302761739304752683030156737591518664810215442929818227897836383814680",
            "conduitKey": "0x0000007b02230091a7ed01230072f7006a004d60a8d4e71d599b8104250f0000",
            "counter": "0",
        },
    }


def safe_tx():
    # Safe{Wallet} SafeTx (1.3.0+ domain: chainId and verifyingContract only): an ERC-20 transfer.
    return {
        "domain": {"chainId": 137, "verifyingContract": "0x5aFE3855358E112B5647B952709E6165e1c1eEEe"},
        "types": {
            "EIP712Domain": [
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "SafeTx": [
                {"name": "to", "type": "address"},
                {"name": "value", "type": "uint256"},
                {"name": "data", "type": "bytes"},
                {"name": "operation", "type": "uint8"},
                {"name": "safeTxGas", "type": "uint256"},
                {"name": "baseGas", "type": "uint256"},
                {"name": "gasPrice", "type": "uint256"},
                {"name": "gasToken", "type": "address"},
                {"name": "refundReceiver", "type": "address"},
                {"name": "nonce", "type": "uint256"},
            ],
        },
        "primaryType": "SafeTx",
        "message": {
            "to": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
            "value": "0",
            "data": "0xa9059cbb000000000000000000000000bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    "00000000000000000000000000000000000000000000000000000000000f4240",
            "operation": 0,
            "safeTxGas": "0",
            "baseGas": "0",
            "gasPrice": "0",
            "gasToken": "0x0000000000000000000000000000000000000000",
            "refundReceiver": "0x0000000000000000000000000000000000000000",
            "nonce": "7",
        },
    }


def eip2612_permit():
    # EIP-2612 Permit for USDC on Ethereum (its domain: name "USD Coin", version "2").
    return {
        "domain": {"name": "USD Coin", "version": "2", "chainId": 1,
                   "verifyingContract": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"},
        "types": {
            "EIP712Domain": DOMAIN_4,
            "Permit": [
                {"name": "owner", "type": "address"},
                {"name": "spender", "type": "address"},
                {"name": "value", "type": "uint256"},
                {"name": "nonce", "type": "uint256"},
                {"name": "deadline", "type": "uint256"},
            ],
        },
        "primaryType": "Permit",
        "message": {
            "owner": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826",
            "spender": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
            "value": "115792089237316195423570985008687907853269984665640564039457584007913129639935",
            "nonce": "0",
            "deadline": "1893456000",
        },
    }


REAL = {
    "permit2_batch_witness": permit2_batch_witness,
    "seaport_order": seaport_order,
    "safe_tx": safe_tx,
    "eip2612_permit": eip2612_permit,
}


# ---- payloads at and past a limit ------------------------------------------------------------

def _one_type(fields, message, name="T"):
    return {"domain": {}, "types": {"EIP712Domain": [], name: fields},
            "primaryType": name, "message": message}


def duplicate_field():
    # One struct naming `amount` twice: hashStruct would encode the value once per name.
    f = [{"name": "amount", "type": "uint256"}, {"name": "to", "type": "address"},
         {"name": "amount", "type": "uint256"}]
    return _one_type(f, {"amount": "1", "to": "0x" + "bb" * 20})


def _types(n_total):
    # EIP712Domain + (n_total - 1) types, T0 referencing nothing: n_total struct types in all.
    types = {"EIP712Domain": []}
    for i in range(n_total - 1):
        types[f"T{i}"] = [{"name": "v", "type": "uint256"}]
    return {"domain": {}, "types": types, "primaryType": "T0", "message": {"v": "1"}}


def _fields(n):
    f = [{"name": f"f{i}", "type": "uint256"} for i in range(n)]
    return _one_type(f, {f"f{i}": "1" for i in range(n)})


def _field_type(length):
    # uint256 under as many array dimensions as fit in `length` bytes (odd lengths only).
    dims = (length - len("uint256")) // 2
    t = "uint256" + "[]" * dims
    assert len(t) == length, (len(t), length)
    return _one_type([{"name": "f", "type": t}], {"f": []})


def _field_name(length):
    n = "n" * length
    return _one_type([{"name": n, "type": "uint256"}], {n: "1"})


def _type_name(length):
    return _one_type([{"name": "v", "type": "uint256"}], {"v": "1"}, name="N" * length)


def type_chain(n):
    # T0 -> T1[] -> ... -> T{n-1}: the shape whose depth collect_deps would follow, n + 1 types.
    types = {"EIP712Domain": []}
    for i in range(n):
        types[f"T{i}"] = ([{"name": "next", "type": f"T{i + 1}[]"}] if i + 1 < n
                          else [{"name": "v", "type": "uint256"}])
    return {"domain": {}, "types": types, "primaryType": "T0", "message": {"next": []}}


LIMIT = {
    "duplicate_field": duplicate_field,
    "types_over": lambda: _types(MAX_STRUCT_TYPES + 1),
    "types_at": lambda: _types(MAX_STRUCT_TYPES),
    "fields_over": lambda: _fields(MAX_TOTAL_FIELDS + 1),
    "fields_at": lambda: _fields(MAX_TOTAL_FIELDS),
    "field_type_over": lambda: _field_type(MAX_TYPE_NAME_LEN + 1),
    "field_type_at": lambda: _field_type(MAX_TYPE_NAME_LEN - 1),
    "field_name_over": lambda: _field_name(MAX_TYPE_NAME_LEN + 1),
    "field_name_at": lambda: _field_name(MAX_TYPE_NAME_LEN),
    "type_name_over": lambda: _type_name(MAX_TYPE_NAME_LEN + 1),
    "type_name_at": lambda: _type_name(MAX_TYPE_NAME_LEN),
    "chain_20000": lambda: type_chain(20_000),
}


def caps(body_bytes):
    """Every bound at once: 64 struct types, 1024 fields, field names and field types of 256
    bytes. `B00`…`B60` (61 types, 254-byte names, so `<name>[]` is a 256-byte field type) hold
    1022 fields between them, each an array of another B, so every B reaches every other; `E`
    holds one field `a` of type `B00[]`, so encodeType(E) spells out all 61 Bs; the primary type
    (a 256-byte name) holds one field `items` of type `E[]`. The message is `items` with as many
    `{"a": []}` as fit in <body-bytes> of the request body: each element is a struct value of
    type E, whose typeHash is that encodeType."""
    b = [f"B{i:02d}" + "x" * (MAX_TYPE_NAME_LEN - 2 - 3) for i in range(61)]
    e = "E" + "x" * (MAX_TYPE_NAME_LEN - 2 - 1)
    primary = "P" + "x" * (MAX_TYPE_NAME_LEN - 1)
    types = {"EIP712Domain": [], primary: [{"name": "items", "type": e + "[]"}],
             e: [{"name": "a", "type": b[0] + "[]"}]}
    left = MAX_TOTAL_FIELDS - 2
    for i, name in enumerate(b):
        n = left // (len(b) - i)
        left -= n
        types[name] = [{"name": f"f{k:03d}".ljust(MAX_TYPE_NAME_LEN, "n"), "type": b[(i + 1 + k) % len(b)] + "[]"}
                       for k in range(n)]
    assert len(types) == MAX_STRUCT_TYPES and sum(map(len, types.values())) == MAX_TOTAL_FIELDS
    body = {"chain": "ethereum",
            "typed_data": {"domain": {}, "types": types, "primaryType": primary, "message": {"items": []}}}
    empty = len(json.dumps(body, separators=(",", ":")))
    element = len('{"a":[]},')
    body["typed_data"]["message"]["items"] = [{"a": []} for _ in range((body_bytes - empty) // element)]
    return body


def _encode_type(primary, types):
    deps, todo = set(), [primary]
    while todo:
        t = todo.pop()
        if t in deps or t not in types:
            continue
        deps.add(t)
        todo.extend(f["type"].split("[")[0] for f in types[t])
    order = [primary] + sorted(deps - {primary})
    return "".join(f"{d}({','.join(f['type'] + ' ' + f['name'] for f in types[d])})" for d in order)


def caps_stats(path):
    from Crypto.Hash import keccak
    with open(path, "rb") as fh:
        raw = fh.read()
    td = json.loads(raw)["typed_data"]
    types = td["types"]
    names = [n for n in types] + [f["name"] for fs in types.values() for f in fs]
    ftypes = [f["type"] for fs in types.values() for f in fs]
    items = td["message"]["items"]
    elem_type = types[td["primaryType"]][0]["type"][:-2]
    enc = _encode_type(elem_type, types).encode()
    reps = 200
    t0 = time.perf_counter()
    for _ in range(reps):
        keccak.new(digest_bits=256, data=enc).digest()
    per = (time.perf_counter() - t0) / reps
    print(f"    caps: {len(raw)} bytes, {len(types)} struct types, {sum(map(len, types.values()))} fields, "
          f"longest name {max(map(len, names))} B, longest field type {max(map(len, ftypes))} B, "
          f"{len(items)} elements; encodeType of the element type {len(enc)} B")
    print(f"    hashing it once per element would hash {len(items) * len(enc)} B: "
          f"{len(items) * per:.0f} s of keccak alone here ({per * 1e3:.2f} ms each)")


def main(argv):
    if len(argv) == 3 and argv[1] == "caps":
        print(json.dumps(caps(int(argv[2])), separators=(",", ":")))
        return 0
    if len(argv) == 3 and argv[1] == "caps-stats":
        caps_stats(argv[2])
        return 0
    if len(argv) == 2 and argv[1] == "list":
        print("real: " + " ".join(REAL))
        print("limit: " + " ".join(LIMIT))
        return 0
    if len(argv) != 3 or argv[1] not in ("real", "limit"):
        print(__doc__.strip().splitlines()[3], file=sys.stderr)
        return 2
    table = REAL if argv[1] == "real" else LIMIT
    if argv[2] not in table:
        print(f"unknown {argv[1]} payload {argv[2]!r}", file=sys.stderr)
        return 2
    print(json.dumps(table[argv[2]](), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
