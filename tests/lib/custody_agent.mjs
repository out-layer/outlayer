#!/usr/bin/env node
// The agent's side of on-chain custody for the live suites: the agent's ML-DSA-65 key from the
// owner's NEP-413 signature, the signed HTTPS request, the agent's half over a wallet contract
// request, the check of the TEE's half, the sealed owner's signature (X-Wing), the proof and
// the arguments of `w_execute_signed`. ML-DSA and X-Wing are @noble/post-quantum's (pinned in
// tests/package.json and its lockfile: `npm ci --ignore-scripts` in tests/ once); the rest is node:crypto. The byte formats
// are custody-core's; `selftest` holds this file to custody-core's published vectors.
//
// Secrets never go on a command line: the agent's seed comes in AGENT_SEED_FILE (a file with
// 64 hex characters), and the secret of a one-time setup key lives in a file this script
// writes (0600, a new file: one that exists is never replaced). A half and a proof are
// thousands of characters: they travel in files.
//
//   selftest <vectors-dir>                       custody-core/vectors: messages, proofs, agent_request,
//                                                keys, deterministic, seal, statement
//   build                                        the wallet contract build this file derives 0s
//                                                addresses for, base58
//   seed <owner> <wallet-id> <out>               the agent's seed from the owner's signature (base64,
//                                                in AGENT_KEY_SIGNATURE) → file
//   pub                                          the agent's public key, base64 (1952 bytes)
//   pub-hash                                     its hash, hex: the first half of a contract's pair
//   headers <account> <METHOD> <path> <body-file>  curl header lines of a signed request
//   half <msg.json> <tee-half.json> <tee-key-hash-hex>
//                                                the agent's half over the request,
//                                                {"public_key":…,"signature":…}, signed only when
//                                                the TEE's half is by the key with that hash and
//                                                valid over the request: the agent signs last
//   half-unchecked <msg.json>                    the half with no check of the TEE's (refusal rows:
//                                                a key the contract does not hold)
//   https-half <account> <METHOD> <path> <body-file>  a half whose signature is one of an HTTPS
//                                                request (a refusal row)
//   zero-half                                    a half of the agent's key with a signature of zeros
//                                                (a refusal row)
//   verify-tee <msg.json> <tee-half.json> <tee-key-hash-hex>
//                                                exit 0 when the half is by the key with that hash
//                                                and valid as the TEE's over the request
//   proof <half.json> <half.json>                the proof's text, the first half in the agent's place
//   execute-args <msg.json> <proof-file>         the JSON arguments of w_execute_signed
//   setup-key-new <secret-file>                  a one-time X-Wing key; prints its public key, base64
//   setup-key-hash <public-key-base64>           what the setup link carries as `to`: SHA3-256, hex
//   seal <recipient-base64> <to-hex> <owner> <wallet-id> <signer-public-key>
//                                                the owner's page: the owner's NEP-413 signature (base64,
//                                                in AGENT_KEY_SIGNATURE) of the agent key's message,
//                                                verified first, sealed with the key that made it
//                                                (ed25519:…) to the agent's one-time key, only when
//                                                that key hashes to <to>; base64
//   collect <secret-file> <owner> <dao> <out>    the agent's collect, as the SDK's collectSetup: on
//                                                stdin {"setup": GET contract/setup, "key": GET
//                                                contract/key}; opens the seal, verifies the NEP-413
//                                                signature, reads on chain that its key is a full-access
//                                                key of <owner>, derives the seed, holds it to the
//                                                setup's agent_public_key, checks the keystore's
//                                                statement of the TEE key's hash on <dao>, takes the
//                                                account only as the 0s address of the pair, <owner>
//                                                or an account under <owner>, and reads the pair of
//                                                hashes on chain; the seed → <out>, prints the
//                                                account; RPC_URL (env)
//   deterministic <pair-hex>                     the 0s address (NEP-616) of a fresh wallet contract
//   create-0s <owner> <pair-hex>                 with the one-time key in PAGE_KEY_FILE (ed25519:…,
//                                                funded): StateInit at the 0s address, then the key's
//                                                account deleted to <owner>; RPC_URL (env)
//   tee-statement <dao> <owner> <wallet-id>      the owner's page's check of the TEE key: the JSON
//                                                answer on stdin (setup/owner or contract/key); the
//                                                keystore's signature over its statement, the scope,
//                                                the wallet, the standard and the root, then
//                                                is_keystore_approved on <dao>; prints the hash of
//                                                the TEE key, hex; RPC_URL (env)
import {
  createHash, createHmac, createPrivateKey, createPublicKey, sign, verify,
  hkdfSync, createCipheriv, createDecipheriv, randomBytes,
} from 'node:crypto';
import { readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';

const utf8 = (s) => Buffer.from(s, 'utf8');
const hex = (b) => Buffer.from(b).toString('hex');
const b64 = (b) => Buffer.from(b).toString('base64');
/** `n` bytes from standard base64 with padding, the one text of those bytes. */
const fromB64 = (s, n, name = 'a value') => {
  const bytes = typeof s === 'string' ? Buffer.from(s, 'base64') : Buffer.alloc(0);
  if (bytes.length !== n || b64(bytes) !== s) throw new Error(`${name} is not ${n} bytes in base64 with padding`);
  return bytes;
};
const fromHex = (s, n) => {
  if (typeof s !== 'string' || !/^[0-9a-f]*$/.test(s) || (n !== undefined && s.length !== 2 * n)) {
    throw new Error(`expected ${n ?? 'some'} bytes in lowercase hex`);
  }
  return Buffer.from(s, 'hex');
};
const le = (value, bytes) => {
  const out = Buffer.alloc(bytes);
  let v = BigInt(value);
  for (let i = 0; i < bytes; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  if (v !== 0n) throw new Error(`${value} does not fit in ${bytes} bytes`);
  return out;
};
const borshBytes = (b) => Buffer.concat([le(b.length, 4), Buffer.from(b)]);
const borshString = (s) => borshBytes(utf8(s));
const sha256 = (b) => createHash('sha256').update(b).digest();
const sha3 = (b) => createHash('sha3-256').update(b).digest();

const TIMEOUT_SECS = 600;
const REQUEST_DOMAIN = utf8('NEAR_WALLET_CONTRACT/V1');
const AGENT_PREFIX = utf8('NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/AGENT');
const TEE_PREFIX = utf8('NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/TEE');
const AGENT_REQUEST_DOMAIN = utf8('OUTLAYER_AGENT_REQUEST/V2');
const KEY_HASH_DOMAIN = utf8('near:ml-dsa-65-pubkey-hash:v1');
const PUBLIC_KEY_LEN = 1952, SIGNATURE_LEN = 3309, PROOF_LEN = 14113;
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
// A sealed owner's signature: 0x04, the X-Wing ciphertext, AES-256-GCM of the signature and
// its key, the tag. A seal with another first byte or length is refused.
const SEALED_FORMAT = 0x04;
const XWING_CIPHERTEXT_LEN = 1120, RECIPIENT_KEY_LEN = 1216;
const SEALED_LENGTH = 1 + XWING_CIPHERTEXT_LEN + 64 + 32 + 16;
const SEAL_KDF_INFO = 'outlayer-custody-agent-seal-v1:';
const AGENT_KEY_RECIPIENT = 'outlayer-agent-key';
const AGENT_KEY_NONCE = Buffer.concat([utf8('outlayer/agent-key/v2/nonce'), Buffer.alloc(5)]);
const NEP413_TAG = 2 ** 31 + 413;
const NEP413_VECTOR = join(dirname(fileURLToPath(import.meta.url)), 'custody_nep413_vector.json');

// ── keys ─────────────────────────────────────────────────────────────────────
// Ed25519 is the owner's NEAR key (NEP-413), the keystore's registration key and the one-time
// key of a 0s setup; the two keys of a wallet contract are ML-DSA-65.
const edPrivate = (seed) => createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: 'der', type: 'pkcs8' });
const edPublicOf = (seed) => createPublicKey(edPrivate(seed)).export({ format: 'der', type: 'spki' }).subarray(-32);
const edSign = (seed, bytes) => sign(null, bytes, edPrivate(seed));
const edVerify = (pub, bytes, sig) =>
  verify(null, bytes, createPublicKey({ key: Buffer.concat([SPKI_ED25519, pub]), format: 'der', type: 'spki' }), sig);

/** The ML-DSA-65 key of a 32-byte seed (FIPS 204 KeyGen_internal). */
const mlKey = (seed) => ml_dsa65.keygen(Uint8Array.from(seed));
const mlPublicOf = (seed) => Buffer.from(mlKey(seed).publicKey);
/** Pure ML-DSA-65, empty context. `rnd` is FIPS 204's per-signature randomness: fresh bytes
 *  unless a vector names it (32 zero bytes make the deterministic variant). */
const mlSign = (seed, bytes, rnd = randomBytes(32)) =>
  Buffer.from(ml_dsa65.sign(Uint8Array.from(bytes), mlKey(seed).secretKey, { extraEntropy: Uint8Array.from(rnd) }));
const mlVerify = (pub, bytes, sig) => {
  if (pub.length !== PUBLIC_KEY_LEN || sig.length !== SIGNATURE_LEN) return false;
  try { return ml_dsa65.verify(Uint8Array.from(sig), Uint8Array.from(bytes), Uint8Array.from(pub)); } catch { return false; }
};
/** What a wallet contract's state holds for a key: SHA3-256 of the domain and the key. */
const keyHash = (pub) => sha3(Buffer.concat([KEY_HASH_DOMAIN, pub]));
const DETERMINISTIC = Buffer.alloc(32);

function agentSeed() {
  const file = process.env.AGENT_SEED_FILE;
  if (!file) throw new Error('AGENT_SEED_FILE is not set');
  return fromHex(readFileSync(file, 'utf8').trim(), 32);
}

const agentKeyMessage = (owner, walletId) =>
  `This signature is the key of your OutLayer agent. Sign it only on app.outlayer.ai, when you set up or recover an agent.\nOwner: ${owner}\nWallet: ${walletId}`;
// NEP-413, byte for byte the coordinator's verify_nep413_signature: SHA-256 of the tag (u32 LE)
// and borsh {message, nonce [32], recipient, callbackUrl: None}, signed with Ed25519.
const nep413Hash = (message, recipient, nonce) =>
  sha256(Buffer.concat([le(NEP413_TAG, 4), borshString(message), nonce, borshString(recipient), Buffer.of(0)]));
const agentKeySigned = (owner, walletId, signerPublic, signature) =>
  signerPublic.length === 32 && signature.length === 64
  && edVerify(signerPublic, nep413Hash(agentKeyMessage(owner, walletId), AGENT_KEY_RECIPIENT, AGENT_KEY_NONCE), signature);
function seedFromSignature(signature, owner, walletId) {
  if (signature.length !== 64) throw new Error('an Ed25519 signature is 64 bytes');
  return createHmac('sha256', utf8('outlayer/agent-key/v2'))
    .update(Buffer.concat([signature, utf8(agentKeyMessage(owner, walletId))])).digest();
}

// ── the wallet contract's request ────────────────────────────────────────────
function u(text, bits, name) {
  if (!/^(0|[1-9][0-9]*)$/.test(String(text))) throw new Error(`\`${name}\` is not a decimal number`);
  const v = BigInt(text);
  if (v >= 1n << BigInt(bits)) throw new Error(`\`${name}\` is out of range`);
  return v;
}
/** The bytes of standard base64 with padding, the one text of those bytes. */
function canonicalB64(text, name) {
  const bytes = typeof text === 'string' ? Buffer.from(text, 'base64') : null;
  if (bytes === null || b64(bytes) !== text) throw new Error(`\`${name}\` is not base64 with padding`);
  return bytes;
}
/** A request as the API answers it, held to its own fields at every level. */
function checkedMsg(msg) {
  onlyFields('a request', msg, ['chain_id', 'signer_id', 'nonce', 'created_at_ns', 'promise']);
  onlyFields("a request's promise", msg.promise, ['receiver_id', 'action']);
  const a = onlyFields("a request's action", msg.promise.action, ['action', 'function_name', 'args', 'deposit', 'gas', 'amount']);
  const own = a.action === 'function_call' ? ['action', 'function_name', 'args', 'deposit', 'gas']
    : a.action === 'transfer' ? ['action', 'amount'] : null;
  if (own === null) throw new Error(`unknown action ${a.action}`);
  onlyFields(`a ${a.action} action`, a, own);
  for (const name of ['chain_id', 'signer_id']) if (typeof msg[name] !== 'string') throw new Error(`\`${name}\` is not a string`);
  if (typeof msg.promise.receiver_id !== 'string') throw new Error('`receiver_id` is not a string');
  if (a.action === 'function_call') {
    if (typeof a.function_name !== 'string') throw new Error('`function_name` is not a string');
    canonicalB64(a.args, 'args');
  }
  return msg;
}
function borshOf(msg) {
  const a = checkedMsg(msg).promise.action;
  const action = a.action === 'function_call'
    ? Buffer.concat([Buffer.of(2), borshString(a.function_name), borshBytes(canonicalB64(a.args, 'args')),
        le(u(a.deposit, 128, 'deposit'), 16), le(u(a.gas, 64, 'gas'), 8), le(0n, 8)])
    : a.action === 'transfer'
      ? Buffer.concat([Buffer.of(3), le(u(a.amount, 128, 'amount'), 16)])
      : (() => { throw new Error(`unknown action ${a.action}`); })();
  if (!Number.isInteger(msg.nonce) || msg.nonce < 0 || msg.nonce > 0xffffffff) throw new Error('`nonce` is not a 32-bit number');
  return Buffer.concat([
    Buffer.of(0), borshString(msg.chain_id), borshString(msg.signer_id), le(msg.nonce, 4),
    le(u(msg.created_at_ns, 64, 'created_at_ns'), 8), le(TIMEOUT_SECS, 4), le(0, 4), le(1, 4),
    borshString(msg.promise.receiver_id), Buffer.of(0), le(1, 4), action,
  ]);
}
const requestHash = (msg) => sha3(Buffer.concat([REQUEST_DOMAIN, borshOf(msg)]));

function rfc3339(ns) {
  const n = BigInt(ns);
  const secs = n / 1_000_000_000n, frac = n % 1_000_000_000n;
  const day = new Date(Number(secs) * 1000).toISOString().slice(0, 19);
  return `${day}.${frac.toString().padStart(9, '0')}Z`;
}
// JSON.stringify writes every control character as custody-core does except that it uses the
// short escapes (\n, \t, …); custody-core writes \u00XX for all of them.
const jsonString = (s) => '"' + [...s].map((c) => c === '"' ? '\\"' : c === '\\' ? '\\\\'
  : c.codePointAt(0) < 0x20 ? `\\u${c.codePointAt(0).toString(16).padStart(4, '0')}` : c).join('') + '"';
function contractJson(msg) {
  const a = checkedMsg(msg).promise.action;
  const action = a.action === 'function_call'
    ? `{"action":"function_call","payload":{"function_name":${jsonString(a.function_name)},"args":"${a.args}","deposit":"${u(a.deposit, 128, 'deposit')}","gas":"${u(a.gas, 64, 'gas')}","gas_weight":"0"}}`
    : `{"action":"transfer","payload":{"amount":"${u(a.amount, 128, 'amount')}"}}`;
  return `{"chain_id":${jsonString(msg.chain_id)},"signer_id":${jsonString(msg.signer_id)},"nonce":${msg.nonce},"created_at":"${rfc3339(msg.created_at_ns)}","timeout_secs":${TIMEOUT_SECS},"request":{"external":[{"receiver_id":${jsonString(msg.promise.receiver_id)},"actions":[${action}]}]}}`;
}

// ── a signed HTTPS request ───────────────────────────────────────────────────
function requestBytes({ account, method, path, body, timestamp, nonce }) {
  if (nonce.length !== 16) throw new Error('a request nonce is 16 bytes');
  return Buffer.concat([AGENT_REQUEST_DOMAIN, borshString(account), borshString(method), borshString(path),
    sha256(utf8(body)), le(timestamp, 8), nonce]);
}

// ── halves and the proof ─────────────────────────────────────────────────────
const halfBytes = (prefix, msg) => Buffer.concat([prefix, requestHash(msg)]);
/** A half as custody-core writes it: the key, then the signature, padded base64, no space. */
const halfJson = (pub, signature) => `{"public_key":"${b64(pub)}","signature":"${b64(signature)}"}`;
const agentHalf = (seed, msg, rnd) => halfJson(mlPublicOf(seed), mlSign(seed, halfBytes(AGENT_PREFIX, msg), rnd));
/** The members of a JSON object, held to `names`: custody-core denies a field it does not know. */
function onlyFields(what, value, names) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${what} is not a JSON object`);
  const extra = Object.keys(value).find((name) => !names.includes(name));
  if (extra !== undefined) throw new Error(`${what} has a field that is not its own: \`${extra}\``);
  return value;
}
/** The key and the signature of a half, from its JSON: these two fields and no other. */
function readHalf(text) {
  const half = onlyFields('a half', JSON.parse(text), ['public_key', 'signature']);
  return {
    publicKey: fromB64(half?.public_key, PUBLIC_KEY_LEN, "a half's public_key"),
    signature: fromB64(half?.signature, SIGNATURE_LEN, "a half's signature"),
  };
}
/** Whether `half` is the half of the role of `prefix` over `msg` by the key the contract holds
 *  the hash `keyHashHex` of. A half valid under its own key, of another key, is refused. */
function halfIsBy(prefix, keyHashHex, msg, half) {
  return hex(keyHash(half.publicKey)) === keyHashHex && mlVerify(half.publicKey, halfBytes(prefix, msg), half.signature);
}
const PROOF_FORM = new RegExp(`^\\{"agent":\\{"public_key":"([A-Za-z0-9+/=]{${4 * Math.ceil(PUBLIC_KEY_LEN / 3)}})","signature":"([A-Za-z0-9+/=]{${4 * Math.ceil(SIGNATURE_LEN / 3)}})"\\},"tee":\\{"public_key":"([A-Za-z0-9+/=]{${4 * Math.ceil(PUBLIC_KEY_LEN / 3)}})","signature":"([A-Za-z0-9+/=]{${4 * Math.ceil(SIGNATURE_LEN / 3)}})"\\}\\}$`);
/** The two halves of a proof, from its one text form and no other; `null` for any other text. */
function parseProof(text) {
  const m = PROOF_FORM.exec(text);
  if (!m) return null;
  try {
    return {
      agent: { publicKey: fromB64(m[1], PUBLIC_KEY_LEN), signature: fromB64(m[2], SIGNATURE_LEN) },
      tee: { publicKey: fromB64(m[3], PUBLIC_KEY_LEN), signature: fromB64(m[4], SIGNATURE_LEN) },
    };
  } catch { return null; }
}
/** Whether the contract holding `pairHex` (the two key hashes) accepts `text` for the request
 *  hash `hash`: each half by the key of its hash, over its own prefix and the hash. */
function proofVerifies(pairHex, hash, text) {
  const proof = parseProof(text);
  const by = (prefix, keyHashHex, half) =>
    hex(keyHash(half.publicKey)) === keyHashHex && mlVerify(half.publicKey, Buffer.concat([prefix, hash]), half.signature);
  return proof !== null && pairHex.slice(0, 64) !== pairHex.slice(64)
    && by(AGENT_PREFIX, pairHex.slice(0, 64), proof.agent) && by(TEE_PREFIX, pairHex.slice(64), proof.tee);
}
/** The JSON arguments of `w_execute_signed`: the request as the contract reads it, and the proof. */
function executeArgs(msg, proof) {
  if (parseProof(proof) === null) throw new Error('this is not a proof in its one text form');
  return `{"msg":${contractJson(msg)},"proof":${jsonString(proof)}}`;
}
/** The proof the contract takes, in its one text form. */
function proofOf(agent, tee) {
  const text = `{"agent":${halfJson(agent.publicKey, agent.signature)},"tee":${halfJson(tee.publicKey, tee.signature)}}`;
  if (text.length !== PROOF_LEN) throw new Error(`a proof is ${PROOF_LEN} characters, this one is ${text.length}`);
  return text;
}

// ── the sealed owner's signature ─────────────────────────────────────────────
// X-Wing (ML-KEM-768 with X25519) to the agent's one-time key; the shared secret and the
// wallet make the AES-256-GCM key, which seals one message under a nonce of zeros.
const recipientKeyOf = (secret) => Buffer.from(xwing.keygen(Uint8Array.from(secret)).publicKey);
const recipientKeyHash = (recipient) => sha3(recipient);
const aad = (walletId) => Buffer.concat([Buffer.of(SEALED_FORMAT), utf8(`outlayer:wallet-contract:agent-key:${walletId}`)]);
const sealKey = (shared, walletId) =>
  Buffer.from(hkdfSync('sha256', shared, Buffer.alloc(0), utf8(`${SEAL_KDF_INFO}${walletId}`), 32));
function seal(recipient, plaintext, walletId, { format = SEALED_FORMAT, randomness = randomBytes(64) } = {}) {
  if (recipient.length !== RECIPIENT_KEY_LEN) throw new Error(`a one-time key is ${RECIPIENT_KEY_LEN} bytes`);
  const { cipherText, sharedSecret } = xwing.encapsulate(Uint8Array.from(recipient), Uint8Array.from(randomness));
  const c = createCipheriv('aes-256-gcm', sealKey(sharedSecret, walletId), Buffer.alloc(12)); c.setAAD(aad(walletId));
  return Buffer.concat([Buffer.of(format), cipherText, c.update(plaintext), c.final(), c.getAuthTag()]);
}
/** The owner's signature and its public key, opened; nothing of them is checked here. */
function open(secret, sealed, walletId) {
  if (sealed[0] !== SEALED_FORMAT || sealed.length !== SEALED_LENGTH) throw new Error("this is not a sealed owner's signature");
  const shared = xwing.decapsulate(Uint8Array.from(sealed.subarray(1, 1 + XWING_CIPHERTEXT_LEN)), Uint8Array.from(secret));
  const d = createDecipheriv('aes-256-gcm', sealKey(shared, walletId), Buffer.alloc(12)); d.setAAD(aad(walletId));
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  const opened = Buffer.concat([d.update(sealed.subarray(1 + XWING_CIPHERTEXT_LEN, sealed.length - 16)), d.final()]);
  return { signature: opened.subarray(0, 64), publicKey: opened.subarray(64) };
}
/** The owner's page: the signature and its key sealed to `recipient`, only when that key is the
 *  one the setup link names by its hash, `to`. A key the API put in the agent's place is refused. */
function sealForLink(recipient, to, plaintext, walletId) {
  if (hex(recipientKeyHash(recipient)) !== to) throw new Error("the one-time key is not the one the setup link names (`to`)");
  return seal(recipient, plaintext, walletId);
}

// ── a wallet contract at its deterministic address (NEP-616) ───────────────────
// keccak-256 (not SHA3: the original padding), for "0s" + hex(keccak256(borsh(StateInit))[12..32]).
const KECCAK_RC = [
  0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n,
  0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn,
  0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x800an,
  0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x80000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const M64 = (1n << 64n) - 1n;
const rotl = (x, n) => (n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64);
function keccak256(data) {
  const rate = 136;
  const padded = Buffer.alloc(Math.ceil((data.length + 1) / rate) * rate);
  Buffer.from(data).copy(padded);
  padded[data.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const st = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) st[i] ^= padded.readBigUInt64LE(off + 8 * i);
    for (let round = 0; round < 24; round++) {
      const c = [0, 1, 2, 3, 4].map((x) => st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]);
      for (let x = 0; x < 5; x++) {
        const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
        for (let y = 0; y < 25; y += 5) st[x + y] ^= d;
      }
      const b = new Array(25);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(st[x + 5 * y], KECCAK_ROT[x + 5 * y]);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) st[x + 5 * y] = b[x + 5 * y] ^ (~b[((x + 1) % 5) + 5 * y] & M64 & b[((x + 2) % 5) + 5 * y]);
      st[0] ^= KECCAK_RC[round];
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(st[i], 8 * i);
  return out;
}

/** The published `wallet-two-key-ml-dsa-65` build, by code hash
 *  (7kAGM1qsPXaU2dL7vaUxwM3K4UhHmsq68HPtpbuUvga9): custody-core's `standard.rs`. */
const WALLET_BUILD = Buffer.from('643492638ab7a0ff336f28dec2e9cfb03070104365f7f6646ffe32d3730a1076', 'hex');
const stateOf = (pair) => Buffer.concat([Buffer.of(1), le(0, 4), fromHex(pair, 64), le(3600, 4), le(0, 8), le(0, 4), le(0, 4), le(0, 4)]);
const stateInitOf = (pair, build = WALLET_BUILD) => {
  const state = stateOf(pair);
  return Buffer.concat([Buffer.of(0, 0), build, le(1, 4), le(0, 4), le(state.length, 4), state]);
};
const deterministic = (pair, build = WALLET_BUILD) => `0s${hex(keccak256(stateInitOf(pair, build)).subarray(12))}`;

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function unbase58(text) {
  let n = 0n;
  for (const c of text) { const i = B58.indexOf(c); if (i < 0) throw new Error('not base58'); n = n * 58n + BigInt(i); }
  let h = n.toString(16); if (h.length % 2) h = '0' + h;
  return Buffer.concat([Buffer.alloc(text.match(/^1*/)[0].length), Buffer.from(n === 0n ? '' : h, 'hex')]);
}
/** A signed transaction of one action, base64: the frame nearcore takes. */
function signedTx(seed, signerId, receiverId, nonce, blockHash, action) {
  const tx = Buffer.concat([borshString(signerId), Buffer.of(0), edPublicOf(seed), le(nonce, 8), borshString(receiverId), blockHash, le(1, 4), action]);
  return Buffer.concat([tx, Buffer.of(0), edSign(seed, sha256(tx))]).toString('base64');
}
async function rpcCall(method, params) {
  const r = await fetch(process.env.RPC_URL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const body = await r.json();
  if (body.error) throw new Error(JSON.stringify(body.error.data ?? body.error).slice(0, 300));
  return body.result;
}
/** StateInit at the 0s address by the funded one-time key; the key's account is deleted to
 *  the owner whatever the StateInit did, as the page does. Both sent as the page sends them. */
async function create0s(owner, pair) {
  const secret = readFileSync(process.env.PAGE_KEY_FILE, 'utf8').trim();
  const seed = unbase58(secret.slice('ed25519:'.length)).subarray(0, 32);
  const signer = hex(edPublicOf(seed));
  const ak = await rpcCall('query', { request_type: 'view_access_key', finality: 'final', account_id: signer, public_key: `ed25519:${base58(edPublicOf(seed))}` });
  const nonce = BigInt(ak.nonce) + 1n, blockHash = unbase58(ak.block_hash);
  const account = deterministic(pair);
  const send = (receiver, n, action) => rpcCall('send_tx', { signed_tx_base64: signedTx(seed, signer, receiver, n, blockHash, action), wait_until: 'FINAL' });
  const failed = (o) => o.status && o.status.Failure ? JSON.stringify(o.status.Failure).slice(0, 200) : null;
  let why = null;
  try {
    const created = await send(account, nonce, Buffer.concat([Buffer.of(11), stateInitOf(pair), le(0, 16)]));
    if (failed(created)) why = `StateInit failed: ${failed(created)}`;
  } catch (e) {
    why = `StateInit was not sent: ${e.message}`;
  } finally {
    const closed = await send(signer, nonce + 1n, Buffer.concat([Buffer.of(7), borshString(owner)]));
    if (failed(closed)) why = `${why ? `${why}; ` : ''}the one-time key's account was not deleted: ${failed(closed)}`;
  }
  if (why) throw new Error(why);
  return account;
}
function base58(bytes) {
  let n = BigInt('0x' + (Buffer.from(bytes).toString('hex') || '0')); let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b === 0) out = '1' + out; else break; }
  return out;
}

// ── the keystore's statement over the TEE key ────────────────────────────────
// The keystore's registration key (approved in the keystore DAO) signs this text; the owner's
// page and the agent's SDK check it before they use the hash of the TEE key the coordinator
// carried. The standard and the root are closed sets: a value outside them is refused.
const TEE_KEY_STATEMENT_TAG = 'OUTLAYER_WALLET_CONTRACT_TEE_KEY/V2';
const STANDARD = 'wallet-two-key-ml-dsa-65';
const ROOTS = ['ckd-bls12-381:0'];
const teeKeyStatement = ({ dao, scope, wallet, standard, root, teeHash }) =>
  [TEE_KEY_STATEMENT_TAG, `dao:${dao}`, `scope:${scope}`, `wallet:${wallet}`, `standard:${standard}`, `root:${root}`, `tee_hash:${teeHash}`].join('\n');
/** The registration key of `ed25519:<base58>`, 32 bytes; any other scheme is refused. */
function registrationKey(text) {
  if (typeof text !== 'string' || !text.startsWith('ed25519:')) throw new Error('the keystore key is not an ed25519 key');
  const raw = unbase58(text.slice('ed25519:'.length));
  if (raw.length !== 32 || `ed25519:${base58(raw)}` !== text) throw new Error('the keystore key is not 32 bytes in base58');
  return raw;
}
/** The checks of the answer itself, without the chain: its fields, the scope of `owner`, the
 *  wallet, the standard, the root, and the signature over the statement. Returns the
 *  registration key's text. */
function checkTeeStatement(answer, dao, owner, walletId) {
  const { tee_key_hash: teeHash, standard, root, scope, keystore_public_key: keystore, tee_key_signature: signature } = answer ?? {};
  fromHex(teeHash, 32);
  const sig = fromHex(signature, 64);
  if (standard !== STANDARD) throw new Error(`the statement's standard is not ${STANDARD}`);
  if (!ROOTS.includes(root)) throw new Error(`the statement's root is none of ${ROOTS.join(', ')}`);
  const ownerScope = new RegExp(`^owner:${owner.replace(/[.]/g, '\\.')}:[1-9][0-9]*$`);
  if (typeof scope !== 'string' || !ownerScope.test(scope)) throw new Error(`the statement's scope is not ${owner}'s`);
  const statement = teeKeyStatement({ dao, scope, wallet: walletId, standard, root, teeHash });
  if (!edVerify(registrationKey(keystore), utf8(statement), sig)) {
    throw new Error('the keystore\'s signature does not verify over the statement of this TEE key, owner, wallet and DAO');
  }
  return keystore;
}
async function isKeystoreApproved(dao, publicKey) {
  const answer = await rpcCall('query', {
    request_type: 'call_function', finality: 'final', account_id: dao, method_name: 'is_keystore_approved',
    args_base64: Buffer.from(JSON.stringify({ public_key: publicKey })).toString('base64'),
  });
  return JSON.parse(Buffer.from(answer.result).toString('utf8')) === true;
}
async function teeStatement(dao, owner, walletId, text) {
  const answer = JSON.parse(text);
  const keystore = checkTeeStatement(answer, dao, owner, walletId);
  if (!(await isKeystoreApproved(dao, keystore))) throw new Error(`${dao} does not approve the keystore key that signed the statement`);
  return answer.tee_key_hash;
}

// ── the agent's collect ──────────────────────────────────────────────────────
// Whoever knows the agent's one-time public key (the coordinator does) can seal to it, so the
// agent takes nothing of the seal on its word: the signature has to be the owner's, over the
// message the agent builds, and the account has to hold the pair on chain. `chain` reads
// through the RPC: { fullAccess(account, publicKeyText), pairOf(account), approved(dao, key) }.
async function collectChecks({ setup, key }, secret, owner, dao, chain) {
  const walletId = String(setup?.wallet_id);
  if (setup?.done !== true) throw new Error('the setup is not finished');
  const { signature, publicKey } = open(secret, Buffer.from(String(setup.sealed_agent_key), 'base64'), walletId);
  if (!agentKeySigned(owner, walletId, publicKey, signature)) {
    throw new Error(`the sealed signature is not a NEP-413 signature of the agent key's message for ${owner}'s wallet ${walletId}`);
  }
  const signer = `ed25519:${base58(publicKey)}`;
  if (!(await chain.fullAccess(owner, signer))) throw new Error(`${signer} is not a full-access key of ${owner}`);
  const seed = seedFromSignature(signature, owner, walletId);
  const agent = mlPublicOf(seed);
  if (b64(agent) !== setup.agent_public_key) throw new Error("the key the owner's signature makes is not the agent key the API recorded");
  const keystore = checkTeeStatement(key, dao, owner, walletId);
  if (!(await chain.approved(dao, keystore))) throw new Error(`${dao} does not approve the keystore key that signed the statement`);
  // the pair a wallet contract of these two keys holds: the hash of each
  const pair = hex(keyHash(agent)) + key.tee_key_hash;
  // The account is one this owner's setup can make: the 0s address of the pair, the owner's
  // account, or an account under it. Any other is refused whatever it answers on chain: anyone
  // can deploy a contract whose `w_public_key` returns this pair.
  const account = String(setup.account_id);
  if (/^0s[0-9a-f]{40}$/.test(account)) {
    if (account !== deterministic(pair)) throw new Error(`${account} is not the 0s address of the pair`);
  } else if (account !== owner && !account.endsWith(`.${owner}`)) {
    throw new Error(`${account} is not the 0s address of the pair, ${owner}, or an account under ${owner}`);
  }
  const onChain = await chain.pairOf(account);
  if (onChain !== pair) throw new Error(`${account} holds ${onChain === null ? 'no wallet contract' : 'another pair'} on chain, not the agent's key and this wallet's TEE key`);
  return { seed, account };
}
const rpcChain = {
  async fullAccess(account, publicKey) {
    try {
      const k = await rpcCall('query', { request_type: 'view_access_key', finality: 'final', account_id: account, public_key: publicKey });
      return k.permission === 'FullAccess';
    } catch (e) {
      if (/UNKNOWN_ACCESS_KEY|UNKNOWN_ACCOUNT/.test(e.message)) return false;
      throw e;
    }
  },
  async pairOf(account) {
    try {
      const r = await rpcCall('query', { request_type: 'call_function', finality: 'final', account_id: account, method_name: 'w_public_key', args_base64: 'e30=' });
      if (!r.result) return null;
      const text = JSON.parse(Buffer.from(r.result).toString('utf8'));
      return typeof text === 'string' ? text : null;
    } catch (e) {
      if (/UNKNOWN_ACCOUNT|CodeDoesNotExist|MethodNotFound|NO_CONTRACT_CODE|MethodResolveError/.test(e.message)) return null;
      throw e;
    }
  },
  approved: isKeystoreApproved,
};

/** A secret into a new file of the owner's alone: a file that exists is never replaced. */
const writeSecret = (file, text) => writeFileSync(file, text, { mode: 0o600, flag: 'wx' });

// ── selftest ─────────────────────────────────────────────────────────────────
async function selftest(dir) {
  let ok = 0;
  const same = (what, got, want) => {
    if (got !== want) throw new Error(`${what}: got ${String(got).slice(0, 80)}, want ${String(want).slice(0, 80)}`);
    ok++;
  };
  const vector = (name) => JSON.parse(readFileSync(join(dir, name), 'utf8'));
  const digest = (b) => hex(sha256(b));

  // the requests, the two halves over each and the proof
  const m = vector('messages.json');
  const aSeed = fromHex(m.agent_seed, 32), tSeed = fromHex(m.tee_seed, 32);
  const aPub = mlPublicOf(aSeed), tPub = mlPublicOf(tSeed);
  same('the agent key', digest(aPub), m.agent_public_key_sha256);
  same('the TEE key', digest(tPub), m.tee_public_key_sha256);
  const aHash = hex(keyHash(aPub)), tHash = hex(keyHash(tPub));
  same('the pair', aHash + tHash, m.public_key);
  for (const c of m.cases) {
    same(`${c.name}: borsh`, hex(borshOf(c.message)), c.borsh);
    same(`${c.name}: hash`, hex(requestHash(c.message)), c.hash);
    same(`${c.name}: contract json`, contractJson(c.message), c.contract_json);
    const agent = readHalf(agentHalf(aSeed, c.message, DETERMINISTIC));
    const tee = { publicKey: tPub, signature: mlSign(tSeed, halfBytes(TEE_PREFIX, c.message), DETERMINISTIC) };
    same(`${c.name}: agent half`, digest(agent.signature), c.agent_signature_sha256);
    same(`${c.name}: tee half`, digest(tee.signature), c.tee_signature_sha256);
    const proof = proofOf(agent, tee);
    same(`${c.name}: proof`, digest(utf8(proof)), c.proof_sha256);
    same(`${c.name}: the proof verifies under the pair`, proofVerifies(m.public_key, requestHash(c.message), proof), true);
    same(`${c.name}: the TEE's half is the TEE's`, halfIsBy(TEE_PREFIX, tHash, c.message, tee), true);
    same(`${c.name}: the TEE's half is not an agent's half`, halfIsBy(AGENT_PREFIX, tHash, c.message, tee), false);
    // a half valid under its own key, of a key the contract does not hold, is refused
    same(`${c.name}: a half by another key than the pinned hash`, halfIsBy(TEE_PREFIX, tHash, c.message, { publicKey: aPub, signature: mlSign(aSeed, halfBytes(TEE_PREFIX, c.message)) }), false);
    same(`${c.name}: a hedged half verifies`, halfIsBy(AGENT_PREFIX, aHash, c.message, readHalf(agentHalf(aSeed, c.message))), true);
    // the arguments of w_execute_signed: the vector's request and the vector's proof, each
    // read back as the contract reads them, and nothing beside the two
    const sent = executeArgs(c.message, proof);
    same(`${c.name}: execute args`, sent, `{"msg":${c.contract_json},"proof":${JSON.stringify(proof)}}`);
    const read = JSON.parse(sent);
    same(`${c.name}: execute args hold the request and the proof only`, Object.keys(read).join(), 'msg,proof');
    same(`${c.name}: execute args carry the vector's proof`, digest(utf8(read.proof)), c.proof_sha256);
    same(`${c.name}: execute args carry the vector's request`, JSON.stringify(read.msg), JSON.stringify(JSON.parse(c.contract_json)));
  }
  const strict = (what, run) => {
    let threw = false;
    try { run(); } catch { threw = true; }
    same(`refused: ${what}`, threw, true);
  };
  const m0 = m.cases[0].message;
  strict('a request with a field that is not its own', () => requestHash({ ...m0, memo: 'x' }));
  strict('a promise with a field that is not its own', () => requestHash({ ...m0, promise: { ...m0.promise, extra: 1 } }));
  strict('an action with a field of another action', () => requestHash({ ...m0, promise: { ...m0.promise, action: { ...m0.promise.action, ...(m0.promise.action.action === 'transfer' ? { gas: '1' } : { amount: '1' }) } } }));
  strict('arguments that are not a proof', () => executeArgs(m0, '{"agent":{},"tee":{}}'));
  const callCase = m.cases.find((c) => c.message.promise.action.action === 'function_call');
  same('the vectors hold a function call', callCase !== undefined, true);
  const withArgs = (args) => ({ ...callCase.message, promise: { ...callCase.message.promise, action: { ...callCase.message.promise.action, args } } });
  strict('args in base64 without padding', () => requestHash(withArgs('e30')));
  strict('args in base64 with a space', () => requestHash(withArgs('e30= ')));
  strict('args in base64 of another alphabet', () => requestHash(withArgs('e30-')));
  const halfText = agentHalf(aSeed, m0, DETERMINISTIC);
  strict('a half with a field that is not its own', () => readHalf(halfText.replace(/\}$/, ',"role":"agent"}')));
  strict('a half that is a string', () => readHalf(JSON.stringify(hex(randomBytes(64)))));
  const elsewhere = join(tmpdir(), `custody-agent-selftest-${process.pid}-${hex(randomBytes(8))}`);
  writeSecret(elsewhere, 'first');
  strict('a secret written over a file that exists', () => writeSecret(elsewhere, 'second'));
  same('the file that exists is left as it was', readFileSync(elsewhere, 'utf8'), 'first');
  same('a secret file is the owner\'s alone', (statSync(elsewhere).mode & 0o777).toString(8), '600');
  unlinkSync(elsewhere);
  same('a hedged signature differs each time', agentHalf(aSeed, m.cases[0].message) === agentHalf(aSeed, m.cases[0].message), false);

  // the proof: every built case by its digest and its verdict, every text by its verdict
  const p = vector('proofs.json');
  same('proof length', PROOF_LEN, p.proof_len);
  same('agent prefix', AGENT_PREFIX.toString(), p.agent_prefix);
  same('tee prefix', TEE_PREFIX.toString(), p.tee_prefix);
  const pSeed = (name) => fromHex(p.seeds[name], 32);
  const prefixOf = { agent: AGENT_PREFIX, tee: TEE_PREFIX, none: Buffer.alloc(0) };
  same('the proof vector\'s pair', hex(keyHash(mlPublicOf(pSeed('agent')))) + hex(keyHash(mlPublicOf(pSeed('tee')))), p.public_key);
  const pHash = fromHex(p.hash, 32);
  const built = (spec) => ({
    publicKey: mlPublicOf(pSeed(spec.key)),
    signature: spec.zeros ? Buffer.alloc(SIGNATURE_LEN)
      : mlSign(pSeed(spec.key), Buffer.concat([prefixOf[spec.prefix], fromHex(p[spec.hash], 32)]), DETERMINISTIC),
  });
  for (const c of p.built) {
    const text = proofOf(built(c.agent), built(c.tee));
    same(`built: ${c.name}: text`, digest(utf8(text)), c.proof_sha256);
    same(`built: ${c.name}: verdict`, proofVerifies(p.public_key, pHash, text), c.valid);
  }
  for (const c of p.texts) same(`text: ${c.name}`, proofVerifies(p.public_key, pHash, c.proof), c.valid);

  // a signed HTTPS request
  const r = vector('agent_request.json');
  const rSeed = fromHex(r.agent_seed, 32);
  same('request key', b64(mlPublicOf(rSeed)), r.agent_public_key);
  same('request key hash', hex(keyHash(mlPublicOf(rSeed))), r.agent_key_hash);
  for (const c of r.cases) {
    const bytes = requestBytes({ account: c.wallet_contract, method: c.method, path: c.path, body: c.body, timestamp: c.timestamp, nonce: fromHex(c.nonce, 16) });
    same(`request ${c.path}: bytes`, hex(bytes), c.signed_bytes);
    same(`request ${c.path}: signature`, b64(mlSign(rSeed, bytes, DETERMINISTIC)), c.signature);
    same(`request ${c.path}: header length`, c.signature.length, 4 * Math.ceil(SIGNATURE_LEN / 3));
  }

  // the agent's key from the owner's signature
  const k = vector('keys.json');
  same('agent key message', agentKeyMessage(k.owner, k.wallet_id), k.agent.nep413_message);
  same('agent key nonce', hex(AGENT_KEY_NONCE), k.agent.nep413_nonce);
  const seed = seedFromSignature(fromHex(k.agent.signature, 64), k.owner, k.wallet_id);
  same('agent seed', hex(seed), k.agent.seed);
  same('agent public key', digest(mlPublicOf(seed)), k.agent.public_key_sha256);
  same('agent key hash', hex(keyHash(mlPublicOf(seed))), k.agent.key_hash);

  // the 0s address
  const d = vector('deterministic.json');
  same('the published build has a vector', d.cases.some((c) => c.code_hash_hex === hex(WALLET_BUILD)), true);
  for (const c of d.cases) {
    const build = fromHex(c.code_hash_hex, 32);
    same(`${c.name}: 0s state`, hex(stateOf(c.pair)), c.state);
    same(`${c.name}: 0s state_init`, hex(stateInitOf(c.pair, build)), c.state_init);
    same(`${c.name}: 0s address`, deterministic(c.pair, build), c.account_id);
  }

  // the keystore's statement over the hash of the TEE key
  const v = vector('statement.json');
  const keystoreText = `ed25519:${base58(fromHex(v.keystore_public_key, 32))}`;
  const teeHash = v.tee_hash;
  same('the tee key statement', teeKeyStatement({ dao: v.dao, scope: v.scope, wallet: v.wallet_id, standard: v.standard, root: v.root, teeHash }), v.text);
  const stated = { tee_key_hash: teeHash, standard: v.standard, root: v.root, scope: v.scope, keystore_public_key: keystoreText, tee_key_signature: v.signature };
  const owner = v.scope.split(':')[1];
  same('the statement checks', checkTeeStatement(stated, v.dao, owner, v.wallet_id), keystoreText);
  const refused = (what, answer, dao = v.dao, who = owner, wallet = v.wallet_id) => {
    let threw = false;
    try { checkTeeStatement(answer, dao, who, wallet); } catch { threw = true; }
    same(`the statement is refused: ${what}`, threw, true);
  };
  refused('another TEE key', { ...stated, tee_key_hash: 'ab'.repeat(32) });
  refused('another DAO', stated, 'dao.evil.testnet');
  refused('another owner', stated, v.dao, 'bob.near');
  refused('another wallet', stated, v.dao, owner, 'another-wallet');
  refused('another scope', { ...stated, scope: 'owner:bob.near:1' });
  refused('another generation than the signed one', { ...stated, scope: `owner:${owner}:2` });
  refused('a standard outside the set', { ...stated, standard: 'wallet-two-key' });
  refused('a root outside the set', { ...stated, root: 'ckd-bls12-381:1' });
  refused('no standard', { ...stated, standard: undefined });
  refused('another signing key', { ...stated, keystore_public_key: `ed25519:${base58(edPublicOf(Buffer.alloc(32, 7)))}` });
  refused('an ml-dsa key', { ...stated, keystore_public_key: 'ml-dsa-65:' + keystoreText.slice(8) });
  refused('no signature', { ...stated, tee_key_signature: undefined });

  // NEP-413: the vector the coordinator's verify_nep413_signature accepts
  const n = JSON.parse(readFileSync(NEP413_VECTOR, 'utf8'));
  same('the NEP-413 fixture is custody-core\'s', digest(readFileSync(NEP413_VECTOR)), digest(readFileSync(join(dir, 'nep413_agent_key_vector.json'))));
  const nSig = fromHex(n.signature_hex, 64), nKey = fromHex(n.owner_public_key_hex, 32);
  same('nep413 message', agentKeyMessage(n.owner, n.wallet_id), n.message);
  same('nep413 nonce', hex(AGENT_KEY_NONCE), n.nonce_hex);
  same('nep413 hash', hex(nep413Hash(n.message, n.recipient, AGENT_KEY_NONCE)), n.signed_hash_hex);
  same('nep413 key', `ed25519:${base58(nKey)}`, n.owner_public_key);
  same('nep413 signature verifies', agentKeySigned(n.owner, n.wallet_id, nKey, nSig), true);
  same('nep413 for another owner', agentKeySigned('bob.near', n.wallet_id, nKey, nSig), false);
  same('nep413 for another wallet', agentKeySigned(n.owner, 'another-wallet', nKey, nSig), false);
  same('nep413 seed', hex(seedFromSignature(nSig, n.owner, n.wallet_id)), n.agent_seed);
  same('nep413 agent key', digest(mlPublicOf(fromHex(n.agent_seed, 32))), n.agent_public_key_sha256);
  same('nep413 agent key hash', hex(keyHash(mlPublicOf(fromHex(n.agent_seed, 32)))), n.agent_key_hash);
  same('nep413 the signature is what a key file signs', hex(edSign(fromHex(n.owner_secret_seed, 32), fromHex(n.signed_hash_hex, 32))), n.signature_hex);

  // the seal: custody-core's bytes, then the refusals
  const sv = vector('seal.json');
  const svSecret = fromHex(sv.recipient_secret, 32);
  const svRecipient = recipientKeyOf(svSecret);
  same('seal: the one-time key', b64(svRecipient), sv.recipient_public_key);
  same('seal: `to` of the link', hex(recipientKeyHash(svRecipient)), sv.recipient_key_hash);
  const svOpened = Buffer.concat([fromHex(sv.owner_signature, 64), fromHex(sv.owner_public_key, 32)]);
  same('seal: the sealed bytes', b64(seal(svRecipient, svOpened, sv.wallet_id, { randomness: fromHex(sv.encapsulation_randomness, 64) })), sv.sealed);
  same('seal: length', Buffer.from(sv.sealed, 'base64').length, SEALED_LENGTH);
  const svBack = open(svSecret, Buffer.from(sv.sealed, 'base64'), sv.wallet_id);
  same('seal: opens', hex(svBack.signature) + hex(svBack.publicKey), sv.owner_signature + sv.owner_public_key);
  same('seal: the seed of what was sealed', hex(seedFromSignature(svBack.signature, sv.owner, sv.wallet_id)), sv.agent_seed);

  const xSecret = randomBytes(32);
  const xPub = recipientKeyOf(xSecret);
  const signedByOwner = Buffer.concat([nSig, nKey]);
  const opened = open(xSecret, seal(xPub, signedByOwner, n.wallet_id), n.wallet_id);
  same('seal and open', hex(opened.signature) + hex(opened.publicKey), hex(signedByOwner));
  same('seal for the link\'s key', sealForLink(xPub, hex(recipientKeyHash(xPub)), signedByOwner, n.wallet_id).length, SEALED_LENGTH);
  const refusedAs = async (what, run, why) => {
    let said = null;
    try { await run(); } catch (e) { said = e.message; }
    same(`refused: ${what}`, said !== null && why.test(said), true);
  };
  await refusedAs('a seal for another wallet', () => open(xSecret, seal(xPub, signedByOwner, n.wallet_id), 'another-wallet'), /./);
  await refusedAs('a seal to another one-time key', () => open(randomBytes(32), seal(xPub, signedByOwner, n.wallet_id), n.wallet_id), /./);
  await refusedAs('a truncated seal', () => open(xSecret, seal(xPub, signedByOwner, n.wallet_id).subarray(0, SEALED_LENGTH - 1), n.wallet_id), /not a sealed owner's signature/);
  await refusedAs('a seal with a changed byte', () => { const x = seal(xPub, signedByOwner, n.wallet_id); x[SEALED_LENGTH - 20] ^= 1; return open(xSecret, x, n.wallet_id); }, /./);
  await refusedAs('the page: a one-time key that is not the link\'s', () => sealForLink(recipientKeyOf(randomBytes(32)), hex(recipientKeyHash(xPub)), signedByOwner, n.wallet_id), /not the one the setup link names/);

  // the agent's collect against a chain that answers as told
  const sOwner = owner, wallet = v.wallet_id; // the statement vector's owner and wallet
  const sSig = (seedHex, who = sOwner, w = wallet) => {
    const signerSeed = fromHex(seedHex, 32);
    const signature = edSign(signerSeed, nep413Hash(agentKeyMessage(who, w), AGENT_KEY_RECIPIENT, AGENT_KEY_NONCE));
    return Buffer.concat([signature, edPublicOf(signerSeed)]);
  };
  const OWNER_SEED = n.owner_secret_seed, OTHER_SEED = '11'.repeat(32);
  const ownerKeyText = `ed25519:${base58(edPublicOf(fromHex(OWNER_SEED, 32)))}`;
  const agentOf = (plaintext) => mlPublicOf(seedFromSignature(plaintext.subarray(0, 64), sOwner, wallet));
  const answerFor = (plaintext, { format, account = `agent.${sOwner}`, agent } = {}) => ({
    setup: {
      wallet_id: wallet, done: true, account_id: account,
      agent_public_key: agent ?? (plaintext.length === 96 ? b64(agentOf(plaintext)) : b64(Buffer.alloc(PUBLIC_KEY_LEN, 0xab))),
      sealed_agent_key: b64(seal(xPub, plaintext, wallet, { format })),
    },
    key: stated,
  });
  const chainWith = (pairs) => ({
    fullAccess: async (account, publicKey) => account === sOwner && publicKey === ownerKeyText,
    pairOf: async (account) => pairs[account] ?? null,
    approved: async (dao, keystore) => dao === v.dao && keystore === keystoreText,
  });
  const good = sSig(OWNER_SEED);
  const goodPair = hex(keyHash(agentOf(good))) + teeHash;
  const chain = chainWith({ [`agent.${sOwner}`]: goodPair, [deterministic(goodPair)]: goodPair });
  const collected = await collectChecks(answerFor(good), xSecret, sOwner, v.dao, chain);
  same('collect: the seed of the owner\'s signature', hex(collected.seed), hex(seedFromSignature(good.subarray(0, 64), sOwner, wallet)));
  same('collect: a 0s account of the pair', (await collectChecks(answerFor(good, { account: deterministic(goodPair) }), xSecret, sOwner, v.dao, chain)).account, deterministic(goodPair));
  // the coordinator's own key signing the owner's message, with its own account holding its pair
  const forged = sSig(OTHER_SEED);
  const forgedPair = hex(keyHash(agentOf(forged))) + teeHash;
  const forgedChain = chainWith({ [`agent.${sOwner}`]: forgedPair });
  await refusedAs('a signature by a key that is not the owner\'s', () => collectChecks(answerFor(forged), xSecret, sOwner, v.dao, forgedChain), new RegExp(`not a full-access key of ${sOwner}`));
  await refusedAs('the owner\'s key named beside another key\'s signature', () => collectChecks(answerFor(Buffer.concat([forged.subarray(0, 64), good.subarray(64)])), xSecret, sOwner, v.dao, chain), /not a NEP-413 signature/);
  await refusedAs('the owner\'s signature of another wallet\'s message', () => collectChecks(answerFor(sSig(OWNER_SEED, sOwner, 'another-wallet')), xSecret, sOwner, v.dao, chain), /not a NEP-413 signature/);
  await refusedAs('the signature under the byte of a component\'s sealed input (0x03)', () => collectChecks(answerFor(good, { format: 0x03 }), xSecret, sOwner, v.dao, chain), /not a sealed owner's signature/);
  await refusedAs('a random seed in place of the signature and its key', () => collectChecks(answerFor(randomBytes(32)), xSecret, sOwner, v.dao, chain), /not a sealed owner's signature/);
  await refusedAs('another agent key on record', () => collectChecks(answerFor(good, { agent: b64(agentOf(forged)) }), xSecret, sOwner, v.dao, chain), /not the agent key the API recorded/);
  await refusedAs('an account without the pair on chain', () => collectChecks(answerFor(good, { account: `other.${sOwner}` }), xSecret, sOwner, v.dao, chain), /no wallet contract on chain/);
  await refusedAs('an account with another pair on chain', () => collectChecks(answerFor(good), xSecret, sOwner, v.dao, chainWith({ [`agent.${sOwner}`]: goodPair.slice(0, 64) + 'cd'.repeat(32) })), /another pair on chain/);
  // on chain the pair is the two hashes: the public keys themselves in its place are another pair
  await refusedAs('the agent\'s hash beside another TEE hash', () => collectChecks(answerFor(good), xSecret, sOwner, v.dao, chainWith({ [`agent.${sOwner}`]: teeHash + goodPair.slice(0, 64) })), /another pair on chain/);
  // the account: the owner's own and one under it at any depth are taken; any other is refused,
  // though it answers with the pair on chain
  const tld = sOwner.split('.').pop();
  const strangers = [`mallory.${tld}`, `x${sOwner}`, `${sOwner}.mallory.${tld}`, `0sam.${tld}`, tld, deterministic(teeHash + goodPair.slice(0, 64)), deterministic(goodPair).toUpperCase()];
  const anyChain = chainWith(Object.fromEntries([sOwner, `a.agent.${sOwner}`, ...strangers].map((a) => [a, goodPair])));
  for (const account of [sOwner, `a.agent.${sOwner}`]) {
    same(`collect: ${account}`, (await collectChecks(answerFor(good, { account }), xSecret, sOwner, v.dao, anyChain)).account, account);
  }
  for (const account of strangers) {
    await refusedAs(`the account ${account}, with the pair on chain`, () => collectChecks(answerFor(good, { account }), xSecret, sOwner, v.dao, anyChain), /is not the 0s address of the pair/);
  }
  await refusedAs('a keystore the DAO does not approve', () => collectChecks(answerFor(good), xSecret, sOwner, v.dao, { ...chain, approved: async () => false }), /does not approve/);
  await refusedAs('a statement of another standard', () => collectChecks({ ...answerFor(good), key: { ...stated, standard: 'wallet-two-key' } }, xSecret, sOwner, v.dao, chain), /standard/);
  await refusedAs('another owner', () => collectChecks(answerFor(good), xSecret, 'bob.near', v.dao, chain), /not a NEP-413 signature/);
  console.log(`selftest: ${ok} checks against ${dir}`);
}

// ── main ─────────────────────────────────────────────────────────────────────
const readMsg = (file) => JSON.parse(readFileSync(file, 'utf8'));
const readText = (file) => readFileSync(file, 'utf8').trim();
const [cmd, ...args] = process.argv.slice(2);
try {
  switch (cmd) {
    case 'selftest': await selftest(args[0]); break;
    case 'build': console.log(base58(WALLET_BUILD)); break;
    case 'seed': {
      const [owner, walletId, out] = args;
      const sigB64 = process.env.AGENT_KEY_SIGNATURE;
      if (!sigB64) throw new Error('AGENT_KEY_SIGNATURE is not set');
      writeSecret(out, hex(seedFromSignature(Buffer.from(sigB64, 'base64'), owner, walletId)));
      break;
    }
    case 'pub': console.log(b64(mlPublicOf(agentSeed()))); break;
    case 'pub-hash': console.log(hex(keyHash(mlPublicOf(agentSeed())))); break;
    case 'headers':
    case 'https-half': {
      const [account, method, path, bodyFile] = args;
      const timestamp = Number(process.env.AGENT_TIMESTAMP ?? Math.floor(Date.now() / 1000));
      const nonce = process.env.AGENT_NONCE ? fromHex(process.env.AGENT_NONCE, 16) : randomBytes(16);
      const body = bodyFile ? readFileSync(bodyFile, 'utf8') : '';
      const seed = agentSeed();
      const signature = mlSign(seed, requestBytes({ account, method, path, body, timestamp, nonce }));
      if (cmd === 'https-half') { console.log(halfJson(mlPublicOf(seed), signature)); break; }
      console.log(`x-agent-account: ${account}\nx-agent-timestamp: ${timestamp}\nx-agent-nonce: ${hex(nonce)}\nx-agent-signature: ${b64(signature)}`);
      break;
    }
    case 'half': {
      // the agent signs last: only a request that already carries the TEE's valid half
      const [file, halfFile, teeKeyHash] = args;
      fromHex(teeKeyHash, 32);
      const msg = readMsg(file);
      if (!halfIsBy(TEE_PREFIX, teeKeyHash, msg, readHalf(readText(halfFile)))) {
        throw new Error("the TEE's half is not valid over this request under that key hash: nothing was signed");
      }
      console.log(agentHalf(agentSeed(), msg));
      break;
    }
    case 'half-unchecked': console.log(agentHalf(agentSeed(), readMsg(args[0]))); break;
    case 'zero-half': console.log(halfJson(mlPublicOf(agentSeed()), Buffer.alloc(SIGNATURE_LEN))); break;
    case 'verify-tee': {
      const [file, halfFile, teeKeyHash] = args;
      fromHex(teeKeyHash, 32);
      process.exit(halfIsBy(TEE_PREFIX, teeKeyHash, readMsg(file), readHalf(readText(halfFile))) ? 0 : 1);
    }
    case 'proof': console.log(proofOf(readHalf(readText(args[0])), readHalf(readText(args[1])))); break;
    case 'execute-args': console.log(executeArgs(readMsg(args[0]), readText(args[1]))); break;
    case 'setup-key-new': {
      const secret = randomBytes(32);
      writeSecret(args[0], hex(secret));
      console.log(b64(recipientKeyOf(secret)));
      break;
    }
    case 'setup-key-hash': console.log(hex(recipientKeyHash(fromB64(args[0], RECIPIENT_KEY_LEN, 'the one-time key')))); break;
    case 'seal': {
      const [recipient, to, owner, walletId, signerText] = args;
      const sigB64 = process.env.AGENT_KEY_SIGNATURE;
      if (!sigB64) throw new Error('AGENT_KEY_SIGNATURE is not set');
      const signature = Buffer.from(sigB64, 'base64');
      let signer;
      try { signer = registrationKey(signerText); } catch { throw new Error('the signer key is not ed25519:<base58> of 32 bytes'); }
      // as the page: a signature that is not standard NEP-413 of this message is never sent
      if (!agentKeySigned(owner, walletId, signer, signature)) throw new Error("the signature is not a NEP-413 signature of the agent key's message");
      console.log(b64(sealForLink(fromB64(recipient, RECIPIENT_KEY_LEN, 'the one-time key'), to, Buffer.concat([signature, signer]), walletId)));
      break;
    }
    case 'collect': {
      const [secretFile, owner, dao, out] = args;
      const { seed, account } = await collectChecks(JSON.parse(readFileSync(0, 'utf8')), fromHex(readText(secretFile), 32), owner, dao, rpcChain);
      writeSecret(out, hex(seed));
      console.log(account);
      break;
    }
    case 'deterministic': console.log(deterministic(args[0])); break;
    case 'create-0s': console.log(await create0s(args[0], args[1])); break;
    case 'tee-statement': console.log(await teeStatement(args[0], args[1], args[2], readFileSync(0, 'utf8'))); break;
    default:
      console.error('usage: custody_agent.mjs selftest|build|seed|pub|pub-hash|headers|half|half-unchecked|https-half|zero-half|verify-tee|proof|execute-args|setup-key-new|setup-key-hash|seal|collect|deterministic|create-0s|tee-statement …');
      process.exit(2);
  }
} catch (e) {
  console.error(`custody_agent: ${e.message}`);
  process.exit(1);
}
