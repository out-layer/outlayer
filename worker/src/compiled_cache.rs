//! Compiled WASM component cache
//!
//! wasmtime compiles a component to native code before it runs; without this
//! cache that happens on every call. The cache keeps the native code on disk,
//! named by the SHA-256 of the wasm bytes ([`ContentKey`]), and loads it back
//! with `Component::deserialize` (100-200 ms instead of a compilation that
//! takes seconds for a large component).
//!
//! ## Security
//!
//! `Component::deserialize` trusts its bytes: a changed file would be native
//! code running in the worker. So every file is signed with an ed25519 key
//! derived from the worker's operator key ([`signing_seed`]), and the signature
//! is checked before the bytes are deserialized, from the same buffer.
//!
//! In TEE mode the operator key is in the worker's key file on the CVM's
//! encrypted disk, the disk this cache is on; otherwise it comes from
//! `OPERATOR_PRIVATE_KEY`. The signature defends against a change of the disk
//! from outside the CVM and against a torn write; whoever can read the key
//! holds the operator key itself and gains nothing new here.
//!
//! What keeps an artifact of one build from running in another is wasmtime:
//! it refuses an artifact made by another wasmtime version or under another
//! engine configuration (fuel, epochs, memory settings). A TEE worker whose
//! recorded measurements changed also gets a new operator key, and with it a
//! new cache key, while its old key is still on chain.
//!
//! An entry is named by the hash of the wasm bytes and nothing else: a
//! [`ContentKey`] is made only by hashing bytes. The caller compiles the
//! component it stores from the same bytes it hashed.
//!
//! Files: `{sha256}.compiled`, the native code, and `{sha256}.sig`, the
//! signature of (sha256 hex || sha256(compiled bytes)). Both are written under
//! a `.tmp` name and renamed, the code first.

use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tracing::{debug, info, warn};
use wasmtime::component::Component;
use wasmtime::Engine;
use zeroize::Zeroizing;

/// The name of a cache entry: the lowercase hex SHA-256 of a wasm's bytes.
/// Made only by hashing the bytes, so no other name can reach the cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentKey(String);

impl ContentKey {
    pub fn of(wasm_bytes: &[u8]) -> Self {
        Self(hex::encode(Sha256::digest(wasm_bytes)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Cache entry metadata
struct CacheEntry {
    /// Size of compiled file in bytes
    compiled_size: u64,
    /// Last access time for LRU eviction
    last_used: Instant,
}

/// Compiled WASM component cache with cryptographic integrity protection
pub struct CompiledCache {
    /// Cache directory
    dir: PathBuf,
    /// The key that signs the files, derived from the operator key
    signing_key: SigningKey,
    /// Verifying key (derived from signing key)
    verifying_key: VerifyingKey,
    /// Cache entries: sha256 hex of the wasm bytes -> metadata
    entries: HashMap<String, CacheEntry>,
    /// Maximum cache size in bytes
    max_size_bytes: u64,
    /// Current total size
    total_size: u64,
}

/// The seed of the ed25519 key that signs the cache's files, derived from the
/// worker's operator key of any type (ed25519, secp256k1, ML-DSA-65).
///
/// A hash of the key's raw secret bytes under a domain of its own: the cache's
/// key is never the operator key, and a signature over a cache file says
/// nothing about it.
pub fn signing_seed(operator_key: &near_crypto::SecretKey) -> Zeroizing<[u8; 32]> {
    use near_crypto::SecretKey;
    let mut hasher = Sha256::new();
    hasher.update(b"outlayer:compiled-cache-signing-key:v1\0");
    match operator_key {
        SecretKey::ED25519(key) => {
            hasher.update([0u8]);
            hasher.update(&key.0[..32]);
        }
        SecretKey::SECP256K1(key) => {
            hasher.update([1u8]);
            hasher.update(Zeroizing::new(key.secret_bytes()).as_slice());
        }
        SecretKey::MLDSA65(key) => {
            hasher.update([2u8]);
            hasher.update(&key.0[..]);
        }
    }
    Zeroizing::new(hasher.finalize().into())
}

impl CompiledCache {
    /// Create new compiled cache
    ///
    /// # Arguments
    /// * `cache_dir` - Directory to store compiled files
    /// * `max_size_mb` - Maximum cache size in megabytes
    /// * `seed` - the seed of the signing key, from [`signing_seed`]
    pub fn new(cache_dir: PathBuf, max_size_mb: u64, seed: &[u8; 32]) -> Result<Self> {
        fs::create_dir_all(&cache_dir)
            .with_context(|| format!("Failed to create compiled cache dir: {:?}", cache_dir))?;

        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();

        let mut cache = Self {
            dir: cache_dir,
            signing_key,
            verifying_key,
            entries: HashMap::new(),
            max_size_bytes: max_size_mb * 1024 * 1024,
            total_size: 0,
        };

        cache.load_existing_entries();

        Ok(cache)
    }

    fn compiled_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{}.compiled", key))
    }

    fn sig_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{}.sig", key))
    }

    /// Load existing cache entries from disk
    ///
    /// Keeps every entry whose signature verifies under this cache's key, and
    /// removes everything else: entries signed by another key, unsigned code,
    /// signatures without code, unreadable files and unfinished writes.
    fn load_existing_entries(&mut self) {
        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) => {
                warn!("Failed to read compiled cache dir: {}", e);
                return;
            }
        };

        let mut loaded = 0;
        let mut other_key = 0;
        let mut removed = 0;

        for entry in entries.flatten() {
            let path = entry.path();
            let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_string();
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
                continue;
            };

            match extension.as_str() {
                // A write that never reached its rename.
                "tmp" => {
                    let _ = fs::remove_file(&path);
                    removed += 1;
                }
                // A signature whose code is gone.
                "sig" if !self.compiled_path(&stem).exists() => {
                    let _ = fs::remove_file(&path);
                    removed += 1;
                }
                "compiled" => {
                    let sig_path = self.sig_path(&stem);
                    let (compiled_bytes, sig_bytes) = match (fs::read(&path), fs::read(&sig_path)) {
                        (Ok(c), Ok(s)) => (c, s),
                        _ => {
                            debug!("Compiled cache entry {} is unsigned or unreadable, removing", stem);
                            let _ = fs::remove_file(&path);
                            let _ = fs::remove_file(&sig_path);
                            removed += 1;
                            continue;
                        }
                    };
                    if !self.verify_signature(&stem, &compiled_bytes, &sig_bytes) {
                        debug!("Compiled cache entry {} is not signed by this cache's key, removing", stem);
                        let _ = fs::remove_file(&path);
                        let _ = fs::remove_file(&sig_path);
                        other_key += 1;
                        continue;
                    }
                    let size = compiled_bytes.len() as u64;
                    self.entries.insert(
                        stem,
                        CacheEntry {
                            compiled_size: size,
                            last_used: Instant::now(),
                        },
                    );
                    self.total_size += size;
                    loaded += 1;
                }
                _ => {}
            }
        }

        if loaded > 0 || other_key > 0 || removed > 0 {
            info!(
                "⚡ Compiled cache: loaded {} entries ({}MB); removed {} signed by another key, {} unsigned or unfinished",
                loaded,
                self.total_size / 1024 / 1024,
                other_key,
                removed
            );
        }

        // Evict if over limit
        self.evict_if_needed();
    }

    /// The compiled component filed under `key`, if the cache holds it.
    ///
    /// Returns None when the entry is missing, its signature does not verify,
    /// or the engine refuses it (another wasmtime version or configuration).
    pub fn get(&mut self, key: &ContentKey, engine: &Engine) -> Option<Component> {
        let key = key.as_str();
        if !self.entries.contains_key(key) {
            return None;
        }

        let compiled_path = self.compiled_path(key);
        let sig_path = self.sig_path(key);

        let (compiled_bytes, sig_bytes) = match (fs::read(&compiled_path), fs::read(&sig_path)) {
            (Ok(c), Ok(s)) => (c, s),
            (Err(e), _) | (_, Err(e)) => {
                warn!("Failed to read compiled cache entry {}: {}", key, e);
                self.remove(key);
                return None;
            }
        };

        // Verify signature
        if !self.verify_signature(key, &compiled_bytes, &sig_bytes) {
            warn!("⚠️ Invalid signature for compiled cache: {}", key);
            self.remove(key);
            return None;
        }

        // Deserialize the buffer that was verified (unsafe: loads native code)
        let component = match unsafe { Component::deserialize(engine, &compiled_bytes) } {
            Ok(c) => c,
            Err(e) => {
                info!("Compiled cache entry {} refused by the engine (another wasmtime build?): {}", key, e);
                self.remove(key);
                return None;
            }
        };

        if let Some(entry) = self.entries.get_mut(key) {
            entry.last_used = Instant::now();
        }

        debug!("⚡ Compiled cache hit: {}", key);
        Some(component)
    }

    /// Store `component`, compiled from the bytes `key` was made of, signed.
    pub fn put(&mut self, key: &ContentKey, component: &Component) -> Result<()> {
        let key = key.as_str();
        let compiled_bytes = component
            .serialize()
            .map_err(anyhow::Error::from)
            .context("Failed to serialize component")?;

        let size = compiled_bytes.len() as u64;

        // Skip if too large for cache
        if size > self.max_size_bytes {
            debug!(
                "Compiled component too large for cache: {}MB > {}MB",
                size / 1024 / 1024,
                self.max_size_bytes / 1024 / 1024
            );
            return Ok(());
        }

        // An entry being replaced no longer counts against the room.
        self.remove(key);
        while self.total_size + size > self.max_size_bytes && !self.entries.is_empty() {
            self.evict_oldest();
        }

        let signature = self.create_signature(key, &compiled_bytes);

        // Nothing is indexed until both files are in place; a failure leaves
        // neither behind.
        let written = write_then_rename(&self.compiled_path(key), &compiled_bytes)
            .and_then(|()| write_then_rename(&self.sig_path(key), &signature.to_bytes()));
        if let Err(e) = written {
            self.remove(key);
            return Err(e);
        }

        self.entries.insert(
            key.to_string(),
            CacheEntry {
                compiled_size: size,
                last_used: Instant::now(),
            },
        );
        self.total_size += size;

        debug!(
            "⚡ Cached compiled component: {} ({}MB, total: {}MB)",
            key,
            size / 1024 / 1024,
            self.total_size / 1024 / 1024
        );

        Ok(())
    }

    /// Create signature for compiled bytes
    fn create_signature(&self, key: &str, compiled_bytes: &[u8]) -> Signature {
        let message = Self::build_message(key, compiled_bytes);
        self.signing_key.sign(&message)
    }

    /// Verify signature for compiled bytes
    fn verify_signature(&self, key: &str, compiled_bytes: &[u8], sig_bytes: &[u8]) -> bool {
        let sig_array: [u8; 64] = match sig_bytes.try_into() {
            Ok(arr) => arr,
            Err(_) => return false,
        };
        let signature = Signature::from_bytes(&sig_array);
        let message = Self::build_message(key, compiled_bytes);
        self.verifying_key.verify_strict(&message, &signature).is_ok()
    }

    /// Build message for signing: key || sha256(compiled_bytes)
    fn build_message(key: &str, compiled_bytes: &[u8]) -> Vec<u8> {
        let compiled_hash = Sha256::digest(compiled_bytes);
        let mut message = key.as_bytes().to_vec();
        message.extend_from_slice(&compiled_hash);
        message
    }

    /// Drop an entry from the index and from the disk.
    fn remove(&mut self, key: &str) {
        if let Some(entry) = self.entries.remove(key) {
            self.total_size = self.total_size.saturating_sub(entry.compiled_size);
        }
        let _ = fs::remove_file(self.sig_path(key));
        let _ = fs::remove_file(self.compiled_path(key));
    }

    /// Evict oldest (LRU) entry
    fn evict_oldest(&mut self) {
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| k.clone());

        if let Some(key) = oldest {
            debug!("⚡ Evicting compiled cache entry: {}", key);
            self.remove(&key);
        }
    }

    /// Evict entries if over size limit
    fn evict_if_needed(&mut self) {
        while self.total_size > self.max_size_bytes && !self.entries.is_empty() {
            self.evict_oldest();
        }
    }

    /// Get cache statistics: (entries, total_size_bytes, max_size_bytes)
    #[allow(dead_code)]
    pub fn stats(&self) -> (usize, u64, u64) {
        (self.entries.len(), self.total_size, self.max_size_bytes)
    }
}

/// Write `bytes` to `path` through a `.tmp` file and a rename, so a reader
/// never sees half a file under the final name. On failure the `.tmp` is gone.
fn write_then_rename(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let result = fs::write(&tmp, bytes)
        .with_context(|| format!("Failed to write {:?}", tmp))
        .and_then(|()| fs::rename(&tmp, path).with_context(|| format!("Failed to rename {:?}", tmp)));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use near_crypto::{KeyType, SecretKey};
    use std::str::FromStr;
    use tempfile::TempDir;

    /// An engine with fuel and epochs, as the production one has them, with
    /// one setting changed.
    fn engine(change: impl FnOnce(&mut wasmtime::Config)) -> Engine {
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true);
        config.epoch_interruption(true);
        change(&mut config);
        Engine::new(&config).unwrap()
    }

    /// The engine of the worker's WASI P2 runtime.
    fn production_engine() -> Engine {
        crate::executor::p2_runtime().engine().clone()
    }

    /// A distinct component per `n`: n core modules inside it.
    fn component_wasm(n: usize) -> (Vec<u8>, ContentKey) {
        let wasm = wat::parse_str(format!("(component {})", "(core module) ".repeat(n))).unwrap();
        let key = ContentKey::of(&wasm);
        (wasm, key)
    }

    fn open(dir: &TempDir, seed: &[u8; 32]) -> CompiledCache {
        CompiledCache::new(dir.path().to_path_buf(), 100, seed).unwrap()
    }

    fn stored(dir: &TempDir, seed: &[u8; 32], engine: &Engine) -> ContentKey {
        let (wasm, key) = component_wasm(0);
        let mut cache = open(dir, seed);
        cache.put(&key, &Component::new(engine, &wasm).unwrap()).unwrap();
        key
    }

    fn files(dir: &TempDir) -> usize {
        fs::read_dir(dir.path()).unwrap().count()
    }

    /// A key written with `to_string` and read back with `parse` — how the
    /// worker's key file and `OPERATOR_PRIVATE_KEY` hold it — gives the same
    /// seed, or every restart would empty the cache.
    #[test]
    fn the_seed_survives_to_string_and_parse() {
        for key_type in [KeyType::ED25519, KeyType::SECP256K1, KeyType::MLDSA65] {
            let key = SecretKey::from_random(key_type);
            let reread = SecretKey::from_str(&key.to_string()).unwrap();
            assert_eq!(*signing_seed(&key), *signing_seed(&reread), "{key_type}");
            assert_ne!(*signing_seed(&key), *signing_seed(&SecretKey::from_random(key_type)), "{key_type}: one seed per key");
        }
    }

    /// The cache's key is not the operator key.
    #[test]
    fn the_seed_is_not_the_operator_key() {
        let key = SecretKey::from_random(KeyType::ED25519);
        let SecretKey::ED25519(raw) = &key else { unreachable!() };
        assert_ne!(&signing_seed(&key)[..], &raw.0[..32]);
    }

    /// One fixed key per type gives a fixed seed: a change of the derivation
    /// empties every worker's cache on its next start, and must be a decision.
    #[test]
    fn the_derivation_is_pinned_for_every_key_type() {
        let ed = SecretKey::from_seed(KeyType::ED25519, "compiled-cache");
        let secp = SecretKey::from_seed(KeyType::SECP256K1, "compiled-cache");
        let mldsa = SecretKey::from_seed(KeyType::MLDSA65, "compiled-cache");
        assert_eq!(hex::encode(*signing_seed(&ed)), PINNED_ED25519);
        assert_eq!(hex::encode(*signing_seed(&secp)), PINNED_SECP256K1);
        assert_eq!(hex::encode(*signing_seed(&mldsa)), PINNED_MLDSA65);
    }
    const PINNED_ED25519: &str = "23d9dbb77c881b59185e082db06fe77a73df7d07920b68e615aca4830db0c4e6";
    const PINNED_SECP256K1: &str = "d38de207eb8cbccbd0c9bea8edda17226b594a96941a9f4cc9856ef6c26a24af";
    const PINNED_MLDSA65: &str = "309ffaf8eae0ca7732426de6e1d0f94cb1538b8ae277feb71bb0e71de62db5ce";

    #[test]
    fn a_stored_component_comes_back_after_a_restart() {
        let dir = TempDir::new().unwrap();
        let engine = production_engine();
        let key = stored(&dir, &[1u8; 32], &engine);
        let mut cache = open(&dir, &[1u8; 32]);
        assert_eq!(cache.stats().0, 1, "the entry is found again on start");
        assert!(cache.get(&key, &engine).is_some());
    }

    #[test]
    fn a_changed_byte_is_refused_and_removed() {
        let dir = TempDir::new().unwrap();
        let engine = production_engine();
        let key = stored(&dir, &[1u8; 32], &engine);
        let mut cache = open(&dir, &[1u8; 32]);
        let path = cache.compiled_path(key.as_str());
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(cache.get(&key, &engine).is_none());
        assert_eq!(files(&dir), 0);
        assert_eq!(cache.stats().0, 0);
    }

    /// The signature binds the name: an entry moved under another name does not verify.
    #[test]
    fn an_entry_under_another_name_is_refused() {
        let dir = TempDir::new().unwrap();
        let key = stored(&dir, &[1u8; 32], &production_engine());
        let (_, other) = component_wasm(1);
        for ext in ["compiled", "sig"] {
            fs::rename(
                dir.path().join(format!("{}.{ext}", key.as_str())),
                dir.path().join(format!("{}.{ext}", other.as_str())),
            )
            .unwrap();
        }
        let cache = open(&dir, &[1u8; 32]);
        assert_eq!(cache.stats().0, 0);
        assert_eq!(files(&dir), 0);
    }

    /// Files signed under another key — a worker whose key changed — are removed.
    #[test]
    fn entries_of_another_key_are_removed() {
        let dir = TempDir::new().unwrap();
        stored(&dir, &[1u8; 32], &production_engine());
        let cache = open(&dir, &[2u8; 32]);
        assert_eq!(cache.stats().0, 0);
        assert_eq!(files(&dir), 0);
    }

    /// Code compiled without the production engine's metering never runs on it.
    #[test]
    fn an_entry_from_another_engine_configuration_is_refused() {
        type Change = fn(&mut wasmtime::Config);
        let changes: [(&str, Change); 2] = [
            ("no fuel", |c| {
                c.consume_fuel(false);
            }),
            ("no epochs", |c| {
                c.epoch_interruption(false);
            }),
        ];
        for (what, change) in changes {
            let dir = TempDir::new().unwrap();
            let key = stored(&dir, &[1u8; 32], &engine(change));
            let mut cache = open(&dir, &[1u8; 32]);
            assert!(cache.get(&key, &production_engine()).is_none(), "{what}");
            assert_eq!(cache.stats().0, 0, "{what}");
        }
    }

    #[test]
    fn unsigned_code_orphan_signatures_and_unfinished_writes_are_removed_on_start() {
        let dir = TempDir::new().unwrap();
        let (_, a) = component_wasm(0);
        let (_, b) = component_wasm(1);
        fs::write(dir.path().join(format!("{}.compiled", a.as_str())), b"native").unwrap();
        fs::write(dir.path().join(format!("{}.sig", b.as_str())), [0u8; 64]).unwrap();
        fs::write(dir.path().join("x.compiled.tmp"), b"half").unwrap();
        let cache = open(&dir, &[1u8; 32]);
        assert_eq!(cache.stats().0, 0);
        assert_eq!(files(&dir), 0);
    }

    /// The least recently used entry goes first, the size stays under the cap,
    /// and storing a key already held replaces it without evicting another.
    #[test]
    fn eviction_drops_the_least_recently_used_and_keeps_the_cap() {
        let dir = TempDir::new().unwrap();
        let engine = production_engine();
        let built: Vec<(ContentKey, Component)> = (0..3)
            .map(|n| {
                let (wasm, key) = component_wasm(n);
                (key, Component::new(&engine, &wasm).unwrap())
            })
            .collect();
        let sizes: Vec<u64> = built.iter().map(|(_, c)| c.serialize().unwrap().len() as u64).collect();
        let mut cache = CompiledCache::new(dir.path().to_path_buf(), 0, &[1u8; 32]).unwrap();
        // Room for the two largest, never for all three.
        let mut sorted = sizes.clone();
        sorted.sort_unstable();
        cache.max_size_bytes = sorted[1] + sorted[2];
        assert!(sizes.iter().sum::<u64>() > cache.max_size_bytes);

        cache.put(&built[0].0, &built[0].1).unwrap();
        cache.put(&built[1].0, &built[1].1).unwrap();
        assert!(cache.get(&built[0].0, &engine).is_some(), "0 is now the most recently used");
        cache.put(&built[2].0, &built[2].1).unwrap();

        let (entries, total, max) = cache.stats();
        assert!(total <= max, "{total} > {max}");
        assert_eq!(entries, 2);
        assert!(cache.entries.contains_key(built[0].0.as_str()), "the recently used one stays");
        assert!(!cache.entries.contains_key(built[1].0.as_str()), "the least recently used one goes");
        assert!(!cache.compiled_path(built[1].0.as_str()).exists());

        cache.put(&built[2].0, &built[2].1).unwrap();
        assert_eq!(cache.stats(), (entries, total, max), "a replaced entry evicts nothing");
        assert!(cache.entries.contains_key(built[0].0.as_str()));
    }

    /// A write that fails leaves nothing on disk and nothing counted.
    #[test]
    fn a_failed_write_leaves_nothing_behind() {
        let dir = TempDir::new().unwrap();
        let engine = production_engine();
        let (wasm, key) = component_wasm(0);
        let mut cache = open(&dir, &[1u8; 32]);
        // The signature's final name is taken by a directory: its rename fails
        // after the code was written.
        fs::create_dir(cache.sig_path(key.as_str())).unwrap();
        assert!(cache.put(&key, &Component::new(&engine, &wasm).unwrap()).is_err());
        assert_eq!(cache.stats().0, 0);
        assert_eq!(cache.stats().1, 0);
        assert!(!cache.compiled_path(key.as_str()).exists());
        assert!(!dir.path().join(format!("{}.sig.tmp", key.as_str())).exists());
    }
}
