//! NEAR RPC Proxy for wasi-test-runner
//!
//! Provides RPC host functions for WASM components that import `near:rpc/api@0.1.0`.
//!
//! ## Versioning
//!
//! Host functions are versioned to maintain backward compatibility:
//! - `near:rpc@0.1.0` - Current API (view, call, transfer, etc.)
//! - Future versions (0.2.0+) can coexist with old versions
//!
//! WASM compiled with different API versions can run on the same worker.

use anyhow::{Context, Result};
use base64::Engine;
use log::{debug, info};
use near_crypto::{InMemorySigner, SecretKey};
use near_primitives::action::{Action, FunctionCallAction, TransferAction};
use near_primitives::hash::CryptoHash;
use near_primitives::transaction::{Transaction, TransactionV0, SignedTransaction};
use near_primitives::types::{AccountId, Balance, BlockHeight, Gas, Nonce};
use serde_json::{json, Value};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wasmtime::component::Linker;

// Generate bindings from WIT - sync mode for simpler implementation
// A published interface version never changes a type: a changed signature is
// a new package version, registered next to the old one (wit/README.md).
wasmtime::component::bindgen!({
    path: "wit",
    world: "rpc-host",
});

/// RPC Proxy client with rate limiting (using blocking HTTP)
pub struct RpcProxy {
    /// HTTP client for RPC requests (blocking)
    client: reqwest::blocking::Client,
    /// RPC URL
    rpc_url: String,
    /// Maximum calls per execution
    max_calls: u32,
    /// Allow transaction methods
    allow_transactions: bool,
    /// Call counter for rate limiting
    call_count: Arc<AtomicU32>,
    /// Optional signer for transactions (account_id, private_key)
    signer: Option<(String, String)>,
    /// When the run this proxy serves ends: no request waits past it.
    run_end: crate::run_end::RunEnd,
}

/// How long one request to the node may take, unless the run ends sooner.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest response body read from the RPC. The body is held in the
/// worker, outside the guest's memory, while it is parsed. NEAR RPC answers
/// are smaller: the largest legitimate ones are `call_function` results,
/// whose return value (at most 4 MiB, the protocol's limit on returned data)
/// the RPC encodes as a JSON array of byte numbers, up to four characters a
/// byte (`255,`): about 16 MiB. A contract's code is at most 4 MiB, a third
/// more in base64.
const MAX_RPC_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// A response's body, read to its end but never past `max` bytes: one that
/// declares a longer `Content-Length` is refused before any of it is read, and
/// one without is refused once its `max + 1`th byte arrives.
fn read_capped(response: reqwest::blocking::Response, max: usize) -> Result<Vec<u8>> {
    use std::io::Read as _;
    if let Some(declared) = response.content_length().filter(|&len| len > max as u64) {
        anyhow::bail!("RPC response declares {declared} bytes, more than the {max} bytes it may be");
    }
    let mut body = Vec::new();
    response
        .take(max as u64 + 1)
        .read_to_end(&mut body)
        .context("Failed to read RPC response")?;
    if body.len() > max {
        anyhow::bail!("RPC response is larger than {max} bytes, the most it may be");
    }
    Ok(body)
}

impl RpcProxy {
    /// Create a new RPC proxy
    pub fn new(
        rpc_url: &str,
        max_calls: u32,
        allow_transactions: bool,
        signer: Option<(String, String)>,
    ) -> Result<Self> {
        let client = reqwest::blocking::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .context("Failed to create HTTP client")?;

        Ok(Self {
            client,
            rpc_url: rpc_url.to_string(),
            max_calls,
            allow_transactions,
            call_count: Arc::new(AtomicU32::new(0)),
            signer,
            run_end: crate::run_end::RunEnd::default(),
        })
    }

    /// This proxy, serving a run that ends at `run_end`.
    pub fn until(mut self, run_end: crate::run_end::RunEnd) -> Self {
        self.run_end = run_end;
        self
    }

    /// Reset call counter
    #[allow(dead_code)]
    pub fn reset_call_count(&self) {
        self.call_count.store(0, Ordering::SeqCst);
    }

    /// Check rate limit and increment counter
    fn check_rate_limit(&self) -> Result<()> {
        let count = self.call_count.fetch_add(1, Ordering::SeqCst);
        if count >= self.max_calls {
            anyhow::bail!(
                "RPC rate limit exceeded: {} calls (max: {})",
                count + 1,
                self.max_calls
            );
        }
        Ok(())
    }

    /// Safe display of URL - hides API keys and query parameters
    fn safe_url_display(url: &str) -> String {
        if let Some(question_mark_pos) = url.find('?') {
            let base = &url[..question_mark_pos];
            format!("{}... (length: {})", base, url.len())
        } else {
            url.to_string()
        }
    }

    /// Send JSON-RPC request (blocking)
    pub fn call_method(&self, method: &str, params: Value) -> Result<Value> {
        let is_tx_method = matches!(
            method,
            "send_tx" | "broadcast_tx_async" | "broadcast_tx_commit"
        );

        if is_tx_method && !self.allow_transactions {
            anyhow::bail!("Transaction method '{}' is disabled", method);
        }

        self.check_rate_limit()?;

        let request = json!({
            "jsonrpc": "2.0",
            "id": "proxy",
            "method": method,
            "params": params
        });

        info!("[RPC] Sending {} request to {}", method, Self::safe_url_display(&self.rpc_url));

        let response = self
            .client
            .post(&self.rpc_url)
            .header("Content-Type", "application/json")
            .timeout(self.run_end.cap(REQUEST_TIMEOUT))
            .json(&request)
            .send()
            .context("Failed to send RPC request")?;

        let status = response.status();
        let body = read_capped(response, MAX_RPC_RESPONSE_BYTES)?;
        if !status.is_success() {
            anyhow::bail!("RPC returned status {}: {}", status, String::from_utf8_lossy(&body));
        }

        let body: Value = serde_json::from_slice(&body).context("Failed to parse RPC response")?;
        Ok(body)
    }

    #[allow(dead_code)]
    pub fn view_account(&self, account_id: &str) -> Result<Value> {
        let params = json!({
            "request_type": "view_account",
            "account_id": account_id,
            "finality": "final"
        });
        self.call_method("query", params)
    }

    #[allow(dead_code)]
    pub fn call_function(&self, account_id: &str, method_name: &str, args_base64: &str) -> Result<Value> {
        let params = json!({
            "request_type": "call_function",
            "account_id": account_id,
            "method_name": method_name,
            "args_base64": args_base64,
            "finality": "final"
        });
        self.call_method("query", params)
    }

    #[allow(dead_code)]
    pub fn view_access_key(&self, account_id: &str, public_key: &str) -> Result<Value> {
        let params = json!({
            "request_type": "view_access_key",
            "account_id": account_id,
            "public_key": public_key,
            "finality": "final"
        });
        self.call_method("query", params)
    }

    pub fn block(&self, finality: Option<&str>, block_id: Option<Value>) -> Result<Value> {
        let params = if let Some(fin) = finality {
            json!({ "finality": fin })
        } else if let Some(id) = block_id {
            json!({ "block_id": id })
        } else {
            json!({ "finality": "final" })
        };
        self.call_method("block", params)
    }

    #[allow(dead_code)]
    pub fn gas_price(&self) -> Result<Value> {
        self.call_method("gas_price", json!([null]))
    }

    pub fn send_tx(&self, signed_tx_base64: &str, wait_until: Option<&str>) -> Result<Value> {
        let mut params = json!({
            "signed_tx_base64": signed_tx_base64
        });
        if let Some(wait) = wait_until {
            params["wait_until"] = json!(wait);
        }
        self.call_method("send_tx", params)
    }

    /// The signer's nonce and the block to sign against. The nonce is read at
    /// OPTIMISTIC finality: two transactions from one key in one run would, at
    /// Final, read the same nonce and the chain would refuse the second. The
    /// block hash is a FINAL block's, one every node behind a load-balanced
    /// RPC knows.
    fn get_access_key_nonce(&self, account_id: &str, public_key: &str) -> Result<(Nonce, CryptoHash, BlockHeight)> {
        let key = self.call_method("query", json!({
            "request_type": "view_access_key",
            "account_id": account_id,
            "public_key": public_key,
            "finality": "optimistic"
        }))?;

        let nonce = key
            .get("result")
            .and_then(|r| r.get("nonce"))
            .and_then(|n| n.as_u64())
            .ok_or_else(|| anyhow::anyhow!("Failed to get nonce"))?;

        let block = self.block(Some("final"), None)?;
        let header = block.get("result").and_then(|r| r.get("header"));

        let block_hash_str = header
            .and_then(|h| h.get("hash"))
            .and_then(|h| h.as_str())
            .ok_or_else(|| anyhow::anyhow!("Failed to get block_hash"))?;

        let block_height = header
            .and_then(|h| h.get("height"))
            .and_then(|h| h.as_u64())
            .ok_or_else(|| anyhow::anyhow!("Failed to get block_height"))?;

        let block_hash = CryptoHash::from_str(block_hash_str)
            .map_err(|e| anyhow::anyhow!("Invalid block hash: {}", e))?;

        Ok((nonce, block_hash, block_height))
    }

    /// Sign and send a transaction with actions (using configured signer)
    #[allow(dead_code)]
    pub fn sign_and_send_tx(&self, receiver_id: &str, actions: Vec<Action>) -> Result<String> {
        let (signer_account, secret_key_str) = self
            .signer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("No signer configured. Use --rpc-signer-account and --rpc-signer-key"))?;

        self.sign_and_send_tx_as(signer_account, secret_key_str, receiver_id, actions)
    }

    /// Sign and send a transaction with explicit signer
    pub fn sign_and_send_tx_as(
        &self,
        signer_account: &str,
        secret_key_str: &str,
        receiver_id: &str,
        actions: Vec<Action>,
    ) -> Result<String> {
        debug!("[RPC_PROXY] sign_and_send_tx_as called: signer={}, receiver={}", signer_account, receiver_id);

        let secret_key = SecretKey::from_str(secret_key_str)
            .map_err(|e| {
                debug!("[RPC_PROXY] Failed to parse secret key: {}", e);
                anyhow::anyhow!("Invalid secret key: {}", e)
            })?;

        let signer_id = AccountId::from_str(signer_account)
            .map_err(|e| {
                debug!("[RPC_PROXY] Failed to parse signer account: {}", e);
                anyhow::anyhow!("Invalid signer account: {}", e)
            })?;

        let receiver = AccountId::from_str(receiver_id)
            .map_err(|e| {
                debug!("[RPC_PROXY] Failed to parse receiver account: {}", e);
                anyhow::anyhow!("Invalid receiver account: {}", e)
            })?;

        let signer = InMemorySigner {
            account_id: signer_id.clone(),
            public_key: secret_key.public_key(),
            secret_key,
        };
        let public_key = signer.public_key();

        debug!("[RPC_PROXY] About to get access key nonce for {}, pubkey: {}", signer_account, public_key);

        // Get nonce and block hash
        let (nonce, block_hash, _) = self.get_access_key_nonce(signer_account, &public_key.to_string())
            .map_err(|e| {
                debug!("[RPC_PROXY] Failed to get access key nonce: {}", e);
                e
            })?;

        debug!("[RPC_PROXY] Got nonce={}, block_hash={}", nonce, block_hash);

        let tx = Transaction::V0(TransactionV0 {
            signer_id,
            public_key,
            nonce: nonce + 1,
            receiver_id: receiver,
            block_hash,
            actions,
        });

        // Get transaction hash before signing (this is what will be the final tx hash)
        let tx_hash = tx.get_hash_and_size().0;
        let tx_hash_base58 = bs58::encode(tx_hash.as_ref()).into_string();

        debug!("[RPC_PROXY] Transaction hash: {}", tx_hash_base58);

        // Sign transaction
        let signature = signer.sign(tx_hash.as_ref());
        let signed_tx = SignedTransaction::new(signature, tx);

        // Serialize and encode
        let signed_tx_bytes = borsh::to_vec(&signed_tx)
            .map_err(|e| {
                debug!("[RPC_PROXY] Failed to serialize tx: {}", e);
                anyhow::anyhow!("Failed to serialize tx: {}", e)
            })?;
        let signed_tx_base64 = base64::engine::general_purpose::STANDARD.encode(&signed_tx_bytes);

        info!("[RPC_PROXY] Sending transaction to RPC...");

        // Send transaction and wait for finalization
        let result = self.send_tx(&signed_tx_base64, Some("FINAL"))
            .map_err(|e| {
                eprintln!("[RPC_PROXY] Failed to send tx: {}", e);
                e
            })?;

        debug!("[RPC_PROXY] Transaction sent, checking status...");

        // Print full result for debugging (only in debug mode)
        debug!("[RPC_PROXY] Full RPC result: {}", serde_json::to_string_pretty(&result).unwrap_or_else(|_| format!("{:?}", result)));

        // Check for RPC-level error first (e.g., invalid transaction, not enough balance)
        if let Some(error) = result.get("error") {
            let error_msg = if let Some(msg) = error.get("message").and_then(|m| m.as_str()) {
                msg.to_string()
            } else {
                format!("{:?}", error)
            };
            eprintln!("[RPC_PROXY] RPC error: {}", error_msg);
            return Err(anyhow::anyhow!("RPC error: {}", error_msg));
        }

        // Check if transaction was successful - check both top-level and nested status
        if let Some(status) = result.get("result").and_then(|r| r.get("status")) {
            // Check for Failure variant
            if let Some(failure) = status.get("Failure") {
                debug!("[RPC_PROXY] Transaction failed: {:?}", failure);
                return Err(anyhow::anyhow!("Transaction failed: {:?}", failure));
            }
        } else if let Some(status) = result.get("status") {
            // Check top-level status (some RPC responses have it here)
            if let Some(failure) = status.get("Failure") {
                debug!("[RPC_PROXY] Transaction failed (top-level): {:?}", failure);
                return Err(anyhow::anyhow!("Transaction failed: {:?}", failure));
            }
        }

        info!("[RPC_PROXY] Transaction completed successfully: {}", tx_hash_base58);

        // Return the transaction hash we computed (not from RPC response)
        Ok(tx_hash_base58)
    }
}

/// Host state for RPC host functions
pub struct RpcHostState {
    pub proxy: RpcProxy,
}

impl RpcHostState {
    pub fn new(proxy: RpcProxy) -> Self {
        Self { proxy }
    }
}

/// Helper to parse finality-or-block parameter
fn parse_finality_or_block(s: &str) -> (Option<&str>, Option<Value>) {
    if s.is_empty() || s == "final" {
        (Some("final"), None)
    } else if s == "optimistic" {
        (Some("optimistic"), None)
    } else if let Ok(height) = s.parse::<u64>() {
        (None, Some(json!(height)))
    } else {
        // Assume it's a block hash
        (None, Some(json!(s)))
    }
}

/// Implement the generated Host trait for RpcHostState
impl near::rpc::api::Host for RpcHostState {
    // ==================== Query Methods ====================

    fn view(&mut self, contract_id: String, method_name: String, args_json: String, finality_or_block: String) -> (String, String) {
        let args_base64 = base64::engine::general_purpose::STANDARD.encode(args_json.as_bytes());
        let (finality, block_id) = parse_finality_or_block(&finality_or_block);

        let mut params = json!({
            "request_type": "call_function",
            "account_id": contract_id,
            "method_name": method_name,
            "args_base64": args_base64,
        });
        if let Some(fin) = finality {
            params["finality"] = json!(fin);
        } else if let Some(bid) = block_id {
            params["block_id"] = bid;
        }

        match self.proxy.call_method("query", params) {
            Ok(result) => {
                if let Some(result_array) = result.get("result").and_then(|r| r.get("result")) {
                    if let Some(arr) = result_array.as_array() {
                        let bytes: Vec<u8> = arr
                            .iter()
                            .filter_map(|v| v.as_u64().map(|n| n as u8))
                            .collect();
                        return (String::from_utf8_lossy(&bytes).to_string(), String::new());
                    }
                }
                (serde_json::to_string(&result).unwrap_or_default(), String::new())
            }
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn view_account(&mut self, account_id: String, finality_or_block: String) -> (String, String) {
        let (finality, block_id) = parse_finality_or_block(&finality_or_block);

        let mut params = json!({
            "request_type": "view_account",
            "account_id": account_id,
        });
        if let Some(fin) = finality {
            params["finality"] = json!(fin);
        } else if let Some(bid) = block_id {
            params["block_id"] = bid;
        }

        match self.proxy.call_method("query", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn view_access_key(&mut self, account_id: String, public_key: String, finality_or_block: String) -> (String, String) {
        let (finality, block_id) = parse_finality_or_block(&finality_or_block);

        let mut params = json!({
            "request_type": "view_access_key",
            "account_id": account_id,
            "public_key": public_key,
        });
        if let Some(fin) = finality {
            params["finality"] = json!(fin);
        } else if let Some(bid) = block_id {
            params["block_id"] = bid;
        }

        match self.proxy.call_method("query", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn view_access_key_list(&mut self, account_id: String, finality_or_block: String) -> (String, String) {
        let (finality, block_id) = parse_finality_or_block(&finality_or_block);

        let mut params = json!({
            "request_type": "view_access_key_list",
            "account_id": account_id,
        });
        if let Some(fin) = finality {
            params["finality"] = json!(fin);
        } else if let Some(bid) = block_id {
            params["block_id"] = bid;
        }

        match self.proxy.call_method("query", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn view_code(&mut self, account_id: String, finality_or_block: String) -> (String, String) {
        let (finality, block_id) = parse_finality_or_block(&finality_or_block);

        let mut params = json!({
            "request_type": "view_code",
            "account_id": account_id,
        });
        if let Some(fin) = finality {
            params["finality"] = json!(fin);
        } else if let Some(bid) = block_id {
            params["block_id"] = bid;
        }

        match self.proxy.call_method("query", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn view_state(&mut self, account_id: String, prefix_base64: String, finality_or_block: String) -> (String, String) {
        let (finality, block_id) = parse_finality_or_block(&finality_or_block);

        let mut params = json!({
            "request_type": "view_state",
            "account_id": account_id,
            "prefix_base64": prefix_base64,
        });
        if let Some(fin) = finality {
            params["finality"] = json!(fin);
        } else if let Some(bid) = block_id {
            params["block_id"] = bid;
        }

        match self.proxy.call_method("query", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    // ==================== Block Methods ====================

    fn block(&mut self, finality_or_block: String) -> (String, String) {
        let (finality, block_id) = parse_finality_or_block(&finality_or_block);

        let params = if let Some(fin) = finality {
            json!({ "finality": fin })
        } else if let Some(bid) = block_id {
            json!({ "block_id": bid })
        } else {
            json!({ "finality": "final" })
        };

        match self.proxy.call_method("block", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn chunk(&mut self, chunk_id_or_block_shard: String) -> (String, String) {
        // Parse: either "chunk_id" or "block_id,shard_id"
        let params = if chunk_id_or_block_shard.contains(',') {
            let parts: Vec<&str> = chunk_id_or_block_shard.split(',').collect();
            if parts.len() != 2 {
                return (String::new(), "Invalid format. Use 'block_id,shard_id' or 'chunk_id'".to_string());
            }
            let block_id = parts[0].parse::<u64>().unwrap_or(0);
            let shard_id = parts[1].parse::<u64>().unwrap_or(0);
            json!({
                "block_id": block_id,
                "shard_id": shard_id
            })
        } else {
            json!({ "chunk_id": chunk_id_or_block_shard })
        };

        match self.proxy.call_method("chunk", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn changes(&mut self, finality_or_block: String) -> (String, String) {
        let (finality, block_id) = parse_finality_or_block(&finality_or_block);

        let params = if let Some(fin) = finality {
            json!({ "finality": fin })
        } else if let Some(bid) = block_id {
            json!({ "block_id": bid })
        } else {
            json!({ "finality": "final" })
        };

        match self.proxy.call_method("EXPERIMENTAL_changes", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    // ==================== Transaction Methods ====================

    fn send_tx(&mut self, signed_tx_base64: String, wait_until: String) -> (String, String) {
        let wait = if wait_until.is_empty() {
            Some("EXECUTED_OPTIMISTIC")
        } else {
            Some(wait_until.as_str())
        };

        match self.proxy.send_tx(&signed_tx_base64, wait) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn tx_status(&mut self, tx_hash: String, sender_account_id: String, wait_until: String) -> (String, String) {
        let mut params = json!({
            "tx_hash": tx_hash,
            "sender_account_id": sender_account_id
        });

        if !wait_until.is_empty() {
            params["wait_until"] = json!(wait_until);
        }

        match self.proxy.call_method("EXPERIMENTAL_tx_status", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn receipt(&mut self, receipt_id: String) -> (String, String) {
        let params = json!({ "receipt_id": receipt_id });

        match self.proxy.call_method("EXPERIMENTAL_receipt", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    /// CRITICAL: Worker NEVER signs with its own key!
    /// This function receives signer_id and signer_key FROM WASM (via secrets).
    /// Worker only proxies the transaction - does NOT use its own credentials.
    fn call(
        &mut self,
        signer_id: String,        // From WASM (user-provided)
        signer_key: String,       // From WASM (user-provided via secrets)
        receiver_id: String,
        method_name: String,
        args_json: String,
        deposit_yocto: String,
        gas: String,
        wait_until: String,       // NEW: wait until finality
    ) -> (String, String) {
        debug!("[HOST] call() invoked: signer={}, receiver={}, method={}, deposit={}, gas={}, wait={}",
            signer_id, receiver_id, method_name, deposit_yocto, gas,
            if wait_until.is_empty() { "FINAL" } else { &wait_until });

        let deposit: u128 = match deposit_yocto.parse() {
            Ok(d) => d,
            Err(e) => {
                debug!("[HOST] Invalid deposit: {}", e);
                return (String::new(), format!("Invalid deposit: {}", e));
            }
        };

        let gas_amount: u64 = match gas.parse() {
            Ok(g) => g,
            Err(e) => {
                debug!("[HOST] Invalid gas: {}", e);
                return (String::new(), format!("Invalid gas: {}", e));
            }
        };

        debug!("[HOST] Creating FunctionCall action...");

        let action = Action::FunctionCall(Box::new(FunctionCallAction {
            method_name: method_name.clone(),
            args: args_json.clone().into_bytes(),
            gas: Gas::from_gas(gas_amount),
            deposit: Balance::from_yoctonear(deposit),
        }));

        debug!("[HOST] Calling sign_and_send_tx_as...");

        // Note: wait_until is ignored for now - sign_and_send_tx_as always waits for FINAL
        // TODO: Add wait_until parameter to sign_and_send_tx_as
        match self.proxy.sign_and_send_tx_as(&signer_id, &signer_key, &receiver_id, vec![action]) {
            Ok(tx_hash) => {
                info!("[HOST] Transaction successful: {}", tx_hash);
                (tx_hash, String::new())
            }
            Err(e) => {
                eprintln!("[HOST] Transaction failed: {}", e);
                (String::new(), e.to_string())
            }
        }
    }

    /// CRITICAL: Worker NEVER signs with its own key!
    /// This function receives signer_id and signer_key FROM WASM (via secrets).
    /// Worker only proxies the transaction - does NOT use its own credentials.
    fn transfer(
        &mut self,
        signer_id: String,        // From WASM (user-provided)
        signer_key: String,       // From WASM (user-provided via secrets)
        receiver_id: String,
        amount_yocto: String,
        wait_until: String,       // NEW: wait until finality
    ) -> (String, String) {
        debug!("[HOST] transfer() invoked: signer={}, receiver={}, amount={}, wait={}",
            signer_id, receiver_id, amount_yocto,
            if wait_until.is_empty() { "FINAL" } else { &wait_until });

        let amount: u128 = match amount_yocto.parse() {
            Ok(a) => a,
            Err(e) => return (String::new(), format!("Invalid amount: {}", e)),
        };

        let action = Action::Transfer(TransferAction { deposit: Balance::from_yoctonear(amount) });

        // Note: wait_until is ignored for now - sign_and_send_tx_as always waits for FINAL
        // TODO: Add wait_until parameter to sign_and_send_tx_as
        match self.proxy.sign_and_send_tx_as(&signer_id, &signer_key, &receiver_id, vec![action]) {
            Ok(tx_hash) => (tx_hash, String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    // ==================== Network Methods ====================

    fn gas_price(&mut self, block_id: String) -> (String, String) {
        let params = if block_id.is_empty() {
            json!([null])
        } else if let Ok(height) = block_id.parse::<u64>() {
            json!([height])
        } else {
            json!([block_id])
        };

        match self.proxy.call_method("gas_price", params) {
            Ok(result) => {
                if let Some(price) = result.get("result").and_then(|r| r.get("gas_price")) {
                    return (price.to_string(), String::new());
                }
                (serde_json::to_string(&result).unwrap_or_default(), String::new())
            }
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn status(&mut self) -> (String, String) {
        match self.proxy.call_method("status", json!([])) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn network_info(&mut self) -> (String, String) {
        match self.proxy.call_method("network_info", json!([])) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    fn validators(&mut self, epoch_id: String) -> (String, String) {
        let params = if epoch_id.is_empty() {
            json!([null])
        } else {
            json!([epoch_id])
        };

        match self.proxy.call_method("validators", params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }

    // ==================== Low-level API ====================

    fn raw(&mut self, method: String, params_json: String) -> (String, String) {
        let params: Value = serde_json::from_str(&params_json).unwrap_or(json!([]));

        match self.proxy.call_method(&method, params) {
            Ok(result) => (serde_json::to_string(&result).unwrap_or_default(), String::new()),
            Err(e) => (String::new(), e.to_string()),
        }
    }
}

/// Add NEAR RPC host functions to a wasmtime component linker
pub fn add_rpc_to_linker<T: Send + 'static>(
    linker: &mut Linker<T>,
    get_state: fn(&mut T) -> &mut RpcHostState,
) -> anyhow::Result<()> {
    near::rpc::api::add_to_linker::<T, wasmtime::component::HasSelf<RpcHostState>>(linker, get_state)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local HTTP server: every connection is handed to `serve`.
    fn server(serve: impl Fn(std::net::TcpStream) + Send + 'static) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve(stream);
            }
        });
        url
    }

    /// A node that answers: the call returns its result.
    #[test]
    fn an_answered_call_returns_the_result() {
        let url = server(|mut stream| {
            use std::io::{Read, Write};
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let body = r#"{"jsonrpc":"2.0","id":"proxy","result":{"chain_id":"test"}}"#;
            let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        });
        let proxy = RpcProxy::new(&url, 100, false, None).unwrap();
        let answer = proxy.call_method("status", json!([])).expect("the node answered");
        assert!(answer.to_string().contains("chain_id"), "{answer}");
    }

    /// A node that never answers holds the call to the end of the run, not to
    /// the end of the client's own timeout.
    #[test]
    fn a_call_to_a_silent_node_ends_with_the_run() {
        let held = Arc::new(std::sync::Mutex::new(Vec::new()));
        let url = server(move |stream| held.lock().unwrap().push(stream));
        let two_seconds = crate::run_end::RunEnd::at(std::time::Instant::now() + Duration::from_secs(2));
        let proxy = RpcProxy::new(&url, 100, false, None).unwrap().until(two_seconds);
        let started = std::time::Instant::now();
        let answer = proxy.call_method("status", json!([]));
        assert!(answer.is_err());
        let held_for = started.elapsed();
        assert!(held_for >= Duration::from_millis(1900) && held_for < Duration::from_secs(4), "{held_for:?}");
    }

}

#[cfg(test)]
mod response_cap_tests {
    use super::{read_capped, RpcProxy, MAX_RPC_RESPONSE_BYTES};

    /// A server on 127.0.0.1 that answers one request with `head` (the status
    /// line and headers, without the blank line) and then `body`. Returns its
    /// URL.
    fn answering(head: String, body: Vec<u8>) -> String {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    return;
                }
                request.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
            let length = text
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut request_body = vec![0_u8; length];
            let _ = stream.read_exact(&mut request_body);
            let _ = write!(stream, "{head}\r\n\r\n");
            let _ = stream.write_all(&body);
            // Held open, so a client that waits for the declared body waits.
            std::thread::sleep(std::time::Duration::from_secs(10));
        });
        format!("http://{addr}/")
    }

    /// A body of `len` bytes, chunked, with no `Content-Length`.
    fn chunked(len: usize) -> (String, Vec<u8>) {
        let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked".to_string();
        let mut body = format!("{len:x}\r\n").into_bytes();
        body.resize(body.len() + len, b'a');
        body.extend_from_slice(b"\r\n0\r\n\r\n");
        (head, body)
    }

    /// A body with no `Content-Length` is read to the cap and refused one
    /// byte past it.
    #[test]
    fn a_body_without_a_length_is_read_to_the_cap_and_refused_past_it() {
        let cap = 64 * 1024;
        let (head, body) = chunked(cap);
        let read = read_capped(reqwest::blocking::get(answering(head, body)).unwrap(), cap).expect("a body of the cap");
        assert_eq!(read.len(), cap);

        let (head, body) = chunked(cap + 1);
        let refused = read_capped(reqwest::blocking::get(answering(head, body)).unwrap(), cap).expect_err("one byte more");
        assert!(refused.to_string().contains("larger than 65536 bytes"), "{refused:#}");
    }

    /// An RPC answer that declares more than [`MAX_RPC_RESPONSE_BYTES`] is
    /// refused at once, before any of its body is read: the server here sends
    /// none and holds the connection open.
    #[test]
    fn an_answer_declaring_more_than_the_cap_is_refused_before_its_body() {
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}",
            MAX_RPC_RESPONSE_BYTES + 1
        );
        let proxy = RpcProxy::new(&answering(head, Vec::new()), 10, false, None).unwrap();
        let started = std::time::Instant::now();
        let refused = proxy.call_method("status", serde_json::json!([])).expect_err("refused");
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "refused without waiting for the body");
        assert!(refused.to_string().contains(&format!("declares {} bytes", MAX_RPC_RESPONSE_BYTES + 1)), "{refused:#}");
    }

    /// An ordinary answer is read and parsed.
    #[test]
    fn an_answer_within_the_cap_is_parsed() {
        let body = br#"{"result":"ok"}"#.to_vec();
        let head = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}", body.len());
        let proxy = RpcProxy::new(&answering(head, body), 10, false, None).unwrap();
        let answer = proxy.call_method("status", serde_json::json!([])).expect("parsed");
        assert_eq!(answer["result"], "ok");
    }
}
