//! NEAR AI connector for OutLayer — a model in a NEAR AI TEE, asked on the
//! caller's own NEAR AI key, with nothing readable outside the two enclaves.
//!
//! The key is the caller's secret: `NEARAI_API_KEY` in a row the call names
//! in `secrets_ref`.
//!
//! | `operation` | input | output |
//! |---|---|---|
//! | `enclave_key` | — | `{enclave_pubkey}`: the key requests are sealed to, for this connector and this caller |
//! | `ask` | `{sealed}`: the request, ECIES-sealed to the enclave key | `{receipt_digest, sealed}`: the receipt, ECIES-sealed to the request's `reply_pubkey`, and its sha256 |
//!
//! The sealed request is `{model, messages, max_tokens?, reply_pubkey}`. The coordinator relays and stores only envelopes. Inside
//! the enclave an `ask` opens the request, asks NEAR AI for the model's
//! attestation report for the sha256 of the exact request bytes — refusing
//! before anything is sent when the model has no NEAR-operated TEE — sends
//! the messages on the caller's key, checks the evidence (Intel TDX quote, its
//! binding to this request, NVIDIA's GPU verdict, the response signature) and
//! seals the receipt back.
//!
//! Once a request has opened and named a reply key, whatever happens next is
//! told to that key only: a refusal is sealed like an answer, every refusal
//! at one length, and the open output says no more than that there is one.
//!
//! A run comes directly on chain, as a meta-transaction, or over HTTPS, never
//! through a contract (`callers`): the key and the secret row are the
//! signer's, and a contract the signer transacts with could otherwise spend
//! the row's NEAR AI key on a request of its own.
//!
//! The network is the manifest's four hosts: NEAR AI (120 s a request), Intel
//! PCS and its CRL host, NVIDIA's attestation service. A caller asks for
//! 180 s of run time (`resource_limits.max_execution_seconds`).

mod eip191;
mod envelope;
mod evidence;
mod http;
mod intel;
mod model_call;
mod nearai;
mod nvidia;
mod receipt;
mod request;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use outlayer::env;
use receipt::{Outcome, Receipt};
use request::Request;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The manifest, embedded so the build's hash covers it: the connector id,
/// the outbound allowlist with NEAR AI's request time, and the `inbox`
/// encryption key.
#[cfg(target_family = "wasm")]
#[used]
#[link_section = "outlayer.manifest"]
static OUTLAYER_MANIFEST: [u8; include_bytes!("../manifest.json").len()] = *include_bytes!("../manifest.json");

/// Every operation, as the manifest lists them.
pub const OPERATIONS: &[&str] = &["enclave_key", "ask"];

/// Every field any operation reads. A field nobody reads is refused rather
/// than ignored: a caller who put the prompt beside `sealed` should hear
/// about it before it is stored in the clear with the call.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    operation: String,
    #[serde(default)]
    sealed: Option<String>,
}

#[derive(Serialize)]
struct Envelope {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<Value>,
    logs: Vec<Value>,
    operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// What an `ask` leaves outside the enclave.
#[derive(Serialize)]
struct Sealed {
    receipt_digest: String,
    sealed: String,
}

/// An `ask` that did not answer: the sentence the open output carries, and
/// the sealed receipt holding the reason when the request got far enough to
/// name a reply key.
struct Refusal {
    error: String,
    output: Option<Value>,
}

impl From<String> for Refusal {
    fn from(error: String) -> Self {
        Refusal { error, output: None }
    }
}

fn main() {
    let envelope = match serde_json::from_slice::<Input>(&env::input()) {
        Err(e) => Envelope {
            success: false,
            output: None,
            logs: Vec::new(),
            operation: String::new(),
            error: Some(format!("the input is not this connector's: {e}")),
        },
        Ok(input) => {
            let operation = input.operation.trim().to_string();
            match run(&operation, &input) {
                Ok(output) => Envelope { success: true, output: Some(output), logs: Vec::new(), operation, error: None },
                Err(refusal) => {
                    Envelope { success: false, output: refusal.output, logs: Vec::new(), operation, error: Some(refusal.error) }
                }
            }
        }
    };
    let _ = env::output_json(&envelope);
}

fn run(operation: &str, input: &Input) -> Result<Value, Refusal> {
    match operation {
        "enclave_key" => {
            if input.sealed.is_some() {
                return Err("`enclave_key` takes no input".to_string().into());
            }
            Ok(json!({ "enclave_pubkey": envelope::enclave_public_key()? }))
        }
        "ask" => {
            let sealed = input.sealed.as_deref().ok_or_else(|| "`ask` takes `sealed`: the request, sealed to `enclave_key`'s key".to_string())?;
            ask(sealed, unix_now())
        }
        other => Err(format!("{other:?} is not an operation of this connector ({})", OPERATIONS.join(", ")).into()),
    }
}

fn ask(sealed: &str, now: u64) -> Result<Value, Refusal> {
    // Until the request has opened and named a key to answer to, a refusal
    // can only be said in the open, and it says nothing of the request.
    let sealed = BASE64.decode(sealed.trim()).map_err(|_| "`sealed` is not base64".to_string())?;
    let request_bytes = envelope::open(&sealed)?;
    let reply_pubkey = reply_key(&request_bytes)?;

    let (receipt, refused) = match answer(&request_bytes, now) {
        Ok(outcome) => (Receipt::new(outcome, now)?, false),
        Err(reason) => (Receipt::refused(reason, now)?, true),
    };
    let bytes = serde_json::to_vec(&receipt).map_err(|e| format!("the receipt does not encode: {e}"))?;
    let output = Sealed { receipt_digest: sha256_hex(&bytes), sealed: BASE64.encode(envelope::seal(&reply_pubkey, &bytes)?) };
    let output = serde_json::to_value(output).map_err(|e| format!("the output does not encode: {e}"))?;
    match refused {
        false => Ok(output),
        true => Err(Refusal {
            error: "the request was not answered; the reason is in the receipt, sealed to its `reply_pubkey`".to_string(),
            output: Some(output),
        }),
    }
}

/// The key the answer is sealed to, read before anything else in the request
/// is judged, so every later refusal can be sealed to it.
fn reply_key(request_bytes: &[u8]) -> Result<Vec<u8>, String> {
    #[derive(Deserialize)]
    struct ReplyTo {
        reply_pubkey: String,
    }
    let reply_to: ReplyTo = serde_json::from_slice(request_bytes)
        .map_err(|_| "the sealed request is not a JSON object with a `reply_pubkey`".to_string())?;
    envelope::parse_pubkey(&reply_to.reply_pubkey)
}

/// The exchange with the model, without its hidden reasoning: reasoning
/// tokens count against `max_tokens` and the request's time, and a reasoning
/// model can spend all of both before it writes a word of the answer.
fn answer(request_bytes: &[u8], now: u64) -> Result<Outcome, String> {
    let request = Request::parse(request_bytes)?;
    let api = nearai::Client::from_env()?;
    let body = serde_json::to_vec(&json!({
        "model": request.model,
        "messages": request.messages,
        "max_tokens": request.max_tokens(),
        "stream": false,
        "chat_template_kwargs": {"enable_thinking": false},
    }))
    .map_err(|e| format!("the completion request does not encode: {e}"))?;

    let (call, response) = model_call::run(&api, &request.model, body, now)?;
    let text = serde_json::from_slice::<Value>(&response)
        .ok()
        .and_then(|v| v.pointer("/choices/0/message/content").and_then(Value::as_str).map(str::to_string))
        .ok_or_else(|| format!("{}'s completion carries no message text", request.model))?;
    Ok(Outcome::Answered { text, attested: call.attested(), call: Box::new(call) })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_operation_is_named_by_operation_and_nothing_else_rides_along() {
        let ask: Input = serde_json::from_str(r#"{"operation":"ask","sealed":"AA=="}"#).unwrap();
        assert_eq!(ask.operation, "ask");
        assert!(serde_json::from_str::<Input>(r#"{"op":"ask","sealed":"AA=="}"#).is_err(), "`op` is not the field");
        assert!(serde_json::from_str::<Input>(r#"{"operation":"ask","sealed":"AA==","prompt":"leak"}"#).is_err(), "a prompt beside `sealed` is refused");
    }

    /// Every operation the manifest lists is one `run` serves, each is
    /// described, and the enclave key is the project's.
    #[test]
    fn the_manifest_and_the_code_agree() {
        let manifest: Value = serde_json::from_str(include_str!("../manifest.json")).unwrap();
        let listed: Vec<&str> = manifest["operations"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(listed, OPERATIONS);
        let described: Vec<&str> = manifest["describe"]["operations"].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(described.len(), OPERATIONS.len());
        assert!(OPERATIONS.iter().all(|op| described.contains(op)));
        assert_eq!(manifest["connector_id"], "nearai");
        assert_eq!(manifest["encryption_keys"][0]["path"], "inbox");
        assert!(manifest["encryption_keys"][0].get("bind").is_none(), "the project's key: every version of the connector opens what was sealed to it");
        assert!(manifest.get("author_secrets").is_none(), "the only credential is the caller's: the row the call names");
        let nearai = manifest["capabilities"]["network"].as_array().unwrap().iter().find(|h| h["host"] == "cloud-api.near.ai").expect("NEAR AI's entry");
        assert_eq!(nearai["timeout_secs"], 120);
        assert_eq!(manifest["callers"], json!({"contract": "deny", "meta_tx": "allow"}), "no contract runs it on the signer's key and secret");
    }

    #[test]
    fn the_reply_key_is_read_before_the_rest_is_judged() {
        let (_, public) = ecies::utils::generate_keypair();
        let key = hex::encode(public.serialize_compressed());
        // Everything else about this request is wrong; the key still reads.
        let request = format!(r#"{{"model":7,"unknown":true,"reply_pubkey":"{key}"}}"#);
        assert_eq!(reply_key(request.as_bytes()).unwrap().len(), 33);
        assert!(reply_key(br#"{"model":"m"}"#).is_err());
        assert!(reply_key(b"not json").is_err());
    }

    /// A refusal after the request opened carries its reason only inside the
    /// sealed receipt.
    #[test]
    fn a_refused_request_keeps_its_reason_sealed() {
        let (secret, public) = ecies::utils::generate_keypair();
        let reply_pubkey = public.serialize_compressed();
        let reason = "deepseek-ai/Secret-Model has no NEAR-operated TEE attestation".to_string();
        let receipt = Receipt { format: receipt::FORMAT, issued_at: 1, salt: "00".into(), call_id: None, caller: None, outcome: Outcome::Refused { reason: reason.clone(), pad: String::new() } };
        let bytes = serde_json::to_vec(&receipt).unwrap();
        let sealed = envelope::seal(&reply_pubkey, &bytes).unwrap();
        let open: Value = serde_json::from_slice(&ecies::decrypt(&secret.serialize(), &sealed).unwrap()).unwrap();
        assert_eq!(open["outcome"], "refused");
        assert_eq!(open["reason"], reason);
        assert_eq!(open["format"], "outlayer-nearai-receipt/1");
    }
}
