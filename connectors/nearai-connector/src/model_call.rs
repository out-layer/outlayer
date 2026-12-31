//! One exchange with a NEAR AI model, and the evidence for it.
//!
//! The request is built once. Its sha256 is the nonce the attestation report
//! is asked for, so the report — fetched BEFORE the request is sent — is
//! fresh for exactly these bytes. A model with no NEAR-operated report is
//! refused there, and the messages never leave the enclave.

use crate::evidence::{self, Evidence};
use crate::nearai::{Client, ResponseSignature, Tee};
use crate::sha256_hex;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ModelCall {
    pub model: String,
    /// The exact bytes, base64, so the caller can hash them again.
    pub request_body: String,
    pub response_body: String,
    pub request_sha256: String,
    pub response_sha256: String,
    pub signature: Option<ResponseSignature>,
    pub signature_error: Option<String>,
    pub evidence: Evidence,
}

impl ModelCall {
    /// Whether every check held: Intel's quote, its binding to this request,
    /// NVIDIA's GPU verdict, and the response signature from the attested key.
    ///
    /// Together they say that a genuine Intel TDX machine holding the signing
    /// key produced a report for exactly this request and signed exactly this
    /// answer, and that NVIDIA accepted GPU evidence taken for the same
    /// request. They do not say which software that machine runs: its
    /// measurements are in `evidence.attestation.info` and in the quote, and
    /// are compared with nothing here.
    pub fn attested(&self) -> bool {
        let checks = &self.evidence.checks;
        checks.quote.ok && checks.binding.ok && checks.gpu.ok && checks.signature.ok
    }
}

pub fn run(api: &Client, model: &str, body: Vec<u8>, now: u64) -> Result<(ModelCall, Vec<u8>), String> {
    let nonce = sha256_hex(&body);
    let reports = match api.attestation(model, &nonce)? {
        Tee::Attested(reports) => reports,
        Tee::NotAttested(reason) => {
            return Err(format!(
                "{model} has no NEAR-operated TEE attestation ({reason}), so nothing was sent. \
                 Choose a model NEAR AI serves from its own TEEs (owned_by \"nearai\" in /v1/models)"
            ));
        }
    };

    let exchange = api.chat(body)?;
    let signature = api.signature(&exchange.id, model);
    let evidence = evidence::collect(model, &nonce, reports, signature.as_ref().ok(), &exchange, now)?;

    let (signature, signature_error) = match signature {
        Ok(s) => (Some(s), None),
        Err(e) => (None, Some(e)),
    };
    let call = ModelCall {
        model: model.to_string(),
        request_body: BASE64.encode(&exchange.request),
        response_body: BASE64.encode(&exchange.response),
        request_sha256: sha256_hex(&exchange.request),
        response_sha256: sha256_hex(&exchange.response),
        signature,
        signature_error,
        evidence,
    };
    Ok((call, exchange.response))
}
