//! What `ask` seals to the caller: the answer with everything the run can
//! prove about it, or the reason there is none.
//!
//! Outside the enclave only its sha256 is visible. The digest is in the run's
//! output, and the output's hash is in OutLayer's TDX quote for this call, so
//! a receipt anyone is later shown can be tied to this exact execution. The
//! random salt keeps the digest from confirming a guessed conversation.

use crate::model_call::ModelCall;
use serde::Serialize;

pub const FORMAT: &str = "outlayer-nearai-receipt/1";

#[derive(Debug, Serialize)]
pub struct Receipt {
    pub format: &'static str,
    pub issued_at: u64,
    pub salt: String,
    /// The OutLayer call this receipt came out of: `/attestations/by-call/{id}`.
    pub call_id: Option<String>,
    /// Who the run ran for: the payment-key owner over HTTPS, the signer on chain.
    pub caller: Option<String>,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    Answered {
        text: String,
        /// Whether all four checks of `call.evidence` held. The checks and
        /// the material they were made from are in `call`, for the caller to
        /// run again.
        attested: bool,
        call: Box<ModelCall>,
    },
    /// The request opened and was not answered. The reason is sealed with the
    /// rest: it may name the model, and NEAR AI's own words may say more.
    /// `pad` fills the receipt to one length, so the size of a sealed refusal
    /// does not tell one reason from another.
    Refused { reason: String, pad: String },
}

/// The length every refusal's receipt is filled to. The longest reasons are
/// NEAR AI's own words, kept to 300 characters where they are quoted whole.
const REFUSAL_BYTES: usize = 1024;

impl Receipt {
    /// A refusal, filled to [`REFUSAL_BYTES`] once encoded; a reason too long
    /// for that goes unpadded.
    pub fn refused(reason: String, now: u64) -> Result<Self, String> {
        let mut receipt = Receipt::new(Outcome::Refused { reason, pad: String::new() }, now)?;
        let bare = serde_json::to_vec(&receipt).map_err(|e| format!("the receipt does not encode: {e}"))?.len();
        if let Outcome::Refused { pad, .. } = &mut receipt.outcome {
            *pad = " ".repeat(REFUSAL_BYTES.saturating_sub(bare));
        }
        Ok(receipt)
    }

    pub fn new(outcome: Outcome, now: u64) -> Result<Self, String> {
        let mut salt = [0u8; 32];
        getrandom::getrandom(&mut salt).map_err(|e| format!("no randomness for the receipt's salt: {e}"))?;
        Ok(Receipt {
            format: FORMAT,
            issued_at: now,
            salt: hex::encode(salt),
            call_id: outlayer::env::var("OUTLAYER_CALL_ID").filter(|id| !id.is_empty()),
            caller: outlayer::env::signer_account_id(),
            outcome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_is_one_length() {
        let short = serde_json::to_vec(&Receipt::refused("no".into(), 1).unwrap()).unwrap();
        let long = serde_json::to_vec(&Receipt::refused("x".repeat(400), 1).unwrap()).unwrap();
        assert_eq!(short.len(), REFUSAL_BYTES);
        assert_eq!(long.len(), REFUSAL_BYTES);
        let over = serde_json::to_vec(&Receipt::refused("x".repeat(2000), 1).unwrap()).unwrap();
        assert!(over.len() > REFUSAL_BYTES, "a reason past the fill goes whole");
    }
}
