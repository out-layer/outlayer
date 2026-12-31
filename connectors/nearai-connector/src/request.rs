//! What the caller asks, once the enclave has opened it.

use serde::{Deserialize, Serialize};

/// All message text together. The request travels to NEAR AI in one body and
/// the answer must come back inside the manifest's 120 s for that host; this
/// is about 64 thousand tokens of input.
const MAX_MESSAGES_BYTES: usize = 256 * 1024;
const MAX_MESSAGES: usize = 64;
/// The default answer length. Completion is not streamed; the manifest gives
/// NEAR AI 120 s a request, and its fast models write about 45 tokens a
/// second.
const DEFAULT_MAX_TOKENS: u32 = 900;
const MAX_TOKENS: u32 = 1200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The answering model: canonical NEAR AI id, served from a NEAR-operated TEE.
    pub model: String,
    pub messages: Vec<Message>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    /// The caller's key the answer is sealed to (secp256k1, hex). `ask` reads
    /// it off the opened bytes before the request is judged, so that a
    /// refusal can be sealed to it; it is named here because every member is.
    #[allow(dead_code)]
    pub reply_pubkey: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

impl Request {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let request: Request = serde_json::from_slice(bytes).map_err(|e| format!("the sealed request does not read: {e}"))?;
        request.validate()?;
        Ok(request)
    }

    pub fn max_tokens(&self) -> u32 {
        self.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS)
    }

    fn validate(&self) -> Result<(), String> {
        if self.model.trim().is_empty() {
            return Err("no answering `model` named".to_string());
        }
        if self.messages.is_empty() {
            return Err("`messages` is empty".to_string());
        }
        if self.messages.len() > MAX_MESSAGES {
            return Err(format!("`messages` holds {}; at most {MAX_MESSAGES}", self.messages.len()));
        }
        let total: usize = self.messages.iter().map(|m| m.content.len()).sum();
        if total > MAX_MESSAGES_BYTES {
            return Err(format!("the messages hold {total} bytes of text; at most {MAX_MESSAGES_BYTES}"));
        }
        match self.messages.last() {
            Some(last) if last.role == Role::User && !last.content.trim().is_empty() => {}
            _ => return Err("the last message must be the user's, and not empty".to_string()),
        }
        if let Some(n) = self.max_tokens {
            if n == 0 || n > MAX_TOKENS {
                return Err(format!("`max_tokens` is {n}; it must be 1–{MAX_TOKENS}"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(extra: &str) -> String {
        format!(
            r#"{{"model":"deepseek-ai/DeepSeek-V4.1-Flash-1017","messages":[{{"role":"user","content":"hello"}}],"reply_pubkey":"02aa"{extra}}}"#
        )
    }

    #[test]
    fn a_plain_request_reads_with_the_default_length() {
        let r = Request::parse(request("").as_bytes()).unwrap();
        assert_eq!(r.max_tokens(), DEFAULT_MAX_TOKENS);
        assert_eq!(r.messages[0].role, Role::User);
    }

    #[test]
    fn an_unknown_member_is_refused_by_name() {
        let err = Request::parse(request(r#","temprature":1"#).as_bytes()).err().unwrap();
        assert!(err.contains("temprature"), "{err}");
        let nested = r#"{"model":"m","messages":[{"role":"user","content":"x","name":"n"}],"reply_pubkey":"02"}"#;
        assert!(Request::parse(nested.as_bytes()).err().unwrap().contains("name"));
    }

    #[test]
    fn the_conversation_ends_with_the_user() {
        let ends_with_assistant = r#"{"model":"m","messages":[{"role":"user","content":"x"},{"role":"assistant","content":"y"}],"reply_pubkey":"02"}"#;
        assert!(Request::parse(ends_with_assistant.as_bytes()).err().unwrap().contains("the user's"));
        let unknown_role = r#"{"model":"m","messages":[{"role":"tool","content":"x"}],"reply_pubkey":"02"}"#;
        assert!(Request::parse(unknown_role.as_bytes()).err().unwrap().contains("tool"));
        let empty = r#"{"model":"m","messages":[],"reply_pubkey":"02"}"#;
        assert!(Request::parse(empty.as_bytes()).err().unwrap().contains("empty"));
    }

    #[test]
    fn limits_are_stated() {
        assert!(Request::parse(request(r#","max_tokens":0"#).as_bytes()).err().unwrap().contains("1–1200"));
        assert!(Request::parse(request(r#","max_tokens":1201"#).as_bytes()).is_err());
        let big = "a".repeat(MAX_MESSAGES_BYTES + 1);
        let over = format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{big}"}}],"reply_pubkey":"02"}}"#);
        assert!(Request::parse(over.as_bytes()).err().unwrap().contains("at most 262144"));
    }
}
