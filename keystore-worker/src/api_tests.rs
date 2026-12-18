use super::*;

/// An approval's end an hour from this run's start: inside the window the
/// keystore takes votes in. One value per run, so a vote and its ballot agree.
#[cfg(test)]
fn open_until() -> u64 {
    static OPEN_UNTIL: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600
    });
    *OPEN_UNTIL
}

#[cfg(test)]
mod wallet_sign_tests {
    use super::*;
    use shared_tee_helpers::wallet_policy::{self, Op};

    // --- Domain separation: sign_message recipient is a default-DENY allowlist -----

    /// A freeze we cannot read is not an absence of one.
    ///
    /// `frozen` is the only field of the policy readable WITHOUT decryption,
    /// and it is the controller's hard stop — the one setting whose whole
    /// purpose is to halt a wallet that is doing something its owner does not
    /// want. It was read with `unwrap_or(false)`: a value we could not parse
    /// became "not frozen", which is the single worst direction to default
    /// anywhere in the keystore.
    ///
    /// Unreachable today — the contract types it `bool` and always serializes
    /// it — and that is exactly why it would have gone unnoticed on the day a
    /// contract upgrade changed the shape. Absent stays false, because a policy
    /// written before the field existed was never frozen; present-and-unreadable
    /// refuses.
    /// The JSON an `ApiError` actually serialises to.
    fn read_json_body(response: axum::response::Response) -> serde_json::Value {
        let bytes = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(axum::body::to_bytes(response.into_body(), 64 * 1024))
            .expect("body");
        serde_json::from_slice(&bytes).expect("json")
    }

    /// An account that does not exist yet is a fact, not an outage.
    ///
    /// A NEAR implicit account is created by its FIRST INCOMING TRANSFER. Until
    /// then there is no account and no access key, and `query_access_key`
    /// answers "does not exist while viewing" — the chain telling us about the
    /// account, not failing to tell us anything.
    ///
    /// It used to arrive as `InternalError`, which the coordinator forwards as
    /// `503` with a `Retry-After`: come back in five seconds, about a condition
    /// that never clears on its own and that the caller fixes in thirty by
    /// sending NEAR. It is also the FIRST thing a new wallet does, so it was
    /// the first thing a new user saw.
    #[test]
    fn an_account_that_was_never_funded_is_not_reported_as_our_outage() {
        // Captured from testnet RPC, `view_access_key` on a derived address
        // nobody has funded. The chain answers inside `result`, not as a
        // JSON-RPC error, which is why nothing above noticed it was an answer.
        assert!(rpc_error_is_about_the_signer(
            "Failed to query access key: access key ed25519:9dj5Xz1 does not exist while viewing"
        ));
        for fact in [
            "UNKNOWN_ACCOUNT",
            "UNKNOWN_ACCESS_KEY",
            "account doesn't exist",
            "account 7f7ab400 does not exist",
            "Access key does not exist",
        ] {
            assert!(rpc_error_is_about_the_signer(fact), "not recognised: {fact}");
        }

        // And a bare absence that is about something ELSE is not a fact about
        // the account. This is the direction that costs: a node which has
        // garbage-collected a block, or a call to a method nobody implements,
        // would otherwise tell a caller with a funded wallet that their
        // account is not on the network — a node's condition delivered as the
        // caller's fault, which is the mistake this whole change is about.
        for elsewhere in [
            "block does not exist",
            "the requested method does not exist",
            "shard does not exist on this node",
            "contract method doesn't exist",
        ] {
            assert!(
                !rpc_error_is_about_the_signer(elsewhere),
                "a condition of the NODE was read as a fact about the account: {elsewhere}"
            );
        }

        // A node that did not answer is OURS, stays a 500, and stays
        // retryable. Reading one of these as the caller's problem would tell
        // somebody to fund an account that is already funded.
        for outage in [
            "error sending request for url (https://rpc.testnet.fastnear.com/)",
            "operation timed out",
            "connection closed before message completed",
            "503 Service Temporarily Unavailable",
        ] {
            assert!(
                !rpc_error_is_about_the_signer(outage),
                "an outage was read as a fact about the account: {outage}"
            );
        }
    }

    /// The signing path actually USES the classifier, and prints the cause.
    ///
    /// The two tests around this one cover a pure function and a response
    /// shape; neither touches the call site, and both stayed green when the
    /// branch there was deleted. What is worth pinning is the WIRING: that the
    /// one place which queries an access key before signing asks whether the
    /// failure is about the account, and formats the error chain rather than
    /// its outermost context.
    ///
    /// Read out of the source because the alternative is a live NEAR node and
    /// an account nobody has funded.
    #[test]
    fn the_signing_path_asks_whether_the_failure_is_about_the_account() {
        let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/api.rs"))
            .expect("cannot read api.rs");
        let at = src
            .find(".query_access_key(&signer_id_str, &public_key)")
            .expect("the access-key query this guard follows is gone");
        let end = at + src[at..].find("\n    // Always rpc_nonce").expect("unterminated arm");
        let arm = &src[at..end];

        assert!(
            arm.contains("rpc_error_is_about_the_signer"),
            "the signing path no longer distinguishes an account that does not exist from a \
             node that did not answer, so a caller who has simply not funded their wallet is \
             told our service is down and to retry: {arm}"
        );
        assert!(
            arm.contains("ApiError::ChainRefused"),
            "the terminal case no longer has its own error, so it will be forwarded as a \
             transient 503: {arm}"
        );
        assert!(
            arm.contains("{e:#}"),
            "the error is formatted with `{{e}}` again, which prints only the outermost \
             context — the reason this failure read as `Failed to query access key: Failed to \
             query access key` and named nothing: {arm}"
        );
        assert!(
            arm.contains("signer_id_str") && arm.contains("not visible on the network"),
            "the refusal no longer names the account, or no longer states the chain's answer \
             about it: {arm}"
        );

        // AND it promises nothing — checked against the sentence the code
        // actually sends, not against a copy of it written in a test.
        //
        // That distinction is the whole value here: the assertion below lived
        // in a test that built its own `ChainRefused` string, so editing the
        // REAL message to promise a remedy changed nothing and everything
        // stayed green. `view_access_key` answers with the same bytes for an
        // account that has never been used and for one that exists carrying a
        // different key, so any remedy named here is a guess presented as an
        // instruction.
        for promise in ["send NEAR", "top up", "fund it", "will work"] {
            assert!(
                !arm.contains(promise),
                "the refusal promises `{promise}`. The chain's answer does not distinguish an \
                 account that has never been used from one that exists with another key, so \
                 this advice is right at most half the time: {arm}"
            );
        }
        assert!(
            arm.contains("Retrying will not"),
            "the refusal no longer says it is terminal, so a client will treat it as worth \
             repeating: {arm}"
        );
    }

    /// The refusal states the chain's answer and stops there.
    ///
    /// It must NOT promise a remedy. `view_access_key` returns a byte-identical
    /// "does not exist while viewing" for an account that has never been used
    /// and for one that exists with a different key on it — verified against
    /// testnet, both strings the same — so "send NEAR and the call will work"
    /// would be true in one case and false in the other, and we cannot tell
    /// which from here.
    #[test]
    fn the_refusal_states_the_answer_and_promises_nothing() {
        let addr = "7f7ab40018902d4a3d07d5040bb94cbcaeac13096be3c312423e96f37108f56f";
        let err = ApiError::ChainRefused(format!(
            "the account {addr} is not visible on the network, so there is no key to sign \
             with. Most often that means it has never taken part in a transaction. Retrying \
             will not change it — the chain answered, and this is its answer."
        ));
        let response = axum::response::IntoResponse::into_response(err);
        assert_eq!(
            response.status(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "a fact the chain stated must not be a 500 the coordinator turns into a 503"
        );

        let body = read_json_body(response);
        let text = body["error"].as_str().unwrap_or_default().to_string();
        assert!(text.contains(addr), "the refusal does not name the account: {body}");
        assert!(
            text.contains("Retrying will not"),
            "the refusal does not say it is terminal: {text}"
        );
        for promise in ["send NEAR", "top up", "fund"] {
            assert!(
                !text.contains(promise),
                "the refusal promises `{promise}`, which the chain's answer does not support: \
                 the same answer comes back for an account that exists with another key"
            );
        }

        // The vault's 402 is untouched — a different account with a different
        // remedy, and it keeps its own status.
        let vault = axum::response::IntoResponse::into_response(ApiError::PaymentRequired(
            "vault is short".to_string(),
        ));
        assert_eq!(vault.status(), axum::http::StatusCode::PAYMENT_REQUIRED);
    }

    #[test]
    fn a_freeze_we_cannot_read_is_not_read_as_unfrozen() {
        // The reading, extracted exactly as `load_wallet_policy` performs it.
        fn freeze_state(view: &serde_json::Value) -> Result<bool, &'static str> {
            match view.get("frozen") {
                Some(v) => v.as_bool().ok_or("unreadable"),
                None => Ok(false),
            }
        }

        assert_eq!(freeze_state(&serde_json::json!({ "frozen": true })), Ok(true));
        assert_eq!(freeze_state(&serde_json::json!({ "frozen": false })), Ok(false));

        // A policy that predates the field was never frozen.
        assert_eq!(freeze_state(&serde_json::json!({ "encrypted_data": "..." })), Ok(false));

        // Every shape that is not a boolean refuses. `"false"` is the one that
        // matters: a contract that started serializing the flag as a string
        // would, under the old reading, have unfrozen every frozen wallet at
        // once — and `"true"` would have done it too.
        for wrong in [
            serde_json::json!({ "frozen": "true" }),
            serde_json::json!({ "frozen": "false" }),
            serde_json::json!({ "frozen": 1 }),
            serde_json::json!({ "frozen": 0 }),
            serde_json::json!({ "frozen": null }),
            serde_json::json!({ "frozen": {} }),
        ] {
            assert_eq!(
                freeze_state(&wrong),
                Err("unreadable"),
                "a freeze state of {wrong} was answered instead of refused"
            );
        }

        // And the reading this test mirrors is the one that ships.
        let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/api.rs"))
            .expect("cannot read api.rs");
        // Bounded by the statement itself, not by a fixed width: a comment
        // added above the code would push what this looks for out of a window,
        // and a slice past the end of the file panics instead of failing with
        // the sentence that says what regressed.
        let at = src
            .find("let frozen = match policy_view.get(\"frozen\")")
            .expect("the freeze read this test follows is gone");
        let end = at + src[at..].find("\n    };").expect("unterminated freeze read");
        let block = &src[at..end];
        assert!(
            !block.contains(".and_then(|v| v.as_bool())\n        .unwrap_or(false)"),
            "the freeze flag defaults again"
        );
        assert!(
            block.contains("as_bool().ok_or_else"),
            "the freeze flag is no longer read fallibly"
        );
    }

    #[test]
    fn sign_message_recipient_allowlist_is_default_deny() {
        use serde_json::json;
        let parse = |v: serde_json::Value| -> wallet_policy::Policy {
            serde_json::from_value(v).expect("policy parse")
        };

        // No policy → single-sig wallet, unrestricted.
        assert!(sign_message_recipient_allowed(None, "intents.near"));

        // Policy present but no allowed_recipients → deny EVERYTHING (incl. would-be auth).
        let bare = parse(json!({ "capabilities": { "sign_message": { "allowed": true } } }));
        assert!(!sign_message_recipient_allowed(Some(&bare), "auth.app.near"));
        assert!(!sign_message_recipient_allowed(Some(&bare), "intents.near"));

        // Only explicitly-listed recipients are allowed; a fund-moving verifier that is
        // NOT listed is refused (the blocklist gap the allowlist closes).
        let listed = parse(json!({
            "capabilities": { "sign_message": { "allowed_recipients": ["auth.app.near"] } }
        }));
        assert!(sign_message_recipient_allowed(Some(&listed), "auth.app.near"));
        assert!(!sign_message_recipient_allowed(Some(&listed), "intents.near"));
        assert!(!sign_message_recipient_allowed(Some(&listed), "some-dex.near")); // unnamed verifier
        assert!(!sign_message_recipient_allowed(Some(&listed), "auth.app.near.evil")); // no substring match
    }

    #[test]
    fn evm_chains_share_one_canonical_seed() {
        // "One EVM address across all chains" reduces to: every EVM
        // chain name maps to the SAME derivation seed (long names and
        // 1Click short aliases alike), while non-EVM chains stay
        // distinct. Address == f(seed), so equal seeds ⇒ equal address.
        let id = "abc-123";
        let evm = [
            "ethereum", "eth", "polygon", "pol", "matic", "base", "arbitrum", "arb", "optimism",
            "op", "bsc", "avalanche", "avax", "hyperevm", "hood",
        ];
        let canonical = wallet_seed(id, "ethereum");
        assert_eq!(canonical, format!("wallet:{}:evm", id));
        for c in evm {
            assert!(is_evm_chain(c), "{c} must be recognized as EVM");
            assert_eq!(wallet_seed(id, c), canonical, "{c} must share the canonical EVM seed");
        }
        // Non-EVM keep their own per-chain seed (distinct curve/key).
        assert_eq!(wallet_seed(id, "near"), format!("wallet:{}:near", id));
        assert_eq!(wallet_seed(id, "solana"), format!("wallet:{}:solana", id));
        assert!(!is_evm_chain("near") && !is_evm_chain("solana"));
    }

    #[test]
    fn a_sub_key_is_its_own_key_under_its_own_root() {
        // Two paths are two keys, no path is the wallet's own, and the seed
        // does not depend on which EVM name was asked for. Address == f(seed),
        // so this is the isolation argument for sub-keys.
        let id = "abc-123";
        let trading = subkey_seed(id, "connector.hl.trading");
        assert_eq!(trading, "subkey:abc-123:evm:connector.hl.trading");
        assert_ne!(subkey_seed(id, "connector.hl.bridge"), trading);
        assert_ne!(trading, wallet_seed(id, "base"));
        assert_ne!(trading, wallet_seed(id, "hyperevm"));
    }

    #[test]
    fn no_exportable_seed_can_name_a_signing_key() {
        // `/wallet/derive-ephemeral-key` hands out PRIVATE keys for seeds it
        // builds as `wallet:{id}:{chain}:{sub_path}` from two request strings.
        // Both curves derive from the same HMAC input, so any signing seed that
        // endpoint could spell would be a signing key it could export. The
        // invariant every key family must keep: signing seeds are either two
        // segments under `wallet:` (which the exporter cannot spell — it needs
        // a non-empty third) or live under a root that is not `wallet:`.
        let id = "abc-123";
        let exportable = |chain: &str, sub: &str| format!("wallet:{id}:{chain}:{sub}");
        let signing = [
            wallet_seed(id, "near"),
            wallet_seed(id, "solana"),
            wallet_seed(id, "ethereum"),
            wallet_seed(id, "hyperevm"),
            subkey_seed(id, "connector.hl.trading"),
            subkey_seed(id, "0"),
            // The other seeds this keystore signs with: the VRF key and a
            // vault's TEE key (`mpc_ckd.rs`).
            "vrf-key".to_string(),
            format!("outlayer.near:{}", "vault.alice.near"),
            // The TEE key of a wallet contract (`custody.rs`).
            shared_tee_helpers::custody_core::keys::tee_key_seed(id),
            // The key a wallet contract's policy is filed under and signed with.
            policy_seeds(PolicyOf::WalletContract, id).signing,
        ];
        // The strings an attacker holding the exporter would try, including
        // the ones that spell a sub-key path verbatim.
        let attempts = [
            ("evm", "connector.hl.trading"),
            ("evm", "0"),
            ("near", "check:0"),
            ("near:check", "0"),
            ("ethereum", "connector.hl.trading"),
            ("evm:connector.hl.trading", ""),
            ("", "evm:connector.hl.trading"),
            ("subkey", "evm:connector.hl.trading"),
        ];
        for (chain, sub) in attempts {
            let spelled = exportable(chain, sub);
            for s in &signing {
                assert_ne!(&spelled, s, "exporter input ({chain:?}, {sub:?}) reaches a signing key");
            }
        }
        for s in &signing {
            // The exporter's output always starts with `wallet:` and always has
            // at least three `:`-separated segments after the root.
            let under_wallet_root = s.starts_with("wallet:");
            let two_segments = s.matches(':').count() == 2;
            assert!(
                !under_wallet_root || two_segments,
                "{s} is a wallet seed with a third segment — the exporter can spell it"
            );
        }
    }

    #[test]
    fn a_wallet_id_with_a_colon_is_refused_before_it_can_shift_a_seed() {
        // Wallet `a:evm`'s NEAR seed would be `wallet:a:evm:near` — exactly the
        // exporter's string for (a, evm, near). The id is refused instead.
        assert_eq!(wallet_seed("a:evm", "near"), "wallet:a:evm:near");
        assert!(validate_wallet_id("a:evm").is_err());
        assert!(validate_wallet_id("").is_err());
        assert!(validate_wallet_id("9c3c9e10-1c1f-4f5e-9c4a-1d7b9a8f3c20").is_ok());
    }

    #[test]
    fn a_sub_path_has_exactly_one_shape() {
        assert_eq!(validate_sub_path(None).unwrap(), None);
        assert_eq!(validate_sub_path(Some("")).unwrap(), None);
        assert_eq!(validate_sub_path(Some("connector.hl.trading")).unwrap(), Some("connector.hl.trading"));
        assert_eq!(validate_sub_path(Some("0")).unwrap(), Some("0"));
        assert_eq!(validate_sub_path(Some(&"a".repeat(64))).unwrap().map(str::len), Some(64));
        for bad in [
            ".leading-dot",
            "-leading-dash",
            "Upper",
            "with:colon",
            "with space",
            "unicode-ё",
            &"a".repeat(65),
        ] {
            assert!(validate_sub_path(Some(bad)).is_err(), "{bad:?} must be refused");
        }
    }

    // --- Built: the withdraw artifact is constructed FROM the op fields ------------

    #[test]
    fn built_withdraw_message_native_binds_op_fields() {
        let msg = build_withdraw_intent_message(
            "signer.near",
            "alice.near",
            "1000000000000000000000000",
            "near",
            "2026-06-04T12:05:00.000Z",
        );
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(v["signer_id"], "signer.near");
        assert_eq!(v["deadline"], "2026-06-04T12:05:00.000Z");
        assert_eq!(v["intents"][0]["intent"], "native_withdraw");
        assert_eq!(v["intents"][0]["receiver_id"], "alice.near");
        assert_eq!(v["intents"][0]["amount"], "1000000000000000000000000");
    }

    #[test]
    fn built_withdraw_message_ft_uses_ft_withdraw_unprefixed_token() {
        // FT withdrawal OUT → `ft_withdraw` intent with the UNPREFIXED token contract.
        let msg = build_withdraw_intent_message(
            "signer.near",
            "alice.near",
            "1000000",
            "nep141:usdt.tether-token.near",
            "2026-06-04T12:05:00.000Z",
        );
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(v["intents"][0]["intent"], "ft_withdraw");
        assert_eq!(v["intents"][0]["token"], "usdt.tether-token.near"); // prefix stripped
        assert_eq!(v["intents"][0]["receiver_id"], "alice.near");
        assert_eq!(v["intents"][0]["amount"], "1000000");
        // No `tokens` map on ft_withdraw.
        assert!(v["intents"][0]["tokens"].is_null());

        // Bare contract id passes through unchanged.
        let msg2 = build_withdraw_intent_message(
            "signer.near",
            "alice.near",
            "5",
            "usdt.near",
            "2026-06-04T12:05:00.000Z",
        );
        let v2: serde_json::Value = serde_json::from_str(&msg2).unwrap();
        assert_eq!(v2["intents"][0]["intent"], "ft_withdraw");
        assert_eq!(v2["intents"][0]["token"], "usdt.near");
    }

    #[test]
    fn built_transfer_message_is_internal_transfer_prefixed_tokens_map() {
        // Internal intents transfer → defuse `transfer` intent: funds stay inside intents.near,
        // credited to receiver_id. `tokens` is a PREFIXED map (unlike ft_withdraw).
        let msg = build_transfer_intent_message(
            "signer.near",
            "partner.near",
            "1000000",
            "nep141:usdt.tether-token.near",
            "2026-06-04T12:05:00.000Z",
        );
        let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(v["signer_id"], "signer.near");
        assert_eq!(v["deadline"], "2026-06-04T12:05:00.000Z");
        assert_eq!(v["intents"][0]["intent"], "transfer");
        assert_eq!(v["intents"][0]["receiver_id"], "partner.near");
        assert_eq!(v["intents"][0]["tokens"]["nep141:usdt.tether-token.near"], "1000000");
        // It is NOT a withdrawal — no ft_withdraw/native_withdraw, no bare `token`/`amount`.
        assert!(v["intents"][0]["token"].is_null());
        assert!(v["intents"][0]["amount"].is_null());

        // Bare contract id is normalized to the prefixed asset id.
        let msg2 = build_transfer_intent_message(
            "signer.near",
            "950c134e8e7b2e2a1c0f3d4b5a6978a0b1c2d3e4f5061728394a5b6c7d8e9f001",
            "5",
            "usdt.near",
            "2026-06-04T12:05:00.000Z",
        );
        let v2: serde_json::Value = serde_json::from_str(&msg2).unwrap();
        assert_eq!(v2["intents"][0]["tokens"]["nep141:usdt.near"], "5");
    }

    /// The defuse `storage_deposit` intent, byte for byte: its field names are the
    /// contract's (`deposit_for_account_id`, not `account_id`), and nothing else rides
    /// in the intent.
    #[test]
    fn built_storage_deposit_message_is_the_defuse_intent() {
        let msg = build_storage_deposit_intent_message(
            "signer.near",
            "usdc.near",
            "fresh.near",
            "1250000000000000000000",
            "2026-11-07T12:05:00.000Z",
        );
        assert_eq!(
            msg,
            r#"{"deadline":"2026-11-07T12:05:00.000Z","intents":[{"amount":"1250000000000000000000","contract_id":"usdc.near","deposit_for_account_id":"fresh.near","intent":"storage_deposit"}],"signer_id":"signer.near"}"#
        );
    }

    /// SECURITY: a Trusted artifact is signed as one plain transfer of the op's own
    /// token and amount from this wallet, or not at all — an `add_public_key` in it
    /// least of all. And `sign_trusted` asks before it signs.
    #[test]
    fn a_trusted_artifact_is_signed_only_as_the_ops_own_transfer() {
        let op = Op::Swap {
            token_in: "nep141:usdc.near".into(),
            amount_in: "100".into(),
            token_out: "nep141:wrap.near".into(),
            min_out: "1".into(),
        };
        let msg = |intents: serde_json::Value, signer: &str| {
            serde_json::json!({"signer_id": signer, "deadline": "2026-11-08T12:00:00Z", "intents": intents}).to_string()
        };
        let transfer = serde_json::json!([{"intent":"transfer","receiver_id":"dep.near","tokens":{"nep141:usdc.near":"100"}}]);
        assert!(trusted_artifact_refusal(&msg(transfer.clone(), "me"), &op, "me").is_ok());
        for (why, m) in [
            ("add_public_key", msg(serde_json::json!([{"intent":"add_public_key","public_key":"ed25519:x"}]), "me")),
            ("another signer", msg(transfer.clone(), "them")),
            ("more than the op", msg(serde_json::json!([{"intent":"transfer","receiver_id":"dep.near","tokens":{"nep141:usdc.near":"101"}}]), "me")),
            ("another token", msg(serde_json::json!([{"intent":"transfer","receiver_id":"dep.near","tokens":{"nep141:btc.near":"100"}}]), "me")),
            ("not JSON", "transfer 100".to_string()),
        ] {
            match trusted_artifact_refusal(&m, &op, "me") {
                Err(ApiError::Forbidden(text)) => assert!(text.contains("trusted op artifact refused"), "{text}"),
                other => panic!("{why} would be signed: {:?}", other.err().map(|e| format!("{e:?}"))),
            }
        }
        // A spend from the confidential balance: the unshield 1Click generated on
        // mainnet names USDC as its IMT token on the confidential chain.
        let usdc = "nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1";
        let unshield = Op::Confidential {
            flow: "unshield".into(), to: None, amount: "100000".into(), token: usdc.into(),
            chain: None, token_out: None, min_amount_out: None,
        };
        let imt = |treasury: &str| {
            msg(serde_json::json!([{"intent":"transfer","receiver_id":"dep.near",
                "tokens":{format!("imt:{treasury}:{usdc}"):"100000"}}]), "me")
        };
        assert!(trusted_artifact_refusal(&imt("51e8f94d77b5e90dc9852ca6113771e11e8382ce69473a75e313e41665de7cbe"), &unshield, "me").is_ok());
        assert!(matches!(
            trusted_artifact_refusal(&imt("0000000000000000000000000000000000000000000000000000000000000000"), &unshield, "me"),
            Err(ApiError::Forbidden(_))
        ), "another treasury's token would be signed");
        // The confidential balance leaves only under an op the `confidential`
        // capability judged: never under a swap.
        let swap_usdc = Op::Swap {
            token_in: usdc.into(), amount_in: "100000".into(), token_out: "nep141:wrap.near".into(), min_out: "1".into(),
        };
        assert!(matches!(
            trusted_artifact_refusal(&imt("51e8f94d77b5e90dc9852ca6113771e11e8382ce69473a75e313e41665de7cbe"), &swap_usdc, "me"),
            Err(ApiError::Forbidden(_))
        ), "a swap would spend the confidential balance");

        let src = include_str!("api.rs");
        let body = &src[src.find("async fn sign_trusted(").expect("sign_trusted")..];
        let before_signing = &body[..body.find("sign_nep413(").expect("signs")];
        assert!(before_signing.contains("trusted_artifact_refusal(message, &req.op, &signer)?"),
            "sign_trusted no longer holds the artifact to the op before signing");
    }

    /// SECURITY: the gate-only exemption lets a deposit quote through the policy;
    /// signing it is refused, so the exemption is never a way to a real call. And
    /// `sign_built` asks before it builds a call transaction.
    #[test]
    fn a_gate_only_intents_call_is_never_signed() {
        for to in ["intents.near", "intents.far", "INTENTS.NEAR"] {
            assert!(
                matches!(refuse_gate_only_call(to, "cross_chain_deposit"), Err(ApiError::Forbidden(_))),
                "{to} cross_chain_deposit would be signed"
            );
        }
        assert!(refuse_gate_only_call("intents.near", "ft_withdraw").is_ok(), "the policy, not this, refuses real methods");
        assert!(refuse_gate_only_call("usdc.near", "cross_chain_deposit").is_ok());
        let src = include_str!("api.rs");
        let body = &src[src.find("async fn sign_built(").expect("sign_built")..];
        let call_arm = &body[body.find("Op::Call {").expect("the Op::Call arm")..];
        let call_arm = &call_arm[..call_arm.find("sign_near_transaction(").expect("signs a transaction")];
        assert!(call_arm.contains("refuse_gate_only_call(to, method)?"), "sign_built no longer refuses a gate-only call before signing");
    }

    /// The wNEAR a storage deposit spends is never refunded to the wallet, so the
    /// keystore signs only the contract's minimum, for an account with no storage.
    #[test]
    fn a_storage_deposit_is_signed_only_when_it_loses_nothing() {
        let bounds = serde_json::json!({"min": "1250000000000000000000", "max": "1250000000000000000000"});
        let none = serde_json::Value::Null;
        let ok = storage_deposit_loses_nothing("usdc.near", "fresh.near", "1250000000000000000000", &bounds, &none);
        assert!(ok.is_ok());

        for amount in ["1249999999999999999999", "1"] {
            match storage_deposit_loses_nothing("usdc.near", "fresh.near", amount, &bounds, &none) {
                Err(ApiError::BadRequest(m)) => assert!(m.contains("is 1250000000000000000000 yoctoNEAR"), "{m}"),
                other => panic!("amount {amount} was not refused: {:?}", other.err().map(|e| format!("{e:?}"))),
            }
        }

        let registered = serde_json::json!({"total": "1250000000000000000000", "available": "0"});
        match storage_deposit_loses_nothing("usdc.near", "fresh.near", "1250000000000000000000", &bounds, &registered) {
            Err(ApiError::BadRequest(m)) => assert!(m.contains("already registered"), "{m}"),
            other => panic!("a registered account was not refused: {:?}", other.err().map(|e| format!("{e:?}"))),
        }

        // The contract is the caller's: a minimum above the ceiling, or of zero, is
        // refused whatever the contract answers, even when the op matches it.
        let greedy = serde_json::json!({"min": "1000000000000000000000000000"});
        match storage_deposit_loses_nothing("mine.near", "fresh.near", "1000000000000000000000000000", &greedy, &none) {
            Err(ApiError::BadRequest(m)) => assert!(m.contains("above the"), "{m}"),
            other => panic!("a deposit above the ceiling was not refused: {:?}", other.err().map(|e| format!("{e:?}"))),
        }
        let free = serde_json::json!({"min": "0"});
        assert!(matches!(
            storage_deposit_loses_nothing("usdc.near", "fresh.near", "0", &free, &none),
            Err(ApiError::BadRequest(_))
        ));

        // A contract that answers no minimum is not a contract we can pay safely.
        let odd = serde_json::json!({"max": "1"});
        assert!(matches!(
            storage_deposit_loses_nothing("usdc.near", "fresh.near", "1", &odd, &none),
            Err(ApiError::InternalError(_))
        ));
    }

    #[test]
    fn iso8601_matches_known_timestamps() {
        assert_eq!(unix_to_iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(unix_to_iso8601(1_700_000_000), "2023-11-14T22:13:20.000Z");
    }

    // --- Approval binding: a substituted op cannot reuse genuine approvals ---------
    //
    // The keystore derives request_hash from the canonical op and the approvers sign
    // `approve:{id}:{wallet_pubkey}:{request_hash}:{valid_until}` (see `approval_vote_message`). If any
    // op field is substituted, request_hash changes, so a signature collected for the
    // original op fails to verify against the substituted op's message — the binding is
    // automatic. The `sign_vote` helper below exercises this substitution/domain-separation
    // property with a simplified message; the wallet-pubkey binding is covered separately by
    // `approval_message_is_wallet_bound_no_cross_wallet_replay`.

    fn sign_vote(
        verb: &str,
        signing_key: &ed25519_dalek::SigningKey,
        approval_id: &str,
        request_hash: &str,
        recipient: &str,
    ) -> (String, String, String) {
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};
        let message = format!("{}:{}:{}", verb, approval_id, request_hash);
        let nonce = [7u8; 32];
        let payload = Nep413Payload {
            message,
            nonce,
            recipient: recipient.to_string(),
            callback_url: None,
        };
        let payload_bytes = borsh::to_vec(&payload).unwrap();
        let mut to_hash = Vec::with_capacity(4 + payload_bytes.len());
        to_hash.extend_from_slice(&NEP413_TAG.to_le_bytes());
        to_hash.extend_from_slice(&payload_bytes);
        let hash = Sha256::digest(&to_hash);
        let sig = signing_key.sign(&hash);
        (
            base64::encode(sig.to_bytes()),
            format!("ed25519:{}", bs58::encode(signing_key.verifying_key().to_bytes()).into_string()),
            base64::encode(nonce),
        )
    }

    /// A wallet whose access key is ml-dsa-65 signs NEP-413 like any other, and
    /// the message, nonce and recipient bind its signature the same way.
    #[test]
    fn an_ml_dsa_wallet_signature_is_verified_and_bound_like_an_ed25519_one() {
        use near_crypto::{KeyType, SecretKey, Signature};
        let sk = SecretKey::from_random(KeyType::MLDSA65);
        let pubkey = sk.public_key().to_string();
        assert!(pubkey.starts_with("ml-dsa-65:"), "{}", &pubkey[..12]);
        let nonce = base64::encode([7u8; 32]);
        let (msg, recipient) = ("Update Outlayer secrets for a.near:gmail\nkeys:GMAIL_POLICY", "keystore.outlayer.near");
        let (digest, tagged) = nep413_digest(msg, &nonce, recipient).unwrap();

        let raw = |sig: &Signature| match sig {
            Signature::MLDSA65(s) => base64::encode(s.as_ref()),
            _ => unreachable!(),
        };
        let over_digest = sk.sign(&digest);
        // As a wallet gives it (base64 of the raw bytes), and in canonical form.
        assert!(verify_near_signature(msg, &raw(&over_digest), &pubkey, &nonce, recipient).is_ok());
        assert!(verify_near_signature(msg, &over_digest.to_string(), &pubkey, &nonce, recipient).is_ok());
        // A signer that leaves the hashing to ml-dsa signed the same payload.
        assert!(verify_near_signature(msg, &raw(&sk.sign(&tagged)), &pubkey, &nonce, recipient).is_ok());

        // Another message, nonce or recipient is another payload.
        assert!(verify_near_signature("Update Outlayer secrets for a.near:gmail\nkeys:OTHER", &raw(&over_digest), &pubkey, &nonce, recipient).is_err());
        assert!(verify_near_signature(msg, &raw(&over_digest), &pubkey, &base64::encode([8u8; 32]), recipient).is_err());
        assert!(verify_near_signature(msg, &raw(&over_digest), &pubkey, &nonce, "elsewhere.near").is_err());
        // Another key does not verify it.
        let other = SecretKey::from_random(KeyType::MLDSA65).public_key().to_string();
        assert!(verify_near_signature(msg, &raw(&over_digest), &other, &nonce, recipient).is_err());
    }

    /// What an attacker can put in the three fields they control. None of it
    /// verifies, and none of it panics: every case is a refusal.
    #[test]
    fn nothing_an_attacker_can_type_into_key_or_signature_verifies() {
        use near_crypto::{KeyType, SecretKey, Signature};
        let nonce = base64::encode([3u8; 32]);
        let (msg, recipient) = ("Update Outlayer secrets for victim.near:gmail\nkeys:GMAIL_POLICY", "keystore.outlayer.near");
        let (digest, _) = nep413_digest(msg, &nonce, recipient).unwrap();
        let pq = SecretKey::from_random(KeyType::MLDSA65);
        let pq_pub = pq.public_key().to_string();
        let good = match pq.sign(&digest) { Signature::MLDSA65(s) => s.as_ref().to_vec(), _ => unreachable!() };
        let ed = SecretKey::from_random(KeyType::ED25519);
        let ed_pub = ed.public_key().to_string();

        let refused = |sig: &str, key: &str, nonce: &str| verify_near_signature(msg, sig, key, nonce, recipient).is_err();

        // Empty and malformed keys.
        for key in ["", " ", ":", "ml-dsa-65:", "ed25519:", "ml-dsa-65", "ml-dsa-65:0OIl", "ed25519:1111", "unknown:abcd"] {
            assert!(refused(&base64::encode(&good), key, &nonce), "key {key:?}");
        }
        // Empty, truncated, over-long and all-zero signatures, under either scheme.
        for sig in [String::new(), " ".into(), "!!!".into(), base64::encode(&good[..good.len() - 1]),
                    base64::encode([good.clone(), vec![0]].concat()), base64::encode(vec![0u8; good.len()]),
                    "ml-dsa-65:".into(), "ed25519:".into()] {
            assert!(refused(&sig, &pq_pub, &nonce), "ml-dsa sig {:?}", &sig[..sig.len().min(12)]);
        }
        for sig in [String::new(), base64::encode([0u8; 64]), base64::encode([0u8; 63]), base64::encode([0u8; 65])] {
            assert!(refused(&sig, &ed_pub, &nonce), "ed25519 sig len {}", sig.len());
        }
        // A good signature with one bit changed.
        let mut flipped = good.clone();
        flipped[100] ^= 1;
        assert!(refused(&base64::encode(&flipped), &pq_pub, &nonce));
        // A nonce that is not 32 bytes, or not base64.
        for bad in ["", "AAAA", "not base64!", &base64::encode([3u8; 31]), &base64::encode([3u8; 33])] {
            assert!(refused(&base64::encode(&good), &pq_pub, bad), "nonce {bad:?}");
        }
        // The control: untouched, it verifies.
        assert!(!refused(&base64::encode(&good), &pq_pub, &nonce));
    }

    /// ed25519 must not get the unhashed fallback, a scheme outside the two is
    /// refused by name, and a signature of one scheme never passes under a key
    /// of the other.
    #[test]
    fn only_the_two_wallet_schemes_are_accepted_and_they_do_not_mix() {
        use near_crypto::{KeyType, SecretKey, Signature};
        let nonce = base64::encode([1u8; 32]);
        let (msg, recipient) = ("m", "r.near");
        let (digest, tagged) = nep413_digest(msg, &nonce, recipient).unwrap();

        let ed = SecretKey::from_random(KeyType::ED25519);
        let ed_raw = |s: Signature| match s { Signature::ED25519(s) => base64::encode(s.to_bytes()), _ => unreachable!() };
        assert!(verify_near_signature(msg, &ed_raw(ed.sign(&digest)), &ed.public_key().to_string(), &nonce, recipient).is_ok());
        assert!(verify_near_signature(msg, &ed_raw(ed.sign(&tagged)), &ed.public_key().to_string(), &nonce, recipient).is_err());

        let secp = SecretKey::from_random(KeyType::SECP256K1);
        let err = verify_near_signature(msg, &secp.sign(&digest).to_string(), &secp.public_key().to_string(), &nonce, recipient).unwrap_err();
        assert!(err.to_string().contains("not accepted"), "{err}");

        let pq = SecretKey::from_random(KeyType::MLDSA65);
        let err = verify_near_signature(msg, &ed.sign(&digest).to_string(), &pq.public_key().to_string(), &nonce, recipient).unwrap_err();
        assert!(err.to_string().contains("signature is"), "{err}");
        // A bare key with no scheme is refused with the two that are expected.
        let err = verify_near_signature(msg, "AAAA", "nokey", &nonce, recipient).unwrap_err();
        assert!(err.to_string().contains("ml-dsa-65"), "{err}");
    }

    #[test]
    fn approval_signature_binds_to_exact_op_and_rejects_substitution() {
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());
        let pubkey = format!(
            "ed25519:{}",
            bs58::encode(signing_key.verifying_key().to_bytes()).into_string()
        );
        let recipient = "outlayer.near";
        let approval_id = "appr-1";

        // Approver approves a 1-NEAR transfer to a vendor.
        let approved_op = Op::Transfer {
            to: "vendor.near".into(),
            amount: "1000000000000000000000000".into() };
        let approved_hash = wallet_policy::request_hash(&approved_op);
        let (sig, sig_pubkey, nonce) = sign_vote("approve", &signing_key, approval_id, &approved_hash, recipient);
        assert_eq!(sig_pubkey, pubkey);

        // The signature verifies for the op that was actually approved.
        let good_msg = format!("approve:{}:{}", approval_id, approved_hash);
        assert!(verify_near_signature(&good_msg, &sig, &pubkey, &nonce, recipient).is_ok());

        // A substituted op (100 NEAR to an attacker) has a different request_hash, so
        // the genuine signature fails to verify against it.
        let substituted_op = Op::Transfer {
            to: "attacker.near".into(),
            amount: "100000000000000000000000000".into() };
        let substituted_hash = wallet_policy::request_hash(&substituted_op);
        assert_ne!(approved_hash, substituted_hash);
        let bad_msg = format!("approve:{}:{}", approval_id, substituted_hash);
        assert!(verify_near_signature(&bad_msg, &sig, &pubkey, &nonce, recipient).is_err());
    }

    #[test]
    fn reject_vote_is_domain_separated_from_approve() {
        // A reject vote signs `reject:{id}:{hash}` — it must NOT verify as an approval
        // (and vice versa), so an approve sig can't be replayed as a veto or the reverse.
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());
        let pubkey = format!(
            "ed25519:{}",
            bs58::encode(signing_key.verifying_key().to_bytes()).into_string()
        );
        let recipient = "outlayer.near";
        let id = "appr-1";
        let op = Op::Transfer { to: "vendor.near".into(), amount: "1".into() };
        let hash = wallet_policy::request_hash(&op);

        let (rej_sig, _, rej_nonce) = sign_vote("reject", &signing_key, id, &hash, recipient);
        // Verifies as a reject vote.
        let reject_msg = format!("reject:{}:{}", id, hash);
        assert!(verify_near_signature(&reject_msg, &rej_sig, &pubkey, &rej_nonce, recipient).is_ok());
        // Does NOT verify as an approval (different verb → different signed bytes).
        let approve_msg = format!("approve:{}:{}", id, hash);
        assert!(verify_near_signature(&approve_msg, &rej_sig, &pubkey, &rej_nonce, recipient).is_err());
    }

    // --- Auth: raw ed25519 over the coordinator string, byte-compatible ------------

    #[test]
    fn auth_signature_is_raw_ed25519_over_the_constructed_string() {
        use ed25519_dalek::Signer;
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());

        // Keystore-side construction (fresh ts) for a bearer auth.
        let ts = 1_700_000_000u64;
        let message = wallet_policy::build_auth_message("bearer", "default", ts, Some("v1.vault.near"), None).unwrap();
        assert_eq!(message, "auth:default:1700000000:v1.vault.near");

        // RAW ed25519 over the message bytes (NOT NEP-413). The coordinator's
        // verify_near_auth_fields does exactly `verify_strict(message.as_bytes(), sig)`.
        let sig = signing_key.sign(message.as_bytes());
        assert!(signing_key
            .verifying_key()
            .verify_strict(message.as_bytes(), &sig)
            .is_ok());

        // Domain separation: the signed bytes are a readable string, never a 32-byte
        // tx hash, so this signature can't double as a NEAR transaction signature.
        assert_ne!(message.as_bytes().len(), 32);
        assert!(message.starts_with("auth:"));
    }

    // --- Connector scope ----------------------------------------------------------

    // --- Bind-mode mapping for every kind -----------------------------------------

    #[test]
    fn every_kind_maps_to_expected_bind_mode() {
        use wallet_policy::{bind_mode, BindMode};
        assert_eq!(bind_mode(&Op::Transfer { to: "a".into(), amount: "1".into() }), BindMode::Built);
        assert_eq!(bind_mode(&Op::Delete { beneficiary: "a".into() }), BindMode::Built);
        assert_eq!(
            bind_mode(&Op::Withdraw { to: "a".into(), amount: "1".into(), token: "near".into() }),
            BindMode::Built
        );
        assert_eq!(
            bind_mode(&Op::Raw { chain: "ethereum".into(), payload_hash: "ab".into(), label: None }),
            BindMode::HashPinned
        );
        assert_eq!(
            bind_mode(&Op::SignMessage { message_hash: "ab".into(), recipient: "app".into(), purpose: None }),
            BindMode::HashPinned
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AccessCondition, LogicOperator};

    // ── Audit fixes: bound approval message, Trusted recipient pin, Trusted multisig guard ──

    #[test]
    fn approval_message_is_wallet_bound_no_cross_wallet_replay() {
        let id = "appr-1";
        let hash = "abc123";
        let pub_a = "ed25519:AAAA";
        let pub_b = "ed25519:BBBB";
        // The wallet pubkey is part of the signed string, so a signature collected for
        // wallet A's message can never satisfy wallet B's (different message → different sig).
        let a = approval_vote_message(VoteVerb::Approve, id, pub_a, hash, 7);
        let b = approval_vote_message(VoteVerb::Approve, id, pub_b, hash, 7);
        assert_ne!(a, b, "approval message must differ per wallet pubkey");
        assert_eq!(a, "approve:appr-1:ed25519:AAAA:abc123:7");
        // approve vs reject are domain-separated for the SAME wallet.
        assert_ne!(
            approval_vote_message(VoteVerb::Approve, id, pub_a, hash, 7),
            approval_vote_message(VoteVerb::Reject, id, pub_a, hash, 7)
        );
        // and a vote names the end of its approval: another end, another text.
        assert_ne!(
            approval_vote_message(VoteVerb::Approve, id, pub_a, hash, 7),
            approval_vote_message(VoteVerb::Approve, id, pub_a, hash, 8)
        );
    }

    #[test]
    fn a_recipient_of_the_offchain_authorization_form_is_recognised() {
        // The NEP's own example, and the shapes it allows: no path, one hop, several.
        for yes in [
            "mainnet: extension.near -> wallet.near -> v1.signer @ 2026-08-05T07:28:00Z",
            "mainnet: 0123abcd @ 2026-08-05T07:28:00Z",
            "testnet: agent.testnet -> user.testnet @ 2026-08-05T07:28:00Z",
            // Loose on purpose: an outline is enough.
            "x: a @ t",
            "mainnet: a.near -> b.near @ not a time",
            // No part between the marks is judged: an odd chain id, account or path still
            // has the outline.
            "mainnet: a near @ now",
            "mainnet: a.near ->  @ now",
            "main: net: a.near @ now",
            "mainnet:a.near @ now",
            "mainnet: a.near @ b.near @ now",
            // The form without a time: chain id, then accounts.
            "mainnet: a.near",
            "mainnet: extension.near -> wallet.near -> v1.signer",
            "testnet: 0123abcd",
            "main: net: a.near",
            // Whatever only looks like it is refused as well.
            "Login: alice",
        ] {
            assert!(is_offchain_authorization_recipient(yes), "{yes:?}");
        }
        // What a login or an application passes as a recipient.
        for no in [
            "intents.near",
            "app.example.com",
            "https://app.example.com/login",
            "My App",
            "user@example.com",
            "a.near @ 2026-08-05T07:28:00Z",
            "mainnet: A.near",
            "mainnet: a.near -> ",
            "mainnet: a near",
            "Order #42: paid in full",
            "mainnet: a.near @ ",
            "mainnet a.near @ now",
            " @ ",
            "",
        ] {
            assert!(!is_offchain_authorization_recipient(no), "{no:?}");
        }
    }

    /// Under a lock neither the account storing the policy nor, for an
    /// owner-scope wallet, its owner is an approver.
    #[test]
    fn a_lock_takes_no_vote_from_its_controller_or_its_owner() {
        use crate::crypto::Customer;
        let policy = |v: serde_json::Value| -> shared_tee_helpers::wallet_policy::Policy {
            serde_json::from_value(v).unwrap()
        };
        let locked = |approvers: serde_json::Value| {
            policy(serde_json::json!({ "approval": { "locked": true, "threshold": 1, "approvers": approvers } }))
        };
        let owner = Customer::Owner { account: "alice.near".parse().unwrap(), generation: 1 };
        let refused = |r: Result<(), ApiError>| matches!(r, Err(ApiError::BadRequest(m)) if m.contains("approvers other than"));
        assert!(refused(lock_has_no_controller_vote(&locked(serde_json::json!([{"id": "bob.near"}])), "bob.near", None)));
        // The owner stored nothing here (another account did), and still has no vote.
        assert!(refused(lock_has_no_controller_vote(&locked(serde_json::json!([{"id": "alice.near"}])), "carol.near", Some(&owner))));
        assert!(lock_has_no_controller_vote(&locked(serde_json::json!([{"id": "bob.near"}])), "alice.near", Some(&owner)).is_ok());
        assert!(lock_has_no_controller_vote(&policy(serde_json::json!({ "approval": { "threshold": 1, "approvers": [{"id": "alice.near"}] } })), "alice.near", Some(&owner)).is_ok(), "no lock, nothing to guard");
    }

    #[test]
    fn the_exit_quorum_of_a_locked_policy() {
        let policy = |v: serde_json::Value| -> shared_tee_helpers::wallet_policy::Policy {
            serde_json::from_value(v).unwrap()
        };
        let acc = |s: &str| -> near_primitives::types::AccountId { s.parse().unwrap() };

        // Not locked: nothing to hold the exit to.
        assert_eq!(exit_quorum_of_locked(&policy(serde_json::json!({}))).unwrap(), None);
        assert_eq!(
            exit_quorum_of_locked(&policy(serde_json::json!({
                "approval": { "threshold": 1, "approvers": [{ "id": "bob.near" }] }
            })))
            .unwrap(),
            None
        );

        // Locked: the set of ids, whatever their order and repeats, and the threshold.
        let quorum = exit_quorum_of_locked(&policy(serde_json::json!({
            "approval": { "locked": true, "threshold": { "required": 2 },
                "approvers": [{ "id": "carol.near" }, { "id": "bob.near" }, { "id": "carol.near" }] }
        })))
        .unwrap()
        .unwrap();
        assert_eq!(quorum.approvers.into_iter().collect::<Vec<_>>(), vec![acc("bob.near"), acc("carol.near")]);
        assert_eq!(quorum.threshold, 2);

        // What the DAO could not hold an exit to.
        let refused = |approvers: serde_json::Value| {
            exit_quorum_of_locked(&policy(serde_json::json!({
                "approval": { "locked": true, "threshold": 1, "approvers": approvers }
            })))
            .unwrap_err()
        };
        assert!(refused(serde_json::json!([{ "role": "signer" }])).contains("account id on every approver"));
        assert!(refused(serde_json::json!([{ "id": " bob.near" }])).contains("as written"));
        assert!(refused(serde_json::json!([{ "id": "Bob.near" }])).contains("as written"));
        assert!(refused(serde_json::json!([{ "id": "bob.near", "pubkey": "ed25519:abc" }])).contains("pinned"));
        let many: Vec<_> = (0..17).map(|i| serde_json::json!({ "id": format!("a{i}.near") })).collect();
        assert!(refused(serde_json::json!(many)).contains("at most 16"));
    }

    #[test]
    fn the_exit_quorum_in_force_is_read_from_the_dao() {
        let answer = serde_json::json!({ "approvers": ["carol.near", "bob.near"], "threshold": 2, "generation": 1 });
        let q = exit_quorum_on_chain(&answer).unwrap();
        assert_eq!(q.approvers.len(), 2);
        assert_eq!(q.threshold, 2);
        // An owner with no approvers: an empty set, threshold 0 — never equal to a locked policy's.
        let none = exit_quorum_on_chain(&serde_json::json!({ "approvers": [], "threshold": 0 })).unwrap();
        assert!(none.approvers.is_empty() && none.threshold == 0);
        assert!(exit_quorum_on_chain(&serde_json::Value::Null).is_err(), "an unregistered owner is not an empty quorum");
        assert!(exit_quorum_on_chain(&serde_json::json!({ "approvers": ["Not An Account"], "threshold": 1 })).is_err());
    }

    #[test]
    fn a_secret_is_sealed_under_a_vault_or_the_default_never_an_owner() {
        use crate::crypto::Customer;
        let vault = Customer::Vault("vault.alice.near".parse().unwrap());
        let owner = Customer::Owner { account: "alice.near".parse().unwrap(), generation: 1 };
        assert_eq!(secret_scope(None), None);
        assert_eq!(secret_scope(Some(&vault)), Some(&vault));
        assert_eq!(secret_scope(Some(&owner)), None);
        assert!(refuse_owner_scope(None).is_ok());
        assert!(refuse_owner_scope(Some(&vault)).is_ok());
        assert!(matches!(refuse_owner_scope(Some(&owner)), Err(ApiError::BadRequest(_))));
    }

    #[test]
    fn the_scope_header_reads_a_vault_or_an_owner() {
        use crate::crypto::Customer;
        let with = |value: &str| {
            let mut h = axum::http::HeaderMap::new();
            h.insert("X-Customer-Vault", value.parse().unwrap());
            extract_customer_from_header(&h)
        };
        assert_eq!(with("vault.alice.near").unwrap(), Some(Customer::Vault("vault.alice.near".parse().unwrap())));
        assert_eq!(
            with("owner:alice.near:3").unwrap(),
            Some(Customer::Owner { account: "alice.near".parse().unwrap(), generation: 3 })
        );
        for bad in ["owner:alice.near", "owner:alice.near:0", "owner:ALICE:1", "not an account"] {
            assert!(matches!(with(bad), Err(ApiError::BadRequest(_))), "{bad:?}");
        }
        // The body field names a vault account and nothing else.
        assert!(parse_optional_vault_id(Some("owner:alice.near:1")).is_err());
    }

    #[test]
    fn trusted_recipient_pin_allows_only_intents_verifiers() {
        assert!(is_trusted_recipient("intents.near"));
        assert!(is_trusted_recipient("intents.far")); // confidential shard
        // NEAR Intents is mainnet-only: testnet verifier is NOT a trusted recipient.
        assert!(!is_trusted_recipient("intents.testnet"));
        assert!(!is_trusted_recipient("evil.near"));
        assert!(!is_trusted_recipient("alice.near"));
        assert!(!is_trusted_recipient("intents.near.evil.near")); // no suffix/substring match
        assert!(!is_trusted_recipient(""));
    }

    #[test]
    fn trusted_kinds_are_bind_mode_trusted() {
        // Trusted kinds route to sign_trusted. Under multisig they now pass through
        // verify_approvals first (owner control); the keystore signs the coordinator-supplied
        // artifact after approval (off-chain destination stays coordinator-trusted).
        use shared_tee_helpers::wallet_policy::{bind_mode, BindMode, Op};
        let trusted = [
            Op::Swap { token_in: "a".into(), amount_in: "1".into(), token_out: "b".into(), min_out: "1".into() },
            Op::Confidential { flow: "withdraw".into(), to: Some("x".into()), amount: "1".into(), token: "near".into(), chain: Some("near".into()), token_out: None, min_amount_out: None },
            Op::CrossChainWithdraw { to: "0x".into(), amount: "1".into(), token: "nep141:usdt.tether-token.near".into(), chain: "ethereum".into() },
            Op::PaymentCheck { amount: "1".into(), token: "nep141:usdt.tether-token.near".into() },
            Op::LimitOrder { to: "x".into(), to_type: shared_tee_helpers::wallet_policy::RecipientType::Intents, amount: "1".into(), token: "nep141:wrap.near".into(), token_out: "nep141:usdc.near".into(), min_amount_out: "1".into() },
        ];
        for op in &trusted {
            assert_eq!(bind_mode(op), BindMode::Trusted, "must be Trusted: {:?}", op);
        }
    }

    /// Test that DecryptRequest correctly includes user_account_id field
    #[test]
    fn test_decrypt_request_serialization() {
        let json = r#"{
            "accessor": {
                "type": "Repo",
                "repo": "github.com/user/repo",
                "branch": "main"
            },
            "profile": "production",
            "owner": "owner.testnet",
            "user_account_id": "caller.testnet",
            "task_id": "task123"
        }"#;

        let req: DecryptRequest = serde_json::from_str(json).unwrap();
        match req.accessor {
            SecretAccessor::Repo { repo, branch } => {
                assert_eq!(repo, "github.com/user/repo");
                assert_eq!(branch, Some("main".to_string()));
            }
            _ => panic!("Expected Repo accessor"),
        }
        assert_eq!(req.owner, "owner.testnet");
        assert_eq!(req.user_account_id, "caller.testnet");
    }

    /// Test access control: owner != user_account_id
    /// This simulates the scenario where:
    /// - owner.testnet owns secrets with Whitelist access
    /// - caller.testnet requests execution
    /// - Access should be checked against caller.testnet, not owner.testnet
    #[tokio::test]
    async fn test_access_control_with_different_user() {
        // Test Whitelist: owner not in list, but user_account_id is
        let whitelist = AccessCondition::Whitelist {
            accounts: vec![
                "caller.testnet".to_string(),
                "other.testnet".to_string(),
            ],
        };

        // Should grant access to caller (even though owner is different)
        assert!(whitelist.validate("caller.testnet", None).await.unwrap());

        // Should deny access to owner (not in whitelist)
        assert!(!whitelist.validate("owner.testnet", None).await.unwrap());
    }

    /// Test that Whitelist correctly allows multiple accounts
    #[tokio::test]
    async fn test_whitelist_multiple_accounts() {
        let whitelist = AccessCondition::Whitelist {
            accounts: vec![
                "alice.testnet".to_string(),
                "bob.testnet".to_string(),
                "charlie.testnet".to_string(),
            ],
        };

        assert!(whitelist.validate("alice.testnet", None).await.unwrap());
        assert!(whitelist.validate("bob.testnet", None).await.unwrap());
        assert!(whitelist.validate("charlie.testnet", None).await.unwrap());
        assert!(!whitelist.validate("eve.testnet", None).await.unwrap());
    }

    /// Test AccountPattern with testnet suffix
    #[tokio::test]
    async fn test_account_pattern_testnet() {
        let pattern = AccessCondition::AccountPattern {
            pattern: r".*\.testnet$".to_string(),
        };

        assert!(pattern.validate("alice.testnet", None).await.unwrap());
        assert!(pattern.validate("project.testnet", None).await.unwrap());
        assert!(!pattern.validate("alice.near", None).await.unwrap());
    }

    /// Test complex Logic condition (AND + Whitelist + Pattern)
    #[tokio::test]
    async fn test_complex_logic_condition() {
        let condition = AccessCondition::Logic {
            operator: LogicOperator::And,
            conditions: vec![
                AccessCondition::AccountPattern {
                    pattern: r".*\.testnet$".to_string(),
                },
                AccessCondition::Whitelist {
                    accounts: vec![
                        "alice.testnet".to_string(),
                        "bob.testnet".to_string(),
                    ],
                },
            ],
        };

        // alice.testnet: matches pattern AND in whitelist
        assert!(condition.validate("alice.testnet", None).await.unwrap());

        // bob.testnet: matches pattern AND in whitelist
        assert!(condition.validate("bob.testnet", None).await.unwrap());

        // charlie.testnet: matches pattern but NOT in whitelist
        assert!(!condition.validate("charlie.testnet", None).await.unwrap());

        // alice.near: in "whitelist" but doesn't match pattern
        assert!(!condition.validate("alice.near", None).await.unwrap());
    }

    /// Test that AllowAll always grants access
    #[tokio::test]
    async fn test_allow_all() {
        let condition = AccessCondition::AllowAll;

        assert!(condition.validate("anyone.testnet", None).await.unwrap());
        assert!(condition.validate("another.near", None).await.unwrap());
        assert!(condition.validate("random.account", None).await.unwrap());
    }

    /// Test SecretAccessor::Repo serialization (with branch)
    #[test]
    fn test_secret_accessor_repo_with_branch() {
        let accessor = SecretAccessor::Repo {
            repo: "github.com/user/repo".to_string(),
            branch: Some("main".to_string()),
        };

        let json = serde_json::to_string(&accessor).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed["type"], "Repo");
        assert_eq!(parsed["repo"], "github.com/user/repo");
        assert_eq!(parsed["branch"], "main");
    }

    /// Test SecretAccessor::Repo serialization (without branch)
    #[test]
    fn test_secret_accessor_repo_without_branch() {
        let accessor = SecretAccessor::Repo {
            repo: "github.com/user/repo".to_string(),
            branch: None,
        };

        let json = serde_json::to_string(&accessor).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed["type"], "Repo");
        assert_eq!(parsed["repo"], "github.com/user/repo");
        assert!(parsed["branch"].is_null());
    }

    /// Test SecretAccessor::WasmHash serialization
    #[test]
    fn test_secret_accessor_wasm_hash() {
        let accessor = SecretAccessor::WasmHash {
            hash: "abc123def456".to_string(),
        };

        let json = serde_json::to_string(&accessor).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed["type"], "WasmHash");
        assert_eq!(parsed["hash"], "abc123def456");
    }

    /// Test SecretAccessor deserialization from JSON
    #[test]
    fn test_secret_accessor_deserialization() {
        // Test Repo with branch
        let json = r#"{"type": "Repo", "repo": "github.com/test/project", "branch": "develop"}"#;
        let accessor: SecretAccessor = serde_json::from_str(json).unwrap();
        match accessor {
            SecretAccessor::Repo { repo, branch } => {
                assert_eq!(repo, "github.com/test/project");
                assert_eq!(branch, Some("develop".to_string()));
            }
            _ => panic!("Expected Repo variant"),
        }

        // Test Repo without branch
        let json = r#"{"type": "Repo", "repo": "github.com/test/project"}"#;
        let accessor: SecretAccessor = serde_json::from_str(json).unwrap();
        match accessor {
            SecretAccessor::Repo { repo, branch } => {
                assert_eq!(repo, "github.com/test/project");
                assert_eq!(branch, None);
            }
            _ => panic!("Expected Repo variant"),
        }

        // Test WasmHash
        let json = r#"{"type": "WasmHash", "hash": "deadbeef123456"}"#;
        let accessor: SecretAccessor = serde_json::from_str(json).unwrap();
        match accessor {
            SecretAccessor::WasmHash { hash } => {
                assert_eq!(hash, "deadbeef123456");
            }
            _ => panic!("Expected WasmHash variant"),
        }
    }

    /// Test DecryptRequest with Repo accessor
    #[test]
    fn test_decrypt_request_with_repo_accessor() {
        let json = r#"{
            "accessor": {
                "type": "Repo",
                "repo": "github.com/user/repo",
                "branch": "main"
            },
            "profile": "production",
            "owner": "owner.testnet",
            "user_account_id": "caller.testnet",
            "task_id": "task123"
        }"#;

        let req: DecryptRequest = serde_json::from_str(json).unwrap();
        match req.accessor {
            SecretAccessor::Repo { repo, branch } => {
                assert_eq!(repo, "github.com/user/repo");
                assert_eq!(branch, Some("main".to_string()));
            }
            _ => panic!("Expected Repo accessor"),
        }
        assert_eq!(req.profile, "production");
        assert_eq!(req.owner, "owner.testnet");
        assert_eq!(req.user_account_id, "caller.testnet");
    }

    /// Test DecryptRequest with WasmHash accessor
    #[test]
    fn test_decrypt_request_with_wasm_hash_accessor() {
        let json = r#"{
            "accessor": {
                "type": "WasmHash",
                "hash": "abc123def456"
            },
            "profile": "default",
            "owner": "alice.near",
            "user_account_id": "bob.near"
        }"#;

        let req: DecryptRequest = serde_json::from_str(json).unwrap();
        match req.accessor {
            SecretAccessor::WasmHash { hash } => {
                assert_eq!(hash, "abc123def456");
            }
            _ => panic!("Expected WasmHash accessor"),
        }
        assert_eq!(req.profile, "default");
        assert_eq!(req.owner, "alice.near");
        assert_eq!(req.user_account_id, "bob.near");
        assert!(req.task_id.is_none());
    }

    // ============== request-size caps ==============

    /// Oversized batches must be refused BEFORE the vault is loaded — loading a cold vault runs
    /// an on-chain MPC CKD derivation paid out of that vault's balance, so a spam request must
    /// never get that far. `test_state()` has no MPC context, so if the handler reached
    /// `ensure_customer_loaded` with a vault id it would fail differently; asserting on the
    /// message is what pins the ordering.
    #[tokio::test]
    async fn oversized_generated_secret_batches_are_refused_before_any_vault_work() {
        let state = test_state();
        state.mark_ready();

        let too_many: Vec<GeneratedSecretSpec> = (0..=MAX_GENERATED_SECRETS)
            .map(|i| GeneratedSecretSpec {
                name: format!("PROTECTED_K{i}"),
                generation_type: "hex32".to_string(),
            })
            .collect();

        let err = add_generated_secret_handler(
            State(state),
            Json(AddGeneratedSecretRequest {
                seed: "repo:alice".to_string(),
                encrypted_secrets_base64: None,
                new_secrets: too_many,
                // A vault id that WOULD trigger a derivation if the size check ran too late.
                vault_id: Some("vault.alice.testnet".to_string()),
            }),
        )
        .await
        .expect_err("over the limit must be refused");

        match err {
            ApiError::BadRequest(msg) => {
                assert!(msg.contains("too many generated secrets"), "wrong reason: {msg}");
                assert!(msg.contains(&MAX_GENERATED_SECRETS.to_string()), "state the limit: {msg}");
            }
            other => panic!("expected BadRequest about the batch size, got {other:?}"),
        }
    }

    /// The update route holds the same limit, before any vault work or signature check.
    #[tokio::test]
    async fn an_update_with_too_many_generated_secrets_is_refused_first() {
        let state = test_state();
        state.mark_ready();
        let specs: Vec<_> = (0..=MAX_GENERATED_SECRETS)
            .map(|i| serde_json::json!({ "name": format!("PROTECTED_K{i}"), "generation_type": "password:1024" }))
            .collect();
        let req: UpdateUserSecretsRequest = serde_json::from_value(serde_json::json!({
            "accessor": { "type": "Project", "project_id": "alice.near/app" },
            "profile": "default",
            "owner": "alice.near",
            "mode": "append",
            "secrets": {},
            "generate_protected": specs,
            "signed_message": "unsigned",
            "signature": "ed25519:1",
            "public_key": "ed25519:1",
            "nonce": "AA==",
            "recipient": "keystore.outlayer.near",
            "vault_id": "vault.alice.testnet",
        }))
        .expect("a request");
        match update_user_secrets_handler(State(state), Json(req)).await {
            Err(ApiError::BadRequest(msg)) => assert!(msg.contains("too many generated secrets"), "{msg}"),
            other => panic!("expected the batch-size refusal, got {other:?}"),
        }
    }

    /// A batch AT the limit is not refused for its size — it proceeds and fails later for an
    /// unrelated reason (no MPC context in tests). Guards against an off-by-one that would
    /// reject legitimate batches.
    #[tokio::test]
    async fn a_batch_at_the_limit_is_not_refused_for_its_size() {
        let state = test_state();
        state.mark_ready();

        let at_limit: Vec<GeneratedSecretSpec> = (0..MAX_GENERATED_SECRETS)
            .map(|i| GeneratedSecretSpec {
                name: format!("PROTECTED_K{i}"),
                generation_type: "hex32".to_string(),
            })
            .collect();

        let result = add_generated_secret_handler(
            State(state),
            Json(AddGeneratedSecretRequest {
                seed: "repo:alice".to_string(),
                encrypted_secrets_base64: None,
                new_secrets: at_limit,
                vault_id: Some("vault.alice.testnet".to_string()),
            }),
        )
        .await;

        if let Err(ApiError::BadRequest(msg)) = &result {
            assert!(
                !msg.contains("too many generated secrets"),
                "a batch at the limit must not be refused for its size: {msg}"
            );
        }
    }

    fn state_with_dead_rpc() -> AppState {
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: "http://127.0.0.1:1".into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        // Nothing listens on port 1 — any RPC call would fail, which is the point: the cap must
        // be enforced without one.
        let near_client = crate::near::NearClient::new("http://127.0.0.1:1", "outlayer.test").unwrap();
        AppState::new(crate::crypto::Keystore::generate(), config, Some(near_client))
    }

    fn one_approver_policy() -> shared_tee_helpers::wallet_policy::Policy {
        serde_json::from_value(serde_json::json!({
            "approval": {
                "threshold": { "required": 1 },
                "approvers": [{ "id": "alice.testnet", "role": "admin" }]
            }
        }))
        .expect("policy")
    }

    fn votes(n: usize) -> Vec<ApproverSig> {
        (0..n)
            .map(|_| ApproverSig {
                // The SAME approver repeated: the duplicate check skips an id only once it has
                // been successfully verified, so invalid repeats each cost a signature check.
                // No on-chain setup is needed to send these.
                approver_id: "alice.testnet".to_string(),
                public_key: "ed25519:11111111111111111111111111111111".to_string(),
                signature: "AA==".to_string(),
                nonce: "AA==".to_string(),
            })
            .collect()
    }

    /// A ballot larger than the cap is rejected on its SIZE, before anything in it is verified.
    /// The recipient below is deliberately wrong too — if the cap ran later, the error would be
    /// about the recipient instead, so the message is what proves the ordering.
    #[tokio::test]
    async fn an_oversized_ballot_is_refused_without_verifying_a_single_vote() {
        let state = state_with_dead_rpc();

        let err = verify_approvals(
            &state,
            &one_approver_policy(),
            "ed25519:wallet",
            "hash",
            Some(&ApprovalInfo {
                approval_id: "a1".to_string(),
                recipient: "definitely-not-this-keystore.testnet".to_string(),
                valid_until: open_until(),
                approvals: votes(MAX_APPROVAL_VOTES + 1),
                rejections: vec![],
                contract_approvals: vec![],
                contract_rejections: vec![],
            }),
            1,
        )
        .await
        .expect_err("an oversized ballot must be refused");

        match err {
            ApiError::BadRequest(msg) => {
                assert!(msg.contains("too many approval votes"), "wrong reason: {msg}");
                assert!(msg.contains(&MAX_APPROVAL_VOTES.to_string()), "state the limit: {msg}");
            }
            other => panic!("expected BadRequest about ballot size, got {other:?}"),
        }
    }

    /// Rejections are capped on the same terms — a veto ballot is just as expensive to verify.
    #[tokio::test]
    async fn oversized_rejection_ballots_are_refused_too() {
        let state = state_with_dead_rpc();

        let err = verify_approvals(
            &state,
            &one_approver_policy(),
            "ed25519:wallet",
            "hash",
            Some(&ApprovalInfo {
                approval_id: "a1".to_string(),
                recipient: "outlayer.test".to_string(),
                valid_until: open_until(),
                approvals: vec![],
                rejections: votes(MAX_APPROVAL_VOTES + 1),
                contract_approvals: vec![],
                contract_rejections: vec![],
            }),
            1,
        )
        .await
        .expect_err("an oversized veto ballot must be refused");

        assert!(
            matches!(&err, ApiError::BadRequest(m) if m.contains("too many approval votes")),
            "got {err:?}"
        );
    }

    /// A ballot AT the cap passes the size check and fails for a real reason instead — here the
    /// recipient mismatch. Guards the off-by-one: a legitimate full-threshold vote must not be
    /// refused for its size.
    #[tokio::test]
    async fn a_ballot_at_the_cap_passes_the_size_check() {
        let state = state_with_dead_rpc();

        let err = verify_approvals(
            &state,
            &one_approver_policy(),
            "ed25519:wallet",
            "hash",
            Some(&ApprovalInfo {
                approval_id: "a1".to_string(),
                recipient: "definitely-not-this-keystore.testnet".to_string(),
                valid_until: open_until(),
                approvals: votes(MAX_APPROVAL_VOTES),
                rejections: vec![],
                contract_approvals: vec![],
                contract_rejections: vec![],
            }),
            1,
        )
        .await
        .expect_err("the wrong recipient must still be refused");

        let msg = format!("{err:?}");
        assert!(
            !msg.contains("too many approval votes"),
            "a ballot at the cap must not be refused for its size: {msg}"
        );
        assert!(msg.contains("recipient"), "expected the recipient check to fire: {msg}");
    }

    // ============== /admin/loaded-vaults + TEE worker identity ==============

    /// Build a state whose worker token is `token`, so the router's auth layer can be exercised.
    fn state_with_worker_token(token: &str) -> AppState {
        use sha2::{Digest, Sha256};
        let mut state_config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: "http://127.0.0.1:1".into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        state_config.allowed_worker_token_hashes =
            vec![hex::encode(Sha256::digest(token.as_bytes()))];
        // A DIFFERENT coordinator token, so the tests can tell the two lists apart rather than
        // passing because one value happens to be in both.
        state_config.allowed_coordinator_token_hashes =
            vec![hex::encode(Sha256::digest(format!("coordinator-{token}").as_bytes()))];
        let state = AppState::new(crate::crypto::Keystore::generate(), state_config, None);
        state.mark_ready();
        state
    }

    async fn get_loaded_vaults(state: AppState, auth: Option<&str>) -> (axum::http::StatusCode, String) {
        use tower::ServiceExt;
        let mut builder = axum::http::Request::builder()
            .method("GET")
            .uri("/admin/loaded-vaults");
        if let Some(a) = auth {
            builder = builder.header("Authorization", a);
        }
        let response = create_router(state)
            .oneshot(builder.body(axum::body::Body::empty()).unwrap())
            .await
            .expect("router");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Wrong tokens past the threshold lock the keystore: further wrong ones get a bare 429, a
    /// missing token included; the valid token still passes, during the lockout too.
    #[tokio::test]
    async fn wrong_tokens_lock_the_keystore_and_the_valid_one_still_passes() {
        let state = state_with_worker_token("s3cret");
        for _ in 0..crate::auth_guard::THRESHOLD {
            let (status, _) = get_loaded_vaults(state.clone(), Some("Bearer guess")).await;
            assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
        }
        let (status, body) = get_loaded_vaults(state.clone(), Some("Bearer guess-again")).await;
        assert_eq!(status, axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert!(body.contains("Too many requests") && !body.chars().any(|c| c.is_ascii_digit()), "no number in the answer: {body}");
        let (status, _) = get_loaded_vaults(state.clone(), None).await;
        assert_eq!(status, axum::http::StatusCode::TOO_MANY_REQUESTS, "a missing token counts too");
        let (status, _) = get_loaded_vaults(state.clone(), Some("Bearer s3cret")).await;
        assert_eq!(status, axum::http::StatusCode::OK, "the valid token passes during the lockout");
        assert!(state.auth_guard.locked(std::time::Instant::now()));
    }

    /// This endpoint lists which vaults this keystore holds a master for. That list is
    /// operational detail, not public information, and the route must stay behind the worker
    /// token — a router refactor that dropped the auth layer would otherwise go unnoticed.
    #[tokio::test]
    async fn loaded_vaults_is_refused_without_a_worker_token() {
        let (status, body) = get_loaded_vaults(state_with_worker_token("s3cret"), None).await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "body: {body}");
        assert!(
            !body.contains("vaults"),
            "an unauthorized caller must not see the vault list: {body}"
        );

        let (status, _) =
            get_loaded_vaults(state_with_worker_token("s3cret"), Some("Bearer wrong")).await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);

        // A token that is right but presented in the wrong scheme is still a refusal.
        let (status, _) = get_loaded_vaults(state_with_worker_token("s3cret"), Some("s3cret")).await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
    }

    /// The coordinator reads this to publish fleet state in its own health output, which the
    /// monitoring collector relays. Admitting it here is what lets monitoring see the numbers
    /// WITHOUT holding a worker token.
    #[tokio::test]
    async fn loaded_vaults_accepts_the_coordinator_token_too() {
        let state = state_with_worker_token("s3cret");
        let (status, body) = get_loaded_vaults(state, Some("Bearer coordinator-s3cret")).await;
        assert_eq!(status, axum::http::StatusCode::OK, "body: {body}");
        assert!(body.contains("\"count\""), "body: {body}");
    }

    /// `POST /wallet/policy-pubkey` through the router: with the coordinator's
    /// token it answers the key each policy is filed under; with no token, a
    /// wrong one or a worker's, it answers nothing.
    #[tokio::test]
    async fn the_policy_pubkey_route_answers_per_policy_behind_the_coordinator_token() {
        use tower::ServiceExt;
        let state = state_with_worker_token("s3cret");
        let ask_of = |state: AppState, auth: Option<&'static str>, body: serde_json::Value| {
            async move {
                let mut builder = axum::http::Request::builder()
                    .method("POST")
                    .uri("/wallet/policy-pubkey")
                    .header("Content-Type", "application/json");
                if let Some(a) = auth {
                    builder = builder.header("Authorization", a);
                }
                let response = create_router(state)
                    .oneshot(builder.body(axum::body::Body::from(body.to_string())).unwrap())
                    .await
                    .expect("router");
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.expect("body");
                (status, String::from_utf8_lossy(&bytes).into_owned())
            }
        };
        let ask = |auth: Option<&'static str>, body: serde_json::Value| ask_of(state.clone(), auth, body);
        let wallet = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
        for of in [PolicyOf::Agent, PolicyOf::WalletContract] {
            let body = serde_json::json!({"wallet_id": wallet, "policy_of": of});
            for auth in [None, Some("Bearer wrong"), Some("Bearer s3cret")] {
                // a keystore of its own each time: wrong tokens past a threshold lock it
                let (status, answer) = ask_of(state_with_worker_token("s3cret"), auth, body.clone()).await;
                assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{auth:?}: {answer}");
                assert!(!answer.contains("ed25519:"), "{auth:?}: {answer}");
            }
            let (status, answer) = ask(Some("Bearer coordinator-s3cret"), body).await;
            assert_eq!(status, axum::http::StatusCode::OK, "{answer}");
            let expected = policy_pubkey(&state, None, of, wallet).await.unwrap();
            assert_eq!(serde_json::from_str::<serde_json::Value>(&answer).unwrap(), serde_json::json!({"wallet_pubkey": expected}));
        }
        let agent = policy_pubkey(&state, None, PolicyOf::Agent, wallet).await.unwrap();
        let contract = policy_pubkey(&state, None, PolicyOf::WalletContract, wallet).await.unwrap();
        assert_ne!(agent, contract);
        // the agent's is the wallet's NEAR key
        let near = state.keystore.read().await.get_public_key_for_seed(None, &wallet_seed(wallet, "near")).unwrap();
        assert_eq!(agent, format!("ed25519:{}", hex::encode(near.as_bytes())));

        // the policy is always named, and named by its word
        for body in [
            serde_json::json!({"wallet_id": wallet}),
            serde_json::json!({"wallet_id": wallet, "policy_of": "contract"}),
            serde_json::json!({"wallet_id": wallet, "policy_of": "wallet_contract", "seed": "x"}),
        ] {
            let (status, answer) = ask(Some("Bearer coordinator-s3cret"), body.clone()).await;
            assert!(status.is_client_error() && !answer.contains("ed25519:"), "{body}: {status} {answer}");
        }
        let (status, _) =
            ask(Some("Bearer coordinator-s3cret"), serde_json::json!({"wallet_id": "a:near", "policy_of": "agent"})).await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
    }

    /// With the token it reports what is actually in memory — vault ids only, sorted, plus the
    /// counts an operator reads after a restart to see who has come back.
    #[tokio::test]
    async fn loaded_vaults_reports_the_masters_in_memory() {
        let state = state_with_worker_token("s3cret");
        {
            let ks = state.keystore.read().await;
            ks.add_customer("vault.zoe.testnet".parse().unwrap(), [1u8; 32]);
            ks.add_customer("vault.alice.testnet".parse().unwrap(), [2u8; 32]);
        }

        let (status, body) = get_loaded_vaults(state, Some("Bearer s3cret")).await;
        assert_eq!(status, axum::http::StatusCode::OK, "body: {body}");

        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["count"], 2);
        assert_eq!(json["vaults"][0], "vault.alice.testnet", "must be sorted");
        assert_eq!(json["vaults"][1], "vault.zoe.testnet");
        assert_eq!(json["tee_sessions"], 0);
        // Addresses only — never key material.
        assert!(!body.contains("0101010101"), "key material leaked: {body}");
    }

    /// `/decrypt` logs which worker instance asked, taken from the validated TEE session. That
    /// is the only worker identifier the keystore can trust, and it is the first time the record
    /// names the caller at all — before this it logged a self-declared constant.
    #[test]
    fn a_live_session_yields_the_worker_key_that_opened_it() {
        let state = state_with_worker_token("s3cret");
        let mut config = state.config.clone();
        config.tee_mode = crate::config::TeeMode::OutlayerTee;
        let state = AppState::new(crate::crypto::Keystore::generate(), config, None);

        let session_id = uuid::Uuid::new_v4();
        state.tee_sessions.lock().unwrap().insert(
            session_id,
            TeeSession {
                worker_public_key: "ed25519:WorkerAAA".to_string(),
                token_hash: token_hash_of("s3cret"),
                created_at: std::time::Instant::now(),
            },
        );

        let headers = session_headers(&session_id.to_string(), "s3cret");
        assert_eq!(
            validate_tee_session(&state, &headers).unwrap(),
            Some("ed25519:WorkerAAA".to_string())
        );

        // An unknown session is refused outright — the identity is not optional in TEE mode.
        let unknown = session_headers(&uuid::Uuid::new_v4().to_string(), "s3cret");
        assert!(validate_tee_session(&state, &unknown).is_err());
    }

    fn token_hash_of(token: &str) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(token.as_bytes()))
    }

    fn session_headers(session_id: &str, token: &str) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("X-TEE-Session", session_id.parse().unwrap());
        headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        headers
    }

    fn tee_state_with_session(token: &str, age: std::time::Duration) -> (AppState, uuid::Uuid) {
        let mut config = state_with_worker_token(token).config.clone();
        config.tee_mode = crate::config::TeeMode::OutlayerTee;
        let state = AppState::new(crate::crypto::Keystore::generate(), config, None);
        let session_id = uuid::Uuid::new_v4();
        state.tee_sessions.lock().unwrap().insert(
            session_id,
            TeeSession {
                worker_public_key: "ed25519:WorkerCCC".to_string(),
                token_hash: token_hash_of(token),
                created_at: std::time::Instant::now() - age,
            },
        );
        (state, session_id)
    }

    /// A session id alone opens nothing: it is honoured only with the bearer token it was
    /// registered with, and an id seen in a log is useless to the holder of another token.
    #[test]
    fn a_session_is_refused_with_another_token_or_none() {
        let (state, id) = tee_state_with_session("s3cret", std::time::Duration::ZERO);
        let id = id.to_string();
        assert!(validate_tee_session(&state, &session_headers(&id, "s3cret")).is_ok());
        assert!(validate_tee_session(&state, &session_headers(&id, "other")).is_err());
        let mut no_token = axum::http::HeaderMap::new();
        no_token.insert("X-TEE-Session", id.parse().unwrap());
        assert!(validate_tee_session(&state, &no_token).is_err());
    }

    /// A session older than the TTL is refused with the sentence the worker re-handshakes on, and
    /// dropped, so the next handshake re-checks the worker's key on chain.
    #[test]
    fn a_session_past_its_ttl_is_refused_as_expired_and_dropped() {
        let (state, id) = tee_state_with_session("s3cret", TEE_SESSION_TTL);
        let err = validate_tee_session(&state, &session_headers(&id.to_string(), "s3cret"))
            .unwrap_err();
        assert!(
            matches!(&err, ApiError::Forbidden(m) if m == "TEE session expired"),
            "got {err:?}"
        );
        assert!(state.tee_sessions.lock().unwrap().get(&id).is_none());

        let (state, id) = tee_state_with_session(
            "s3cret",
            TEE_SESSION_TTL - std::time::Duration::from_secs(5),
        );
        assert!(validate_tee_session(&state, &session_headers(&id.to_string(), "s3cret")).is_ok());
    }

    /// The identity has to survive the trip from the middleware to the handler. If the extension
    /// stopped being inserted, `/decrypt` would silently log `worker=no-session` and every
    /// decrypt would become unattributable, with nothing failing.
    #[tokio::test]
    async fn the_middleware_hands_the_worker_identity_to_the_handler() {
        use tower::ServiceExt;

        let mut config = state_with_worker_token("s3cret").config.clone();
        config.tee_mode = crate::config::TeeMode::OutlayerTee;
        let state = AppState::new(crate::crypto::Keystore::generate(), config, None);

        let session_id = uuid::Uuid::new_v4();
        state.tee_sessions.lock().unwrap().insert(
            session_id,
            TeeSession {
                worker_public_key: "ed25519:WorkerBBB".to_string(),
                token_hash: token_hash_of("s3cret"),
                created_at: std::time::Instant::now(),
            },
        );

        // A throwaway route behind the real middleware, echoing whatever identity arrived.
        async fn echo(worker: Option<axum::Extension<WorkerIdentity>>) -> String {
            worker.map(|w| w.0 .0).unwrap_or_else(|| "no-session".to_string())
        }
        let app = Router::new()
            .route("/echo", get(echo))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                tee_session_middleware,
            ))
            .with_state(state);

        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/echo")
                    .header("X-TEE-Session", session_id.to_string())
                    .header("Authorization", "Bearer s3cret")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .expect("router");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            "ed25519:WorkerBBB",
            "the validated worker identity never reached the handler"
        );
    }

    // ============== AppState::ensure_customer_loaded gate ==============

    pub(super) fn test_state() -> AppState {
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: "http://127.0.0.1:1".into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        AppState::new(crate::crypto::Keystore::generate(), config, None)
    }

    #[tokio::test]
    async fn ensure_customer_loaded_none_is_noop() {
        // Legacy default-master path: handlers that pass None must
        // never trip the lazy-load gate, even when MPC context is
        // unset. This is the backward-compat invariant.
        let state = test_state();
        state
            .ensure_customer_loaded(None)
            .await
            .expect("None customer must always succeed");
    }

    #[tokio::test]
    async fn ensure_customer_loaded_some_without_mpc_context_errors() {
        // When booted without a TEE/MPC context, asking for a
        // per-customer master must fail-fast with a clear error
        // rather than silently falling back to the default master
        // (which would defeat the customer-isolation invariant).
        use std::str::FromStr;
        let state = test_state();
        let vault = near_primitives::types::AccountId::from_str("vault.alice.testnet").unwrap();
        let err = state
            .ensure_customer_loaded(Some(&crate::crypto::Customer::Vault(vault.clone())))
            .await
            .expect_err("must fail without MPC context");
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("MPC CKD context") || msg.contains("non-TEE"),
            "error message should explain the missing context, got: {}",
            msg
        );
    }

    #[tokio::test]
    async fn ensure_customer_loaded_some_with_cached_master_still_requires_mpc_context() {
        // The wrapper used to short-circuit on `has_customer` to skip
        // the on-chain verify, but that opened a "served cached master
        // for a now-unlocked vault" window if the indexer-driven
        // eviction lagged. The current behaviour: every signing op
        // delegates to `mpc_ckd::ensure_customer_loaded`, which does
        // the `is_vault_verified` + `unlocked == false` view-call pair
        // BEFORE checking the cache. A cached master alone is no
        // longer a free pass.
        //
        // In this test the worker has no MPC context, so the wrapper
        // errors before reaching the view-call layer — exactly the
        // contract we want: cached-master serving is gated behind a
        // properly configured worker.
        use std::str::FromStr;
        let state = test_state();
        let vault = near_primitives::types::AccountId::from_str("vault.alice.testnet").unwrap();
        state
            .keystore
            .read()
            .await
            .add_customer(vault.clone(), [9u8; 32]);

        let err = state
            .ensure_customer_loaded(Some(&crate::crypto::Customer::Vault(vault.clone())))
            .await
            .expect_err(
                "cache hit must not short-circuit the MPC-context guard \
                 — full re-verify happens at the next layer",
            );
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("MPC CKD context") || msg.contains("non-TEE"),
            "error must surface the missing MPC context, got: {}",
            msg
        );
    }

    // ============== Vault-scope helpers ==============
    // Audit finding I7: pin behaviour of the new request-extraction
    // helpers and the accessor → contract-JSON adapter. Without these
    // tests, future drift between the worker enum and the contract
    // enum (e.g. someone adding `#[serde(tag = "type")]` to either)
    // would silently break decrypt — accessor lookups would target
    // the wrong row and `get_secret_with_vault` would always return
    // `(None, None)`.

    use axum::http::HeaderMap;

    #[test]
    fn extract_customer_from_header_absent_is_none() {
        let h = HeaderMap::new();
        assert!(extract_customer_from_header(&h).unwrap().is_none());
    }

    #[test]
    fn extract_customer_from_header_empty_is_none() {
        let mut h = HeaderMap::new();
        h.insert("X-Customer-Vault", "".parse().unwrap());
        assert!(extract_customer_from_header(&h).unwrap().is_none());
        h.insert("X-Customer-Vault", "   ".parse().unwrap());
        assert!(extract_customer_from_header(&h).unwrap().is_none());
    }

    #[test]
    fn extract_customer_from_header_valid_account() {
        let mut h = HeaderMap::new();
        h.insert("X-Customer-Vault", "vault.alice.testnet".parse().unwrap());
        let result = extract_customer_from_header(&h).unwrap().unwrap();
        assert_eq!(result.to_string(), "vault.alice.testnet");
    }

    #[test]
    fn extract_customer_from_header_trims_whitespace() {
        let mut h = HeaderMap::new();
        h.insert("X-Customer-Vault", "  vault.alice.testnet  ".parse().unwrap());
        let result = extract_customer_from_header(&h).unwrap().unwrap();
        assert_eq!(result.to_string(), "vault.alice.testnet");
    }

    #[test]
    fn extract_customer_from_header_malformed_id_errors() {
        // No silent fallback to default master — that's the
        // anti-typo guarantee.
        let mut h = HeaderMap::new();
        h.insert("X-Customer-Vault", "INVALID UPPERCASE".parse().unwrap());
        let err = extract_customer_from_header(&h).unwrap_err();
        match err {
            ApiError::BadRequest(msg) => assert!(msg.contains("X-Customer-Vault")),
            other => panic!("expected BadRequest, got {:?}", other),
        }
    }

    #[test]
    fn parse_optional_vault_id_treats_none_empty_whitespace_uniformly() {
        assert!(parse_optional_vault_id(None).unwrap().is_none());
        assert!(parse_optional_vault_id(Some("")).unwrap().is_none());
        assert!(parse_optional_vault_id(Some("   ")).unwrap().is_none());
        assert!(parse_optional_vault_id(Some("\t")).unwrap().is_none());
    }

    #[test]
    fn parse_optional_vault_id_valid() {
        let result = parse_optional_vault_id(Some("vault.alice.testnet")).unwrap().unwrap();
        assert_eq!(result.to_string(), "vault.alice.testnet");
    }

    #[test]
    fn parse_optional_vault_id_malformed_errors() {
        let err = parse_optional_vault_id(Some("INVALID")).unwrap_err();
        match err {
            ApiError::BadRequest(msg) => assert!(msg.contains("vault_id")),
            other => panic!("expected BadRequest, got {:?}", other),
        }
    }

    // ============== accessor_to_contract_json — frozen contract ==============
    // These tests pin the EXACT JSON shape sent to the contract for
    // every accessor variant. If the contract enum tagging ever
    // changes, OR the worker enum tagging changes, these tests fail
    // — and that failure is what protects every secret stored on
    // chain from silent decryption misses.

    #[test]
    fn accessor_to_contract_json_repo_normalizes_url() {
        let a = SecretAccessor::Repo {
            repo: "https://github.com/alice/repo".into(),
            branch: Some("main".into()),
        };
        let json = accessor_to_contract_json(&a);
        assert_eq!(
            json,
            serde_json::json!({"Repo": {"repo": "github.com/alice/repo", "branch": "main"}})
        );
    }

    #[test]
    fn accessor_to_contract_json_repo_null_branch() {
        // Null branch must serialise as JSON null (NOT omitted) — the
        // contract's wildcard-fallback logic relies on the field
        // being present.
        let a = SecretAccessor::Repo {
            repo: "github.com/alice/repo".into(),
            branch: None,
        };
        let json = accessor_to_contract_json(&a);
        assert_eq!(
            json,
            serde_json::json!({"Repo": {"repo": "github.com/alice/repo", "branch": null}})
        );
    }

    #[test]
    fn accessor_to_contract_json_wasm_hash() {
        let a = SecretAccessor::WasmHash { hash: "abc123".into() };
        let json = accessor_to_contract_json(&a);
        assert_eq!(json, serde_json::json!({"WasmHash": {"hash": "abc123"}}));
    }

    #[test]
    fn accessor_to_contract_json_project() {
        let a = SecretAccessor::Project { project_id: "alice.near/myapp".into() };
        let json = accessor_to_contract_json(&a);
        assert_eq!(json, serde_json::json!({"Project": {"project_id": "alice.near/myapp"}}));
    }

    #[test]
    fn accessor_to_contract_json_system_payment_key_uses_camelcase() {
        // Critical: the contract's `System(SystemSecretType)` is a tuple
        // variant, so `{"System": "PaymentKey"}` (string, CamelCase),
        // not `{"System": "payment_key"}` or `{"System": {"PaymentKey": null}}`.
        let a = SecretAccessor::System { secret_type: SystemSecretType::PaymentKey };
        let json = accessor_to_contract_json(&a);
        assert_eq!(json, serde_json::json!({"System": "PaymentKey"}));
    }

    #[test]
    fn system_secret_type_helpers_disagree_on_case() {
        // Drift guard: contract format is CamelCase, seed format is
        // snake_case. If both helpers ever drift to the same value,
        // either contract lookups break (System: payment_key won't
        // match) or seed format breaks (system:PaymentKey:... is a
        // different seed). This test is the canary.
        let s = SystemSecretType::PaymentKey;
        assert_eq!(s.as_contract_str(), "PaymentKey");
        assert_eq!(s.as_seed_str(), "payment_key");
        assert_ne!(s.as_contract_str(), s.as_seed_str());
    }

    // ============== map_verify_error HTTP status mapping ==============
    // The caller-side / worker-side
    // split. These tests pin which VerifyError variant maps to which
    // ApiError so a future change (e.g. someone moving an arm by
    // accident) shows up as a unit-test failure rather than a
    // production caller suddenly retrying or surfacing the wrong
    // status to its end-user.

    use crate::vault_verifier::VerifyError;
    use std::str::FromStr as _;

    fn vault() -> near_primitives::types::AccountId {
        near_primitives::types::AccountId::from_str("vault.alice.testnet").unwrap()
    }

    fn assert_bad_request(e: ApiError) {
        match e {
            ApiError::BadRequest(_) => {}
            other => panic!("expected BadRequest, got {:?}", other),
        }
    }
    fn assert_forbidden(e: ApiError) {
        match e {
            ApiError::Forbidden(_) => {}
            other => panic!("expected Forbidden, got {:?}", other),
        }
    }
    fn assert_internal(e: ApiError) {
        match e {
            ApiError::InternalError(_) => {}
            other => panic!("expected InternalError, got {:?}", other),
        }
    }

    #[test]
    fn map_verify_error_already_banned_is_403() {
        // Banned vault is a security signal that the caller's request
        // CAN'T succeed regardless of retries. 403 says so plainly.
        assert_forbidden(map_verify_error(&vault(), VerifyError::AlreadyBanned));
    }

    #[test]
    fn map_verify_error_caller_side_failures_are_400() {
        // Each arm here represents a CALLER-side failure mode:
        // either the vault was deployed wrong (FullAccess key,
        // misconfigured TEE key, wrong DAO) or its state is in a
        // non-eligible phase (unlocked, recovering). All must
        // surface as 400 so callers don't retry.
        assert_bad_request(map_verify_error(
            &vault(),
            VerifyError::CodeHashNotApproved { code_hash: "abc".into() },
        ));
        assert_bad_request(map_verify_error(&vault(), VerifyError::CodeHashMissing));
        assert_bad_request(map_verify_error(&vault(), VerifyError::FullAccessKeyPresent));
        assert_bad_request(map_verify_error(
            &vault(),
            VerifyError::FunctionCallKeyMisconfigured {
                receiver: "bad".into(),
                methods: vec![],
            },
        ));
        assert_bad_request(map_verify_error(
            &vault(),
            VerifyError::UnexpectedAccessKeyCount { expected: 1, got: 2 },
        ));
        assert_bad_request(map_verify_error(
            &vault(),
            VerifyError::TeeKeyMismatch {
                field: "access key",
                expected: "ed25519:a".into(),
                found: "ed25519:b".into(),
            },
        ));
        assert_bad_request(map_verify_error(
            &vault(),
            VerifyError::VaultStateOutOfBounds("the exit window is 0 s".into()),
        ));
        assert_bad_request(map_verify_error(
            &vault(),
            VerifyError::KeystoreDaoMismatch {
                configured: "x".into(),
                on_chain: "y".into(),
            },
        ));
        assert_bad_request(map_verify_error(
            &vault(),
            VerifyError::MpcContractMismatch {
                configured: "x".into(),
                on_chain: "y".into(),
            },
        ));
        assert_bad_request(map_verify_error(&vault(), VerifyError::VaultUnlocked));
        assert_bad_request(map_verify_error(&vault(), VerifyError::VaultRecoveryInProgress));
    }

    #[test]
    fn map_verify_error_account_not_found_is_400() {
        // Ambiguous: vault doesn't exist OR rpc flake. Bias to 400
        // because dominant case is bad vault_id.
        let err = anyhow::anyhow!("account does not exist");
        assert_bad_request(map_verify_error(
            &vault(),
            VerifyError::AccountNotFound(err),
        ));
    }

    #[test]
    fn map_verify_error_rpc_failures_are_500() {
        // A flaky NEAR RPC must not surface as
        // 400 because callers won't retry on 4xx. These cases are
        // worker-side / system-side, callers SHOULD retry.
        let err = || anyhow::anyhow!("rpc timeout");
        assert_internal(map_verify_error(
            &vault(),
            VerifyError::KeystoreDaoUnreachable(err()),
        ));
        assert_internal(map_verify_error(
            &vault(),
            VerifyError::AccessKeyListUnreachable(err()),
        ));
        assert_internal(map_verify_error(
            &vault(),
            VerifyError::VaultStateUnreachable(err()),
        ));
    }

    #[test]
    fn map_verify_error_contract_shape_mismatch_is_500() {
        // A contract returning malformed JSON
        // is a contract bug or version mismatch — NOT a caller bug.
        // Caller has done nothing wrong; surfacing 400 would be a
        // lie.
        assert_internal(map_verify_error(
            &vault(),
            VerifyError::KeystoreDaoMalformed { method: "is_vault_banned".into() },
        ));
        assert_internal(map_verify_error(
            &vault(),
            VerifyError::VaultStateInvalid("missing keystore_dao".into()),
        ));
    }

    // ============== Handler-level customer isolation ==============
    // Builds on the crypto-layer isolation tests in `crypto.rs`. At
    // the handler layer the only customer-facing surface that we can
    // exercise without an HTTP test server is `AppState::ensure_customer_loaded`.
    // The `crypto.rs` tests already prove the underlying derive_*
    // calls produce disjoint output per customer; here we simply
    // verify the gate's behaviour matrix:

    #[tokio::test]
    async fn ensure_customer_loaded_treats_cached_and_uncached_uniformly_without_mpc() {
        // The api-layer wrapper used to fast-path on `has_customer`,
        // so cached masters were served without going through
        // `mpc_ckd::ensure_customer_loaded`'s on-chain verify. That
        // short-circuit is gone — every call now needs an MPC context
        // because the verify (and any subsequent re-load) happens at
        // the lower layer. Both a cached vault AND an uncached vault
        // must surface the same "no MPC context" error in non-TEE
        // mode; per-vault cache isolation is unit-tested at the
        // Keystore layer, not here.
        use std::str::FromStr;
        let state = test_state();
        let alice = near_primitives::types::AccountId::from_str("vault.alice.testnet").unwrap();
        let bob = near_primitives::types::AccountId::from_str("vault.bob.testnet").unwrap();

        // Pre-populate alice only; bob stays uncached.
        state
            .keystore
            .read()
            .await
            .add_customer(alice.clone(), [0xAA; 32]);

        for vault in [&alice, &bob] {
            let err = state
                .ensure_customer_loaded(Some(&crate::crypto::Customer::Vault(vault.clone())))
                .await
                .expect_err(
                    "wrapper must require MPC context regardless of cache state",
                );
            let msg = format!("{:#}", err);
            assert!(
                msg.contains("MPC CKD context") || msg.contains("non-TEE"),
                "non-TEE-mode error message expected for {vault}, got: {msg}"
            );
        }
    }

    // ============== Audit noteC2 — backward-compat smoke ==============
    // The plan (line 598) explicitly mandates: "запросы без
    // X-Customer-Vault header работают на default_master (legacy
    // clients)". Earlier audits caught customer-isolation invariants
    // at the gate level. This test drives a real wallet handler with
    // an EMPTY HeaderMap and asserts the derived address matches what
    // direct `keystore.derive_keypair(None, …)` produces — pinning
    // the legacy customer-less path against accidental regression.
    #[tokio::test]
    async fn handler_without_x_customer_vault_uses_default_master() {
        let state = test_state();
        // Wait for is_ready (test_state initialises with is_ready=true).

        // Snapshot the keystore's default-master output for the seed
        // the handler will build internally.
        let expected_seed = "wallet:test-wallet-id:near".to_string();
        let expected_pubkey = {
            let ks = state.keystore.read().await;
            let (_, vk) = ks.derive_keypair(None, &expected_seed).unwrap();
            hex::encode(vk.as_bytes())
        };

        // Drive the handler with an empty HeaderMap — proves the
        // legacy "no header → default master" path.
        let request = WalletDeriveAddressRequest {
                        wallet_id: "test-wallet-id".to_string(),
            chain: "near".to_string(),
            sub_path: None,
        };
        let response = wallet_derive_address_handler(
            axum::extract::State(state),
            axum::http::HeaderMap::new(),
            axum::Json(request),
        )
        .await
        .expect("handler must succeed without X-Customer-Vault header");

        assert_eq!(
            response.0.address, expected_pubkey,
            "derived address must match default-master derive_keypair output"
        );
    }

    #[tokio::test]
    async fn handler_with_empty_x_customer_vault_uses_default_master() {
        // An empty header value must be treated identically to no
        // header — `extract_customer_from_header` returns Ok(None).
        // This matters because some HTTP clients always send all
        // configured headers, even with empty values.
        let state = test_state();
        let expected_pubkey = {
            let ks = state.keystore.read().await;
            let (_, vk) = ks.derive_keypair(None, "wallet:abc:near").unwrap();
            hex::encode(vk.as_bytes())
        };

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("X-Customer-Vault", "".parse().unwrap());

        let request = WalletDeriveAddressRequest {
                        wallet_id: "abc".to_string(),
            chain: "near".to_string(),
            sub_path: None,
        };
        let response = wallet_derive_address_handler(
            axum::extract::State(state),
            headers,
            axum::Json(request),
        )
        .await
        .expect("empty header must be treated as no header");

        assert_eq!(response.0.address, expected_pubkey);
    }
}

/// A secret named after an agent belongs to that agent — both to read and to
/// have written.
///
/// These pin the rule itself rather than the handler around it: the handler
/// needs a NEAR client and a live contract, while the rule needs nothing at all,
/// and it is the rule that decides who reads a connector credential.
#[cfg(test)]
mod agent_secret_tests {
    use super::*;

    const AGENT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const OTHER_AGENT: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    fn refused(e: ApiError) -> String {
        match e {
            ApiError::Unauthorized(m) => m,
            other => panic!("expected a refusal, got {:?}", other),
        }
    }

    #[test]
    fn an_agent_reads_the_secret_its_own_wallet_stored() {
        enforce_agent_secret(AGENT, AGENT, AGENT)
            .expect("the agent's own secret must be readable by it");
    }

    /// An agent's account is public — it is in every top-up and every policy —
    /// so knowing one must buy nothing.
    #[test]
    fn another_agents_name_is_refused_however_it_was_learned() {
        let message = refused(
            enforce_agent_secret(AGENT, OTHER_AGENT, OTHER_AGENT)
                .expect_err("one agent must not read a secret addressed to another"),
        );
        assert!(
            message.contains("different agent"),
            "the refusal must say why: {message}"
        );
    }

    /// THE test of this section. `store_secrets` is open to anyone and the name
    /// is public, so a stranger can absolutely put a secret on chain under an
    /// agent's name — with themselves as owner, which is the one thing they
    /// cannot fake. Reading it would mean the connector running on THEIR
    /// mailbox, THEIR token.
    #[test]
    fn a_secret_planted_under_the_agents_name_by_someone_else_is_refused() {
        let message = refused(
            enforce_agent_secret(AGENT, "mallory.near", AGENT)
                .expect_err("a secret owned by anyone but the agent must be refused"),
        );
        assert!(
            message.contains("not left by the agent"),
            "the refusal must say why: {message}"
        );

        // Including when the planter is another agent, whose owner field is
        // just as implicit-account-shaped as the real one.
        refused(
            enforce_agent_secret(AGENT, OTHER_AGENT, AGENT)
                .expect_err("another agent is a stranger too"),
        );
    }

    /// Ordinary secrets keep working exactly as before. This is the check's
    /// blast radius, and it has to stay at zero for every name a human types.
    #[test]
    fn an_ordinary_profile_is_not_subject_to_the_rule() {
        for profile in ["production", "default", "staging", "7", "balance", ""] {
            enforce_agent_secret("alice.near", "bob.near", profile)
                .unwrap_or_else(|e| panic!("profile {profile:?} must pass untouched: {e:?}"));
        }
    }

    /// A named account is not shaped like an implicit one, so a human storing a
    /// secret under their own name — and letting others read it through an
    /// access condition — is untouched.
    #[test]
    fn a_named_account_never_triggers_the_rule() {
        enforce_agent_secret("alice.near", "alice.near", "alice.near").unwrap();
        enforce_agent_secret("mallory.near", "alice.near", "alice.near").unwrap();
    }

    /// The shape decides whether the rule fires at all, and it now comes from
    /// `shared_tee_helpers` — the same function the coordinator asks before it
    /// addresses a secret.
    ///
    /// The shape itself is tested there. What this pins is that the RULE is
    /// driven by it: a profile of that shape must be policed, and one of any
    /// other shape must pass untouched. Both halves have a silent failure —
    /// too wide and a human's secret falls under a rule written for agents, too
    /// narrow and an agent's connector credential is guarded by nothing.
    #[test]
    fn the_rule_fires_on_exactly_the_shared_account_shape() {
        for agentish in [AGENT, &"0".repeat(64), &"f".repeat(64)] {
            assert!(shared_tee_helpers::is_implicit_account(agentish));
            enforce_agent_secret("someone.near", agentish, agentish)
                .expect_err("a profile of this shape must be policed");
        }

        for ordinary in ["alice.near", &AGENT[..63], &AGENT.to_uppercase(), "production"] {
            assert!(!shared_tee_helpers::is_implicit_account(ordinary));
            enforce_agent_secret("someone.near", "other.near", ordinary)
                .expect("a profile of any other shape must pass untouched");
        }
    }
}

/// What stops either signing endpoint from becoming a transaction-forging
/// oracle.
///
/// Both sign with `wallet:{id}:near` — the wallet's own NEAR transaction key —
/// so a signature over an attacker-chosen 32-byte hash would BE a valid
/// transaction signature. Neither endpoint accepts a hash, and each blocks the
/// preimage by a different structural argument. Those arguments are load-bearing
/// and invisible in the code, which is what these tests are for.
#[cfg(test)]
mod signing_oracle_tests {
    use super::*;

    /// The first four bytes of a borsh-serialised NEAR transaction are the u32
    /// little-endian length of `signer_id`, and an account id is at most 64
    /// bytes. So ANY preimage whose first four bytes read as a larger number
    /// cannot be a transaction — which is the whole reason the domain string
    /// goes first.
    const MAX_ACCOUNT_ID_LEN: u32 = 64;

    fn first_u32_le(bytes: &[u8]) -> u32 {
        u32::from_le_bytes(bytes[..4].try_into().unwrap())
    }

    /// `/wallet/sign-secret-store` builds its own message, and the domain prefix
    /// is what makes it unusable as a transaction. Drop the prefix and this
    /// fails — which is the point, because nothing else would notice.
    #[test]
    fn the_secret_store_message_cannot_be_a_transaction() {
        let message = secret_store_message(
            "ed25519:aa",
            "connectors.outlayer.near/near-email",
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "Y2lwaGVy",
            "payer.near",
            "",
            "\"AllowAll\"",
        );

        // The DOMAIN is `store_secrets_for:`, and it deliberately did NOT move
        // when the contract method was renamed to
        // `store_agent_secret`. A domain's job is to be a unique,
        // non-transaction-shaped prefix that both sides agree on; renaming it
        // to follow a method name would invalidate every signature in flight
        // and buy nothing. It is a protocol constant, not a label.
        assert!(
            message.starts_with("store_secrets_for:"),
            "the domain must come FIRST — a prefix in the middle protects nothing"
        );
        assert!(
            first_u32_le(message.as_bytes()) > MAX_ACCOUNT_ID_LEN,
            "read as borsh, this preimage claims a signer_id longer than any \
             account can be, so no transaction has this shape"
        );
    }

    /// Byte-for-byte the string the contract rebuilds. Pinned, because the two
    /// sides never compare notes: a drifted format shows up as signatures the
    /// contract silently rejects, on a path nobody exercises until launch.
    #[test]
    fn the_secret_store_message_format_is_pinned() {
        // The contract pins the SAME string, from its own types, in
        // `contract/src/secrets.rs`. The two sides never compare notes at run
        // time — a drifted format shows up as signatures the contract silently
        // rejects — so the agreement is held by these two tests reading alike.
        assert_eq!(
            secret_store_message(
                "ed25519:ab",
                "a.near/p",
                "agent",
                "cipher",
                "payer.near",
                "",
                "\"AllowAll\"",
            ),
            "store_secrets_for:v1:ed25519:ab:8:a.near/p:agent:cipher:payer.near::\"AllowAll\""
        );

        // A vault-bound secret names its vault, and an absent vault leaves an
        // empty field rather than dropping one — a dropped field would shift
        // every field after it.
        assert_eq!(
            secret_store_message(
                "ed25519:ab",
                "a.near/p",
                "agent",
                "cipher",
                "payer.near",
                "vault.alice.near",
                "\"AllowAll\"",
            ),
            "store_secrets_for:v1:ed25519:ab:8:a.near/p:agent:cipher:payer.near:vault.alice.near:\"AllowAll\""
        );

        // `access` is LAST because it is JSON and may contain colons. Anything
        // earlier would make the boundaries ambiguous — except the accessor,
        // which is allowed to because the `8:` in front of it says how long it
        // is.
        let nested = secret_store_message(
            "ed25519:ab",
            "a.near/p",
            "agent",
            "cipher",
            "payer.near",
            "",
            "{\"Whitelist\":{\"accounts\":[\"a.near\"]}}",
        );
        assert!(nested.ends_with("{\"Whitelist\":{\"accounts\":[\"a.near\"]}}"));
    }

    /// The domain is `store_secrets_for:v1:`, and both sides must write it.
    ///
    /// It stayed at v1 through the length-prefix change deliberately. A version
    /// exists to keep two formats apart in the wild, and there is no v1 in the
    /// wild: the mechanism has never been on mainnet, and the only testnet
    /// secrets under the earlier format are ours. Bumping would have marked a
    /// boundary nobody is on either side of.
    ///
    /// The string is load-bearing regardless: the CONTRACT rebuilds it to
    /// verify, so a side writing anything else produces signatures the other
    /// silently rejects. Pinned here and there.
    #[test]
    fn the_domain_is_pinned() {
        let m = secret_store_message("ed25519:ab", "a.near/p", "agent", "c", "p.near", "", "\"AllowAll\"");
        assert!(m.starts_with("store_secrets_for:v1:"));
        assert!(
            !m.contains(":v2:"),
            "there is no v2 — the length prefix arrived inside v1, before anyone was using it"
        );
    }

    /// Every argument that decides what gets stored is inside the signature.
    ///
    /// Leave one out and a payer holding a signed call can resend the same
    /// bytes with that argument changed. For the PROJECT, nothing would leak —
    /// the ciphertext is sealed to one project's seed and decrypts under no
    /// other — but an authorisation that does not cover what it authorises
    /// holds only while a second, unrelated fact stays true. That is the shape
    /// this test exists to keep.
    #[test]
    fn changing_any_signed_field_changes_the_message() {
        let m = |pk, proj, prof, ct, payer, vault, access| {
            secret_store_message(pk, proj, prof, ct, payer, vault, access)
        };
        let base = m("ed25519:ab", "a.near/p", "agent", "cipher", "payer.near", "", "\"AllowAll\"");

        for other in [
            m("ed25519:cd", "a.near/p", "agent", "cipher", "payer.near", "", "\"AllowAll\""),
            m("ed25519:ab", "b.near/q", "agent", "cipher", "payer.near", "", "\"AllowAll\""),
            m("ed25519:ab", "a.near/p", "other", "cipher", "payer.near", "", "\"AllowAll\""),
            m("ed25519:ab", "a.near/p", "agent", "other", "payer.near", "", "\"AllowAll\""),
            m("ed25519:ab", "a.near/p", "agent", "cipher", "thief.near", "", "\"AllowAll\""),
            // The two that were added: who may READ it, and which master seals
            // it. Both were outside the signature at first.
            m("ed25519:ab", "a.near/p", "agent", "cipher", "payer.near", "vault.x.near", "\"AllowAll\""),
            m("ed25519:ab", "a.near/p", "agent", "cipher", "payer.near", "", "{\"Whitelist\":{\"accounts\":[\"thief.near\"]}}"),
        ] {
            assert_ne!(base, other, "a changed argument must change the message");
        }
    }

    /// The delete message, byte for byte, as `contract/src/secrets.rs` rebuilds
    /// it. Same reason as the store's pin: the two sides never compare notes at
    /// run time, so a drift shows up only as signatures the contract rejects.
    #[test]
    fn the_secret_delete_message_format_is_pinned() {
        assert_eq!(
            secret_delete_message("ed25519:ab", "a.near/p", "agent", "payer.near"),
            "delete_agent_secret:v1:ed25519:ab:8:a.near/p:agent:payer.near"
        );

        // A WASM-scoped secret is named by the contract's `wasm:` binding, and
        // the length in front of it counts THAT string, prefix included.
        assert_eq!(
            secret_delete_message("ed25519:ab", "wasm:beef", "agent", "payer.near"),
            "delete_agent_secret:v1:ed25519:ab:9:wasm:beef:agent:payer.near"
        );
    }

    /// A signature obtained to STORE must not destroy anything, and a delete
    /// signature must not store.
    ///
    /// Asserted on the DOMAIN rather than on the two strings differing: they
    /// also differ by field count, so an equality check between them would pass
    /// even if both domains read `store_secrets_for:` — which is the failure
    /// this test exists for and the one it used to miss.
    #[test]
    fn a_store_signature_cannot_delete() {
        let store = secret_store_message(
            "ed25519:ab",
            "a.near/p",
            "agent",
            "cipher",
            "payer.near",
            "",
            "\"AllowAll\"",
        );
        let delete = secret_delete_message("ed25519:ab", "a.near/p", "agent", "payer.near");

        assert!(store.starts_with("store_secrets_for:v1:"));
        assert!(delete.starts_with("delete_agent_secret:v1:"));
        assert!(
            !delete.starts_with("store_secrets_for:"),
            "one domain for both verbs would make a store signature a licence to delete"
        );
        assert!(
            first_u32_le(delete.as_bytes()) > MAX_ACCOUNT_ID_LEN,
            "the delete preimage must be unusable as a transaction too"
        );
    }

    /// Every field of a delete is inside its signature.
    ///
    /// A delete is the operation where an unbound field costs the most: the
    /// pair `(args, signature)` is public on chain forever, so anything left
    /// outside can be varied by whoever finds it.
    #[test]
    fn changing_any_delete_field_changes_the_message() {
        let base = secret_delete_message("ed25519:ab", "a.near/p", "agent", "payer.near");
        for other in [
            secret_delete_message("ed25519:cd", "a.near/p", "agent", "payer.near"),
            secret_delete_message("ed25519:ab", "b.near/q", "agent", "payer.near"),
            secret_delete_message("ed25519:ab", "a.near/p", "other", "payer.near"),
            secret_delete_message("ed25519:ab", "a.near/p", "agent", "thief.near"),
        ] {
            assert_ne!(base, other, "a changed argument must change the message");
        }
    }

    fn delete_request(payer: &str) -> SignSecretDeleteRequest {
        SignSecretDeleteRequest {
            wallet_id: "delete-wallet".into(),
            project_id: Some("a.near/p".into()),
            wasm_hash: None,
            payer: payer.into(),
        }
    }

    /// A delete is signed for the payer named, whoever it is: the payer sends
    /// the transaction, and the contract returns the deposit to the agent's
    /// account whoever sends it.
    #[tokio::test]
    async fn a_delete_is_signed_for_the_payer_named() {
        let state = super::tests::test_state();
        let Json(resp) = wallet_sign_secret_delete_handler(
            State(state.clone()),
            axum::http::HeaderMap::new(),
            Json(delete_request(" author.near ")),
        )
        .await
        .expect("a delete for a named payer is signed");

        let ks = state.keystore.read().await;
        let vk = ks.get_public_key_for_seed(None, "wallet:delete-wallet:near").unwrap();
        let account = hex::encode(vk.as_bytes());
        assert_eq!(resp.agent_account, account);
        let message = secret_delete_message(&resp.wallet_pubkey, "a.near/p", &account, "author.near");
        let hash = {
            use sha2::{Digest, Sha256};
            Sha256::digest(message.as_bytes())
        };
        let sig = ed25519_dalek::Signature::from_slice(&hex::decode(&resp.signature_hex).unwrap()).unwrap();
        use ed25519_dalek::Verifier;
        vk.verify(&hash, &sig).expect("the signature covers the payer named");
    }

    /// A delete with no payer is refused: the signature binds the account that
    /// sends it, and there is none.
    #[tokio::test]
    async fn a_delete_without_a_payer_is_refused() {
        let state = super::tests::test_state();
        for payer in ["", "   "] {
            let err = wallet_sign_secret_delete_handler(
                State(state.clone()),
                axum::http::HeaderMap::new(),
                Json(delete_request(payer)),
            )
            .await
            .expect_err("a delete without a payer is not signed");
            match err {
                ApiError::BadRequest(m) => assert!(m.contains("payer is required"), "unexpected message: {m}"),
                other => panic!("expected BadRequest for payer '{payer}', got {other:?}"),
            }
        }
    }

    /// The policy message, byte for byte, as `contract/src/wallet.rs` rebuilds
    /// it: domain, wallet key, the version this write stores, the new policy's
    /// lock, the length-prefixed blob, the sender.
    #[test]
    fn the_policy_store_message_format_is_pinned() {
        assert_eq!(
            policy_store_message("ed25519:ab", 3, true, false, 1_700_000_000, "Y2lwaGVy", "alice.near"),
            "store_wallet_policy:v3:ed25519:ab:3:1:0:1700000000:8:Y2lwaGVy:alice.near"
        );
        assert_eq!(
            policy_store_message("ed25519:ab", 1, false, true, 1_700_000_000, "Y2lwaGVy", "alice.near"),
            "store_wallet_policy:v3:ed25519:ab:1:0:1:1700000000:8:Y2lwaGVy:alice.near"
        );
    }

    /// No signature of another verb can be a policy, and no policy signature
    /// can be another verb.
    ///
    /// Asserted on the DOMAINS, because that is the property: three messages
    /// that begin differently cannot be substituted for one another however
    /// their remaining fields line up.
    #[test]
    fn the_three_domains_are_distinct() {
        let policy = policy_store_message("ed25519:ab", 1, false, false, 1_700_000_000, "cipher", "alice.near");
        let store = secret_store_message(
            "ed25519:ab",
            "a.near/p",
            "agent",
            "cipher",
            "alice.near",
            "",
            "\"AllowAll\"",
        );
        let delete = secret_delete_message("ed25519:ab", "a.near/p", "agent", "alice.near");

        assert!(policy.starts_with("store_wallet_policy:v3:"));
        assert!(store.starts_with("store_secrets_for:v1:"));
        assert!(delete.starts_with("delete_agent_secret:v1:"));
        assert!(
            first_u32_le(policy.as_bytes()) > MAX_ACCOUNT_ID_LEN,
            "the policy preimage must be unusable as a transaction too"
        );
    }

    /// Every field of a policy signature is inside it — including the account
    /// that may send it.
    #[test]
    fn changing_any_policy_field_changes_the_message() {
        let base = policy_store_message("ed25519:ab", 1, false, false, 1_700_000_000, "cipher", "alice.near");
        for other in [
            policy_store_message("ed25519:cd", 1, false, false, 1_700_000_000, "cipher", "alice.near"),
            policy_store_message("ed25519:ab", 2, false, false, 1_700_000_000, "cipher", "alice.near"),
            policy_store_message("ed25519:ab", 1, true, false, 1_700_000_000, "cipher", "alice.near"),
            policy_store_message("ed25519:ab", 1, false, true, 1_700_000_000, "cipher", "alice.near"),
            policy_store_message("ed25519:ab", 1, false, false, 1_700_000_001, "cipher", "alice.near"),
            policy_store_message("ed25519:ab", 1, false, false, 1_700_000_000, "other", "alice.near"),
            policy_store_message("ed25519:ab", 1, false, false, 1_700_000_000, "cipher", "thief.near"),
        ] {
            assert_ne!(base, other, "a changed argument must change the message");
        }
    }

    /// The seeds this endpoint seals to are the ones the READ path rebuilds.
    ///
    /// Written out literally rather than by calling the same helper, because a
    /// helper compared against itself agrees by construction. These strings are
    /// copied from the `/decrypt` and `/get-or-create-secrets` match arms; if
    /// one of those is edited, this is what says so — and the symptom it
    /// replaces is a secret that stores fine and cannot be read months later.
    #[test]
    fn the_agent_seeds_match_the_read_path() {
        let agent = "a1b2c3";
        assert_eq!(
            AgentSecretTarget::Project("owner.near/app".to_string()).seed(agent),
            format!("project:{}:{}", "owner.near/app", agent)
        );
        assert_eq!(
            AgentSecretTarget::WasmHash("beef".to_string()).seed(agent),
            format!("wasm_hash:{}:{}", "beef", agent)
        );
    }

    /// The binding is the CONTRACT's spelling, which is not the seed's.
    ///
    /// `wasm:` in the signed message, `wasm_hash:` in the seed. Two strings for
    /// two jobs; swapping them produces either a signature the contract rejects
    /// or a secret the worker cannot open, and neither failure names the cause.
    #[test]
    fn the_bindings_are_the_contracts_spelling() {
        assert_eq!(
            AgentSecretTarget::Project("owner.near/app".to_string()).binding(),
            "owner.near/app"
        );
        assert_eq!(
            AgentSecretTarget::WasmHash("beef".to_string()).binding(),
            "wasm:beef"
        );
    }

    /// One scope or the other, never both and never neither.
    #[test]
    fn an_agent_secret_names_exactly_one_scope() {
        assert_eq!(
            AgentSecretTarget::from_fields(Some("a.near/p"), None).unwrap(),
            AgentSecretTarget::Project("a.near/p".to_string())
        );
        assert_eq!(
            AgentSecretTarget::from_fields(None, Some("beef")).unwrap(),
            AgentSecretTarget::WasmHash("beef".to_string())
        );

        // Blank is not a choice: an empty string would otherwise seal a secret
        // to `project::{agent}` and look like a project scope forever after.
        assert!(AgentSecretTarget::from_fields(Some("   "), None).is_err());
        assert!(AgentSecretTarget::from_fields(None, None).is_err());
        assert!(AgentSecretTarget::from_fields(Some("a.near/p"), Some("beef")).is_err());
    }

    /// A shouted hash is the same hash.
    ///
    /// The contract lowercases the accessor before it becomes a storage key, so
    /// the worker reads it back in lower case and rebuilds a lower-case seed. A
    /// secret sealed here under the shouted spelling would be one nothing can
    /// open — and the signature would name an accessor the contract does not
    /// store, so it would not even land.
    #[test]
    fn a_wasm_hash_is_lowercased_to_match_the_chain() {
        let target = AgentSecretTarget::from_fields(None, Some("BEEF")).unwrap();
        assert_eq!(target, AgentSecretTarget::WasmHash("beef".to_string()));
        assert_eq!(target.binding(), "wasm:beef");
        assert_eq!(target.seed("agent"), "wasm_hash:beef:agent");
    }

    /// `/wallet/sign-policy` has a domain NOW, but the older argument still
    /// holds and is worth keeping: what protected it before was the ORDER — the
    /// base64 decode and the AEAD decrypt both run BEFORE the signature — and
    /// the first of those is what this pins. Two independent reasons a
    /// transaction cannot come out of that endpoint are better than one.
    ///
    /// A transaction's borsh has NUL bytes in the length prefix, and NUL is not
    /// in the base64 alphabet, so a preimage that survives decoding cannot be
    /// one. Move the signing above the decode and this argument evaporates.
    #[test]
    fn a_transaction_preimage_is_not_valid_base64() {
        // A plausible transaction: signer_id of 10 bytes, then the account.
        let mut tx = Vec::new();
        tx.extend_from_slice(&10u32.to_le_bytes());
        tx.extend_from_slice(b"alice.near");
        tx.extend_from_slice(&[0u8; 32]); // public key
        assert!(
            first_u32_le(&tx) <= MAX_ACCOUNT_ID_LEN,
            "a real transaction starts with a plausible account length"
        );

        let as_text = String::from_utf8_lossy(&tx).to_string();
        assert!(
            base64::decode(&as_text).is_err(),
            "a transaction preimage must not survive the base64 decode that \
             happens before /wallet/sign-policy signs anything"
        );
    }
}

#[cfg(test)]
mod reserved_keys_tests {
    use super::{reject_reserved_secret_keys, RESERVED_SECRET_KEYS};

    /// The check every door shares: refuse, name every offender, leave
    /// everything else alone.
    #[test]
    fn the_shared_check_refuses_every_reserved_name_and_nothing_else() {
        for name in RESERVED_SECRET_KEYS {
            let err = reject_reserved_secret_keys([*name].into_iter())
                .expect_err("a reserved name must be refused");
            assert!(
                format!("{err:?}").contains(name),
                "the refusal for {name} does not say which key was wrong, so the owner has to \
                 guess which of their secrets to rename"
            );
        }
        assert!(reject_reserved_secret_keys(["API_KEY", "DB_URL"].into_iter()).is_ok());
        // Case matters: the environment is case-sensitive, so a lowercase
        // spelling is a different variable and reserving it would take a name
        // from the owner for nothing.
        assert!(reject_reserved_secret_keys(["wallet_id"].into_iter()).is_ok());

        // All offenders in one answer — an owner editing a JSON blob should
        // need one round trip, not one per key.
        let err =
            reject_reserved_secret_keys(["API_KEY", "WALLET_ID", "NEAR_SENDER_ID"].into_iter())
                .expect_err("a batch containing reserved names must be refused");
        let text = format!("{err:?}");
        assert!(text.contains("WALLET_ID") && text.contains("NEAR_SENDER_ID"), "{text}");
        assert!(!text.contains("API_KEY"), "a legal key was named as an offender: {text}");
    }

    /// The worker's list of injected variables, read from its source.
    ///
    /// A cross-crate read rather than a shared constant on purpose: the two
    /// binaries ship in different images and are deployed separately, so a
    /// compile-time dependency would say nothing about what is actually
    /// running. What matters is that whoever EDITS the worker is told, in the
    /// same working tree, that the keystore has to change too.
    fn worker_system_env_vars() -> Vec<String> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../worker/src/main.rs");
        let src = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read the worker source at {path}: {e}"));
        let (_, after) = src
            .split_once("pub const SYSTEM_ENV_VARS: &[&str] = &[")
            .expect("worker::SYSTEM_ENV_VARS — the list this test exists to follow — is gone");
        let (body, _) = after
            .split_once("];")
            .expect("SYSTEM_ENV_VARS is not terminated");

        let mut names = Vec::new();
        let mut rest = body;
        while let Some(open) = rest.find('"') {
            let after_open = &rest[open + 1..];
            let Some(close) = after_open.find('"') else { break };
            names.push(after_open[..close].to_string());
            rest = &after_open[close + 1..];
        }
        names
    }

    /// Every variable the worker injects must be refused as a secret key.
    ///
    /// Without this the two lists drift silently, and drift here is not
    /// cosmetic: a worker-injected name that is NOT reserved can be set as a
    /// secret, and the guest then reads a caller-chosen value as a fact about
    /// its run. That is how `OUTLAYER_PROJECT_OWNER`, `OUTLAYER_PROJECT_NAME`
    /// and `WALLET_ID` came to be forgeable — each was added to the worker and
    /// nobody remembered this list.
    #[test]
    fn every_worker_system_variable_is_a_reserved_secret_key() {
        let worker_vars = worker_system_env_vars();
        assert!(
            worker_vars.len() >= 20,
            "read only {} names out of worker::SYSTEM_ENV_VARS — the parse stopped matching the \
             list, so this guard is no longer guarding anything",
            worker_vars.len()
        );

        let unreserved: Vec<&String> = worker_vars
            .iter()
            .filter(|name| !RESERVED_SECRET_KEYS.contains(&name.as_str()))
            .collect();
        assert!(
            unreserved.is_empty(),
            "the worker injects {unreserved:?} into the guest, but a customer may still store \
             secrets under those names — add them to RESERVED_SECRET_KEYS"
        );
    }

    /// Every door that stores a secret has to consult the list.
    ///
    /// The two tests around this one compare LISTS. This one compares
    /// HANDLERS, and it exists because the gap that was found was neither list
    /// being wrong: `update_user_secrets` simply never asked. A list guard
    /// cannot see a door that does not consult it, which is why the hole
    /// survived a round of auditing that was looking straight at the lists.
    ///
    /// The set is derived from the source rather than written here: a handler
    /// counts if it works with a map of secret keys at all, so a fourth door
    /// added tomorrow is held to the same rule on the day it appears.
    #[test]
    fn every_handler_that_stores_secrets_refuses_reserved_names() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/api.rs");
        let src = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
        // Stop at the tests. This module names the same things it looks for,
        // and the last handler's chunk would otherwise run to end-of-file and
        // pass on the strength of this comment.
        let code = src.split("#[cfg(test)]").next().unwrap_or_default();
        // Both spellings are used at file scope; one form to split on.
        let normalized = code.replace("\npub async fn ", "\nasync fn ");

        let mut handles_secrets: Vec<(&str, bool)> = Vec::new();
        let mut chunks = normalized.split("\nasync fn ");
        chunks.next(); // everything before the first handler
        for chunk in chunks {
            let name = chunk.split('(').next().unwrap_or("").trim();
            // A body that names a secrets map is a body that can write one.
            // Deliberately loose: a false positive costs one call to the
            // guard, a false negative is the bug this test is about.
            if !(chunk.contains("secrets_map") || chunk.contains("req.secrets")) {
                continue;
            }
            handles_secrets.push((name, chunk.contains("reject_reserved_secret_keys")));
        }

        // The scan itself, pinned: if a rename or a reformat makes it stop
        // seeing handlers, an empty set would otherwise satisfy every
        // assertion below.
        for expected in ["pubkey_handler", "add_generated_secret_handler", "update_user_secrets_handler"] {
            assert!(
                handles_secrets.iter().any(|(name, _)| *name == expected),
                "the scan no longer finds {expected}, so this guard is guarding nothing — \
                 found: {:?}",
                handles_secrets.iter().map(|(n, _)| *n).collect::<Vec<_>>()
            );
        }

        let unguarded: Vec<&str> = handles_secrets
            .iter()
            .filter(|(_, guarded)| !guarded)
            .map(|(name, _)| *name)
            .collect();
        assert!(
            unguarded.is_empty(),
            "these handlers work with secret keys without calling \
             reject_reserved_secret_keys: {unguarded:?} — a caller can store a name the worker \
             injects, and the only thing left standing is the worker's own strip"
        );
    }

    /// The reverse direction is a WARNING, not a failure: reserving a name the
    /// worker does not inject costs a customer a key name and nothing else, and
    /// un-reserving one is itself a breaking change. So this test only pins the
    /// names that are deliberately reserved beyond the worker's list — today,
    /// none — so that the set is a decision rather than an accident.
    #[test]
    fn nothing_is_reserved_without_a_reason() {
        let worker_vars = worker_system_env_vars();
        let extra: Vec<&&str> = RESERVED_SECRET_KEYS
            .iter()
            .filter(|k| !worker_vars.iter().any(|w| w == *k))
            .collect();
        assert!(
            extra.is_empty(),
            "these keys are reserved but the worker never injects them: {extra:?} — either the \
             worker dropped a variable (then drop it here too) or the reservation needs a comment \
             saying what it is for"
        );
    }
}

#[cfg(test)]
mod the_door_judges_one_condition_for_one_caller {
    //! `judge_access` is the one place a stored condition becomes a verdict
    //! for a decrypt; the handler calls nothing else. An unreadable pattern is
    //! a 401 that names it — wherever it sits — and nothing is admitted on an
    //! error.
    use super::*;
    use crate::types::{AccessCondition, ComparisonOperator, LogicOperator, RunFacts};

    fn bad() -> AccessCondition {
        AccessCondition::AccountPattern { pattern: "(".to_string() }
    }

    #[tokio::test]
    async fn a_bad_pattern_under_not_is_a_401_naming_the_pattern() {
        let not_bad = AccessCondition::Not { condition: Box::new(bad()) };
        match judge_access(&not_bad, "anyone.near", None, RunFacts::default()).await {
            Err(ApiError::Unauthorized(m)) => {
                assert!(m.contains("AccountPattern `(`") && m.contains("cannot be compiled"), "{m}");
            }
            other => panic!("Not over an unreadable leaf must refuse with the pattern named, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_bad_leaf_under_or_and_and_is_the_same_401() {
        let or = AccessCondition::Logic {
            operator: LogicOperator::Or,
            conditions: vec![AccessCondition::Whitelist { accounts: vec!["bob.near".into()] }, bad()],
        };
        let and = AccessCondition::Logic { operator: LogicOperator::And, conditions: vec![AccessCondition::AllowAll, bad()] };
        for c in [or, and] {
            assert!(matches!(judge_access(&c, "alice.near", None, RunFacts::default()).await, Err(ApiError::Unauthorized(m)) if m.contains("cannot be compiled")));
        }
    }

    #[tokio::test]
    async fn a_denial_carries_the_conditions_own_sentence() {
        let wl = AccessCondition::Whitelist { accounts: vec!["bob.near".into()] };
        match judge_access(&wl, "alice.near", None, RunFacts::default()).await {
            Err(ApiError::Unauthorized(m)) => assert!(m.starts_with("Access denied by access condition"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert!(judge_access(&wl, "bob.near", None, RunFacts::default()).await.is_ok());
        assert!(judge_access(&AccessCondition::AllowAll, "anyone.near", None, RunFacts::default()).await.is_ok());
    }

    #[tokio::test]
    async fn a_lapsed_grant_is_named_to_the_caller_it_bound_and_to_nobody_else() {
        let dated = |a: &str| AccessCondition::Logic {
            operator: LogicOperator::And,
            conditions: vec![
                AccessCondition::Whitelist { accounts: vec![a.into()] },
                AccessCondition::ValidUntil { until_ns: "1".into() },
            ],
        };
        let grants = AccessCondition::Logic {
            operator: LogicOperator::Or,
            conditions: vec![AccessCondition::Whitelist { accounts: vec!["owner.near".into()] }, dated("agent.near")],
        };
        match judge_access(&grants, "agent.near", None, RunFacts::default()).await {
            Err(ApiError::Unauthorized(m)) => assert!(m.ends_with("its time limit passed at 1970-01-01T00:00:00Z"), "{m}"),
            other => panic!("{other:?}"),
        }
        match judge_access(&grants, "stranger.near", None, RunFacts::default()).await {
            Err(ApiError::Unauthorized(m)) => assert_eq!(m, "Access denied by access condition", "not named, so no date"),
            other => panic!("{other:?}"),
        }
        assert!(judge_access(&grants, "owner.near", None, RunFacts::default()).await.is_ok());
    }

    #[tokio::test]
    async fn a_condition_past_the_pattern_bounds_is_refused_whole_before_any_compile() {
        let leaf = |i: usize| AccessCondition::AccountPattern { pattern: format!("a{i}\\.near") };
        let mut seventeen: Vec<_> = (0..17).map(leaf).collect();
        seventeen.push(AccessCondition::AllowAll);
        let tree = AccessCondition::Logic { operator: LogicOperator::Or, conditions: seventeen };
        match judge_access(&tree, "anyone.near", None, RunFacts::default()).await {
            Err(ApiError::Unauthorized(m)) => assert!(m.contains("17 AccountPattern leaves"), "{m}"),
            other => panic!("AllowAll beside 17 patterns must still refuse: {other:?}"),
        }
        let sixteen = AccessCondition::Logic { operator: LogicOperator::Or, conditions: (0..16).map(leaf).chain([AccessCondition::AllowAll]).collect() };
        assert!(judge_access(&sixteen, "anyone.near", None, RunFacts::default()).await.is_ok());
    }

    /// The deadline: it fires, firing is a REFUSAL, and a verdict that arrives
    /// in time is passed through untouched. On a paused clock, so the test
    /// costs no wall time and cannot flake.
    #[tokio::test]
    async fn the_evaluation_deadline_refuses_and_never_admits() {
        let tiny = std::time::Duration::from_millis(5);
        // Fires: a future that outlasts it yields an error, not a verdict —
        // and the verdict it would have produced is an ADMISSION, so this is
        // the case that must not leak through.
        let slow = async {
            tokio::time::sleep(tiny * 20).await;
            Ok::<bool, anyhow::Error>(true)
        };
        match within_deadline(tiny, slow).await {
            Err(ApiError::InternalError(m)) => {
                assert!(m.contains("could not be evaluated within"), "{m}");
                // Not a verdict about the caller: a 401 here would read as
                // "denied by the condition", and an Ok would admit.
            }
            other => panic!("a deadline that fires must refuse: {other:?}"),
        }

        // Does not fire: a verdict inside the deadline arrives as it was.
        let quick = async { Ok::<bool, anyhow::Error>(true) };
        let inner = within_deadline(ACCESS_EVALUATION_DEADLINE, quick).await.expect("inside the deadline");
        assert!(inner.expect("no error"), "a verdict must pass through untouched");

        let refused = async { Ok::<bool, anyhow::Error>(false) };
        assert!(!within_deadline(ACCESS_EVALUATION_DEADLINE, refused).await.unwrap().unwrap());
    }

    /// The chain-read bound is refused at the door, before the chain is asked
    /// once — and the ORDER is the point: five leaves get past the bound and
    /// fail on the missing client, six never reach it.
    #[tokio::test]
    async fn a_condition_past_the_chain_read_bound_never_asks_the_chain() {
        let read = || AccessCondition::NearBalance {
            operator: crate::types::ComparisonOperator::Gte,
            value: "1".to_string(),
        };
        let tree = |n: usize| AccessCondition::Logic {
            operator: LogicOperator::Or,
            conditions: (0..n).map(|_| read()).collect(),
        };

        match judge_access(&tree(6), "anyone.near", None, RunFacts::default()).await {
            Err(ApiError::Unauthorized(m)) => {
                assert!(m.contains("asks the chain 6 times"), "{m}");
            }
            other => panic!("six chain reads must be refused by the bound: {other:?}"),
        }

        // Five are within the bound, so the refusal that follows is the
        // missing client — the bound did not answer for it.
        match judge_access(&tree(5), "anyone.near", None, RunFacts::default()).await {
            Err(ApiError::InternalError(m)) => {
                assert!(!m.contains("asks the chain"), "the bound answered for five: {m}");
                assert!(m.contains("no NEAR client"), "{m}");
            }
            other => panic!("five chain reads must reach evaluation: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_chain_read_that_cannot_run_is_this_services_failure_not_an_admission() {
        let balance = AccessCondition::NearBalance { operator: ComparisonOperator::Gte, value: "1".into() };
        assert!(matches!(judge_access(&balance, "anyone.near", None, RunFacts::default()).await, Err(ApiError::InternalError(_))));
        let negated = AccessCondition::Not { condition: Box::new(balance) };
        assert!(matches!(judge_access(&negated, "anyone.near", None, RunFacts::default()).await, Err(ApiError::InternalError(_))));
    }
}

/// A payment key's top-up: the row is read from the contract, its blob comes
/// out sealed again, and what the worker reads of it is the key's name — with
/// the keystore's statement of it — never the key.
#[cfg(test)]
mod a_top_up_reads_the_chains_row_and_never_answers_the_key {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const KEY: &str = "pk-secret-value";
    const DAO: &str = "dao.test";

    /// The rows the contract of these tests holds: `(owner, nonce)` → the
    /// row's sealed blob, base64.
    type Rows = Arc<Mutex<std::collections::HashMap<(String, String), String>>>;

    /// A chain that answers `get_secret_with_vault` from `rows`.
    async fn chain(rows: Rows) -> String {
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let rows = rows.clone();
                async move {
                    let params = &body["params"];
                    let args: serde_json::Value = base64::decode(params["args_base64"].as_str().unwrap_or_default())
                        .ok()
                        .and_then(|b| serde_json::from_slice(&b).ok())
                        .unwrap_or(json!({}));
                    assert_eq!(params["method_name"], "get_secret_with_vault");
                    assert_eq!(args["accessor"], json!({ "System": "PaymentKey" }), "only a payment key's row is read");
                    assert_eq!(params["finality"], "final", "the row a name is stated from is the final block's");
                    let row = (args["owner"].as_str().unwrap().to_string(), args["profile"].as_str().unwrap().to_string());
                    let profile = rows.lock().unwrap().get(&row).map(|sealed| json!({ "encrypted_secrets": sealed }));
                    let answer = json!({ "profile": profile, "vault_id": null });
                    Json(json!({
                        "jsonrpc": "2.0", "id": body["id"],
                        "result": { "block_hash": "11111111111111111111111111111111", "block_height": 1, "logs": [], "result": answer.to_string().into_bytes() }
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    /// [`chain`], answering each row with the vault binding `vault` holds.
    async fn chain_with_vault(rows: Rows, vault: Arc<Mutex<Option<String>>>) -> String {
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let (rows, vault) = (rows.clone(), vault.clone());
                async move {
                    let params = &body["params"];
                    let args: serde_json::Value = base64::decode(params["args_base64"].as_str().unwrap_or_default())
                        .ok()
                        .and_then(|b| serde_json::from_slice(&b).ok())
                        .unwrap_or(json!({}));
                    let row = (args["owner"].as_str().unwrap_or_default().to_string(), args["profile"].as_str().unwrap_or_default().to_string());
                    let profile = rows.lock().unwrap().get(&row).map(|sealed| json!({ "encrypted_secrets": sealed }));
                    let answer = json!({ "profile": profile, "vault_id": *vault.lock().unwrap() });
                    Json(json!({
                        "jsonrpc": "2.0", "id": body["id"],
                        "result": { "block_hash": "11111111111111111111111111111111", "block_height": 1, "logs": [], "result": answer.to_string().into_bytes() }
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    /// A keystore over a chain holding `rows`; registered in the DAO with
    /// `registration` when one is given.
    async fn stand(registration: Option<near_crypto::SecretKey>) -> (AppState, Rows) {
        let rows: Rows = Default::default();
        let url = chain(rows.clone()).await;
        let config = crate::config::Config { near_rpc_url: url.clone().into(), ..super::tests::test_state().config };
        let near_client = crate::near::NearClient::new(&url, "outlayer.test").unwrap();
        let state = AppState::new(crate::crypto::Keystore::generate(), config, Some(near_client));
        state.mark_ready();
        if let Some(secret_key) = registration {
            state.set_mpc_context(
                crate::mpc_ckd::MpcCkdConfig {
                    mpc_contract_id: "v1.signer.test".parse().unwrap(),
                    mpc_public_key: "unused".into(),
                    near_rpc_url: url,
                    keystore_dao_id: DAO.parse().unwrap(),
                },
                near_crypto::InMemorySigner { account_id: DAO.parse().unwrap(), public_key: secret_key.public_key(), secret_key },
            );
        }
        (state, rows)
    }

    fn blob(balance: &str) -> serde_json::Value {
        json!({ "key": KEY, "initial_balance": balance, "project_ids": ["a.near/p"], "max_per_call": "500" })
    }

    /// Put `blob`, sealed under `seed`, on the contract as the row of `owner`:`nonce`.
    async fn store(state: &AppState, rows: &Rows, owner: &str, nonce: u32, seed: &str, blob: &serde_json::Value) {
        let sealed = base64::encode(state.keystore.read().await.encrypt(None, seed, blob.to_string().as_bytes()).unwrap());
        rows.lock().unwrap().insert((owner.to_string(), nonce.to_string()), sealed);
    }

    async fn top_up(state: &AppState, owner: &str, nonce: u32, amount: &str) -> Result<PaymentKeyTopUpResponse, ApiError> {
        payment_key_top_up_handler(State(state.clone()), Json(PaymentKeyTopUpRequest { owner: owner.into(), nonce, amount: amount.into() }))
            .await
            .map(|Json(r)| r)
    }

    #[tokio::test]
    async fn the_balance_grows_and_the_answer_names_the_key_by_its_hash() {
        use sha2::{Digest, Sha256};
        let (state, rows) = stand(None).await;
        let seed = "system:payment_key:alice.near:3";
        store(&state, &rows, "alice.near", 3, seed, &blob("1000")).await;
        let answer = top_up(&state, "alice.near", 3, "250").await.unwrap();

        assert_eq!(answer.new_balance, "1250");
        assert_eq!(answer.key_hash, hex::encode(Sha256::digest(KEY.as_bytes())));
        assert_eq!(answer.project_ids, vec!["a.near/p".to_string()]);
        assert_eq!(answer.max_per_call.as_deref(), Some("500"));
        assert!(!serde_json::to_string(&answer).unwrap().contains(KEY), "the key is in no field of the answer");
        assert_eq!(answer.statement, None, "a keystore with no registration key states nothing");

        // The new blob is the chain's with the new balance, under the same seed.
        let keystore = state.keystore.read().await;
        let resealed = base64::decode(answer.new_encrypted_data.unwrap()).unwrap();
        let opened: serde_json::Value = serde_json::from_slice(&keystore.decrypt(None, seed, &resealed).unwrap()).unwrap();
        assert_eq!(opened, blob("1250"));
    }

    #[tokio::test]
    async fn a_zero_amount_names_the_key_and_reseals_nothing() {
        let (state, rows) = stand(None).await;
        store(&state, &rows, "alice.near", 0, "system:payment_key:alice.near:0", &blob("0")).await;
        let answer = top_up(&state, "alice.near", 0, "0").await.unwrap();
        assert_eq!(answer.new_encrypted_data, None);
        assert_eq!(answer.new_balance, "0");
        assert_eq!(answer.key_hash.len(), 64);
    }

    /// The name is the keystore's word, signed by its registration key: the
    /// statement over exactly the answer's facts verifies under the key it
    /// names, and over another owner, nonce or key it does not.
    #[tokio::test]
    async fn the_name_is_stated_under_the_registration_key() {
        use ed25519_dalek::Verifier;
        let registration = near_crypto::SecretKey::from_random(near_crypto::KeyType::ED25519);
        let registered = registration.public_key();
        let (state, rows) = stand(Some(registration)).await;
        store(&state, &rows, "alice.near", 3, "system:payment_key:alice.near:3", &blob("1")).await;
        let answer = top_up(&state, "alice.near", 3, "0").await.unwrap();

        let stated = answer.statement.expect("a registered keystore states the name");
        assert_eq!(stated.keystore_public_key, registered.to_string());
        let near_crypto::PublicKey::ED25519(public) = registered else { unreachable!() };
        let key = ed25519_dalek::VerifyingKey::from_bytes(&public.0).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&hex::decode(&stated.signature).unwrap()).unwrap();
        let said = |owner: &str, nonce: u32, key_hash: &str| {
            crate::payment_key::statement(DAO, owner, nonce, key_hash, &answer.project_ids, answer.max_per_call.as_deref())
        };
        key.verify(said("alice.near", 3, &answer.key_hash).as_bytes(), &signature).unwrap();
        assert!(key.verify(said("victim.near", 3, &answer.key_hash).as_bytes(), &signature).is_err());
        assert!(key.verify(said("alice.near", 4, &answer.key_hash).as_bytes(), &signature).is_err());
        assert!(key.verify(said("alice.near", 3, &"00".repeat(32)).as_bytes(), &signature).is_err());
    }

    /// The blob is the contract's: a key the contract does not hold is not
    /// named, and nothing a caller sends stands in for the row.
    #[tokio::test]
    async fn a_key_the_contract_does_not_hold_is_not_named() {
        let (state, rows) = stand(None).await;
        // No row at all: the event may be a block ahead of the read.
        assert!(matches!(top_up(&state, "alice.near", 3, "1").await, Err(ApiError::Unavailable(_))));
        // A row sealed under another seed than this key's — a stored secret's,
        // another key's — is on the contract and still does not open.
        for seed in ["github.com/alice/app:alice.near", "system:payment_key:alice.near:4", "system:payment_key:bob.near:3"] {
            store(&state, &rows, "alice.near", 3, seed, &blob("1000")).await;
            assert!(matches!(top_up(&state, "alice.near", 3, "1").await, Err(ApiError::BadRequest(_))), "{seed}");
        }
        // An owner that would spell another seed.
        assert!(matches!(top_up(&state, "alice.near:3", 3, "1").await, Err(ApiError::BadRequest(_))));
        assert!(matches!(top_up(&state, "", 3, "1").await, Err(ApiError::BadRequest(_))));
    }

    /// A key bound to a vault is opened under that vault's master, as the
    /// contract's row says: on a keystore that cannot load a vault the top-up
    /// stops there, and the default master — under which this blob WOULD open
    /// — is not tried in its place.
    #[tokio::test]
    async fn a_vault_bound_key_is_never_opened_under_the_default_master() {
        let rows: Rows = Default::default();
        let vaults: Arc<Mutex<Option<String>>> = Default::default();
        let url = chain_with_vault(rows.clone(), vaults.clone()).await;
        let config = crate::config::Config { near_rpc_url: url.clone().into(), ..super::tests::test_state().config };
        let near_client = crate::near::NearClient::new(&url, "outlayer.test").unwrap();
        let state = AppState::new(crate::crypto::Keystore::generate(), config, Some(near_client));
        state.mark_ready();
        store(&state, &rows, "alice.near", 3, "system:payment_key:alice.near:3", &blob("1000")).await;

        assert!(top_up(&state, "alice.near", 3, "1").await.is_ok(), "under the default master the row opens");
        *vaults.lock().unwrap() = Some("vault.alice.near".to_string());
        assert!(top_up(&state, "alice.near", 3, "1").await.is_err(), "the row's vault binding is what decides the master");
    }

    /// A key bound to a vault this keystore serves: the row opens under the
    /// vault's master, the new blob is sealed under it again and under no
    /// other, and the name is stated as for any key. Once the DAO no longer
    /// verifies the vault, the same top-up stops.
    #[tokio::test]
    async fn a_vault_bound_key_is_topped_up_under_its_vaults_master() {
        use sha2::{Digest, Sha256};
        const VAULT: &str = "vault.alice.near";
        let rows: Rows = Default::default();
        let verified = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let url = {
            let (rows, verified) = (rows.clone(), verified.clone());
            let app = axum::Router::new().route(
                "/",
                axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                    let (rows, verified) = (rows.clone(), verified.clone());
                    async move {
                        let params = &body["params"];
                        let args: serde_json::Value = base64::decode(params["args_base64"].as_str().unwrap_or_default())
                            .ok()
                            .and_then(|b| serde_json::from_slice(&b).ok())
                            .unwrap_or(json!({}));
                        let answer = match params["method_name"].as_str().unwrap_or_default() {
                            "get_secret_with_vault" => {
                                let row = (args["owner"].as_str().unwrap_or_default().to_string(), args["profile"].as_str().unwrap_or_default().to_string());
                                let profile = rows.lock().unwrap().get(&row).map(|sealed| json!({ "encrypted_secrets": sealed }));
                                json!({ "profile": profile, "vault_id": VAULT })
                            }
                            "is_vault_verified" => {
                                assert_eq!((params["account_id"].as_str(), args["vault_id"].as_str()), (Some(DAO), Some(VAULT)));
                                json!(verified.load(std::sync::atomic::Ordering::SeqCst))
                            }
                            "get_state" => {
                                assert_eq!(params["account_id"], VAULT);
                                json!({ "parent": "alice.near", "unlocked": false })
                            }
                            other => panic!("a read this top-up has no reason to make: {other}"),
                        };
                        Json(json!({
                            "jsonrpc": "2.0", "id": body["id"],
                            "result": { "block_hash": "11111111111111111111111111111111", "block_height": 1, "logs": [], "result": answer.to_string().into_bytes() }
                        }))
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            format!("http://{addr}")
        };
        let config = crate::config::Config { near_rpc_url: url.clone().into(), ..super::tests::test_state().config };
        let near_client = crate::near::NearClient::new(&url, "outlayer.test").unwrap();
        let state = AppState::new(crate::crypto::Keystore::generate(), config, Some(near_client));
        state.mark_ready();
        let secret_key = near_crypto::SecretKey::from_random(near_crypto::KeyType::ED25519);
        state.set_mpc_context(
            crate::mpc_ckd::MpcCkdConfig {
                mpc_contract_id: "v1.signer.test".parse().unwrap(),
                mpc_public_key: "unused".into(),
                near_rpc_url: url,
                keystore_dao_id: DAO.parse().unwrap(),
            },
            near_crypto::InMemorySigner { account_id: DAO.parse().unwrap(), public_key: secret_key.public_key(), secret_key },
        );
        let vault = crate::crypto::Customer::Vault(VAULT.parse().unwrap());
        let seed = "system:payment_key:alice.near:3";
        {
            let keystore = state.keystore.read().await;
            keystore.add_customer(VAULT.parse().unwrap(), [9u8; 32]);
            let sealed = base64::encode(keystore.encrypt(Some(&vault), seed, blob("1000").to_string().as_bytes()).unwrap());
            rows.lock().unwrap().insert(("alice.near".to_string(), "3".to_string()), sealed);
        }

        let answer = top_up(&state, "alice.near", 3, "250").await.expect("the vault's row opens under the vault's master");
        assert_eq!(answer.new_balance, "1250");
        assert_eq!(answer.key_hash, hex::encode(Sha256::digest(KEY.as_bytes())));
        assert!(answer.statement.is_some(), "the name is stated");
        {
            let keystore = state.keystore.read().await;
            let resealed = base64::decode(answer.new_encrypted_data.unwrap()).unwrap();
            let opened: serde_json::Value = serde_json::from_slice(&keystore.decrypt(Some(&vault), seed, &resealed).unwrap()).unwrap();
            assert_eq!(opened, blob("1250"));
            assert!(keystore.decrypt(None, seed, &resealed).is_err(), "the new blob is not under the default master");
        }

        verified.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(top_up(&state, "alice.near", 3, "1").await.is_err(), "a vault the DAO no longer verifies is not served");
    }

    /// A contract that cannot be read, and a keystore that is not ready, answer
    /// with a refusal the worker repeats or reports — never with a name.
    #[tokio::test]
    async fn an_unread_contract_and_an_unready_keystore_name_nothing() {
        let (state, _rows) = stand(None).await;
        // Nothing listens on this keystore's RPC any more.
        let config = crate::config::Config { near_rpc_url: "http://127.0.0.1:1".to_string().into(), ..state.config.clone() };
        let unreachable = AppState::new(crate::crypto::Keystore::generate(), config, Some(crate::near::NearClient::new("http://127.0.0.1:1", "outlayer.test").unwrap()));
        unreachable.mark_ready();
        assert!(matches!(top_up(&unreachable, "alice.near", 3, "1").await, Err(ApiError::Unavailable(_))));

        let no_contract = AppState::new(crate::crypto::Keystore::generate(), state.config.clone(), None);
        no_contract.mark_ready();
        assert!(matches!(top_up(&no_contract, "alice.near", 3, "1").await, Err(ApiError::InternalError(_))));
    }

    /// The request has no field for a blob: one sent anyway is not read.
    #[test]
    fn the_request_carries_no_blob() {
        let request: PaymentKeyTopUpRequest =
            serde_json::from_value(json!({ "owner": "a.near", "nonce": 1, "amount": "2", "encrypted_data": "AAAA" })).unwrap();
        assert_eq!((request.owner.as_str(), request.nonce, request.amount.as_str()), ("a.near", 1, "2"));
        let src = include_str!("api.rs");
        let handler = &src[src.find("async fn payment_key_top_up_handler(").unwrap()..];
        let handler = &handler[..handler.find("\n}\n").unwrap()];
        assert!(handler.contains("get_secret_with_vault"), "the row is read from the contract");
        assert!(!handler.contains("headers"), "nothing of the request but its body names the key");
    }

    #[tokio::test]
    async fn a_blob_without_a_key_or_a_balance_and_an_amount_that_is_no_number_are_refused() {
        let (state, rows) = stand(None).await;
        let seed = "system:payment_key:alice.near:3";
        store(&state, &rows, "alice.near", 3, seed, &json!({ "initial_balance": "1" })).await;
        assert!(matches!(top_up(&state, "alice.near", 3, "1").await, Err(ApiError::BadRequest(_))));
        store(&state, &rows, "alice.near", 3, seed, &json!({ "key": KEY })).await;
        assert!(matches!(top_up(&state, "alice.near", 3, "1").await, Err(ApiError::BadRequest(_))));
        store(&state, &rows, "alice.near", 3, seed, &blob("1")).await;
        assert!(matches!(top_up(&state, "alice.near", 3, "-1").await, Err(ApiError::BadRequest(_))));
        store(&state, &rows, "alice.near", 3, seed, &blob(&u128::MAX.to_string())).await;
        assert!(matches!(top_up(&state, "alice.near", 3, "1").await, Err(ApiError::BadRequest(_))), "overflow");
    }
}

/// A seed a caller spells never starts at a declared-key root: a `Repo`
/// accessor's repo, or a raw seed, that does is refused wherever the keystore
/// would derive from it; every other one derives as before.
#[cfg(test)]
mod a_caller_seed_cannot_start_at_a_declared_key_root {
    use super::tests::test_state;
    use super::*;
    use crate::encryption_keys::ENCRYPTION_KEY_LABEL;
    use crate::signing_keys::SIGNING_KEY_LABEL;

    const REFUSED_REPOS: &[&str] = &[
        "signing-key",
        "encryption-key",
        "task-key",
        "task-key:v1:p0000000000000001",
        "signing-key:v1:ed25519:project:p0000000000000001",
        "https://encryption-key:v1:project:p0000000000000001",
        "  encryption-key:v1:wasm.git",
    ];

    #[test]
    fn the_roots_are_the_declared_families_roots() {
        assert!(SIGNING_KEY_LABEL.starts_with(DECLARED_KEY_ROOTS[0]));
        assert!(ENCRYPTION_KEY_LABEL.starts_with(DECLARED_KEY_ROOTS[1]));
        assert!(crate::task_keys::TASK_KEY_LABEL.starts_with(DECLARED_KEY_ROOTS[2]));
        assert_eq!(DECLARED_KEY_ROOTS[3], "wallet-contract:");
        assert!(shared_tee_helpers::custody_core::keys::tee_key_seed("abc").starts_with(DECLARED_KEY_ROOTS[3]));
    }

    #[test]
    fn a_repo_at_a_root_is_refused_and_every_other_is_normalized_as_before() {
        for repo in REFUSED_REPOS {
            match repo_seed_root(repo) {
                Err(ApiError::BadRequest(m)) => assert!(m.contains("is not a repository URL") && m.contains("-key:`"), "{m}"),
                other => panic!("{repo:?}: {other:?}"),
            }
        }
        for repo in [
            "https://github.com/alice/project",
            "git@github.com:alice/project.git",
            "github.com/signing-key:v1",
            "signing-key/v1",
            "git@encryption-key:v1",
            "Signing-Key:v1:ed25519",
        ] {
            assert_eq!(repo_seed_root(repo).unwrap(), crate::utils::normalize_repo_url(repo), "{repo}");
        }
    }

    #[test]
    fn a_raw_seed_at_a_root_is_refused() {
        for seed in ["signing-key:v1:ed25519:wasm:ab:signer:bob.near:k", "encryption-key:v1:project:p1:signer:bob.near:k", "signing-key:"] {
            assert!(matches!(refuse_declared_key_seed(seed), Err(ApiError::BadRequest(_))), "{seed}");
        }
        for seed in ["github.com/alice/app:alice.near", "project:alice.near/app:alice.near", "system:payment_key:alice.near:0", ""] {
            assert!(refuse_declared_key_seed(seed).is_ok(), "{seed}");
        }
    }

    #[tokio::test]
    async fn pubkey_and_add_generated_secret_refuse_a_seed_at_a_root() {
        let state = test_state();
        for (seed, refused) in [
            ("encryption-key:v1:project:p0000000000000001:signer:bob.near:k", true),
            ("signing-key:v1:ed25519:project:p0000000000000001:signer:bob.near:k", true),
            ("github.com/alice/app:alice.near", false),
        ] {
            let pubkey = pubkey_handler(
                State(state.clone()),
                axum::http::HeaderMap::new(),
                Json(PubkeyRequest { seed: seed.into(), secrets_json: "{}".into(), vault_id: None }),
            )
            .await;
            let generated = add_generated_secret_handler(
                State(state.clone()),
                Json(AddGeneratedSecretRequest {
                    seed: seed.into(),
                    encrypted_secrets_base64: None,
                    new_secrets: vec![GeneratedSecretSpec { name: "PROTECTED_K".into(), generation_type: "hex32".into() }],
                    vault_id: None,
                }),
            )
            .await;
            if !refused {
                assert!(pubkey.is_ok() && generated.is_ok(), "an ordinary seed is served: {seed}");
            }
            let at_root = |r: Option<ApiError>| matches!(r, Some(ApiError::BadRequest(m)) if m.contains("cannot start with"));
            assert_eq!(at_root(pubkey.err()), refused, "/pubkey {seed}");
            assert_eq!(at_root(generated.err()), refused, "/add_generated_secret {seed}");
        }
    }
}

/// The keys of a wallet's two policies: which seeds they are, that the wallet
/// contract's are a family of their own, and that no route hands out or signs
/// with a key of that family under a seed a caller spells.
#[cfg(test)]
mod the_policy_keys {
    use super::*;

    const ID: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

    #[test]
    fn each_policy_has_a_signing_and_an_encryption_seed_of_its_own() {
        assert_eq!(
            policy_seeds(PolicyOf::Agent, ID),
            PolicySeeds { signing: format!("wallet:{ID}:near"), encryption: format!("wallet-policy:{ID}") }
        );
        assert_eq!(
            policy_seeds(PolicyOf::WalletContract, ID),
            PolicySeeds { signing: format!("contract-policy:{ID}"), encryption: format!("contract-policy-data:{ID}") }
        );
        assert_eq!(policy_seeds(PolicyOf::default(), ID), policy_seeds(PolicyOf::Agent, ID), "absent is the agent's");
        // the agent's signing key is the wallet's NEAR key
        assert_eq!(policy_seeds(PolicyOf::Agent, ID).signing, wallet_seed(ID, "near"));

        // four strings, none the start of another
        let all: Vec<String> = [PolicyOf::Agent, PolicyOf::WalletContract]
            .into_iter()
            .flat_map(|of| {
                let PolicySeeds { signing, encryption } = policy_seeds(of, ID);
                [signing, encryption]
            })
            .collect();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert!(!a.starts_with(b.as_str()) && !b.starts_with(a.as_str()), "{a} / {b}");
            }
        }
    }

    /// The wallet contract's roots start at no other family's root, nor it at
    /// theirs: not under `wallet:` (the exporter spells its deeper strings),
    /// not under `wallet-contract:` (`derive_seed` hands out its bytes), and
    /// not at a declared-key root.
    #[test]
    fn the_contract_policy_roots_are_a_family_of_their_own() {
        let mut others: Vec<&str> = vec![
            "wallet:", "wallet-policy:", "subkey:", "vrf-key", "outlayer.near:", "project:", "wasm_hash:", "system:",
            "storage:", "ecies:", "secret-path:", "vault-master:",
        ];
        others.extend(DECLARED_KEY_ROOTS);
        for root in [CONTRACT_POLICY_ROOT, CONTRACT_POLICY_DATA_ROOT] {
            for other in &others {
                assert!(!root.starts_with(other) && !other.starts_with(root), "{root} / {other}");
            }
        }
        assert!(!CONTRACT_POLICY_DATA_ROOT.starts_with(CONTRACT_POLICY_ROOT));
        assert!(!CONTRACT_POLICY_ROOT.starts_with(CONTRACT_POLICY_DATA_ROOT));
    }

    /// No route signs with, or hands out the bytes of, a key whose seed a
    /// caller spells at the wallet contract's roots. `derive_seed` serves the
    /// TEE key's root alone; the exporter's and the sub-key's strings start
    /// at their own roots whatever the request; the policy routes take a
    /// wallet id, which holds no `:`.
    #[test]
    fn no_caller_spelled_seed_reaches_a_contract_policy_key() {
        let keystore = crate::crypto::Keystore::generate();
        for seed in [policy_seeds(PolicyOf::WalletContract, ID).signing, policy_seeds(PolicyOf::WalletContract, ID).encryption] {
            assert!(keystore.derive_seed(None, &seed).is_err(), "derive_seed hands out {seed}");
        }
        for chain in ["near", "contract-policy", ""] {
            for sub in ["check:0", "contract-policy:x", ID] {
                let exported = format!("wallet:{ID}:{chain}:{sub}");
                assert!(!exported.starts_with("contract-policy"), "{exported}");
            }
        }
        assert!(!subkey_seed(ID, "contract-policy").starts_with("contract-policy"));
        // a wallet id cannot move a segment of either seed
        assert!(validate_wallet_id("x:contract-policy").is_err());
    }

    /// Pinned: a change of the derivation moves the key every wallet
    /// contract's policy is filed under on chain.
    #[test]
    fn the_contract_policy_key_is_pinned() {
        let keystore = crate::crypto::Keystore::from_master_secret(&[0x11; 32]).unwrap();
        let key = keystore.get_public_key_for_seed(None, &policy_seeds(PolicyOf::WalletContract, ID).signing).unwrap();
        assert_eq!(hex::encode(key.as_bytes()), "73e1033e4a41dba90fdde3b80ec0edbc6f932202c8a047b5f97e6dacbd51fc21");
    }
}

/// The decrypt door, where a build lock decides whether a run sees a secret.
///
/// `judge_access` is the only door; the tests above cover the other leaves.
/// These three are about the build: that a wrong one refuses with the owner's
/// sentence, that a request which names no build FAILS rather than passes, and
/// that a worker too old to name one still reads every row without a lock.
#[cfg(test)]
mod the_door_judges_a_build_lock {
    use super::*;
    use crate::types::{AccessCondition, LogicOperator, RunFacts};

    const RUNNING: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    /// A request that names the running build and no calling account.
    fn running() -> RunFacts<'static> {
        RunFacts { executed_wasm_sha256: Some(RUNNING), ..Default::default() }
    }

    fn locked_to(hash: &str) -> AccessCondition {
        AccessCondition::Logic {
            operator: LogicOperator::And,
            conditions: vec![
                AccessCondition::Whitelist { accounts: vec!["alice.near".into()] },
                AccessCondition::WasmHash { hash: hash.to_string() },
            ],
        }
    }

    #[tokio::test]
    async fn the_running_build_passes_and_another_is_a_401_naming_both() {
        assert!(judge_access(&locked_to(RUNNING), "alice.near", None, running()).await.is_ok());
        match judge_access(&locked_to(OTHER), "alice.near", None, running()).await {
            Err(ApiError::Unauthorized(m)) => {
                assert!(m.contains(OTHER) && m.contains(RUNNING), "both builds are named: {m}");
            }
            other => panic!("a wrong build must be a 401, got {other:?}"),
        }
    }

    /// A worker that reports no build cannot be judged against one. This must
    /// be the service's failure (500) and never an admission: a 401 would read
    /// as "the caller is not allowed", and an `Ok` would hand a locked secret
    /// to any build at all.
    #[tokio::test]
    async fn a_request_without_a_build_is_a_500_not_an_admission() {
        match judge_access(&locked_to(RUNNING), "alice.near", None, RunFacts::default()).await {
            Err(ApiError::InternalError(m)) => assert!(m.contains("no executing wasm hash"), "{m}"),
            other => panic!("a locked row and no build must fail closed, got {other:?}"),
        }
    }

    /// The compatibility that makes the deploy order survivable: a row with no
    /// build leaf is decided exactly as before, whether or not the worker
    /// names a build.
    #[tokio::test]
    async fn a_row_with_no_lock_is_unaffected_by_the_new_field() {
        let wl = AccessCondition::Whitelist { accounts: vec!["alice.near".into()] };
        assert!(judge_access(&wl, "alice.near", None, RunFacts::default()).await.is_ok());
        assert!(judge_access(&wl, "alice.near", None, running()).await.is_ok());
        assert!(judge_access(&wl, "bob.near", None, running()).await.is_err());
    }

    /// An older worker sends no such field, and its requests must still parse.
    #[test]
    fn the_request_parses_with_and_without_the_build() {
        let old: DecryptRequest = serde_json::from_str(
            r#"{"accessor":{"type":"Project","project_id":"a.near/p"},"profile":"default",
                "owner":"a.near","user_account_id":"a.near"}"#,
        )
        .expect("a request from a worker that predates the field");
        assert_eq!(old.executed_wasm_sha256, None);

        let new: DecryptRequest = serde_json::from_str(&format!(
            r#"{{"accessor":{{"type":"Project","project_id":"a.near/p"}},"profile":"default",
                 "owner":"a.near","user_account_id":"a.near","executed_wasm_sha256":"{RUNNING}"}}"#
        ))
        .expect("a request that names the build");
        assert_eq!(new.executed_wasm_sha256.as_deref(), Some(RUNNING));
        assert_eq!(new.predecessor_id, None, "a worker that names the build but not the caller's contract");

        let full: DecryptRequest = serde_json::from_str(&format!(
            r#"{{"accessor":{{"type":"Project","project_id":"a.near/p"}},"profile":"default",
                 "owner":"a.near","user_account_id":"a.near","executed_wasm_sha256":"{RUNNING}",
                 "predecessor_id":"dao.near"}}"#
        ))
        .expect("a request that names the calling account");
        assert_eq!(full.predecessor_id.as_deref(), Some("dao.near"));
    }
}

/// A wallet with no stored policy is unrestricted, except where the engine
/// denies on everyone's behalf.
///
/// "No policy" and "an empty policy" are different statements: five capabilities
/// fall back to DENY when none is named, so judging an absent policy by an empty
/// one silently closes payment checks, raw signing, confidential ops, swaps and
/// cross-chain withdrawals — the state every wallet is in right after
/// registration. `policy_to_judge_by` is the one place that substitution is
/// made, and these tests are on that function rather than on its output, so a
/// call site that stops using it fails here.
#[cfg(test)]
mod a_wallet_with_no_policy_is_unrestricted {
    use super::policy_to_judge_by;
    use shared_tee_helpers::wallet_policy::{evaluate, Capabilities, Decision, Op, Policy};

    const NOW: u64 = 1_800_000_000;

    fn allows(stated: Option<&Policy>, op: &Op) -> bool {
        matches!(evaluate(&policy_to_judge_by(stated), op, None, NOW), Decision::Allow)
    }

    fn opt_in_ops() -> Vec<Op> {
        vec![
            Op::PaymentCheck { amount: "1".into(), token: "near".into() },
            // Raw signing is open on solana; on near it is not, with or without a
            // policy (SECURITY: `a_wallet_with_no_policy_cannot_raw_sign_with_its_near_key`).
            Op::Raw { chain: "solana".into(), payload_hash: "00".into(), label: None },
            Op::Confidential {
                flow: "transfer".into(),
                to: None,
                amount: "1".into(),
                token: "near".into(),
                chain: None,
                token_out: None,
                min_amount_out: None,
            },
            Op::Swap {
                token_in: "near".into(),
                amount_in: "1".into(),
                token_out: "usdc".into(),
                min_out: "1".into(),
            },
            Op::CrossChainWithdraw {
                to: "0xabc".into(),
                amount: "1".into(),
                token: "near".into(),
                chain: "eth".into(),
            },
            Op::LimitOrder {
                to: "0xabc".into(),
                to_type: shared_tee_helpers::wallet_policy::RecipientType::DestinationChain,
                amount: "1".into(),
                token: "near".into(),
                token_out: "usdc".into(),
                min_amount_out: "1".into(),
            },
        ]
    }

    #[test]
    fn every_opt_in_capability_is_open_when_the_owner_has_stated_nothing() {
        for op in opt_in_ops() {
            assert!(
                allows(None, &op),
                "a wallet with no policy was refused {:?} — the state every wallet is in right after registration",
                op.primary_type()
            );
        }
    }

    /// The owner HAS spoken: an empty policy names no capability, and the
    /// engine's defaults then apply. This is the line the stand-in must not
    /// cross — and the reason the stand-in has to exist at all.
    #[test]
    fn a_stored_policy_that_names_nothing_still_denies_them() {
        let stated = Policy::default();
        for op in opt_in_ops() {
            assert!(
                !allows(Some(&stated), &op),
                "a STATED policy admitted {:?}; the stand-in is leaking into the stated path",
                op.primary_type()
            );
        }
    }

    /// A stated policy is passed through untouched — the substitution must not
    /// add capabilities to what the owner wrote.
    #[test]
    fn a_stated_policy_is_returned_as_written() {
        let stated = Policy {
            capabilities: Some(Capabilities { payment_check: None, ..Default::default() }),
            ..Default::default()
        };
        // `Policy` carries no `PartialEq`; compare the serialised form, which is
        // what the engine reads anyway.
        let judged = policy_to_judge_by(Some(&stated));
        assert_eq!(
            serde_json::to_value(&*judged).unwrap(),
            serde_json::to_value(&stated).unwrap()
        );
    }

    /// The one rule an absent policy does NOT relax, which is why the request is
    /// evaluated instead of short-circuited to Allow. The envelope is real: an
    /// unparseable one is refused before any rule is consulted, so a test built
    /// on empty args would pass with the account-control rule deleted.
    #[test]
    fn the_extension_door_stays_shut() {
        use base64::Engine;
        let request = r#"{"request":{
            "internal":[{"op":"add_extension","payload":{"account_id":"evil.near"}}],
            "external":[{"receiver_id":"good.near",
                         "actions":[{"action":"transfer","payload":{"amount":"1"}}]}]}}"#;
        let op = Op::Call {
            to: "agent.tla".into(),
            method: "w_execute_extension".into(),
            args_base64: base64::engine::general_purpose::STANDARD.encode(request),
            gas: "100000000000000".into(),
            deposit: "1".into(),
        };
        match evaluate(&policy_to_judge_by(None), &op, None, NOW) {
            Decision::Deny { reason } => {
                assert!(reason.contains("add_extension"), "{reason}");
                assert!(reason.contains("account-control"), "{reason}");
            }
            other => panic!("a wallet with no policy handed its lane to a stranger: {other:?}"),
        }
    }

    /// SECURITY: a wallet with no policy calls any contract but the intents
    /// contract. A call there acts as the wallet's intents account (`add_public_key`
    /// would hand it over for good), so the stand-in for an absent policy must
    /// never open `intents_call`. Any other contract stays callable.
    #[test]
    fn a_wallet_with_no_policy_cannot_call_the_intents_contract() {
        let call = |to: &str, method: &str| Op::Call {
            to: to.into(),
            method: method.into(),
            args_base64: "e30=".into(),
            gas: "30000000000000".into(),
            deposit: "1".into(),
        };
        for method in ["add_public_key", "ft_withdraw", "mt_transfer"] {
            match evaluate(&policy_to_judge_by(None), &call("intents.near", method), None, NOW) {
                Decision::Deny { reason } => assert!(reason.contains("intents_call"), "{reason}"),
                other => panic!("a wallet with no policy may call intents.near {method}: {other:?}"),
            }
        }
        assert!(matches!(
            evaluate(&policy_to_judge_by(None), &call("usdc.near", "ft_transfer"), None, NOW),
            Decision::Allow
        ));
    }

    /// SECURITY: a wallet with no policy raw-signs on solana but not with its NEAR
    /// key — a raw NEAR signature is any NEAR transaction, the intents fence
    /// included. The stand-in must never name near.
    #[test]
    fn a_wallet_with_no_policy_cannot_raw_sign_with_its_near_key() {
        let raw = |chain: &str| Op::Raw { chain: chain.into(), payload_hash: "ab".repeat(32), label: None };
        match evaluate(&policy_to_judge_by(None), &raw("near"), None, NOW) {
            Decision::Deny { reason } => assert!(reason.contains("raw_sign.chains"), "{reason}"),
            other => panic!("a wallet with no policy raw-signs with its NEAR key: {other:?}"),
        }
        assert!(matches!(evaluate(&policy_to_judge_by(None), &raw("solana"), None, NOW), Decision::Allow));
    }
}

/// Both doors make the absent-policy substitution the same way.
///
/// The fix for the mainnet custody outage was to stop standing an EMPTY policy
/// in for an absent one. Extracting that into `policy_to_judge_by` removed the
/// duplication; this keeps it removed. A call site that goes back to
/// `Policy::default()` — or to any hand-rolled stand-in — evaluates a wallet
/// with no policy as one that allows nothing, and no unit test on the helper
/// would notice.
#[cfg(test)]
mod the_substitution_is_made_in_one_place {
    #[test]
    fn both_policy_doors_go_through_the_one_function() {
        let src = include_str!("api.rs");
        // api.rs holds production code only — the tests live in api_tests.rs —
        // so the assertions below cannot count the very strings they quote.
        let product = src;
        // The engine is asked in one place, against the stand-in, and the
        // signing path and the /wallet/check-policy pre-flight both go there.
        assert_eq!(
            product.lines().filter(|l| !l.trim_start().starts_with("//") && l.contains("wallet_policy::evaluate(")).count(),
            1,
            "the engine is asked somewhere else than in the one judgement"
        );
        assert_eq!(
            product
                .matches("wallet_policy::evaluate(policy_to_judge_by(stated.as_ref()).as_ref(), op, usage.as_ref(), now)")
                .count(),
            1,
            "the judgement stopped using policy_to_judge_by"
        );
        for door in ["async fn wallet_sign_handler(", "async fn wallet_check_policy_handler("] {
            let body = &product[product.find(door).expect("the door")..];
            let body = &body[..body.find("\n}\n").expect("the door's end")];
            assert!(body.contains("policy_verdict("), "{door} stopped going through the one judgement");
        }
        // An empty policy is never a stand-in.
        assert_eq!(
            product.matches("Policy::default()").count(),
            0,
            "an empty policy is being used as a stand-in again"
        );
    }
}

/// The signing-key root against every other seed this keystore derives.
///
/// Every key here is `HMAC-SHA256(master, input)`, so two families collide
/// exactly when one can spell the other's HMAC input. A signing key's input is
/// always `signing-key:v1:{type}:{project|wasm}:{uuid|sha256}:{signer|predecessor}:…`
/// — `{type}` `ed25519` or `secp256k1` — built from fields that hold no `:`.
/// The other inputs, by family:
///
/// * fixed-root seeds fed to the HMAC bare (`derive_keypair`,
///   `derive_secp256k1_keypair`) — every key this keystore signs with or
///   exports: `wallet:…`, `subkey:…`, `vrf-key`, `outlayer.near:{vault}`,
///   `contract-policy:…`;
/// * the secret and storage seeds (`project:…`, `wasm_hash:…`, `system:…`,
///   `storage:…`, `storage:wasm:…`, `wallet-policy:…`,
///   `contract-policy-data:…`) and the caller-written
///   seeds (`/pubkey`, `/add_generated_secret`, a `Repo`
///   accessor's `{repo}:{owner}[:{branch}]`) — these reach the master as
///   `ecies:` + seed, and through the legacy decrypt as a bare seed whose
///   PUBLIC key is the only thing ever used;
/// * `secret-path:` + seed (`vault-master:{vault}`).
///
/// So: no fixed root is a prefix of `signing-key:v1:` or the other way round,
/// and no tagged input (`ecies:`, `secret-path:`) can start with it. The
/// contract lets a `Repo` row name any repository and branch, so a
/// caller-written seed could spell a signing-key string; the keystore refuses
/// every caller-written seed that starts at a declared-key root
/// (`DECLARED_KEY_ROOTS`). Were one derived, it would reach the master only as
/// `ecies:` + seed, or bare for its public key alone, which reveals nothing a
/// guest's own `public-key` call does not.
#[cfg(test)]
mod signing_key_seed_audit {
    use super::*;
    use crate::signing_keys::{
        validate_request, KeyBinding, KeyCaller, ProjectUuid, SigningKeyRequest, SigningKeyType, MAX_SIGNING_KEYS,
        SIGNING_KEY_LABEL,
    };

    const H: &str = "abababababababababababababababababababababababababababababababab";

    /// Signing-key inputs across both shapes — `project` keys on a project run,
    /// `wasm` keys on a direct run — every caller (`none` as ed25519) and every type, with fields
    /// chosen to look like other families' segments.
    fn signing_inputs() -> Vec<String> {
        let mut out = Vec::new();
        let paths = [
            "near", "evm", "check", "vrf-key", "storage", "project", "wasm_hash", "k", "wallet", "ecies", "signer", "predecessor",
            "ed25519", "secp256k1", "ethereum", "none",
        ];
        let runs = [
            (Some(("wallet.near/evm", "p0000000000000001")), KeyBinding::Project),
            (Some(("subkey.near/project", "pffffffffffffffff")), KeyBinding::Project),
            (Some(("alice.near/app", "p0000000000000001")), KeyBinding::Project),
            (None, KeyBinding::Wasm),
        ];
        for key_type in SigningKeyType::ALL {
            for (project, bind) in runs {
                for account in ["wallet.near", "ecies.near", "project.near", "signer.near", "none.near", "secp256k1.near", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"] {
                    // A key of no caller is ed25519 only.
                    let callers: &[KeyCaller] = match key_type {
                        SigningKeyType::Ed25519 => &[KeyCaller::Signer, KeyCaller::Predecessor, KeyCaller::None],
                        SigningKeyType::Secp256k1 => &[KeyCaller::Signer, KeyCaller::Predecessor],
                    };
                    for &caller in callers {
                        for chunk in paths.chunks(MAX_SIGNING_KEYS) {
                            let keys: Vec<SigningKeyRequest> = chunk
                                .iter()
                                .map(|p| SigningKeyRequest {
                                    path: p.to_string(),
                                    key_type,
                                    bind,
                                    caller,
                                    vault: None,
                                })
                                .collect();
                            let uuid = project.map(|(_, u)| ProjectUuid::parse(u).unwrap());
                            let bound = validate_request(project.map(|(id, _)| id), account, Some("predecessor.near"), Some(H), &keys)
                                .unwrap()
                                .bind(uuid)
                                .unwrap();
                            for k in bound.keys {
                                out.push(String::from_utf8(k.input.as_bytes().to_vec()).unwrap());
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// Every other family's HMAC input as this keystore builds it, including
    /// adversarial fields where the family allows them.
    fn other_inputs() -> Vec<String> {
        let mut seeds: Vec<String> = Vec::new();
        for id in ["abc-123", "signing-key", "v1", "signer", "predecessor"] {
            for chain in ["near", "solana", "ethereum", "evm", "signing-key:v1"] {
                seeds.push(wallet_seed(id, chain));
                // The exporter's shape, from request strings.
                seeds.push(format!("wallet:{id}:{chain}:check:0"));
                seeds.push(format!("wallet:{id}:{chain}:signing-key:v1:ed25519"));
                seeds.push(format!("wallet:{id}:{chain}:signing-key:v1:secp256k1"));
            }
            seeds.push(subkey_seed(id, "connector.hl.trading"));
            seeds.push(subkey_seed(id, "signing-key"));
            for of in [PolicyOf::Agent, PolicyOf::WalletContract] {
                let PolicySeeds { signing, encryption } = policy_seeds(of, id);
                seeds.extend([signing, encryption]);
            }
        }
        seeds.push("vrf-key".to_string());
        seeds.push("outlayer.near:vault.alice.near".to_string());
        for owner in ["alice.near", "v1", "signing-key", "signer", "predecessor"] {
            seeds.push(format!("project:alice.near/app:{owner}"));
            seeds.push(format!("project:signing-key:v1:{owner}"));
            seeds.push(format!("wasm_hash:{H}:{owner}"));
            seeds.push(format!("system:payment_key:{owner}:0"));
            seeds.push(format!("storage:p0000000000000001:{owner}"));
            seeds.push(format!("storage:wasm:{H}:{owner}"));
        }
        // Tagged inputs: the tag is part of what the HMAC reads.
        let mut inputs: Vec<String> = seeds.iter().map(|s| format!("ecies:{s}")).collect();
        inputs.push("secret-path:vault-master:vault.alice.near".to_string());
        // A caller-written seed spelling a signing-key string reaches the HMAC
        // with its tag in front.
        inputs.push(format!("ecies:{}", signing_inputs()[0]));
        inputs.extend(seeds);
        inputs
    }

    /// The fixed roots of every other family.
    const OTHER_ROOTS: &[&str] = &[
        "wallet:",
        "subkey:",
        "vrf-key",
        "outlayer.near:",
        "wallet-policy:",
        CONTRACT_POLICY_ROOT,
        CONTRACT_POLICY_DATA_ROOT,
        "project:",
        "wasm_hash:",
        "system:",
        "storage:",
        "ecies:",
        "secret-path:",
        "vault-master:",
        crate::task_keys::TASK_KEY_LABEL,
    ];

    #[test]
    fn no_other_input_equals_a_signing_key_input() {
        let signing = signing_inputs();
        assert!(signing.iter().any(|s| s.contains(":project:")) && signing.iter().any(|s| s.contains(":wasm:")));
        assert!(signing.iter().any(|s| s.contains(":signer:")) && signing.iter().any(|s| s.contains(":predecessor:")));
        assert!(signing.iter().any(|s| s.contains(":none:")), "the audit covers keys of no caller");
        for t in SigningKeyType::ALL {
            let segment = format!("{SIGNING_KEY_LABEL}{}:", t.label());
            assert!(signing.iter().any(|s| s.starts_with(&segment)), "the audit covers {segment}");
        }
        for other in other_inputs() {
            assert!(!other.starts_with(SIGNING_KEY_LABEL), "{other} starts with the signing-key root");
            for s in &signing {
                assert_ne!(&other, s, "{other} is a signing-key input");
            }
        }
    }

    /// The inputs of the two types are disjoint, and none is a prefix of
    /// another: after the root, the type segment is one of two labels, neither
    /// a prefix of the other, followed by `:`.
    #[test]
    fn the_two_types_never_spell_one_string() {
        let labels: Vec<&str> = SigningKeyType::ALL.iter().map(|t| t.label()).collect();
        for a in &labels {
            for b in &labels {
                assert!(a == b || !a.starts_with(b), "{a} / {b}");
            }
        }
        let by_type: Vec<std::collections::HashSet<String>> = labels
            .iter()
            .map(|l| {
                let segment = format!("{SIGNING_KEY_LABEL}{l}:");
                signing_inputs().into_iter().filter(|s| s.starts_with(&segment)).collect()
            })
            .collect();
        assert_eq!(by_type.iter().map(|s| s.len()).sum::<usize>(), signing_inputs().iter().collect::<std::collections::HashSet<_>>().len());
        for (i, a) in by_type.iter().enumerate() {
            assert!(!a.is_empty());
            for b in &by_type[i + 1..] {
                for s in a {
                    assert!(!b.contains(s), "{s} is an input of two types");
                    assert!(!b.iter().any(|t| t.starts_with(s.as_str()) || s.starts_with(t.as_str())), "{s}");
                }
            }
        }
    }

    /// A key of no caller spells no string an account caller's key spells,
    /// nor a prefix of one, either way round — the account names include
    /// `none.near`, `signer.near` and paths spelled `signer`, `none`.
    #[test]
    fn a_key_of_no_caller_never_spells_an_account_callers_string() {
        let all = signing_inputs();
        let (no_caller, account): (Vec<&String>, Vec<&String>) = all.iter().partition(|s| {
            let parts: Vec<&str> = s.split(':').collect();
            parts.len() == 7 && parts[5] == "none"
        });
        assert!(!no_caller.is_empty() && !account.is_empty());
        for n in &no_caller {
            assert!(n.starts_with(&format!("{SIGNING_KEY_LABEL}ed25519:")), "{n} is not ed25519");
            for a in &account {
                assert!(!a.starts_with(n.as_str()) && !n.starts_with(a.as_str()), "{n} / {a}");
            }
        }
        // Every account caller's string has eight segments, its caller word
        // one of two; every no-caller string seven, its caller word `none`.
        for a in &account {
            let parts: Vec<&str> = a.split(':').collect();
            assert_eq!(parts.len(), 8, "{a}");
            assert!(parts[5] == "signer" || parts[5] == "predecessor", "{a}");
        }
    }

    #[test]
    fn no_signing_key_input_starts_with_another_root() {
        for s in signing_inputs() {
            assert!(s.starts_with(SIGNING_KEY_LABEL));
            for root in OTHER_ROOTS {
                assert!(!s.starts_with(root), "{s} starts with {root}");
            }
        }
        // And no root is a prefix of the signing-key root, nor it of them.
        for root in OTHER_ROOTS {
            assert!(!SIGNING_KEY_LABEL.starts_with(root) && !root.starts_with(SIGNING_KEY_LABEL), "{root}");
        }
    }

    #[test]
    fn the_signing_key_root_is_not_an_exportable_or_signing_seed() {
        // The exporter builds `wallet:{id}:{chain}:{sub_path}`; the signers use
        // `wallet:` / `subkey:` / `vrf-key` / `outlayer.near:`. None of those
        // can begin with the signing-key root, whatever the request strings.
        for id in ["signing-key", "a"] {
            for chain in ["v1", "near"] {
                for sub in ["ed25519:project:p0000000000000001:signer:bob.near:k", "0"] {
                    assert!(!format!("wallet:{id}:{chain}:{sub}").starts_with(SIGNING_KEY_LABEL));
                }
            }
        }
    }

    #[test]
    fn a_repo_seed_spelling_a_signing_key_string_is_refused_and_would_reach_the_master_tagged() {
        // The contract accepts any non-empty repository and any branch up to
        // 255 bytes, so a `Repo` row's seed could spell a signing-key string.
        let spelled = format!("{}:{}:{}", crate::utils::normalize_repo_url("signing-key"), "v1", "ed25519:project:p0000000000000001:signer:bob.near:k");
        assert!(spelled.starts_with(SIGNING_KEY_LABEL));
        // The keystore builds no seed from such a repo, nor takes one raw.
        assert!(repo_seed_root("signing-key").is_err());
        assert!(refuse_declared_key_seed(&spelled).is_err());
        // What the secret path derives from it is `ecies:` + seed — never the
        // signing key's input — and the ECIES key it yields is not the signing
        // key's public key.
        let ks = crate::crypto::Keystore::generate();
        let x25519 = ks.public_key_hex(None, &spelled).unwrap();
        let v = validate_request(
            Some("alice.near/app"),
            "bob.near",
            None,
            Some(H),
            &[SigningKeyRequest {
                path: "k".into(),
                key_type: SigningKeyType::Ed25519,
                bind: KeyBinding::Project,
                caller: KeyCaller::Signer,
                vault: None,
            }],
        )
        .unwrap()
        .bind(Some(ProjectUuid::parse("p0000000000000001").unwrap()))
        .unwrap();
        let seed = ks.derive_signing_key_seed(None, &v.keys[0].input).unwrap();
        let signing_public = hex::encode(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().as_bytes());
        assert_ne!(x25519, signing_public);
    }
}

/// The encryption-key root against every other seed this keystore derives —
/// the signing-key root among them.
///
/// An encryption key is `HMAC-SHA256(master, input)` like every other key here,
/// with `input` always `encryption-key:v1:{project|wasm}:{uuid|sha256}:
/// {signer|predecessor}:{account}:{path}` built from fields that hold no `:` —
/// no type segment: an encryption key has none. The argument is the signing
/// keys' (see `signing_key_seed_audit`):
///
/// * no other fixed root is a prefix of `encryption-key:v1:` or the other way
///   round. `signing-key:v1:` included: the two roots differ in their first
///   byte, so no encryption-key string equals, starts, or is started by a
///   signing-key string, whatever follows either root — a signing key's type
///   segment (`ed25519`) and an encryption key's binding (`project`, `wasm`)
///   never meet;
/// * no tagged input (`ecies:`, `secret-path:`) can start with it;
/// * after the root, exactly five `:`-free segments, the first always the
///   binding — so the string parses back to one tuple, and two tuples never
///   spell one string;
/// * a caller-written seed that starts at `encryption-key:` is refused
///   (`DECLARED_KEY_ROOTS`); were one derived, it would reach the master only
///   as `ecies:` + seed, or bare for its public key alone, and the one-way
///   public key says nothing of the key.
#[cfg(test)]
mod encryption_key_seed_audit {
    use super::*;
    use crate::encryption_keys::{EncryptionKeyRequest, ENCRYPTION_KEY_LABEL, MAX_ENCRYPTION_KEYS};
    use crate::signing_keys::{
        validate_request, CallerKind, KeyBinding, ProjectUuid, SigningKeyRequest, SigningKeyType, SIGNING_KEY_LABEL,
    };

    const H: &str = "abababababababababababababababababababababababababababababababab";

    /// Paths spelled like other families' segments — a signing type and the
    /// binding tags among them.
    const PATHS: &[&str] = &[
        "near", "evm", "check", "vrf-key", "storage", "project", "wasm", "wasm_hash", "k", "wallet", "ecies", "signer",
        "predecessor", "records", "signing-key", "encryption-key", "v1", "v2", "ed25519", "secp256k1",
    ];

    const RUNS: &[(Option<(&str, &str)>, KeyBinding)] = &[
        (Some(("wallet.near/evm", "p0000000000000001")), KeyBinding::Project),
        (Some(("signing-key.near/v1", "pffffffffffffffff")), KeyBinding::Project),
        (Some(("alice.near/app", "p0000000000000001")), KeyBinding::Project),
        (None, KeyBinding::Wasm),
    ];

    const ACCOUNTS: &[&str] = &[
        "wallet.near",
        "ecies.near",
        "signing-key.near",
        "encryption-key.near",
        "ed25519.near",
        "signer.near",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ];

    /// One key's fields as the string spells them: binding, what it is bound
    /// to, caller, account, path.
    type Tuple = [String; 5];

    fn inputs_of<D: crate::signing_keys::KeyDeclaration>(
        make: impl Fn(&str, KeyBinding, CallerKind) -> D,
        most: usize,
    ) -> Vec<(Tuple, String)> {
        let mut out = Vec::new();
        for (project, bind) in RUNS {
            for account in ACCOUNTS {
                for caller in [CallerKind::Signer, CallerKind::Predecessor] {
                    for chunk in PATHS.chunks(most) {
                        let keys: Vec<D> = chunk.iter().map(|p| make(p, *bind, caller)).collect();
                        let uuid = project.map(|(_, u)| ProjectUuid::parse(u).unwrap());
                        let bound = validate_request(project.map(|(id, _)| id), account, Some("predecessor.near"), Some(H), &keys)
                            .unwrap()
                            .bind(uuid)
                            .unwrap();
                        for k in bound.keys {
                            let bound_to = match (bind, project) {
                                (KeyBinding::Project, Some((_, u))) => u.to_string(),
                                _ => H.to_string(),
                            };
                            let tuple = [
                                bind.label().to_string(),
                                bound_to,
                                caller.label().to_string(),
                                k.account.as_ref().expect("an account caller's key has its account").to_string(),
                                k.path.as_str().to_string(),
                            ];
                            out.push((tuple, String::from_utf8(k.input.as_bytes().to_vec()).unwrap()));
                        }
                    }
                }
            }
        }
        out
    }

    /// Encryption-key inputs across both bindings and both callers, with
    /// fields chosen to look like other families' segments.
    fn encryption_tuples() -> Vec<(Tuple, String)> {
        inputs_of(|p, bind, caller| EncryptionKeyRequest { path: p.to_string(), bind, caller, vault: None }, MAX_ENCRYPTION_KEYS)
    }

    fn encryption_inputs() -> Vec<String> {
        encryption_tuples().into_iter().map(|(_, s)| s).collect()
    }

    /// Signing-key inputs of one type over the same runs, callers and paths.
    fn signing_inputs_of(key_type: SigningKeyType) -> Vec<String> {
        inputs_of(
            |p, bind, caller| SigningKeyRequest { path: p.to_string(), key_type, bind, caller: caller.into(), vault: None },
            crate::signing_keys::MAX_SIGNING_KEYS,
        )
        .into_iter()
        .map(|(_, s)| s)
        .collect()
    }

    /// Signing-key inputs of every type.
    fn signing_inputs() -> Vec<String> {
        SigningKeyType::ALL.into_iter().flat_map(signing_inputs_of).collect()
    }

    /// Every other family's HMAC input as this keystore builds it, including
    /// adversarial fields where the family allows them, and every signing-key
    /// input.
    fn other_inputs() -> Vec<String> {
        let mut seeds: Vec<String> = Vec::new();
        for id in ["abc-123", "encryption-key", "v1", "signer", "predecessor", "project", "wasm"] {
            for chain in ["near", "solana", "ethereum", "evm", "encryption-key:v1", "encryption-key:v1:project"] {
                seeds.push(wallet_seed(id, chain));
                seeds.push(format!("wallet:{id}:{chain}:check:0"));
                seeds.push(format!("wallet:{id}:{chain}:encryption-key:v1:project"));
                seeds.push(format!("wallet:{id}:{chain}:encryption-key:v1:wasm"));
            }
            seeds.push(subkey_seed(id, "connector.hl.trading"));
            seeds.push(subkey_seed(id, "encryption-key"));
            for of in [PolicyOf::Agent, PolicyOf::WalletContract] {
                let PolicySeeds { signing, encryption } = policy_seeds(of, id);
                seeds.extend([signing, encryption]);
            }
        }
        seeds.push("vrf-key".to_string());
        seeds.push("outlayer.near:vault.alice.near".to_string());
        for owner in ["alice.near", "v1", "encryption-key", "signer", "predecessor", "project"] {
            seeds.push(format!("project:alice.near/app:{owner}"));
            seeds.push(format!("project:encryption-key:v1:{owner}"));
            seeds.push(format!("wasm_hash:{H}:{owner}"));
            seeds.push(format!("system:payment_key:{owner}:0"));
            seeds.push(format!("storage:p0000000000000001:{owner}"));
            seeds.push(format!("storage:wasm:{H}:{owner}"));
        }
        let mut inputs: Vec<String> = seeds.iter().map(|s| format!("ecies:{s}")).collect();
        inputs.push("secret-path:vault-master:vault.alice.near".to_string());
        inputs.push(format!("ecies:{}", encryption_inputs()[0]));
        inputs.extend(seeds);
        inputs.extend(signing_inputs());
        inputs
    }

    /// The fixed roots of every other family, the signing-key root included.
    const OTHER_ROOTS: &[&str] = &[
        "wallet:",
        "subkey:",
        "vrf-key",
        "outlayer.near:",
        "wallet-policy:",
        CONTRACT_POLICY_ROOT,
        CONTRACT_POLICY_DATA_ROOT,
        "project:",
        "wasm_hash:",
        "system:",
        "storage:",
        "ecies:",
        "secret-path:",
        "vault-master:",
        SIGNING_KEY_LABEL,
        crate::task_keys::TASK_KEY_LABEL,
    ];

    #[test]
    fn the_encryption_key_root_is_pinned() {
        assert_eq!(ENCRYPTION_KEY_LABEL, "encryption-key:v1:");
        assert_eq!(SIGNING_KEY_LABEL, "signing-key:v1:");
        assert_ne!(ENCRYPTION_KEY_LABEL.as_bytes()[0], SIGNING_KEY_LABEL.as_bytes()[0], "the roots part at their first byte");
    }

    #[test]
    fn no_other_input_equals_an_encryption_key_input() {
        let encryption = encryption_inputs();
        assert!(encryption.iter().any(|s| s.contains(":project:")) && encryption.iter().any(|s| s.contains(":wasm:")));
        assert!(encryption.iter().any(|s| s.contains(":signer:")) && encryption.iter().any(|s| s.contains(":predecessor:")));
        let others = other_inputs();
        assert!(others.iter().any(|s| s.starts_with(SIGNING_KEY_LABEL)), "the signing-key inputs are in the audit");
        let set: std::collections::HashSet<&String> = encryption.iter().collect();
        for other in &others {
            assert!(!other.starts_with(ENCRYPTION_KEY_LABEL), "{other} starts with the encryption-key root");
            assert!(!set.contains(other), "{other} is an encryption-key input");
        }
    }

    /// Neither equal nor a prefix, either way round: an encryption-key input
    /// against every other input, the signing-key inputs among them.
    #[test]
    fn no_encryption_key_input_is_a_prefix_of_another_input_or_the_other_way_round() {
        let encryption = encryption_inputs();
        let others = other_inputs();
        for e in &encryption {
            for o in &others {
                assert!(!e.starts_with(o.as_str()) && !o.starts_with(e.as_str()), "{e} / {o}");
            }
        }
    }

    #[test]
    fn no_encryption_key_input_starts_with_another_root() {
        for s in encryption_inputs() {
            assert!(s.starts_with(ENCRYPTION_KEY_LABEL));
            for root in OTHER_ROOTS {
                assert!(!s.starts_with(root), "{s} starts with {root}");
            }
        }
        for root in OTHER_ROOTS {
            assert!(!ENCRYPTION_KEY_LABEL.starts_with(root) && !root.starts_with(ENCRYPTION_KEY_LABEL), "{root}");
        }
    }

    /// After the root: exactly the five fields, the binding first — never a
    /// type — so a string parses back to the one tuple that made it, and two
    /// tuples never spell one string.
    #[test]
    fn the_string_is_the_root_and_five_segments_the_binding_first() {
        let tuples = encryption_tuples();
        let mut seen: std::collections::HashMap<&str, &Tuple> = std::collections::HashMap::new();
        for (tuple, s) in &tuples {
            let rest = s.strip_prefix(ENCRYPTION_KEY_LABEL).unwrap();
            let segments: Vec<&str> = rest.split(':').collect();
            assert_eq!(segments, tuple.iter().map(String::as_str).collect::<Vec<_>>(), "{s}");
            assert!(segments[0] == "project" || segments[0] == "wasm", "{s}");
            for t in SigningKeyType::ALL {
                assert_ne!(segments[0], t.label(), "{s}");
            }
            if let Some(earlier) = seen.insert(s.as_str(), tuple) {
                assert_eq!(earlier, tuple, "two tuples spell {s}");
            }
        }
        // The signing strings keep their type after their own root.
        for t in SigningKeyType::ALL {
            for s in signing_inputs_of(t) {
                let rest = s.strip_prefix(SIGNING_KEY_LABEL).unwrap();
                assert_eq!(rest.split(':').count(), 6, "{s}");
                let project = format!("{}:project:", t.label());
                let wasm = format!("{}:wasm:", t.label());
                assert!(rest.starts_with(&project) || rest.starts_with(&wasm), "{s}");
            }
        }
    }

    /// One (run, caller, path) in both families: the strings differ in the
    /// root and the signing key's type and nowhere else — pinned.
    #[test]
    fn the_same_tuple_in_both_families_differs_by_the_root_and_the_signing_type() {
        let enc = encryption_inputs();
        for t in SigningKeyType::ALL {
            let sig = signing_inputs_of(t);
            assert_eq!(enc.len(), sig.len());
            let type_segment = format!("{}:", t.label());
            for (e, s) in enc.iter().zip(&sig) {
                assert_ne!(e, s);
                let e_rest = e.strip_prefix(ENCRYPTION_KEY_LABEL).unwrap();
                let s_rest = s.strip_prefix(SIGNING_KEY_LABEL).unwrap().strip_prefix(type_segment.as_str()).unwrap();
                assert_eq!(e_rest, s_rest);
            }
        }
    }

    #[test]
    fn the_encryption_key_root_is_not_an_exportable_or_signing_seed() {
        for id in ["encryption-key", "a"] {
            for chain in ["v1", "near"] {
                for sub in ["project:p0000000000000001:signer:bob.near:k", "0"] {
                    assert!(!format!("wallet:{id}:{chain}:{sub}").starts_with(ENCRYPTION_KEY_LABEL));
                }
            }
        }
    }

    #[test]
    fn a_repo_seed_spelling_an_encryption_key_string_is_refused_and_would_reach_the_master_tagged() {
        let spelled = format!(
            "{}:{}:{}",
            crate::utils::normalize_repo_url("encryption-key"),
            "v1",
            "project:p0000000000000001:signer:bob.near:k"
        );
        assert!(spelled.starts_with(ENCRYPTION_KEY_LABEL));
        // The keystore builds no seed from such a repo, nor takes one raw.
        assert!(repo_seed_root("encryption-key").is_err());
        assert!(refuse_declared_key_seed(&spelled).is_err());
        let ks = crate::crypto::Keystore::generate();
        let x25519 = ks.public_key_hex(None, &spelled).unwrap();
        let v = validate_request(
            Some("alice.near/app"),
            "bob.near",
            None,
            Some(H),
            &[EncryptionKeyRequest { path: "k".into(), bind: KeyBinding::Project, caller: CallerKind::Signer, vault: None }],
        )
        .unwrap()
        .bind(Some(ProjectUuid::parse("p0000000000000001").unwrap()))
        .unwrap();
        assert_eq!(v.keys[0].input.as_bytes(), spelled.as_bytes(), "the seed spells the key's string exactly");
        let key = ks.derive_encryption_key(None, &v.keys[0].input).unwrap();
        // The ECIES key the secret path derives is under `ecies:` — not the
        // encryption key, nor anything that reveals it.
        assert_ne!(x25519, hex::encode(key.as_ref()));
        let x_secret_from_key = x25519_dalek::StaticSecret::from(*key);
        assert_ne!(x25519, hex::encode(x25519_dalek::PublicKey::from(&x_secret_from_key).as_bytes()));
    }
}

/// `/decrypt` with signing keys, end to end through the handler, against a
/// chain served from a local socket.
#[cfg(test)]
mod signing_keys_at_the_door {
    use super::*;
    use crate::signing_keys::{CallerKind, KeyBinding, SigningKeyRequest, SigningKeyType};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const H3: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    /// A version of `alice.near/app` that the chain in these tests answers for
    /// by this hash while its source is a GitHub repository. The contract keys
    /// a GitHub version by `repo@commit`, never by a hash; this pins that the
    /// keystore reads the source itself rather than trusting the key alone.
    const H4: &str = "4444444444444444444444444444444444444444444444444444444444444444";
    /// The uuid the contract of these tests holds for `alice.near/app`.
    const P1: &str = "p0000000000000001";

    /// The block a view call is answered from: height and hash.
    type Block = (u64, String);

    /// `answer(account, method, args, params)`: the view's value and the block
    /// it was read at. `params` is the whole query, with its block reference
    /// (`finality`, or a pinned `block_id`).
    type Answer = dyn Fn(&str, &str, &serde_json::Value, &serde_json::Value) -> Result<(serde_json::Value, Block), String>
        + Send
        + Sync;

    /// A chain that answers view calls with `answer`; `Err` is served as the
    /// RPC's "account does not exist" error.
    async fn chain(answer: Arc<Answer>) -> String {
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let answer = answer.clone();
                async move {
                    let params = &body["params"];
                    let account = params["account_id"].as_str().unwrap_or_default().to_string();
                    let method = params["method_name"].as_str().unwrap_or_default().to_string();
                    let args = base64::decode(params["args_base64"].as_str().unwrap_or_default())
                        .ok()
                        .and_then(|b| serde_json::from_slice(&b).ok())
                        .unwrap_or(json!({}));
                    let id = body["id"].clone();
                    Json(match answer(&account, &method, &args, params) {
                        Ok((v, (height, hash))) => json!({
                            "jsonrpc": "2.0", "id": id,
                            "result": {
                                "block_hash": hash,
                                "block_height": height,
                                "logs": [],
                                "result": v.to_string().into_bytes(),
                            }
                        }),
                        Err(msg) => json!({
                            "jsonrpc": "2.0", "id": id,
                            "error": {
                                "name": "HANDLER_ERROR",
                                "cause": { "name": "UNKNOWN_ACCOUNT", "info": { "requested_account_id": account } },
                                "code": -32000, "message": "Server error", "data": msg,
                            }
                        }),
                    })
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn state_with(keystore: crate::crypto::Keystore, rpc: Option<&str>) -> AppState {
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: rpc.unwrap_or("http://127.0.0.1:1").into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        let near_client = rpc.map(|url| crate::near::NearClient::new(url, "outlayer.test").unwrap());
        AppState::new(keystore, config, near_client)
    }

    fn state_on(rpc: Option<&str>) -> AppState {
        state_with(crate::crypto::Keystore::generate(), rpc)
    }

    /// What the contract of these tests holds.
    ///
    /// Project `alice.near/app`, owned by `alice.near`, uuid `uuid` (P1 unless
    /// a test changes it; hidden altogether while `project_hidden`), with
    /// WasmUrl versions H1 and H2 and a GitHub-sourced version found by H4.
    /// Vault `vault.alice.near` (parent alice), `vault.mallory.near` (parent
    /// mallory), `other.alice.near` (a sub-account whose parent says mallory);
    /// `gone.alice.near` answers with a very long RPC error. Secret rows, by
    /// owner: `alice.near` — `sealed`, open to all; `carol.near` — `sealed`,
    /// open to `carol.near` only; anyone else — none. Every
    /// `get_secret_with_vault`, `get_project` and vault `get_state` is counted.
    ///
    /// The DAO `dao.test` verifies `vault.alice.near` (unless
    /// `vault_unverified`) and `open.alice.near`, which is unlocked; asked
    /// about `flaky.alice.near` it does not answer.
    ///
    /// Blocks: every read at `final` is answered from block [`BLOCK_A`] —
    /// except the method named by `moved`, whose `final` read lands on
    /// [`BLOCK_B`], one block later, where `alice.near/app` has been deleted
    /// and created again: no versions, uuid [`P2`]. A read pinned to a block
    /// hash is answered from that block. Every read's block reference is kept
    /// in `refs`, as `(method, "final" | "hash:{hash}")`.
    struct World {
        sealed: std::sync::Mutex<String>,
        /// The blob of `dave.near`'s row, which names `agent.near`.
        sealed_named: std::sync::Mutex<String>,
        uuid: std::sync::Mutex<String>,
        project_hidden: std::sync::atomic::AtomicBool,
        vault_unverified: std::sync::atomic::AtomicBool,
        moved: std::sync::Mutex<Option<&'static str>>,
        refs: std::sync::Mutex<Vec<(String, String)>>,
        secret_reads: AtomicUsize,
        project_reads: AtomicUsize,
        vault_reads: AtomicUsize,
    }

    /// The uuid of the project created again under `alice.near/app` at [`BLOCK_B`].
    const P2: &str = "p0000000000000002";

    /// The final block, and the one after it.
    const BLOCK_A: u64 = 10;
    const BLOCK_B: u64 = 11;
    fn block_a() -> Block {
        (BLOCK_A, near_primitives::hash::CryptoHash::default().to_string())
    }
    fn block_b() -> Block {
        (BLOCK_B, near_primitives::hash::CryptoHash([7u8; 32]).to_string())
    }

    impl World {
        /// The block a read is answered from, recorded in `refs`.
        fn block_for(&self, method: &str, params: &serde_json::Value) -> Block {
            let (reference, block) = match params["block_id"].as_str() {
                Some(hash) => {
                    let block = [block_a(), block_b()]
                        .into_iter()
                        .find(|(_, h)| h == hash)
                        .unwrap_or_else(|| panic!("a read pinned to a block this chain never named: {hash}"));
                    (format!("hash:{hash}"), block)
                }
                None => {
                    let reference = params["finality"].as_str().unwrap_or("none").to_string();
                    let moved = *self.moved.lock().unwrap() == Some(method) && reference == "final";
                    (reference, if moved { block_b() } else { block_a() })
                }
            };
            self.refs.lock().unwrap().push((method.to_string(), reference));
            block
        }
    }

    fn the_chain(world: Arc<World>) -> Arc<Answer> {
        Arc::new(move |account: &str, method: &str, args: &serde_json::Value, params: &serde_json::Value| {
            let block = world.block_for(method, params);
            let recreated = block.0 == BLOCK_B;
            the_chain_at(&world, recreated, account, method, args).map(|v| (v, block))
        })
    }

    /// What the chain of [`World`] answers at a block, `recreated` at [`BLOCK_B`].
    fn the_chain_at(
        world: &World,
        recreated: bool,
        account: &str,
        method: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        match (account, method) {
            ("outlayer.test", "get_version") if recreated => Ok(serde_json::Value::Null),
            ("outlayer.test", "get_version") => {
                let key = args["version_key"].as_str().unwrap_or_default();
                Ok(match (args["project_id"].as_str(), key) {
                    (Some("alice.near/app"), H1 | H2) => json!({
                        "wasm_hash": key,
                        "source": { "WasmUrl": { "url": format!("https://x.fastfs.io/outlayer.test/{key}.wasm"), "hash": key, "build_target": "wasm32-wasip2" } },
                        "added_at": 0, "is_active": key == H1
                    }),
                    (Some("alice.near/app"), H4) => json!({
                        "wasm_hash": key,
                        "source": { "GitHub": { "repo": "https://github.com/alice/app", "commit": "abc", "build_target": "wasm32-wasip2" } },
                        "added_at": 0, "is_active": false
                    }),
                    _ => serde_json::Value::Null,
                })
            }
            ("outlayer.test", "get_project") => {
                world.project_reads.fetch_add(1, Ordering::SeqCst);
                Ok(if args["project_id"] == "alice.near/app" && !world.project_hidden.load(Ordering::SeqCst) {
                    let uuid = if recreated { P2.to_string() } else { world.uuid.lock().unwrap().clone() };
                    json!({ "uuid": uuid, "owner": "alice.near", "name": "app", "project_id": "alice.near/app",
                            "active_version": H1, "created_at": 0, "storage_deposit": "0" })
                } else {
                    serde_json::Value::Null
                })
            }
            ("outlayer.test", "get_secret_with_vault") => {
                world.secret_reads.fetch_add(1, Ordering::SeqCst);
                let sealed = world.sealed.lock().unwrap().clone();
                Ok(match args["owner"].as_str() {
                    Some("alice.near") => json!({ "profile": { "encrypted_secrets": sealed, "access": "AllowAll" }, "vault_id": null }),
                    Some("carol.near") => json!({
                        "profile": { "encrypted_secrets": sealed, "access": { "Whitelist": { "accounts": ["carol.near"] } } },
                        "vault_id": null
                    }),
                    Some("dave.near") => json!({
                        "profile": {
                            "encrypted_secrets": world.sealed_named.lock().unwrap().clone(),
                            "access": { "Logic": { "operator": "And", "conditions": [
                                { "Whitelist": { "accounts": ["agent.near"] } },
                                { "ValidUntil": { "until_ns": "4102444800000000000" } }
                            ] } }
                        },
                        "vault_id": null
                    }),
                    _ => json!({ "profile": null, "vault_id": null }),
                })
            }
            (_, "get_state") => {
                world.vault_reads.fetch_add(1, Ordering::SeqCst);
                match account {
                    "vault.alice.near" => Ok(json!({ "parent": "alice.near", "unlocked": false })),
                    "open.alice.near" => Ok(json!({ "parent": "alice.near", "unlocked": true })),
                    "flaky.alice.near" => Ok(json!({ "parent": "alice.near", "unlocked": false })),
                    "vault.mallory.near" => Ok(json!({ "parent": "mallory.near", "unlocked": false })),
                    "other.alice.near" => Ok(json!({ "parent": "mallory.near", "unlocked": false })),
                    "gone.alice.near" => Err(format!("account {account} does not exist while viewing {}", "x".repeat(5000))),
                    _ => Err(format!("account {account} does not exist while viewing")),
                }
            }
            ("dao.test", "is_vault_verified") => match args["vault_id"].as_str() {
                Some("vault.alice.near") => Ok(json!(!world.vault_unverified.load(Ordering::SeqCst))),
                Some("open.alice.near") => Ok(json!(true)),
                Some("flaky.alice.near") => Err("the DAO did not answer".to_string()),
                _ => Ok(json!(false)),
            },
            _ => Err(format!("account {account} does not exist while viewing")),
        }
    }

    const SECRET_JSON: &[u8] = br#"{"API_KEY":"x"}"#;

    /// A chain holding the rows above, sealed under `keystore`.
    async fn world_with(keystore: crate::crypto::Keystore) -> (AppState, Arc<World>) {
        let world = Arc::new(World {
            sealed: Default::default(),
            sealed_named: Default::default(),
            uuid: std::sync::Mutex::new(P1.to_string()),
            project_hidden: Default::default(),
            vault_unverified: Default::default(),
            moved: Default::default(),
            refs: Default::default(),
            secret_reads: AtomicUsize::new(0),
            project_reads: AtomicUsize::new(0),
            vault_reads: AtomicUsize::new(0),
        });
        let url = chain(the_chain(world.clone())).await;
        let state = state_with(keystore, Some(&url));
        {
            let ks = state.keystore.read().await;
            // Sealed to alice's row. carol's row is refused by its condition
            // before any decryption, so it never needs a blob of its own.
            let ct = ks.encrypt(None, "project:alice.near/app:alice.near", SECRET_JSON).unwrap();
            *world.sealed.lock().unwrap() = base64::encode(&ct);
            let ct = ks.encrypt(None, "project:alice.near/app:dave.near", SECRET_JSON).unwrap();
            *world.sealed_named.lock().unwrap() = base64::encode(&ct);
        }
        (state, world)
    }

    async fn world() -> (AppState, Arc<World>) {
        world_with(crate::crypto::Keystore::generate()).await
    }

    fn key(path: &str, bind: KeyBinding, vault: Option<&str>) -> SigningKeyRequest {
        SigningKeyRequest {
            path: path.into(),
            key_type: SigningKeyType::Ed25519,
            bind,
            caller: CallerKind::Signer.into(),
            vault: vault.map(Into::into),
        }
    }

    fn pkey(path: &str) -> SigningKeyRequest {
        key(path, KeyBinding::Project, None)
    }

    fn wkey(path: &str) -> SigningKeyRequest {
        key(path, KeyBinding::Wasm, None)
    }

    /// A project key of the run's predecessor.
    fn predkey(path: &str) -> SigningKeyRequest {
        SigningKeyRequest { caller: CallerKind::Predecessor.into(), ..pkey(path) }
    }

    /// A keyed request naming no row: a project run when `project` is named, a
    /// direct run otherwise. `caller` signed; `predecessor` called.
    fn keyed_as(
        project: Option<&str>,
        caller: &str,
        predecessor: Option<&str>,
        wasm: &str,
        keys: Vec<SigningKeyRequest>,
    ) -> KeyedDecryptRequest {
        serde_json::from_value(json!({
            "user_account_id": caller,
            "task_id": "t1",
            "executed_wasm_sha256": wasm,
            "predecessor_id": predecessor,
            "project_id": project,
            "signing_keys": keys,
        }))
        .unwrap()
    }

    fn keyed(project: Option<&str>, caller: &str, wasm: &str, keys: Vec<SigningKeyRequest>) -> KeyedDecryptRequest {
        keyed_as(project, caller, None, wasm, keys)
    }

    /// A run through project `alice.near/app`.
    fn project_run(caller: &str, wasm: &str, keys: Vec<SigningKeyRequest>) -> KeyedDecryptRequest {
        keyed(Some("alice.near/app"), caller, wasm, keys)
    }

    /// A direct run of a wasm URL.
    fn direct_run(caller: &str, wasm: &str, keys: Vec<SigningKeyRequest>) -> KeyedDecryptRequest {
        keyed(None, caller, wasm, keys)
    }

    /// A keyed request of a run through `project` (a direct run when none),
    /// naming the project-accessor row of `owner` too.
    fn keyed_with_row_as(
        project: Option<&str>,
        owner: &str,
        caller: &str,
        wasm: &str,
        keys: Vec<SigningKeyRequest>,
    ) -> KeyedDecryptRequest {
        serde_json::from_value(json!({
            "accessor": { "type": "Project", "project_id": "alice.near/app" },
            "profile": "default",
            "owner": owner,
            "user_account_id": caller,
            "task_id": "t1",
            "executed_wasm_sha256": wasm,
            "project_id": project,
            "signing_keys": keys,
        }))
        .unwrap()
    }

    /// A project run's keyed request that also names the project-accessor row of `owner`.
    fn keyed_with_row(owner: &str, caller: &str, wasm: &str, keys: Vec<SigningKeyRequest>) -> KeyedDecryptRequest {
        keyed_with_row_as(Some("alice.near/app"), owner, caller, wasm, keys)
    }

    async fn ask(state: &AppState, req: KeyedDecryptRequest) -> Result<KeyedDecryptResponse, ApiError> {
        decrypt_with_keys(state.clone(), None, crate::job_ticket::Scope(None), req).await.map(|Json(r)| r)
    }

    fn seed_of(response: &KeyedDecryptResponse, path: &str) -> String {
        let value = serde_json::to_value(&response.signing_keys).unwrap();
        value[path].as_str().expect("the key by path").to_string()
    }

    async fn answer_of(response: Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_else(|_| json!(String::from_utf8_lossy(&body))))
    }

    /// A refusal as the worker reads it: status and body.
    async fn refused(result: Result<KeyedDecryptResponse, ApiError>) -> (StatusCode, serde_json::Value) {
        answer_of(result.expect_err("must be refused").into_response()).await
    }

    fn is_key_refusal(body: &serde_json::Value) -> bool {
        body["code"] == SIGNING_KEYS_REFUSED
    }

    /// The master of `crypto.rs`'s pinned vectors.
    fn pinned_master() -> [u8; 32] {
        let mut m = [0u8; 32];
        m.copy_from_slice(b"M-1 regression fixture .........");
        m
    }

    #[tokio::test]
    async fn a_keyed_request_naming_half_a_row_is_refused() {
        let state = state_on(None);
        let half: KeyedDecryptRequest = serde_json::from_value(json!({
            "user_account_id": "bob.near",
            "accessor": { "type": "Project", "project_id": "alice.near/app" },
            "signing_keys": [{ "path": "k", "type": "ed25519", "bind": "wasm" }],
            "executed_wasm_sha256": H1,
        }))
        .unwrap();
        assert!(matches!(ask(&state, half).await, Err(ApiError::BadRequest(_))));
    }

    /// A direct run: its wasm key comes from the build the worker reports,
    /// with no chain read at all (this state has no chain).
    #[tokio::test]
    async fn a_wasm_key_for_a_direct_run_is_derived_from_the_reported_build() {
        let state = state_on(None);
        let response = ask(&state, direct_run("bob.near", H3, vec![wkey("records")])).await.expect("derived");
        assert!(response.secrets.is_none());
        let wire = serde_json::to_value(&response).unwrap();
        assert!(wire.get("secrets").is_none(), "a keys-only answer carries no secrets part: {wire}");
        assert_eq!(wire["signing_keys"].as_object().unwrap().keys().collect::<Vec<_>>(), vec!["records"], "{wire}");

        let expected = {
            let v = crate::signing_keys::validate_request(None, "bob.near", None, Some(H3), &[wkey("records")])
                .unwrap()
                .bind(None)
                .unwrap();
            let ks = state.keystore.read().await;
            hex::encode(ks.derive_signing_key_seed(None, &v.keys[0].input).unwrap().as_ref())
        };
        assert_eq!(seed_of(&response, "records"), expected);

        // sign → verify with what came back
        let seed: [u8; 32] = hex::decode(seed_of(&response, "records")).unwrap().try_into().unwrap();
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        use ed25519_dalek::{Signer, Verifier};
        let sig = sk.sign(b"hello");
        assert!(sk.verifying_key().verify(b"hello", &sig).is_ok());
    }

    /// The handler answers the pinned vectors of `crypto.rs`, byte for byte:
    /// the derivation strings are unchanged by how a request names a key.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_handler_answers_the_pinned_vectors() {
        let ks = crate::crypto::Keystore::from_master_secret(&pinned_master()).unwrap();
        let (state, _) = world_with(ks).await;
        let project = ask(&state, project_run("bob.near", H1, vec![pkey("records")])).await.expect("project key");
        assert_eq!(seed_of(&project, "records"), "f6f531d0b454d922a8e1f530f41f3a1cd008c56c496e36c958f2d4013358ac3d");
        let direct = ask(&state, direct_run("bob.near", H1, vec![wkey("records")])).await.expect("wasm key");
        assert_eq!(seed_of(&direct, "records"), "c5ab41608101f4088be8bf73c83d37004744976cf2a15cc49b2e882dbc44ee16");
        let other_build = ask(&state, direct_run("bob.near", H2, vec![wkey("records")])).await.expect("wasm key");
        assert_eq!(seed_of(&other_build, "records"), "97ed687fa7b55c4558ea87122334e0c856104e755a1c62cc08fa61989f6680ad");
        let other_caller = ask(&state, project_run("dave.near", H2, vec![pkey("records")])).await.expect("project key");
        assert_eq!(seed_of(&other_caller, "records"), "20c6e49370bef527cc995a8ecd502c4b1c03f0f6890fe7745db88073a26faf0a");
        // bob signed, the DAO called: the predecessor key is the DAO's.
        let dao = ask(&state, keyed_as(Some("alice.near/app"), "bob.near", Some("dao.near"), H1, vec![predkey("records")]))
            .await
            .expect("predecessor key");
        assert_eq!(seed_of(&dao, "records"), "564cad06f84721e12d167b6860c46170ec342f4c309a700bbfe8f7b25f7da397");
        // The same account as signer and as predecessor: two keys.
        let bob_as_predecessor =
            ask(&state, keyed_as(Some("alice.near/app"), "bob.near", Some("bob.near"), H1, vec![predkey("records")]))
                .await
                .expect("predecessor key");
        assert_eq!(seed_of(&bob_as_predecessor, "records"), "978a4ab49ca4f60607132ef5189ffcdf064f23c7e4517e166ff7dafeb927d533");
        // secp256k1 keys: the same machinery under their own type segment,
        // beside an ed25519 key in one request.
        let secp = |k: SigningKeyRequest| SigningKeyRequest { key_type: SigningKeyType::Secp256k1, ..k };
        let mixed = ask(&state, project_run("bob.near", H1, vec![pkey("ed"), secp(pkey("records"))])).await.expect("both types");
        assert_eq!(seed_of(&mixed, "records"), "772890cc14851d53236ca8223391e336f711aedaaca1ee1922e9ad6452661b90");
        let direct = ask(&state, direct_run("bob.near", H1, vec![secp(wkey("records"))])).await.expect("wasm key");
        assert_eq!(seed_of(&direct, "records"), "eca5d0f77b791ab4165da888811f52130b61a594f1efba0015c473da48efee50");
        let dao = ask(&state, keyed_as(Some("alice.near/app"), "bob.near", Some("dao.near"), H1, vec![secp(predkey("records"))]))
            .await
            .expect("predecessor key");
        assert_eq!(seed_of(&dao, "records"), "710b7427d36f8d365372be9c950b88486524586838e452d8f1ff24d220f66938");
    }

    /// A project key follows the project's uuid: the same name created again
    /// on the contract is another project, with other keys — read on every
    /// run, never remembered.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_recreated_project_has_new_keys_and_the_uuid_is_read_every_run() {
        let (state, world) = world().await;
        let reads = || world.project_reads.load(Ordering::SeqCst);
        let before = reads();
        let first = seed_of(&ask(&state, project_run("bob.near", H1, vec![pkey("k")])).await.expect("derived"), "k");
        assert_eq!(reads(), before + 1, "a project run reads the project");
        let again = seed_of(&ask(&state, project_run("bob.near", H1, vec![pkey("k")])).await.expect("derived"), "k");
        assert_eq!(reads(), before + 2, "every project run reads the project — nothing is cached");
        assert_eq!(first, again);
        // A vault-less run still read it (above); a direct run never does.
        ask(&state, direct_run("bob.near", H1, vec![wkey("k")])).await.expect("derived");
        assert_eq!(reads(), before + 2);

        *world.uuid.lock().unwrap() = "p0000000000000002".to_string();
        let recreated = seed_of(&ask(&state, project_run("bob.near", H1, vec![pkey("k")])).await.expect("derived"), "k");
        assert_ne!(first, recreated, "the same name under another uuid must be another key");
    }

    /// The project must exist and be the id's owner's, on every project run —
    /// and its uuid must have the contract's shape, or nothing is derived.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_project_the_contract_does_not_hold_gets_no_key() {
        let (state, world) = world().await;
        world.project_hidden.store(true, Ordering::SeqCst);
        let (status, body) = refused(ask(&state, project_run("bob.near", H1, vec![pkey("k")])).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(is_key_refusal(&body), "{body}");
        assert!(body["error"].as_str().unwrap().contains("does not exist on the contract"), "{body}");
        world.project_hidden.store(false, Ordering::SeqCst);

        for bad in ["p1", "", "P0000000000000001", "p0000000000000001:x", "0000000000000001"] {
            *world.uuid.lock().unwrap() = bad.to_string();
            let (status, body) = refused(ask(&state, project_run("bob.near", H1, vec![pkey("k")])).await).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{bad:?}: {body}");
            assert!(is_key_refusal(&body), "{bad:?}: {body}");
            assert!(body["error"].as_str().unwrap().contains("uuid"), "{bad:?}: {body}");
        }
    }

    /// A predecessor key needs the run's predecessor, and belongs to it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_predecessor_key_is_the_predecessors_and_needs_one() {
        let (state, _) = world().await;
        let app = Some("alice.near/app");
        let dao = seed_of(&ask(&state, keyed_as(app, "bob.near", Some("dao.near"), H1, vec![predkey("k")])).await.unwrap(), "k");
        // Whoever signed, the DAO's key is the DAO's.
        let via_carol = seed_of(&ask(&state, keyed_as(app, "carol.near", Some("dao.near"), H1, vec![predkey("k")])).await.unwrap(), "k");
        assert_eq!(dao, via_carol);
        // The signer's key does not move with the predecessor.
        let bob = seed_of(&ask(&state, keyed_as(app, "bob.near", Some("dao.near"), H1, vec![pkey("k")])).await.unwrap(), "k");
        let bob_alone = seed_of(&ask(&state, project_run("bob.near", H1, vec![pkey("k")])).await.unwrap(), "k");
        assert_eq!(bob, bob_alone);
        assert_ne!(bob, dao);
        // One account both ways: two keys.
        let bob_as_predecessor =
            seed_of(&ask(&state, keyed_as(app, "bob.near", Some("bob.near"), H1, vec![predkey("k")])).await.unwrap(), "k");
        assert_ne!(bob, bob_as_predecessor);
        // Both in one request: each is what it is when asked for alone.
        let both = ask(&state, keyed_as(app, "bob.near", Some("dao.near"), H1, vec![pkey("mine"), predkey("theirs")])).await.unwrap();
        let mine = seed_of(&ask(&state, project_run("bob.near", H1, vec![pkey("mine")])).await.unwrap(), "mine");
        let theirs = seed_of(&ask(&state, keyed_as(app, "carol.near", Some("dao.near"), H1, vec![predkey("theirs")])).await.unwrap(), "theirs");
        assert_eq!(seed_of(&both, "mine"), mine);
        assert_eq!(seed_of(&both, "theirs"), theirs);
        assert_ne!(mine, theirs);
        // No predecessor on the request: refused, coded, before any chain read.
        let bare = state_on(None);
        for (project, keys) in [(app, vec![predkey("k")]), (None, vec![SigningKeyRequest { bind: KeyBinding::Wasm, ..predkey("k") }])] {
            let (status, body) = refused(ask(&bare, keyed_as(project, "bob.near", None, H1, keys)).await).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(is_key_refusal(&body), "{body}");
            assert!(body["error"].as_str().unwrap().contains("carries no predecessor_id"), "{body}");
        }
        // An unknown caller value is not even a request.
        for bad in ["sender", "Signer", "", "both"] {
            let body = json!({
                "user_account_id": "bob.near", "executed_wasm_sha256": H1, "project_id": "alice.near/app",
                "signing_keys": [{ "path": "k", "type": "ed25519", "caller": bad }],
            });
            assert!(serde_json::from_value::<KeyedDecryptRequest>(body).is_err(), "caller {bad:?}");
        }
    }

    /// The worker's placeholder for a missing sender is not a caller a key can
    /// belong to.
    #[tokio::test]
    async fn a_placeholder_caller_is_refused_with_the_code() {
        let state = state_on(None);
        for req in [
            project_run("anonymous", H1, vec![pkey("k")]),
            direct_run("anonymous", H1, vec![wkey("k")]),
            keyed_as(Some("alice.near/app"), "bob.near", Some("anonymous"), H1, vec![predkey("k")]),
            keyed_as(Some("alice.near/app"), "bob.near", Some("anonymous"), H1, vec![pkey("k")]),
        ] {
            let (status, body) = refused(ask(&state, req).await).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(is_key_refusal(&body), "{body}");
            assert!(body["error"].as_str().unwrap().contains("needs a real caller"), "{body}");
        }
    }

    #[tokio::test]
    async fn malformed_keys_are_refused_with_the_code_before_any_chain_read() {
        // No chain: every one of these must be refused on its fields alone.
        let state = state_on(None);
        let app = Some("alice.near/app");
        let four: Vec<_> = (0..4).map(|i| pkey(&format!("k{i}"))).collect();
        let cases: Vec<(Option<&str>, &str, Option<&str>, &str, Vec<SigningKeyRequest>)> = vec![
            (app, "bob.near", None, H1, vec![pkey("")]),
            (app, "bob.near", None, H1, vec![pkey(&"a".repeat(33))]),
            (app, "bob.near", None, H1, vec![pkey("a:b")]),
            (app, "bob.near", None, H1, vec![pkey("../k")]),
            (app, "bob.near", None, H1, vec![pkey("k"), pkey("k")]),
            (app, "bob.near", None, H1, four),
            (Some("alice.near/a:pp"), "bob.near", None, H1, vec![pkey("k")]),
            (Some("alice.near:x/app"), "bob.near", None, H1, vec![pkey("k")]),
            (app, "bob:near", None, H1, vec![pkey("k")]),
            (app, "bob.near", Some("dao:near"), H1, vec![pkey("k")]),
            (app, "anonymous", None, H1, vec![pkey("k")]),
            (None, "bob.near", None, "11:1", vec![wkey("k")]),
            (app, "bob.near", None, H1, vec![key("k", KeyBinding::Project, Some("vault.alice.near:x"))]),
            (app, "bob.near", None, H1, vec![key("k", KeyBinding::Project, Some(""))]),
            (None, "bob.near", None, H1, vec![key("k", KeyBinding::Wasm, Some("vault.alice.near"))]),
            // A key whose binding does not match how the code is run.
            (app, "bob.near", None, H1, vec![wkey("k")]),
            (None, "bob.near", None, H1, vec![pkey("k")]),
            // A predecessor key on a run with no predecessor.
            (app, "bob.near", None, H1, vec![predkey("k")]),
        ];
        for (project, caller, predecessor, wasm, keys) in cases {
            let label = format!("{project:?} {caller} {predecessor:?} {wasm} {keys:?}");
            let (status, body) = refused(ask(&state, keyed_as(project, caller, predecessor, wasm, keys)).await).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
            assert!(is_key_refusal(&body), "{label}: {body}");
            assert!(body["error"].as_str().unwrap().starts_with("Signing keys refused"), "{label}: {body}");
            assert!(body.get("signing_keys").is_none() && body.get("secrets").is_none(), "{label}: {body}");
        }
        // An unknown type, an unknown bind, an unknown caller, the old `name`
        // field, or a field no key has, is not even a request.
        for bad in [
            json!({ "user_account_id": "bob.near", "executed_wasm_sha256": H1, "project_id": "alice.near/app", "signing_keys": [{ "path": "k", "type": "secp256r1" }] }),
            json!({ "user_account_id": "bob.near", "executed_wasm_sha256": H1, "project_id": "alice.near/app", "signing_keys": [{ "path": "k", "type": "Secp256k1" }] }),
            json!({ "user_account_id": "bob.near", "executed_wasm_sha256": H1, "project_id": "alice.near/app", "signing_keys": [{ "path": "k", "type": "ed25519", "bind": "hash" }] }),
            json!({ "user_account_id": "bob.near", "executed_wasm_sha256": H1, "project_id": "alice.near/app", "signing_keys": [{ "path": "k", "type": "ed25519", "caller": "sender" }] }),
            json!({ "user_account_id": "bob.near", "executed_wasm_sha256": H1, "project_id": "alice.near/app", "signing_keys": [{ "name": "k", "type": "ed25519" }] }),
            json!({ "user_account_id": "bob.near", "executed_wasm_sha256": H1, "project_id": "alice.near/app", "signing_keys": [{ "path": "k", "type": "ed25519", "source_kind": "project" }] }),
        ] {
            assert!(serde_json::from_value::<KeyedDecryptRequest>(bad.clone()).is_err(), "{bad}");
        }
    }

    /// Three keys are served; a fourth refuses the whole request.
    #[tokio::test(flavor = "multi_thread")]
    async fn three_keys_are_served_and_four_refused() {
        let (state, world) = world().await;
        let three = ask(&state, project_run("bob.near", H1, vec![pkey("a"), pkey("b"), pkey("c")])).await.expect("three");
        assert_eq!(serde_json::to_value(&three.signing_keys).unwrap().as_object().unwrap().len(), 3);
        let before = world.secret_reads.load(Ordering::SeqCst);
        let (status, body) = refused(
            ask(&state, keyed_with_row("alice.near", "bob.near", H1, vec![pkey("a"), pkey("b"), pkey("c"), pkey("d")])).await,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(is_key_refusal(&body) && body["error"].as_str().unwrap().contains("at most 3"), "{body}");
        assert_eq!(world.secret_reads.load(Ordering::SeqCst), before, "a refused request must not read the row");
    }

    /// Every way a key can disagree with how the code is run refuses the whole
    /// request — coded, before the secret row is read — including a manifest
    /// where only one key of several disagrees. (A run built from GitHub is
    /// refused by the worker, which holds the resolved code source; through a
    /// project the contract shows it — `a_build_that_is_not_a_wasm_url_version…`.)
    #[tokio::test(flavor = "multi_thread")]
    async fn every_bind_and_source_mismatch_refuses_the_whole_request_before_the_row() {
        let (state, world) = world().await;
        let app = Some("alice.near/app");
        let cases: Vec<(&str, Option<&str>, Vec<SigningKeyRequest>)> = vec![
            ("a wasm key on a project run", app, vec![wkey("k")]),
            ("a project key on a direct run", None, vec![pkey("k")]),
            ("mixed: two project keys and one wasm key on a project run", app, vec![pkey("a"), pkey("b"), wkey("c")]),
            ("mixed: the wasm key first", app, vec![wkey("c"), pkey("a")]),
            ("mixed: two wasm keys and one project key on a direct run", None, vec![wkey("a"), wkey("b"), pkey("c")]),
            ("a predecessor key on a run with no predecessor", app, vec![pkey("a"), predkey("b")]),
        ];
        for (label, project, keys) in cases {
            let before = world.secret_reads.load(Ordering::SeqCst);
            let (status, body) =
                refused(ask(&state, keyed_with_row_as(project, "alice.near", "bob.near", H1, keys)).await).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
            assert!(is_key_refusal(&body), "{label}: {body}");
            assert!(body.get("secrets").is_none() && body.get("signing_keys").is_none(), "{label}: {body}");
            assert_eq!(world.secret_reads.load(Ordering::SeqCst), before, "{label}: the row must not be read");
        }
        // And each run's own kind of key, alone, is served.
        ask(&state, project_run("bob.near", H1, vec![pkey("a"), pkey("b")])).await.expect("project keys on a project run");
        ask(&state, direct_run("bob.near", H1, vec![wkey("a"), wkey("b")])).await.expect("wasm keys on a direct run");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_build_that_is_not_a_wasm_url_version_of_the_project_gets_no_key() {
        let (state, world) = world().await;
        // A build that is no version of the project.
        let (status, body) = refused(ask(&state, project_run("bob.near", H3, vec![pkey("k")])).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(is_key_refusal(&body), "{body}");
        assert!(body["error"].as_str().unwrap().contains("is not a WasmUrl version of project alice.near/app"), "{body}");
        // A version found by this hash whose source is a GitHub repository.
        let before = world.secret_reads.load(Ordering::SeqCst);
        let (status, body) =
            refused(ask(&state, keyed_with_row("alice.near", "bob.near", H4, vec![pkey("k")])).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(is_key_refusal(&body), "{body}");
        assert_eq!(world.secret_reads.load(Ordering::SeqCst), before, "the row must not be read");
        // Another project's name cannot be borrowed by a build that is not its.
        let (status, body) =
            refused(ask(&state, keyed(Some("carol.near/app"), "bob.near", H1, vec![pkey("k")])).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(is_key_refusal(&body));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_project_key_survives_a_new_version_and_is_the_callers_own() {
        let (state, _) = world().await;
        let project = |wasm: &'static str, caller: &'static str| {
            let state = state.clone();
            async move { seed_of(&ask(&state, project_run(caller, wasm, vec![pkey("k")])).await.expect("derived"), "k") }
        };
        let direct = |wasm: &'static str, caller: &'static str| {
            let state = state.clone();
            async move { seed_of(&ask(&state, direct_run(caller, wasm, vec![wkey("k")])).await.expect("derived"), "k") }
        };
        assert_eq!(project(H1, "bob.near").await, project(H2, "bob.near").await);
        assert_ne!(project(H1, "bob.near").await, project(H1, "dave.near").await);
        assert_eq!(direct(H1, "bob.near").await, direct(H1, "bob.near").await);
        assert_ne!(direct(H1, "bob.near").await, direct(H2, "bob.near").await);
        assert_ne!(direct(H1, "bob.near").await, direct(H1, "dave.near").await);
        assert_ne!(project(H1, "bob.near").await, direct(H1, "bob.near").await);
        // Two paths, two keys.
        let two = ask(&state, project_run("bob.near", H1, vec![pkey("alpha"), pkey("beta")])).await.unwrap();
        assert_ne!(seed_of(&two, "alpha"), seed_of(&two, "beta"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_vault_that_is_not_the_project_owners_is_refused() {
        let (state, world) = world().await;
        // Someone else's vault — refused on its name, without reading it.
        let before = world.vault_reads.load(Ordering::SeqCst);
        let (status, body) = refused(
            ask(&state, project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("vault.mallory.near"))])).await,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(is_key_refusal(&body), "{body}");
        assert!(body["error"].as_str().unwrap().contains("does not belong to alice.near"), "{body}");
        assert_eq!(world.vault_reads.load(Ordering::SeqCst), before, "a vault that is not the owner's is never read");
        // Two vaults, one of them not the owner's: neither is read.
        let (status, _) = refused(
            ask(
                &state,
                project_run(
                    "bob.near",
                    H1,
                    vec![key("a", KeyBinding::Project, Some("vault.alice.near")), key("b", KeyBinding::Project, Some("vault.mallory.near"))],
                ),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(world.vault_reads.load(Ordering::SeqCst), before, "no vault is read while one of them is not the owner's");
        // A sub-account of the owner whose vault names another parent: read, then refused.
        let (status, body) = refused(
            ask(&state, project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("other.alice.near"))])).await,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body["error"].as_str().unwrap().contains("its parent is mallory.near"), "{body}");
        assert_eq!(world.vault_reads.load(Ordering::SeqCst), before + 1);
    }

    /// A vault the chain cannot answer for is the keystore's outage, not a
    /// refusal: no keys, a 500 without the refusal code — as when the project
    /// itself cannot be read — and the chain's own words reach the message cut
    /// short, never whole.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vault_the_chain_cannot_answer_for_is_an_outage_not_a_refusal() {
        let (state, _) = world().await;
        let result = ask(&state, project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("gone.alice.near"))])).await;
        assert!(matches!(result, Err(ApiError::InternalError(_))), "{:?}", result.as_ref().err());
        let (status, body) = refused(result).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(!is_key_refusal(&body), "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("gone.alice.near could not be read"), "{body}");
        assert!(error.chars().count() < 500, "the RPC's text is bounded: {} chars", error.chars().count());
        assert!(!error.contains(&"x".repeat(300)), "{body}");
    }

    /// The owner's own vault, whose master this keystore cannot load (no MPC
    /// here): the keystore's outage, a 500 without the refusal code — and in
    /// particular NOT answered from the default master.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vault_that_cannot_be_loaded_never_falls_back_to_the_default_master() {
        let (state, _) = world().await;
        let result = ask(&state, project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("vault.alice.near"))])).await;
        assert!(matches!(result, Err(ApiError::InternalError(_))), "{:?}", result.as_ref().err());
        let (status, body) = refused(result).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(!is_key_refusal(&body), "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("vault vault.alice.near is not available"), "{body}");
        assert!(error.chars().count() < 500, "the load's text is bounded: {} chars", error.chars().count());
    }

    /// `state` as a keystore registered with the DAO `dao.test`: the gate every
    /// per-vault operation passes through runs against the chain of [`World`].
    /// No MPC is reached by these tests — a vault they load is loaded already.
    fn with_the_dao(state: &AppState) {
        let secret_key = near_crypto::SecretKey::from_random(near_crypto::KeyType::ED25519);
        state.set_mpc_context(
            crate::mpc_ckd::MpcCkdConfig {
                mpc_contract_id: "v1.signer.test".parse().unwrap(),
                mpc_public_key: "unused".into(),
                near_rpc_url: state.config.near_rpc_url.as_str().to_string(),
                keystore_dao_id: "dao.test".parse().unwrap(),
            },
            near_crypto::InMemorySigner {
                account_id: "dao.test".parse().unwrap(),
                public_key: secret_key.public_key(),
                secret_key,
            },
        );
    }

    async fn load_vault(state: &AppState, vault: &str, master: [u8; 32]) {
        state.keystore.read().await.add_customer(vault.parse().unwrap(), master);
    }

    /// A vault the DAO does not verify — never verified, or banned — is a
    /// standing answer about the vault, not the keystore's outage: refused
    /// with the refusal code and a 403 naming the reason, and no keys.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vault_the_dao_does_not_verify_is_refused_not_an_outage() {
        let (state, world) = world().await;
        with_the_dao(&state);
        world.vault_unverified.store(true, Ordering::SeqCst);
        // Loaded before the DAO withdrew it: the gate still refuses, and evicts.
        load_vault(&state, "vault.alice.near", [9u8; 32]).await;
        let result = ask(&state, project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("vault.alice.near"))])).await;
        assert!(
            matches!(result, Err(ApiError::SigningKeysRefused(StatusCode::FORBIDDEN, _))),
            "{:?}",
            result.as_ref().err()
        );
        let (status, body) = refused(result).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(is_key_refusal(&body), "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.starts_with("Signing keys refused: "), "{body}");
        assert!(error.contains("vault vault.alice.near is not verified on keystore-dao (or has been banned)"), "{body}");
        assert!(body.get("signing_keys").is_none(), "{body}");
        assert!(!state.keystore.read().await.has_customer(&"vault.alice.near".parse().unwrap()));
    }

    /// An unlocked vault — recovery completed, its parent holds a FullAccess
    /// key — is refused the same way: 403 with the refusal code.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unlocked_vault_is_refused_not_an_outage() {
        let (state, _) = world().await;
        with_the_dao(&state);
        let (status, body) = refused(
            ask(&state, project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("open.alice.near"))])).await,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(is_key_refusal(&body), "{body}");
        assert!(body["error"].as_str().unwrap().contains("vault open.alice.near is unlocked"), "{body}");
    }

    /// The gate's own read failing is still the keystore's outage — a 500
    /// without the refusal code — and only the typed answers refuse.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dao_that_does_not_answer_is_an_outage_not_a_refusal() {
        let (state, _) = world().await;
        with_the_dao(&state);
        let result =
            ask(&state, project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("flaky.alice.near"))])).await;
        assert!(matches!(result, Err(ApiError::InternalError(_))), "{:?}", result.as_ref().err());
        let (status, body) = refused(result).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(!is_key_refusal(&body), "{body}");
        assert!(body["error"].as_str().unwrap().contains("vault flaky.alice.near is not available"), "{body}");
    }

    /// The control: a verified, locked vault whose master is in memory passes
    /// the gate, and its key comes from its own master.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_verified_loaded_vault_is_served_from_its_own_master() {
        let (state, _) = world().await;
        with_the_dao(&state);
        load_vault(&state, "vault.alice.near", [9u8; 32]).await;
        let under_vault = ask(&state, project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("vault.alice.near"))]))
            .await
            .expect("a verified, locked, loaded vault is served");
        let under_default = ask(&state, project_run("bob.near", H1, vec![pkey("k")])).await.expect("default master");
        assert_ne!(seed_of(&under_vault, "k"), seed_of(&under_default, "k"));
    }

    /// A vault whose master leaves memory after the checks passed — evicted
    /// between [`authorize_keys`] and [`derive_keys`] — is a race, not a
    /// verdict: a 503 without the refusal code, never a key from the default
    /// master.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vault_evicted_after_the_checks_is_unavailable_not_refused() {
        let (state, _) = world().await;
        with_the_dao(&state);
        load_vault(&state, "vault.alice.near", [9u8; 32]).await;
        let req = project_run("bob.near", H1, vec![key("k", KeyBinding::Project, Some("vault.alice.near"))]);
        let authorized = authorize_keys(&state, &req).await.expect("the vault passes the checks");
        state.keystore.read().await.evict_customer(&"vault.alice.near".parse().unwrap());

        let result = derive_keys(&state, authorized.signing.as_ref().unwrap(), &authorized.what).await;
        assert!(matches!(result, Err(ApiError::Unavailable(_))), "{:?}", result.as_ref().err());
        let (status, body) = answer_of(result.unwrap_err().into_response()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(!is_key_refusal(&body), "{body}");
        assert!(body["error"].as_str().unwrap().contains("vault vault.alice.near"), "{body}");
    }

    /// `get_version` and `get_project` are read at one final block. Here the
    /// final head moves between them: the project is deleted and created again
    /// one block later, with no versions and another uuid. The two answers are
    /// reconciled at the older block, whichever of the two read the newer —
    /// so the key is the one of the project the build was checked against, not
    /// the new project's uuid under the old project's build.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_version_and_the_project_are_read_at_one_block() {
        let (state, world) = world().await;
        let request = || project_run("bob.near", H1, vec![pkey("records")]);
        let steady = seed_of(&ask(&state, request()).await.expect("one block"), "records");
        {
            let refs = world.refs.lock().unwrap();
            let reads: Vec<_> = refs.iter().filter(|(m, _)| m == "get_version" || m == "get_project").collect();
            assert_eq!(reads.len(), 2, "one read each when both answer from one block: {reads:?}");
            assert!(reads.iter().all(|(_, at)| at == "final"), "both at final: {reads:?}");
        }
        let (_, a) = block_a();

        for moved in ["get_project", "get_version"] {
            world.refs.lock().unwrap().clear();
            *world.moved.lock().unwrap() = Some(moved);
            let response = ask(&state, request()).await.unwrap_or_else(|e| panic!("{moved} newer: {}", e.message()));
            assert_eq!(seed_of(&response, "records"), steady, "{moved} read one block later: the key must be the old project's");
            let refs = world.refs.lock().unwrap().clone();
            assert!(
                refs.contains(&(moved.to_string(), format!("hash:{a}"))),
                "{moved} is read again at the older block: {refs:?}"
            );
            assert_eq!(refs.iter().filter(|(_, at)| at.starts_with("hash:")).count(), 1, "one read again, no more: {refs:?}");
        }
    }

    // ---- One request, two independent parts ---------------------------------

    #[tokio::test(flavor = "multi_thread")]
    async fn a_secret_row_and_keys_come_back_together() {
        let (state, _) = world().await;
        let response = ask(&state, keyed_with_row("alice.near", "bob.near", H1, vec![pkey("records")])).await.expect("both");
        match response.secrets {
            Some(SecretsOutcome::Decrypted { ref plaintext_secrets }) => {
                assert_eq!(base64::decode(plaintext_secrets).unwrap(), SECRET_JSON)
            }
            ref other => panic!("expected decrypted secrets, got {other:?}"),
        }
        assert_eq!(seed_of(&response, "records").len(), 64);
        let wire = serde_json::to_value(&response).unwrap();
        assert_eq!(wire["secrets"]["status"], "decrypted");
        assert!(wire["signing_keys"].is_object());
        assert_eq!(wire.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["secrets", "signing_keys"]);
    }

    /// No secret row: the keys still come back, and the row is reported as not
    /// found — the outcome a secrets-only request answers with a 400 the worker
    /// runs on without secrets.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_missing_secret_is_reported_beside_the_keys() {
        let (state, _) = world().await;
        let response = ask(&state, keyed_with_row("nobody.near", "bob.near", H1, vec![pkey("records")]))
            .await
            .expect("keys despite no secret");
        let wire = serde_json::to_value(&response).unwrap();
        assert_eq!(wire["secrets"], json!({ "status": "not_found", "error": "Secrets not found in contract" }));
        assert_eq!(seed_of(&response, "records").len(), 64);
    }

    /// Valid keys do not release a secret its condition refuses: the request
    /// fails with the secret's own refusal, uncoded, and carries no keys.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_denied_secret_fails_the_request_even_with_valid_keys() {
        let (state, _) = world().await;
        // The keys alone are fine for this caller.
        ask(&state, project_run("bob.near", H1, vec![pkey("records")])).await.expect("the keys on their own are served");
        let (status, body) =
            refused(ask(&state, keyed_with_row("carol.near", "bob.near", H1, vec![pkey("records")])).await).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(!is_key_refusal(&body), "a secret's refusal is not a key refusal: {body}");
        assert!(body.get("signing_keys").is_none() && body.get("secrets").is_none(), "{body}");
    }

    /// A secret its condition admits does not carry refused keys: the request
    /// fails with the key refusal, and the row is not even read.
    #[tokio::test(flavor = "multi_thread")]
    async fn refused_keys_fail_the_request_even_with_an_open_secret() {
        let (state, world) = world().await;
        let before = world.secret_reads.load(Ordering::SeqCst);
        let (status, body) =
            refused(ask(&state, keyed_with_row("alice.near", "bob.near", H3, vec![pkey("records")])).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(is_key_refusal(&body), "{body}");
        assert!(body.get("secrets").is_none(), "{body}");
        assert_eq!(world.secret_reads.load(Ordering::SeqCst), before, "a refused key request must not read the row");
        // And the same row, asked for without keys, is served — the refusal was the keys'.
        let Json(plain) = decrypt_secrets_only(
            state.clone(),
            None,
            crate::job_ticket::Scope(None),
            serde_json::from_value(json!({
                "accessor": { "type": "Project", "project_id": "alice.near/app" },
                "profile": "default", "owner": "alice.near", "user_account_id": "bob.near",
                "executed_wasm_sha256": H3,
            }))
            .unwrap(),
        )
        .await
        .expect("served without keys");
        assert_eq!(base64::decode(plain.plaintext_secrets).unwrap(), SECRET_JSON);
    }

    // ---- Behind the ticket door, on a keystore with a chain --------------------

    /// The whole road of a job's `/decrypt`: the worker's token, the job's
    /// ticket, the chain's row and its condition, the plaintext. The same row
    /// under a ticket of another user, another project, or no ticket is
    /// refused at the door and the chain is not read for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_ticketed_decrypt_opens_the_jobs_row_and_no_ticket_opens_anothers() {
        use crate::job_ticket::tests::{issue, key as ticket_key, ticket};
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;

        let (mut state, world) = world().await;
        let signer = ticket_key();
        state.config.allowed_worker_token_hashes = vec![hex::encode(Sha256::digest(b"worker-token"))];
        state.config.job_ticket_public_keys = vec![signer.verifying_key().to_bytes()];
        state.mark_ready();

        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let of = |user: &str, project: &str, uuid: &str| crate::job_ticket::Ticket {
            project_id: Some(project.to_string()),
            project_uuid: Some(uuid.to_string()),
            user_account_id: Some(user.to_string()),
            predecessor_id: Some(user.to_string()),
            vrf_sender: Some(user.to_string()),
            not_before: now - 60,
            expires_at: now + 600,
            ..ticket()
        };
        let row = json!({
            "accessor": { "type": "Project", "project_id": "alice.near/app" },
            "profile": "default", "owner": "alice.near", "user_account_id": "bob.near",
        });
        let ask = |wire: Option<String>| {
            let (state, row) = (state.clone(), row.clone());
            async move {
                let mut request = axum::http::Request::builder()
                    .method("POST")
                    .uri("/decrypt")
                    .header("Authorization", "Bearer worker-token")
                    .header("Content-Type", "application/json");
                if let Some(wire) = wire {
                    request = request.header("X-Job-Ticket", wire);
                }
                let response = create_router(state).oneshot(request.body(axum::body::Body::from(row.to_string())).unwrap()).await.unwrap();
                let status = response.status();
                let body: serde_json::Value =
                    serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap()).unwrap_or_default();
                (status, body)
            }
        };
        let reads = || world.secret_reads.load(Ordering::SeqCst);

        let (status, body) = ask(Some(issue(&signer, &of("bob.near", "alice.near/app", P1)))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(base64::decode(body["plaintext_secrets"].as_str().unwrap()).unwrap(), SECRET_JSON);
        assert_eq!(reads(), 1, "the row was read once, for the job that is owed it");

        for (what, wire) in [
            ("another user's job", Some(issue(&signer, &of("mallory.near", "alice.near/app", P1)))),
            ("another project's job", Some(issue(&signer, &of("bob.near", "mallory.near/app", P2)))),
            ("a ticket signed by another key", Some(issue(&ticket_key(), &of("bob.near", "alice.near/app", P1)))),
            ("no ticket", None),
        ] {
            let (status, body) = ask(wire).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
            assert!(body.get("plaintext_secrets").is_none(), "{what}: {body}");
        }
        assert_eq!(reads(), 1, "a refused request reads no row");
        let counts = state.ticket_counts.view();
        // `served` counts a ticket the door verified; the two refused by their scope were verified first.
        assert_eq!((counts.served, counts.refused_scope, counts.refused_signature, counts.refused_missing), (3, 2, 1, 1));
    }

    // ---- The door: which shape a body is -------------------------------------

    fn door(state: AppState) -> axum::Router {
        // The handler alone, as the ticket door hands it a request on a
        // keystore that holds no ticket keys.
        axum::Router::new()
            .route("/decrypt", axum::routing::post(decrypt_handler))
            .layer(axum::Extension(crate::job_ticket::Scope(None)))
            .with_state(state)
    }

    async fn post(state: &AppState, content_type: Option<&str>, body: String) -> (StatusCode, Vec<u8>) {
        use tower::ServiceExt;
        let mut builder = axum::http::Request::builder().method("POST").uri("/decrypt");
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        let response = door(state.clone()).oneshot(builder.body(axum::body::Body::from(body)).unwrap()).await.unwrap();
        let status = response.status();
        (status, axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap().to_vec())
    }

    /// What the secrets-only extractor answers for `body`, as it always has.
    async fn as_always(content_type: Option<&str>, body: &str) -> (StatusCode, Vec<u8>) {
        use axum::extract::FromRequest;
        let mut builder = axum::http::Request::builder().method("POST").uri("/decrypt");
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        let request = builder.body(axum::body::Body::from(body.to_string())).unwrap();
        let rejection = Json::<DecryptRequest>::from_request(request, &()).await.err().expect("a rejection");
        let response = rejection.into_response();
        let status = response.status();
        (status, axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap().to_vec())
    }

    /// A body without keys is answered exactly as before: the same bytes for
    /// a decrypted row, for a missing row, and for every extractor rejection.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_without_keys_is_answered_exactly_as_before() {
        let (state, _) = world().await;
        let json = Some("application/json");
        let row = |owner: &str, extra: &str| {
            format!(
                r#"{{"accessor":{{"type":"Project","project_id":"alice.near/app"}},"profile":"default","owner":"{owner}","user_account_id":"bob.near"{extra}}}"#
            )
        };

        let (status, body) = post(&state, json, row("alice.near", "")).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["plaintext_secrets"]);
        assert_eq!(base64::decode(v["plaintext_secrets"].as_str().unwrap()).unwrap(), SECRET_JSON);

        let (status, body) = post(&state, json, row("nobody.near", "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, br#"{"error":"Secrets not found in contract"}"#);

        // `signing_keys` absent, null or empty — or only the fields that go
        // with it, or another member's name — is not a keyed request.
        for extra in [
            r#","signing_keys":null"#,
            r#","signing_keys":[]"#,
            r#","project_id":"alice.near/app""#,
            r#","project_id":"alice.near/app","signing_keys":[]"#,
            r#","keys":[{"path":"k","type":"ed25519"}]"#,
        ] {
            let (status, body) = post(&state, json, row("nobody.near", extra)).await;
            assert_eq!((status, body.as_slice()), (StatusCode::BAD_REQUEST, &br#"{"error":"Secrets not found in contract"}"#[..]), "{extra}");
            let (status, body) = post(&state, json, row("alice.near", extra)).await;
            assert_eq!(status, StatusCode::OK, "{extra}");
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["plaintext_secrets"], "{extra}");
        }

        // Rejections: the extractor's own answer, byte for byte.
        for (ct, body) in [
            (json, r#"{"profile":"default","owner":"a.near","user_account_id":"b.near"}"#.to_string()),
            (json, "{not json".to_string()),
            (json, "[1,2]".to_string()),
            (json, "".to_string()),
            (None, row("alice.near", "")),
            (Some("text/plain"), row("alice.near", "")),
            (Some("text/plain"), row("alice.near", r#","project_id":"alice.near/app","signing_keys":[{"path":"k","type":"ed25519"}]"#)),
            // Malformed JSON that happens to spell `signing_keys` twice: the
            // extractor's own rejection, as for any malformed body.
            (json, r#"{"signing_keys":[{"path":"k"}],"signing_keys":[]"#.to_string()),
        ] {
            assert_eq!(post(&state, ct, body.clone()).await, as_always(ct, &body).await, "{ct:?} {body}");
        }
    }

    /// A well-formed object naming `signing_keys` twice is neither request: the
    /// two parsers could read it two ways, so it is refused before either
    /// looks, with the reason.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_naming_signing_keys_twice_is_refused_as_neither_request() {
        let (state, world) = world().await;
        let json = Some("application/json");
        let secret_reads = || world.secret_reads.load(Ordering::SeqCst);
        let row = |first: &str, second: &str| {
            format!(
                r#"{{"accessor":{{"type":"Project","project_id":"alice.near/app"}},"profile":"default","owner":"alice.near","user_account_id":"bob.near","executed_wasm_sha256":"{H1}","project_id":"alice.near/app","signing_keys":{first},"signing_keys":{second}}}"#
            )
        };
        let keys = r#"[{"path":"k","type":"ed25519"}]"#;
        for body in [row("[]", keys), row(keys, "[]"), row("null", keys), row(keys, "null"), row(keys, keys), row("[]", "[]")] {
            let before = secret_reads();
            let (status, bytes) = post(&state, json, body.clone()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let error = v["error"].as_str().unwrap();
            assert!(error.contains("duplicate field `signing_keys`") && error.contains("at most once"), "{body}: {v}");
            assert!(v.get("plaintext_secrets").is_none() && v.get("signing_keys").is_none() && v.get("secrets").is_none(), "{v}");
            assert_eq!(secret_reads(), before, "nothing is read for a body neither parser is trusted with");
        }
        // The same duplicate in a body whose type the extractor refuses: its
        // rejection, as always.
        let body = row("[]", keys);
        assert_eq!(post(&state, Some("text/plain"), body.clone()).await, as_always(Some("text/plain"), &body).await);
    }

    /// `SecretsNotFound` is, on the wire, the 400 a missing row has always
    /// answered with — byte for byte what `BadRequest` answers.
    #[tokio::test]
    async fn a_missing_row_answers_the_same_bytes_as_always() {
        let message = "Secrets not found in contract";
        let typed = answer_of(ApiError::SecretsNotFound(message.to_string()).into_response()).await;
        let plain = answer_of(ApiError::BadRequest(message.to_string()).into_response()).await;
        assert_eq!(typed, plain);
        assert_eq!(typed.0, StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(ApiError::SecretsNotFound(message.to_string()).into_response().into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), br#"{"error":"Secrets not found in contract"}"#);
        assert_eq!(ApiError::SecretsNotFound(message.to_string()).message(), message);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_with_keys_gets_the_two_part_answer() {
        let (state, _) = world().await;
        let body = format!(
            r#"{{"accessor":{{"type":"Project","project_id":"alice.near/app"}},"profile":"default","owner":"nobody.near",
                "user_account_id":"bob.near","executed_wasm_sha256":"{H1}","project_id":"alice.near/app",
                "signing_keys":[{{"path":"records","type":"ed25519"}}]}}"#
        );
        let (status, bytes) = post(&state, Some("application/json"), body).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["secrets"]["status"], "not_found");
        assert_eq!(v["signing_keys"]["records"].as_str().unwrap().len(), 64);

        // A malformed keys member is a keyed request, refused as one.
        let (status, _) =
            post(&state, Some("application/json"), r#"{"user_account_id":"b.near","signing_keys":"records"}"#.into()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        // A keyed body naming no project is a direct run: its wasm key is served.
        let (status, bytes) = post(
            &state,
            Some("application/json"),
            format!(r#"{{"user_account_id":"b.near","executed_wasm_sha256":"{H1}","signing_keys":[{{"path":"k","type":"ed25519","bind":"wasm"}}]}}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["signing_keys"]["k"].as_str().unwrap().len(), 64);
        assert!(v.get("secrets").is_none());
    }

    /// Old worker → new keystore: the request it sends still parses, and the
    /// answer still has exactly the one field it reads.
    #[test]
    fn an_old_workers_request_and_answer_are_unchanged() {
        let old: DecryptRequest = serde_json::from_str(
            r#"{"accessor":{"type":"Project","project_id":"a.near/p"},"profile":"default",
                "owner":"a.near","user_account_id":"a.near","task_id":"t"}"#,
        )
        .unwrap();
        assert_eq!(old.owner, "a.near");
        let answer = DecryptResponse { plaintext_secrets: "e30=".into() };
        assert_eq!(serde_json::to_string(&answer).unwrap(), r#"{"plaintext_secrets":"e30="}"#);
    }

    /// The derivation string cannot be supplied by a request: it is not a
    /// field, and an unknown field inside a key is refused.
    #[test]
    fn a_request_cannot_carry_its_own_derivation_string() {
        let parsed: Result<KeyedDecryptRequest, _> = serde_json::from_value(json!({
            "user_account_id": "bob.near", "executed_wasm_sha256": H1,
            "signing_keys": [{ "path": "k", "type": "ed25519", "bind": "wasm", "seed": "wallet:abc:near" }],
        }));
        assert!(parsed.is_err());
    }

    // ---- Encryption keys ----------------------------------------------------

    fn ekey(path: &str, bind: KeyBinding, vault: Option<&str>) -> crate::encryption_keys::EncryptionKeyRequest {
        crate::encryption_keys::EncryptionKeyRequest {
            path: path.into(),
            bind,
            caller: CallerKind::Signer.into(),
            vault: vault.map(Into::into),
        }
    }

    fn pekey(path: &str) -> crate::encryption_keys::EncryptionKeyRequest {
        ekey(path, KeyBinding::Project, None)
    }

    fn wekey(path: &str) -> crate::encryption_keys::EncryptionKeyRequest {
        ekey(path, KeyBinding::Wasm, None)
    }

    /// A keyed request naming both families (either list may be empty) and no
    /// row, or the row of `owner` when one is named.
    fn both(
        project: Option<&str>,
        owner: Option<&str>,
        caller: &str,
        predecessor: Option<&str>,
        wasm: &str,
        signing: Vec<SigningKeyRequest>,
        encryption: Vec<crate::encryption_keys::EncryptionKeyRequest>,
    ) -> KeyedDecryptRequest {
        let mut body = json!({
            "user_account_id": caller,
            "task_id": "t1",
            "executed_wasm_sha256": wasm,
            "predecessor_id": predecessor,
            "project_id": project,
            "signing_keys": signing,
            "encryption_keys": encryption,
        });
        if let Some(owner) = owner {
            body["accessor"] = json!({ "type": "Project", "project_id": "alice.near/app" });
            body["profile"] = json!("default");
            body["owner"] = json!(owner);
        }
        serde_json::from_value(body).unwrap()
    }

    fn enc_of(response: &KeyedDecryptResponse, path: &str) -> String {
        let value = serde_json::to_value(&response.encryption_keys).unwrap();
        value[path].as_str().expect("the key by path").to_string()
    }

    async fn seal_pubkey(state: &AppState, request: serde_json::Value) -> Result<String, ApiError> {
        encryption_pubkey_handler(State(state.clone()), Json(serde_json::from_value(request).expect("a request")))
            .await
            .map(|Json(answer)| answer.pubkey)
    }

    /// The public key answered without a run is the public half of the key a
    /// run holds: the worker pins the same bytes for the same key
    /// (`worker/src/encryption_keys`, `KEY_A_SEAL_PUBLIC`), so what a client
    /// seals to this answer opens in the run.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_public_key_without_a_run_is_the_runs_own() {
        let ks = crate::crypto::Keystore::from_master_secret(&pinned_master()).unwrap();
        let (state, _) = world_with(ks).await;
        let project = serde_json::json!({ "project_id": "alice.near/app", "account_id": "bob.near", "path": "records" });
        assert_eq!(
            seal_pubkey(&state, project.clone()).await.unwrap(),
            "d8dab3938ebf11fb0a976ee6464fca1dd8ae1ae2c089eb74f242b8785deead69"
        );
        // The pinned 32 bytes of that key, through the same function.
        let key: [u8; 32] =
            hex::decode("4324b148cb409d9a56e27a37c0cfbc4787481db4dec90cfcd2219a091c4a5d0a").unwrap().try_into().unwrap();
        assert_eq!(hex::encode(crate::encryption_keys::seal_public_of(&key)), seal_pubkey(&state, project.clone()).await.unwrap());

        // Another caller kind, account, path or binding is another key.
        let mut others = Vec::new();
        for (field, value) in [("caller", "predecessor"), ("account_id", "carol.near"), ("path", "other")] {
            let mut request = project.clone();
            request[field] = value.into();
            others.push(seal_pubkey(&state, request).await.unwrap());
        }
        others.push(
            seal_pubkey(&state, serde_json::json!({ "wasm": H1, "account_id": "bob.near", "path": "records" })).await.unwrap(),
        );
        others.push(seal_pubkey(&state, project.clone()).await.unwrap());
        let distinct: std::collections::BTreeSet<_> = others.iter().collect();
        assert_eq!(distinct.len(), others.len(), "{others:?}");
    }

    /// What the route refuses: both bindings or neither, a project the
    /// contract does not hold, a placeholder caller, a path of another shape,
    /// and a field it does not know — `vault` among them.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_public_key_route_refuses_what_names_no_one_key() {
        let ks = crate::crypto::Keystore::from_master_secret(&pinned_master()).unwrap();
        let (state, _) = world_with(ks).await;
        let bad = |request: serde_json::Value| {
            let state = state.clone();
            async move { seal_pubkey(&state, request).await.expect_err("refused") }
        };
        for request in [
            serde_json::json!({ "account_id": "bob.near", "path": "records" }),
            serde_json::json!({ "project_id": "alice.near/app", "wasm": H1, "account_id": "bob.near", "path": "records" }),
            serde_json::json!({ "project_id": "alice.near/nope", "account_id": "bob.near", "path": "records" }),
            serde_json::json!({ "project_id": "alice.near/app", "account_id": "bob.near", "path": "Bad:Path" }),
            serde_json::json!({ "wasm": "zz", "account_id": "bob.near", "path": "records" }),
            serde_json::json!({ "wasm": H1, "account_id": "not an account", "path": "records" }),
            serde_json::json!({ "wasm": H1, "account_id": "anonymous", "path": "records" }),
        ] {
            let err = bad(request.clone()).await;
            assert!(matches!(err, ApiError::BadRequest(_)), "{request}: {err:?}");
        }
        for unknown in [
            serde_json::json!({ "wasm": H1, "account_id": "bob.near", "path": "records", "vault": "vault.alice.near" }),
            serde_json::json!({ "wasm": H1, "account_id": "bob.near", "path": "records", "caler": "predecessor" }),
        ] {
            assert!(serde_json::from_value::<EncryptionPubkeyRequest>(unknown.clone()).is_err(), "{unknown}");
        }
    }

    /// Encryption keys alone: the answer carries `encryption_keys` and nothing
    /// of the signing family, and the handler answers `crypto.rs`'s pinned
    /// vectors byte for byte.
    #[tokio::test(flavor = "multi_thread")]
    async fn encryption_keys_alone_answer_the_pinned_vectors() {
        let ks = crate::crypto::Keystore::from_master_secret(&pinned_master()).unwrap();
        let (state, _) = world_with(ks).await;
        let project = ask(&state, both(Some("alice.near/app"), None, "bob.near", None, H1, vec![], vec![pekey("records")]))
            .await
            .expect("project key");
        let wire = serde_json::to_value(&project).unwrap();
        assert_eq!(wire.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["encryption_keys"], "{wire}");
        assert_eq!(enc_of(&project, "records"), "4324b148cb409d9a56e27a37c0cfbc4787481db4dec90cfcd2219a091c4a5d0a");
        let direct = ask(&state, both(None, None, "bob.near", None, H1, vec![], vec![wekey("records")])).await.expect("wasm key");
        assert_eq!(enc_of(&direct, "records"), "d5c8e2c2561e2102cfc400e8e3a7c3031745e55e7820d9d2a298b8e1a977e65d");
        let dao = ask(
            &state,
            both(
                Some("alice.near/app"),
                None,
                "bob.near",
                Some("dao.near"),
                H1,
                vec![],
                vec![crate::encryption_keys::EncryptionKeyRequest { caller: CallerKind::Predecessor, ..pekey("records") }],
            ),
        )
        .await
        .expect("predecessor key");
        assert_eq!(enc_of(&dao, "records"), "54e18ce04f69672782a9f53e4b98b473fd311ddd798c37f60ac718d88f87df50");
    }

    /// Both families in one request, one path in both: two unrelated keys, the
    /// project read once, and each family's answer under its own member.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_request_serves_both_families_and_one_path_is_two_keys() {
        let ks = crate::crypto::Keystore::from_master_secret(&pinned_master()).unwrap();
        let (state, world) = world_with(ks).await;
        let reads = world.project_reads.load(Ordering::SeqCst);
        let response = ask(
            &state,
            both(Some("alice.near/app"), Some("alice.near"), "bob.near", None, H1, vec![pkey("records")], vec![pekey("records"), pekey("inbox")]),
        )
        .await
        .expect("both families");
        assert_eq!(world.project_reads.load(Ordering::SeqCst), reads + 1, "one project read for both families");
        assert_eq!(seed_of(&response, "records"), "f6f531d0b454d922a8e1f530f41f3a1cd008c56c496e36c958f2d4013358ac3d");
        assert_eq!(enc_of(&response, "records"), "4324b148cb409d9a56e27a37c0cfbc4787481db4dec90cfcd2219a091c4a5d0a");
        assert_eq!(enc_of(&response, "inbox").len(), 64);
        let wire = serde_json::to_value(&response).unwrap();
        assert_eq!(wire.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["encryption_keys", "secrets", "signing_keys"]);
        assert_eq!(wire["signing_keys"].as_object().unwrap().len(), 1);
        assert_eq!(wire["encryption_keys"].as_object().unwrap().len(), 2);
        assert_eq!(wire["secrets"]["status"], "decrypted");
    }

    /// One family's refusal refuses the whole request — the other family's
    /// keys and the row included — with the one code, before the row is read,
    /// and the message says which family.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_familys_refusal_refuses_the_whole_request_before_the_row() {
        let (state, world) = world().await;
        let secret_reads = || world.secret_reads.load(Ordering::SeqCst);
        let cases: Vec<(&str, KeyedDecryptRequest, StatusCode, &str)> = vec![
            (
                "a wasm encryption key on a project run",
                both(Some("alice.near/app"), Some("alice.near"), "bob.near", None, H1, vec![pkey("a")], vec![wekey("b")]),
                StatusCode::BAD_REQUEST,
                "Encryption keys refused: key \"b\" is bound to the build",
            ),
            (
                "a project encryption key on a direct run",
                both(None, Some("alice.near"), "bob.near", None, H1, vec![wkey("a")], vec![pekey("b")]),
                StatusCode::BAD_REQUEST,
                "Encryption keys refused: key \"b\" is bound to the project",
            ),
            (
                "a predecessor encryption key with no predecessor",
                both(
                    Some("alice.near/app"),
                    Some("alice.near"),
                    "bob.near",
                    None,
                    H1,
                    vec![],
                    vec![crate::encryption_keys::EncryptionKeyRequest { caller: CallerKind::Predecessor, ..pekey("b") }],
                ),
                StatusCode::BAD_REQUEST,
                "carries no predecessor_id",
            ),
            (
                "six encryption keys",
                both(Some("alice.near/app"), Some("alice.near"), "bob.near", None, H1, vec![], (0..6).map(|i| pekey(&format!("k{i}"))).collect()),
                StatusCode::BAD_REQUEST,
                "6 encryption keys were requested; at most 5",
            ),
            (
                "a placeholder caller",
                both(Some("alice.near/app"), None, "anonymous", None, H1, vec![], vec![pekey("b")]),
                StatusCode::BAD_REQUEST,
                "an encryption key needs a real caller",
            ),
            (
                "a GitHub version of the project",
                both(Some("alice.near/app"), Some("alice.near"), "bob.near", None, H4, vec![pkey("a")], vec![pekey("b")]),
                StatusCode::FORBIDDEN,
                "Signing and encryption keys refused: the running build",
            ),
            (
                "an encryption vault that is not the owner's",
                both(Some("alice.near/app"), Some("alice.near"), "bob.near", None, H1, vec![pkey("a")], vec![ekey("b", KeyBinding::Project, Some("vault.mallory.near"))]),
                StatusCode::FORBIDDEN,
                "does not belong to alice.near",
            ),
            (
                "an encryption vault on a wasm key",
                both(None, None, "bob.near", None, H1, vec![], vec![ekey("b", KeyBinding::Wasm, Some("vault.alice.near"))]),
                StatusCode::BAD_REQUEST,
                "cannot name a vault",
            ),
        ];
        for (label, req, status_expected, says) in cases {
            let before = secret_reads();
            let (status, body) = refused(ask(&state, req).await).await;
            assert_eq!(status, status_expected, "{label}: {body}");
            assert!(is_key_refusal(&body), "{label}: {body}");
            assert!(body["error"].as_str().unwrap().contains(says), "{label}: {body}");
            assert!(body.get("signing_keys").is_none() && body.get("encryption_keys").is_none() && body.get("secrets").is_none(), "{label}: {body}");
            assert_eq!(secret_reads(), before, "{label}: the row is not read beside refused keys");
        }
        // Three of each family is within both limits.
        let three = ask(
            &state,
            both(
                Some("alice.near/app"),
                None,
                "bob.near",
                None,
                H1,
                (0..3).map(|i| pkey(&format!("k{i}"))).collect(),
                (0..3).map(|i| pekey(&format!("k{i}"))).collect(),
            ),
        )
        .await
        .expect("three and three");
        assert_eq!(serde_json::to_value(&three.encryption_keys).unwrap().as_object().unwrap().len(), 3);
        assert_eq!(serde_json::to_value(&three.signing_keys).unwrap().as_object().unwrap().len(), 3);
    }

    /// A vault both families name is checked once; a vault this keystore
    /// cannot load is the keystore's outage, never the default master.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vault_named_by_both_families_is_read_once_and_never_falls_back() {
        let (state, world) = world().await;
        let before = world.vault_reads.load(Ordering::SeqCst);
        let result = ask(
            &state,
            both(
                Some("alice.near/app"),
                None,
                "bob.near",
                None,
                H1,
                vec![key("a", KeyBinding::Project, Some("vault.alice.near"))],
                vec![ekey("a", KeyBinding::Project, Some("vault.alice.near"))],
            ),
        )
        .await;
        assert!(matches!(result, Err(ApiError::InternalError(_))), "{:?}", result.as_ref().err());
        assert_eq!(world.vault_reads.load(Ordering::SeqCst), before + 1, "one read for the vault both families name");
        let (_, body) = refused(result).await;
        assert!(body["error"].as_str().unwrap().contains("vault vault.alice.near is not available"), "{body}");
    }

    /// A `Repo` row whose repo starts at a declared-key root is refused on
    /// `/decrypt` — even with a blob that would open under the seed it spells —
    /// and an ordinary repo decrypts as it always did.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_repo_row_at_a_declared_key_root_is_refused() {
        let (state, world) = world().await;
        let json = Some("application/json");
        let row = |repo: &str| {
            format!(
                r#"{{"accessor":{{"type":"Repo","repo":"{repo}"}},"profile":"default","owner":"alice.near","user_account_id":"bob.near"}}"#
            )
        };
        let seal_for = |repo: &str| {
            let state = state.clone();
            let world = world.clone();
            let seed = format!("{}:alice.near", crate::utils::normalize_repo_url(repo));
            async move {
                let ct = state.keystore.read().await.encrypt(None, &seed, SECRET_JSON).unwrap();
                *world.sealed.lock().unwrap() = base64::encode(&ct);
            }
        };
        for repo in ["https://github.com/alice/app.git", "github.com/encryption-key:v1"] {
            seal_for(repo).await;
            let (status, body) = post(&state, json, row(repo)).await;
            assert_eq!(status, StatusCode::OK, "{repo}: {}", String::from_utf8_lossy(&body));
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(base64::decode(v["plaintext_secrets"].as_str().unwrap()).unwrap(), SECRET_JSON);
        }
        for repo in ["encryption-key", "signing-key", "https://encryption-key:v1:project"] {
            seal_for(repo).await;
            let (status, body) = post(&state, json, row(repo)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{repo}");
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let error = v["error"].as_str().unwrap();
            assert!(error.contains("is not a repository URL"), "{repo}: {error}");
            assert!(v.get("plaintext_secrets").is_none());
        }
    }

    /// The body decides the shape: an `encryption_keys` member makes a keyed
    /// request exactly as `signing_keys` does, an empty or null one does not,
    /// a null one beside a named family is no keys of its own, and one named
    /// twice is refused as neither.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_body_shape_reads_encryption_keys_too() {
        let (state, world) = world().await;
        let json = Some("application/json");
        let row = |owner: &str, extra: &str| {
            format!(
                r#"{{"accessor":{{"type":"Project","project_id":"alice.near/app"}},"profile":"default","owner":"{owner}","user_account_id":"bob.near"{extra}}}"#
            )
        };
        for extra in [
            r#","encryption_keys":null"#,
            r#","encryption_keys":[]"#,
            r#","signing_keys":[],"encryption_keys":[]"#,
            r#","signing_keys":null,"encryption_keys":null"#,
            r#","signing_keys":null,"encryption_keys":[]"#,
        ] {
            let (status, body) = post(&state, json, row("nobody.near", extra)).await;
            assert_eq!((status, body.as_slice()), (StatusCode::BAD_REQUEST, &br#"{"error":"Secrets not found in contract"}"#[..]), "{extra}");
            let (status, body) = post(&state, json, row("alice.near", extra)).await;
            assert_eq!(status, StatusCode::OK, "{extra}");
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["plaintext_secrets"], "{extra}");
        }
        // One family named, the other `null`: a keyed request for the named
        // family alone, answered as if the `null` member were absent.
        let signing = r#"[{"path":"k","type":"ed25519","bind":"wasm"}]"#;
        let encryption = r#"[{"path":"k","bind":"wasm"}]"#;
        for (signing_keys, encryption_keys, answered) in
            [("null", encryption, "encryption_keys"), (signing, "null", "signing_keys")]
        {
            let body = |mixed: bool| {
                let members = match (mixed, answered) {
                    (true, _) => format!(r#""signing_keys":{signing_keys},"encryption_keys":{encryption_keys}"#),
                    (false, "signing_keys") => format!(r#""signing_keys":{signing_keys}"#),
                    (false, _) => format!(r#""encryption_keys":{encryption_keys}"#),
                };
                format!(r#"{{"user_account_id":"b.near","executed_wasm_sha256":"{H1}",{members}}}"#)
            };
            let (status, bytes) = post(&state, json, body(true)).await;
            assert_eq!(status, StatusCode::OK, "{}: {}", body(true), String::from_utf8_lossy(&bytes));
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), vec![answered], "{v}");
            assert_eq!(v[answered]["k"].as_str().unwrap().len(), 64);
            let (status, alone) = post(&state, json, body(false)).await;
            assert_eq!((status, alone), (StatusCode::OK, bytes), "the `null` member changes nothing");
        }
        let (status, bytes) = post(
            &state,
            json,
            format!(r#"{{"user_account_id":"b.near","executed_wasm_sha256":"{H1}","encryption_keys":[{{"path":"k","bind":"wasm"}}]}}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["encryption_keys"], "{v}");
        assert_eq!(v["encryption_keys"]["k"].as_str().unwrap().len(), 64);
        // Named twice: refused before anything is read.
        let keys = r#"[{"path":"k"}]"#;
        let twice = |a: &str, b: &str| {
            format!(
                r#"{{"accessor":{{"type":"Project","project_id":"alice.near/app"}},"profile":"default","owner":"alice.near","user_account_id":"bob.near","executed_wasm_sha256":"{H1}","project_id":"alice.near/app","encryption_keys":{a},"encryption_keys":{b}}}"#
            )
        };
        for body in [twice("[]", keys), twice(keys, "null"), twice("[]", "[]")] {
            let before = world.secret_reads.load(Ordering::SeqCst);
            let (status, bytes) = post(&state, json, body.clone()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let error = v["error"].as_str().unwrap();
            assert!(error.contains("duplicate field `encryption_keys`") && error.contains("at most once"), "{body}: {v}");
            assert_eq!(world.secret_reads.load(Ordering::SeqCst), before);
        }
        // An encryption key has no type: a `type` member — any value, a
        // signing type included — is an unknown field, refused before
        // anything is read, and the refusal names it and the fields there are.
        for ty in ["xchacha20poly1305", "ed25519"] {
            let before = world.secret_reads.load(Ordering::SeqCst);
            let (status, bytes) = post(
                &state,
                json,
                format!(r#"{{"user_account_id":"b.near","executed_wasm_sha256":"{H1}","encryption_keys":[{{"path":"k","type":"{ty}","bind":"wasm"}}]}}"#),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{ty}");
            let said = String::from_utf8_lossy(&bytes);
            assert!(
                said.contains("unknown field `type`") && said.contains("expected one of `path`, `bind`, `caller`, `vault`"),
                "{ty}: {said}"
            );
            assert_eq!(world.secret_reads.load(Ordering::SeqCst), before);
        }
        let parsed: Result<KeyedDecryptRequest, _> = serde_json::from_value(json!({
            "user_account_id": "bob.near", "executed_wasm_sha256": H1,
            "encryption_keys": [{ "path": "k", "bind": "wasm", "seed": "wallet:abc:near" }],
        }));
        assert!(parsed.is_err(), "an encryption key cannot carry its own derivation string");
    }

    /// The task key: asked for beside a row of the run's own project, served
    /// when that row opens, bound to the project's uuid and the row's owner.
    mod the_task_key {
        use super::*;

        /// A run through `project` that names the row of `owner` under
        /// `row_project`, asks for its task key, and names `keys`.
        fn task_run(
            project: Option<&str>,
            row_project: &str,
            owner: &str,
            caller: &str,
            wasm: &str,
            keys: Vec<SigningKeyRequest>,
        ) -> KeyedDecryptRequest {
            serde_json::from_value(json!({
                "accessor": { "type": "Project", "project_id": row_project },
                "profile": "default",
                "owner": owner,
                "user_account_id": caller,
                "task_id": "t1",
                "executed_wasm_sha256": wasm,
                "project_id": project,
                "signing_keys": keys,
                "task_key": true,
            }))
            .unwrap()
        }

        fn own_row(owner: &str, caller: &str) -> KeyedDecryptRequest {
            task_run(Some("alice.near/app"), "alice.near/app", owner, caller, H1, vec![])
        }

        fn task_key_of(response: &KeyedDecryptResponse) -> (String, bool) {
            let wire = serde_json::to_value(response).unwrap();
            (
                wire["task_key"]["key"].as_str().expect("a task key").to_string(),
                wire["task_key"]["admitted_by_name"].as_bool().expect("how the row admitted"),
            )
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn it_comes_beside_the_row_with_no_declared_key_named() {
            let (state, world) = world().await;
            let response = ask(&state, own_row("dave.near", "agent.near")).await.expect("served");
            let (key, by_name) = task_key_of(&response);
            assert_eq!(key.len(), 64);
            assert!(by_name, "dave's row lists agent.near");
            let wire = serde_json::to_value(&response).unwrap();
            assert_eq!(wire.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["secrets", "task_key"]);
            assert_eq!(world.project_reads.load(Ordering::SeqCst), 1, "the project is read once");
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn it_is_the_pinned_string_under_the_default_master() {
            let keystore = crate::crypto::Keystore::from_master_secret(&pinned_master()).unwrap();
            let expected = {
                use hmac::Mac;
                let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&pinned_master()).unwrap();
                mac.update(b"task-key:v1:p0000000000000001:dave.near");
                hex::encode(mac.finalize().into_bytes())
            };
            let (state, _) = world_with(keystore).await;
            let response = ask(&state, own_row("dave.near", "agent.near")).await.expect("served");
            assert_eq!(task_key_of(&response).0, expected);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_row_open_to_everyone_opens_for_anyone_and_gives_its_key_to_its_owner_only() {
            let (state, _) = world().await;
            // The key opens every task of alice's in the project: a caller her
            // row admits without naming is given the row and not the key.
            for caller in ["bob.near", "eve.near", "agent.near"] {
                let wire = serde_json::to_value(ask(&state, own_row("alice.near", caller)).await.expect("served")).unwrap();
                assert_eq!(wire["secrets"]["status"], "decrypted", "{caller}");
                assert!(wire.get("task_key").is_none(), "{caller}: {wire}");
            }
            // Her own run is given it, and told that the row names nobody.
            let own = ask(&state, own_row("alice.near", "alice.near")).await.expect("served");
            let (key, by_name) = task_key_of(&own);
            assert_eq!(key.len(), 64);
            assert!(!by_name);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn one_owner_is_one_key_and_another_owner_is_another() {
            let (state, _) = world().await;
            let of_alice = task_key_of(&ask(&state, own_row("alice.near", "alice.near")).await.unwrap()).0;
            let again = task_key_of(&ask(&state, own_row("alice.near", "alice.near")).await.unwrap()).0;
            let of_dave = task_key_of(&ask(&state, own_row("dave.near", "agent.near")).await.unwrap()).0;
            assert_eq!(of_alice, again);
            assert_ne!(of_alice, of_dave);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_project_created_again_under_the_name_has_another_key() {
            let (state, world) = world().await;
            let before = task_key_of(&ask(&state, own_row("alice.near", "alice.near")).await.unwrap()).0;
            *world.uuid.lock().unwrap() = P2.to_string();
            let after = task_key_of(&ask(&state, own_row("alice.near", "alice.near")).await.unwrap()).0;
            assert_ne!(before, after);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn it_comes_beside_declared_keys_and_the_project_is_read_once() {
            let (state, world) = world().await;
            let request =
                task_run(Some("alice.near/app"), "alice.near/app", "dave.near", "agent.near", H1, vec![pkey("records")]);
            let response = ask(&state, request).await.expect("served");
            assert_eq!(seed_of(&response, "records").len(), 64);
            assert_ne!(seed_of(&response, "records"), task_key_of(&response).0);
            assert_eq!(world.project_reads.load(Ordering::SeqCst), 1);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_row_that_does_not_exist_gives_none_and_the_run_goes_on() {
            let (state, _) = world().await;
            let response = ask(&state, own_row("nobody.near", "bob.near")).await.expect("answered");
            let wire = serde_json::to_value(&response).unwrap();
            assert_eq!(wire["secrets"]["status"], "not_found");
            assert!(wire.get("task_key").is_none(), "{wire}");
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_row_that_refuses_the_caller_refuses_the_request() {
            let (state, _) = world().await;
            let (status, body) = refused(ask(&state, own_row("dave.near", "bob.near")).await).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
            assert!(body.get("task_key").is_none(), "{body}");
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_build_that_is_no_version_of_the_project_gets_none_and_the_row_is_not_read() {
            let (state, world) = world().await;
            for wasm in [H3, H4] {
                let request = task_run(Some("alice.near/app"), "alice.near/app", "alice.near", "bob.near", wasm, vec![]);
                let (status, body) = refused(ask(&state, request).await).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
                assert!(is_key_refusal(&body), "{body}");
                assert!(body.to_string().contains("Task key refused"), "{body}");
            }
            assert_eq!(world.secret_reads.load(Ordering::SeqCst), 0);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_direct_run_a_row_of_another_project_and_no_row_are_refused_before_the_chain() {
            let (state, world) = world().await;
            let direct = task_run(None, "alice.near/app", "alice.near", "bob.near", H1, vec![]);
            let another = task_run(Some("alice.near/app"), "mallory.near/app", "alice.near", "bob.near", H1, vec![]);
            let no_row: KeyedDecryptRequest = serde_json::from_value(json!({
                "user_account_id": "bob.near",
                "executed_wasm_sha256": H1,
                "project_id": "alice.near/app",
                "task_key": true,
            }))
            .unwrap();
            for request in [direct, another, no_row] {
                let (status, body) = refused(ask(&state, request).await).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
                assert!(is_key_refusal(&body), "{body}");
            }
            assert_eq!(world.project_reads.load(Ordering::SeqCst), 0);
            assert_eq!(world.secret_reads.load(Ordering::SeqCst), 0);
        }

        /// `own_row`, called by `predecessor`.
        fn own_row_called_by(owner: &str, caller: &str, predecessor: &str) -> KeyedDecryptRequest {
            let mut request = serde_json::to_value(json!({
                "accessor": { "type": "Project", "project_id": "alice.near/app" },
                "profile": "default",
                "owner": owner,
                "user_account_id": caller,
                "predecessor_id": predecessor,
                "task_id": "t1",
                "executed_wasm_sha256": H1,
                "project_id": "alice.near/app",
                "task_key": true,
            }))
            .unwrap();
            request["signing_keys"] = json!([]);
            serde_json::from_value(request).unwrap()
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_caller_that_is_no_account_gets_the_row_and_no_task_key() {
            let (state, world) = world().await;
            let with_an_account = serde_json::to_value(ask(&state, own_row("alice.near", "alice.near")).await.unwrap()).unwrap();
            assert!(with_an_account.get("task_key").is_some(), "{with_an_account}");
            let reads = world.project_reads.load(Ordering::SeqCst);

            for caller in ["anonymous", "Not An Account", "a"] {
                let response = ask(&state, own_row("alice.near", caller)).await.expect("served");
                let wire = serde_json::to_value(&response).unwrap();
                assert!(wire.get("task_key").is_none(), "{caller}: a task key was issued");
                assert_eq!(wire["secrets"], with_an_account["secrets"], "{caller}: the row is served as it was");
                assert_eq!(wire.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["secrets"]);
            }
            assert_eq!(world.project_reads.load(Ordering::SeqCst), reads, "no chain read for a key that is not issued");
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_predecessor_that_is_no_account_gets_the_row_and_no_task_key() {
            let (state, _) = world().await;
            let called = ask(&state, own_row_called_by("alice.near", "alice.near", "alice.near")).await.expect("served");
            assert_eq!(task_key_of(&called).0.len(), 64, "a predecessor that is an account changes nothing");
            for predecessor in ["anonymous", "Not An Account"] {
                let response = ask(&state, own_row_called_by("alice.near", "alice.near", predecessor)).await.expect("served");
                let wire = serde_json::to_value(&response).unwrap();
                assert!(wire.get("task_key").is_none(), "{predecessor}: a task key was issued");
                assert_eq!(wire["secrets"]["status"], serde_json::to_value(&called).unwrap()["secrets"]["status"]);
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_caller_that_is_no_account_is_refused_beside_declared_keys_as_without_a_task_key() {
            let (state, world) = world().await;
            let keys = || vec![pkey("records")];
            let without = keyed_with_row("alice.near", "anonymous", H1, keys());
            let with = task_run(Some("alice.near/app"), "alice.near/app", "alice.near", "anonymous", H1, keys());
            let (status, without) = refused(ask(&state, without).await).await;
            let (status_with, with) = refused(ask(&state, with).await).await;
            assert_eq!((status_with, &with), (status, &without), "asking for the task key changes nothing of the refusal");
            assert!(is_key_refusal(&with), "{with}");
            assert_eq!(world.secret_reads.load(Ordering::SeqCst), 0);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_request_without_a_task_key_gets_what_it_got_whoever_calls() {
            let (state, _) = world().await;
            let read = |bytes: Vec<u8>| serde_json::from_slice::<serde_json::Value>(&bytes).expect("a JSON answer");
            let body = |caller: &str, task_key: serde_json::Value| {
                json!({
                    "accessor": { "type": "Project", "project_id": "alice.near/app" },
                    "profile": "default",
                    "owner": "alice.near",
                    "user_account_id": caller,
                    "executed_wasm_sha256": H1,
                    "project_id": "alice.near/app",
                    "task_key": task_key,
                })
                .to_string()
            };
            let (status, by_an_account) = post(&state, Some("application/json"), body("bob.near", json!(false))).await;
            assert_eq!(status, StatusCode::OK);
            let by_an_account = read(by_an_account);
            assert!(by_an_account.get("plaintext_secrets").is_some(), "{by_an_account}");
            for caller in ["anonymous", "Not An Account"] {
                for quiet in [json!(false), json!(null)] {
                    let (status, answer) = post(&state, Some("application/json"), body(caller, quiet)).await;
                    assert_eq!((status, read(answer)), (StatusCode::OK, by_an_account.clone()), "{caller}");
                }
                // Asked through the door, the row is the same row and the key is absent.
                let (status, answer) = post(&state, Some("application/json"), body(caller, json!(true))).await;
                let answer = read(answer);
                assert_eq!(status, StatusCode::OK, "{answer}");
                assert!(answer.get("task_key").is_none(), "{answer}");
                assert_eq!(answer["secrets"]["plaintext_secrets"], by_an_account["plaintext_secrets"], "{answer}");
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_request_that_does_not_ask_gets_none() {
            let (state, _) = world().await;
            let response = ask(&state, keyed_with_row("alice.near", "bob.near", H1, vec![pkey("records")])).await.unwrap();
            assert!(serde_json::to_value(&response).unwrap().get("task_key").is_none());
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn the_door_reads_a_body_that_only_asks_for_the_task_key_as_keyed() {
            let (state, _) = world().await;
            let body = json!({
                "accessor": { "type": "Project", "project_id": "alice.near/app" },
                "profile": "default",
                "owner": "dave.near",
                "user_account_id": "agent.near",
                "executed_wasm_sha256": H1,
                "project_id": "alice.near/app",
                "task_key": true,
            });
            let read = |bytes: Vec<u8>| serde_json::from_slice::<serde_json::Value>(&bytes).expect("a JSON answer");
            let (status, answer) = post(&state, Some("application/json"), body.to_string()).await;
            let answer = read(answer);
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(answer["task_key"]["admitted_by_name"], true);
            for quiet in [json!(null), json!(false)] {
                let mut body = body.clone();
                body["task_key"] = quiet;
                let (status, answer) = post(&state, Some("application/json"), body.to_string()).await;
                let answer = read(answer);
                assert_eq!(status, StatusCode::OK, "{answer}");
                assert!(answer.get("plaintext_secrets").is_some(), "a secrets-only answer: {answer}");
            }
        }
    }
}

mod contract_vote_tests {
    use super::*;
    use axum::Json;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const WALLET: &str = "ed25519:wallet";
    const HASH: &str = "hash";
    const AID: &str = "a1";

    fn msg(verb: VoteVerb) -> String {
        approval_vote_message(verb, AID, WALLET, HASH, open_until())
    }

    fn policy(approvers: serde_json::Value, required: u64) -> shared_tee_helpers::wallet_policy::Policy {
        serde_json::from_value(json!({"approval": {"threshold": {"required": required}, "approvers": approvers}}))
            .expect("policy")
    }

    fn cvote(id: &str, auth: &str) -> ContractVote {
        ContractVote {
            approver_id: id.to_string(),
            shape: shared_tee_helpers::contract_vote::Shape::Nep641,
            authorization: auth.to_string(),
        }
    }

    fn ballot(approvals: Vec<ContractVote>, rejections: Vec<ContractVote>) -> ApprovalInfo {
        ApprovalInfo {
            approval_id: AID.to_string(),
            recipient: "outlayer.test".to_string(),
            valid_until: open_until(),
            approvals: vec![],
            rejections: vec![],
            contract_approvals: approvals,
            contract_rejections: rejections,
        }
    }

    fn dead() -> AppState {
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: "http://127.0.0.1:1".into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        let near_client = crate::near::NearClient::new("http://127.0.0.1:1", "outlayer.test").unwrap();
        AppState::new(crate::crypto::Keystore::generate(), config, Some(near_client))
    }

    /// The answer of one `query`: `(account, method-or-request_type, authorization)` → the
    /// contract's bytes (`Ok`) or a VM error string (`Err`).
    type Wallets = dyn Fn(&str, &str, &str) -> Result<String, String> + Send + Sync;

    /// A chain serving `wallets`, recording every `query`'s params. `view_access_key`
    /// answers FullAccess for any key.
    async fn chain(wallets: Arc<Wallets>) -> (AppState, Arc<Mutex<Vec<serde_json::Value>>>) {
        let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let wallets = wallets.clone();
                let log = log.clone();
                async move {
                    let params = body["params"].clone();
                    log.lock().unwrap().push(params.clone());
                    let id = body["id"].clone();
                    if params["request_type"] == "view_access_key" {
                        return Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                            "nonce": 1, "permission": "FullAccess", "block_height": 9,
                            "block_hash": "11111111111111111111111111111111"}}));
                    }
                    let account = params["account_id"].as_str().unwrap_or_default().to_string();
                    let method = params["method_name"].as_str().unwrap_or_default().to_string();
                    let args: serde_json::Value = base64::decode(params["args_base64"].as_str().unwrap_or_default())
                        .ok()
                        .and_then(|b| serde_json::from_slice(&b).ok())
                        .unwrap_or(json!({}));
                    let auth = args["authorization"].as_str().unwrap_or_default().to_string();
                    Json(match wallets(&account, &method, &auth) {
                        Ok(bytes) => json!({"jsonrpc": "2.0", "id": id, "result": {
                            "block_hash": "B9", "block_height": 9, "logs": [], "result": bytes.into_bytes()}}),
                        Err(vm) => json!({"jsonrpc": "2.0", "id": id, "result": {
                            "block_hash": "B9", "block_height": 9, "logs": [], "error": vm}}),
                    })
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let url = format!("http://{addr}");
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: url.clone().into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        let near_client = crate::near::NearClient::new(&url, "outlayer.test").unwrap();
        (AppState::new(crate::crypto::Keystore::generate(), config, Some(near_client)), seen)
    }

    /// Every wallet allows signatures and resolves the blob `good-<verb>` to that verb's
    /// message; anything else panics like the passkey wallet does.
    fn honest() -> Arc<Wallets> {
        Arc::new(|_account: &str, method: &str, auth: &str| match method {
            "w_is_signature_allowed" => Ok("true".to_string()),
            "w_resolve_auth" => match auth {
                "good-approve" => Ok(json!({"payload": msg(VoteVerb::Approve)}).to_string()),
                "good-reject" => Ok(json!({"payload": msg(VoteVerb::Reject)}).to_string()),
                "other-payload" => Ok(json!({"payload": "approve:other:ed25519:wallet:hash"}).to_string()),
                _ => Err("wasm execution failed with error: HostError(GuestPanic { panic_msg: \"invalid signature\" })".into()),
            },
            _ => Err("wasm execution failed with error: MethodResolveError(MethodNotFound)".into()),
        })
    }

    fn resolver_calls(seen: &Arc<Mutex<Vec<serde_json::Value>>>) -> usize {
        seen.lock().unwrap().iter().filter(|p| p["method_name"] == "w_resolve_auth").count()
    }

    #[test]
    fn a_ballot_without_contract_votes_still_reads() {
        let old: ApprovalInfo = serde_json::from_value(json!({
            "approval_id": "a", "recipient": "r", "valid_until": 7, "approvals": [], "rejections": []
        }))
        .unwrap();
        assert!(
            serde_json::from_value::<ApprovalInfo>(json!({
                "approval_id": "a", "recipient": "r", "approvals": [], "rejections": []
            }))
            .is_err(),
            "a ballot that names no end is not one"
        );
        assert!(old.contract_approvals.is_empty() && old.contract_rejections.is_empty());
        let new: ApprovalInfo = serde_json::from_value(json!({
            "approval_id": "a", "recipient": "r", "valid_until": 7, "approvals": [],
            "contract_approvals": [{"approver_id": "w.near", "shape": "eip712", "authorization": "{}"}]
        }))
        .unwrap();
        assert_eq!(new.contract_approvals[0].shape, shared_tee_helpers::contract_vote::Shape::Eip712);
        assert!(serde_json::from_value::<ApprovalInfo>(json!({
            "approval_id": "a", "recipient": "r", "valid_until": 7, "approvals": [],
            "contract_approvals": [{"approver_id": "w.near", "shape": "passkey", "authorization": "{}"}]
        }))
        .is_err(), "an unknown shape must not parse");
    }

    #[tokio::test]
    async fn a_contract_vote_counts_when_the_wallet_resolves_the_exact_message() {
        let (state, seen) = chain(honest()).await;
        let pol = policy(json!([{"id": "wallet.testnet"}]), 1);
        verify_approvals(&state, &pol, WALLET, HASH, Some(&ballot(vec![cvote("wallet.testnet", "good-approve")], vec![])), 1)
            .await
            .expect("a resolved vote counts");
        let seen = seen.lock().unwrap();
        let reads: Vec<_> = seen.iter().filter(|p| p["account_id"] == "wallet.testnet").collect();
        assert_eq!(reads.len(), 2);
        assert_eq!(reads[0]["method_name"], "w_is_signature_allowed");
        assert_eq!(reads[1]["method_name"], "w_resolve_auth");
        assert_eq!(reads[1]["block_id"], "B9", "the resolution is read at the flag's block");
    }

    #[tokio::test]
    async fn a_valid_signature_over_another_payload_does_not_count() {
        let (state, _) = chain(honest()).await;
        let pol = policy(json!([{"id": "wallet.testnet"}]), 1);
        let err = verify_approvals(&state, &pol, WALLET, HASH, Some(&ballot(vec![cvote("wallet.testnet", "other-payload")], vec![])), 1)
            .await
            .expect_err("another payload is not this vote");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("Insufficient")), "{err:?}");
    }

    #[tokio::test]
    async fn a_wallet_that_disallows_signatures_does_not_vote() {
        let wallets: Arc<Wallets> = Arc::new(|a: &str, m: &str, auth: &str| match m {
            "w_is_signature_allowed" => Ok("false".to_string()),
            _ => honest()(a, m, auth),
        });
        let (state, seen) = chain(wallets).await;
        let pol = policy(json!([{"id": "wallet.testnet"}]), 1);
        let err = verify_approvals(&state, &pol, WALLET, HASH, Some(&ballot(vec![cvote("wallet.testnet", "good-approve")], vec![])), 1)
            .await
            .expect_err("signatures are off on this wallet");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("Insufficient")), "{err:?}");
        assert_eq!(resolver_calls(&seen), 0);
    }

    #[tokio::test]
    async fn a_vote_that_does_not_count_leaves_the_rest_of_the_ballot() {
        let (state, _) = chain(honest()).await;
        let pol = policy(json!([{"id": "a.testnet"}, {"id": "b.testnet"}]), 1);
        verify_approvals(
            &state, &pol, WALLET, HASH,
            Some(&ballot(vec![cvote("a.testnet", "forged"), cvote("b.testnet", "good-approve")], vec![])),
            1,
        )
        .await
        .expect("b's vote carries the threshold");
    }

    #[tokio::test]
    async fn one_approver_counts_once_whichever_way_it_voted() {
        let (state, seen) = chain(honest()).await;
        let pol = policy(json!([{"id": "a.testnet"}, {"id": "b.testnet"}]), 2);
        let err = verify_approvals(
            &state, &pol, WALLET, HASH,
            Some(&ballot(vec![cvote("a.testnet", "good-approve"), cvote("a.testnet", "good-approve")], vec![])),
            2,
        )
        .await
        .expect_err("one approver is one vote");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("1 of 2")), "{err:?}");
        assert_eq!(resolver_calls(&seen), 1, "the repeat is skipped before the chain is asked");

        // And across the two mechanisms: a NEP-413 vote and a contract vote from one account.
        let sk = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let (sig, pk, nonce) = nep413_vote(&msg(VoteVerb::Approve), &sk);
        let key_vote = || ApproverSig {
            approver_id: "a.testnet".into(),
            public_key: pk.clone(),
            signature: sig.clone(),
            nonce: nonce.clone(),
        };
        // The key vote on its own counts here — otherwise the case below proves nothing.
        let mut alone = ballot(vec![], vec![]);
        alone.approvals = vec![key_vote()];
        verify_approvals(&state, &policy(json!([{"id": "a.testnet"}]), 1), WALLET, HASH, Some(&alone), 1)
            .await
            .expect("the key vote counts on this chain");
        let mut info = ballot(vec![cvote("a.testnet", "good-approve")], vec![]);
        info.approvals = vec![key_vote()];
        let err = verify_approvals(&state, &pol, WALLET, HASH, Some(&info), 2)
            .await
            .expect_err("a key vote and a contract vote from one account are one vote");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("1 of 2")), "{err:?}");
    }

    fn nep413_vote(message: &str, sk: &ed25519_dalek::SigningKey) -> (String, String, String) {
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};
        let nonce = [9u8; 32];
        let payload = Nep413Payload { message: message.to_string(), nonce, recipient: "outlayer.test".to_string(), callback_url: None };
        let bytes = borsh::to_vec(&payload).unwrap();
        let mut to_hash = NEP413_TAG.to_le_bytes().to_vec();
        to_hash.extend_from_slice(&bytes);
        let sig = sk.sign(&Sha256::digest(&to_hash));
        (
            base64::encode(sig.to_bytes()),
            format!("ed25519:{}", bs58::encode(sk.verifying_key().to_bytes()).into_string()),
            base64::encode(nonce),
        )
    }

    #[tokio::test]
    async fn a_contract_reject_from_an_approver_vetoes() {
        let (state, _) = chain(honest()).await;
        let pol = policy(json!([{"id": "a.testnet"}, {"id": "b.testnet"}]), 1);
        let err = verify_approvals(
            &state, &pol, WALLET, HASH,
            Some(&ballot(vec![cvote("a.testnet", "good-approve")], vec![cvote("b.testnet", "good-reject")])),
            1,
        )
        .await
        .expect_err("a real approver's reject is a veto");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("vetoed by approver b.testnet")), "{err:?}");

        // A reject blob resolving to the APPROVE message is not a reject.
        verify_approvals(
            &state, &pol, WALLET, HASH,
            Some(&ballot(vec![cvote("a.testnet", "good-approve")], vec![cvote("b.testnet", "good-approve")])),
            1,
        )
        .await
        .expect("an approve payload cannot veto");
    }

    #[tokio::test]
    async fn a_pinned_approver_never_votes_by_contract_and_the_chain_is_not_asked() {
        let state = dead();
        for approvers in [
            json!([{"id": "a.testnet", "pubkey": "ed25519:K"}]),
            json!([{"id": "a.testnet"}, {"id": "a.testnet", "pubkey": "ed25519:K"}]),
        ] {
            let pol = policy(approvers.clone(), 1);
            let err = verify_approvals(&state, &pol, WALLET, HASH, Some(&ballot(vec![cvote("a.testnet", "good-approve")], vec![])), 1)
                .await
                .expect_err("pinned means key only");
            assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("Insufficient")), "{approvers}: {err:?}");
            let err = verify_approvals(&state, &pol, WALLET, HASH, Some(&ballot(vec![], vec![cvote("a.testnet", "good-reject")])), 1)
                .await
                .expect_err("no approvals at all");
            assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("Insufficient")), "{approvers}: a pinned contract reject is ignored, {err:?}");
        }
    }

    #[tokio::test]
    async fn a_stranger_never_reaches_the_chain() {
        let state = dead();
        let pol = policy(json!([{"id": "a.testnet"}]), 1);
        let err = verify_approvals(
            &state, &pol, WALLET, HASH,
            Some(&ballot(vec![cvote("stranger.testnet", "good-approve")], vec![cvote("stranger.testnet", "good-reject")])),
            1,
        )
        .await
        .expect_err("a stranger counts for nothing");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("Insufficient")), "{err:?}");
    }

    #[tokio::test]
    async fn an_unreachable_chain_fails_the_operation_rather_than_drop_a_vote() {
        let state = dead();
        let pol = policy(json!([{"id": "a.testnet"}]), 1);
        for info in [
            ballot(vec![cvote("a.testnet", "good-approve")], vec![]),
            ballot(vec![], vec![cvote("a.testnet", "good-reject")]),
        ] {
            let err = verify_approvals(&state, &pol, WALLET, HASH, Some(&info), 1)
                .await
                .expect_err("nothing can be concluded");
            assert!(matches!(&err, ApiError::InternalError(m) if m.contains("could not resolve the contract vote of a.testnet")), "{err:?}");
        }
    }

    #[tokio::test]
    async fn an_oversized_contract_ballot_is_refused_before_any_read() {
        let state = dead();
        let pol = policy(json!([{"id": "a.testnet"}]), 1);
        for info in [
            ballot((0..=MAX_APPROVAL_VOTES).map(|_| cvote("a.testnet", "x")).collect(), vec![]),
            ballot(vec![], (0..=MAX_APPROVAL_VOTES).map(|_| cvote("a.testnet", "x")).collect()),
        ] {
            let err = verify_approvals(&state, &pol, WALLET, HASH, Some(&info), 1).await.expect_err("too many");
            assert!(matches!(&err, ApiError::BadRequest(m) if m.contains("too many contract votes")), "{err:?}");
        }
    }

    #[tokio::test]
    async fn the_eip712_recipient_is_this_keystores_contract() {
        let (state, seen) = chain(Arc::new(|_: &str, m: &str, _: &str| match m {
            "w_is_signature_allowed" => Ok("true".into()),
            _ => Ok(json!({"status": "RESOLVED", "payload": msg(VoteVerb::Approve)}).to_string()),
        }))
        .await;
        let pol = policy(json!([{"id": "evm.near"}]), 1);
        let mut vote = cvote("evm.near", "blob");
        vote.shape = shared_tee_helpers::contract_vote::Shape::Eip712;
        let mut info = ballot(vec![vote], vec![]);
        info.recipient = "outlayer.test".into();
        verify_approvals(&state, &pol, WALLET, HASH, Some(&info), 1).await.expect("resolved");
        let seen = seen.lock().unwrap();
        let resolve = seen.iter().find(|p| p["method_name"] == "w_resolve_auth").unwrap();
        let args: serde_json::Value =
            serde_json::from_slice(&base64::decode(resolve["args_base64"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(args["recipient"], "outlayer.test");
        assert_eq!(args["purpose"], "PROVE_OWNERSHIP");
    }
}

/// A payment check on a wallet with an approval threshold is signed over the
/// approvers' votes, like every other operation that moves money: no ballot,
/// no signature; the threshold met, the coordinator's transfer-to-ephemeral
/// artifact is signed. Without a threshold the capability alone decides.
mod payment_check_multisig_tests {
    use super::*;
    use axum::extract::State;
    use axum::Json;
    use serde_json::json;

    const WALLET_ID: &str = "pc-multisig-wallet";
    const APPROVAL_ID: &str = "pc-approval";

    fn check_op() -> shared_tee_helpers::wallet_policy::Op {
        shared_tee_helpers::wallet_policy::Op::PaymentCheck { amount: "1000".into(), token: "nep141:usdc.near".into() }
    }

    fn multisig_policy() -> serde_json::Value {
        json!({
            "approval": { "threshold": { "required": 1 }, "approvers": [{ "id": "a.testnet", "role": "admin" }] },
            "capabilities": { "payment_check": { "allowed": true } }
        })
    }

    /// A chain holding `policy` for the wallet, encrypted the way the contract
    /// stores it; `view_access_key` answers FullAccess for any key.
    async fn chain_with_policy(policy: serde_json::Value) -> AppState {
        let keystore = crate::crypto::Keystore::generate();
        let encrypted = keystore
            .encrypt(None, &format!("wallet-policy:{WALLET_ID}"), policy.to_string().as_bytes())
            .expect("the policy encrypts under the wallet's seed");
        let encrypted_b64 = base64::encode(encrypted);
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let encrypted_b64 = encrypted_b64.clone();
                async move {
                    let params = body["params"].clone();
                    let id = body["id"].clone();
                    if params["request_type"] == "view_access_key" {
                        return Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                            "nonce": 1, "permission": "FullAccess", "block_height": 9,
                            "block_hash": "11111111111111111111111111111111"}}));
                    }
                    assert_eq!(params["method_name"], "get_wallet_policy", "the chain is asked only for the policy: {params}");
                    let view = json!({ "frozen": false, "encrypted_data": encrypted_b64 }).to_string();
                    Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                        "block_hash": "11111111111111111111111111111111", "block_height": 9, "logs": [],
                        "result": view.into_bytes()}}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let url = format!("http://{addr}");
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: url.clone().into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        let near_client = crate::near::NearClient::new(&url, "outlayer.test").unwrap();
        AppState::new(keystore, config, Some(near_client))
    }

    /// The check's funding transfer as the coordinator builds it: one transfer of
    /// the op's token and amount, from the wallet's own account, to the check's key.
    fn funding_transfer(signer: &str) -> serde_json::Value {
        json!({ "signer_id": signer, "deadline": "2099-01-01T00:00:00.000Z",
            "intents": [{ "intent": "transfer", "receiver_id": "check-key.near", "tokens": { "nep141:usdc.near": "1000" } }] })
    }

    /// The wallet's own account: the signer every Trusted transfer must name.
    async fn signer(state: &AppState) -> String {
        wallet_implicit_account(state, None, WALLET_ID).await.expect("the wallet's account")
    }

    /// The coordinator's sign request for a check's funding transfer: a Trusted
    /// op with the transfer artifact, and the ballot when it has one.
    fn sign_request(approval_info: Option<serde_json::Value>, message: serde_json::Value) -> WalletSignRequest {
        serde_json::from_value(json!({
            "wallet_id": WALLET_ID,
            "op": check_op(),
            "approval_info": approval_info,
            "artifact": {
                "message": message.to_string(),
                "nonce_base64": base64::encode([7u8; 32]),
                "recipient": "intents.near",
            },
        }))
        .expect("a sign request")
    }

    /// One approver's YES over exactly this check, as the dashboard signs it.
    async fn ballot(state: &AppState) -> serde_json::Value {
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};
        let wallet_pubkey = policy_pubkey(state, None, PolicyOf::Agent, WALLET_ID).await.expect("wallet pubkey");
        let request_hash = shared_tee_helpers::wallet_policy::request_hash(&check_op());
        let message = approval_vote_message(VoteVerb::Approve, APPROVAL_ID, &wallet_pubkey, &request_hash, open_until());
        let sk = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let nonce = [9u8; 32];
        let payload = Nep413Payload { message, nonce, recipient: "outlayer.test".to_string(), callback_url: None };
        let mut to_hash = NEP413_TAG.to_le_bytes().to_vec();
        to_hash.extend_from_slice(&borsh::to_vec(&payload).unwrap());
        let sig = sk.sign(&Sha256::digest(&to_hash));
        json!({
            "approval_id": APPROVAL_ID,
            "recipient": "outlayer.test",
            "valid_until": open_until(),
            "approvals": [{
                "approver_id": "a.testnet",
                "public_key": format!("ed25519:{}", bs58::encode(sk.verifying_key().to_bytes()).into_string()),
                "signature": base64::encode(sig.to_bytes()),
                "nonce": base64::encode(nonce),
            }],
            "rejections": [],
        })
    }

    #[tokio::test]
    async fn a_check_on_a_multisig_wallet_is_not_signed_without_the_votes() {
        let state = chain_with_policy(multisig_policy()).await;
        let message = funding_transfer(&signer(&state).await);
        let err = wallet_sign_handler(State(state), axum::http::HeaderMap::new(), Json(sign_request(None, message)))
            .await
            .expect_err("a payment check on a wallet with a threshold needs the approvers");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("multisig approval")), "{err:?}");
    }

    #[tokio::test]
    async fn a_check_on_a_multisig_wallet_is_signed_once_the_threshold_is_met() {
        let state = chain_with_policy(multisig_policy()).await;
        let ballot = ballot(&state).await;
        let message = funding_transfer(&signer(&state).await);
        let Json(resp) = wallet_sign_handler(State(state), axum::http::HeaderMap::new(), Json(sign_request(Some(ballot), message)))
            .await
            .expect("the approved check is signed");
        assert_eq!(resp.request_hash, shared_tee_helpers::wallet_policy::request_hash(&check_op()));
        assert!(resp.signature_base58.is_some(), "the transfer artifact is signed");
        assert_eq!(resp.recipient.as_deref(), Some("intents.near"));
    }

    #[tokio::test]
    async fn a_check_on_a_wallet_without_a_threshold_is_signed_by_its_capability_alone() {
        let state = chain_with_policy(json!({ "capabilities": { "payment_check": { "allowed": true } } })).await;
        let message = funding_transfer(&signer(&state).await);
        let Json(resp) = wallet_sign_handler(State(state), axum::http::HeaderMap::new(), Json(sign_request(None, message)))
            .await
            .expect("no threshold: the capability decides");
        assert!(resp.signature_base58.is_some());
    }

    /// SECURITY, through the whole handler: an artifact that adds a key, or moves
    /// more than the op, or names another signer, is refused — the policy allows
    /// the check, the artifact is what is wrong.
    #[tokio::test]
    async fn a_check_artifact_other_than_its_transfer_is_never_signed() {
        let state = chain_with_policy(json!({ "capabilities": { "payment_check": { "allowed": true } } })).await;
        let me = signer(&state).await;
        let with = |intents: serde_json::Value, signer: &str| {
            json!({ "signer_id": signer, "deadline": "2099-01-01T00:00:00.000Z", "intents": intents })
        };
        for (why, message) in [
            ("an added key", with(json!([{ "intent": "add_public_key", "public_key": "ed25519:DcA2MzgpJbrUATQLLceocVckhhAqrkingax4oJ9kZ847" }]), &me)),
            ("a key beside the transfer", with(json!([
                { "intent": "transfer", "receiver_id": "check-key.near", "tokens": { "nep141:usdc.near": "1000" } },
                { "intent": "add_public_key", "public_key": "ed25519:DcA2MzgpJbrUATQLLceocVckhhAqrkingax4oJ9kZ847" }]), &me)),
            ("more than the check", with(json!([{ "intent": "transfer", "receiver_id": "x.near", "tokens": { "nep141:usdc.near": "1001" } }]), &me)),
            ("another signer", funding_transfer("someone-else.near")),
        ] {
            let err = wallet_sign_handler(State(state.clone()), axum::http::HeaderMap::new(), Json(sign_request(None, message)))
                .await
                .expect_err(why);
            assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("trusted op artifact refused")), "{why}: {err:?}");
        }
    }
}

/// A locked policy (`approval.locked`) is changed only with its approvers'
/// votes: `sign-policy` reads the policy on chain, and when it is locked signs
/// the contract's message only over a quorum of votes on `Op::PolicyUpdate` —
/// the wallet, the new policy's hash, the next version, its own lock, the
/// sender. Approvers and threshold come from the chain; the hash from the blob;
/// nothing from the request. `wallet/sign` never signs a policy update at all.
mod policy_lock_tests {
    use super::*;
    use axum::extract::State;
    use axum::Json;
    use ed25519_dalek::{Signer, Verifier};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use shared_tee_helpers::wallet_policy::{policy_canonical_hash_hex, request_hash, Op};
    use std::sync::{Arc, Mutex};

    const WALLET_ID: &str = "policy-lock-wallet";
    const APPROVAL_ID: &str = "pl-approval";
    const CALLER: &str = "owner.testnet";

    /// The policy on chain: one approver, threshold 1, locked.
    fn current_locked() -> serde_json::Value {
        json!({
            "version": 1, "frozen": false,
            "approval": { "threshold": { "required": 1 }, "approvers": [{ "id": "a.testnet" }], "locked": true }
        })
    }

    /// What the owner wants instead: no approval block at all.
    fn new_open() -> serde_json::Value {
        json!({ "version": 1, "frozen": false, "rules": { "transaction_types": ["transfer"] }, "admin_quorum": null })
    }

    struct Chain {
        seen: Arc<Mutex<Vec<serde_json::Value>>>,
        /// What every contract wallet's `w_resolve_auth` resolves to.
        resolve_to: Arc<Mutex<String>>,
        /// `get_wallet_policy_version`: the version of a deleted policy (0: none ever).
        deleted_version: Arc<Mutex<u64>>,
        /// What `get_wallet_policy` answers at the final block, when it differs
        /// from the newest one; and how many pinned version reads fail first.
        final_view: Arc<Mutex<Option<String>>>,
        version_read_failures: Arc<Mutex<u32>>,
    }

    /// A chain holding `current` for the wallet — `(policy, version, locked,
    /// frozen)`, encrypted the way the contract stores it — or nothing.
    /// `view_access_key` answers FullAccess for any key; every contract wallet
    /// allows signatures and resolves to `resolve_to`.
    async fn chain(current: Option<(serde_json::Value, u64, bool, bool)>) -> (AppState, Chain) {
        chain_changed_at(current, 0).await
    }

    /// [`chain`], with the entry's `updated_at` at `updated_at` (nanoseconds).
    async fn chain_changed_at(current: Option<(serde_json::Value, u64, bool, bool)>, updated_at: u64) -> (AppState, Chain) {
        let keystore = crate::crypto::Keystore::generate();
        let view = current.map(|(policy, version, locked, frozen)| {
            let encrypted = keystore
                .encrypt(None, &format!("wallet-policy:{WALLET_ID}"), policy.to_string().as_bytes())
                .expect("the policy encrypts under the wallet's seed");
            json!({
                "owner": "owner.testnet", "frozen": frozen, "updated_at": updated_at,
                "encrypted_data": base64::encode(encrypted), "version": version, "locked": locked,
            })
            .to_string()
        });
        let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let resolve_to: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let deleted_version: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
        let final_view: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let version_read_failures: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
        let (log, resolve, deleted) = (seen.clone(), resolve_to.clone(), deleted_version.clone());
        let (at_final, failing) = (final_view.clone(), version_read_failures.clone());
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let (view, log, resolve, deleted) = (view.clone(), log.clone(), resolve.clone(), deleted.clone());
                let (at_final, failing) = (at_final.clone(), failing.clone());
                async move {
                    let params = body["params"].clone();
                    log.lock().unwrap().push(params.clone());
                    let id = body["id"].clone();
                    if params["request_type"] == "view_access_key" {
                        return Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                            "nonce": 1, "permission": "FullAccess", "block_height": 9, "block_hash": "11111111111111111111111111111111"}}));
                    }
                    let bytes = match params["method_name"].as_str().unwrap_or_default() {
                        "get_wallet_policy" if params["finality"] == "final" && at_final.lock().unwrap().is_some() => {
                            at_final.lock().unwrap().clone().unwrap()
                        }
                        "get_wallet_policy" => view.unwrap_or_else(|| "null".to_string()),
                        "get_wallet_policy_version" => {
                            let mut left = failing.lock().unwrap();
                            if *left > 0 {
                                *left -= 1;
                                return Json(json!({"jsonrpc": "2.0", "id": id, "error": {
                                    "name": "HANDLER_ERROR", "cause": {"name": "UNKNOWN_BLOCK", "info": {}},
                                    "code": -32000, "message": "Server error", "data": "block not found"}}));
                            }
                            deleted.lock().unwrap().to_string()
                        }
                        "w_is_signature_allowed" => "true".to_string(),
                        "w_resolve_auth" => json!({"payload": resolve.lock().unwrap().clone()}).to_string(),
                        other => panic!("the chain was asked for {other}"),
                    };
                    Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                        "block_hash": "11111111111111111111111111111111", "block_height": 9, "logs": [], "result": bytes.into_bytes()}}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let url = format!("http://{addr}");
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: url.clone().into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        let near_client = crate::near::NearClient::new(&url, "outlayer.test").unwrap();
        (AppState::new(keystore, config, Some(near_client)), Chain { seen, resolve_to, deleted_version, final_view, version_read_failures })
    }

    /// The new policy, encrypted under the wallet's policy seed as `encrypt-policy` does.
    async fn blob(state: &AppState, policy: &serde_json::Value) -> String {
        let keystore = state.keystore.read().await;
        base64::encode(
            keystore
                .encrypt(None, &format!("wallet-policy:{WALLET_ID}"), policy.to_string().as_bytes())
                .expect("encrypts"),
        )
    }

    async fn pubkey(state: &AppState) -> String {
        policy_pubkey(state, None, PolicyOf::Agent, WALLET_ID).await.expect("wallet pubkey")
    }

    fn request(blob: &str, approval_info: Option<serde_json::Value>) -> WalletSignPolicyRequest {
        serde_json::from_value(json!({
            "wallet_id": WALLET_ID, "encrypted_data": blob, "caller": CALLER, "approval_info": approval_info,
        }))
        .expect("a sign-policy request")
    }

    /// [`request`] for the policy named `policy_of` on the wire.
    fn request_of(blob: &str, policy_of: &str) -> WalletSignPolicyRequest {
        serde_json::from_value(json!({
            "wallet_id": WALLET_ID, "encrypted_data": blob, "caller": CALLER, "policy_of": policy_of,
        }))
        .expect("a sign-policy request")
    }

    /// A policy encrypted to the encryption key of the policy `of`, as
    /// `encrypt-policy` does.
    async fn blob_of(state: &AppState, of: PolicyOf, policy: &serde_json::Value) -> String {
        let keystore = state.keystore.read().await;
        base64::encode(
            keystore
                .encrypt(None, &policy_seeds(of, WALLET_ID).encryption, policy.to_string().as_bytes())
                .expect("encrypts"),
        )
    }

    /// The `wallet_pubkey` of every `get_wallet_policy` the chain was asked.
    fn entries_read(chain: &Chain) -> Vec<String> {
        chain
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p["method_name"] == "get_wallet_policy")
            .map(|p| {
                let args: serde_json::Value =
                    serde_json::from_slice(&base64::decode(p["args_base64"].as_str().unwrap()).unwrap()).unwrap();
                args["wallet_pubkey"].as_str().unwrap().to_string()
            })
            .collect()
    }

    /// The wallet contract's policy is signed under its own key: the entry
    /// read is the one filed under `contract-policy:{id}`, the store message
    /// names that key and is signed by it, and it is not the wallet's NEAR key.
    #[tokio::test]
    async fn a_contract_policy_is_signed_under_its_own_key() {
        let (state, chain) = chain(None).await;
        let contract_key = policy_pubkey(&state, None, PolicyOf::WalletContract, WALLET_ID).await.unwrap();
        let agent_key = policy_pubkey(&state, None, PolicyOf::Agent, WALLET_ID).await.unwrap();
        assert_ne!(contract_key, agent_key);
        let seed_key = state.keystore.read().await.get_public_key_for_seed(None, &format!("contract-policy:{WALLET_ID}")).unwrap();
        assert_eq!(contract_key, format!("ed25519:{}", hex::encode(seed_key.as_bytes())));

        let data = blob_of(&state, PolicyOf::WalletContract, &new_open()).await;
        let resp = sign(&state, request_of(&data, "wallet_contract")).await.expect("a first contract policy");
        assert_eq!(format!("ed25519:{}", resp.public_key_hex), contract_key);
        assert_signed_over(&resp, &data, 1, false);
        assert_eq!(entries_read(&chain), [contract_key.clone()]);

        // the agent's, named or not, is the wallet's NEAR key
        for named in [Some("agent"), None] {
            let data = blob_of(&state, PolicyOf::Agent, &new_open()).await;
            let req = match named {
                Some(of) => request_of(&data, of),
                None => request(&data, None),
            };
            let resp = sign(&state, req).await.expect("a first agent policy");
            assert_eq!(format!("ed25519:{}", resp.public_key_hex), agent_key);
            assert_signed_over(&resp, &data, 1, false);
        }
        assert_eq!(entries_read(&chain), [contract_key, agent_key.clone(), agent_key]);
    }

    /// The decrypt gate is per policy: a ciphertext of the agent's policy is
    /// not signed as the wallet contract's, nor the other way round, and the
    /// chain is not read for either.
    #[tokio::test]
    async fn a_blob_of_one_policy_does_not_pass_the_gate_of_the_other() {
        let (state, chain) = chain(None).await;
        let agent = blob_of(&state, PolicyOf::Agent, &new_open()).await;
        let contract = blob_of(&state, PolicyOf::WalletContract, &new_open()).await;
        for (data, as_of) in [(&agent, "wallet_contract"), (&contract, "agent")] {
            let err = sign(&state, request_of(data, as_of)).await.expect_err("another policy's ciphertext");
            assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("did not decrypt")), "{as_of}: {err:?}");
        }
        let err = sign(&state, request(&contract, None)).await.expect_err("the contract's ciphertext, no policy named");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("did not decrypt")), "{err:?}");
        assert!(entries_read(&chain).is_empty(), "the chain was read for a ciphertext the gate refuses");
    }

    fn update_op(pubkey: &str, policy: &serde_json::Value, version: u64, caller: &str) -> Op {
        update_op_unfreezing(pubkey, policy, version, caller, false)
    }

    /// The op over the entry [`chain`] holds (`updated_at` 0).
    fn update_op_unfreezing(pubkey: &str, policy: &serde_json::Value, version: u64, caller: &str, unfreeze: bool) -> Op {
        update_op_over(pubkey, policy, version, caller, unfreeze, "0")
    }

    fn update_op_over(pubkey: &str, policy: &serde_json::Value, version: u64, caller: &str, unfreeze: bool, replaces_updated_at: &str) -> Op {
        Op::PolicyUpdate {
            wallet_pubkey: pubkey.to_string(),
            policy_hash: policy_canonical_hash_hex(policy),
            version,
            locked: policy["approval"]["locked"].as_bool().unwrap_or(false),
            unfreeze,
            replaces_updated_at: replaces_updated_at.to_string(),
            caller: caller.to_string(),
        }
    }

    /// One NEP-413 YES vote over `hash` for this wallet, by `approver` with `key`.
    fn vote(pubkey: &str, hash: &str, approver: &str, key: [u8; 32]) -> serde_json::Value {
        let message = approval_vote_message(VoteVerb::Approve, APPROVAL_ID, pubkey, hash, open_until());
        let sk = ed25519_dalek::SigningKey::from_bytes(&key);
        let nonce = [9u8; 32];
        let payload = Nep413Payload { message, nonce, recipient: "outlayer.test".to_string(), callback_url: None };
        let mut to_hash = NEP413_TAG.to_le_bytes().to_vec();
        to_hash.extend_from_slice(&borsh::to_vec(&payload).unwrap());
        let sig = sk.sign(&Sha256::digest(&to_hash));
        json!({
            "approval_id": APPROVAL_ID, "recipient": "outlayer.test", "valid_until": open_until(),
            "approvals": [{
                "approver_id": approver,
                "public_key": format!("ed25519:{}", bs58::encode(sk.verifying_key().to_bytes()).into_string()),
                "signature": base64::encode(sig.to_bytes()),
                "nonce": base64::encode(nonce),
            }],
            "rejections": [],
        })
    }

    async fn sign(state: &AppState, req: WalletSignPolicyRequest) -> Result<WalletSignPolicyResponse, ApiError> {
        wallet_sign_policy_handler(State(state.clone()), axum::http::HeaderMap::new(), Json(req))
            .await
            .map(|Json(r)| r)
    }

    /// The signature verifies over exactly the contract's `v3` message, with
    /// the deadline the answer carries — a week out, give or take the test.
    fn assert_signed_over(resp: &WalletSignPolicyResponse, blob: &str, version: u64, locked: bool) {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(
            &hex::decode(&resp.public_key_hex).unwrap().try_into().unwrap(),
        )
        .unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&hex::decode(&resp.signature_hex).unwrap().try_into().unwrap());
        let message = policy_store_message(
            &format!("ed25519:{}", resp.public_key_hex), version, locked, resp.unfreeze, resp.valid_until, blob, CALLER,
        );
        vk.verify(&Sha256::digest(message.as_bytes()), &sig).expect("the v3 message is what was signed");
        assert_eq!((resp.version, resp.locked), (version, locked));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        // A week out; a write released by votes, a day past the end of their approval.
        if resp.request_hash.is_some() {
            assert_eq!(resp.valid_until, open_until() + POLICY_FILING_AFTER_VOTES_SECS);
        } else {
            let expected = now + POLICY_SIGNATURE_TTL_SECS;
            assert!(
                resp.valid_until + 60 >= expected && resp.valid_until <= expected + 60,
                "valid_until {} is not a week out ({expected})",
                resp.valid_until
            );
        }
    }

    fn asked_for(chain: &Chain, method: &str) -> usize {
        chain.seen.lock().unwrap().iter().filter(|p| p["method_name"] == method).count()
    }

    #[tokio::test]
    async fn a_first_policy_is_signed_without_votes_as_version_one() {
        let (state, chain) = chain(None).await;
        let data = blob(&state, &new_open()).await;
        let resp = sign(&state, request(&data, None)).await.expect("nothing on chain: no lock");
        assert_signed_over(&resp, &data, 1, false);
        assert_eq!(resp.policy_hash, policy_canonical_hash_hex(&new_open()));
        assert!(resp.request_hash.is_none(), "no lock, no vote hash");
        assert_eq!(asked_for(&chain, "get_wallet_policy"), 1);
    }

    /// A policy stored again after a delete continues its versions. The
    /// version comes from one snapshot with the absence of the policy: read at
    /// the final block the policy was read at, and read again when a node does
    /// not know that block.
    #[tokio::test]
    async fn a_policy_stored_again_after_a_delete_continues_its_versions() {
        let (state, chain) = chain(None).await;
        *chain.deleted_version.lock().unwrap() = 4;
        *chain.version_read_failures.lock().unwrap() = 1;
        let data = blob(&state, &new_open()).await;
        let resp = sign(&state, request(&data, None)).await.expect("nothing on chain: no lock");
        assert_signed_over(&resp, &data, 5, false);
        let seen = chain.seen.lock().unwrap();
        let reads: Vec<(String, String)> = seen
            .iter()
            .filter(|p| p["request_type"] == "call_function")
            .map(|p| {
                let at = p["finality"].as_str().or(p["block_id"].as_str()).unwrap_or_default().to_string();
                (p["method_name"].as_str().unwrap_or_default().to_string(), at)
            })
            .collect();
        let block = "11111111111111111111111111111111";
        let expected: Vec<(String, String)> = [
            ("get_wallet_policy", "final"),
            ("get_wallet_policy_version", block),
            ("get_wallet_policy", "final"),
            ("get_wallet_policy_version", block),
        ]
        .iter()
        .map(|(m, at)| (m.to_string(), at.to_string()))
        .collect();
        assert_eq!(reads, expected, "the pair is read again after the failed pinned read");
    }

    /// The policy is the one a final block holds: a locked one there is judged
    /// as locked, whatever the newest block shows, and nothing is signed
    /// without its approvers' votes.
    #[tokio::test]
    async fn a_lock_the_newest_read_missed_is_not_signed_over() {
        let (state, chain) = chain(None).await;
        *chain.deleted_version.lock().unwrap() = 1;
        let keystore = state.keystore.read().await;
        let encrypted = keystore
            .encrypt(None, &format!("wallet-policy:{WALLET_ID}"), current_locked().to_string().as_bytes())
            .expect("encrypts");
        drop(keystore);
        *chain.final_view.lock().unwrap() = Some(
            json!({
                "owner": "owner.testnet", "frozen": false, "updated_at": 7,
                "encrypted_data": base64::encode(encrypted), "version": 1, "locked": true,
            })
            .to_string(),
        );
        let data = blob(&state, &new_open()).await;
        let err = sign(&state, request(&data, None)).await.expect_err("a locked policy at the final block");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked")), "{err:?}");
        assert_eq!(asked_for(&chain, "get_wallet_policy_version"), 0, "the version of an absent policy is not asked");
    }

    #[tokio::test]
    async fn an_unlocked_policy_is_replaced_without_votes_at_the_next_version() {
        let mut unlocked = current_locked();
        unlocked["approval"]["locked"] = json!(false);
        let (state, chain) = chain(Some((unlocked, 4, false, false))).await;
        let data = blob(&state, &new_open()).await;
        let resp = sign(&state, request(&data, None)).await.expect("unlocked: the owner alone");
        assert_signed_over(&resp, &data, 5, false);
        assert_eq!(asked_for(&chain, "w_resolve_auth"), 0);
    }

    #[tokio::test]
    async fn a_locked_policy_is_not_signed_without_the_votes() {
        let (state, _) = chain(Some((current_locked(), 1, true, false))).await;
        let data = blob(&state, &new_open()).await;
        let err = sign(&state, request(&data, None)).await.expect_err("locked: the approvers decide");
        assert!(
            matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked: 1 approval(s) of its approvers are required")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn a_vote_by_a_stranger_does_not_lift_the_lock() {
        let (state, _) = chain(Some((current_locked(), 1, true, false))).await;
        let data = blob(&state, &new_open()).await;
        let pk = pubkey(&state).await;
        let hash = request_hash(&update_op(&pk, &new_open(), 2, CALLER));
        let err = sign(&state, request(&data, Some(vote(&pk, &hash, "b.testnet", [6u8; 32]))))
            .await
            .expect_err("b.testnet is not an approver");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked")), "{err:?}");
    }

    #[tokio::test]
    async fn the_quorum_signs_the_next_version_with_the_new_lock() {
        let (state, chain) = chain(Some((current_locked(), 1, true, false))).await;
        let data = blob(&state, &new_open()).await;
        let pk = pubkey(&state).await;
        let hash = request_hash(&update_op(&pk, &new_open(), 2, CALLER));
        let resp = sign(&state, request(&data, Some(vote(&pk, &hash, "a.testnet", [5u8; 32]))))
            .await
            .expect("one vote meets the threshold of one");
        assert_signed_over(&resp, &data, 2, false);
        assert_eq!(resp.request_hash.as_deref(), Some(hash.as_str()));
        assert_eq!(resp.policy_hash, policy_canonical_hash_hex(&new_open()));
        assert_eq!(asked_for(&chain, "get_wallet_policy"), 1);
    }

    #[tokio::test]
    async fn a_vote_over_another_policy_does_not_count() {
        let (state, _) = chain(Some((current_locked(), 1, true, false))).await;
        let pk = pubkey(&state).await;
        // The approvers voted on `new_open`; the owner files a different blob.
        let mut other = new_open();
        other["rules"]["transaction_types"] = json!(["transfer", "withdraw"]);
        let data = blob(&state, &other).await;
        let voted = request_hash(&update_op(&pk, &new_open(), 2, CALLER));
        let err = sign(&state, request(&data, Some(vote(&pk, &voted, "a.testnet", [5u8; 32]))))
            .await
            .expect_err("the blob is not what was voted on");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked")), "{err:?}");
    }

    #[tokio::test]
    async fn a_vote_for_another_sender_or_version_does_not_count() {
        let (state, _) = chain(Some((current_locked(), 1, true, false))).await;
        let data = blob(&state, &new_open()).await;
        let pk = pubkey(&state).await;
        for (version, caller) in [(2, "thief.testnet"), (3, CALLER), (1, CALLER)] {
            let voted = request_hash(&update_op(&pk, &new_open(), version, caller));
            let err = sign(&state, request(&data, Some(vote(&pk, &voted, "a.testnet", [5u8; 32]))))
                .await
                .expect_err("a vote over version {version} for {caller} is not this write");
            assert!(matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked")), "{err:?}");
        }
    }

    /// The lock is refused on its own terms before the chain is read: a lock
    /// nobody could lift is never stored.
    #[tokio::test]
    async fn a_lock_nobody_could_lift_is_refused_before_the_chain_is_read() {
        let (state, chain) = chain(None).await;
        let mut bad = current_locked();
        bad["approval"]["threshold"] = json!(3);
        bad["approval"]["approvers"] = json!([{ "id": "a.testnet" }, { "id": "b.testnet" }]);
        let data = blob(&state, &bad).await;
        let err = sign(&state, request(&data, None)).await.expect_err("threshold 3 of 2");
        assert!(matches!(&err, ApiError::BadRequest(m) if m.contains("never be lifted")), "{err:?}");
        assert_eq!(asked_for(&chain, "get_wallet_policy"), 0, "refused before any read");

        let mut no_approvers = current_locked();
        no_approvers["approval"]["approvers"] = json!([]);
        let data2 = blob(&state, &no_approvers).await;
        let err = sign(&state, request(&data2, None)).await.expect_err("nobody to lift it");
        assert!(matches!(&err, ApiError::BadRequest(m) if m.contains("approvers")), "{err:?}");
    }

    /// An approval rule the engine could not read or meet is refused the same
    /// way, locked or not; the same rules written so they can be applied sign.
    #[tokio::test]
    async fn an_approval_rule_that_cannot_be_applied_is_refused_before_the_chain_is_read() {
        let (state, chain) = chain(None).await;
        let quorum = json!({ "threshold": { "required": 1 }, "approvers": [{ "id": "a.testnet" }] });
        let with = |rules: serde_json::Value, approval: serde_json::Value| {
            json!({ "version": 1, "frozen": false, "rules": rules, "approval": approval })
        };
        let asking = json!({ "addresses": { "mode": "whitelist", "list": ["a.testnet"], "unlisted": "ask" } });
        let up_to = |entry: serde_json::Value| {
            let mut approval = quorum.clone();
            approval["auto_up_to"] = entry;
            approval
        };
        for (policy, names) in [
            (with(json!({}), up_to(json!({ "daily": { "native": "0.5" } }))), "auto_up_to"),
            (with(json!({}), up_to(json!({ "monthly": { "*": "5" } }))), "auto_up_to"),
            (with(asking.clone(), json!({ "approvers": [{ "id": "a.testnet" }] })), "unlisted"),
            (with(asking.clone(), json!({ "threshold": 2, "approvers": [{ "id": "a.testnet" }] })), "unlisted"),
            (with(json!({ "addresses": { "mode": "blacklist", "list": [], "unlisted": "ask" } }), quorum.clone()), "unlisted"),
            (with(json!({ "addresses": { "list": [], "unlisted": "prompt" } }), quorum.clone()), "unlisted"),
        ] {
            let data = blob(&state, &policy).await;
            let err = sign(&state, request(&data, None)).await.expect_err("a rule that cannot be applied");
            assert!(matches!(&err, ApiError::BadRequest(m) if m.contains(names)), "{policy}: {err:?}");
        }
        assert_eq!(asked_for(&chain, "get_wallet_policy"), 0, "refused before any read");

        let good = with(asking, up_to(json!({ "daily": { "native": "5" } })));
        let data = blob(&state, &good).await;
        sign(&state, request(&data, None)).await.expect("both rules, written so they can be applied");
    }

    /// Locking is a tightening the owner does alone — and the signed lock is
    /// the new policy's, read from the plaintext, not anything in the request.
    #[tokio::test]
    async fn the_owner_alone_locks_an_unlocked_policy() {
        let (state, _) = chain(Some((new_open(), 1, false, false))).await;
        let data = blob(&state, &current_locked()).await;
        let resp = sign(&state, request(&data, None)).await.expect("tightening needs no quorum");
        assert_signed_over(&resp, &data, 2, true);
    }

    /// A contract-wallet approver (no keys; its own contract resolves the vote)
    /// counts toward the lock's quorum like a key-holding one.
    #[tokio::test]
    async fn a_contract_wallet_approver_lifts_the_lock() {
        let mut current = current_locked();
        current["approval"]["approvers"] = json!([{ "id": "wallet.testnet" }]);
        let (state, chain) = chain(Some((current, 1, true, false))).await;
        let data = blob(&state, &new_open()).await;
        let pk = pubkey(&state).await;
        let hash = request_hash(&update_op(&pk, &new_open(), 2, CALLER));
        *chain.resolve_to.lock().unwrap() = approval_vote_message(VoteVerb::Approve, APPROVAL_ID, &pk, &hash, open_until());
        let ballot = json!({
            "approval_id": APPROVAL_ID, "recipient": "outlayer.test", "valid_until": open_until(), "approvals": [],
            "contract_approvals": [{ "approver_id": "wallet.testnet", "shape": "nep641", "authorization": "good-approve" }],
        });
        let resp = sign(&state, request(&data, Some(ballot))).await.expect("the wallet's resolution counts");
        assert_signed_over(&resp, &data, 2, false);
        assert_eq!(asked_for(&chain, "w_resolve_auth"), 1);
    }

    /// A freeze does not block the policy edit that follows it: the frozen,
    /// locked policy is still read with its approvers, and their quorum signs.
    #[tokio::test]
    async fn a_frozen_locked_policy_is_still_changed_by_its_quorum() {
        let (state, _) = chain(Some((current_locked(), 1, true, true))).await;
        let data = blob(&state, &new_open()).await;
        let pk = pubkey(&state).await;
        let hash = request_hash(&update_op(&pk, &new_open(), 2, CALLER));
        let resp = sign(&state, request(&data, Some(vote(&pk, &hash, "a.testnet", [5u8; 32]))))
            .await
            .expect("frozen is not a reason to refuse the quorum");
        assert_signed_over(&resp, &data, 2, false);

        // And without the votes a frozen locked policy is as locked as any.
        let err = sign(&state, request(&data, None)).await.expect_err("still locked");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked")), "{err:?}");
    }

    /// A vote counts only inside its approval's time: a ballot whose end has
    /// passed, or stands further ahead than an approval lives, is refused before
    /// any signature; a vote signed for one end does not count for another.
    #[tokio::test]
    async fn votes_count_only_until_the_end_their_approval_names() {
        use shared_tee_helpers::contract_vote::{APPROVAL_WINDOW_SECS, VOTE_CLOCK_MARGIN_SECS};
        let (state, _) = chain(Some((current_locked(), 1, true, false))).await;
        let data = blob(&state, &new_open()).await;
        let pk = pubkey(&state).await;
        let hash = request_hash(&update_op(&pk, &new_open(), 2, CALLER));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let refused = |err: ApiError, needle: &str| {
            assert!(matches!(&err, ApiError::Forbidden(m) if m.contains(needle)), "{err:?}");
        };

        // A ballot whose end has passed: its votes, valid when cast, count for nothing.
        let mut spent = vote(&pk, &hash, "a.testnet", [5u8; 32]);
        spent["valid_until"] = json!(now - 1);
        refused(sign(&state, request(&data, Some(spent))).await.expect_err("spent"), "expired");

        // An end further ahead than an approval lives was not set by an approval.
        let mut far = vote(&pk, &hash, "a.testnet", [5u8; 32]);
        far["valid_until"] = json!(now + APPROVAL_WINDOW_SECS + VOTE_CLOCK_MARGIN_SECS + 60);
        refused(sign(&state, request(&data, Some(far))).await.expect_err("too far"), "further ahead");

        // The votes were signed for one end; a ballot naming another does not carry them.
        let mut moved = vote(&pk, &hash, "a.testnet", [5u8; 32]);
        moved["valid_until"] = json!(open_until() + 60);
        refused(sign(&state, request(&data, Some(moved))).await.expect_err("another end"), "Insufficient valid approvals");

        // The same votes, under the end they were signed for, count.
        let resp = sign(&state, request(&data, Some(vote(&pk, &hash, "a.testnet", [5u8; 32]))))
            .await
            .expect("the votes count inside their time");
        assert_signed_over(&resp, &data, 2, false);
    }

    /// The policy's own freeze under a lock: with the contract's flag clear,
    /// the wallet's policy is read as frozen and every operation is refused as
    /// such; setting the freeze and lifting it are both writes the quorum
    /// decides, so the owner's key alone does neither.
    #[tokio::test]
    async fn a_freeze_in_a_locked_policy_is_set_and_lifted_only_by_its_quorum() {
        use shared_tee_helpers::wallet_policy::{evaluate, Decision};
        let mut frozen = current_locked();
        frozen["frozen"] = json!(true);

        // Frozen by its policy alone: every operation is refused as frozen.
        let (state, _) = chain(Some((frozen.clone(), 1, true, false))).await;
        let (policy, _) = load_wallet_policy_with_owner(&state, PolicyOf::Agent, WALLET_ID, None)
            .await
            .expect("the chain is read")
            .expect("a policy is on chain");
        assert!(policy.frozen, "the policy's own freeze is read");
        let transfer = Op::Transfer { to: "bob.testnet".into(), amount: "1".into() };
        assert!(matches!(evaluate(&policy, &transfer, None, 1_800_000_000), Decision::Frozen));

        // Lifting it: refused without the votes, signed with them, still locked.
        let pk = pubkey(&state).await;
        let lift = blob(&state, &current_locked()).await;
        let err = sign(&state, request(&lift, None)).await.expect_err("the owner alone lifts nothing");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked")), "{err:?}");
        let hash = request_hash(&update_op(&pk, &current_locked(), 2, CALLER));
        let resp = sign(&state, request(&lift, Some(vote(&pk, &hash, "a.testnet", [5u8; 32]))))
            .await
            .expect("the quorum lifts the freeze");
        assert_signed_over(&resp, &lift, 2, true);

        // Setting it on a locked policy: the same.
        let (state, _) = chain(Some((current_locked(), 1, true, false))).await;
        let pk = pubkey(&state).await;
        let set = blob(&state, &frozen).await;
        let err = sign(&state, request(&set, None)).await.expect_err("the owner alone sets nothing under the lock");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked")), "{err:?}");
        let hash = request_hash(&update_op(&pk, &frozen, 2, CALLER));
        let resp = sign(&state, request(&set, Some(vote(&pk, &hash, "a.testnet", [5u8; 32]))))
            .await
            .expect("the quorum sets the freeze");
        assert_signed_over(&resp, &set, 2, true);
    }

    /// Under a lock the contract's freeze is lifted by a write signed with
    /// `unfreeze`, and only when the quorum voted for exactly that: votes over
    /// the same write without it do not count for it. The lock stays.
    #[tokio::test]
    async fn under_a_lock_an_unfreeze_is_signed_only_over_votes_for_it() {
        let (state, _) = chain(Some((current_locked(), 1, true, true))).await;
        let pk = pubkey(&state).await;
        let data = blob(&state, &current_locked()).await;
        let asking = |info: Option<serde_json::Value>| {
            let mut r = request(&data, info);
            r.unfreeze = true;
            r
        };

        let err = sign(&state, asking(None)).await.expect_err("the owner alone lifts no freeze under the lock");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.starts_with("policy is locked")), "{err:?}");

        let without = request_hash(&update_op(&pk, &current_locked(), 2, CALLER));
        let err = sign(&state, asking(Some(vote(&pk, &without, "a.testnet", [5u8; 32])))).await.expect_err("votes for a write that keeps the freeze");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("Insufficient valid approvals")), "{err:?}");

        let with = request_hash(&update_op_unfreezing(&pk, &current_locked(), 2, CALLER, true));
        let resp = sign(&state, asking(Some(vote(&pk, &with, "a.testnet", [5u8; 32])))).await.expect("the quorum lifts the freeze");
        assert!(resp.unfreeze, "the answer says the write unfreezes");
        assert_signed_over(&resp, &data, 2, true);
    }

    /// Votes are on one state of the wallet: the entry's `updated_at` is in the
    /// op. Votes cast over another state — before a freeze or a write moved it,
    /// for whatever version — do not count; the same change voted over the state
    /// on chain does.
    #[tokio::test]
    async fn votes_count_only_over_the_state_on_chain() {
        const AT: u64 = 1_800_000_000_123_456_789;
        let (state, _) = chain_changed_at(Some((current_locked(), 1, true, true)), AT).await;
        let pk = pubkey(&state).await;
        let data = blob(&state, &current_locked()).await;
        let asking = |info: serde_json::Value| {
            let mut r = request(&data, Some(info));
            r.unfreeze = true;
            r
        };
        let earlier = request_hash(&update_op_over(&pk, &current_locked(), 2, CALLER, true, "1800000000000000000"));
        let err = sign(&state, asking(vote(&pk, &earlier, "a.testnet", [5u8; 32]))).await.expect_err("votes over another state");
        assert!(matches!(&err, ApiError::Forbidden(m) if m.contains("Insufficient valid approvals")), "{err:?}");

        let now = request_hash(&update_op_over(&pk, &current_locked(), 2, CALLER, true, &AT.to_string()));
        let resp = sign(&state, asking(vote(&pk, &now, "a.testnet", [5u8; 32]))).await.expect("votes over the state on chain");
        assert_signed_over(&resp, &data, 2, true);
    }

    /// A lock that names the account storing it among its approvers is refused,
    /// whatever the chain holds: that account's key is what the lock guards
    /// against. The same approvers without it are signed.
    #[tokio::test]
    async fn a_lock_naming_its_controller_among_its_approvers_is_refused() {
        let (state, _) = chain(None).await;
        let mut with_owner = current_locked();
        with_owner["approval"]["approvers"] = json!([{ "id": CALLER }, { "id": "a.testnet" }]);
        let data = blob(&state, &with_owner).await;
        let err = sign(&state, request(&data, None)).await.expect_err("the controller votes in no lock of its own");
        assert!(matches!(&err, ApiError::BadRequest(m) if m.contains("approvers other than owner.testnet")), "{err:?}");

        let data = blob(&state, &current_locked()).await;
        let resp = sign(&state, request(&data, None)).await.expect("a lock with other approvers");
        assert_signed_over(&resp, &data, 1, true);
    }

    /// `wallet/sign` refuses a policy update before touching the chain: the RPC
    /// here is dead, and a read would answer InternalError, not BadRequest.
    #[tokio::test]
    async fn wallet_sign_refuses_a_policy_update_before_any_read() {
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: "http://127.0.0.1:1".into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        let near_client = crate::near::NearClient::new("http://127.0.0.1:1", "outlayer.test").unwrap();
        let state = AppState::new(crate::crypto::Keystore::generate(), config, Some(near_client));
        let req: WalletSignRequest = serde_json::from_value(json!({
            "wallet_id": WALLET_ID,
            "op": { "kind": "policy_update", "wallet_pubkey": "ed25519:ab", "policy_hash": "cd",
                    "version": 2, "locked": false, "unfreeze": false, "replaces_updated_at": "0", "caller": CALLER },
        }))
        .expect("a sign request");
        let err = wallet_sign_handler(State(state), axum::http::HeaderMap::new(), Json(req))
            .await
            .expect_err("not an operation the wallet signs");
        assert!(matches!(&err, ApiError::BadRequest(m) if m.contains("sign-policy")), "{err:?}");
    }
}

/// An updated row is sealed under the vault the request names, else the one
/// it is stored with — never the default master for a vault's row.
#[cfg(test)]
mod update_write_scope {
    use super::*;
    use crate::crypto::Customer;

    fn vault(name: &str) -> Customer {
        Customer::Vault(name.parse().unwrap())
    }

    #[test]
    fn a_request_naming_no_vault_keeps_the_rows_own() {
        let (a, b) = (vault("a.vault.near"), vault("b.vault.near"));
        assert_eq!(write_scope(None, Some(&a)).map(ToString::to_string), Some("a.vault.near".into()));
        assert_eq!(write_scope(Some(&b), Some(&a)).map(ToString::to_string), Some("b.vault.near".into()));
        assert_eq!(write_scope(Some(&b), None).map(ToString::to_string), Some("b.vault.near".into()));
        assert!(write_scope(None, None).is_none());
    }
}

/// The keystore's listener is on the internet with no rate limit of its own.
/// A route with no token must cost nothing to answer; anything that reads the
/// chain, loads a vault, signs or touches a secret goes behind a token and
/// the coordinator's limiter. A new public route is a decision, made here.
#[cfg(test)]
mod public_routes {
    #[test]
    fn the_public_routes_are_these_three() {
        let src = include_str!("api.rs");
        let start = src.find("    // Public routes (no auth required)").expect("the public block");
        let block = &src[start..];
        let block = &block[..block.find(".merge(worker_routes)").expect("the first merge")];
        let routes: Vec<&str> = block
            .lines()
            .filter_map(|line| line.trim().strip_prefix(".route(\""))
            .map(|rest| &rest[..rest.find('"').expect("a closing quote")])
            .collect();
        assert_eq!(routes, ["/health", "/pubkey", "/vrf/pubkey"], "a public keystore route was added or removed");
    }

    /// `/pubkey` names a vault only with a token: a vault's first load is
    /// paid by the vault, and the public half of the route never causes one.
    #[test]
    fn the_public_pubkey_route_does_not_load_a_vault_without_a_token() {
        let src = include_str!("api.rs");
        let handler = &src[src.find("async fn pubkey_handler(").expect("the handler")..];
        let gate = handler.find("customer.is_some() && !has_authenticated_caller").expect("the token gate");
        let load = handler.find(".ensure_customer_loaded(").expect("the load");
        assert!(gate < load, "the vault is loaded before the token is checked");
    }
}

/// `update_user_secrets`, end to end against a chain, for a row a vault holds.
#[cfg(test)]
mod update_of_a_vault_row {
    use super::*;
    use crate::crypto::Customer;
    use serde_json::json;

    const VAULT: &str = "vault.alice.near";
    const OWNER: &str = "bob.near";
    const SEED: &str = "project:alice.near/app:bob.near";

    /// A chain where `bob.near` holds a row bound to [`VAULT`], any key is a
    /// full-access key of its account, and the DAO verifies the vault.
    async fn chain(row_b64: String) -> String {
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let row_b64 = row_b64.clone();
                async move {
                    let (params, id) = (body["params"].clone(), body["id"].clone());
                    if params["request_type"] == "view_access_key" {
                        return Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                            "nonce": 1, "permission": "FullAccess", "block_height": 9,
                            "block_hash": "11111111111111111111111111111111"}}));
                    }
                    let view = match params["method_name"].as_str().unwrap_or_default() {
                        "get_secret_with_vault" => {
                            json!({ "profile": { "encrypted_secrets": row_b64, "access": "AllowAll" }, "vault_id": VAULT })
                        }
                        "is_vault_verified" => json!(true),
                        "get_state" => json!({ "parent": "alice.near", "unlocked": false }),
                        other => panic!("the chain is not asked for {other}: {params}"),
                    };
                    Json(json!({"jsonrpc": "2.0", "id": id, "result": {
                        "block_hash": "11111111111111111111111111111111", "block_height": 9, "logs": [],
                        "result": view.to_string().into_bytes()}}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    async fn state_holding_the_vault() -> (AppState, Customer) {
        let vault = Customer::Vault(VAULT.parse().unwrap());
        let keystore = crate::crypto::Keystore::generate();
        keystore.add_customer(VAULT.parse().unwrap(), [9u8; 32]);
        let row = keystore.encrypt(Some(&vault), SEED, br#"{"OLD":"kept"}"#).unwrap();
        let url = chain(base64::encode(row)).await;
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: url.clone().into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        let near_client = crate::near::NearClient::new(&url, "outlayer.test").unwrap();
        let state = AppState::new(keystore, config, Some(near_client));
        let secret_key = near_crypto::SecretKey::from_random(near_crypto::KeyType::ED25519);
        state.set_mpc_context(
            crate::mpc_ckd::MpcCkdConfig {
                mpc_contract_id: "v1.signer.test".parse().unwrap(),
                mpc_public_key: "unused".into(),
                near_rpc_url: url,
                keystore_dao_id: "dao.test".parse().unwrap(),
            },
            near_crypto::InMemorySigner { account_id: "dao.test".parse().unwrap(), public_key: secret_key.public_key(), secret_key },
        );
        (state, vault)
    }

    /// The owner's signed request to add `NEW`, naming `vault_id` or not, and
    /// moving the row to `new_accessor` or not.
    fn request(vault_id: Option<&str>, new_accessor: Option<serde_json::Value>) -> UpdateUserSecretsRequest {
        let key = near_crypto::SecretKey::from_random(near_crypto::KeyType::ED25519);
        let message = format!("Update Outlayer secrets for {OWNER}:default\nkeys:NEW");
        let (nonce, recipient) = (base64::encode([7u8; 32]), "keystore.outlayer.near");
        let (digest, _) = nep413_digest(&message, &nonce, recipient).unwrap();
        serde_json::from_value(json!({
            "accessor": { "type": "Project", "project_id": "alice.near/app" },
            "new_accessor": new_accessor,
            "profile": "default",
            "owner": OWNER,
            "mode": "append",
            "secrets": { "NEW": "added" },
            "signed_message": message,
            "signature": key.sign(&digest).to_string(),
            "public_key": key.public_key().to_string(),
            "nonce": nonce,
            "recipient": recipient,
            "vault_id": vault_id,
        }))
        .expect("a request")
    }

    /// A request that names no vault re-seals the row under the vault it is
    /// stored with — the contract keeps that binding when the store names
    /// none — and says so, so the store can name it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_naming_no_vault_reseals_under_the_rows_vault() {
        for named in [None, Some(VAULT)] {
            let (state, vault) = state_holding_the_vault().await;
            let Json(answer) = update_user_secrets_handler(State(state.clone()), Json(request(named, None)))
                .await
                .unwrap_or_else(|e| panic!("vault_id {named:?}: {e:?}"));
            assert_eq!(answer.vault_id.as_deref(), Some(VAULT), "vault_id {named:?}");

            let blob = base64::decode(&answer.encrypted_secrets_base64).unwrap();
            let keystore = state.keystore.read().await;
            let opened = keystore.decrypt(Some(&vault), SEED, &blob).expect("the vault's master opens the row");
            let secrets: serde_json::Value = serde_json::from_slice(&opened).unwrap();
            assert_eq!(secrets, json!({ "OLD": "kept", "NEW": "added" }));
            assert!(keystore.decrypt(None, SEED, &blob).is_err(), "the default master opens a vault's row");
        }
    }

    /// A row moved to a new accessor is sealed under the old row's vault and
    /// the answer names it: the contract binds a vault per accessor, so the
    /// store of the new row is what binds it, and it must name this vault.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_row_moved_to_a_new_accessor_keeps_its_vault_and_the_answer_names_it() {
        let hash = "ab".repeat(32);
        let (state, vault) = state_holding_the_vault().await;
        let moved = request(None, Some(json!({ "type": "WasmHash", "hash": hash })));
        let Json(answer) = update_user_secrets_handler(State(state.clone()), Json(moved)).await.expect("the move");
        assert_eq!(answer.vault_id.as_deref(), Some(VAULT));

        let blob = base64::decode(&answer.encrypted_secrets_base64).unwrap();
        let new_seed = format!("wasm_hash:{hash}:{OWNER}");
        let keystore = state.keystore.read().await;
        let opened = keystore.decrypt(Some(&vault), &new_seed, &blob).expect("the vault's master opens the moved row");
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&opened).unwrap(), json!({ "OLD": "kept", "NEW": "added" }));
        assert!(keystore.decrypt(Some(&vault), SEED, &blob).is_err(), "the moved row still opens under the old accessor");
        assert!(keystore.decrypt(None, &new_seed, &blob).is_err(), "the default master opens the moved row");
    }
}

/// The vector `scripts/customer-recovery` (`wallet_keys::tests`) is held to.
///
/// An owner who leaves with a master derives every key of a wallet with the recovery tool,
/// with no keystore to ask. These are the keystore's own answers for master `11…11` and one
/// wallet id, through the handlers that serve them: `derive-address` for the wallet's NEAR,
/// EVM (any EVM name) and Solana (`sol` too) keys and an EVM sub-key, and
/// `derive-ephemeral-key` for payment checks 0 and 7. The tool's test asserts the same
/// literals: a change to a seed or a curve on either side fails both.
#[cfg(test)]
mod recovery_tool_vector {
    use super::*;

    const WALLET: &str = "9c3c9e10-1c1f-4f5e-9c4a-1d7b9a8f3c20";
    const SUB_PATH: &str = "connector.hyperliquid.trading";
    const NEAR_ADDRESS: &str = "11d8a01bd1ec8da7e9657fc667def1b119c9134d9f0bd598d0e892acbb509dfb";
    const EVM_ADDRESS: &str = "0x67f9b3a0e9b86bbe94467bb1de36c260e278c00d";
    const EVM_PUBLIC_KEY: &str = "secp256k1:03e643b847b56471ee68bafba8c9339ae5e8a8a5851baa64638afc136799305873";
    const SOLANA_ADDRESS: &str = "4DzrREz9YM3DZACSLDjkFiWziMsAkMUCr53wnerAm6PD";
    const SUB_ADDRESS: &str = "0x1b75687a0450a6629f889f18c8b597a48a63afa7";
    const SUB_PUBLIC_KEY: &str = "secp256k1:03a9da0d0b49df5a17141b677f19103367d078b54305f595cfc55813cdcf4ca525";
    const CHECK0_ADDRESS: &str = "bc5d6d6f64c649aa870de36fb2bb0b87fdd37558b0160361dc792e56b7e6991e";
    const CHECK7_ADDRESS: &str = "88d52f62edc329eec3513eacfab405ad6d634140fad7d734daa7bf8507d82540";

    fn state() -> AppState {
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: "http://127.0.0.1:1".into(),
            allowed_worker_token_hashes: vec![],
            allowed_coordinator_token_hashes: vec![],
            job_ticket_public_keys: vec![],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        AppState::new(crate::crypto::Keystore::from_master_secret(&[0x11; 32]).unwrap(), config, None)
    }

    async fn address(chain: &str, sub_path: Option<&str>) -> (String, String) {
        let r = wallet_derive_address_handler(
            axum::extract::State(state()),
            axum::http::HeaderMap::new(),
            axum::Json(WalletDeriveAddressRequest {
                wallet_id: WALLET.to_string(),
                chain: chain.to_string(),
                sub_path: sub_path.map(str::to_string),
            }),
        )
        .await
        .unwrap_or_else(|_| panic!("derive-address {chain} {sub_path:?} refused"));
        (r.0.address, r.0.public_key)
    }

    async fn check(n: u64) -> String {
        let r = crate::ephemeral_keys::derive_ephemeral_key_handler(
            axum::extract::State(state()),
            axum::http::HeaderMap::new(),
            axum::Json(crate::ephemeral_keys::DeriveEphemeralKeyRequest {
                wallet_id: WALLET.to_string(),
                chain: "near".to_string(),
                sub_path: format!("check:{n}"),
            }),
        )
        .await
        .unwrap_or_else(|_| panic!("derive-ephemeral-key check:{n} refused"));
        r.0.implicit_account_id
    }

    #[tokio::test]
    async fn the_recovery_tool_derives_these_keys() {
        let near = address("near", None).await;
        assert_eq!(near, (NEAR_ADDRESS.to_string(), format!("ed25519:{NEAR_ADDRESS}")), "near");
        for c in ["ethereum", "base", "hyperevm"] {
            assert_eq!(address(c, None).await, (EVM_ADDRESS.to_string(), EVM_PUBLIC_KEY.to_string()), "{c}");
        }
        for c in ["solana", "sol"] {
            assert_eq!(address(c, None).await, (SOLANA_ADDRESS.to_string(), SOLANA_ADDRESS.to_string()), "{c}");
        }
        assert_eq!(
            address("base", Some(SUB_PATH)).await,
            (SUB_ADDRESS.to_string(), SUB_PUBLIC_KEY.to_string()),
            "sub-key"
        );
        assert_eq!(check(0).await, CHECK0_ADDRESS, "check 0");
        assert_eq!(check(7).await, CHECK7_ADDRESS, "check 7");
    }
}

/// A wallet whose master leaves with an exit acts through Agent Connect only on the account
/// that master leaves to.
#[cfg(test)]
mod extension_principal {
    use super::*;
    use crate::crypto::Customer;
    use near_primitives::types::AccountId;
    use shared_tee_helpers::wallet_policy::Op;

    fn account(s: &str) -> AccountId {
        s.parse().unwrap()
    }

    fn call(to: &str, method: &str) -> Op {
        Op::Call {
            to: to.into(),
            method: method.into(),
            args_base64: "e30=".into(),
            gas: "30000000000000".into(),
            deposit: "1".into(),
        }
    }

    fn owner() -> Customer {
        Customer::Owner { account: account("alice.near"), generation: 2 }
    }

    #[test]
    fn an_owner_wallet_acts_only_on_its_owner() {
        let alice = account("alice.near");
        let ext = |to| extension_beyond_principal(Some(&owner()), Some(&alice), &call(to, "w_execute_extension"));
        assert_eq!(ext("alice.near"), None);
        assert_eq!(
            ext("bob.near").as_deref(),
            Some(
                "A wallet whose keys leave with an exit acts through w_execute_extension only on the \
                 account they leave to. This wallet's keys leave with its owner's exit, to \
                 'alice.near': 'bob.near' is not that account"
            )
        );
        assert!(ext("agent.tla").is_some(), "a leased account is never the owner's");
    }

    #[test]
    fn a_vault_wallet_acts_only_on_the_vault_parent() {
        let vault = Customer::Vault(account("vault.alice.near"));
        let alice = account("alice.near");
        let ext = |to, parent: Option<&AccountId>| {
            extension_beyond_principal(Some(&vault), parent, &call(to, "w_execute_extension"))
        };
        assert_eq!(ext("alice.near", Some(&alice)), None);
        let refused = ext("bob.near", Some(&alice)).expect("another account");
        assert!(
            refused.contains("the exit of vault 'vault.alice.near', to its parent 'alice.near'")
                && refused.contains("'bob.near' is not that account"),
            "{refused}"
        );
        // A vault whose state names no parent acts on no account, its own included.
        for to in ["alice.near", "vault.alice.near"] {
            let refused = ext(to, None).expect("no parent, no account");
            assert!(refused.contains("whose state names no parent"), "{refused}");
        }
    }

    /// A wallet that can leave signs no raw NEAR payload; other raw chains, and wallets that
    /// cannot leave, are not judged here (their policy decides).
    #[test]
    fn a_wallet_that_can_leave_signs_no_raw_near() {
        let raw = |chain: &str| Op::Raw { chain: chain.into(), payload_hash: "00".repeat(32), label: None };
        let vault = Customer::Vault(account("vault.alice.near"));
        for chain in ["near", "NEAR", "Near"] {
            let refused = raw_near_in_exit_scope(Some(&owner()), &raw(chain)).expect("refused for an owner wallet");
            assert!(refused.contains("signs no raw NEAR payload") && refused.contains("alice.near"), "{refused}");
            assert!(raw_near_in_exit_scope(Some(&vault), &raw(chain)).is_some(), "refused for a vault wallet");
        }
        assert_eq!(raw_near_in_exit_scope(None, &raw("near")), None);
        assert_eq!(raw_near_in_exit_scope(Some(&owner()), &raw("ethereum")), None);
        assert_eq!(raw_near_in_exit_scope(Some(&owner()), &call("bob.near", "ft_transfer")), None);
    }

    /// The default master never leaves; and only the extension door acts AS another
    /// account — a plain call or transfer to one acts as the wallet itself.
    #[test]
    fn only_the_extension_door_of_a_wallet_that_can_leave_is_judged() {
        let alice = account("alice.near");
        assert_eq!(extension_beyond_principal(None, None, &call("bob.near", "w_execute_extension")), None);
        assert_eq!(extension_beyond_principal(Some(&owner()), Some(&alice), &call("bob.near", "ft_transfer")), None);
        assert_eq!(
            extension_beyond_principal(
                Some(&owner()),
                Some(&alice),
                &Op::Transfer { to: "bob.near".into(), amount: "1".into() }
            ),
            None
        );
    }

    #[test]
    fn the_vault_parent_is_read_off_get_state() {
        let state = serde_json::json!({ "parent": "alice.near", "unlocked": false });
        assert_eq!(crate::mpc_ckd::vault_parent(&state), Some(account("alice.near")));
        assert_eq!(crate::mpc_ckd::vault_parent(&serde_json::json!({ "unlocked": false })), None);
        assert_eq!(crate::mpc_ckd::vault_parent(&serde_json::json!({ "parent": 7 })), None);
        assert_eq!(crate::mpc_ckd::vault_parent(&serde_json::json!({ "parent": "Not An Account" })), None);
    }

    /// Both the signature and its pre-flight refuse, before the policy is read: the rule is
    /// not the owner's to relax, and a pre-flight that allowed it would mint an approval
    /// that cannot be signed. The rule and the policy read are in the one judgement both
    /// doors call, in that order; neither door reads the policy on its own.
    #[test]
    fn sign_and_check_policy_refuse_before_the_policy_is_read() {
        let src = include_str!("api.rs");
        let body_of = |start: &str| {
            let body = &src[src.find(start).unwrap_or_else(|| panic!("{start} is not there"))..];
            &body[..body.find("\n}\n").expect("the function's end")]
        };
        let judgement = body_of("pub(crate) async fn policy_verdict(");
        let rule = judgement
            .find("extension_beyond_principal(customer, principal, op)")
            .expect("the judgement does not apply the rule");
        let policy = judgement.find("load_wallet_policy_with_owner(").expect("the policy read");
        assert!(rule < policy, "the rule runs after the policy is read");
        for handler in ["async fn wallet_sign_handler(", "async fn wallet_check_policy_handler("] {
            let body = body_of(handler);
            let load = body.find("let principal = state\n        .ensure_customer_loaded(").expect("the principal");
            let judged = body.find("policy_verdict(").unwrap_or_else(|| panic!("{handler} does not go through the judgement"));
            assert!(load < judged, "{handler}: judged before the principal is known");
            assert!(body.contains("principal.as_ref(),"), "{handler} does not hand the principal to the judgement");
            assert!(!body.contains("load_wallet_policy"), "{handler} reads the policy on its own");
        }
    }
}

/// The ticket door, through the router: what a caller holding a worker's token
/// gets with no ticket, with another's, and with its own job's.
#[cfg(test)]
mod the_ticket_door {
    use super::*;
    use crate::job_ticket::tests::{issue, key, ticket};
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;

    const WORKER: &str = "worker-token";
    const PROJECT: &str = "p0000000000000001";

    fn state(signer: &SigningKey) -> AppState {
        let hash = |token: &str| hex::encode(Sha256::digest(token.as_bytes()));
        let config = crate::config::Config {
            server_addr: "127.0.0.1:0".parse().unwrap(),
            near_network: "testnet".into(),
            near_rpc_url: "http://127.0.0.1:1".into(),
            allowed_worker_token_hashes: vec![hash(WORKER)],
            allowed_coordinator_token_hashes: vec![hash("coordinator-token")],
            job_ticket_public_keys: vec![signer.verifying_key().to_bytes()],
            tee_mode: crate::config::TeeMode::None,
            operator_account_id: None,
            near_contract_id: None,
            keystore_key_type: near_crypto::KeyType::ED25519,
            tee_allowed_key_types: shared_tee_helpers::AllowedKeyTypes { ed25519: true, ml_dsa_65: true },
        };
        let state = AppState::new(crate::crypto::Keystore::generate(), config, None);
        state.mark_ready();
        state
    }

    /// A ticket for (`dev.near/app`, `alice.near`) that is valid now.
    fn live() -> crate::job_ticket::Ticket {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        crate::job_ticket::Ticket { not_before: now - 60, expires_at: now + 600, ..ticket() }
    }

    async fn post(state: &AppState, token: &str, path: &str, wire: Option<&str>, body: serde_json::Value) -> (StatusCode, String) {
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json");
        if let Some(wire) = wire {
            request = request.header("X-Job-Ticket", wire);
        }
        let response = create_router(state.clone())
            .oneshot(request.body(axum::body::Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn cell(project: &str, account: &str) -> serde_json::Value {
        json!({ "project_uuid": project, "wasm_hash": "", "account_id": account, "key": "k", "value_base64": base64::encode(b"v") })
    }

    #[tokio::test]
    async fn a_request_with_no_ticket_or_anothers_is_refused_and_counted() {
        let signer = key();
        let state = state(&signer);

        let (status, body) = post(&state, WORKER, "/storage/encrypt", None, cell(PROJECT, "alice.near")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("job_ticket_missing"), "{body}");

        let forged = issue(&key(), &live());
        let (status, body) = post(&state, WORKER, "/storage/encrypt", Some(&forged), cell(PROJECT, "alice.near")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("job_ticket_signature"), "{body}");

        let (status, body) = post(&state, WORKER, "/vrf/generate", Some("not-a-ticket"), json!({ "alpha": "vrf:42:alice.near:s" })).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("job_ticket_malformed"), "{body}");

        let mut old = live();
        old.expires_at = old.not_before;
        let (status, body) = post(&state, WORKER, "/storage/encrypt", Some(&issue(&signer, &old)), cell(PROJECT, "alice.near")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("job_ticket_expired"), "{body}");

        let counts = state.ticket_counts.view();
        assert_eq!(
            (counts.refused_missing, counts.refused_signature, counts.refused_malformed, counts.expired, counts.served),
            (1, 1, 1, 1, 0)
        );
    }

    #[tokio::test]
    async fn storage_is_served_for_the_tickets_cells_and_no_other() {
        let signer = key();
        let state = state(&signer);
        let wire = issue(&signer, &live());

        for account in ["alice.near", "@worker"] {
            let (status, body) = post(&state, WORKER, "/storage/encrypt", Some(&wire), cell(PROJECT, account)).await;
            assert_eq!(status, StatusCode::OK, "{account}: {body}");
        }
        // The same ticket again: served again.
        let (status, sealed) = post(&state, WORKER, "/storage/encrypt", Some(&wire), cell(PROJECT, "alice.near")).await;
        assert_eq!(status, StatusCode::OK);
        let sealed: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        let opened = |project: &str, account: &str| {
            json!({
                "project_uuid": project, "wasm_hash": "", "account_id": account,
                "encrypted_key_base64": sealed["encrypted_key_base64"], "encrypted_value_base64": sealed["encrypted_value_base64"],
            })
        };
        let (status, body) = post(&state, WORKER, "/storage/decrypt", Some(&wire), opened(PROJECT, "alice.near")).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        for (project, account) in [(PROJECT, "victim.near"), ("p0000000000000002", "alice.near"), ("p0000000000000002", "@worker"), (PROJECT, "anonymous")] {
            let (status, body) = post(&state, WORKER, "/storage/encrypt", Some(&wire), cell(project, account)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{project} {account}");
            assert!(body.contains("job_ticket_scope"), "{body}");
            let (status, _) = post(&state, WORKER, "/storage/decrypt", Some(&wire), opened(project, account)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{project} {account}");
        }
        assert_eq!(state.ticket_counts.view().refused_scope, 8);
    }

    #[tokio::test]
    async fn a_vrf_alpha_is_signed_for_this_job_only() {
        let signer = key();
        let state = state(&signer);
        let wire = issue(&signer, &live());
        let (status, body) = post(&state, WORKER, "/vrf/generate", Some(&wire), json!({ "alpha": "vrf:42:alice.near:seed" })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        for alpha in ["vrf:43:alice.near:seed", "vrf:42:victim.near:seed", "anything"] {
            let (status, body) = post(&state, WORKER, "/vrf/generate", Some(&wire), json!({ "alpha": alpha })).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{alpha}");
            assert!(body.contains("job_ticket_scope"), "{body}");
        }
    }

    /// A row or a key asked for another user, predecessor or project than the
    /// ticket's is refused before the chain is read; the ticket's own goes on
    /// to the row (and stops here at a keystore with no chain to read).
    #[tokio::test]
    async fn a_decrypt_is_served_for_the_tickets_user_and_project_only() {
        let signer = key();
        let state = state(&signer);
        let wire = issue(&signer, &live());
        let row = |user: &str, project: &str| {
            json!({
                "accessor": { "type": "Project", "project_id": project },
                "profile": "default", "owner": "bob.near", "user_account_id": user,
            })
        };
        let keyed = |user: &str, project: &str| {
            json!({
                "user_account_id": user, "project_id": project, "executed_wasm_sha256": "11".repeat(32),
                "signing_keys": [{ "path": "k", "type": "ed25519" }],
            })
        };

        for body in [
            row("victim.near", "dev.near/app"),
            row("alice.near", "other.near/app"),
            keyed("victim.near", "dev.near/app"),
            keyed("alice.near", "other.near/app"),
            json!({ "accessor": { "type": "WasmHash", "hash": "ab".repeat(32) }, "profile": "default", "owner": "bob.near", "user_account_id": "alice.near" }),
            // Keys asked with the project left out: the keys of a bare wasm run.
            json!({ "user_account_id": "alice.near", "executed_wasm_sha256": "11".repeat(32), "signing_keys": [{ "path": "k", "type": "ed25519" }] }),
            json!({ "accessor": { "type": "Project", "project_id": "dev.near/app" }, "profile": "default", "owner": "bob.near", "user_account_id": "alice.near", "predecessor_id": "victim.near" }),
        ] {
            let (status, answer) = post(&state, WORKER, "/decrypt", Some(&wire), body.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(answer.contains("job_ticket_scope"), "{answer}");
        }
        assert_eq!(state.ticket_counts.view().refused_scope, 7);

        // Another owner's row for the ticket's user passes the ticket: whether it
        // opens is the row's condition's to say.
        for body in [row("alice.near", "dev.near/app"), keyed("alice.near", "dev.near/app")] {
            let (_, answer) = post(&state, WORKER, "/decrypt", Some(&wire), body).await;
            assert!(!answer.contains("job_ticket"), "{answer}");
        }
        assert_eq!(state.ticket_counts.view().refused_scope, 7);
    }

    /// A run with no project, through the router: its ticket's wasm is the
    /// only code a row or a key is served for.
    #[tokio::test]
    async fn a_bare_runs_ticket_serves_its_own_wasm_only() {
        let signer = key();
        let state = state(&signer);
        let (mine, other) = ("ab".repeat(32), "cd".repeat(32));
        let bare = crate::job_ticket::Ticket { project_id: None, project_uuid: None, code_wasm_hash: Some(mine.clone()), ..live() };
        let wire = issue(&signer, &bare);
        let row = |hash: &str, executed: &str| {
            json!({
                "accessor": { "type": "WasmHash", "hash": hash }, "profile": "default", "owner": "bob.near",
                "user_account_id": "alice.near", "executed_wasm_sha256": executed,
            })
        };
        let keys = |executed: &str| {
            json!({ "user_account_id": "alice.near", "executed_wasm_sha256": executed, "signing_keys": [{ "path": "k", "type": "ed25519" }] })
        };
        for body in [row(&other, &mine), row(&mine, &other), keys(&other)] {
            let (status, answer) = post(&state, WORKER, "/decrypt", Some(&wire), body.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(answer.contains("job_ticket_scope"), "{answer}");
        }
        for body in [row(&mine, &mine), keys(&mine)] {
            let (_, answer) = post(&state, WORKER, "/decrypt", Some(&wire), body).await;
            assert!(!answer.contains("job_ticket"), "{answer}");
        }

        // A repository's ticket names no wasm: no key is derived by it, for any hash.
        let of_repo = crate::job_ticket::Ticket { code_wasm_hash: None, code_repo: Some("github.com/a/b".to_string()), ..bare };
        let wire = issue(&signer, &of_repo);
        for hash in [&mine, &other] {
            let (status, answer) = post(&state, WORKER, "/decrypt", Some(&wire), keys(hash)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        }
    }

    #[tokio::test]
    async fn the_raw_routes_are_gone_and_a_top_up_needs_no_ticket() {
        let signer = key();
        let state = state(&signer);
        for path in ["/decrypt-raw", "/encrypt"] {
            let (status, _) = post(&state, WORKER, path, None, json!({ "seed": "system:payment_key:a.near:0" })).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
        // The top-up route is not behind the ticket door: with no ticket it is
        // not refused there (and stops at a keystore that reads no contract).
        let (status, body) = post(&state, WORKER, "/payment-key/top-up", None, json!({ "owner": "a.near", "nonce": 0, "amount": "2" })).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(!body.contains("job_ticket"), "{body}");
    }

    #[tokio::test]
    async fn the_counts_are_read_with_the_loaded_vaults() {
        let signer = key();
        let state = state(&signer);
        post(&state, WORKER, "/storage/encrypt", None, cell(PROJECT, "alice.near")).await;
        let response = create_router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .uri("/admin/loaded-vaults")
                    .header("Authorization", format!("Bearer {WORKER}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(answer["job_tickets"]["refused_missing"], 1);
        assert_eq!(answer["job_tickets"]["served"], 0);
    }

    /// The cells of a run that is called through a contract, and of a run
    /// with no user, through the router.
    #[tokio::test]
    async fn the_predecessors_cell_and_the_anonymous_cell_are_served_to_their_runs() {
        let signer = key();
        let state = state(&signer);
        let relayed = crate::job_ticket::Ticket { predecessor_id: Some("dao.near".to_string()), ..live() };
        let (status, body) = post(&state, WORKER, "/storage/encrypt", Some(&issue(&signer, &relayed)), cell(PROJECT, "dao.near")).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let nobody = crate::job_ticket::Ticket { user_account_id: None, predecessor_id: None, ..live() };
        let wire = issue(&signer, &nobody);
        let (status, body) = post(&state, WORKER, "/storage/encrypt", Some(&wire), cell(PROJECT, "anonymous")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _) = post(&state, WORKER, "/storage/encrypt", Some(&wire), cell(PROJECT, "alice.near")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// The top-up route opens to a worker's token only.
    #[tokio::test]
    async fn a_top_up_takes_a_workers_token() {
        let signer = key();
        let top_up = json!({ "owner": "a.near", "nonce": 0, "amount": "1" });
        // Each refusal is asked of a keystore of its own: a keystore answers a
        // run of refused tokens with a lockout (`auth_guard`), which is another rule.
        for token in ["coordinator-token", "not-a-token"] {
            let (status, _) = post(&state(&signer), token, "/payment-key/top-up", None, top_up.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "top-up with {token}");
        }
    }

    /// The counters' answer, field for field, is what the coordinator reads
    /// (`loaded_vaults_vector.json`, the same file in its fixtures).
    #[tokio::test]
    async fn the_counters_answer_is_the_shape_the_coordinator_reads() {
        let signer = key();
        let state = state(&signer);
        let response = create_router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .uri("/admin/loaded-vaults")
                    .header("Authorization", format!("Bearer {WORKER}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let vector: serde_json::Value = serde_json::from_str(include_str!("fixtures/loaded_vaults_vector.json")).unwrap();
        let fields = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(fields(&answer), fields(&vector["body"]));
        assert_eq!(fields(&answer["job_tickets"]), fields(&vector["body"]["job_tickets"]));
        assert!(answer["job_tickets"].as_object().unwrap().values().all(|count| count.is_u64()));
    }

    /// A ticket not yet valid is counted under its own name.
    #[tokio::test]
    async fn a_ticket_from_the_future_is_refused_and_counted() {
        let signer = key();
        let state = state(&signer);
        let mut early = live();
        early.not_before = early.expires_at;
        early.expires_at += 600;
        let (status, body) = post(&state, WORKER, "/storage/encrypt", Some(&issue(&signer, &early)), cell(PROJECT, "alice.near")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("job_ticket_not_yet_valid"), "{body}");
        let counts = state.ticket_counts.view();
        assert_eq!((counts.refused_not_yet_valid, counts.served), (1, 0));
        // And a served request is counted as one.
        post(&state, WORKER, "/storage/encrypt", Some(&issue(&signer, &live())), cell(PROJECT, "alice.near")).await;
        assert_eq!(state.ticket_counts.view().served, 1);
    }

    #[test]
    fn a_keystore_in_the_tee_does_not_start_without_ticket_keys() {
        let mut config = state(&key()).config.clone();
        config.tee_mode = crate::config::TeeMode::OutlayerTee;
        config.operator_account_id = Some("operator.near".parse().unwrap());
        assert!(config.validate().is_ok());
        config.job_ticket_public_keys.clear();
        let refused = config.validate().unwrap_err().to_string();
        assert!(refused.contains("JOB_TICKET_PUBLIC_KEYS"), "{refused}");
    }
}

mod a_generated_secret_refusal_names_nothing_the_blob_holds {
    use super::*;

    const SEED: &str = "project:victim.near/app:victim.near";

    async fn generate(state: &AppState, sealed: &[u8], names: &[&str]) -> Result<(), ApiError> {
        let req: AddGeneratedSecretRequest = serde_json::from_value(serde_json::json!({
            "seed": SEED,
            "encrypted_secrets_base64": base64::encode(sealed),
            "new_secrets": names.iter().map(|n| serde_json::json!({ "name": n, "generation_type": "hex32" })).collect::<Vec<_>>(),
        }))
        .unwrap();
        add_generated_secret_handler(State(state.clone()), Json(req)).await.map(|_| ())
    }

    /// The route takes no signature and is handed any row's blob from the
    /// chain. A row that already holds generated secrets is refused without
    /// a word of which; a row of manual secrets alone goes through.
    #[tokio::test]
    async fn a_refusal_quotes_no_name_the_row_holds() {
        let state = super::tests::test_state();
        let seal = |plain: &str| state.keystore.try_read().unwrap().encrypt(None, SEED, plain.as_bytes()).unwrap();

        let stored_row = seal(r#"{"OPENAI_API_KEY":"x","PROTECTED_SIGNER":"y"}"#);
        let refused = generate(&state, &stored_row, &["PROTECTED_NEW"]).await.err().expect("a row with generated secrets is refused");
        let said = refused.message();
        assert!(!said.contains("PROTECTED_SIGNER") && !said.contains("OPENAI_API_KEY"), "{said}");

        let manual_only = seal(r#"{"OPENAI_API_KEY":"x"}"#);
        generate(&state, &manual_only, &["PROTECTED_NEW"]).await.expect("manual secrets and a new generated one");
    }
}

#[cfg(test)]
mod execution_deposits {
    use super::*;
    use shared_tee_helpers::wallet_policy::{bind_mode, evaluate, BindMode, Decision, Op};

    fn args(call: &DepositCall) -> serde_json::Value {
        serde_json::from_slice(&call.args).expect("JSON args")
    }

    /// The payment token's `ft_transfer_call` to the contract, with a msg that names no
    /// owner: the key credited is the signer's.
    #[test]
    fn a_stablecoin_deposit_is_the_tokens_transfer_to_the_signers_key() {
        let call = execution_deposit_call("outlayer.near", "outlayer.near", Some("usdc.near"), "nep141:usdc.near", "2500000", 7).unwrap();
        assert_eq!(call.receiver, "usdc.near");
        assert_eq!(call.method, "ft_transfer_call");
        assert_eq!(call.deposit, 1);
        let a = args(&call);
        assert_eq!(a["receiver_id"], "outlayer.near");
        assert_eq!(a["amount"], "2500000");
        let msg: serde_json::Value = serde_json::from_str(a["msg"].as_str().unwrap()).unwrap();
        assert_eq!(msg, serde_json::json!({ "action": "top_up_payment_key", "nonce": 7 }));
    }

    /// NEAR goes to the contract's own top-up with the swap account fixed here, and only
    /// where one is fixed.
    #[test]
    fn a_near_deposit_swaps_through_the_fixed_account_on_mainnet_only() {
        let call = execution_deposit_call("outlayer.near", "outlayer.near", None, "native", "500000000000000000000000", 3).unwrap();
        assert_eq!(call.receiver, "outlayer.near");
        assert_eq!(call.method, "top_up_payment_key_with_near");
        assert_eq!(call.deposit, 500_000_000_000_000_000_000_000);
        assert_eq!(args(&call), serde_json::json!({ "nonce": 3, "swap_contract_id": "v1.publishintent.near" }));
        assert!(matches!(
            execution_deposit_call("outlayer.testnet", "outlayer.testnet", None, "native", "1", 3),
            Err(ApiError::BadRequest(m)) if m.contains("mainnet only")
        ));
    }

    /// A token the contract does not take, a contract that names none, and nothing at all
    /// are refused before anything is signed.
    #[test]
    fn a_deposit_the_contract_does_not_take_is_refused() {
        for (payment_token, token, amount) in [
            (Some("usdc.near"), "nep141:usdt.tether-token.near", "1"),
            (Some("usdc.near"), "usdc.near", "1"),
            (None, "nep141:usdc.near", "1"),
            (Some("usdc.near"), "nep141:usdc.near", "0"),
            (Some("usdc.near"), "nep141:usdc.near", "x"),
        ] {
            assert!(
                matches!(execution_deposit_call("outlayer.near", "outlayer.near", payment_token, token, amount, 1), Err(ApiError::BadRequest(_))),
                "{payment_token:?} {token} {amount}"
            );
        }
    }

    /// The op names the contract the policy judged; the keystore signs only a deposit to
    /// the contract it is configured with.
    #[test]
    fn a_deposit_naming_another_contract_is_refused() {
        for named in ["outlayer.testnet", "bob.near", ""] {
            assert!(
                matches!(
                    execution_deposit_call("outlayer.near", named, Some("usdc.near"), "nep141:usdc.near", "1", 1),
                    Err(ApiError::BadRequest(m)) if m.contains("goes to outlayer.near")
                ),
                "{named}"
            );
        }
    }

    /// Built, so the keystore constructs it; allowed with no policy, where the same money
    /// as a plain call is allowed too, as it always was; under a cap on deposits the call
    /// is refused.
    #[test]
    fn a_deposit_is_built_and_open_by_default_and_the_call_closes_under_a_cap() {
        let op = Op::ExecutionDeposit { contract_id: "outlayer.near".into(), token: "nep141:usdc.near".into(), amount: "1".into(), nonce: 1 };
        assert_eq!(bind_mode(&op), BindMode::Built);
        let default = policy_to_judge_by(None);
        assert_eq!(evaluate(&default, &op, None, 0), Decision::Allow);
        let as_call = Op::Call {
            to: "usdc.near".into(),
            method: "ft_transfer_call".into(),
            args_base64: base64::encode(br#"{"receiver_id":"outlayer.near","amount":"1","msg":"{}"}"#),
            gas: "1".into(),
            deposit: "1".into(),
        };
        assert_eq!(evaluate(&default, &as_call, None, 0), Decision::Allow);
        let capped: shared_tee_helpers::wallet_policy::Policy =
            serde_json::from_value(serde_json::json!({ "rules": { "execution_deposits": { "daily": { "*": "1" } } } })).unwrap();
        assert!(matches!(evaluate(&capped, &as_call, None, 0), Decision::Deny { .. }));
        assert_eq!(evaluate(&capped, &op, None, 0), Decision::Allow);
    }
}
