//! An owner who has left acts on a wallet contract alone.
//!
//! A wallet contract (Agent On-chain custody) executes a request under two
//! ML-DSA-65 signatures: the agent's key and the wallet's TEE key. After an
//! exit the owner holds both: the TEE key comes from the owner's master
//! (`owner-exit claim`), the agent's key from one signature of the owner's
//! own NEAR key. This file derives the two, builds a request, signs both
//! halves, writes the call's arguments to a file and prints the command any
//! NEAR account sends them with. It talks to no service and to no chain.
//!
//! The bytes are `custody_core`'s, the same crate the enclave builds and signs
//! with.

use anyhow::{anyhow, bail, Context, Result};
use zeroize::Zeroizing;
use custody_core::{
    halves::{proof, sign_agent_half, sign_tee_half, KeyHashPair, PROOF_LEN},
    keys::{agent_key, agent_key_message, public_key, tee_key, Key, AGENT_KEY_NONCE, AGENT_KEY_RECIPIENT},
    moves::{build, Chain, Context as MoveContext, Move},
    standard::WalletStandard,
};

/// The standard of the wallet contracts this tool signs for.
const STANDARD: WalletStandard = WalletStandard::TwoKeyMlDsa65;

const USAGE: &str = "\
Usage:
  customer-recovery wallet-contract agent-key-request --owner <account> --wallet-id <id>
      What the owner's NEAR key signs (NEP-413) for the agent's key.

  customer-recovery wallet-contract keys --owner <account> --wallet-id <id> [--build <code hash>]
      The pair of key hashes the wallet contract holds, and the 0s address (NEP-616)
      of a wallet contract of that pair on each published build (or on --build,
      a code hash in base58), for a setup that made a new account with no key.

  customer-recovery wallet-contract request --owner <account> --wallet-id <id>
      --contract <account> --network mainnet|testnet --args-file <path>
      --expect-public-key <128 hex> [--sign-as <account>] [--nonce <n>] <move>
      A request with both halves. The arguments of `w_execute_signed` are written
      to --args-file (a new file: an existing one is never replaced), and the
      near-cli command that sends them is printed, signed as --sign-as.
      --expect-public-key is what the contract's `w_public_key` answers: a
      master or a signature that makes another pair is refused before anything
      is written.
      <move> is one of:
        --transfer-to <account> --amount <yoctoNEAR>
        --call-to <account> --method <name> --args-base64 <b64> --gas <gas> --deposit <yoctoNEAR>
        --intents-transfer-to <account> --token <token id> --amount <units>
        --intents-withdraw-to <account> --token <NEP-141 account> --amount <units>

Environment (never on the command line):
  CUSTOMER_RECOVERY_MASTER   the owner's master, 64 hex characters (`owner-exit claim`)
  AGENT_KEY_SIGNATURE        the owner's signature over the agent-key request, 128 hex
                             characters or base64";

/// `--name value` pairs.
struct Flags(Vec<(String, String)>);

/// How far back a request is dated, in seconds: the wallet contract refuses
/// one from its future, and a block's time lags.
const DATED_BACK_SECS: u64 = 60;

/// How long a request can still be sent after it is made.
const VALID_FOR_SECS: u64 = custody_core::TIMEOUT_SECS as u64 - DATED_BACK_SECS;

/// The flags `request` takes beside `--owner` and `--wallet-id`, and the
/// moves: the first flag of a move is what selects it.
const REQUEST_FLAGS: [&str; 6] =
    ["--contract", "--network", "--nonce", "--args-file", "--expect-public-key", "--sign-as"];
const MOVES: [&[&str]; 4] = [
    &["--transfer-to", "--amount"],
    &["--call-to", "--method", "--args-base64", "--gas", "--deposit"],
    &["--intents-transfer-to", "--token", "--amount"],
    &["--intents-withdraw-to", "--token", "--amount"],
];

impl Flags {
    fn parse(args: &[String]) -> Result<Self> {
        let mut flags: Vec<(String, String)> = Vec::new();
        for pair in args.chunks(2) {
            match pair {
                [name, value] if name.starts_with("--") => {
                    if flags.iter().any(|(seen, _)| seen == name) {
                        bail!("{name} is given twice");
                    }
                    flags.push((name.clone(), value.clone()));
                }
                _ => bail!("expected `--flag value` pairs\n{USAGE}"),
            }
        }
        Ok(Self(flags))
    }

    /// Refuse a flag the command does not take: a mistyped or a leftover one
    /// would otherwise change nothing, silently.
    fn only(&self, allowed: &[&str]) -> Result<()> {
        match self.0.iter().find(|(name, _)| !allowed.contains(&name.as_str())) {
            Some((name, _)) => bail!("{name} is not a flag of this command\n{USAGE}"),
            None => Ok(()),
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(flag, _)| flag == name).map(|(_, value)| value.as_str())
    }

    fn need(&self, name: &str) -> Result<&str> {
        self.get(name).ok_or_else(|| anyhow!("{name} is required\n{USAGE}"))
    }

    fn number<T: std::str::FromStr>(&self, name: &str) -> Result<T> {
        let text = self.need(name)?;
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            bail!("{name} is not a decimal number");
        }
        text.parse().map_err(|_| anyhow!("{name} is out of range"))
    }
}

fn tee(wallet_id: &str) -> Result<Key> {
    let master = Zeroizing::new(
        std::env::var("CUSTOMER_RECOVERY_MASTER")
            .map_err(|_| anyhow!("CUSTOMER_RECOVERY_MASTER is not set: the owner's master from `owner-exit claim`"))?,
    );
    tee_from(&master, wallet_id)
}

/// The enclave's key of a wallet contract, from the owner's master as `owner-exit claim` writes it.
fn tee_from(master: &str, wallet_id: &str) -> Result<Key> {
    let master = crate::wallet_keys::parse_master(master)?;
    Ok(tee_key(&master, wallet_id))
}

fn agent(owner: &str, wallet_id: &str) -> Result<Key> {
    // the signature is the agent's key: every copy of it here is wiped
    let text = Zeroizing::new(std::env::var("AGENT_KEY_SIGNATURE").map_err(|_| {
        anyhow!("AGENT_KEY_SIGNATURE is not set: the owner's signature over `wallet-contract agent-key-request`")
    })?);
    agent_from(&text, owner, wallet_id)
}

/// The agent's key, from the owner's 64-byte signature in hex or in base64.
fn agent_from(text: &str, owner: &str, wallet_id: &str) -> Result<Key> {
    let text = text.trim();
    let bytes = Zeroizing::new(match hex::decode(text) {
        Ok(bytes) => bytes,
        Err(_) => base64::Engine::decode(&base64::engine::general_purpose::STANDARD, text)
            .map_err(|_| anyhow!("AGENT_KEY_SIGNATURE is neither hex nor base64"))?,
    });
    if bytes.len() != 64 {
        bail!("AGENT_KEY_SIGNATURE is not a 64-byte signature");
    }
    let mut signature = Zeroizing::new([0u8; 64]);
    signature.copy_from_slice(&bytes);
    Ok(agent_key(&signature, owner, wallet_id))
}

fn the_move(flags: &Flags) -> Result<Move> {
    // one move, and no flag of another
    let chosen: Vec<&&[&str]> = MOVES.iter().filter(|mv| flags.get(mv[0]).is_some()).collect();
    let [mv] = chosen.as_slice() else {
        bail!("exactly one move is required\n{USAGE}");
    };
    let allowed: Vec<&str> =
        ["--owner", "--wallet-id"].iter().chain(REQUEST_FLAGS.iter()).chain(mv.iter()).copied().collect();
    flags.only(&allowed)?;

    let text = |name: &str| flags.need(name).map(str::to_string);
    Ok(if let Some(to) = flags.get("--transfer-to") {
        Move::NearTransfer { to: to.to_string(), amount: flags.number("--amount")? }
    } else if let Some(to) = flags.get("--call-to") {
        Move::Call {
            to: to.to_string(),
            method: text("--method")?,
            args: base64::Engine::decode(&base64::engine::general_purpose::STANDARD, flags.need("--args-base64")?)
                .context("--args-base64 is not base64")?,
            gas: flags.number("--gas")?,
            deposit: flags.number("--deposit")?,
        }
    } else if let Some(to) = flags.get("--intents-transfer-to") {
        Move::IntentsTransfer { to: to.to_string(), token_id: text("--token")?, amount: flags.number("--amount")? }
    } else if let Some(to) = flags.get("--intents-withdraw-to") {
        Move::IntentsWithdraw { token: text("--token")?, to: to.to_string(), amount: flags.number("--amount")? }
    } else {
        bail!("a move is required\n{USAGE}");
    })
}

/// The pair a wallet contract of these two keys holds.
fn pair_of(agent: &Key, tee: &Key) -> KeyHashPair {
    KeyHashPair::of(&public_key(agent), &public_key(tee))
}

/// A request made for the flags: where it goes and the arguments of the call.
struct Request {
    contract: String,
    network: String,
    /// The JSON arguments of `w_execute_signed`: the message and the proof.
    args: Vec<u8>,
    pair: KeyHashPair,
}

/// The request for the flags, with both halves, at `now_ns`. `rnd` is the
/// randomness of the two signatures, a half each.
fn request(flags: &Flags, agent: &Key, tee: &Key, now_ns: u64, rnd: &[u8; 64]) -> Result<Request> {
    let network = flags.need("--network")?;
    let chain = Chain::parse(network).ok_or_else(|| anyhow!("--network is mainnet or testnet"))?;
    let contract = flags.need("--contract")?;
    // The pair the contract answers: a master or a signature that is not the
    // one it was set up with makes another pair, and a request under it moves
    // nothing.
    let pair = pair_of(agent, tee);
    let expected = KeyHashPair::parse(flags.need("--expect-public-key")?)
        .ok_or_else(|| anyhow!("--expect-public-key is a pair of key hashes: 128 characters of lowercase hex"))?;
    if expected != pair {
        bail!(
            "the master and the signature make the pair {pair}, not --expect-public-key: \
             the wallet contract would refuse the request. Nothing was written"
        );
    }
    let the_move = the_move(flags)?;
    if chain == Chain::Testnet && matches!(the_move, Move::IntentsTransfer { .. } | Move::IntentsWithdraw { .. }) {
        bail!("NEAR Intents is not on testnet: a wallet contract there holds no Intents balance to move");
    }
    let nonce = match flags.get("--nonce") {
        Some(_) => flags.number("--nonce")?,
        // any number the contract has not seen within its timeout: the second it is made in
        None => (now_ns / 1_000_000_000) as u32,
    };
    let built = build(
        &the_move,
        &MoveContext {
            chain,
            wallet_contract: contract.to_string(),
            intents_contract: "intents.near".to_string(),
            nonce,
            // the contract refuses a request from its future, and a block's time lags
            created_at_ns: now_ns.saturating_sub(DATED_BACK_SECS * 1_000_000_000),
        },
    )
    .map_err(|refusal| anyhow!("{refusal}"))?;
    let message = built.message();

    let (agent_rnd, tee_rnd) = rnd.split_at(32);
    let proof = proof(
        &sign_agent_half(agent, message, agent_rnd.try_into().expect("32 bytes")),
        &sign_tee_half(tee, &built, tee_rnd.try_into().expect("32 bytes")),
    );
    if proof.len() != PROOF_LEN || !pair.verify(message, &proof) {
        bail!("the proof does not verify against its own keys");
    }
    Ok(Request {
        contract: contract.to_string(),
        network: network.to_string(),
        args: message.execute_signed_args(&proof),
        pair,
    })
}

/// Write the call's arguments to `path`, a file that does not exist yet and
/// is the user's alone to read: a request is never written over another one,
/// and it moves funds for whoever sends it within its time. A write that
/// fails leaves no file behind.
fn write_args(path: &std::path::Path, args: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("--args-file {}: the file must be a new one", path.display()))?;
    file.write_all(args).and_then(|()| file.sync_all()).or_else(|error| {
        drop(file);
        let _ = std::fs::remove_file(path);
        Err(error).with_context(|| format!("writing {}", path.display()))
    })
}

/// `path` from the root: the printed command works from any directory.
fn absolute(path: &str) -> Result<std::path::PathBuf> {
    Ok(std::env::current_dir().context("the current directory cannot be read")?.join(path))
}

/// A word for a POSIX shell: single-quoted, with each `'` inside written as `'\''`.
fn shell_word(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// What the printed command signs as when `--sign-as` names no account: a
/// word a shell passes on as it is, for the owner to replace.
const SIGN_AS_PLACEHOLDER: &str = "YOUR_ACCOUNT";

/// The near-cli command that sends a request whose arguments are in
/// `args_file`, signed as `sign_as`. The arguments carry two ML-DSA-65
/// signatures, about 14 KB: the command names the file and never holds them.
fn send_command(made: &Request, args_file: &str, sign_as: Option<&str>) -> String {
    format!(
        "near contract call-function as-transaction {} w_execute_signed file-args {} prepaid-gas '300 Tgas' \
         attached-deposit '0 NEAR' sign-as {} network-config {} sign-with-keychain send",
        shell_word(&made.contract),
        shell_word(args_file),
        shell_word(sign_as.unwrap_or(SIGN_AS_PLACEHOLDER)),
        shell_word(&made.network),
    )
}

/// What `keys` prints for a pair: its two hashes, the text the contract
/// answers, and where a wallet contract of the pair is on each of `builds`
/// when the setup made a new account with no key (NEP-616). A sub-account or
/// the owner's own account is named, not derived.
fn keys_answer(pair: &KeyHashPair, builds: &[[u8; 32]]) -> serde_json::Value {
    let accounts: Vec<serde_json::Value> = builds
        .iter()
        .map(|build| {
            serde_json::json!({
                "build": bs58::encode(build).into_string(),
                "account": custody_core::deterministic::deterministic_account(build, pair),
            })
        })
        .collect();
    serde_json::json!({
        "standard": STANDARD.name(),
        "agent_key_hash": hex::encode(pair.agent),
        "tee_key_hash": hex::encode(pair.tee),
        "public_key": pair.to_string(),
        "check": "`public_key` is what the wallet contract's `w_public_key` answers",
        "deterministic_accounts": accounts,
    })
}

pub(crate) fn run(args: &[String]) -> Result<()> {
    let Some((command, rest)) = args.split_first() else {
        bail!("{USAGE}");
    };
    let flags = Flags::parse(rest)?;
    let (owner, wallet_id) = (flags.need("--owner")?, flags.need("--wallet-id")?);
    crate::wallet_keys::validate_wallet_id(wallet_id)?;

    let out = match command.as_str() {
        "agent-key-request" => {
            flags.only(&["--owner", "--wallet-id"])?;
            serde_json::json!({
            "message": agent_key_message(owner, wallet_id),
            "recipient": AGENT_KEY_RECIPIENT,
            "nonce_base64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, AGENT_KEY_NONCE),
            "sign_with": "the owner account's own key, as a NEP-413 message; put the signature in AGENT_KEY_SIGNATURE",
            })
        }
        "keys" => {
            flags.only(&["--owner", "--wallet-id", "--build"])?;
            let builds: Vec<[u8; 32]> = match flags.get("--build") {
                None => STANDARD.builds().copied().collect(),
                Some(b58) => vec![bs58::decode(b58)
                    .into_vec()
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(|| anyhow!("--build is a code hash: 32 bytes in base58"))?],
            };
            keys_answer(&pair_of(&agent(owner, wallet_id)?, &tee(wallet_id)?), &builds)
        }
        "request" => {
            let now_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("the clock reads before 1970")?
                .as_nanos() as u64;
            let args_file = absolute(flags.need("--args-file")?)?;
            let args_file_text =
                args_file.to_str().ok_or_else(|| anyhow!("--args-file is not a path in UTF-8"))?.to_string();
            let sign_as = flags.get("--sign-as");
            // fresh randomness for each signature (FIPS 204, the hedged variant)
            let mut rnd = [0u8; 64];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
            let made = request(&flags, &agent(owner, wallet_id)?, &tee(wallet_id)?, now_ns, &rnd)?;
            write_args(&args_file, &made.args)?;
            // The command goes to stderr, apart from the JSON, quoted for a shell.
            let from = match sign_as {
                Some(_) => "Send it:",
                None => "Send it from any account of yours, in place of YOUR_ACCOUNT:",
            };
            eprintln!("{from}\n{}", send_command(&made, &args_file_text, sign_as));
            serde_json::json!({
                "contract": made.contract,
                "method": "w_execute_signed",
                "args_file": args_file_text,
                "gas": "300000000000000",
                "deposit": "0",
                "public_key": made.pair.to_string(),
                "valid_for_seconds": VALID_FOR_SECS,
                "network": made.network,
            })
        }
        other => bail!("unknown wallet-contract command `{other}`\n{USAGE}"),
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use custody_core::halves::{parse_proof, verify_half, Role};
    use sha2::{Digest, Sha256};

    /// A copy of a custody-core vector file, held to the bytes it was copied from.
    fn vector(text: &str, sha256: &str) -> serde_json::Value {
        assert_eq!(hex::encode(Sha256::digest(text.as_bytes())), sha256, "the fixture is not custody-core's");
        serde_json::from_str(text).unwrap()
    }

    fn deterministic_vector() -> serde_json::Value {
        vector(include_str!("../tests/fixtures/deterministic.json"), "2c7173f61c2753e977f29802793510be216e0306e5877cdeb0ee982c0d9bb14d")
    }

    fn keys_vector() -> serde_json::Value {
        vector(include_str!("../tests/fixtures/keys.json"), "9fd6cf50442a75c30c86bbce4655eeb636bd148635970b1420c2940414f0bc5f")
    }

    /// The `0s` address the tool prints is custody-core's, on the build of the vector.
    #[test]
    fn keys_name_the_deterministic_account_of_the_pair() {
        for case in deterministic_vector()["cases"].as_array().unwrap() {
            let build: [u8; 32] = hex::decode(case["code_hash_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
            let pair = KeyHashPair::parse(case["pair"].as_str().unwrap()).unwrap();
            let answer = keys_answer(&pair, &[build]);
            assert_eq!(answer["public_key"], case["pair"]);
            assert_eq!(answer["deterministic_accounts"][0]["account"], case["account_id"]);
            assert_eq!(answer["deterministic_accounts"][0]["build"], bs58::encode(build).into_string());
        }
    }

    /// Without `--build` the tool names an address on every published build of the standard.
    #[test]
    fn every_published_build_is_named() {
        let builds: Vec<[u8; 32]> = STANDARD.builds().copied().collect();
        assert!(!builds.is_empty());
        let (agent, tee) = keys();
        let answer = keys_answer(&pair_of(&agent, &tee), &builds);
        assert_eq!(answer["deterministic_accounts"].as_array().unwrap().len(), builds.len());
        assert_eq!(answer["standard"], "wallet-two-key-ml-dsa-65");
    }

    /// The two keys the tool derives are the ones of custody-core's key vector:
    /// the TEE key from the owner's master and the wallet, the agent's from the
    /// owner's signature.
    #[test]
    fn both_keys_are_the_ones_of_the_key_vector() {
        let v = keys_vector();
        let (owner, wallet_id) = (v["owner"].as_str().unwrap(), v["wallet_id"].as_str().unwrap());
        let tee = tee_from(v["tee"]["owner_master"].as_str().unwrap(), wallet_id).unwrap();
        let agent = agent_from(v["agent"]["signature"].as_str().unwrap(), owner, wallet_id).unwrap();
        let pair = pair_of(&agent, &tee);
        assert_eq!(hex::encode(pair.tee), v["tee"]["key_hash"].as_str().unwrap());
        assert_eq!(hex::encode(pair.agent), v["agent"]["key_hash"].as_str().unwrap());
        assert_eq!(hex::encode(Sha256::digest(public_key(&tee))), v["tee"]["public_key_sha256"].as_str().unwrap());
        assert_eq!(hex::encode(Sha256::digest(public_key(&agent))), v["agent"]["public_key_sha256"].as_str().unwrap());
    }

    /// The signature is taken in hex or in base64, with space around it, and is the
    /// agent key custody-core derives; anything that is not 64 bytes is refused, so a
    /// truncated paste never becomes another key.
    #[test]
    fn the_agents_key_is_the_one_of_the_owners_signature_in_either_spelling() {
        use base64::Engine;
        let signature = [0x51u8; 64];
        let want = public_key(&agent_key(&signature, "alice.near", "w-1"));
        let b64 = base64::engine::general_purpose::STANDARD.encode(signature);
        for text in [hex::encode(signature), format!("  {b64}\n")] {
            assert!(public_key(&agent_from(&text, "alice.near", "w-1").unwrap()) == want, "{text}");
        }
        assert!(public_key(&agent_from(&b64, "alice.near", "w-2").unwrap()) != want, "another wallet");
        assert!(public_key(&agent_from(&b64, "bob.near", "w-1").unwrap()) != want, "another owner");
        for bad in [hex::encode([0x51u8; 63]), hex::encode([0x51u8; 65]), "not a signature!".to_string(), String::new()] {
            assert!(agent_from(&bad, "alice.near", "w-1").is_err(), "{bad:?}");
        }
    }

    /// The enclave's key follows from the master and the wallet's id alone, and a
    /// master that is not one is refused.
    #[test]
    fn the_enclaves_key_is_the_one_of_the_master_and_the_wallet() {
        let master = [0x4du8; 32];
        let want = public_key(&tee_key(&master, "w-1"));
        assert!(public_key(&tee_from(&hex::encode(master), "w-1").unwrap()) == want);
        assert!(public_key(&tee_from(&hex::encode(master), "w-2").unwrap()) != want);
        for bad in ["", "zz", &hex::encode([0x4du8; 31])] {
            assert!(tee_from(bad, "w-1").is_err(), "{bad:?}");
        }
    }

    fn flags(pairs: &[&str]) -> Flags {
        Flags::parse(&pairs.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    const NOW_NS: u64 = 1_800_000_000_000_000_000;
    const RND: [u8; 64] = [0x3c; 64];

    fn keys() -> (Key, Key) {
        (agent_key(&[0x51; 64], "alice.near", "w-1"), tee_key(&[0x4d; 32], "w-1"))
    }

    #[test]
    fn a_request_carries_both_halves_and_the_call_reads_them_from_a_file() {
        let (agent, tee) = keys();
        let pair = pair_of(&agent, &tee).to_string();
        let made = request(
            &flags(&[
                "--network", "mainnet", "--contract", "trader.alice.near", "--nonce", "9",
                "--transfer-to", "alice.near", "--amount", "1000", "--expect-public-key", &pair,
            ]),
            &agent,
            &tee,
            NOW_NS,
            &RND,
        )
        .unwrap();

        assert_eq!(made.contract, "trader.alice.near");
        let args: serde_json::Value = serde_json::from_slice(&made.args).unwrap();
        assert_eq!(args["msg"]["signer_id"], "trader.alice.near");
        assert_eq!(args["msg"]["nonce"], 9);
        assert_eq!(args["msg"]["created_at"], "2027-01-15T07:59:00.000000000Z");
        assert_eq!(
            args["msg"]["request"]["external"][0],
            serde_json::json!({ "receiver_id": "alice.near", "actions": [{ "action": "transfer", "payload": { "amount": "1000" } }] })
        );

        // the proof is the contract's one text form, a half of each key
        let proof = args["proof"].as_str().unwrap();
        assert_eq!(proof.len(), PROOF_LEN);
        let (agent_half, tee_half) = parse_proof(proof).unwrap();
        assert!(agent_half.public_key == public_key(&agent) && tee_half.public_key == public_key(&tee));
        assert_eq!(made.pair, pair_of(&agent, &tee));

        // each half is its own role's: the TEE's half is not an agent's half
        let message = build(
            &Move::NearTransfer { to: "alice.near".to_string(), amount: 1000 },
            &MoveContext {
                chain: Chain::Mainnet,
                wallet_contract: "trader.alice.near".to_string(),
                intents_contract: "intents.near".to_string(),
                nonce: 9,
                created_at_ns: NOW_NS - DATED_BACK_SECS * 1_000_000_000,
            },
        )
        .unwrap()
        .into_message();
        assert!(verify_half(Role::Agent, &made.pair.agent, &message, &agent_half));
        assert!(verify_half(Role::Tee, &made.pair.tee, &message, &tee_half));
        assert!(!verify_half(Role::Agent, &made.pair.tee, &message, &tee_half));

        let command = send_command(&made, "/tmp/exit request.json", Some("alice.near"));
        assert!(command.contains("w_execute_signed file-args '/tmp/exit request.json'"), "{command}");
        assert!(command.contains("sign-as 'alice.near' network-config 'mainnet'"), "{command}");
        // with no account named, the placeholder is a plain word: no `<` or `>` for a shell to read
        let unnamed = send_command(&made, "/tmp/a.json", None);
        assert!(unnamed.contains("sign-as 'YOUR_ACCOUNT' network-config"), "{unnamed}");
        assert!(!unnamed.contains('<') && !unnamed.contains('>'), "{unnamed}");
        assert!(command.len() < 400, "the command carries no arguments");
    }

    /// The reference bytes: the arguments of `w_execute_signed` for one fixed
    /// request, with fixed keys, time and randomness, are these bytes. A change
    /// of the message, of either signature or of the proof's text changes the
    /// digest.
    #[test]
    fn the_arguments_of_a_fixed_request_are_the_reference_bytes() {
        let (agent, tee) = keys();
        let pair = pair_of(&agent, &tee).to_string();
        let made = request(
            &flags(&[
                "--network", "mainnet", "--contract", "trader.alice.near", "--nonce", "9",
                "--transfer-to", "alice.near", "--amount", "1000", "--expect-public-key", &pair,
            ]),
            &agent,
            &tee,
            NOW_NS,
            &RND,
        )
        .unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&made.args)),
            "6cf9b6279a74870e34d22334eac57c4d50df428ffd6a64268d95c358639f5454",
        );
    }

    /// The arguments go to a new file, whole, and an existing file is left as it was.
    #[test]
    fn the_arguments_are_written_to_a_new_file_only() {
        let path = std::env::temp_dir().join(format!("customer-recovery-args-{}-{:x}.json", std::process::id(), rand::random::<u64>()));
        write_args(&path, b"{\"first\":1}").unwrap();
        assert!(write_args(&path, b"{\"second\":2}").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"first\":1}");
        std::fs::remove_file(&path).unwrap();
    }

    /// The printed command names the file from the root, wherever it is run from.
    #[test]
    fn the_arguments_file_is_named_from_the_root() {
        assert!(absolute("exit.json").unwrap().is_absolute());
        assert_eq!(absolute("/tmp/exit.json").unwrap(), std::path::PathBuf::from("/tmp/exit.json"));
    }

    /// `--expect-public-key` holds the request to the pair the contract answers:
    /// a wrong signature or master stops before a file is written, and a
    /// request names the pair it is for.
    #[test]
    fn a_request_is_held_to_the_pair_the_contract_answers() {
        let (agent, tee) = keys();
        let pair = pair_of(&agent, &tee).to_string();
        let other = pair_of(&agent_key(&[0x52; 64], "alice.near", "w-1"), &tee).to_string();
        let with = |expected: &str| {
            request(
                &flags(&[
                    "--network", "mainnet", "--contract", "trader.alice.near", "--transfer-to", "alice.near",
                    "--amount", "1", "--expect-public-key", expected,
                ]),
                &agent,
                &tee,
                NOW_NS,
                &RND,
            )
        };
        assert!(with(&pair).is_ok());
        let refusal = with(&other).err().unwrap().to_string();
        assert!(refusal.contains("Nothing was written"), "{refusal}");
        assert!(with(&pair[..64]).is_err());
        assert!(with(&pair.to_uppercase()).is_err());
        let unnamed = request(
            &flags(&["--network", "mainnet", "--contract", "trader.alice.near", "--transfer-to", "alice.near", "--amount", "1"]),
            &agent,
            &tee,
            NOW_NS,
            &RND,
        );
        assert!(unnamed.err().unwrap().to_string().contains("--expect-public-key"));
    }

    #[test]
    fn each_move_is_built_and_a_missing_one_is_refused() {
        let (agent, tee) = keys();
        let pair = pair_of(&agent, &tee).to_string();
        let base = ["--network", "mainnet", "--contract", "trader.alice.near", "--expect-public-key", pair.as_str()];
        let moves: [&[&str]; 4] = [
            &["--transfer-to", "alice.near", "--amount", "1"],
            &["--call-to", "app.near", "--method", "do", "--args-base64", "e30=", "--gas", "30000000000000", "--deposit", "0"],
            &["--intents-transfer-to", "alice.near", "--token", "nep141:wrap.near", "--amount", "5"],
            &["--intents-withdraw-to", "alice.near", "--token", "wrap.near", "--amount", "5"],
        ];
        for mv in moves {
            let all: Vec<&str> = base.iter().chain(mv.iter()).copied().collect();
            assert!(request(&flags(&all), &agent, &tee, NOW_NS, &RND).is_ok(), "{mv:?}");
        }
        assert!(request(&flags(&base), &agent, &tee, NOW_NS, &RND).is_err());
        let to_itself: Vec<&str> =
            base.iter().chain(["--transfer-to", "trader.alice.near", "--amount", "1"].iter()).copied().collect();
        assert!(request(&flags(&to_itself), &agent, &tee, NOW_NS, &RND).is_err());

        // testnet has no NEAR Intents: its two moves are refused there, the others built
        let testnet = ["--network", "testnet", "--contract", "trader.alice.testnet", "--expect-public-key", pair.as_str()];
        for (mv, built) in [(moves[0], true), (moves[1], true), (moves[2], false), (moves[3], false)] {
            let all: Vec<&str> = testnet.iter().chain(mv.iter()).copied().collect();
            let made = request(&flags(&all), &agent, &tee, NOW_NS, &RND);
            assert_eq!(made.is_ok(), built, "{mv:?}");
            if let Err(refusal) = made {
                assert!(refusal.to_string().contains("NEAR Intents is not on testnet"), "{refusal}");
            }
        }
    }

    #[test]
    fn a_word_is_quoted_for_a_shell() {
        assert_eq!(shell_word("plain"), "'plain'");
        assert_eq!(shell_word("it's"), r"'it'\''s'");
        assert_eq!(shell_word("$(id) `id` \"x\""), "'$(id) `id` \"x\"'");
    }

    #[test]
    fn a_flag_of_another_move_a_repeated_or_an_unknown_one_is_refused() {
        let (agent, tee) = keys();
        let pair = pair_of(&agent, &tee).to_string();
        let base = ["--network", "testnet", "--contract", "trader.alice.testnet", "--expect-public-key", pair.as_str()];
        let with = |extra: &[&str]| -> Vec<String> { base.iter().chain(extra.iter()).map(|s| s.to_string()).collect() };
        for extra in [
            // a transfer of NEAR with a token named: not a token transfer
            &["--transfer-to", "alice.testnet", "--amount", "1", "--token", "nep141:wrap.near"][..],
            &["--transfer-to", "alice.testnet", "--amount", "1", "--call-to", "app.testnet"],
            &["--transfer-to", "alice.testnet", "--amount", "1", "--amont", "2"],
        ] {
            let flags = Flags::parse(&with(extra)).unwrap();
            assert!(request(&flags, &agent, &tee, NOW_NS, &RND).is_err(), "{extra:?}");
        }
        assert!(Flags::parse(&with(&["--amount", "1", "--amount", "2"])).is_err());
    }

    #[test]
    fn flags_come_in_pairs() {
        assert!(Flags::parse(&["--owner".to_string()]).is_err());
        assert!(Flags::parse(&["owner".to_string(), "alice.near".to_string()]).is_err());
        assert!(flags(&["--amount", "+5"]).number::<u128>("--amount").is_err());
    }
}
