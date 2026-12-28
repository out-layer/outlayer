//! A guest for `tests/worker_limits_e2e.sh` (wasm32-wasip2 component): drives
//! the per-run limits of the worker's guest HTTP from the inside and prints
//! what each call answered, one `key=value` line per fact.
//!
//! Input (stdin), one mode and its words:
//!
//! | input | what it does |
//! |---|---|
//! | `ping` | prints `pong`: a run that does nothing |
//! | `body16 <url>` | a POST whose body gets 16 × 4096-byte `blocking-write-and-flush` BEFORE `handle`, then `handle`; prints `write_phase=done writes=16`, then `post_status=<n> echoed=<longest run of 'a' in the answer>` or `post_error=<code>` |
//! | `fields <n>` | one `fields.from-list` of `n` distinct names; prints `fields_ok entries=<n>` or `fields_refused=<error>` — a host call that panics ends the run before either |
//! | `host <nonce> <len>…` | one GET to a host of exactly `len` bytes for each `len`, `<nonce>-h<len>-…`; prints `H<len> refused=<reason>` or `H<len> status=<n>` per host |
//! | `flood <requests> <hosts> <nonce>` | `requests` GETs spread round-robin over `hosts` hosts of 300 bytes each, `<nonce>-h<k>-…`; prints `flood requests=<n> refused=<n> answered=<n> first=<reason>` |
//! | `fetch <url>…` | one GET to each URL; prints `R<i> refused=<reason>` or `R<i> status=<n>` per URL |
//! | `unsent <bodies>` | `bodies` POST requests that are never handed to `handle`: each body's output stream is written as much as `check-write` permits, from one 16 MiB buffer, until it permits nothing; every request, body and stream kept to the end; prints `unsent bodies=<n> accepted=<bytes> writes=<n> full=<bodies granted ≥ 1 MiB> small=<bodies granted less> grant_first=<bytes> grant_last=<bytes> per_body_max=<bytes>` |
//! | `resources <n>` | `n` `fields` resources made and kept; from the 950th on, each count held goes to stderr (`<k> `), so a run trapped at the table's bound names how many it held; prints `resources_ok held=<n>` |
//! | `upload <url> <bytes>` | one POST of `bytes` bytes of `a` with that `content-length`, handed to `handle` first, then written as far as `check-write` permits each time, waiting for room when it permits nothing; prints `upload sent=<bytes> writes=<n> grant_max=<largest grant> status=<n>`, or `upload_error=<where> <reason> sent=<bytes>` |
//! | `worst <mib> <bodies>` | the worst a run holds at once: `mib` MiB of its own memory touched page by page, then `<bodies>` unsent bodies as `unsent` writes them; prints `worst touched_mib=<n>`, then `unsent …`; a growth refused prints `worst refused_at_mib=<n>` |
//! | `header <values> <len>` | one `fields` resource, `values` appends of a `len`-byte value to the name `x-big`; from the 55th on, `appended=<k>` goes to stderr after each; prints `header_ok values=<n> counted=<bytes as the crate counts them>` or `header_refused=<error> at=<k>` |
//!
//! Reasons are the `error-code` the host answered, in its debug form, cut to
//! 120 bytes, so an output stays under the 1024 bytes a run returns inline.

use std::io::Read;
use wasi::http::outgoing_handler::{handle, FutureIncomingResponse};
use std::io::Write;
use wasi::http::types::{ErrorCode, Fields, IncomingResponse, Method, OutgoingBody, OutgoingRequest, Scheme};
use wasi::io::streams::OutputStream;

fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).expect("stdin");
    let words: Vec<&str> = input.split_whitespace().collect();
    let arg = |i: usize| -> &str { words.get(i).copied().unwrap_or_else(|| panic!("input: missing word {i}")) };
    let num = |i: usize| -> usize { arg(i).parse().unwrap_or_else(|_| panic!("input: word {i} is not a number")) };

    match words.first().copied() {
        Some("ping") => println!("pong"),
        Some("body16") => body16(arg(1)),
        Some("fields") => fields(num(1)),
        Some("host") => {
            let nonce = arg(1);
            for i in 2..words.len() {
                let len = num(i);
                let host = long_host(len, nonce, len);
                match get(&Target { scheme: Scheme::Https, authority: host, path: "/".into() }) {
                    Ok(status) => println!("H{len} status={status}"),
                    Err(reason) => println!("H{len} refused={reason}"),
                }
            }
        }
        Some("flood") => flood(num(1), num(2), arg(3)),
        Some("unsent") => unsent(num(1)),
        Some("resources") => resources(num(1)),
        Some("header") => header(num(1), num(2)),
        Some("upload") => upload(arg(1), num(2)),
        Some("worst") => worst(num(1), num(2)),
        Some("fetch") => {
            for (i, url) in words[1..].iter().enumerate() {
                match parse_url(url).ok_or_else(|| "unparsed url".to_string()).and_then(|t| get(&t)) {
                    Ok(status) => println!("R{i} status={status}"),
                    Err(reason) => println!("R{i} refused={reason}"),
                }
            }
        }
        _ => panic!("input: ping | body16 <url> | fields <n> | host <nonce> <len>... | flood <requests> <hosts> <nonce> | fetch <url>... | unsent <bodies> | resources <n> | header <values> <len> | upload <url> <bytes> | worst <mib> <bodies>"),
    }
}

struct Target {
    scheme: Scheme,
    authority: String,
    path: String,
}

fn parse_url(url: &str) -> Option<Target> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = match scheme {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return None,
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    Some(Target { scheme, authority: authority.to_string(), path: path.to_string() })
}

fn reason(code: &ErrorCode) -> String {
    let mut text = format!("{code:?}").replace(['\n', '\r'], " ");
    if text.len() > 120 {
        let mut end = 120;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

fn request(target: &Target, method: Method, headers: Fields) -> OutgoingRequest {
    let req = OutgoingRequest::new(headers);
    req.set_method(&method).expect("method");
    req.set_scheme(Some(&target.scheme)).expect("scheme");
    req.set_authority(Some(&target.authority)).expect("authority");
    req.set_path_with_query(Some(&target.path)).expect("path");
    req
}

/// Waits for a response; the host's refusal or failure as its reason.
fn wait(fut: FutureIncomingResponse) -> Result<IncomingResponse, String> {
    fut.subscribe().block();
    match fut.get() {
        Some(Ok(Ok(resp))) => Ok(resp),
        Some(Ok(Err(code))) => Err(reason(&code)),
        Some(Err(())) => Err("response already taken".into()),
        None => Err("response not ready after block".into()),
    }
}

/// One GET with no body; every resource it made is dropped before it returns,
/// so a loop of these holds no more than a handful at a time.
fn get(target: &Target) -> Result<u16, String> {
    let req = request(target, Method::Get, Fields::new());
    let fut = handle(req, None).map_err(|code| reason(&code))?;
    let resp = wait(fut)?;
    Ok(resp.status())
}

/// A host of exactly `len` bytes (at least the nonce and the suffix): the
/// nonce first, so a host cut to the audit's 253 bytes still names this run,
/// then labels of at most 60 bytes, then `.example`.
fn long_host(len: usize, nonce: &str, k: usize) -> String {
    let head = format!("{nonce}-h{k}-");
    let suffix = ".example";
    let fill = len.saturating_sub(head.len() + suffix.len());
    let mut host = head;
    let mut label = host.len();
    for _ in 0..fill {
        if label >= 60 {
            host.push('.');
            label = 0;
        } else {
            host.push('a');
            label += 1;
        }
    }
    if host.ends_with('.') {
        host.pop();
        host.push('a');
    }
    host.push_str(suffix);
    host
}

fn body16(url: &str) {
    let target = parse_url(url).expect("body16: url");
    let headers = Fields::from_list(&[
        ("content-type".to_string(), b"application/octet-stream".to_vec()),
        ("content-length".to_string(), b"65536".to_vec()),
    ])
    .expect("headers");
    let req = request(&target, Method::Post, headers);
    let body = req.body().expect("body");
    let out = body.write().expect("body stream");
    let chunk = [b'a'; 4096];
    for i in 0..16 {
        if let Err(e) = out.blocking_write_and_flush(&chunk) {
            println!("write_phase=failed writes={i} error={e:?}");
            return;
        }
    }
    println!("write_phase=done writes=16");
    let fut = match handle(req, None) {
        Ok(fut) => fut,
        Err(code) => {
            println!("post_error={}", reason(&code));
            return;
        }
    };
    drop(out);
    if let Err(code) = OutgoingBody::finish(body, None) {
        println!("post_error=finish {}", reason(&code));
        return;
    }
    match wait(fut) {
        Err(why) => println!("post_error={why}"),
        Ok(resp) => {
            let status = resp.status();
            let mut longest = 0usize;
            let mut run = 0usize;
            if let Ok(incoming) = resp.consume() {
                if let Ok(stream) = incoming.stream() {
                    let mut total = 0usize;
                    while total < 1 << 20 {
                        match stream.blocking_read(64 * 1024) {
                            Ok(bytes) => {
                                total += bytes.len();
                                for b in bytes {
                                    if b == b'a' {
                                        run += 1;
                                        longest = longest.max(run);
                                    } else {
                                        run = 0;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            println!("post_status={status} echoed={longest}");
        }
    }
}

fn fields(n: usize) {
    let list: Vec<(String, Vec<u8>)> = (0..n).map(|i| (format!("x-{i:05}"), b"v".to_vec())).collect();
    match Fields::from_list(&list) {
        Ok(f) => println!("fields_ok entries={}", f.entries().len()),
        Err(e) => println!("fields_refused={e:?}"),
    }
}

fn flood(requests: usize, hosts: usize, nonce: &str) {
    let hosts: Vec<Target> = (0..hosts.max(1))
        .map(|k| Target { scheme: Scheme::Https, authority: long_host(300, nonce, k), path: "/".into() })
        .collect();
    let (mut refused, mut answered) = (0usize, 0usize);
    let mut first = String::new();
    for i in 0..requests {
        match get(&hosts[i % hosts.len()]) {
            Ok(_) => answered += 1,
            Err(why) => {
                refused += 1;
                if first.is_empty() {
                    first = why;
                }
            }
        }
    }
    println!("flood requests={requests} refused={refused} answered={answered} first={first}");
}

/// Bodies never sent: each written as far as `check-write` lets it, all kept
/// alive. The bytes a body accepts are held in the worker, outside the
/// guest's memory, until the run ends.
fn unsent(bodies: usize) {
    let buf = vec![b'a'; 16 << 20];
    let target = Target { scheme: Scheme::Http, authority: "unsent.invalid".into(), path: "/".into() };
    let mut kept: Vec<(OutputStream, OutgoingBody, OutgoingRequest)> = Vec::with_capacity(bodies);
    let (mut accepted, mut writes, mut full, mut small, mut per_body_max) = (0u64, 0u64, 0usize, 0usize, 0u64);
    let (mut grant_first, mut grant_last) = (0u64, 0u64);
    for i in 0..bodies {
        let req = request(&target, Method::Post, Fields::new());
        let body = req.body().expect("body");
        let out = body.write().expect("body stream");
        let mut this = 0u64;
        let mut grant = None;
        loop {
            let n = match out.check_write() {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    println!("unsent check_write_error={e:?} body={i}");
                    break;
                }
            };
            grant.get_or_insert(n);
            let len = (n as usize).min(buf.len());
            if let Err(e) = out.write(&buf[..len]) {
                println!("unsent write_error={e:?} body={i}");
                break;
            }
            this += len as u64;
            writes += 1;
        }
        let g = grant.unwrap_or(0);
        if i == 0 {
            grant_first = g;
        }
        grant_last = g;
        if g >= 1 << 20 {
            full += 1;
        } else {
            small += 1;
        }
        accepted += this;
        per_body_max = per_body_max.max(this);
        kept.push((out, body, req));
    }
    println!(
        "unsent bodies={} accepted={accepted} writes={writes} full={full} small={small} grant_first={grant_first} grant_last={grant_last} per_body_max={per_body_max}",
        kept.len()
    );
    let _ = std::io::stdout().flush();
    // Every resource stays alive until the run ends: the worker drops them
    // with the store.
    std::mem::forget(kept);
}

/// `n` resources made and kept: each a `fields`, one entry of the run's table.
fn resources(n: usize) {
    let mut kept = Vec::with_capacity(n);
    for _ in 0..n {
        kept.push(Fields::new());
        if kept.len() >= 950 {
            eprint!("{} ", kept.len());
        }
    }
    println!("resources_ok held={}", kept.len());
    let _ = std::io::stdout().flush();
    std::mem::forget(kept);
}

/// One `fields` resource grown by appends to one name.
fn header(values: usize, len: usize) {
    let fields = Fields::new();
    let value = vec![b'a'; len];
    for i in 0..values {
        if let Err(e) = fields.append("x-big", &value) {
            println!("header_refused={e:?} at={i}");
            return;
        }
        if i + 1 >= 55 {
            eprint!("appended={} ", i + 1);
        }
    }
    // As wasmtime-wasi-http counts a `fields`: the name's bytes and a
    // `HeaderName` (32 B) once, each value's bytes and a `HeaderValue` (40 B).
    let counted = "x-big".len() + 32 + values * (len + 40);
    println!("header_ok values={} counted={counted}", fields.get("x-big").len());
}

/// One large upload, sent as a client that streams it would: the request is
/// handed over first, then the body is written in the grants `check-write`
/// gives, waiting for room whenever it gives none.
fn upload(url: &str, bytes: usize) {
    let target = parse_url(url).expect("upload: url");
    let headers = Fields::from_list(&[
        ("content-type".to_string(), b"application/octet-stream".to_vec()),
        ("content-length".to_string(), bytes.to_string().into_bytes()),
    ])
    .expect("headers");
    let req = request(&target, Method::Post, headers);
    let body = req.body().expect("body");
    let out = body.write().expect("body stream");
    let fut = match handle(req, None) {
        Ok(fut) => fut,
        Err(code) => {
            println!("upload_error=handle {} sent=0", reason(&code));
            return;
        }
    };
    let buf = vec![b'a'; 1 << 20];
    let (mut sent, mut writes, mut grant_max) = (0usize, 0u64, 0u64);
    while sent < bytes {
        let n = match out.check_write() {
            Ok(0) => {
                out.subscribe().block();
                continue;
            }
            Ok(n) => n,
            Err(e) => {
                println!("upload_error=check_write {e:?} sent={sent}");
                return;
            }
        };
        grant_max = grant_max.max(n);
        let len = (n as usize).min(buf.len()).min(bytes - sent);
        if let Err(e) = out.write(&buf[..len]) {
            println!("upload_error=write {e:?} sent={sent}");
            return;
        }
        sent += len;
        writes += 1;
    }
    if let Err(e) = out.blocking_flush() {
        println!("upload_error=flush {e:?} sent={sent}");
        return;
    }
    drop(out);
    if let Err(code) = OutgoingBody::finish(body, None) {
        println!("upload_error=finish {} sent={sent}", reason(&code));
        return;
    }
    match wait(fut) {
        Ok(resp) => println!("upload sent={sent} writes={writes} grant_max={grant_max} status={}", resp.status()),
        Err(why) => println!("upload_error=response {why} sent={sent}"),
    }
}

/// `mib` MiB of the guest's own memory touched, one write a page, kept to the
/// end; then the bodies of `unsent` on top of it.
fn worst(mib: usize, bodies: usize) {
    let mut held: Vec<Vec<u8>> = Vec::with_capacity(mib);
    for i in 0..mib {
        let mut block: Vec<u8> = Vec::new();
        if block.try_reserve_exact(1 << 20).is_err() {
            println!("worst refused_at_mib={i}");
            let _ = std::io::stdout().flush();
            break;
        }
        block.resize(1 << 20, 0);
        for page in (0..block.len()).step_by(4096) {
            block[page] = 1;
        }
        held.push(block);
    }
    println!("worst touched_mib={}", held.len());
    let _ = std::io::stdout().flush();
    unsent(bodies);
    std::mem::forget(held);
}
