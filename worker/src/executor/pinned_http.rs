//! Outgoing guest HTTP, connected to the address that was checked.
//!
//! The SSRF filter decides on the addresses a name resolves to. The connection
//! must then go to one of exactly those addresses: a send that resolved the
//! name again could reach a different address than the one the filter passed.
//! So the name is resolved once, every address is checked, and the TCP
//! connection is opened to the checked one. TLS still verifies the certificate
//! against the host name the guest asked for, and the request keeps its `Host`
//! header, so the far side sees an ordinary request.
//!
//! The rest follows `wasmtime_wasi_http::types::default_send_request_handler`
//! (36.0.20): same TLS roots, same HTTP/1 handshake, same timeouts and errors,
//! with one difference: hyper's read buffer is exactly
//! [`MAX_RESPONSE_HEAD_BYTES`], so a larger response head is refused while it
//! is parsed and no connection holds more than that in its buffer.

use std::net::SocketAddr;

use http_body_util::BodyExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use wasmtime_wasi_http::bindings::http::types::ErrorCode;
use wasmtime_wasi_http::body::HyperOutgoingBody;
use wasmtime_wasi_http::io::TokioIo;
use wasmtime_wasi_http::types::{IncomingResponse, OutgoingRequestConfig};

/// The largest response head (status line and headers) a guest's request
/// accepts, and the size of each connection's read buffer. Hyper's adaptive
/// buffer otherwise grows to about 400 KB a connection and admits a head as
/// large, held in the worker for as long as the guest keeps the response.
pub(crate) const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;

/// The HTTP/1 client of every request, with a read buffer of exactly
/// [`MAX_RESPONSE_HEAD_BYTES`]. Exact, not `max_buf_size`: a read fills the
/// buffer's spare capacity, which can exceed `max_buf_size` once the buffer has
/// grown, so a larger head would get through. An exact buffer never grows.
///
/// Writes are queued (`writev`): hyper keeps each write of a body as it comes
/// and writes them out in order, never copying one. Left to choose, hyper picks
/// by what the IO reports; pinning the queued strategy keeps the worker's count
/// of what a body holds (`wasi_p2::body_worst_bytes`) independent of that. The
/// TLS layer's own outgoing buffer (rustls, about 64 KiB a connection) is apart
/// from that count.
fn http1() -> hyper::client::conn::http1::Builder {
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.read_buf_exact_size(Some(MAX_RESPONSE_HEAD_BYTES));
    builder.writev(true);
    builder
}

/// A hyper error as the guest sees it: a response head that does not fit the
/// read buffer is `HTTP-response-header-section-size`; every other error
/// converts as it does upstream.
fn response_error(err: hyper::Error) -> ErrorCode {
    if err.is_parse_too_large() {
        tracing::warn!("response head exceeds {MAX_RESPONSE_HEAD_BYTES} bytes");
        ErrorCode::HttpResponseHeaderSectionSize(None)
    } else {
        wasmtime_wasi_http::hyper_request_error(err)
    }
}

/// Send `request` over a connection to the first of `addrs` that answers —
/// all of them already checked, none resolved again — verifying TLS against
/// `host`. `held` is what the connection keeps until it ends — the run's permit
/// for one open connection and the share of the request's body — and is
/// dropped with the request when no connection is made.
pub(crate) async fn send_to(
    mut request: hyper::Request<HyperOutgoingBody>,
    OutgoingRequestConfig {
        use_tls,
        connect_timeout,
        first_byte_timeout,
        between_bytes_timeout,
    }: OutgoingRequestConfig,
    host: &str,
    addrs: &[SocketAddr],
    held: impl Send + 'static,
) -> Result<IncomingResponse, ErrorCode> {
    let mut last = ErrorCode::ConnectionRefused;
    let mut connected = None;
    for addr in addrs {
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                connected = Some(stream);
                break;
            }
            Ok(Err(_)) => last = ErrorCode::ConnectionRefused,
            Err(_) => last = ErrorCode::ConnectionTimeout,
        }
    }
    let tcp_stream = connected.ok_or(last)?;

    let (mut sender, worker) = if use_tls {
        use rustls::pki_types::ServerName;

        let root_cert_store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.into(),
        };
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| ErrorCode::TlsProtocolError)?
        .with_root_certificates(root_cert_store)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        // An IPv6 literal arrives bracketed in the URI; a server name has none.
        let name = host.trim_start_matches('[').trim_end_matches(']');
        let domain = ServerName::try_from(name)
            .map_err(|_| ErrorCode::DnsError(wasmtime_wasi_http::bindings::http::types::DnsErrorPayload {
                rcode: Some("invalid dns name".to_string()),
                info_code: Some(0),
            }))?
            .to_owned();
        let stream = connector
            .connect(domain, tcp_stream)
            .await
            .map_err(|_| ErrorCode::TlsProtocolError)?;

        let (sender, conn) = timeout(
            connect_timeout,
            http1().handshake(TokioIo::new(stream)),
        )
        .await
        .map_err(|_| ErrorCode::ConnectionTimeout)?
        .map_err(wasmtime_wasi_http::hyper_request_error)?;
        let worker = wasmtime_wasi::runtime::spawn(async move {
            let _held = held;
            if let Err(e) = conn.await {
                tracing::warn!("dropping error {e}");
            }
        });
        (sender, worker)
    } else {
        let (sender, conn) = timeout(
            connect_timeout,
            http1().handshake(TokioIo::new(tcp_stream)),
        )
        .await
        .map_err(|_| ErrorCode::ConnectionTimeout)?
        .map_err(wasmtime_wasi_http::hyper_request_error)?;
        let worker = wasmtime_wasi::runtime::spawn(async move {
            let _held = held;
            if let Err(e) = conn.await {
                tracing::warn!("dropping error {e}");
            }
        });
        (sender, worker)
    };

    // The request carries scheme and authority; on the wire to an origin
    // server only the path and query go in the request line.
    *request.uri_mut() = hyper::Uri::builder()
        .path_and_query(
            request
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/"),
        )
        .build()
        .map_err(|_| ErrorCode::HttpRequestUriInvalid)?;

    let resp = timeout(first_byte_timeout, sender.send_request(request))
        .await
        .map_err(|_| ErrorCode::ConnectionReadTimeout)?
        .map_err(response_error)?
        .map(|body| body.map_err(wasmtime_wasi_http::hyper_request_error).boxed());

    Ok(IncomingResponse {
        resp,
        worker: Some(worker),
        between_bytes_timeout,
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use http_body_util::BodyExt;
    use wasmtime_wasi_http::body::HyperOutgoingBody;
    use wasmtime_wasi_http::types::OutgoingRequestConfig;

    /// A server on 127.0.0.1 that answers every request with a head of
    /// `header_len` bytes of one header's value and an empty body. Returns its
    /// address.
    async fn big_head_server(header_len: usize) -> SocketAddr {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = format!(
            "HTTP/1.1 200 OK\r\nx-big: {}\r\ncontent-length: 0\r\n\r\n",
            "a".repeat(header_len)
        )
        .into_bytes();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let _ = stream.write_all(&answer).await;
                    let mut rest = [0_u8; 64];
                    while stream.read(&mut rest).await.unwrap_or(0) > 0 {}
                });
            }
        });
        addr
    }

    fn get(addr: SocketAddr) -> hyper::Request<HyperOutgoingBody> {
        let body = http_body_util::Empty::<hyper::body::Bytes>::new().map_err(|e| match e {}).boxed();
        hyper::Request::builder()
            .uri(format!("http://{addr}/"))
            .header(hyper::header::HOST, addr.to_string())
            .body(body)
            .unwrap()
    }

    fn plain() -> OutgoingRequestConfig {
        OutgoingRequestConfig {
            use_tls: false,
            connect_timeout: Duration::from_secs(5),
            first_byte_timeout: Duration::from_secs(5),
            between_bytes_timeout: Duration::from_secs(5),
        }
    }

    /// A permit of its own, for a request that shares no run.
    fn slot() -> tokio::sync::OwnedSemaphorePermit {
        std::sync::Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned().unwrap()
    }

    /// The head around the header's value: the status line, `x-big: `,
    /// `content-length: 0` and the CRLFs.
    const FRAMING: usize = "HTTP/1.1 200 OK\r\nx-big: \r\ncontent-length: 0\r\n\r\n".len();

    /// A head of exactly [`super::MAX_RESPONSE_HEAD_BYTES`] is accepted and one
    /// byte more is refused while it is parsed, as
    /// `HTTP-response-header-section-size`.
    #[tokio::test]
    async fn a_response_head_over_the_limit_is_refused_by_the_parser() {
        use wasmtime_wasi_http::bindings::http::types::ErrorCode;
        let at = big_head_server(super::MAX_RESPONSE_HEAD_BYTES - FRAMING).await;
        let response = super::send_to(get(at), plain(), "127.0.0.1", &[at], slot()).await.expect("a head of the limit");
        assert_eq!(response.resp.status(), 200);

        let over = big_head_server(super::MAX_RESPONSE_HEAD_BYTES - FRAMING + 1).await;
        let result = super::send_to(get(over), plain(), "127.0.0.1", &[over], slot()).await;
        assert!(
            matches!(result, Err(ErrorCode::HttpResponseHeaderSectionSize(None))),
            "{:?}",
            result.map(|r| r.resp.status())
        );
    }

    /// The run's permit for a connection is held while the connection is open
    /// and given back when it ends.
    #[tokio::test]
    async fn a_connection_holds_its_slot_until_it_ends() {
        let addr = big_head_server(10).await;
        let connections = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let slot = connections.clone().try_acquire_owned().unwrap();
        let response = super::send_to(get(addr), plain(), "127.0.0.1", &[addr], slot).await.expect("sent");
        assert_eq!(connections.available_permits(), 0, "held while the connection is open");
        let worker = response.worker.expect("the connection's task");
        drop(response.resp);
        worker.await;
        assert_eq!(connections.available_permits(), 1, "given back when it ends");
    }

    /// This process's resident memory, from `ps`.
    fn rss_bytes() -> usize {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .expect("ps");
        String::from_utf8_lossy(&out.stdout).trim().parse::<usize>().expect("rss in KiB") * 1024
    }

    /// Measures what holding responses costs the worker: 200 responses kept,
    /// with a 400 KB head and with a 60 KB one. Prints how many were accepted
    /// and how much resident memory grew.
    /// `cargo test -- --ignored --nocapture holding_large_response_heads`
    #[tokio::test]
    #[ignore]
    async fn holding_large_response_heads_measured() {
        for header_len in [400_000, 60_000] {
            let addr = big_head_server(header_len).await;
            let before = rss_bytes();
            let mut held = Vec::new();
            let mut refused = 0;
            for _ in 0..200 {
                match super::send_to(get(addr), plain(), "127.0.0.1", &[addr], slot()).await {
                    Ok(sent) => held.push(sent),
                    Err(_) => refused += 1,
                }
            }
            let after = rss_bytes();
            println!(
                "MEASURED head={header_len} accepted={} refused={} rss_growth_mb={:.1}",
                held.len(),
                refused,
                (after.saturating_sub(before)) as f64 / 1_048_576.0
            );
        }
    }

    /// Live: a real HTTPS request over a connection to the checked address,
    /// with TLS verified against the host name. Needs the internet.
    /// `cargo test -- --ignored https_to_the_checked_address`
    #[tokio::test]
    #[ignore]
    async fn https_to_the_checked_address_verifies_the_host_name() {
        use http_body_util::BodyExt;
        use std::time::Duration;
        use wasmtime_wasi_http::types::OutgoingRequestConfig;

        let host = "example.com";
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 443)).await.unwrap().collect();
        let addrs = crate::net_guard::checked_addresses(addrs).expect("example.com is public");
        let body = http_body_util::Empty::<hyper::body::Bytes>::new().map_err(|e| match e {}).boxed();
        let request = hyper::Request::builder()
            .uri(format!("https://{host}/"))
            .header(hyper::header::HOST, host)
            .body(body)
            .unwrap();
        let config = OutgoingRequestConfig {
            use_tls: true,
            connect_timeout: Duration::from_secs(10),
            first_byte_timeout: Duration::from_secs(10),
            between_bytes_timeout: Duration::from_secs(10),
        };
        let resp = super::send_to(request, config, host, &addrs, slot()).await.expect("request succeeds");
        assert!(resp.resp.status().is_success(), "status {}", resp.resp.status());
    }
}
