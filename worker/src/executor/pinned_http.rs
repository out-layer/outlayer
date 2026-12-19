//! Outgoing guest HTTP, connected to the address that was checked.
//!
//! The SSRF filter decides on the addresses a name resolves to. The connection
//! must then go to one of exactly those addresses: a send that resolved the
//! name again could reach a different address than the one the filter passed
//! (DNS rebinding). So the name is resolved once, every address is checked,
//! and the TCP connection is opened to a checked one. TLS still verifies the
//! certificate against the host name the guest asked for, and the request
//! keeps its `Host` header, so the far side sees an ordinary request.
//!
//! The rest follows `wasmtime_wasi_http::default_send_request` (51.0.1): same
//! TLS roots, same HTTP/1 handshake, same timeouts and errors, with one
//! difference: hyper's read buffer is exactly [`MAX_RESPONSE_HEAD_BYTES`], so a
//! larger response head is refused while it is parsed and no connection holds
//! more than that in its buffer.

use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use wasmtime_wasi_http::io::TokioIo;
use wasmtime_wasi_http::{Error, RequestOptions, WasiBody};

/// A response and the future that drives its connection to the end.
pub(crate) type Sent = (
    hyper::Response<WasiBody>,
    Box<dyn Future<Output = Result<(), Error>> + Send>,
);

/// The largest response head (status line and headers) a guest's request
/// accepts, and the size of each connection's read buffer. Hyper's adaptive
/// buffer otherwise grows to about 400 KB a connection and admits a head as
/// large, held in the worker for as long as the guest keeps the response.
pub(crate) const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;

/// What a guest's request gets for a timeout it did not set: the crate's own
/// default. The run's own deadline bounds every request well before it.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

trait Stream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}
impl<T> Stream for T where T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

/// Send `request` over a connection to the first of `addrs` that answers —
/// all of them already checked, none resolved again — verifying TLS against
/// `host`. `held` is what the connection keeps until it ends — the run's permit
/// for one open connection and the share of the request's body — and is
/// dropped with the request when no connection is made.
pub(crate) async fn send_to(
    mut request: hyper::Request<WasiBody>,
    options: Option<RequestOptions>,
    host: &str,
    addrs: &[SocketAddr],
    held: impl Send + 'static,
) -> Result<Sent, Error> {
    let use_tls = request.uri().scheme() == Some(&hyper::http::uri::Scheme::HTTPS);
    let connect_timeout = options.and_then(|o| o.connect_timeout).unwrap_or(DEFAULT_TIMEOUT);
    let first_byte_timeout = options.and_then(|o| o.first_byte_timeout).unwrap_or(DEFAULT_TIMEOUT);
    let between_bytes_timeout = options
        .and_then(|o| o.between_bytes_timeout)
        .unwrap_or(DEFAULT_TIMEOUT)
        // Tokio panics on a zero `interval`.
        .max(Duration::from_nanos(1));

    // `connect_timeout` covers everything up to a usable connection: the TCP
    // connect, the TLS handshake and the HTTP handshake.
    let connect = async {
        let mut last = None;
        let mut connected = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let tcp = match connected {
            Some(stream) => stream,
            None => return Err(last.map_or(Error::ConnectionRefused, Error::Connect)),
        };
        let stream: Box<dyn Stream> = if use_tls {
            let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.into() };
            // The provider is named: the tree carries more than one, and a
            // bare `ClientConfig::builder()` panics when it cannot pick.
            let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::TlsProtocolError)?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
            let tls = connector.connect(server_name(host)?, tcp).await.map_err(Error::Tls)?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        // Exact, not `max_buf_size`: a read fills the buffer's spare capacity,
        // which can exceed `max_buf_size` once the buffer has grown, so a
        // larger head would get through. An exact buffer never grows.
        //
        // Writes are queued (`writev`): hyper keeps each write of a body as it
        // comes and writes them out in order, never copying one. Left to
        // choose, hyper picks by what the IO reports; pinning the queued
        // strategy keeps the worker's count of what a body holds
        // (`guest_http::body_worst_bytes`) independent of that. The TLS
        // layer's own outgoing buffer (rustls, about 64 KiB a connection) is
        // apart from that count.
        hyper::client::conn::http1::Builder::new()
            .read_buf_exact_size(Some(MAX_RESPONSE_HEAD_BYTES))
            .writev(true)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(Error::from)
    };
    let (mut sender, conn) = tokio::time::timeout(connect_timeout, connect)
        .await
        .map_err(|_| Error::ConnectionTimeout)??;

    // The request carries scheme and authority; on the wire to an origin
    // server only the path and query go in the request line.
    *request.uri_mut() = hyper::Uri::builder()
        .path_and_query(request.uri().path_and_query().map_or("/", |p| p.as_str()))
        .build()
        .map_err(|_| Error::HttpRequestUriInvalid)?;

    let send = async move {
        let response = tokio::time::timeout(first_byte_timeout, sender.send_request(request))
            .await
            .map_err(|_| Error::ConnectionReadTimeout)?
            .map_err(response_error)?;
        let mut timeout = tokio::time::interval(between_bytes_timeout);
        timeout.reset();
        Ok::<_, Error>(response.map(|incoming| Timed { incoming, timeout }))
    };
    let mut send = pin!(send);
    let mut conn = Some(conn);
    // Wait for the response while driving the connection's I/O.
    let response = poll_fn(|cx| match send.as_mut().poll(cx) {
        Poll::Ready(result) => Poll::Ready(result),
        Poll::Pending => {
            let Some(fut) = conn.as_mut() else { return Poll::Pending };
            let done = ready!(Pin::new(fut).poll(cx));
            conn = None;
            match done {
                Ok(()) => send.as_mut().poll(cx),
                Err(err) => Poll::Ready(Err(response_error(err))),
            }
        }
    })
    .await?;

    let io = async move {
        let _held = held;
        let Some(conn) = conn.take() else { return Ok(()) };
        match conn.await {
            Ok(()) => Ok(()),
            Err(err) if err.is_timeout() => Err(Error::HttpResponseTimeout),
            Err(err) => Err(err.into()),
        }
    };
    Ok((response.map(BodyExt::boxed_unsync), Box::new(io)))
}

/// A hyper error as the guest sees it: a response head that does not fit the
/// read buffer is `HTTP-response-header-section-size`; every other error
/// converts as it does upstream.
fn response_error(err: hyper::Error) -> Error {
    if err.is_parse_too_large() {
        tracing::warn!("response head exceeds {MAX_RESPONSE_HEAD_BYTES} bytes");
        Error::HttpResponseHeaderSectionSize(None)
    } else {
        Error::from(err)
    }
}

/// The name TLS verifies the certificate against: the host the guest asked
/// for, or its IP literal (bracketed in a URI when IPv6).
fn server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, Error> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(rustls::pki_types::ServerName::from(ip));
    }
    Ok(rustls::pki_types::ServerName::try_from(bare)?.to_owned())
}

/// A response body that fails when the next frame takes longer than the
/// guest's between-bytes timeout.
struct Timed {
    incoming: Incoming,
    timeout: tokio::time::Interval,
}

impl Body for Timed {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        match Pin::new(&mut self.incoming).poll_frame(cx) {
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(err))) if err.is_timeout() => Poll::Ready(Some(Err(Error::HttpResponseTimeout))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(Error::from(err)))),
            Poll::Ready(Some(Ok(frame))) => {
                self.timeout.reset();
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Pending => {
                ready!(self.timeout.poll_tick(cx));
                Poll::Ready(Some(Err(Error::ConnectionReadTimeout)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.incoming.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.incoming.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn tls_verifies_against_the_name_or_the_ip_literal() {
        use rustls::pki_types::ServerName;
        assert_eq!(server_name("example.com").unwrap(), ServerName::try_from("example.com").unwrap());
        assert_eq!(server_name("[::1]").unwrap(), ServerName::from(IpAddr::from(std::net::Ipv6Addr::LOCALHOST)));
        assert_eq!(server_name("1.2.3.4").unwrap(), ServerName::from(IpAddr::from([1, 2, 3, 4])));
    }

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

    fn get(addr: SocketAddr) -> hyper::Request<WasiBody> {
        let body = http_body_util::Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync();
        hyper::Request::builder()
            .uri(format!("http://{addr}/"))
            .header(hyper::header::HOST, addr.to_string())
            .body(body)
            .unwrap()
    }

    /// A permit of its own, for a request that shares no run.
    fn slot() -> tokio::sync::OwnedSemaphorePermit {
        Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned().unwrap()
    }

    /// The head around the header's value: the status line, `x-big: `,
    /// `content-length: 0` and the CRLFs.
    const FRAMING: usize = "HTTP/1.1 200 OK\r\nx-big: \r\ncontent-length: 0\r\n\r\n".len();

    /// A head of exactly [`MAX_RESPONSE_HEAD_BYTES`] is accepted and one byte
    /// more is refused while it is parsed, as `HTTP-response-header-section-size`.
    #[tokio::test]
    async fn a_response_head_over_the_limit_is_refused_by_the_parser() {
        let at = big_head_server(MAX_RESPONSE_HEAD_BYTES - FRAMING).await;
        let (response, _io) = send_to(get(at), None, "127.0.0.1", &[at], slot()).await.expect("a head of the limit");
        assert_eq!(response.status(), 200);

        let over = big_head_server(MAX_RESPONSE_HEAD_BYTES - FRAMING + 1).await;
        let result = send_to(get(over), None, "127.0.0.1", &[over], slot()).await;
        assert!(matches!(result, Err(Error::HttpResponseHeaderSectionSize(None))), "{:?}", result.map(|(r, _)| r.status()));
    }

    /// The run's permit for a connection is held while the connection is open
    /// and given back when it ends.
    #[tokio::test]
    async fn a_connection_holds_its_slot_until_it_ends() {
        let addr = big_head_server(10).await;
        let connections = Arc::new(tokio::sync::Semaphore::new(1));
        let slot = connections.clone().try_acquire_owned().unwrap();
        let (response, io) = send_to(get(addr), None, "127.0.0.1", &[addr], slot).await.expect("sent");
        assert_eq!(connections.available_permits(), 0, "held while the connection is open");
        drop(response);
        Pin::from(io).await.expect("the connection ends cleanly");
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
                match send_to(get(addr), None, "127.0.0.1", &[addr], slot()).await {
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
        let host = "example.com";
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 443)).await.unwrap().collect();
        let addrs = crate::net_guard::checked_addresses(addrs).expect("example.com is public");
        let body = http_body_util::Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync();
        let request = hyper::Request::builder()
            .uri(format!("https://{host}/"))
            .header(hyper::header::HOST, host)
            .body(body)
            .unwrap();
        let (response, _io) = send_to(request, None, host, &addrs, slot()).await.expect("request succeeds");
        assert!(response.status().is_success(), "status {}", response.status());
    }
}
