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
//! TLS roots, same HTTP/1 handshake, same timeouts and errors.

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

/// What a guest's request gets for a timeout it did not set: the crate's own
/// default. The run's own deadline bounds every request well before it.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

trait Stream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}
impl<T> Stream for T where T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

/// Send `request` over a connection to the first of `addrs` that answers —
/// all of them already checked, none resolved again — verifying TLS against
/// `host`.
pub(crate) async fn send_to(
    mut request: hyper::Request<WasiBody>,
    options: Option<RequestOptions>,
    host: &str,
    addrs: &[SocketAddr],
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
        hyper::client::conn::http1::Builder::new()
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
            .map_err(Error::from)?;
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
                Err(err) => Poll::Ready(Err(Error::from(err))),
            }
        }
    })
    .await?;

    let io = async move {
        let Some(conn) = conn.take() else { return Ok(()) };
        match conn.await {
            Ok(()) => Ok(()),
            Err(err) if err.is_timeout() => Err(Error::HttpResponseTimeout),
            Err(err) => Err(err.into()),
        }
    };
    Ok((response.map(BodyExt::boxed_unsync), Box::new(io)))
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
    use super::*;

    #[test]
    fn tls_verifies_against_the_name_or_the_ip_literal() {
        use rustls::pki_types::ServerName;
        assert_eq!(server_name("example.com").unwrap(), ServerName::try_from("example.com").unwrap());
        assert_eq!(server_name("[::1]").unwrap(), ServerName::from(IpAddr::from(std::net::Ipv6Addr::LOCALHOST)));
        assert_eq!(server_name("1.2.3.4").unwrap(), ServerName::from(IpAddr::from([1, 2, 3, 4])));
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
        let (response, _io) = send_to(request, None, host, &addrs).await.expect("request succeeds");
        assert!(response.status().is_success(), "status {}", response.status());
    }
}
