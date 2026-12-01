use std::pin::Pin;
use std::task::{Context, Poll};

use futures::Stream;
use http::{Request, Response, Uri};
use opendal::{Buffer, Error, HttpBody, HttpTransport, HttpTransporter, Result};
use opendal_http_transport_reqwest::ReqwestTransport;

use crate::util::new_reqwest_client_builder;

/// Build an HTTP transport with a custom user agent (helps with monitoring on
/// the server side).
pub(super) fn new_http_transport() -> reqwest::Result<HttpTransporter> {
    let user_agent = format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    let client = new_reqwest_client_builder()?
        .user_agent(user_agent)
        .build()?;
    Ok(HttpTransporter::new(RedactedUrlTransport(
        ReqwestTransport::new(client),
    )))
}

/// Drops the query string from the errors of an inner transport, from `fetch` and from the body
/// it returns. Signed URLs (Azure SAS tokens, GCS and Azure signatures) carry their secret there,
/// and opendal puts the full URL in the error context, so the secret reaches the logs.
struct RedactedUrlTransport<T>(T);

impl<T: HttpTransport> HttpTransport for RedactedUrlTransport<T> {
    async fn fetch(&self, req: Request<Buffer>) -> Result<Response<HttpBody>> {
        let url = req.uri().to_string();
        let response = self
            .0
            .fetch(req)
            .await
            .map_err(|err| redact(&err, &url, "http::fetch"))?;
        let (mut parts, body) = response.into_parts();
        // Services quote this one in the errors they build from an HTTP status.
        if let Some(uri) = parts.extensions.remove::<Uri>()
            && let Ok(clean) = without_query(&uri.to_string()).parse::<Uri>()
        {
            parts.extensions.insert(clean);
        }
        let body = body.map_inner(|stream| Box::new(RedactedStream { inner: stream, url }));
        Ok(Response::from_parts(parts, body))
    }
}

/// A body stream whose errors are redacted. opendal reads it after `fetch` has returned.
struct RedactedStream {
    inner: Box<dyn Stream<Item = Result<Buffer>> + Send + Sync + Unpin>,
    url: String,
}

impl Stream for RedactedStream {
    type Item = Result<Buffer>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(Some(Err(err))) => {
                Poll::Ready(Some(Err(redact(&err, &this.url, "http::read"))))
            }
            other => other,
        }
    }
}

/// `err` with the query string of `url` removed from its message, its context and every error
/// under it. The chain is kept: a refused connection or a TLS failure is what a reader needs.
fn redact(err: &Error, url: &str, operation: &'static str) -> Error {
    let clean = without_query(url);
    let mut redacted = Error::new(err.kind(), err.message().replace(url, clean))
        .with_operation(operation)
        .with_context("url", clean)
        .with_temporary(err.is_temporary())
        .with_persistent(err.is_persistent());
    if let Some(source) = std::error::Error::source(err) {
        let chain = error_chain(source).replace(url, clean);
        redacted = redacted.set_source(anyhow::anyhow!("{chain}"));
    }
    redacted
}

/// The message of `err` and of each error under it, joined the way anyhow prints a chain.
fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(next) = source {
        text.push_str(": ");
        text.push_str(&next.to_string());
        source = next.source();
    }
    text
}

fn without_query(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    const SECRET_URL: &str = "https://x.blob.core.windows.net/c?sig=SECRET";
    const CLEAN_URL: &str = "https://x.blob.core.windows.net/c";

    /// Fails the way opendal's reqwest transport does: the full URL goes into the error context.
    struct FailingTransport;

    impl HttpTransport for FailingTransport {
        async fn fetch(&self, req: Request<Buffer>) -> Result<Response<HttpBody>> {
            Err(
                Error::new(opendal::ErrorKind::Unexpected, "send http request")
                    .with_operation("reqwest::send")
                    .with_context("url", req.uri().to_string()),
            )
        }
    }

    /// Succeeds, and then the body fails mid-read with the URL in its message.
    struct BodyFailingTransport;

    impl HttpTransport for BodyFailingTransport {
        async fn fetch(&self, _req: Request<Buffer>) -> Result<Response<HttpBody>> {
            let failure = Error::new(
                opendal::ErrorKind::Unexpected,
                format!("read data from http response for {SECRET_URL}"),
            )
            .with_context("url", SECRET_URL);
            let stream =
                futures::stream::iter(vec![Ok(Buffer::from(b"partial".to_vec())), Err(failure)]);
            Ok(Response::new(HttpBody::new(stream, None)))
        }
    }

    /// Succeeds, and records the full URL in the response like opendal's reqwest transport.
    struct UriRecordingTransport;

    impl HttpTransport for UriRecordingTransport {
        async fn fetch(&self, req: Request<Buffer>) -> Result<Response<HttpBody>> {
            let mut response = Response::new(HttpBody::new(futures::stream::empty(), None));
            response.extensions_mut().insert(req.uri().clone());
            Ok(response)
        }
    }

    /// A refused connection, the error a reqwest failure carries as its source.
    #[derive(Debug)]
    struct Refused;

    impl std::fmt::Display for Refused {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("connection refused")
        }
    }

    impl std::error::Error for Refused {}

    /// The request failure, which names the URL and has the refusal under it.
    #[derive(Debug)]
    struct SendFailed {
        source: Refused,
    }

    impl std::fmt::Display for SendFailed {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "error sending request for url ({SECRET_URL})")
        }
    }

    impl std::error::Error for SendFailed {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.source)
        }
    }

    /// Fails with a source chain whose top message names the URL.
    struct NestedSourceTransport;

    impl HttpTransport for NestedSourceTransport {
        async fn fetch(&self, req: Request<Buffer>) -> Result<Response<HttpBody>> {
            Err(
                Error::new(opendal::ErrorKind::Unexpected, "send http request")
                    .with_context("url", req.uri().to_string())
                    .set_source(anyhow::Error::new(SendFailed { source: Refused })),
            )
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Runtime::new().unwrap().block_on(future)
    }

    #[test]
    fn transport_errors_do_not_show_the_query_string() {
        let transport = RedactedUrlTransport(FailingTransport);
        let req = Request::get(SECRET_URL).body(Buffer::new()).unwrap();
        let err = match block_on(transport.fetch(req)) {
            Ok(_) => panic!("the fake transport always fails"),
            Err(err) => err,
        };
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
        assert!(shown.contains(CLEAN_URL), "{shown}");
        assert_eq!(err.kind(), opendal::ErrorKind::Unexpected);
    }

    #[test]
    fn body_errors_do_not_show_the_query_string() {
        let transport = RedactedUrlTransport(BodyFailingTransport);
        let req = Request::get(SECRET_URL).body(Buffer::new()).unwrap();
        let response = block_on(transport.fetch(req)).unwrap();
        let mut body = response.into_body();
        let err = match block_on(body.to_buffer()) {
            Ok(_) => panic!("the body fails after the first chunk"),
            Err(err) => err,
        };
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
        assert!(shown.contains(CLEAN_URL), "{shown}");
    }

    #[test]
    fn response_uri_does_not_show_the_query_string() {
        let transport = RedactedUrlTransport(UriRecordingTransport);
        let req = Request::get(SECRET_URL).body(Buffer::new()).unwrap();
        let response = block_on(transport.fetch(req)).unwrap();
        let uri = response.extensions().get::<Uri>().unwrap();
        assert_eq!(uri.to_string(), CLEAN_URL);
    }

    // Through the real reqwest transport and the helper opendal services use to turn an HTTP
    // status into an error.
    #[test]
    #[serial_test::serial(reqwest_tls_env)]
    fn status_errors_do_not_show_the_query_string() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });

        let client = new_reqwest_client_builder()
            .unwrap()
            .no_proxy()
            .build()
            .unwrap();
        let transport = RedactedUrlTransport(ReqwestTransport::new(client));
        let req = Request::get(format!("http://127.0.0.1:{port}/blob?sig=SECRET"))
            .body(Buffer::new())
            .unwrap();
        let response = block_on(transport.fetch(req)).unwrap();
        server.join().unwrap();
        assert_eq!(response.status(), 403);

        let (parts, _) = response.into_parts();
        let err = opendal::raw::with_error_response_context(
            Error::new(opendal::ErrorKind::PermissionDenied, "forbidden"),
            parts,
        );
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
        assert!(shown.contains(&format!("127.0.0.1:{port}/blob")), "{shown}");
    }

    #[test]
    fn transport_errors_keep_the_source_chain() {
        let transport = RedactedUrlTransport(NestedSourceTransport);
        let req = Request::get(SECRET_URL).body(Buffer::new()).unwrap();
        let err = match block_on(transport.fetch(req)) {
            Ok(_) => panic!("the fake transport always fails"),
            Err(err) => err,
        };
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
        assert!(shown.contains("connection refused"), "{shown}");
        assert!(shown.contains(CLEAN_URL), "{shown}");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::new_http_transport;

    #[test]
    #[serial_test::serial(reqwest_tls_env)]
    #[cfg(feature = "vendored-cert-store")]
    fn http_transport_builds_with_invalid_native_ca_paths() -> reqwest::Result<()> {
        temp_env::with_vars(
            [
                ("SSL_CERT_FILE", Some("/sccache-test-no-cert-file.crt")),
                ("SSL_CERT_DIR", Some("/sccache-test-no-cert-dir")),
            ],
            || {
                assert!(
                    reqwest::Client::builder().build().is_err(),
                    "test environment must reproduce the empty native trust-store failure"
                );
                new_http_transport().map(drop)
            },
        )
    }
}
