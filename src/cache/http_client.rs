use http::{Request, Response};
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

/// Drops the query string from the errors of an inner transport. Signed URLs
/// (Azure SAS tokens, GCS and Azure signatures) carry their secret there, and
/// opendal puts the full request URL in the context of transport errors, which
/// then reaches the startup and runtime logs. opendal only redacts errors that
/// come from an HTTP status.
struct RedactedUrlTransport<T>(T);

impl<T: HttpTransport> HttpTransport for RedactedUrlTransport<T> {
    async fn fetch(&self, req: Request<Buffer>) -> Result<Response<HttpBody>> {
        let url = req.uri().to_string();
        self.0.fetch(req).await.map_err(|err| {
            let mut redacted = Error::new(err.kind(), err.message())
                .with_operation("http::fetch")
                .with_context("url", without_query(&url))
                .with_temporary(err.is_temporary())
                .with_persistent(err.is_persistent());
            if let Some(source) = std::error::Error::source(&err) {
                redacted = redacted.set_source(anyhow::anyhow!("{source}"));
            }
            redacted
        })
    }
}

fn without_query(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    /// Fails the way opendal's reqwest transport does: the full URL goes into
    /// the error context.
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

    #[test]
    fn transport_errors_do_not_show_the_query_string() {
        let transport = RedactedUrlTransport(FailingTransport);
        let req = Request::get("https://x.blob.core.windows.net/c?sig=SECRET")
            .body(Buffer::new())
            .unwrap();
        let err = match tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(transport.fetch(req))
        {
            Ok(_) => panic!("the fake transport always fails"),
            Err(err) => err,
        };
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
        assert!(
            shown.contains("https://x.blob.core.windows.net/c"),
            "{shown}"
        );
        assert_eq!(err.kind(), opendal::ErrorKind::Unexpected);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::new_http_transport;

    #[test]
    #[serial_test::serial(reqwest_tls_env)]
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
