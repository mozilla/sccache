// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
#[cfg(feature = "dist-client")]
pub use self::client::Client;
#[cfg(feature = "dist-server")]
pub use self::server::Server;
#[cfg(feature = "dist-server")]
pub use self::server::{
    ClientAuthCheck, ClientVisibleMsg, HEARTBEAT_TIMEOUT, Scheduler, ServerAuthCheck,
};

mod common {
    use reqwest::header;
    use serde::{Deserialize, Serialize};
    #[cfg(feature = "dist-server")]
    use {crate::util::BASE64_URL_SAFE_ENGINE, base64::Engine, std::collections::HashMap};

    use crate::dist;
    use crate::errors::*;

    pub trait ReqwestRequestBuilderExt: Sized {
        fn bincode<T: serde::Serialize + ?Sized>(self, bincode: &T) -> Result<Self>;
        fn bytes(self, bytes: Vec<u8>) -> Self;
    }
    impl ReqwestRequestBuilderExt for reqwest::RequestBuilder {
        fn bincode<T: serde::Serialize + ?Sized>(self, bincode: &T) -> Result<Self> {
            let bytes =
                bincode::serialize(bincode).context("Failed to serialize body to bincode")?;
            Ok(self.bytes(bytes))
        }
        fn bytes(self, bytes: Vec<u8>) -> Self {
            self.header(
                header::CONTENT_TYPE,
                mime::APPLICATION_OCTET_STREAM.to_string(),
            )
            .body(bytes)
        }
    }

    #[cfg(any(feature = "dist-client", test))]
    pub async fn bincode_req_fut<T: serde::de::DeserializeOwned + 'static>(
        req: reqwest::RequestBuilder,
    ) -> Result<T> {
        let res = req.send().await?;

        let status = res.status();
        let bytes = res.bytes().await?;
        if !status.is_success() {
            let errmsg = format!(
                "Error {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&bytes)
            );
            if status.is_client_error() {
                anyhow::bail!(HttpClientError(errmsg));
            } else {
                anyhow::bail!(errmsg);
            }
        } else {
            Ok(bincode::deserialize(&bytes)?)
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub enum AllocJobHttpResponse {
        Success {
            job_alloc: dist::JobAlloc,
            need_toolchain: bool,
            cert_digest: Vec<u8>,
        },
        Fail {
            msg: String,
        },
    }
    impl AllocJobHttpResponse {
        #[cfg(feature = "dist-server")]
        pub fn from_alloc_job_result(
            res: dist::AllocJobResult,
            certs: &HashMap<dist::ServerId, (Vec<u8>, Vec<u8>)>,
        ) -> Self {
            match res {
                dist::AllocJobResult::Success {
                    job_alloc,
                    need_toolchain,
                } => {
                    if let Some((digest, _)) = certs.get(&job_alloc.server_id) {
                        AllocJobHttpResponse::Success {
                            job_alloc,
                            need_toolchain,
                            cert_digest: digest.to_owned(),
                        }
                    } else {
                        AllocJobHttpResponse::Fail {
                            msg: format!(
                                "missing certificates for server {}",
                                job_alloc.server_id.addr()
                            ),
                        }
                    }
                }
                dist::AllocJobResult::Fail { msg } => AllocJobHttpResponse::Fail { msg },
            }
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ServerCertificateHttpResponse {
        pub cert_digest: Vec<u8>,
        pub cert_pem: Vec<u8>,
    }

    #[cfg(feature = "dist-server")]
    #[derive(Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct HeartbeatServerHttpRequest {
        pub jwt_key: Vec<u8>,
        pub num_cpus: usize,
        pub server_nonce: dist::ServerNonce,
        pub cert_digest: Vec<u8>,
        pub cert_pem: Vec<u8>,
    }

    #[cfg(feature = "dist-server")]
    impl std::fmt::Debug for HeartbeatServerHttpRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("HeartbeatServerHttpRequest")
                .field("num_cpus", &self.num_cpus)
                .field("server_nonce", &self.server_nonce)
                .field(
                    "cert_digest",
                    &BASE64_URL_SAFE_ENGINE.encode(&self.cert_digest),
                )
                .finish_non_exhaustive()
        }
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RunJobHttpRequest {
        pub command: dist::CompileCommand,
        pub outputs: Vec<String>,
    }
}

pub mod urls {
    use crate::dist::{JobId, ServerId};

    pub fn scheduler_alloc_job(scheduler_url: &reqwest::Url) -> reqwest::Url {
        scheduler_url
            .join("/api/v1/scheduler/alloc_job")
            .expect("failed to create alloc job url")
    }
    pub fn scheduler_server_certificate(
        scheduler_url: &reqwest::Url,
        server_id: ServerId,
    ) -> reqwest::Url {
        scheduler_url
            .join(&format!(
                "/api/v1/scheduler/server_certificate/{}",
                server_id.addr()
            ))
            .expect("failed to create server certificate url")
    }
    pub fn scheduler_heartbeat_server(scheduler_url: &reqwest::Url) -> reqwest::Url {
        scheduler_url
            .join("/api/v1/scheduler/heartbeat_server")
            .expect("failed to create heartbeat url")
    }
    pub fn scheduler_job_state(scheduler_url: &reqwest::Url, job_id: JobId) -> reqwest::Url {
        scheduler_url
            .join(&format!("/api/v1/scheduler/job_state/{}", job_id))
            .expect("failed to create job state url")
    }
    pub fn scheduler_status(scheduler_url: &reqwest::Url) -> reqwest::Url {
        scheduler_url
            .join("/api/v1/scheduler/status")
            .expect("failed to create alloc job url")
    }

    pub fn server_assign_job(server_id: ServerId, job_id: JobId) -> reqwest::Url {
        let url = format!(
            "https://{}/api/v1/distserver/assign_job/{}",
            server_id.addr(),
            job_id
        );
        reqwest::Url::parse(&url).expect("failed to create assign job url")
    }
    pub fn server_submit_toolchain(server_id: ServerId, job_id: JobId) -> reqwest::Url {
        let url = format!(
            "https://{}/api/v1/distserver/submit_toolchain/{}",
            server_id.addr(),
            job_id
        );
        reqwest::Url::parse(&url).expect("failed to create submit toolchain url")
    }
    pub fn server_run_job(server_id: ServerId, job_id: JobId) -> reqwest::Url {
        let url = format!(
            "https://{}/api/v1/distserver/run_job/{}",
            server_id.addr(),
            job_id
        );
        reqwest::Url::parse(&url).expect("failed to create run job url")
    }
}

#[cfg(feature = "dist-server")]
mod server {
    use crate::util::{new_reqwest_client, num_cpus};
    use bincode::Options;
    use rand::{RngCore, rngs::OsRng};
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::io::Read;
    use std::net::SocketAddr;
    use std::result::Result as StdResult;
    use std::sync::{Arc, LazyLock};
    use std::time::Duration;

    use super::common::{
        AllocJobHttpResponse, HeartbeatServerHttpRequest, ReqwestRequestBuilderExt,
        RunJobHttpRequest, ServerCertificateHttpResponse,
    };
    use super::urls;
    use crate::dist::{
        self, AssignJobResult, HeartbeatServerResult, JobId, JobState, ServerId, ServerNonce,
        Toolchain, UpdateJobStateResult,
    };
    use crate::errors::*;

    const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
    const HEARTBEAT_ERROR_INTERVAL: Duration = Duration::from_secs(10);
    pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);
    // Toolchains and job inputs are encoded separately, so the bincode part of a request only
    // holds things like a compile command or a heartbeat, and this is plenty.
    const MAX_BINCODE_REQUEST_SIZE: u64 = 16 * 1024 * 1024;

    type RequestReader = std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>;

    fn request_reader()
    -> impl warp::Filter<Extract = (RequestReader,), Error = warp::Rejection> + Clone {
        use futures::TryStreamExt;
        use warp::Filter;
        warp::body::stream().map(|body| -> RequestReader {
            Box::pin(tokio_util::io::StreamReader::new(TryStreamExt::map_err(
                body,
                std::io::Error::other,
            )))
        })
    }

    #[derive(Debug, thiserror::Error)]
    enum BincodeError {
        #[error("the request didn't have a binary content type")]
        WrongContentType,
        #[error("error while parsing the bincode body")]
        Parse(#[from] bincode::Error),
        #[error("Failed to serialize response body")]
        Serialize(#[source] bincode::Error),
    }

    impl warp::reject::Reject for BincodeError {}

    fn bearer_http_auth(headers: &warp::http::HeaderMap) -> Option<&str> {
        headers
            .get(warp::http::header::AUTHORIZATION)?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")
    }

    fn prefers_json(accept: &str) -> bool {
        accept.split(',').any(|range| {
            let media_type = range.split(';').next().unwrap_or_default();
            media_type.trim().eq_ignore_ascii_case("application/json")
        })
    }

    async fn prepare_response<T: Serialize>(
        content: T,
        accept: Option<String>,
    ) -> StdResult<warp::reply::Response, warp::Rejection> {
        use warp::{Reply, http::header::CONTENT_LENGTH, reply};
        if accept.as_deref().is_some_and(prefers_json) {
            return Ok(reply::json(&content).into_response());
        }
        let data = bincode::serialize(&content).map_err(BincodeError::Serialize)?;
        let len = data.len();
        Ok(reply::with_header(data, CONTENT_LENGTH, len).into_response())
    }

    fn toolchain() -> impl warp::Filter<Extract = (Toolchain,), Error = warp::Rejection> + Clone {
        bincode_input()
    }

    fn bincode_input<T: serde::de::DeserializeOwned + Send>()
    -> impl warp::Filter<Extract = (T,), Error = warp::Rejection> + Clone {
        use warp::Filter;
        warp::header::optional::<warp::http::HeaderValue>("content-type")
            .and(request_reader())
            .and_then(
                |content_type: Option<warp::http::HeaderValue>, body| async move {
                    if !content_type
                        .as_ref()
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|value| value.starts_with("application/octet-stream"))
                    {
                        return Err(warp::reject::custom(BincodeError::WrongContentType));
                    }
                    read_bincode(body)
                        .await
                        .map_err(BincodeError::Parse)
                        .map_err(warp::reject::custom)
                },
            )
    }

    async fn read_bincode<T: serde::de::DeserializeOwned>(
        reader: impl tokio::io::AsyncRead + Unpin,
    ) -> bincode::Result<T> {
        use tokio::io::AsyncReadExt;
        let mut bytes = Vec::new();
        reader
            .take(MAX_BINCODE_REQUEST_SIZE + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() as u64 > MAX_BINCODE_REQUEST_SIZE {
            return Err(Box::new(bincode::ErrorKind::SizeLimit));
        }
        bincode_deserialize_from(bytes.as_slice())
    }

    // The encoding of `bincode::deserialize_from`, but bounded: without a limit, bincode
    // allocates whatever a length prefix asks for before reading the data, so a few bytes from
    // a client could abort the process.
    fn bincode_deserialize_from<R, O>(reader: R) -> bincode::Result<O>
    where
        R: Read,
        O: serde::de::DeserializeOwned,
    {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .allow_trailing_bytes()
            .with_limit(MAX_BINCODE_REQUEST_SIZE)
            .deserialize_from(reader)
    }

    #[test]
    fn test_bincode_deserialize_from_limit() {
        let toolchain = Toolchain {
            archive_id: crate::util::Digest::reader_sync(&b"toolchain"[..]).unwrap(),
        };
        let body = bincode::serialize(&toolchain).unwrap();
        assert_eq!(
            bincode_deserialize_from::<_, Toolchain>(&body[..]).unwrap(),
            toolchain
        );

        let body = bincode::serialize(&(1u64 << 62)).unwrap();
        match *bincode_deserialize_from::<_, Toolchain>(&body[..]).unwrap_err() {
            bincode::ErrorKind::SizeLimit => (),
            e => panic!("unexpected error: {}", e),
        }
    }
    use async_trait::async_trait;
    use tokio::sync::Mutex as AsyncMutex;

    #[tokio::test]
    async fn test_response_formats() {
        use warp::Filter;
        use warp::http::{
            StatusCode,
            header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE},
        };
        let route = warp::any()
            .map(|| 42u64)
            .and(warp::header::optional(ACCEPT.as_str()))
            .and_then(prepare_response);
        for accept in [
            "application/json",
            "application/json, text/plain",
            "text/plain, Application/JSON ; charset=utf-8",
            "application/json;q=0",
            "application/json, application/octet-stream",
            "application/json;q=0.2, application/octet-stream;q=0.8",
        ] {
            let response = warp::test::request()
                .header(ACCEPT, accept)
                .reply(&route)
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[CONTENT_TYPE],
                "application/json",
                "{accept}"
            );
            assert_eq!(response.body().as_ref(), b"42");
        }
        for accept in [
            None,
            Some("text/plain"),
            Some("*/*"),
            Some("application/*"),
            Some("application/jsonp"),
            Some("application/octet-stream;q=0, */*"),
        ] {
            let mut request = warp::test::request();
            if let Some(value) = accept {
                request = request.header(ACCEPT, value);
            }
            let response = request.reply(&route).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()[CONTENT_TYPE],
                "application/octet-stream",
                "{accept:?}"
            );
            assert_eq!(response.headers()[CONTENT_LENGTH], "8");
            assert_eq!(response.body().as_ref(), &42u64.to_le_bytes());
        }
    }

    async fn bincode_req<T: serde::de::DeserializeOwned>(
        req: reqwest::RequestBuilder,
    ) -> Result<T> {
        let res = req.send().await?;
        let status = res.status();
        let headers = res.headers().clone();
        let body = res.bytes().await.context("error reading response body")?;
        if !status.is_success() {
            bail!(
                "Error {} (Headers={:?}): {}",
                status.as_u16(),
                headers,
                String::from_utf8_lossy(&body)
            );
        }
        Ok(bincode::deserialize(&body)?)
    }

    pub(crate) fn create_https_cert_and_privkey(
        addr: SocketAddr,
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let rsa_key = openssl::rsa::Rsa::<openssl::pkey::Private>::generate(2048)
            .context("failed to generate rsa privkey")?;
        let privkey_pem = rsa_key
            .private_key_to_pem()
            .context("failed to create pem from rsa privkey")?;
        let privkey: openssl::pkey::PKey<openssl::pkey::Private> =
            openssl::pkey::PKey::from_rsa(rsa_key)
                .context("failed to create openssl pkey from rsa privkey")?;
        let mut builder =
            openssl::x509::X509::builder().context("failed to create x509 builder")?;

        // Populate the certificate with the necessary parts, mostly from mkcert in openssl
        builder
            .set_version(2)
            .context("failed to set x509 version")?;
        let serial_number = openssl::bn::BigNum::from_u32(0)
            .and_then(|bn| bn.to_asn1_integer())
            .context("failed to create openssl asn1 0")?;
        builder
            .set_serial_number(serial_number.as_ref())
            .context("failed to set x509 serial number")?;
        let not_before = openssl::asn1::Asn1Time::days_from_now(0)
            .context("failed to create openssl not before asn1")?;
        builder
            .set_not_before(not_before.as_ref())
            .context("failed to set not before on x509")?;
        let not_after = openssl::asn1::Asn1Time::days_from_now(365)
            .context("failed to create openssl not after asn1")?;
        builder
            .set_not_after(not_after.as_ref())
            .context("failed to set not after on x509")?;
        builder
            .set_pubkey(privkey.as_ref())
            .context("failed to set pubkey for x509")?;

        let mut name = openssl::x509::X509Name::builder()?;
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, &addr.to_string())?;
        let name = name.build();

        builder
            .set_subject_name(&name)
            .context("failed to set subject name")?;
        builder
            .set_issuer_name(&name)
            .context("failed to set issuer name")?;

        // Add the SubjectAlternativeName
        let extension = openssl::x509::extension::SubjectAlternativeName::new()
            .ip(&addr.ip().to_string())
            .build(&builder.x509v3_context(None, None))
            .context("failed to build SAN extension for x509")?;
        builder
            .append_extension(extension)
            .context("failed to append SAN extension for x509")?;

        // Add ExtendedKeyUsage
        let ext_key_usage = openssl::x509::extension::ExtendedKeyUsage::new()
            .server_auth()
            .build()
            .context("failed to build EKU extension for x509")?;
        builder
            .append_extension(ext_key_usage)
            .context("fails to append EKU extension for x509")?;

        // Finish the certificate
        builder
            .sign(&privkey, openssl::hash::MessageDigest::sha256())
            .context("failed to sign x509 with sha256")?;
        let cert: openssl::x509::X509 = builder.build();
        let cert_pem = cert.to_pem().context("failed to create pem from x509")?;
        let cert_digest = cert
            .digest(openssl::hash::MessageDigest::sha256())
            .context("failed to create digest of x509 certificate")?
            .as_ref()
            .to_owned();

        Ok((cert_digest, cert_pem, privkey_pem))
    }

    // Messages that are non-sensitive and can be sent to the client
    #[derive(Debug)]
    pub struct ClientVisibleMsg(String);
    impl ClientVisibleMsg {
        pub fn from_nonsensitive(s: String) -> Self {
            ClientVisibleMsg(s)
        }
    }

    #[async_trait]
    pub trait ClientAuthCheck: Send + Sync {
        async fn check(&self, token: &str) -> StdResult<(), ClientVisibleMsg>;
    }
    pub type ServerAuthCheck = Arc<dyn Fn(&str) -> Option<ServerId> + Send + Sync>;

    const JWT_KEY_LENGTH: usize = 256 / 8;
    static JWT_HEADER: LazyLock<jwt::Header> =
        LazyLock::new(|| jwt::Header::new(jwt::Algorithm::HS256));
    static JWT_VALIDATION: LazyLock<jwt::Validation> = LazyLock::new(|| {
        let mut validation = jwt::Validation::new(jwt::Algorithm::HS256);
        validation.leeway = 0;
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation
    });

    #[derive(Serialize)]
    pub struct ErrJson {
        description: String,
        cause: Option<Box<ErrJson>>,
    }

    impl ErrJson {
        fn from_err<E: ?Sized + std::error::Error>(err: &E) -> ErrJson {
            let cause = err.source().map(ErrJson::from_err).map(Box::new);
            ErrJson {
                description: err.to_string(),
                cause,
            }
        }

        fn into_data(self) -> String {
            serde_json::to_string(&self).expect("infallible serialization for ErrJson failed")
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct JobJwt {
        pub exp: u64,
        pub job_id: dist::JobId,
    }

    // Generation and verification of job auth
    struct JWTJobAuthorizer {
        server_key: Vec<u8>,
    }
    impl JWTJobAuthorizer {
        fn new(server_key: Vec<u8>) -> Self {
            Self { server_key }
        }
    }
    impl dist::JobAuthorizer for JWTJobAuthorizer {
        fn generate_token(&self, job_id: JobId) -> Result<String> {
            let claims = JobJwt { exp: 0, job_id };
            let key = jwt::EncodingKey::from_secret(&self.server_key);
            jwt::encode(&JWT_HEADER, &claims, &key)
                .map_err(|e| anyhow!("Failed to create JWT for job: {}", e))
        }
        fn verify_token(&self, job_id: JobId, token: &str) -> Result<()> {
            let valid_claims = JobJwt { exp: 0, job_id };
            let key = jwt::DecodingKey::from_secret(&self.server_key);
            jwt::decode(token, &key, &JWT_VALIDATION)
                .map_err(|e| anyhow!("JWT decode failed: {}", e))
                .and_then(|res| {
                    fn identical_t<T>(_: &T, _: &T) {}
                    identical_t(&res.claims, &valid_claims);
                    if res.claims == valid_claims {
                        Ok(())
                    } else {
                        Err(anyhow!("mismatched claims"))
                    }
                })
        }
    }

    /// Neither the signing key nor the resulting bearer token belongs in diagnostics.
    #[test]
    fn debug_omits_job_credentials() {
        let mut heartbeat = HeartbeatServerHttpRequest {
            jwt_key: vec![1; 32],
            num_cpus: 1,
            server_nonce: ServerNonce::new(),
            cert_digest: vec![],
            cert_pem: vec![],
        };
        let before = format!("{heartbeat:?}");
        heartbeat.jwt_key.fill(2);
        assert_eq!(format!("{heartbeat:?}"), before);

        let mut job = dist::JobAlloc {
            auth: "first-token".into(),
            job_id: JobId(1),
            server_id: ServerId::new(([127, 0, 0, 1], 0).into()),
        };
        let before = format!("{job:?}");
        job.auth = "second-token".into();
        assert_eq!(format!("{job:?}"), before);
    }

    #[test]
    fn test_job_token_verification() {
        use crate::dist::JobAuthorizer;
        let ja = JWTJobAuthorizer::new(vec![1, 2, 2]);

        let job_id = JobId(55);
        let token = ja.generate_token(job_id).unwrap();

        let job_id2 = JobId(56);
        let token2 = ja.generate_token(job_id2).unwrap();

        let ja2 = JWTJobAuthorizer::new(vec![1, 2, 3]);

        // Check tokens are deterministic
        assert_eq!(token, ja.generate_token(job_id).unwrap());
        // Check token verification works
        assert!(ja.verify_token(job_id, &token).is_ok());
        assert!(ja.verify_token(job_id, &token2).is_err());
        assert!(ja.verify_token(job_id2, &token).is_err());
        assert!(ja.verify_token(job_id2, &token2).is_ok());
        // Check token verification with a different key fails
        assert!(ja2.verify_token(job_id, &token).is_err());
        assert!(ja2.verify_token(job_id2, &token2).is_err());
    }

    #[derive(Clone)]
    struct ResponseError(String);

    fn log_requests<R: warp::Reply>(
        routes: impl warp::Filter<Extract = (R,), Error = Infallible> + Clone + Send,
    ) -> impl warp::Filter<Extract = (warp::reply::Response,), Error = Infallible> + Clone {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use warp::Filter;

        let counter = Arc::new(AtomicUsize::new(0));
        warp::method()
            .and(warp::path::full())
            .map(move |method, path: warp::path::FullPath| {
                let id = counter.fetch_add(1, Ordering::Relaxed);
                trace!(target: "sccache_http", "Req {id}: {method} {}", path.as_str());
                id
            })
            .and(routes)
            .map(|id: usize, reply: R| {
                let mut response = reply.into_response();
                if let Some(ResponseError(message)) = response.extensions_mut().remove() {
                    warn!(target: "sccache_http", "Res {id}: {}: {message}", response.status());
                } else {
                    trace!(target: "sccache_http", "Res {id}: {}", response.status());
                }
                response
            })
    }

    fn make_401_with_body(
        short_err: &str,
        body: impl Into<Option<ClientVisibleMsg>>,
    ) -> warp::reply::Response {
        use warp::http::{HeaderValue, StatusCode, header::WWW_AUTHENTICATE};

        let mut response =
            warp::reply::Response::new(body.into().map(|b| b.0).unwrap_or_default().into());
        *response.status_mut() = StatusCode::UNAUTHORIZED;
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_str(&format!("Bearer error=\"{}\"", short_err))
                .expect("static auth challenge"),
        );
        response
    }

    fn error_response(
        err: &(dyn std::error::Error + 'static),
        status: warp::http::StatusCode,
    ) -> warp::reply::Response {
        use warp::{Reply, reply};
        let mut err_msg = err.to_string();
        let mut maybe_cause = err.source();
        while let Some(cause) = maybe_cause {
            err_msg.push_str(", caused by: ");
            err_msg.push_str(&cause.to_string());
            maybe_cause = cause.source();
        }

        let json = ErrJson::from_err(err);
        let mut response = reply::with_status(reply::json(&json), status).into_response();
        response.extensions_mut().insert(ResponseError(err_msg));
        response
    }

    fn common_rejection(err: warp::Rejection) -> warp::reply::Response {
        use warp::{Reply, http::StatusCode, reply};
        if let Some(e) = err.find::<BincodeError>() {
            let status = match e {
                BincodeError::Serialize(_) => StatusCode::INTERNAL_SERVER_ERROR,
                BincodeError::WrongContentType | BincodeError::Parse(_) => StatusCode::BAD_REQUEST,
            };
            error_response(e, status)
        } else if let Some(e) = err.find::<warp::reject::InvalidHeader>() {
            error_response(e, StatusCode::BAD_REQUEST)
        } else if let Some(e) = err.find::<warp::reject::MissingHeader>() {
            error_response(e, StatusCode::BAD_REQUEST)
        } else if let Some(e) = err.find::<warp::filters::body::BodyDeserializeError>() {
            error_response(e, StatusCode::BAD_REQUEST)
        } else if let Some(e) = err.find::<warp::reject::PayloadTooLarge>() {
            error_response(e, StatusCode::PAYLOAD_TOO_LARGE)
        } else if let Some(e) = err.find::<warp::reject::LengthRequired>() {
            error_response(e, StatusCode::LENGTH_REQUIRED)
        } else if let Some(e) = err.find::<warp::reject::UnsupportedMediaType>() {
            error_response(e, StatusCode::UNSUPPORTED_MEDIA_TYPE)
        } else if err.is_not_found() || err.find::<warp::reject::MethodNotAllowed>().is_some() {
            warn!("Unknown request: {:?}", err);
            reply::with_status(warp::reply(), StatusCode::NOT_FOUND).into_response()
        } else {
            let error = anyhow!("Unhandled HTTP rejection: {:?}", err);
            error_response(error.as_ref(), StatusCode::INTERNAL_SERVER_ERROR)
        }
    }

    mod distserver_api_v1 {
        use thiserror::Error;

        pub use filters::api;

        #[derive(Error, Debug)]
        pub enum Error {
            #[error(transparent)]
            Internal(anyhow::Error),
            #[error("no Authorization header")]
            AuthorizationHeaderBroken,
            #[error(transparent)]
            BearerAuthFailed(anyhow::Error),
        }

        impl warp::reject::Reject for Error {}

        pub(super) mod filters {
            use std::convert::Infallible;
            use std::sync::Arc;
            use warp::{
                Filter, Rejection, Reply,
                http::{HeaderMap, StatusCode, header::ACCEPT},
                reply::Response,
            };

            use super::super::{
                bearer_http_auth, common_rejection, error_response, make_401_with_body,
                prepare_response, toolchain,
            };
            use super::{Error, handlers};
            use crate::dist::{
                self, JobAuthorizer, JobId, ServerIncoming,
                http::server::{ClientVisibleMsg, ErrJson},
            };

            async fn authorize(
                job_id: JobId,
                authorizer: Arc<dyn JobAuthorizer>,
                headers: HeaderMap,
            ) -> Result<JobId, Rejection> {
                let token = bearer_http_auth(&headers).ok_or(Error::AuthorizationHeaderBroken)?;

                authorizer
                    .verify_token(job_id, token)
                    .map_err(Error::BearerAuthFailed)?;

                Ok(job_id)
            }

            fn with_job_authorizer(
                job_authorizer: Arc<dyn JobAuthorizer>,
            ) -> impl Filter<Extract = (Arc<dyn JobAuthorizer>,), Error = Infallible> + Clone
            {
                warp::any().map(move || job_authorizer.clone())
            }

            fn with_requester(
                requester: Arc<dyn dist::ServerOutgoing>,
            ) -> impl Filter<Extract = (Arc<dyn dist::ServerOutgoing>,), Error = Infallible> + Clone
            {
                warp::any().map(move || requester.clone())
            }

            fn with_server_incoming_handler(
                handler: Arc<dyn ServerIncoming>,
            ) -> impl Filter<Extract = (Arc<dyn ServerIncoming>,), Error = Infallible> + Clone
            {
                warp::any().map(move || handler.clone())
            }

            // POST /api/v1/distserver/assign_job/{job_id: JobId}
            fn assign_job(
                job_authorizer: Arc<dyn dist::JobAuthorizer>,
                handler: Arc<dyn dist::ServerIncoming>,
            ) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
                warp::path!("api" / "v1" / "distserver" / "assign_job" / JobId)
                    .and(warp::post())
                    .and(with_job_authorizer(job_authorizer))
                    .and(warp::header::headers_cloned())
                    .and_then(authorize)
                    .and(toolchain())
                    .and(with_server_incoming_handler(handler))
                    .and_then(handlers::assign_job)
                    .and(warp::filters::header::optional::<String>(ACCEPT.as_str()))
                    .and_then(prepare_response)
            }

            // POST /api/v1/distserver/submit_toolchain/{job_id: JobId}
            fn submit_toolchain(
                job_authorizer: Arc<dyn JobAuthorizer>,
                handler: Arc<dyn ServerIncoming>,
                requester: Arc<dyn dist::ServerOutgoing>,
            ) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
                warp::path!("api" / "v1" / "distserver" / "submit_toolchain" / JobId)
                    .and(warp::post())
                    .and(with_job_authorizer(job_authorizer))
                    .and(warp::header::headers_cloned())
                    .and_then(authorize)
                    .and(with_server_incoming_handler(handler))
                    .and(with_requester(requester))
                    .and(super::super::request_reader().map(dist::ToolchainReader))
                    .and_then(handlers::submit_toolchain)
                    .and(warp::filters::header::optional::<String>(ACCEPT.as_str()))
                    .and_then(prepare_response)
            }

            // POST /api/v1/distserver/run_job/{job_id: JobId}
            fn run_job(
                job_authorizer: Arc<dyn JobAuthorizer>,
                handler: Arc<dyn ServerIncoming>,
                requester: Arc<dyn dist::ServerOutgoing>,
            ) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
                warp::path!("api" / "v1" / "distserver" / "run_job" / JobId)
                    .and(warp::post())
                    .and(with_job_authorizer(job_authorizer))
                    .and(warp::header::headers_cloned())
                    .and_then(authorize)
                    .and(with_server_incoming_handler(handler))
                    .and(with_requester(requester))
                    .and(super::super::request_reader())
                    .and_then(handlers::run_job)
                    .and(warp::filters::header::optional::<String>(ACCEPT.as_str()))
                    .and_then(prepare_response)
            }

            pub fn api(
                job_authorizer: Arc<dyn JobAuthorizer>,
                server_incoming_handler: Arc<dyn ServerIncoming>,
                requester: Arc<dyn dist::ServerOutgoing>,
            ) -> impl Filter<Extract = impl Reply, Error = Infallible> + Clone {
                let routes = assign_job(job_authorizer.clone(), server_incoming_handler.clone())
                    .or(submit_toolchain(
                        job_authorizer.clone(),
                        server_incoming_handler.clone(),
                        requester.clone(),
                    ))
                    .or(run_job(job_authorizer, server_incoming_handler, requester))
                    .recover(handle_rejection);
                super::super::log_requests(routes)
            }

            async fn handle_rejection(err: Rejection) -> Result<Response, Infallible> {
                let response = if let Some(e) = err.find::<Error>() {
                    match e {
                        Error::AuthorizationHeaderBroken | Error::BearerAuthFailed(_) => {
                            let json = ErrJson::from_err(e);
                            make_401_with_body(
                                "invalid_jwt",
                                Some(ClientVisibleMsg(json.into_data())),
                            )
                        }
                        Error::Internal(_) => error_response(e, StatusCode::INTERNAL_SERVER_ERROR),
                    }
                } else {
                    common_rejection(err)
                };
                Ok(response)
            }

            #[cfg(test)]
            mod test {
                use super::*;

                use crate::dist::http::server::{JWTJobAuthorizer, RunJobHttpRequest, Server};
                use crate::dist::{
                    AssignJobResult, CompileCommand, InputsReader, RunJobResult, ServerOutgoing,
                    SubmitToolchainResult, Toolchain, ToolchainReader, UpdateJobStateResult,
                };
                use async_trait::async_trait;
                use serde_json::{Value, json};
                use warp::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
                use warp::reply;

                struct FailingServer;

                fn failure(operation: &str) -> anyhow::Error {
                    anyhow::anyhow!("root cause")
                        .context("middle cause")
                        .context(operation.to_owned())
                }

                fn expected_failure(operation: &str) -> Value {
                    json!({"description": operation, "cause": {
                        "description": "middle cause", "cause": {
                            "description": "root cause", "cause": null
                        }
                    }})
                }

                #[async_trait]
                impl ServerIncoming for FailingServer {
                    async fn handle_assign_job(
                        &self,
                        _: JobId,
                        _: Toolchain,
                    ) -> anyhow::Result<AssignJobResult> {
                        Err(failure("assign failed"))
                    }
                    async fn handle_submit_toolchain(
                        &self,
                        _: &dyn ServerOutgoing,
                        _: JobId,
                        _: ToolchainReader<'_>,
                    ) -> anyhow::Result<SubmitToolchainResult> {
                        Err(failure("submit failed"))
                    }
                    async fn handle_run_job(
                        &self,
                        _: &dyn ServerOutgoing,
                        _: JobId,
                        _: CompileCommand,
                        _: Vec<String>,
                        _: InputsReader,
                    ) -> anyhow::Result<RunJobResult> {
                        Err(failure("run failed"))
                    }
                }

                struct UnusedRequester;
                #[async_trait]
                impl ServerOutgoing for UnusedRequester {
                    async fn do_update_job_state(
                        &self,
                        _: JobId,
                        _: dist::JobState,
                    ) -> anyhow::Result<UpdateJobStateResult> {
                        panic!("unexpected outgoing request")
                    }
                }

                fn routes() -> impl Filter<Extract = impl Reply, Error = Infallible> + Clone {
                    api(
                        Arc::new(JWTJobAuthorizer::new(vec![1, 2, 3])),
                        Arc::new(FailingServer),
                        Arc::new(UnusedRequester),
                    )
                }

                fn authorization(job_id: JobId) -> String {
                    format!(
                        "Bearer {}",
                        JWTJobAuthorizer::new(vec![1, 2, 3])
                            .generate_token(job_id)
                            .unwrap()
                    )
                }

                fn toolchain_body() -> Vec<u8> {
                    bincode::serialize(&Toolchain {
                        archive_id: "0".repeat(64),
                    })
                    .unwrap()
                }

                fn run_body() -> Vec<u8> {
                    let request = RunJobHttpRequest {
                        command: CompileCommand {
                            executable: "cc".into(),
                            arguments: vec![],
                            env_vars: vec![],
                            cwd: "/".into(),
                        },
                        outputs: vec![],
                    };
                    let body = bincode::serialize(&request).unwrap();
                    let mut framed = (body.len() as u32).to_be_bytes().to_vec();
                    framed.extend(body);
                    framed
                }

                #[tokio::test]
                async fn test_handler_error_chains() {
                    let api = routes();
                    for (endpoint, body, description) in [
                        ("assign_job", toolchain_body(), "assign failed"),
                        ("submit_toolchain", vec![], "submit failed"),
                        ("run_job", run_body(), "run failed"),
                    ] {
                        let response = warp::test::request()
                            .method("POST")
                            .path(&format!("/api/v1/distserver/{endpoint}/1"))
                            .header(AUTHORIZATION, authorization(JobId(1)))
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .body(body)
                            .reply(&api)
                            .await;
                        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
                        assert_eq!(
                            serde_json::from_slice::<Value>(response.body()).unwrap(),
                            expected_failure(description)
                        );
                    }
                }

                #[tokio::test]
                async fn test_job_auth_responses() {
                    let api = routes();
                    for endpoint in ["assign_job", "submit_toolchain", "run_job"] {
                        for header in [
                            None,
                            Some("Basic token".to_owned()),
                            Some("Bearer".to_owned()),
                            Some("Bearer invalid".to_owned()),
                            Some(authorization(JobId(2))),
                        ] {
                            let mut request = warp::test::request()
                                .method("POST")
                                .path(&format!("/api/v1/distserver/{endpoint}/1"));
                            if let Some(header) = &header {
                                request = request.header(AUTHORIZATION, header);
                            }
                            let response = request.reply(&api).await;
                            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                            assert_eq!(
                                response.headers()[WWW_AUTHENTICATE],
                                "Bearer error=\"invalid_jwt\""
                            );
                            assert!(!response.headers().contains_key(CONTENT_TYPE));
                            let error: Value = serde_json::from_slice(response.body()).unwrap();
                            let description = error["description"].as_str().unwrap();
                            match header.as_deref() {
                                Some("Bearer invalid") => {
                                    assert!(description.starts_with("JWT decode failed: "));
                                }
                                Some(header) if header.starts_with("Bearer ") => {
                                    assert_eq!(description, "mismatched claims");
                                }
                                _ => assert_eq!(description, "no Authorization header"),
                            }
                            assert_eq!(error["cause"], Value::Null);
                        }
                    }
                }

                #[tokio::test]
                async fn test_job_auth_error_chain() {
                    struct FailingAuthorizer;
                    impl JobAuthorizer for FailingAuthorizer {
                        fn generate_token(&self, _: JobId) -> anyhow::Result<String> {
                            panic!("unexpected token generation")
                        }
                        fn verify_token(&self, _: JobId, _: &str) -> anyhow::Result<()> {
                            Err(failure("verification failed"))
                        }
                    }
                    let api = api(
                        Arc::new(FailingAuthorizer),
                        Arc::new(FailingServer),
                        Arc::new(UnusedRequester),
                    );
                    let response = warp::test::request()
                        .method("POST")
                        .path("/api/v1/distserver/assign_job/1")
                        .header(AUTHORIZATION, "Bearer token")
                        .reply(&api)
                        .await;
                    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                    assert_eq!(
                        response.headers()[WWW_AUTHENTICATE],
                        "Bearer error=\"invalid_jwt\""
                    );
                    assert!(!response.headers().contains_key(CONTENT_TYPE));
                    assert_eq!(
                        serde_json::from_slice::<Value>(response.body()).unwrap(),
                        expected_failure("verification failed")
                    );
                }

                #[tokio::test]
                async fn test_assign_binary_input() {
                    let api = routes();
                    for content_type in [
                        None,
                        Some("text/plain"),
                        Some("Application/Octet-Stream"),
                        Some("application/octet-stream"),
                        Some("application/octet-stream; version=1"),
                        Some("application/octet-stream-suffix"),
                    ] {
                        let mut request = warp::test::request()
                            .method("POST")
                            .path("/api/v1/distserver/assign_job/1")
                            .header(AUTHORIZATION, authorization(JobId(1)))
                            .body(toolchain_body());
                        if let Some(content_type) = content_type {
                            request = request.header(CONTENT_TYPE, content_type);
                        }
                        let response = request.reply(&api).await;
                        let error: Value = serde_json::from_slice(response.body()).unwrap();
                        if content_type.is_some_and(|v| v.starts_with("application/octet-stream")) {
                            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                            assert_eq!(error, expected_failure("assign failed"));
                        } else {
                            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                            assert_eq!(
                                error,
                                json!({"description": "the request didn't have a binary content type", "cause": null})
                            );
                        }
                    }
                    let response = warp::test::request()
                        .method("POST")
                        .path("/api/v1/distserver/assign_job/1")
                        .header(AUTHORIZATION, authorization(JobId(1)))
                        .header(CONTENT_TYPE, "application/octet-stream")
                        .body([0])
                        .reply(&api)
                        .await;
                    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                    let error: Value = serde_json::from_slice(response.body()).unwrap();
                    assert_eq!(error["description"], "error while parsing the bincode body");
                    assert!(error["cause"]["description"].as_str().is_some());
                }

                #[derive(Default)]
                struct ReadingServer {
                    first_byte: tokio::sync::Notify,
                    cache: Option<(Arc<std::sync::Mutex<dist::TcCache>>, Toolchain)>,
                }
                #[async_trait]
                impl ServerIncoming for ReadingServer {
                    async fn handle_assign_job(
                        &self,
                        _: JobId,
                        _: Toolchain,
                    ) -> anyhow::Result<AssignJobResult> {
                        unreachable!()
                    }

                    async fn handle_submit_toolchain(
                        &self,
                        _: &dyn ServerOutgoing,
                        _: JobId,
                        mut reader: ToolchainReader<'_>,
                    ) -> anyhow::Result<SubmitToolchainResult> {
                        use tokio::io::AsyncReadExt;
                        if let Some((cache, tc)) = &self.cache {
                            dist::TcCache::insert_stream(cache.clone(), tc.clone(), reader).await?;
                            return Ok(SubmitToolchainResult::Success);
                        }
                        assert_eq!(reader.read_u8().await?, 1);
                        self.first_byte.notify_one();
                        assert_eq!(reader.read_u8().await?, 2);
                        Ok(SubmitToolchainResult::Success)
                    }

                    async fn handle_run_job(
                        &self,
                        requester: &dyn ServerOutgoing,
                        job_id: JobId,
                        command: CompileCommand,
                        outputs: Vec<String>,
                        mut inputs: InputsReader,
                    ) -> anyhow::Result<RunJobResult> {
                        assert_eq!(job_id, JobId(1));
                        assert_eq!(command.executable, "cc");
                        assert!(outputs.is_empty());
                        requester
                            .do_update_job_state(job_id, dist::JobState::Started)
                            .await?;
                        tokio::task::spawn_blocking(move || {
                            use std::io::Read;
                            let mut bytes = Vec::new();
                            inputs.read_to_end(&mut bytes).unwrap();
                            assert_eq!(bytes, b"compile inputs");
                        })
                        .await
                        .unwrap();
                        requester
                            .do_update_job_state(job_id, dist::JobState::Complete)
                            .await?;
                        Ok(RunJobResult::JobNotFound)
                    }
                }

                /// Collecting the body before dispatch would deadlock this chunked request.
                #[tokio::test]
                async fn submit_toolchain_reads_before_eof() {
                    use futures::StreamExt;
                    let handler = Arc::new(ReadingServer::default());
                    let route = api(
                        Arc::new(JWTJobAuthorizer::new(vec![1, 2, 3])),
                        handler.clone(),
                        Arc::new(UnusedRequester),
                    );
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = listener.local_addr().unwrap();
                    let server = tokio::spawn(warp::serve(route).incoming(listener).run());
                    let chunks =
                        futures::stream::once(async { Ok::<_, std::io::Error>(vec![1u8]) }).chain(
                            futures::stream::once(async move {
                                handler.first_byte.notified().await;
                                Ok(vec![2u8])
                            }),
                        );
                    let response = reqwest::Client::new()
                        .post(format!(
                            "http://{address}/api/v1/distserver/submit_toolchain/1"
                        ))
                        .header(AUTHORIZATION, authorization(JobId(1)))
                        .body(reqwest::Body::wrap_stream(chunks))
                        .timeout(std::time::Duration::from_secs(5))
                        .send()
                        .await;
                    server.abort();
                    assert_eq!(response.unwrap().status(), StatusCode::OK);
                }

                async fn submit_toolchain_over_https(
                    cache: Arc<std::sync::Mutex<dist::TcCache>>,
                    tc: Toolchain,
                    reader: impl tokio::io::AsyncRead + Send + 'static,
                ) {
                    use crate::dist::http::common::bincode_req_fut;
                    use crate::dist::http::server::{bind_https, create_https_cert_and_privkey};

                    let handler = ReadingServer {
                        cache: Some((cache, tc)),
                        ..Default::default()
                    };
                    let route = api(
                        Arc::new(JWTJobAuthorizer::new(vec![1, 2, 3])),
                        Arc::new(handler),
                        Arc::new(UnusedRequester),
                    );
                    let addr = "127.0.0.1:0".parse().unwrap();
                    let (_, pem, key) = create_https_cert_and_privkey(addr).unwrap();
                    let client = crate::util::dist_server_client_builder()
                        .unwrap()
                        .tls_certs_merge([reqwest::Certificate::from_pem(&pem).unwrap()])
                        .build()
                        .unwrap();
                    let (addr, server) = bind_https(addr, pem, key, route).await.unwrap();
                    let server = tokio::spawn(server);
                    let stream = tokio_util::io::ReaderStream::new(reader);
                    let request = client
                        .post(format!(
                            "https://{addr}/api/v1/distserver/submit_toolchain/1"
                        ))
                        .header(AUTHORIZATION, authorization(JobId(1)))
                        .body(reqwest::Body::wrap_stream(stream))
                        .timeout(std::time::Duration::from_secs(10));
                    let result = bincode_req_fut::<SubmitToolchainResult>(request).await;
                    server.abort();
                    assert!(matches!(result.unwrap(), SubmitToolchainResult::Success));
                }

                fn archive_bytes(size: usize) -> Vec<u8> {
                    Vec::from_iter((0u32..).flat_map(u32::to_le_bytes).take(size))
                }

                /// Preload the archive so the first cache lookup succeeds before taking the upload lock.
                /// Stream the same archive over HTTPS, withholding the last byte and EOF.
                /// The client must receive success without finishing the upload or seeing a reset.
                #[tokio::test]
                async fn cached_toolchain_returns_success_during_large_https_upload() {
                    use std::io::Write;
                    use tokio::io::AsyncReadExt;

                    const SIZE: u64 = 512 * 1024 * 1024;
                    let dir = tempfile::tempdir().unwrap();
                    let mut cache = dist::TcCache::new(dir.path(), SIZE).unwrap();
                    let chunk = archive_bytes(1024 * 1024);
                    let chunks = 0..SIZE / chunk.len() as u64;
                    let mut digest = crate::util::Digest::new();
                    for _ in chunks.clone() {
                        digest.update(&chunk);
                    }
                    let tc = Toolchain {
                        archive_id: digest.finish(),
                    };
                    cache
                        .insert_with(&tc, |mut file| {
                            for _ in chunks {
                                file.write_all(&chunk)?;
                            }
                            Ok(())
                        })
                        .unwrap();
                    let file = tokio::fs::File::from_std(cache.get_file(&tc).unwrap().into());
                    // Keep the writer open so the client cannot send the last byte or EOF.
                    let (_writer, tail) = tokio::io::duplex(1);
                    let reader = file.take(SIZE - 1).chain(tail);
                    submit_toolchain_over_https(Arc::new(std::sync::Mutex::new(cache)), tc, reader)
                        .await;
                }

                /// Hold the first upload open until the HTTPS duplicate misses the cache and waits.
                /// Finish the first upload so the duplicate finds the archive after acquiring the lock.
                /// The HTTPS client must receive success even though it never sends EOF.
                #[tokio::test]
                async fn duplicate_https_upload_returns_success_after_waiting_for_cache() {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};

                    let archive = archive_bytes(16 * 1024 * 1024);
                    let size = archive.len() as u64;
                    let dir = tempfile::tempdir().unwrap();
                    let cache = dist::TcCache::new(dir.path(), size).unwrap();
                    let cache = Arc::new(std::sync::Mutex::new(cache));
                    let tc = Toolchain {
                        archive_id: crate::util::Digest::reader_sync(archive.as_slice()).unwrap(),
                    };
                    let (mut writer, reader) = tokio::io::duplex(64 * 1024);
                    let first = dist::TcCache::insert_stream(
                        cache.clone(),
                        tc.clone(),
                        ToolchainReader::new(reader),
                    );
                    let duplicate = async {
                        // The archive exceeds the pipe capacity, so the first upload must be reading.
                        writer.write_all(&archive).await.unwrap();
                        let (_tail_writer, tail) = tokio::io::duplex(1);
                        let body = std::io::Cursor::new(archive).take(size - 1).chain(tail);
                        let request = submit_toolchain_over_https(cache.clone(), tc.clone(), body);
                        let finish_first = async {
                            // Don't publish until the HTTPS request has missed the initial lookup.
                            while !cache.lock().unwrap().has_duplicate_upload(&tc) {
                                tokio::task::yield_now().await;
                            }
                            drop(writer);
                        };
                        tokio::join!(request, finish_first);
                    };
                    tokio::time::timeout(std::time::Duration::from_secs(15), async {
                        let (result, ()) = tokio::join!(first, duplicate);
                        result.unwrap();
                    })
                    .await
                    .unwrap();
                }

                /// A successful cache miss must store every chunk in order, including the short tail.
                #[tokio::test]
                async fn uncached_toolchain_is_received_in_full_over_https() {
                    use std::io::Read;

                    const PAYLOAD_SIZE: usize = 1024 * 1024;
                    const SHORT_TAIL_SIZE: usize = 17;
                    let archive = archive_bytes(PAYLOAD_SIZE + SHORT_TAIL_SIZE);
                    let tc = Toolchain {
                        archive_id: crate::util::Digest::reader_sync(archive.as_slice()).unwrap(),
                    };
                    let dir = tempfile::tempdir().unwrap();
                    let cache = dist::TcCache::new(dir.path(), archive.len() as u64).unwrap();
                    let cache = Arc::new(std::sync::Mutex::new(cache));
                    submit_toolchain_over_https(
                        cache.clone(),
                        tc.clone(),
                        std::io::Cursor::new(archive.clone()),
                    )
                    .await;

                    let mut file = cache.lock().unwrap().get_file(&tc).unwrap();
                    let mut received = Vec::new();
                    file.read_to_end(&mut received).unwrap();
                    assert_eq!(received.len(), archive.len());
                    assert!(received == archive);
                }

                struct JobUpdates(tokio::sync::mpsc::UnboundedSender<dist::JobState>);

                #[async_trait]
                impl ServerOutgoing for JobUpdates {
                    async fn do_update_job_state(
                        &self,
                        job_id: JobId,
                        state: dist::JobState,
                    ) -> anyhow::Result<UpdateJobStateResult> {
                        assert_eq!(job_id, JobId(1));
                        self.0.send(state).unwrap();
                        Ok(UpdateJobStateResult::Success)
                    }
                }

                #[tokio::test]
                async fn test_run_job_inputs_are_owned_and_decoded() {
                    streamed_build(false).await;
                }

                #[tokio::test]
                async fn disconnected_request_still_completes_started_job() {
                    streamed_build(true).await;
                }

                async fn streamed_build(disconnect: bool) {
                    use std::io::Write;
                    let mut compressor =
                        flate2::write::ZlibEncoder::new(run_body(), flate2::Compression::fast());
                    compressor.write_all(b"compile inputs").unwrap();
                    let body = compressor.finish().unwrap();
                    use tokio::io::AsyncWriteExt;
                    let (updates, mut states) = tokio::sync::mpsc::unbounded_channel();
                    let (mut writer, reader) = tokio::io::duplex(16);
                    let mut request = tokio::spawn(handlers::run_job(
                        JobId(1),
                        Arc::new(ReadingServer::default()),
                        Arc::new(JobUpdates(updates)),
                        Box::pin(reader),
                    ));
                    tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        let (header, inputs) = body.split_at(run_body().len());
                        writer.write_all(header).await.unwrap();
                        assert_eq!(states.recv().await, Some(dist::JobState::Started));
                        if disconnect {
                            request.abort();
                            assert!((&mut request).await.is_err_and(|e| e.is_cancelled()));
                        }
                        writer.write_all(inputs).await.unwrap();
                        writer.shutdown().await.unwrap();
                        assert_eq!(states.recv().await, Some(dist::JobState::Complete));
                        assert_eq!(states.recv().await, None);
                        if !disconnect {
                            assert!(matches!(
                                request.await.unwrap().unwrap(),
                                RunJobResult::JobNotFound
                            ));
                        }
                    })
                    .await
                    .unwrap();
                }

                /// A declared header must fit the metadata limit and arrive in full.
                #[tokio::test]
                async fn rejects_oversized_or_truncated_job_header() {
                    let mut truncated = run_body();
                    let length = truncated.len() as u32;
                    truncated[..4].copy_from_slice(&length.to_be_bytes());
                    for body in [u32::MAX.to_be_bytes().to_vec(), truncated] {
                        let response = warp::test::request()
                            .method("POST")
                            .path("/api/v1/distserver/run_job/1")
                            .header(AUTHORIZATION, authorization(JobId(1)))
                            .body(body)
                            .reply(&routes())
                            .await;
                        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                    }
                }

                #[tokio::test]
                async fn test_malformed_run_job_is_internal_error() {
                    let api = routes();
                    for (body, description) in [
                        (vec![0], "failed to read run job input length"),
                        (
                            0u32.to_be_bytes().to_vec(),
                            "failed to deserialize run job request",
                        ),
                    ] {
                        let response = warp::test::request()
                            .method("POST")
                            .path("/api/v1/distserver/run_job/1")
                            .header(AUTHORIZATION, authorization(JobId(1)))
                            .body(body)
                            .reply(&api)
                            .await;
                        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                        let error: Value = serde_json::from_slice(response.body()).unwrap();
                        assert_eq!(error["description"], description);
                        assert!(error["cause"]["description"].as_str().is_some());
                    }
                }

                #[tokio::test]
                async fn test_response_serialization_failure() {
                    struct Unserializable;
                    impl serde::Serialize for Unserializable {
                        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                            Err(serde::ser::Error::custom("injected serialization failure"))
                        }
                    }
                    let route = warp::any()
                        .and_then(|| prepare_response(Unserializable, None))
                        .recover(handle_rejection);
                    let response = warp::test::request().reply(&route).await;
                    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    assert_eq!(
                        serde_json::from_slice::<Value>(response.body()).unwrap(),
                        json!({
                            "description": "Failed to serialize response body", "cause": {
                                "description": "injected serialization failure", "cause": null
                            }
                        })
                    );
                }

                #[tokio::test]
                async fn test_not_found_and_framework_rejections() {
                    let api = routes();
                    for (method, path) in [
                        ("GET", "/unknown"),
                        ("GET", "/api/v1/distserver/run_job/1"),
                        ("POST", "/api/v1/distserver/run_job/not-a-job"),
                    ] {
                        let response = warp::test::request()
                            .method(method)
                            .path(path)
                            .reply(&api)
                            .await;
                        assert_eq!(response.status(), StatusCode::NOT_FOUND);
                        assert!(response.body().is_empty());
                    }
                    let invalid_header = warp::header::<u64>("number")
                        .map(|_| warp::reply())
                        .recover(handle_rejection);
                    assert_eq!(
                        warp::test::request()
                            .header("number", "invalid")
                            .reply(&invalid_header)
                            .await
                            .status(),
                        StatusCode::BAD_REQUEST
                    );
                    #[derive(Debug)]
                    struct Unexpected;
                    impl warp::reject::Reject for Unexpected {}
                    let unexpected = warp::any()
                        .and_then(|| async { Err::<Response, _>(warp::reject::custom(Unexpected)) })
                        .recover(handle_rejection);
                    let response = warp::test::request().reply(&unexpected).await;
                    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    assert!(
                        serde_json::from_slice::<Value>(response.body()).unwrap()["description"]
                            .as_str()
                            .unwrap()
                            .contains("Unexpected")
                    );
                }

                #[tokio::test]
                async fn test_server_startup_errors_are_results() {
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let address = listener.local_addr().unwrap();
                    let server = Server::new(
                        address,
                        None,
                        "http://127.0.0.1:1".parse().unwrap(),
                        "token".into(),
                        FailingServer,
                    )
                    .unwrap();
                    let error = server.start().await.unwrap_err();
                    assert!(
                        error
                            .to_string()
                            .starts_with("Failed to start http server for sccache server: ")
                    );
                    let mut server = Server::new(
                        "127.0.0.1:0".parse().unwrap(),
                        None,
                        "http://127.0.0.1:1".parse().unwrap(),
                        "token".into(),
                        FailingServer,
                    )
                    .unwrap();
                    server.privkey_pem = vec![];
                    let error = server.start().await.unwrap_err();
                    assert!(
                        error
                            .to_string()
                            .starts_with("Failed to start http server for sccache server: ")
                    );
                }

                #[tokio::test]
                async fn test_server_and_client_outgoing_errors() {
                    let route = warp::any().map(|| {
                        reply::with_header(
                            reply::with_status("denied", StatusCode::UNAUTHORIZED),
                            "x-diagnostic",
                            "present",
                        )
                    });
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = listener.local_addr().unwrap();
                    let server = tokio::spawn(warp::serve(route).incoming(listener).run());
                    let client = crate::util::new_reqwest_client().unwrap();
                    let url = format!("http://{address}/");
                    let error = crate::dist::http::server::bincode_req::<u64>(client.get(&url))
                        .await
                        .unwrap_err();
                    assert!(
                        error
                            .downcast_ref::<crate::errors::HttpClientError>()
                            .is_none()
                    );
                    let message = error.to_string();
                    assert!(message.starts_with("Error 401 (Headers="));
                    assert!(message.contains("x-diagnostic"));
                    assert!(message.ends_with(": denied"));
                    let error = crate::dist::http::common::bincode_req_fut::<u64>(client.get(url))
                        .await
                        .unwrap_err();
                    assert!(
                        error
                            .downcast_ref::<crate::errors::HttpClientError>()
                            .is_some()
                    );
                    server.abort();
                }
            }
        }

        pub(super) mod handlers {
            use super::super::JobId;
            use super::super::RunJobHttpRequest;
            use super::Error;
            use crate::dist::{
                AssignJobResult, InputsReader, RunJobResult, SubmitToolchainResult, ToolchainReader,
            };
            use crate::dist::{ServerIncoming, ServerOutgoing, Toolchain};
            use flate2::read::ZlibDecoder as ZlibReadDecoder;
            use std::sync::Arc;
            use warp::reject::Rejection;

            pub async fn assign_job(
                job_id: JobId,
                toolchain: Toolchain,
                handler: Arc<dyn ServerIncoming>,
            ) -> Result<AssignJobResult, Rejection> {
                let res = handler
                    .handle_assign_job(job_id, toolchain)
                    .await
                    .map_err(Error::Internal)?;

                Ok(res)
            }

            pub async fn submit_toolchain(
                job_id: JobId,
                handler: Arc<dyn ServerIncoming>,
                requester: Arc<dyn ServerOutgoing>,
                toolchain_rdr: ToolchainReader<'static>,
            ) -> Result<SubmitToolchainResult, Rejection> {
                let res = handler
                    .handle_submit_toolchain(requester.as_ref(), job_id, toolchain_rdr)
                    .await
                    .map_err(Error::Internal)?;

                Ok(res)
            }

            pub async fn run_job(
                job_id: JobId,
                handler: Arc<dyn ServerIncoming>,
                requester: Arc<dyn ServerOutgoing>,
                mut body: super::super::RequestReader,
            ) -> Result<RunJobResult, Rejection> {
                use crate::errors::Context;
                use tokio::io::AsyncReadExt;

                let length = body
                    .read_u32()
                    .await
                    .context("failed to read run job input length")
                    .map_err(Error::Internal)? as u64;
                if length > super::super::MAX_BINCODE_REQUEST_SIZE {
                    return Err(super::super::BincodeError::Parse(Box::new(
                        bincode::ErrorKind::SizeLimit,
                    ))
                    .into());
                }
                let mut header = (&mut body).take(length);
                let RunJobHttpRequest { command, outputs } =
                    super::super::read_bincode(&mut header)
                        .await
                        .context("failed to deserialize run job request")
                        .map_err(Error::Internal)?;
                if header.limit() != 0 {
                    return Err(super::super::BincodeError::Parse(Box::new(
                        bincode::ErrorKind::Io(std::io::ErrorKind::UnexpectedEof.into()),
                    ))
                    .into());
                }

                // Only the blocking builder reads the compressed tail of the request.
                let inputs_rdr = InputsReader::new(ZlibReadDecoder::new(
                    tokio_util::io::SyncIoBridge::new(body),
                ));

                // A disconnected client must not cancel the scheduler's Complete update.
                tokio::spawn(async move {
                    handler
                        .handle_run_job(requester.as_ref(), job_id, command, outputs, inputs_rdr)
                        .await
                })
                .await
                .context("job handler task failed")
                .map_err(Error::Internal)?
                .map_err(|err| Error::Internal(err).into())
            }
        }
    }

    mod scheduler_api_v1 {
        use super::ClientVisibleMsg;
        use thiserror::Error;

        pub use filters::api;

        #[derive(Error, Debug)]
        pub enum Error {
            #[error("no_bearer_auth")]
            AuthorizationHeaderBroken,
            #[error("bearer_auth_failed")]
            BearerAuthFailed(ClientVisibleMsg),
            #[error(transparent)]
            Internal(anyhow::Error),
            #[error("server cert not available")]
            ServerCertificateUnavailable,
            #[error("bad request")]
            BadRequest,
            #[error("invalid_bearer_token_mismatched_address")]
            InvalidBearerTokenMismatchedAddress,
            #[error("invalid_bearer_token")]
            InvalidBearerToken,
        }

        impl warp::reject::Reject for Error {}

        pub(super) mod filters {
            use super::super::{
                ClientAuthCheck, ClientVisibleMsg, SchedulerRequester, ServerAuthCheck,
            };
            use super::super::{
                bearer_http_auth, bincode_input, common_rejection, error_response,
                make_401_with_body, prepare_response, toolchain,
            };
            use super::{Error, handlers};
            use crate::dist;
            use crate::dist::{JobId, ServerId};
            use std::collections::HashMap;
            use std::convert::Infallible;
            use std::net::SocketAddr;
            use std::sync::Arc;
            use tokio::sync::Mutex;
            use warp::http::header::ACCEPT;
            use warp::{
                Filter, Rejection, Reply,
                http::{
                    StatusCode,
                    header::{HeaderMap, HeaderValue},
                },
                reply::{self, Response},
            };

            async fn handle_rejection(err: Rejection) -> Result<Response, Infallible> {
                let response = if let Some(e) = err.find::<Error>() {
                    match e {
                        Error::BearerAuthFailed(msg) => {
                            warn!("Bearer auth failed: {:?}", msg);
                            make_401_with_body(
                                "bearer_auth_failed",
                                ClientVisibleMsg(msg.0.clone()),
                            )
                        }
                        Error::AuthorizationHeaderBroken => {
                            make_401_with_body("no_bearer_auth", ClientVisibleMsg(String::new()))
                        }
                        Error::InvalidBearerToken => make_401_with_body(
                            "invalid_bearer_token",
                            ClientVisibleMsg(String::new()),
                        ),
                        Error::InvalidBearerTokenMismatchedAddress => make_401_with_body(
                            "invalid_bearer_token_mismatched_address",
                            ClientVisibleMsg(String::new()),
                        ),
                        Error::BadRequest => {
                            reply::with_status(warp::reply(), StatusCode::BAD_REQUEST)
                                .into_response()
                        }
                        Error::Internal(_) | Error::ServerCertificateUnavailable => {
                            error_response(e, StatusCode::INTERNAL_SERVER_ERROR)
                        }
                    }
                } else {
                    common_rejection(err)
                };
                Ok(response)
            }

            pub fn api(
                requester: Arc<SchedulerRequester>,
                auth: Arc<dyn ClientAuthCheck>,
                s: Arc<dyn dist::SchedulerIncoming>,
                certificates: Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,
                check_server_auth: ServerAuthCheck,
            ) -> impl Filter<Extract = impl Reply, Error = Infallible> + Clone {
                let routes = alloc_job(
                    requester.clone(),
                    auth.clone(),
                    s.clone(),
                    certificates.clone(),
                )
                .or(server_certificate(certificates.clone()))
                .or(heartbeat_server(
                    check_server_auth.clone(),
                    s.clone(),
                    certificates,
                    requester,
                ))
                .or(job_state(check_server_auth, s.clone()))
                .or(status(s))
                .recover(handle_rejection);
                super::super::log_requests(routes)
            }

            // POST /api/v1/scheduler/alloc_job
            fn alloc_job(
                requester: Arc<SchedulerRequester>,
                auth: Arc<dyn ClientAuthCheck>,
                s: Arc<dyn dist::SchedulerIncoming>,
                certificates: Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,
            ) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
                warp::path!("api" / "v1" / "scheduler" / "alloc_job")
                    .and(warp::post())
                    .and(with_client_authorizer(auth))
                    .and(warp::header::headers_cloned())
                    .and_then(authorize)
                    .untuple_one()
                    .and(with_handler(s))
                    .and(toolchain())
                    .and(with_requester(requester))
                    .and(with_certificates(certificates))
                    .and_then(handlers::alloc_job)
                    .and(warp::filters::header::optional::<String>(ACCEPT.as_str()))
                    .and_then(prepare_response)
            }

            // GET /api/v1/scheduler/server_certificate/{server_id: ServerId})
            fn server_certificate(
                certificates: Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,
            ) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
                warp::path!("api" / "v1" / "scheduler" / "server_certificate" / ServerId)
                    .and(warp::get())
                    .and(with_certificates(certificates))
                    .and_then(handlers::server_certificate)
                    .and(warp::filters::header::optional::<String>(ACCEPT.as_str()))
                    .and_then(prepare_response)
            }

            // POST /api/v1/scheduler/heartbeat_server
            fn heartbeat_server(
                check_server_auth: ServerAuthCheck,
                s: Arc<dyn dist::SchedulerIncoming>,
                certificates: Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,
                requester: Arc<SchedulerRequester>,
            ) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
                warp::path!("api" / "v1" / "scheduler" / "heartbeat_server")
                    .and(warp::post())
                    .and(with_server_auth(check_server_auth))
                    .and(warp::header::headers_cloned())
                    .and(warp::addr::remote())
                    .and_then(auth_server)
                    .and(with_handler(s))
                    .and(bincode_input())
                    .and(with_certificates(certificates))
                    .and(with_requester(requester))
                    .and_then(handlers::heartbeat_server)
                    .and(warp::filters::header::optional::<String>(ACCEPT.as_str()))
                    .and_then(prepare_response)
            }

            // POST /api/v1/scheduler/job_state/{job_id: JobId}
            fn job_state(
                check_server_auth: ServerAuthCheck,
                s: Arc<dyn dist::SchedulerIncoming>,
            ) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
                warp::path!("api" / "v1" / "scheduler" / "job_state" / JobId)
                    .and(warp::post())
                    .and(
                        with_server_auth(check_server_auth)
                            .and(warp::header::headers_cloned())
                            .and(warp::addr::remote())
                            .and_then(auth_server),
                    )
                    .and(with_handler(s))
                    .and(bincode_input())
                    .and_then(handlers::job_state)
                    .and(warp::filters::header::optional::<String>(ACCEPT.as_str()))
                    .and_then(prepare_response)
            }

            // GET /api/v1/scheduler/status
            fn status(
                s: Arc<dyn dist::SchedulerIncoming>,
            ) -> impl Filter<Extract = (warp::reply::Response,), Error = Rejection> + Clone
            {
                warp::path!("api" / "v1" / "scheduler" / "status")
                    .and(warp::get())
                    .and(with_handler(s))
                    .and_then(handlers::status)
                    .and(warp::filters::header::optional::<String>(ACCEPT.as_str()))
                    .and_then(prepare_response)
            }

            fn with_handler(
                handler: Arc<dyn dist::SchedulerIncoming>,
            ) -> impl Filter<Extract = (Arc<dyn dist::SchedulerIncoming>,), Error = Infallible> + Clone
            {
                warp::any().map(move || handler.clone())
            }

            fn with_requester(
                requester: Arc<SchedulerRequester>,
            ) -> impl Filter<Extract = (Arc<SchedulerRequester>,), Error = Infallible> + Clone
            {
                warp::any().map(move || requester.clone())
            }

            fn with_certificates(
                certificates: Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,
            ) -> impl Filter<
                Extract = (Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,),
                Error = Infallible,
            > + Clone {
                warp::any().map(move || certificates.clone())
            }

            fn with_server_auth(
                check_server_auth: ServerAuthCheck,
            ) -> impl Filter<Extract = (ServerAuthCheck,), Error = Infallible> + Clone {
                warp::any().map(move || check_server_auth.clone())
            }

            fn with_client_authorizer(
                client_authorizer: Arc<dyn ClientAuthCheck>,
            ) -> impl Filter<Extract = (Arc<dyn ClientAuthCheck>,), Error = Infallible> + Clone
            {
                warp::any().map(move || client_authorizer.clone())
            }

            async fn authorize(
                check_client_auth: Arc<dyn ClientAuthCheck>,
                headers: HeaderMap,
            ) -> Result<(), Rejection> {
                let token = bearer_http_auth(&headers).ok_or(Error::AuthorizationHeaderBroken)?;

                check_client_auth
                    .check(token)
                    .await
                    .map_err(Error::BearerAuthFailed)?;

                Ok(())
            }

            async fn auth_server(
                check_server_auth: ServerAuthCheck,
                headers: HeaderMap<HeaderValue>,
                remote: Option<SocketAddr>,
            ) -> Result<ServerId, Rejection> {
                let token = bearer_http_auth(&headers).ok_or(Error::InvalidBearerToken)?;
                match check_server_auth(token) {
                    Some(server_id) => {
                        let origin_ip = if let Some(header_val) = headers.get("X-Real-IP") {
                            trace!("X-Real-IP: {:?}", header_val);
                            match header_val.to_str().map_err(anyhow::Error::from).and_then(
                                |value| value.parse::<std::net::IpAddr>().map_err(Into::into),
                            ) {
                                Ok(ip) => ip,
                                Err(err) => {
                                    warn!(
                                        "X-Real-IP value {:?} could not be parsed: {:?}",
                                        header_val, err
                                    );
                                    return Err(warp::reject::custom(Error::BadRequest));
                                }
                            }
                        } else {
                            remote.ok_or(Error::BadRequest)?.ip()
                        };

                        if server_id.addr().ip() != origin_ip {
                            trace!("server ip: {:?}", server_id.addr().ip());
                            trace!("request ip: {:?}", remote.map(|addr| addr.ip()));
                            Err(warp::reject::custom(
                                Error::InvalidBearerTokenMismatchedAddress,
                            ))
                        } else {
                            Ok(server_id)
                        }
                    }
                    None => Err(warp::reject::custom(Error::InvalidBearerToken)),
                }
            }

            #[cfg(test)]
            mod test {
                use super::*;

                use crate::dist::http::server::{
                    HeartbeatServerHttpRequest, Scheduler, create_https_cert_and_privkey,
                };
                use crate::dist::{
                    AllocJobResult, HeartbeatServerResult, JobAuthorizer, JobState,
                    SchedulerIncoming, SchedulerOutgoing, SchedulerStatusResult, ServerNonce,
                    Toolchain, UpdateJobStateResult,
                };
                use async_trait::async_trait;
                use serde_json::{Value, json};
                use warp::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};

                struct ClientAuth;
                #[async_trait]
                impl ClientAuthCheck for ClientAuth {
                    async fn check(&self, token: &str) -> Result<(), ClientVisibleMsg> {
                        if token == "allowed" {
                            Ok(())
                        } else {
                            Err(ClientVisibleMsg::from_nonsensitive(
                                "permission denied".into(),
                            ))
                        }
                    }
                }

                struct FailingScheduler;
                fn failure(operation: &str) -> anyhow::Error {
                    anyhow::anyhow!("root cause")
                        .context("middle cause")
                        .context(operation.to_owned())
                }
                fn expected_failure(operation: &str) -> Value {
                    json!({"description": operation, "cause": {
                        "description": "middle cause", "cause": {
                            "description": "root cause", "cause": null
                        }
                    }})
                }
                #[async_trait]
                impl SchedulerIncoming for FailingScheduler {
                    async fn handle_alloc_job(
                        &self,
                        _: &dyn SchedulerOutgoing,
                        _: Toolchain,
                    ) -> anyhow::Result<AllocJobResult> {
                        Err(failure("allocation failed"))
                    }
                    fn handle_heartbeat_server(
                        &self,
                        _: ServerId,
                        _: ServerNonce,
                        _: usize,
                        _: Box<dyn JobAuthorizer>,
                    ) -> anyhow::Result<HeartbeatServerResult> {
                        Err(failure("heartbeat failed"))
                    }
                    fn handle_update_job_state(
                        &self,
                        _: JobId,
                        _: ServerId,
                        _: JobState,
                    ) -> anyhow::Result<UpdateJobStateResult> {
                        Err(failure("state update failed"))
                    }
                    fn handle_status(&self) -> anyhow::Result<SchedulerStatusResult> {
                        Err(failure("status failed"))
                    }
                }

                fn server_auth() -> ServerAuthCheck {
                    Arc::new(|token| {
                        (token == "server")
                            .then(|| ServerId::new("127.0.0.1:10000".parse().unwrap()))
                    })
                }
                fn routes() -> impl Filter<Extract = impl Reply, Error = Infallible> + Clone {
                    api(
                        Arc::new(SchedulerRequester {
                            client: Mutex::new(crate::util::new_reqwest_client().unwrap()),
                        }),
                        Arc::new(ClientAuth),
                        Arc::new(FailingScheduler),
                        Arc::new(Mutex::new(HashMap::new())),
                        server_auth(),
                    )
                }
                fn toolchain_body() -> Vec<u8> {
                    bincode::serialize(&Toolchain {
                        archive_id: "0".repeat(64),
                    })
                    .unwrap()
                }
                fn heartbeat_body(pem: Vec<u8>) -> Vec<u8> {
                    bincode::serialize(&HeartbeatServerHttpRequest {
                        jwt_key: vec![1, 2, 3],
                        num_cpus: 1,
                        server_nonce: ServerNonce::new(),
                        cert_digest: vec![1],
                        cert_pem: pem,
                    })
                    .unwrap()
                }

                #[tokio::test]
                async fn test_handler_error_chains() {
                    let api = routes();
                    let (_, pem, _) =
                        create_https_cert_and_privkey("127.0.0.1:0".parse().unwrap()).unwrap();
                    for (method, endpoint, token, body, description) in [
                        (
                            "POST",
                            "alloc_job",
                            "allowed",
                            toolchain_body(),
                            "allocation failed",
                        ),
                        (
                            "POST",
                            "heartbeat_server",
                            "server",
                            heartbeat_body(pem),
                            "heartbeat failed",
                        ),
                        (
                            "POST",
                            "job_state/1",
                            "server",
                            bincode::serialize(&JobState::Ready).unwrap(),
                            "state update failed",
                        ),
                        ("GET", "status", "allowed", vec![], "status failed"),
                    ] {
                        let response = warp::test::request()
                            .method(method)
                            .path(&format!("/api/v1/scheduler/{endpoint}"))
                            .remote_addr("127.0.0.1:12345".parse().unwrap())
                            .header(AUTHORIZATION, format!("Bearer {token}"))
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .body(body)
                            .reply(&api)
                            .await;
                        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                        assert_eq!(
                            serde_json::from_slice::<Value>(response.body()).unwrap(),
                            expected_failure(description)
                        );
                    }
                }

                #[tokio::test]
                async fn test_auth_response_matrix() {
                    let api = routes();
                    for endpoint in ["alloc_job", "heartbeat_server", "job_state/1"] {
                        for header in [
                            None,
                            Some("Basic token"),
                            Some("Bearer"),
                            Some("Bearer rejected"),
                        ] {
                            let mut request = warp::test::request()
                                .method("POST")
                                .path(&format!("/api/v1/scheduler/{endpoint}"));
                            if let Some(header) = header {
                                request = request.header(AUTHORIZATION, header);
                            }
                            let response = request.reply(&api).await;
                            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                            assert!(!response.headers().contains_key(CONTENT_TYPE));
                            let (challenge, body) = if endpoint == "alloc_job" {
                                if header == Some("Bearer rejected") {
                                    ("bearer_auth_failed", "permission denied")
                                } else {
                                    ("no_bearer_auth", "")
                                }
                            } else {
                                ("invalid_bearer_token", "")
                            };
                            assert_eq!(
                                response.headers()[WWW_AUTHENTICATE],
                                format!("Bearer error=\"{challenge}\"")
                            );
                            assert_eq!(response.body().as_ref(), body.as_bytes());
                        }
                    }
                }

                #[tokio::test]
                async fn test_server_origin_errors() {
                    let api = routes();
                    for endpoint in ["heartbeat_server", "job_state/1"] {
                        for origin in [
                            None,
                            Some(HeaderValue::from_static("not-an-ip")),
                            Some(HeaderValue::from_bytes(&[0xff]).unwrap()),
                        ] {
                            let mut request = warp::test::request()
                                .method("POST")
                                .path(&format!("/api/v1/scheduler/{endpoint}"))
                                .header(AUTHORIZATION, "Bearer server");
                            if let Some(origin) = origin {
                                request = request.header("x-real-ip", origin);
                            }
                            let response = request.reply(&api).await;
                            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                            assert!(response.body().is_empty());
                        }
                        for forwarded in [false, true] {
                            let mut request = warp::test::request()
                                .method("POST")
                                .path(&format!("/api/v1/scheduler/{endpoint}"))
                                .header(AUTHORIZATION, "Bearer server");
                            if forwarded {
                                request = request.header("x-real-ip", "127.0.0.2");
                            } else {
                                request = request.remote_addr("127.0.0.2:12345".parse().unwrap());
                            }
                            let response = request.reply(&api).await;
                            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                            assert_eq!(
                                response.headers()[WWW_AUTHENTICATE],
                                "Bearer error=\"invalid_bearer_token_mismatched_address\""
                            );
                            assert!(!response.headers().contains_key(CONTENT_TYPE));
                            assert!(response.body().is_empty());
                        }
                    }
                }

                #[tokio::test]
                async fn test_binary_input_errors() {
                    let api = routes();
                    for (endpoint, token, body, description) in [
                        (
                            "alloc_job",
                            "allowed",
                            toolchain_body(),
                            "allocation failed",
                        ),
                        (
                            "heartbeat_server",
                            "server",
                            vec![],
                            "error while parsing the bincode body",
                        ),
                        (
                            "job_state/1",
                            "server",
                            bincode::serialize(&JobState::Ready).unwrap(),
                            "state update failed",
                        ),
                    ] {
                        for content_type in [
                            None,
                            Some("text/plain"),
                            Some("Application/Octet-Stream"),
                            Some("application/octet-stream"),
                            Some("application/octet-stream; version=1"),
                            Some("application/octet-stream-suffix"),
                        ] {
                            let mut request = warp::test::request()
                                .method("POST")
                                .path(&format!("/api/v1/scheduler/{endpoint}"))
                                .remote_addr("127.0.0.1:12345".parse().unwrap())
                                .header(AUTHORIZATION, format!("Bearer {token}"))
                                .body(body.clone());
                            if let Some(content_type) = content_type {
                                request = request.header(CONTENT_TYPE, content_type);
                            }
                            let response = request.reply(&api).await;
                            let error: Value = serde_json::from_slice(response.body()).unwrap();
                            if content_type
                                .is_some_and(|v| v.starts_with("application/octet-stream"))
                            {
                                assert_eq!(error["description"], description);
                                assert_eq!(
                                    response.status(),
                                    if endpoint == "heartbeat_server" {
                                        StatusCode::BAD_REQUEST
                                    } else {
                                        StatusCode::INTERNAL_SERVER_ERROR
                                    }
                                );
                            } else {
                                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                                assert_eq!(
                                    error,
                                    json!({"description": "the request didn't have a binary content type", "cause": null})
                                );
                            }
                        }
                        let response = warp::test::request()
                            .method("POST")
                            .path(&format!("/api/v1/scheduler/{endpoint}"))
                            .remote_addr("127.0.0.1:12345".parse().unwrap())
                            .header(AUTHORIZATION, format!("Bearer {token}"))
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .body([0])
                            .reply(&api)
                            .await;
                        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                        let error: Value = serde_json::from_slice(response.body()).unwrap();
                        assert_eq!(error["description"], "error while parsing the bincode body");
                        assert!(error["cause"]["description"].as_str().is_some());
                    }
                }

                #[tokio::test]
                async fn test_certificate_errors() {
                    let api = routes();
                    let response = warp::test::request()
                        .path("/api/v1/scheduler/server_certificate/127.0.0.1:10000")
                        .reply(&api)
                        .await;
                    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    assert_eq!(
                        serde_json::from_slice::<Value>(response.body()).unwrap(),
                        json!({"description": "server cert not available", "cause": null})
                    );
                    let pem =
                        b"-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n".to_vec();
                    let description = if reqwest::Certificate::from_pem(&pem).is_err() {
                        "failed to interpret pem as certificate"
                    } else {
                        // With rustls, reqwest defers PEM validation until client construction.
                        "failed to create a HTTP client"
                    };
                    let response = warp::test::request()
                        .method("POST")
                        .path("/api/v1/scheduler/heartbeat_server")
                        .header(AUTHORIZATION, "Bearer server")
                        .header("x-real-ip", "127.0.0.1")
                        .header(CONTENT_TYPE, "application/octet-stream")
                        .body(heartbeat_body(pem))
                        .reply(&api)
                        .await;
                    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    let error: Value = serde_json::from_slice(response.body()).unwrap();
                    assert_eq!(error["description"], description);
                    assert!(error["cause"]["description"].as_str().is_some());
                }

                #[tokio::test]
                async fn test_response_serialization_failure() {
                    struct Unserializable;
                    impl serde::Serialize for Unserializable {
                        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                            Err(serde::ser::Error::custom("injected serialization failure"))
                        }
                    }
                    let route = warp::any()
                        .and_then(|| prepare_response(Unserializable, None))
                        .recover(handle_rejection);
                    let response = warp::test::request().reply(&route).await;
                    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    assert_eq!(
                        serde_json::from_slice::<Value>(response.body()).unwrap(),
                        json!({"description": "Failed to serialize response body", "cause": {"description": "injected serialization failure", "cause": null}})
                    );
                }

                #[tokio::test]
                async fn test_unknown_routes_and_methods() {
                    let api = routes();
                    for (method, path) in [
                        ("GET", "/unknown"),
                        ("POST", "/api/v1/scheduler/status"),
                        ("POST", "/api/v1/scheduler/job_state/not-a-job"),
                        ("GET", "/api/v1/scheduler/server_certificate/not-an-address"),
                    ] {
                        let response = warp::test::request()
                            .method(method)
                            .path(path)
                            .reply(&api)
                            .await;
                        assert_eq!(response.status(), StatusCode::NOT_FOUND);
                        assert!(response.body().is_empty());
                    }
                }

                #[tokio::test]
                async fn test_scheduler_bind_failure_is_result() {
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let scheduler = Scheduler::new(
                        listener.local_addr().unwrap(),
                        FailingScheduler,
                        Box::new(ClientAuth),
                        server_auth(),
                    );
                    let error = scheduler.start().await.unwrap_err();
                    assert!(
                        error
                            .to_string()
                            .starts_with("Failed to start http server for sccache scheduler: ")
                    );
                }

                #[tokio::test]
                async fn test_client_auth_error_message() {
                    let route = warp::any().and_then(|| {
                        handle_rejection(warp::reject::custom(Error::BearerAuthFailed(
                            ClientVisibleMsg::from_nonsensitive("permission denied".into()),
                        )))
                    });
                    let response = warp::test::request().reply(&route).await;
                    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                    assert_eq!(
                        response.headers()[WWW_AUTHENTICATE],
                        "Bearer error=\"bearer_auth_failed\""
                    );
                    assert_eq!(response.body().as_ref(), b"permission denied");
                }
            }
        }

        pub(super) mod handlers {
            use super::super::AllocJobHttpResponse;
            use super::super::{HeartbeatServerHttpRequest, ServerCertificateHttpResponse};
            use super::super::{JWTJobAuthorizer, JobId, SchedulerRequester};
            use super::Error;
            use crate::dist::{self, ServerId};
            use crate::dist::{
                HeartbeatServerResult, JobState, SchedulerStatusResult, UpdateJobStateResult,
            };
            use crate::errors::Context;
            use std::collections::HashMap;
            use std::sync::Arc;
            use tokio::sync::Mutex;
            use warp::reject::Rejection;

            pub async fn alloc_job(
                handler: Arc<dyn dist::SchedulerIncoming>,
                toolchain: dist::Toolchain,
                requester: Arc<SchedulerRequester>,
                certs: Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,
            ) -> Result<AllocJobHttpResponse, Rejection> {
                let alloc_job_res = handler
                    .handle_alloc_job(requester.as_ref(), toolchain)
                    .await
                    .map_err(Error::Internal)?;

                let certs = certs.lock().await;
                let res = AllocJobHttpResponse::from_alloc_job_result(alloc_job_res, &certs);

                Ok(res)
            }

            pub async fn server_certificate(
                server_id: ServerId,
                certificates: Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,
            ) -> Result<ServerCertificateHttpResponse, Rejection> {
                let certs = certificates.lock().await;

                let (cert_digest, cert_pem) = certs
                    .get(&server_id)
                    .cloned()
                    .ok_or(Error::ServerCertificateUnavailable)?;
                let res = ServerCertificateHttpResponse {
                    cert_digest,
                    cert_pem,
                };

                Ok(res)
            }

            pub async fn heartbeat_server(
                server_id: ServerId,
                handler: Arc<dyn dist::SchedulerIncoming>,
                heartbeat_server: HeartbeatServerHttpRequest,
                server_certificates: Arc<Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>>>,
                requester: Arc<SchedulerRequester>,
            ) -> Result<HeartbeatServerResult, Rejection> {
                trace!(target: "sccache_heartbeat", "heartbeat_server: {:?}", heartbeat_server);
                let HeartbeatServerHttpRequest {
                    num_cpus,
                    jwt_key,
                    server_nonce,
                    cert_digest,
                    cert_pem,
                } = heartbeat_server;

                {
                    let mut client = requester.client.lock().await;
                    let mut certs = server_certificates.lock().await;
                    maybe_update_certs(&mut client, &mut certs, server_id, cert_digest, cert_pem)
                        .await
                        .map_err(Error::Internal)?;
                }

                let job_authorizer = Box::new(JWTJobAuthorizer::new(jwt_key));
                let res: HeartbeatServerResult = handler
                    .handle_heartbeat_server(server_id, server_nonce, num_cpus, job_authorizer)
                    .map_err(Error::Internal)?;

                Ok(res)
            }

            pub async fn job_state(
                job_id: JobId,
                server_id: ServerId,
                handler: Arc<dyn dist::SchedulerIncoming>,
                job_state: JobState,
            ) -> Result<UpdateJobStateResult, Rejection> {
                let res = handler
                    .handle_update_job_state(job_id, server_id, job_state)
                    .map_err(Error::Internal)?;

                Ok(res)
            }

            pub async fn status(
                handler: Arc<dyn dist::SchedulerIncoming>,
            ) -> Result<SchedulerStatusResult, Rejection> {
                let res: SchedulerStatusResult =
                    handler.handle_status().map_err(Error::Internal)?;
                Ok(res)
            }

            async fn maybe_update_certs(
                client: &mut reqwest::Client,
                certs: &mut HashMap<ServerId, (Vec<u8>, Vec<u8>)>,
                server_id: ServerId,
                cert_digest: Vec<u8>,
                cert_pem: Vec<u8>,
            ) -> crate::errors::Result<()> {
                if let Some((saved_cert_digest, _)) = certs.get(&server_id)
                    && saved_cert_digest == &cert_digest
                {
                    return Ok(());
                }
                info!(
                    "Adding new certificate for {} to scheduler",
                    server_id.addr()
                );

                let mut client_builder = crate::util::dist_server_client_builder()?;
                // Add all the certificates we know about
                client_builder = client_builder
                    .tls_certs_merge([reqwest::Certificate::from_pem(&cert_pem)
                        .context("failed to interpret pem as certificate")?]);
                for (_, cert_pem) in certs.values() {
                    client_builder = client_builder
                        .tls_certs_merge([reqwest::Certificate::from_pem(cert_pem)
                            .context("failed to interpret pem as certificate")?]);
                }
                // Finish the client
                let new_client = client_builder
                    .build()
                    .context("failed to create a HTTP client")?;
                // Use the updated certificates
                *client = new_client;
                certs.insert(server_id, (cert_digest, cert_pem));
                Ok(())
            }

            #[cfg(test)]
            mod test {
                use super::*;
                use crate::dist::http::server::{bind_https, create_https_cert_and_privkey};
                use warp::Filter;

                #[tokio::test]
                async fn test_update_certs_preserves_existing_roots() {
                    let mut client = crate::util::new_reqwest_client().unwrap();
                    let mut certs = HashMap::new();
                    let mut servers = Vec::new();
                    for _ in 0..2 {
                        let (digest, pem, key) =
                            create_https_cert_and_privkey("127.0.0.1:0".parse().unwrap()).unwrap();
                        let (address, server) = bind_https(
                            "127.0.0.1:0".parse().unwrap(),
                            pem.clone(),
                            key,
                            warp::any().map(|| "ok"),
                        )
                        .await
                        .unwrap();
                        servers.push(tokio::spawn(server));
                        maybe_update_certs(
                            &mut client,
                            &mut certs,
                            ServerId::new(address),
                            digest,
                            pem,
                        )
                        .await
                        .unwrap();
                    }
                    assert_eq!(certs.len(), 2);
                    for server_id in certs.keys() {
                        let response = client
                            .get(format!("https://{}/", server_id.addr()))
                            .send()
                            .await
                            .unwrap();
                        assert!(response.status().is_success());
                        assert_eq!(response.text().await.unwrap(), "ok");
                    }
                    let unknown_server = ServerId::new("127.0.0.1:1".parse().unwrap());
                    assert!(
                        maybe_update_certs(
                            &mut client,
                            &mut certs,
                            unknown_server,
                            vec![],
                            b"-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n".to_vec(),
                        )
                        .await
                        .is_err()
                    );
                    assert!(!certs.contains_key(&unknown_server));
                    for server in servers {
                        server.abort();
                    }
                }
            }
        }
    }

    pub struct Scheduler<S> {
        public_addr: SocketAddr,
        handler: S,
        // Is this client permitted to use the scheduler?
        check_client_auth: Box<dyn ClientAuthCheck>,
        // Do we believe the server is who they appear to be?
        check_server_auth: ServerAuthCheck,
    }

    impl<S: dist::SchedulerIncoming + 'static> Scheduler<S> {
        pub fn new(
            public_addr: SocketAddr,
            handler: S,
            check_client_auth: Box<dyn ClientAuthCheck>,
            check_server_auth: ServerAuthCheck,
        ) -> Self {
            Self {
                public_addr,
                handler,
                check_client_auth,
                check_server_auth,
            }
        }

        pub async fn start(self) -> Result<Infallible> {
            self.start_with_ready(|| Ok(())).await
        }

        pub async fn start_with_ready(
            self,
            on_ready: impl FnOnce() -> Result<()>,
        ) -> Result<Infallible> {
            let Self {
                public_addr,
                handler,
                check_client_auth,
                check_server_auth,
            } = self;
            let client = new_reqwest_client().context("failed to build scheduler HTTP client")?;
            let requester = Arc::new(SchedulerRequester {
                client: AsyncMutex::new(client),
            });

            let check_client_auth = Arc::from(check_client_auth);
            let handler = Arc::from(handler);
            let server_certificates = Arc::new(AsyncMutex::new(HashMap::new()));
            let api = scheduler_api_v1::api(
                requester,
                check_client_auth,
                handler,
                server_certificates,
                check_server_auth,
            );
            let listener = tokio::net::TcpListener::bind(public_addr)
                .await
                .map_err(|e| anyhow!("Failed to start http server for sccache scheduler: {}", e))?;
            info!("Scheduler listening for clients on {}", public_addr);
            on_ready().context("failed to report scheduler readiness")?;
            warp::serve(api).incoming(listener).run().await;

            bail!("Scheduler terminated unexpectedly")
        }
    }
    pub struct SchedulerRequester {
        client: AsyncMutex<reqwest::Client>,
    }

    #[async_trait]
    impl dist::SchedulerOutgoing for SchedulerRequester {
        async fn do_assign_job(
            &self,
            server_id: ServerId,
            job_id: JobId,
            tc: Toolchain,
            auth: String,
        ) -> Result<AssignJobResult> {
            let url = urls::server_assign_job(server_id, job_id);
            let req = self.client.lock().await.post(url);
            bincode_req(req.bearer_auth(auth).bincode(&tc)?)
                .await
                .context("POST to scheduler assign_job failed")
        }
    }

    // Bind before starting heartbeats so the scheduler never sees an unreachable builder.
    async fn bind_https<F>(
        address: SocketAddr,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        routes: F,
    ) -> Result<(SocketAddr, impl Future<Output = std::io::Result<()>>)>
    where
        F: warp::Filter<Error = Infallible> + Clone + Send + Sync + 'static,
        F::Extract: warp::Reply,
    {
        use axum_server::tls_rustls::RustlsConfig;
        use tower::make::Shared;

        let config = RustlsConfig::from_pem(cert_pem, key_pem).await?;
        let listener = std::net::TcpListener::bind(address)?;
        let address = listener.local_addr()?;
        let server = axum_server::from_tcp_rustls(listener, config)?;
        Ok((address, server.serve(Shared::new(warp::service(routes)))))
    }

    pub struct Server<S> {
        bind_address: SocketAddr,
        scheduler_url: reqwest::Url,
        scheduler_auth: String,
        // HTTPS pieces all the builders will use for connection encryption
        cert_digest: Vec<u8>,
        cert_pem: Vec<u8>,
        privkey_pem: Vec<u8>,
        // Key used to sign any requests relating to jobs
        jwt_key: Vec<u8>,
        // Randomly generated nonce to allow the scheduler to detect server restarts
        server_nonce: ServerNonce,
        handler: S,
    }

    impl<S: dist::ServerIncoming + 'static> Server<S> {
        pub fn new(
            public_addr: SocketAddr,
            bind_address: Option<SocketAddr>,
            scheduler_url: reqwest::Url,
            scheduler_auth: String,
            handler: S,
        ) -> Result<Self> {
            let (cert_digest, cert_pem, privkey_pem) =
                create_https_cert_and_privkey(public_addr)
                    .context("failed to create HTTPS certificate for server")?;
            let mut jwt_key = vec![0; JWT_KEY_LENGTH];
            OsRng.fill_bytes(&mut jwt_key);
            let server_nonce = ServerNonce::new();

            Ok(Self {
                bind_address: bind_address.unwrap_or(public_addr),
                scheduler_url,
                scheduler_auth,
                cert_digest,
                cert_pem,
                privkey_pem,
                jwt_key,
                server_nonce,
                handler,
            })
        }

        pub async fn start(self) -> Result<Infallible> {
            let Self {
                bind_address,
                scheduler_url,
                scheduler_auth,
                cert_digest,
                cert_pem,
                privkey_pem,
                jwt_key,
                server_nonce,
                handler,
            } = self;

            let handler = Arc::new(handler);

            let heartbeat_req = HeartbeatServerHttpRequest {
                num_cpus: num_cpus(),
                jwt_key: jwt_key.clone(),
                server_nonce,
                cert_digest,
                cert_pem: cert_pem.clone(),
            };
            let job_authorizer = Arc::new(JWTJobAuthorizer::new(jwt_key));
            let heartbeat_url = urls::scheduler_heartbeat_server(&scheduler_url);
            let requester = Arc::new(ServerRequester {
                client: new_reqwest_client()
                    .context("failed to build scheduler requester HTTP client")?,
                scheduler_url,
                scheduler_auth: scheduler_auth.clone(),
            });
            let heartbeat_client =
                new_reqwest_client().context("failed to build heartbeat HTTP client")?;

            let api = distserver_api_v1::api(job_authorizer, handler, requester);

            let (_, server) = bind_https(bind_address, cert_pem, privkey_pem, api)
                .await
                .map_err(|e| anyhow!("Failed to start http server for sccache server: {}", e))?;

            let heartbeat = async move {
                use tokio::time;

                loop {
                    trace!(target: "sccache_heartbeat", "Performing heartbeat");
                    match bincode_req(
                        heartbeat_client
                            .post(heartbeat_url.clone())
                            .bearer_auth(scheduler_auth.clone())
                            .bincode(&heartbeat_req)
                            .expect("failed to serialize a heartbeat"),
                    )
                    .await
                    {
                        Ok(HeartbeatServerResult { is_new }) => {
                            trace!(target: "sccache_heartbeat", "Heartbeat success is_new={}", is_new);
                            // TODO: if is_new, terminate all running jobs
                            if is_new {
                                info!("Server connected to scheduler");
                            }
                            time::sleep(HEARTBEAT_INTERVAL).await;
                        }
                        Err(e) => {
                            error!(target: "sccache_heartbeat", "Failed to send heartbeat to server: {}", e);
                            time::sleep(HEARTBEAT_ERROR_INTERVAL).await;
                        }
                    }
                }
            };

            info!("Server listening for clients on {}", bind_address);
            tokio::select! {
                result = server => result.context("Failed to serve HTTPS requests")?,
                () = heartbeat => {},
            }

            bail!("Build server terminated unexpectedly")
        }
    }

    struct ServerRequester {
        client: reqwest::Client,
        scheduler_url: reqwest::Url,
        scheduler_auth: String,
    }

    #[async_trait]
    impl dist::ServerOutgoing for ServerRequester {
        async fn do_update_job_state(
            &self,
            job_id: JobId,
            state: JobState,
        ) -> Result<UpdateJobStateResult> {
            let url = urls::scheduler_job_state(&self.scheduler_url, job_id);
            bincode_req(
                self.client
                    .post(url)
                    .bearer_auth(self.scheduler_auth.clone())
                    .bincode(&state)?,
            )
            .await
            .context("POST to scheduler job_state failed")
        }
    }
}

#[cfg(feature = "dist-client")]
mod client {
    use super::super::cache;
    use crate::config;
    use crate::dist::pkg::{InputsPackager, ToolchainPackager};
    use crate::dist::{
        self, AllocJobResult, CompileCommand, JobAlloc, PathTransformer, RunJobResult,
        SchedulerStatusResult, SubmitToolchainResult, Toolchain,
    };

    use async_trait::async_trait;
    use byteorder::{BigEndian, WriteBytesExt};
    use flate2::Compression;
    use flate2::write::ZlibEncoder as ZlibWriteEncoder;
    use futures::TryFutureExt;
    use reqwest::Body;
    use std::collections::HashMap;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::common::{
        AllocJobHttpResponse, ReqwestRequestBuilderExt, RunJobHttpRequest,
        ServerCertificateHttpResponse, bincode_req_fut,
    };
    use super::urls;
    use crate::errors::*;
    use crate::util::new_reqwest_client_builder;

    const REQUEST_TIMEOUT_SECS: u64 = 1200;
    const CONNECT_TIMEOUT_SECS: u64 = 5;

    pub struct Client {
        auth_token: String,
        scheduler_url: reqwest::Url,
        // cert_digest -> cert_pem
        server_certs: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
        client: Arc<Mutex<reqwest::Client>>,
        pool: tokio::runtime::Handle,
        tc_cache: Arc<cache::ClientToolchains>,
        rewrite_includes_only: bool,
    }

    impl Client {
        pub fn new(
            pool: &tokio::runtime::Handle,
            scheduler_url: reqwest::Url,
            cache_dir: &Path,
            cache_size: u64,
            toolchain_configs: &[config::DistToolchainConfig],
            auth_token: String,
            rewrite_includes_only: bool,
        ) -> Result<Self> {
            let timeout = Duration::new(REQUEST_TIMEOUT_SECS, 0);
            let connect_timeout = Duration::new(CONNECT_TIMEOUT_SECS, 0);
            let client = new_reqwest_client_builder()?
                .timeout(timeout)
                .connect_timeout(connect_timeout)
                // Disable connection pool to avoid broken connection
                // between runtime
                .pool_max_idle_per_host(0)
                .build()
                .context("failed to create an async HTTP client")?;
            let client_toolchains =
                cache::ClientToolchains::new(cache_dir, cache_size, toolchain_configs)
                    .context("failed to initialise client toolchains")?;
            Ok(Self {
                auth_token,
                scheduler_url,
                server_certs: Default::default(),
                client: Arc::new(Mutex::new(client)),
                pool: pool.clone(),
                tc_cache: Arc::new(client_toolchains),
                rewrite_includes_only,
            })
        }

        fn update_certs(
            client: &mut reqwest::Client,
            certs: &mut HashMap<Vec<u8>, Vec<u8>>,
            cert_digest: Vec<u8>,
            cert_pem: Vec<u8>,
        ) -> Result<()> {
            let mut client_async_builder = new_reqwest_client_builder()?;
            // Add all the certificates we know about
            client_async_builder = client_async_builder.add_root_certificate(
                reqwest::Certificate::from_pem(&cert_pem)
                    .context("failed to interpret pem as certificate")?,
            );
            for cert_pem in certs.values() {
                client_async_builder = client_async_builder.add_root_certificate(
                    reqwest::Certificate::from_pem(cert_pem).expect("previously valid cert"),
                );
            }
            // Finish the client
            let timeout = Duration::new(REQUEST_TIMEOUT_SECS, 0);
            let new_client_async = client_async_builder
                .timeout(timeout)
                // Disable keep-alive
                .pool_max_idle_per_host(0)
                .build()
                .context("failed to create an async HTTP client")?;
            // Use the updated certificates
            *client = new_client_async;
            certs.insert(cert_digest, cert_pem);
            Ok(())
        }
    }

    #[async_trait]
    impl dist::Client for Client {
        async fn do_alloc_job(&self, tc: Toolchain) -> Result<AllocJobResult> {
            let scheduler_url = self.scheduler_url.clone();
            let url = urls::scheduler_alloc_job(&scheduler_url);
            let mut req = self.client.lock().expect("client lock poisoned").post(url);
            req = req.bearer_auth(self.auth_token.clone()).bincode(&tc)?;

            let client = self.client.clone();
            let server_certs = self.server_certs.clone();

            match bincode_req_fut(req).await? {
                AllocJobHttpResponse::Success {
                    job_alloc,
                    need_toolchain,
                    cert_digest,
                } => {
                    let server_id = job_alloc.server_id;
                    let alloc_job_res = Ok(AllocJobResult::Success {
                        job_alloc,
                        need_toolchain,
                    });
                    if server_certs
                        .lock()
                        .expect("server certs lock poisoned")
                        .contains_key(&cert_digest)
                    {
                        return alloc_job_res;
                    }
                    info!(
                        "Need to request new certificate for server {}",
                        server_id.addr()
                    );
                    let url = urls::scheduler_server_certificate(&scheduler_url, server_id);
                    let req = client.lock().expect("client lock poisoned").get(url);
                    let res: ServerCertificateHttpResponse = bincode_req_fut(req)
                        .await
                        .context("GET to scheduler server_certificate failed")?;

                    // TODO: Move to asynchronous reqwest client only.
                    // This function internally builds a blocking reqwest client;
                    // However, it does so by utilizing a runtime which it drops,
                    // triggering (rightfully) a sanity check that prevents from
                    // dropping a runtime in asynchronous context.
                    // For the time being, we work around this by off-loading it
                    // to a dedicated blocking-friendly thread pool.
                    let _ = self
                        .pool
                        .spawn_blocking(move || {
                            Self::update_certs(
                                &mut client.lock().expect("client lock poisoned"),
                                &mut server_certs.lock().expect("server certs lock poisoned"),
                                res.cert_digest,
                                res.cert_pem,
                            )
                            .context("Failed to update certificate")
                            .unwrap_or_else(|e| warn!("Failed to update certificate: {:?}", e));
                        })
                        .await;

                    alloc_job_res
                }
                AllocJobHttpResponse::Fail { msg } => Ok(AllocJobResult::Fail { msg }),
            }
        }

        async fn do_get_status(&self) -> Result<SchedulerStatusResult> {
            let scheduler_url = self.scheduler_url.clone();
            let url = urls::scheduler_status(&scheduler_url);
            let req = self.client.lock().expect("client lock poisoned").get(url);
            bincode_req_fut(req).await
        }

        async fn do_submit_toolchain(
            &self,
            job_alloc: JobAlloc,
            tc: Toolchain,
        ) -> Result<SubmitToolchainResult> {
            match self.tc_cache.get_toolchain(&tc) {
                Ok(Some(toolchain_file)) => {
                    let url = urls::server_submit_toolchain(job_alloc.server_id, job_alloc.job_id);
                    let req = self.client.lock().expect("client lock poisoned").post(url);
                    let toolchain_file = tokio::fs::File::from_std(toolchain_file.into());
                    let toolchain_file_stream = tokio_util::io::ReaderStream::new(toolchain_file);
                    let body = Body::wrap_stream(toolchain_file_stream);
                    let req = req.bearer_auth(job_alloc.auth).body(body);
                    bincode_req_fut(req).await
                }
                Ok(None) => Err(anyhow!("couldn't find toolchain locally")),
                Err(e) => Err(e),
            }
        }

        async fn do_run_job(
            &self,
            job_alloc: JobAlloc,
            command: CompileCommand,
            outputs: Vec<String>,
            inputs_packager: Box<dyn InputsPackager>,
        ) -> Result<(RunJobResult, PathTransformer)> {
            let url = urls::server_run_job(job_alloc.server_id, job_alloc.job_id);

            let (body, path_transformer) = self
                .pool
                .spawn_blocking(move || -> Result<_> {
                    let bincode = bincode::serialize(&RunJobHttpRequest { command, outputs })
                        .context("failed to serialize run job request")?;
                    let bincode_length = bincode.len();

                    let mut body = vec![];
                    body.write_u32::<BigEndian>(bincode_length as u32)
                        .expect("Infallible write of bincode length to vec failed");
                    body.write_all(&bincode)
                        .expect("Infallible write of bincode body to vec failed");
                    let path_transformer;
                    {
                        let mut compressor = ZlibWriteEncoder::new(&mut body, Compression::fast());
                        path_transformer = inputs_packager
                            .write_inputs(&mut compressor)
                            .context("Could not write inputs for compilation")?;
                        compressor.flush().context("failed to flush compressor")?;
                        trace!(
                            "Compressed inputs from {} -> {}",
                            compressor.total_in(),
                            compressor.total_out()
                        );
                        compressor.finish().context("failed to finish compressor")?;
                    }

                    Ok((body, path_transformer))
                })
                .await??;
            let mut req = self.client.lock().expect("client lock poisoned").post(url);
            req = req.bearer_auth(job_alloc.auth.clone()).bytes(body);
            bincode_req_fut(req)
                .map_ok(|res| (res, path_transformer))
                .await
        }

        async fn put_toolchain(
            &self,
            compiler_path: PathBuf,
            weak_key: String,
            toolchain_packager: Box<dyn ToolchainPackager>,
        ) -> Result<(Toolchain, Option<(String, PathBuf)>)> {
            let compiler_path = compiler_path.clone();
            let weak_key = weak_key.clone();
            let tc_cache = self.tc_cache.clone();

            self.pool
                .spawn_blocking(move || {
                    tc_cache.put_toolchain(&compiler_path, &weak_key, toolchain_packager)
                })
                .await?
        }

        fn rewrite_includes_only(&self) -> bool {
            self.rewrite_includes_only
        }
        fn get_custom_toolchain(&self, exe: &Path) -> Option<PathBuf> {
            match self.tc_cache.get_custom_toolchain(exe) {
                Some(Ok((_, _, path))) => Some(path),
                _ => None,
            }
        }
    }
}
