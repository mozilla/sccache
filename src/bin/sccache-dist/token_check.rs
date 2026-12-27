use anyhow::{Context, Result, bail};
use base64::Engine;
use rsa::pkcs1;
use sccache::dist::http::{ClientAuthCheck, ClientVisibleMsg};
use sccache::util::{
    BASE64_URL_SAFE_ENGINE, new_reqwest_blocking_builder, new_reqwest_blocking_client,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::result::Result as StdResult;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// https://auth0.com/docs/jwks
#[derive(Debug, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Jwk {
    pub kid: String,
    kty: String,
    n: String,
    e: String,
}

impl Jwk {
    // https://github.com/lawliet89/biscuit/issues/96#issuecomment-399149872
    pub fn to_der_pkcs1(&self) -> Result<Vec<u8>> {
        if self.kty != "RSA" {
            bail!("Cannot handle non-RSA JWK")
        }

        // JWK and PKCS#1 integers are both big-endian.
        let n = BASE64_URL_SAFE_ENGINE
            .decode(&self.n)
            .context("Failed to base64 decode n")?;
        let e = BASE64_URL_SAFE_ENGINE
            .decode(&self.e)
            .context("Failed to base64 decode e")?;

        let n_bn = pkcs1::UintRef::new(&n).context("Failed to create pkcs1 bignum from n")?;
        let e_bn = pkcs1::UintRef::new(&e).context("Failed to create pkcs1 bignum from e")?;

        let pubkey = pkcs1::RsaPublicKey {
            modulus: n_bn,
            public_exponent: e_bn,
        };

        let der: Vec<u8> = pkcs1::der::Encode::to_der(&pubkey)
            .context("Failed to convert public key to der pkcs1")?;
        Ok(der)
    }
}

// Check a token is equal to a fixed string
pub struct EqCheck {
    s: String,
}

impl ClientAuthCheck for EqCheck {
    fn check(&self, token: &str) -> StdResult<(), ClientVisibleMsg> {
        if self.s == token {
            Ok(())
        } else {
            warn!("User token does not match the expected token");
            Err(ClientVisibleMsg::from_nonsensitive(
                "Fixed token mismatch".to_owned(),
            ))
        }
    }
}

impl EqCheck {
    pub fn new(s: String) -> Self {
        Self { s }
    }
}

// Don't check a token is valid (it may not even be a JWT) just forward it to
// an API and check for success
pub struct ProxyTokenCheck {
    client: reqwest::blocking::Client,
    maybe_auth_cache: Option<Mutex<AuthCache>>,
    url: String,
}

// Tokens are keyed by digest and the number of entries is capped, so clients sending many
// distinct tokens cannot grow it without bound.
struct AuthCache {
    validated_at: HashMap<String, Instant>,
    duration: Duration,
}

impl AuthCache {
    const MAX_ENTRIES: usize = 10_000;

    fn new(duration: Duration) -> Self {
        Self {
            validated_at: HashMap::new(),
            duration,
        }
    }

    fn key(token: &str) -> String {
        blake3::hash(token.as_bytes()).to_hex().to_string()
    }

    fn is_valid(&mut self, token: &str) -> bool {
        let key = Self::key(token);
        match self.validated_at.get(&key) {
            Some(at) if at.elapsed() < self.duration => true,
            Some(_) => {
                self.validated_at.remove(&key);
                false
            }
            None => false,
        }
    }

    fn insert(&mut self, token: &str) {
        if self.validated_at.len() >= Self::MAX_ENTRIES {
            let duration = self.duration;
            self.validated_at.retain(|_, at| at.elapsed() < duration);
        }
        if self.validated_at.len() < Self::MAX_ENTRIES {
            self.validated_at.insert(Self::key(token), Instant::now());
        }
    }
}

impl ClientAuthCheck for ProxyTokenCheck {
    fn check(&self, token: &str) -> StdResult<(), ClientVisibleMsg> {
        match self.check_token_with_forwarding(token) {
            Ok(()) => Ok(()),
            Err(e) => {
                warn!("Proxying token validation failed: {}", e);
                Err(ClientVisibleMsg::from_nonsensitive(
                    "Validation with token forwarding failed".to_owned(),
                ))
            }
        }
    }
}

impl ProxyTokenCheck {
    pub(super) fn new(url: String, cache_secs: Option<u64>) -> Result<Self> {
        let maybe_auth_cache =
            cache_secs.map(|secs| Mutex::new(AuthCache::new(Duration::from_secs(secs))));
        // A redirect is not an answer about the token: sign-in front ends redirect rejected
        // requests to a login page that returns 200.
        let client = new_reqwest_blocking_builder()
            .and_then(|b| {
                b.pool_max_idle_per_host(0)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
            })
            .context("failed to build proxy-token validation HTTP client")?;
        Ok(Self {
            client,
            maybe_auth_cache,
            url,
        })
    }

    fn check_token_with_forwarding(&self, token: &str) -> Result<()> {
        // The url may carry credentials, so it is kept out of logs and errors.
        trace!("Validating token by forwarding");
        if let Some(ref auth_cache) = self.maybe_auth_cache
            && auth_cache
                .lock()
                .expect("auth cache lock poisoned")
                .is_valid(token)
        {
            return Ok(());
        }
        // Make a request to another API, which as a side effect should actually check the token
        let res = self
            .client
            .get(&self.url)
            .bearer_auth(token)
            .send()
            .context("Failed to make request to proxying url")?;
        if !res.status().is_success() {
            bail!("Token forwarding returned {}", res.status());
        }
        if let Some(ref auth_cache) = self.maybe_auth_cache {
            auth_cache
                .lock()
                .expect("auth cache lock poisoned")
                .insert(token);
        }
        Ok(())
    }
}

// Check a JWT is valid
pub struct ValidJWTCheck {
    audience: String,
    issuer: String,
    kid_to_pkcs1: HashMap<String, Vec<u8>>,
}

impl ClientAuthCheck for ValidJWTCheck {
    fn check(&self, token: &str) -> StdResult<(), ClientVisibleMsg> {
        match self.check_jwt_validity(token) {
            Ok(()) => Ok(()),
            Err(e) => {
                warn!("JWT validation failed: {}", e);
                Err(ClientVisibleMsg::from_nonsensitive(
                    "JWT could not be validated".to_owned(),
                ))
            }
        }
    }
}

impl ValidJWTCheck {
    pub fn new(audience: String, issuer: String, jwks_url: &str) -> Result<Self> {
        let client =
            new_reqwest_blocking_client().context("failed to build JWK retrieval HTTP client")?;
        let res = client
            .get(jwks_url)
            .send()
            .context("Failed to make request to JWKs url")?;
        if !res.status().is_success() {
            bail!("Could not retrieve JWKs, HTTP error: {}", res.status())
        }
        let jwks: Jwks = res.json().context("Failed to parse JWKs json")?;
        let kid_to_pkcs1 = jwks
            .keys
            .into_iter()
            .map(|k| k.to_der_pkcs1().map(|pkcs1| (k.kid, pkcs1)))
            .collect::<Result<_>>()
            .context("Failed to convert JWKs into pkcs1")?;
        Ok(Self {
            audience,
            issuer,
            kid_to_pkcs1,
        })
    }

    fn check_jwt_validity(&self, token: &str) -> Result<()> {
        let header = jwt::decode_header(token).context("Could not decode jwt header")?;
        trace!("Validating JWT in scheduler");
        // Prepare validation
        let kid = header.kid.context("No kid found")?;
        let pkcs1 = jwt::DecodingKey::from_rsa_der(
            self.kid_to_pkcs1
                .get(&kid)
                .context("kid not found in jwks")?,
        );
        let mut validation = jwt::Validation::new(header.alg);
        validation.set_audience(&[&self.audience]);
        validation.set_issuer(&[&self.issuer]);
        // jsonwebtoken only checks aud and iss when the token has them, so a token for another
        // service of the same identity provider that leaves them out would be accepted.
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        #[derive(Deserialize)]
        struct Claims {}
        // Decode the JWT, discarding any claims - we just care about validity
        let _tokendata = jwt::decode::<Claims>(token, &pkcs1, &validation)
            .context("Unable to validate and decode jwt")?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn tamper_jwt_signature(token: &str) -> String {
    let (header_payload, sig) = token.rsplit_once('.').unwrap();
    let mut sig_bytes = BASE64_URL_SAFE_ENGINE.decode(sig).unwrap();
    sig_bytes[0] ^= 0xff;
    format!(
        "{header_payload}.{}",
        BASE64_URL_SAFE_ENGINE.encode(sig_bytes)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // A token endpoint that answers 200 for one token, 401 for most others, and redirects one to
    // a login page that answers 200, as sign-in front ends do.
    fn spawn_token_endpoint() -> String {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut lines = vec![];
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                    lines.push(line.to_ascii_lowercase());
                }
                let has = |s: &str| lines.iter().any(|l| l.contains(s));
                let response = if has("get /login") || has("bearer good") {
                    "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"
                } else if has("bearer redirected") {
                    "HTTP/1.1 302 Found\r\nlocation: /login\r\ncontent-length: 0\r\n\r\n"
                } else {
                    "HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n"
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        format!("http://{addr}/check?key=url-secret")
    }

    #[test]
    fn proxy_token_check_does_not_follow_redirects() {
        let check = ProxyTokenCheck::new(spawn_token_endpoint(), None).unwrap();
        check.check_token_with_forwarding("good").unwrap();
        let err = check.check_token_with_forwarding("bad").unwrap_err();
        assert!(!format!("{err:#}").contains("url-secret"), "{err:#}");
        check.check_token_with_forwarding("redirected").unwrap_err();
    }

    #[test]
    fn auth_cache_is_bounded() {
        let mut cache = AuthCache::new(Duration::from_secs(3600));
        for i in 0..AuthCache::MAX_ENTRIES + 100 {
            cache.insert(&format!("token {i}"));
        }
        assert_eq!(cache.validated_at.len(), AuthCache::MAX_ENTRIES);
        assert!(cache.is_valid("token 0"));
        assert!(!cache.is_valid("never validated"));
    }

    #[test]
    fn valid_jwt_check_verifies_rs256_token_against_jwk() {
        use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};

        let rsa = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let jwk = Jwk {
            kid: "key".to_owned(),
            kty: "RSA".to_owned(),
            n: BASE64_URL_SAFE_ENGINE.encode(rsa.n().to_bytes_be()),
            e: BASE64_URL_SAFE_ENGINE.encode(rsa.e().to_bytes_be()),
        };
        let check = ValidJWTCheck {
            audience: "aud".to_owned(),
            issuer: "iss".to_owned(),
            kid_to_pkcs1: HashMap::from([(jwk.kid.clone(), jwk.to_der_pkcs1().unwrap())]),
        };
        let mut header = jwt::Header::new(jwt::Algorithm::RS256);
        header.kid = Some(jwk.kid);
        let key = jwt::EncodingKey::from_rsa_der(rsa.to_pkcs1_der().unwrap().as_bytes());
        let exp = jwt::get_current_timestamp() + 3600;
        let sign = |aud: &str| {
            let claims = serde_json::json!({ "aud": aud, "iss": "iss", "exp": exp });
            jwt::encode(&header, &claims, &key).unwrap()
        };

        let jwt_err_kind = |token: &str| {
            check
                .check_jwt_validity(token)
                .unwrap_err()
                .downcast_ref::<jwt::errors::Error>()
                .unwrap()
                .kind()
                .clone()
        };

        let valid_token = sign("aud");
        check.check_jwt_validity(&valid_token).unwrap();
        assert_eq!(
            jwt_err_kind(&sign("other")),
            jwt::errors::ErrorKind::InvalidAudience
        );

        let sign_claims = |claims: serde_json::Value| jwt::encode(&header, &claims, &key).unwrap();
        assert_eq!(
            jwt_err_kind(&sign_claims(
                serde_json::json!({ "iss": "iss", "exp": exp })
            )),
            jwt::errors::ErrorKind::MissingRequiredClaim("aud".to_owned())
        );
        assert_eq!(
            jwt_err_kind(&sign_claims(
                serde_json::json!({ "aud": "aud", "exp": exp })
            )),
            jwt::errors::ErrorKind::MissingRequiredClaim("iss".to_owned())
        );

        let tampered = tamper_jwt_signature(&valid_token);
        assert_eq!(
            jwt_err_kind(&tampered),
            jwt::errors::ErrorKind::InvalidSignature
        );
    }

    #[test]
    fn jwk_to_der_pkcs1_encodes_unsigned_big_endian_integers() {
        let jwk = Jwk {
            kid: "test".into(),
            kty: "RSA".into(),
            n: BASE64_URL_SAFE_ENGINE.encode([0x80, 0x01]),
            e: BASE64_URL_SAFE_ENGINE.encode([0x01, 0x00, 0x01]),
        };
        // The high bit of the modulus requires a leading zero in DER INTEGER.
        assert_eq!(
            jwk.to_der_pkcs1().unwrap(),
            [
                0x30, 0x0a, 0x02, 0x03, 0x00, 0x80, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01
            ]
        );
    }

    #[test]
    fn jwk_to_der_pkcs1_rejects_non_rsa_and_invalid_base64() {
        let mut jwk = Jwk {
            kid: "test".into(),
            kty: "EC".into(),
            n: BASE64_URL_SAFE_ENGINE.encode([0x80, 0x01]),
            e: BASE64_URL_SAFE_ENGINE.encode([0x01, 0x00, 0x01]),
        };
        assert!(
            jwk.to_der_pkcs1()
                .unwrap_err()
                .to_string()
                .contains("non-RSA")
        );
        jwk.kty = "RSA".into();
        jwk.n = "!".into();
        assert!(
            jwk.to_der_pkcs1()
                .unwrap_err()
                .to_string()
                .contains("decode n")
        );
        jwk.n = BASE64_URL_SAFE_ENGINE.encode([0x80, 0x01]);
        jwk.e = "!".into();
        assert!(
            jwk.to_der_pkcs1()
                .unwrap_err()
                .to_string()
                .contains("decode e")
        );
    }
}
