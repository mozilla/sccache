use anyhow::{Context, Result, bail};
use base64::Engine;
use sccache::dist::http::{ClientAuthCheck, ClientVisibleMsg};
use sccache::util::{BASE64_URL_SAFE_ENGINE, new_reqwest_blocking_client};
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

        // JWK is big-endian, openssl bignum from_slice is big-endian
        let n = BASE64_URL_SAFE_ENGINE
            .decode(&self.n)
            .context("Failed to base64 decode n")?;
        let e = BASE64_URL_SAFE_ENGINE
            .decode(&self.e)
            .context("Failed to base64 decode e")?;
        let n_bn = openssl::bn::BigNum::from_slice(&n)
            .context("Failed to create openssl bignum from n")?;
        let e_bn = openssl::bn::BigNum::from_slice(&e)
            .context("Failed to create openssl bignum from e")?;
        let pubkey = openssl::rsa::Rsa::from_public_components(n_bn, e_bn)
            .context("Failed to create pubkey from n and e")?;
        let der: Vec<u8> = pubkey
            .public_key_to_der_pkcs1()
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
            warn!("User token {} != expected token {}", token, self.s);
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
    maybe_auth_cache: Option<Mutex<(HashMap<String, Instant>, Duration)>>,
    url: String,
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
        let maybe_auth_cache: Option<Mutex<(HashMap<String, Instant>, Duration)>> =
            cache_secs.map(|secs| Mutex::new((HashMap::new(), Duration::from_secs(secs))));
        Ok(Self {
            client: new_reqwest_blocking_client()
                .context("failed to build proxy-token validation HTTP client")?,
            maybe_auth_cache,
            url,
        })
    }

    fn check_token_with_forwarding(&self, token: &str) -> Result<()> {
        trace!("Validating token by forwarding to {}", self.url);
        // If the token is cached and not cache has not expired, return it
        if let Some(ref auth_cache) = self.maybe_auth_cache {
            let mut auth_cache = auth_cache.lock().expect("auth cache lock poisoned");
            let (ref mut auth_cache, cache_duration) = *auth_cache;
            if let Some(cached_at) = auth_cache.get(token)
                && cached_at.elapsed() < cache_duration
            {
                return Ok(());
            }
            auth_cache.remove(token);
        }
        // Make a request to another API, which as a side effect should actually check the token
        let res = self
            .client
            .get(&self.url)
            .bearer_auth(token)
            .send()
            .context("Failed to make request to proxying url")?;
        if !res.status().is_success() {
            bail!("Token forwarded to {} returned {}", self.url, res.status());
        }
        // Cache the token
        if let Some(ref auth_cache) = self.maybe_auth_cache {
            let mut auth_cache = auth_cache.lock().expect("auth cache lock poisoned");
            let (ref mut auth_cache, _) = *auth_cache;
            auth_cache.insert(token.to_owned(), Instant::now());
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

    #[test]
    fn valid_jwt_check_verifies_rs256_token_against_jwk() {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let jwk = Jwk {
            kid: "key".to_owned(),
            kty: "RSA".to_owned(),
            n: BASE64_URL_SAFE_ENGINE.encode(rsa.n().to_vec()),
            e: BASE64_URL_SAFE_ENGINE.encode(rsa.e().to_vec()),
        };
        let check = ValidJWTCheck {
            audience: "aud".to_owned(),
            issuer: "iss".to_owned(),
            kid_to_pkcs1: HashMap::from([(jwk.kid.clone(), jwk.to_der_pkcs1().unwrap())]),
        };
        let mut header = jwt::Header::new(jwt::Algorithm::RS256);
        header.kid = Some(jwk.kid);
        let key = jwt::EncodingKey::from_rsa_der(&rsa.private_key_to_der().unwrap());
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
}
