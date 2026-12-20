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

use crate::cache::CacheMode;
#[cfg(target_os = "windows")]
use crate::util::normalize_win_path;
use directories::ProjectDirs;
use fs::File;
use fs_err as fs;
#[cfg(any_dist)]
use serde::ser::Serializer;
use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeOwned, Deserializer},
};
#[cfg(test)]
use serial_test::serial;
use std::borrow::Cow;
use std::env;
use std::io::{Read, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::result::Result as StdResult;
use std::str::FromStr;
use std::sync::{LazyLock, Mutex};
use std::{collections::HashMap, fmt};
use typed_path::Utf8TypedPathBuf;

use crate::errors::*;

/// Defines how the multi-level cache handles write failures.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WriteErrorPolicy {
    /// Never fail on write errors - log warnings only (most permissive)
    Ignore,
    /// Fail only if L0 write fails (default - balances reliability and performance)
    #[default]
    L0,
    /// Fail if any read-write level fails (most strict)
    All,
}

impl FromStr for WriteErrorPolicy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "ignore" => Ok(WriteErrorPolicy::Ignore),
            "l0" => Ok(WriteErrorPolicy::L0),
            "all" => Ok(WriteErrorPolicy::All),
            _ => Err(anyhow!(
                "Invalid write policy '{}'. Valid values: ignore, l0, all",
                s
            )),
        }
    }
}

impl fmt::Display for WriteErrorPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteErrorPolicy::Ignore => write!(f, "ignore"),
            WriteErrorPolicy::L0 => write!(f, "l0"),
            WriteErrorPolicy::All => write!(f, "all"),
        }
    }
}

/// Configuration for multi-level cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiLevelConfig {
    /// Ordered list of cache backends (L0, L1, L2, ...)
    #[serde(rename = "chain")]
    pub chain: Vec<String>,
    /// Write failure handling policy
    #[serde(default)]
    pub write_error_policy: WriteErrorPolicy,
}

static CACHED_CONFIG_PATH: LazyLock<PathBuf> = LazyLock::new(CachedConfig::file_config_path);
static CACHED_CONFIG: Mutex<Option<CachedFileConfig>> = Mutex::new(None);

const ORGANIZATION: &str = "Mozilla";
const APP_NAME: &str = "sccache";
const DIST_APP_NAME: &str = "sccache-dist-client";
const TEN_GIGS: u64 = 10 * 1024 * 1024 * 1024;

pub const INSECURE_DIST_CLIENT_TOKEN: &str = "dangerously_insecure_client";

// Unfortunately this means that nothing else can use the sccache cache dir as
// this top level directory is used directly to store sccache cached objects...
pub fn default_disk_cache_dir() -> PathBuf {
    ProjectDirs::from("", ORGANIZATION, APP_NAME)
        .expect("Unable to retrieve disk cache directory")
        .cache_dir()
        .to_owned()
}
// ...whereas subdirectories are used of this one
pub fn default_dist_cache_dir() -> PathBuf {
    ProjectDirs::from("", ORGANIZATION, DIST_APP_NAME)
        .expect("Unable to retrieve dist cache directory")
        .cache_dir()
        .to_owned()
}

fn default_disk_cache_size() -> u64 {
    TEN_GIGS
}
fn default_toolchain_cache_size() -> u64 {
    TEN_GIGS
}

struct StringOrU64Visitor;

impl de::Visitor<'_> for StringOrU64Visitor {
    type Value = u64;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string with size suffix (like '20G') or a u64")
    }

    fn visit_str<E>(self, value: &str) -> StdResult<Self::Value, E>
    where
        E: de::Error,
    {
        parse_size(value).ok_or_else(|| E::custom(format!("Invalid size value: {}", value)))
    }

    fn visit_u64<E>(self, value: u64) -> StdResult<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(value)
    }

    fn visit_i64<E>(self, value: i64) -> StdResult<Self::Value, E>
    where
        E: de::Error,
    {
        if value < 0 {
            Err(E::custom("negative values not supported"))
        } else {
            Ok(value as u64)
        }
    }
}

fn deserialize_size_from_str<'de, D>(deserializer: D) -> StdResult<u64, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(StringOrU64Visitor)
}

/// Like `deserialize_size_from_str`, for optional fields. An explicit null (as
/// JSON configs emit for `None`) is `None`.
fn deserialize_opt_size_from_str<'de, D>(deserializer: D) -> StdResult<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Size(#[serde(deserialize_with = "deserialize_size_from_str")] u64);

    Ok(Option::<Size>::deserialize(deserializer)?.map(|Size(size)| size))
}

pub fn parse_size(val: &str) -> Option<u64> {
    let multiplier = match val.chars().last().map(|v| v.to_ascii_uppercase()) {
        Some('K') => 1024,
        Some('M') => 1024 * 1024,
        Some('G') => 1024 * 1024 * 1024,
        Some('T') => 1024 * 1024 * 1024 * 1024,
        _ => 1,
    };
    let val = if multiplier > 1 && !val.is_empty() {
        val.split_at(val.len() - 1).0
    } else {
        val
    };
    u64::from_str(val)
        .ok()
        .and_then(|size| size.checked_mul(multiplier))
}

#[cfg(any_dist)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HTTPUrl(reqwest::Url);
#[cfg(any_dist)]
impl Serialize for HTTPUrl {
    fn serialize<S>(&self, serializer: S) -> StdResult<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}
#[cfg(any_dist)]
impl<'a> Deserialize<'a> for HTTPUrl {
    fn deserialize<D>(deserializer: D) -> StdResult<Self, D::Error>
    where
        D: Deserializer<'a>,
    {
        use serde::de::Error;
        let helper: String = Deserialize::deserialize(deserializer)?;
        let url = parse_http_url(&helper).map_err(D::Error::custom)?;
        Ok(HTTPUrl(url))
    }
}
#[cfg(any_dist)]
fn parse_http_url(url: &str) -> Result<reqwest::Url> {
    use std::net::SocketAddr;
    let url = if let Ok(sa) = url.parse::<SocketAddr>() {
        warn!("Url {} has no scheme, assuming http", url);
        reqwest::Url::parse(&format!("http://{}", sa))
    } else {
        reqwest::Url::parse(url)
    }?;
    if url.scheme() != "http" && url.scheme() != "https" {
        bail!("url not http or https")
    }
    // TODO: relative url handling just hasn't been implemented and tested
    if url.path() != "/" {
        bail!("url has a relative path (currently unsupported)")
    }
    Ok(url)
}
#[cfg(any_dist)]
impl HTTPUrl {
    pub fn from_url(u: reqwest::Url) -> Self {
        HTTPUrl(u)
    }
    pub fn to_url(&self) -> reqwest::Url {
        self.0.clone()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AzureCacheConfig {
    /// Shared-key connection string. When set, the shared-key path is used.
    /// When absent, the Microsoft Entra ID (passwordless) path is used and
    /// `storage_account`/`endpoint` supply the blob endpoint.
    pub connection_string: Option<String>,
    pub container: String,
    pub key_prefix: String,
    /// Storage account name for the Entra ID path. The blob endpoint is
    /// synthesized as `https://{storage_account}.blob.core.windows.net`.
    pub storage_account: Option<String>,
    /// Full blob endpoint override for the Entra ID path (sovereign clouds,
    /// custom DNS). Takes precedence over `storage_account`.
    pub endpoint: Option<String>,
    #[serde(default)]
    pub rw_mode: CacheModeConfig,
}

/// Configuration switches for preprocessor cache mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct PreprocessorCacheModeConfig {
    /// Whether to use preprocessor cache mode entirely
    pub use_preprocessor_cache_mode: bool,
    /// If false (default), only compare header files by hashing their contents.
    /// If true, will use size + ctime + mtime to check whether a file has changed.
    /// See other flags below for more control over this behavior.
    pub file_stat_matches: bool,
    /// If true (default), uses the ctime (file status change on UNIX,
    /// creation time on Windows) to check that a file has/hasn't changed.
    /// Can be useful to disable when backdating modification times
    /// in a controlled manner.
    pub use_ctime_for_stat: bool,
    /// If true, ignore `__DATE__`, `__TIME__` and `__TIMESTAMP__` being present
    /// in the source code. Will speed up preprocessor cache mode,
    /// but can result in false positives.
    pub ignore_time_macros: bool,
    /// If true, preprocessor cache mode will not cache system headers, only
    /// add them to the hash.
    pub skip_system_headers: bool,
    /// If true (default), will add the current working directory in the hash to
    /// distinguish two compilations from different directories.
    pub hash_working_directory: bool,
}

impl Default for PreprocessorCacheModeConfig {
    fn default() -> Self {
        Self {
            use_preprocessor_cache_mode: false,
            file_stat_matches: false,
            use_ctime_for_stat: true,
            ignore_time_macros: false,
            skip_system_headers: false,
            hash_working_directory: true,
        }
    }
}

impl PreprocessorCacheModeConfig {
    /// Return a default [`Self`], but with the cache active.
    pub fn activated() -> Self {
        Self {
            use_preprocessor_cache_mode: true,
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct DiskCacheConfig {
    pub dir: PathBuf,
    #[serde(deserialize_with = "deserialize_size_from_str")]
    pub size: u64,
    pub preprocessor_cache_mode: PreprocessorCacheModeConfig,
    pub rw_mode: CacheModeConfig,
}

impl Default for DiskCacheConfig {
    fn default() -> Self {
        DiskCacheConfig {
            dir: default_disk_cache_dir(),
            size: default_disk_cache_size(),
            preprocessor_cache_mode: PreprocessorCacheModeConfig::activated(),
            rw_mode: CacheModeConfig::ReadWrite,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub enum CacheModeConfig {
    #[serde(rename = "READ_ONLY")]
    ReadOnly,
    #[serde(rename = "READ_WRITE")]
    #[default]
    ReadWrite,
}

impl From<CacheModeConfig> for CacheMode {
    fn from(value: CacheModeConfig) -> Self {
        match value {
            CacheModeConfig::ReadOnly => CacheMode::ReadOnly,
            CacheModeConfig::ReadWrite => CacheMode::ReadWrite,
        }
    }
}

fn gcs_default_rw_mode() -> CacheModeConfig {
    CacheModeConfig::ReadOnly
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GCSCacheConfig {
    pub bucket: String,
    pub key_prefix: String,
    pub cred_path: Option<String>,
    pub service_account: Option<String>,
    /// READ_ONLY when unset, as with SCCACHE_GCS_RW_MODE.
    #[serde(default = "gcs_default_rw_mode")]
    pub rw_mode: CacheModeConfig,
    pub credential_url: Option<String>,
    /// A bucket to look up when `bucket` misses, typically the bucket of another
    /// region. Hits are copied into `bucket`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<GCSFallbackConfig>,
}

/// The fallback bucket of a GCS cache. It is always read-only, and has no
/// fallback of its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GCSFallbackConfig {
    pub bucket: String,
    #[serde(default)]
    pub key_prefix: String,
    pub cred_path: Option<String>,
    pub service_account: Option<String>,
    pub credential_url: Option<String>,
}

impl GCSFallbackConfig {
    /// The config of a read-only GCS cache on the fallback bucket.
    pub fn cache_config(&self) -> GCSCacheConfig {
        GCSCacheConfig {
            bucket: self.bucket.clone(),
            key_prefix: self.key_prefix.clone(),
            cred_path: self.cred_path.clone(),
            service_account: self.service_account.clone(),
            rw_mode: CacheModeConfig::ReadOnly,
            credential_url: self.credential_url.clone(),
            fallback: None,
        }
    }
}

impl From<GCSCacheConfig> for GCSFallbackConfig {
    fn from(config: GCSCacheConfig) -> Self {
        GCSFallbackConfig {
            bucket: config.bucket,
            key_prefix: config.key_prefix,
            cred_path: config.cred_path,
            service_account: config.service_account,
            credential_url: config.credential_url,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GHACacheConfig {
    pub enabled: bool,
    /// Version for gha cache is a namespace. By setting different versions,
    /// we can avoid mixed caches.
    pub version: String,
    #[serde(default)]
    pub rw_mode: CacheModeConfig,
}

/// Memcached's default value of expiration is 10800s (3 hours), which is too
/// short for use case of sccache.
///
/// We increase the default expiration to 86400s (1 day) to balance between
/// memory consumpation and cache hit rate.
///
/// Please change this value freely if we have a better choice.
const DEFAULT_MEMCACHED_CACHE_EXPIRATION: u32 = 86400;

fn default_memcached_cache_expiration() -> u32 {
    DEFAULT_MEMCACHED_CACHE_EXPIRATION
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MemcachedCacheConfig {
    #[serde(alias = "endpoint")]
    pub url: String,

    /// Username to authenticate with.
    pub username: Option<String>,

    /// Password to authenticate with.
    pub password: Option<String>,

    /// the expiration time in seconds.
    ///
    /// Default to 24 hours (86400)
    /// Up to 30 days (2592000)
    #[serde(default = "default_memcached_cache_expiration")]
    pub expiration: u32,

    #[serde(default)]
    pub key_prefix: String,

    #[serde(default)]
    pub rw_mode: CacheModeConfig,
}

/// redis has no default TTL - all caches live forever
///
/// We keep the TTL as 0 here as redis does
///
/// Please change this value freely if we have a better choice.
const DEFAULT_REDIS_CACHE_TTL: u64 = 0;
pub const DEFAULT_REDIS_DB: u32 = 0;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RedisCacheConfig {
    /// The single-node redis endpoint.
    /// Mutually exclusive with `cluster_endpoints`.
    pub endpoint: Option<String>,

    /// The redis cluster endpoints.
    /// Mutually exclusive with `endpoint`.
    pub cluster_endpoints: Option<String>,

    /// Username to authenticate with.
    pub username: Option<String>,

    /// Password to authenticate with.
    pub password: Option<String>,

    /// Username to authenticate to the sentinels with.
    pub sentinel_username: Option<String>,

    /// Password to authenticate to the sentinels with.
    pub sentinel_password: Option<String>,

    /// The redis URL.
    /// Deprecated in favor of `endpoint`.
    pub url: Option<String>,

    /// the db number to use
    ///
    /// Default to 0
    #[serde(default)]
    pub db: u32,

    /// the ttl (expiration) time in seconds.
    ///
    /// Default to infinity (0)
    #[serde(default, alias = "expiration")]
    pub ttl: u64,

    pub io_timeout_secs: Option<NonZeroU64>,

    #[serde(default)]
    pub key_prefix: String,

    #[serde(default)]
    pub rw_mode: CacheModeConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebdavCacheConfig {
    pub endpoint: String,
    #[serde(default)]
    pub key_prefix: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
    #[serde(default)]
    pub rw_mode: CacheModeConfig,
    /// Skip PROPFIND/MKCOL calls before writes, for servers (e.g. Nexus raw
    /// repositories) that only implement GET/HEAD/PUT/DELETE.
    #[serde(default)]
    pub disable_create_dir: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3CacheConfig {
    pub bucket: String,
    pub region: Option<String>,
    #[serde(default)]
    pub key_prefix: String,
    pub no_credentials: bool,
    pub endpoint: Option<String>,
    pub use_ssl: Option<bool>,
    pub server_side_encryption: Option<bool>,
    pub server_side_encryption_aws_kms: Option<bool>,
    pub server_side_encryption_kms_key_id: Option<String>,
    pub enable_virtual_host_style: Option<bool>,
    #[serde(default)]
    pub rw_mode: CacheModeConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OSSCacheConfig {
    pub bucket: String,
    #[serde(default)]
    pub key_prefix: String,
    pub endpoint: Option<String>,
    pub no_credentials: bool,
    #[serde(default)]
    pub rw_mode: CacheModeConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct COSCacheConfig {
    pub bucket: String,
    #[serde(default)]
    pub key_prefix: String,
    pub endpoint: Option<String>,
    #[serde(default)]
    pub rw_mode: CacheModeConfig,
}

macro_rules! remote_caches {
    ($($name:literal),* $(,)?) => {
        /// Remote cache names, each equal to the cargo feature enabling it.
        #[deny(unexpected_cfgs)]
        const REMOTE_CACHES: &[(&str, bool)] = &[$(($name, cfg!(feature = $name))),*];
    };
}

remote_caches![
    "s3",
    "redis",
    "memcached",
    "gcs",
    "gha",
    "azure",
    "webdav",
    "oss",
    "cos"
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheType {
    Azure(AzureCacheConfig),
    GCS(GCSCacheConfig),
    GHA(GHACacheConfig),
    Memcached(MemcachedCacheConfig),
    Redis(RedisCacheConfig),
    S3(S3CacheConfig),
    Webdav(WebdavCacheConfig),
    OSS(OSSCacheConfig),
    COS(COSCacheConfig),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CacheConfigs {
    pub azure: Option<AzureCacheConfig>,
    pub disk: Option<DiskCacheConfig>,
    pub gcs: Option<GCSCacheConfig>,
    pub gha: Option<GHACacheConfig>,
    pub memcached: Option<MemcachedCacheConfig>,
    pub redis: Option<RedisCacheConfig>,
    pub s3: Option<S3CacheConfig>,
    pub webdav: Option<WebdavCacheConfig>,
    pub oss: Option<OSSCacheConfig>,
    pub cos: Option<COSCacheConfig>,
    /// Multi-level cache configuration
    pub multilevel: Option<MultiLevelConfig>,
}

impl CacheConfigs {
    /// Return cache type in an arbitrary but
    /// consistent ordering (Phase 1 behavior - single cache)
    fn into_fallback(self) -> (Option<CacheType>, DiskCacheConfig) {
        let CacheConfigs {
            azure,
            disk,
            gcs,
            gha,
            memcached,
            redis,
            s3,
            webdav,
            oss,
            cos,
            multilevel: _,
        } = self;

        let cache_type = s3
            .map(CacheType::S3)
            .or_else(|| redis.map(CacheType::Redis))
            .or_else(|| memcached.map(CacheType::Memcached))
            .or_else(|| gcs.map(CacheType::GCS))
            .or_else(|| gha.filter(|gha| gha.enabled).map(CacheType::GHA))
            .or_else(|| azure.map(CacheType::Azure))
            .or_else(|| webdav.map(CacheType::Webdav))
            .or_else(|| oss.map(CacheType::OSS))
            .or_else(|| cos.map(CacheType::COS));

        let fallback = disk.unwrap_or_default();

        (cache_type, fallback)
    }

    /// `Ok(None)` if the cache isn't configured, `Err` if the name is unknown
    /// or its feature is disabled. The name is case-insensitive.
    pub fn cache_type_by_name(&self, name: &str) -> Result<Option<CacheType>> {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            #[cfg(feature = "s3")]
            "s3" => Ok(self.s3.clone().map(CacheType::S3)),
            #[cfg(feature = "redis")]
            "redis" => Ok(self.redis.clone().map(CacheType::Redis)),
            #[cfg(feature = "memcached")]
            "memcached" => Ok(self.memcached.clone().map(CacheType::Memcached)),
            #[cfg(feature = "gcs")]
            "gcs" => Ok(self.gcs.clone().map(CacheType::GCS)),
            #[cfg(feature = "gha")]
            "gha" => Ok(self
                .gha
                .clone()
                .filter(|gha| gha.enabled)
                .map(CacheType::GHA)),
            #[cfg(feature = "azure")]
            "azure" => Ok(self.azure.clone().map(CacheType::Azure)),
            #[cfg(feature = "webdav")]
            "webdav" => Ok(self.webdav.clone().map(CacheType::Webdav)),
            #[cfg(feature = "oss")]
            "oss" => Ok(self.oss.clone().map(CacheType::OSS)),
            #[cfg(feature = "cos")]
            "cos" => Ok(self.cos.clone().map(CacheType::COS)),
            _ if REMOTE_CACHES.contains(&(lower.as_str(), false)) => {
                bail!("Cache level '{name}' requires the '{lower}' feature")
            }
            _ => bail!("Unknown cache level: '{name}'"),
        }
    }

    /// Override self with any existing fields from other
    fn merge(&mut self, other: Self) {
        let CacheConfigs {
            azure,
            disk,
            gcs,
            gha,
            memcached,
            redis,
            s3,
            webdav,
            oss,
            cos,
            multilevel,
        } = other;

        if azure.is_some() {
            self.azure = azure;
        }
        if disk.is_some() {
            self.disk = disk;
        }
        if let Some(mut gcs) = gcs {
            // A GCS cache set in the environment replaces the one of the config
            // file, but keeps its fallback unless it has its own.
            if gcs.fallback.is_none() {
                gcs.fallback = self.gcs.take().and_then(|file_gcs| file_gcs.fallback);
            }
            self.gcs = Some(gcs);
        }
        if gha.is_some() {
            self.gha = gha;
        }
        if memcached.is_some() {
            self.memcached = memcached;
        }
        if redis.is_some() {
            self.redis = redis;
        }
        if s3.is_some() {
            self.s3 = s3;
        }
        if webdav.is_some() {
            self.webdav = webdav;
        }
        if oss.is_some() {
            self.oss = oss;
        }
        if cos.is_some() {
            self.cos = cos;
        }

        if multilevel.is_some() {
            self.multilevel = multilevel;
        }
    }

    fn apply_env_access_overrides(&mut self) -> Result<()> {
        let CacheConfigs {
            azure,
            disk: _,
            gcs,
            gha,
            memcached,
            redis,
            s3,
            webdav,
            oss,
            cos,
            multilevel: _,
        } = self;

        if let Some(s3) = s3
            && let Some(no_credentials) = s3_no_credentials_from_env()?
        {
            s3.no_credentials = no_credentials;
        }
        if let Some(oss) = oss
            && let Some(no_credentials) = oss_no_credentials_from_env()?
        {
            oss.no_credentials = no_credentials;
        }

        let rw_modes = [
            (
                "SCCACHE_AZURE_RW_MODE",
                azure.as_mut().map(|c| &mut c.rw_mode),
            ),
            ("SCCACHE_GCS_RW_MODE", gcs.as_mut().map(|c| &mut c.rw_mode)),
            ("SCCACHE_GHA_RW_MODE", gha.as_mut().map(|c| &mut c.rw_mode)),
            (
                "SCCACHE_MEMCACHED_RW_MODE",
                memcached.as_mut().map(|c| &mut c.rw_mode),
            ),
            (
                "SCCACHE_REDIS_RW_MODE",
                redis.as_mut().map(|c| &mut c.rw_mode),
            ),
            ("SCCACHE_S3_RW_MODE", s3.as_mut().map(|c| &mut c.rw_mode)),
            (
                "SCCACHE_WEBDAV_RW_MODE",
                webdav.as_mut().map(|c| &mut c.rw_mode),
            ),
            ("SCCACHE_OSS_RW_MODE", oss.as_mut().map(|c| &mut c.rw_mode)),
            ("SCCACHE_COS_RW_MODE", cos.as_mut().map(|c| &mut c.rw_mode)),
        ];
        for (env_var_name, rw_mode) in rw_modes {
            if let Some(rw_mode) = rw_mode
                && let Some(env_rw_mode) = cache_mode_from_env_var(env_var_name)
            {
                *rw_mode = env_rw_mode;
            }
        }

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "type")]
pub enum DistToolchainConfig {
    #[serde(rename = "no_dist")]
    NoDist { compiler_executable: PathBuf },
    #[serde(rename = "path_override")]
    PathOverride {
        compiler_executable: PathBuf,
        archive: PathBuf,
        archive_compiler_executable: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type")]
pub enum DistAuth {
    #[serde(rename = "token")]
    Token { token: String },
    #[serde(rename = "oauth2_code_grant_pkce")]
    Oauth2CodeGrantPKCE {
        client_id: String,
        auth_url: String,
        token_url: String,
    },
    #[serde(rename = "oauth2_implicit")]
    Oauth2Implicit { client_id: String, auth_url: String },
}

// Convert a type = "mozilla" immediately into an actual oauth configuration
// https://github.com/serde-rs/serde/issues/595 could help if implemented
impl<'a> Deserialize<'a> for DistAuth {
    fn deserialize<D>(deserializer: D) -> StdResult<Self, D::Error>
    where
        D: Deserializer<'a>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[serde(tag = "type")]
        pub enum Helper {
            #[serde(rename = "token")]
            Token { token: String },
            #[serde(rename = "oauth2_code_grant_pkce")]
            Oauth2CodeGrantPKCE {
                client_id: String,
                auth_url: String,
                token_url: String,
            },
            #[serde(rename = "oauth2_implicit")]
            Oauth2Implicit { client_id: String, auth_url: String },
        }

        let helper: Helper = Deserialize::deserialize(deserializer)?;

        Ok(match helper {
            Helper::Token { token } => DistAuth::Token { token },
            Helper::Oauth2CodeGrantPKCE {
                client_id,
                auth_url,
                token_url,
            } => DistAuth::Oauth2CodeGrantPKCE {
                client_id,
                auth_url,
                token_url,
            },
            Helper::Oauth2Implicit {
                client_id,
                auth_url,
            } => DistAuth::Oauth2Implicit {
                client_id,
                auth_url,
            },
        })
    }
}

impl Default for DistAuth {
    fn default() -> Self {
        DistAuth::Token {
            token: INSECURE_DIST_CLIENT_TOKEN.to_owned(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct DistConfig {
    pub auth: DistAuth,
    #[cfg(any_dist)]
    pub scheduler_url: Option<HTTPUrl>,
    #[cfg(not(any_dist))]
    pub scheduler_url: Option<String>,
    pub cache_dir: PathBuf,
    pub toolchains: Vec<DistToolchainConfig>,
    #[serde(deserialize_with = "deserialize_size_from_str")]
    pub toolchain_cache_size: u64,
    pub rewrite_includes_only: bool,
}

impl Default for DistConfig {
    fn default() -> Self {
        Self {
            auth: Default::default(),
            scheduler_url: Default::default(),
            cache_dir: default_dist_cache_dir(),
            toolchains: Default::default(),
            toolchain_cache_size: default_toolchain_cache_size(),
            rewrite_includes_only: false,
        }
    }
}

// TODO: fields only pub for tests
#[derive(Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub cache: CacheConfigs,
    pub dist: DistConfig,
    pub server_startup_timeout_ms: Option<u64>,
    #[serde(deserialize_with = "deserialize_opt_size_from_str")]
    pub error_log_max_size: Option<u64>,
    /// Base directories to strip from paths for cache key computation.
    pub basedirs: Vec<String>,
    pub client_side_mode: bool,
}

// If the file doesn't exist or we can't read it, log the issue and proceed. If the
// config exists but doesn't parse then something is wrong - return an error.
pub fn try_read_config_file<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    debug!("Attempting to read config file at {:?}", path);
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            debug!("Couldn't open config file: {}", e);
            return Ok(None);
        }
    };

    let mut string = String::new();
    match file.read_to_string(&mut string) {
        Ok(_) => (),
        Err(e) => {
            warn!("Failed to read config file: {}", e);
            return Ok(None);
        }
    }

    let res = if path.extension().is_some_and(|e| e == "json") {
        serde_json::from_str(&string)
            .with_context(|| format!("Failed to load json config file from {}", path.display()))?
    } else {
        toml::from_str(&string)
            .with_context(|| format!("Failed to load toml config file from {}", path.display()))?
    };

    Ok(Some(res))
}

#[derive(Debug, Default)]
pub struct EnvConfig {
    cache: CacheConfigs,
    /// SCCACHE_GCS_FALLBACK_*, for the GCS cache of the merged config.
    gcs_fallback: Option<GCSFallbackConfig>,
    basedirs: Option<Vec<String>>,
    dist_cache_dir: Option<PathBuf>,
    client_side_mode: Option<bool>,
    error_log_max_size: Option<u64>,
    server_startup_timeout_ms: Option<u64>,
}

fn string_from_env_var(env_var_name: &str) -> Option<String> {
    env::var(env_var_name).ok().filter(|s| !s.is_empty())
}

fn key_prefix_from_env_var(env_var_name: &str) -> String {
    string_from_env_var(env_var_name)
        .as_ref()
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
        .to_owned()
}

fn cache_mode_from_env_var(env_var_name: &str) -> Option<CacheModeConfig> {
    string_from_env_var(env_var_name).and_then(|value| match value.to_uppercase().as_str() {
        "READ_ONLY" => Some(CacheModeConfig::ReadOnly),
        "READ_WRITE" => Some(CacheModeConfig::ReadWrite),
        _ => {
            warn!("{} must be 'READ_ONLY' or 'READ_WRITE'", env_var_name);
            None
        }
    })
}

fn number_from_env_var<A: std::str::FromStr>(env_var_name: &str) -> Option<Result<A>>
where
    <A as FromStr>::Err: std::fmt::Debug,
{
    let value = string_from_env_var(env_var_name)?;

    value
        .parse::<A>()
        .map_err(|err| anyhow!("{env_var_name} value is invalid: {err:?}"))
        .into()
}

pub(crate) fn parse_bool(value: &str) -> Option<bool> {
    match value.to_lowercase().as_str() {
        "true" | "on" | "1" => Some(true),
        "false" | "off" | "0" => Some(false),
        _ => None,
    }
}

fn bool_from_env_var(env_var_name: &str) -> Result<Option<bool>> {
    string_from_env_var(env_var_name)
        .map(|value| match parse_bool(&value) {
            Some(value) => Ok(value),
            None => bail!(
                "{} must be 'true', 'on', '1', 'false', 'off' or '0'.",
                env_var_name
            ),
        })
        .transpose()
}

fn s3_no_credentials_from_env() -> Result<Option<bool>> {
    let no_credentials = bool_from_env_var("SCCACHE_S3_NO_CREDENTIALS")?;
    if no_credentials == Some(true)
        && (env::var_os("AWS_ACCESS_KEY_ID").is_some()
            || env::var_os("AWS_SECRET_ACCESS_KEY").is_some())
    {
        bail!("If setting S3 credentials, SCCACHE_S3_NO_CREDENTIALS must not be set.");
    }
    Ok(no_credentials)
}

fn oss_no_credentials_from_env() -> Result<Option<bool>> {
    let no_credentials = bool_from_env_var("SCCACHE_OSS_NO_CREDENTIALS")?;
    if no_credentials == Some(true)
        && (env::var_os("ALIBABA_CLOUD_ACCESS_KEY_ID").is_some()
            || env::var_os("ALIBABA_CLOUD_ACCESS_KEY_SECRET").is_some())
    {
        bail!("If setting OSS credentials, SCCACHE_OSS_NO_CREDENTIALS must not be set.");
    }
    Ok(no_credentials)
}

fn size_from_env_var(env_var_name: &str) -> Result<Option<u64>> {
    string_from_env_var(env_var_name)
        .map(|value| {
            parse_size(&value).ok_or_else(|| {
                anyhow::anyhow!(
                    "{} must be a byte count or a size with a K/M/G/T suffix (like '20G'), got '{}'.",
                    env_var_name,
                    value
                )
            })
        })
        .transpose()
}

fn skip_cache_check_from_env() -> Result<bool> {
    Ok(bool_from_env_var("SCCACHE_SKIP_CACHE_CHECK")?.unwrap_or(false))
}

/// Read the bucket, key prefix and credentials of a GCS cache from the
/// `<prefix>_*` environment variables, such as `SCCACHE_GCS_BUCKET` for the
/// `SCCACHE_GCS` prefix. `rw_mode` is left READ_ONLY.
fn gcs_config_from_env(prefix: &str) -> Result<Option<GCSCacheConfig>> {
    let var = |name: &str| string_from_env_var(&format!("{prefix}_{name}"));
    if (var("CREDENTIALS_URL").is_some() || var("KEY_PATH").is_some()) && var("BUCKET").is_none() {
        bail!("If setting GCS credentials, {prefix}_BUCKET and an auth mechanism need to be set.");
    }

    Ok(var("BUCKET").map(|bucket| GCSCacheConfig {
        bucket,
        key_prefix: key_prefix_from_env_var(&format!("{prefix}_KEY_PREFIX")),
        cred_path: var("KEY_PATH"),
        service_account: var("SERVICE_ACCOUNT"),
        rw_mode: CacheModeConfig::ReadOnly,
        credential_url: var("CREDENTIALS_URL"),
        fallback: None,
    }))
}

fn config_from_env() -> Result<EnvConfig> {
    // ======= AWS =======
    let s3 = if let Some(bucket) = string_from_env_var("SCCACHE_BUCKET") {
        let region = string_from_env_var("SCCACHE_REGION");
        let no_credentials = s3_no_credentials_from_env()?.unwrap_or(false);
        let use_ssl = bool_from_env_var("SCCACHE_S3_USE_SSL")?;
        let server_side_encryption = bool_from_env_var("SCCACHE_S3_SERVER_SIDE_ENCRYPTION")?;
        let server_side_encryption_aws_kms =
            bool_from_env_var("SCCACHE_S3_SERVER_SIDE_ENCRYPTION_AWS_KMS")?;
        let server_side_encryption_kms_key_id =
            string_from_env_var("SCCACHE_S3_SERVER_SIDE_ENCRYPTION_KMS_KEY_ID");
        let endpoint = string_from_env_var("SCCACHE_ENDPOINT");
        let key_prefix = key_prefix_from_env_var("SCCACHE_S3_KEY_PREFIX");
        let enable_virtual_host_style = bool_from_env_var("SCCACHE_S3_ENABLE_VIRTUAL_HOST_STYLE")?;
        let rw_mode =
            cache_mode_from_env_var("SCCACHE_S3_RW_MODE").unwrap_or(CacheModeConfig::ReadWrite);

        Some(S3CacheConfig {
            bucket,
            region,
            no_credentials,
            key_prefix,
            endpoint,
            use_ssl,
            server_side_encryption,
            server_side_encryption_aws_kms,
            server_side_encryption_kms_key_id,
            enable_virtual_host_style,
            rw_mode,
        })
    } else {
        None
    };

    // ======= redis =======
    let redis = match (
        string_from_env_var("SCCACHE_REDIS"),
        string_from_env_var("SCCACHE_REDIS_ENDPOINT"),
        string_from_env_var("SCCACHE_REDIS_CLUSTER_ENDPOINTS"),
    ) {
        (None, None, None) => None,
        (url, endpoint, cluster_endpoints) => {
            let db = number_from_env_var("SCCACHE_REDIS_DB")
                .transpose()?
                .unwrap_or(DEFAULT_REDIS_DB);

            let username = string_from_env_var("SCCACHE_REDIS_USERNAME");
            let password = string_from_env_var("SCCACHE_REDIS_PASSWORD");
            let sentinel_username = string_from_env_var("SCCACHE_REDIS_SENTINEL_USERNAME");
            let sentinel_password = string_from_env_var("SCCACHE_REDIS_SENTINEL_PASSWORD");

            let ttl = number_from_env_var("SCCACHE_REDIS_EXPIRATION")
                .or_else(|| number_from_env_var("SCCACHE_REDIS_TTL"))
                .transpose()?
                .unwrap_or(DEFAULT_REDIS_CACHE_TTL);

            let io_timeout_secs =
                number_from_env_var("SCCACHE_REDIS_IO_TIMEOUT_SECS").transpose()?;

            let key_prefix = key_prefix_from_env_var("SCCACHE_REDIS_KEY_PREFIX");

            let rw_mode = cache_mode_from_env_var("SCCACHE_REDIS_RW_MODE")
                .unwrap_or(CacheModeConfig::ReadWrite);

            Some(RedisCacheConfig {
                url,
                endpoint,
                cluster_endpoints,
                username,
                password,
                sentinel_username,
                sentinel_password,
                db,
                ttl,
                io_timeout_secs,
                key_prefix,
                rw_mode,
            })
        }
    };

    if env::var_os("SCCACHE_REDIS_EXPIRATION").is_some()
        && env::var_os("SCCACHE_REDIS_TTL").is_some()
    {
        bail!("You mustn't set both SCCACHE_REDIS_EXPIRATION and SCCACHE_REDIS_TTL. Use only one.");
    }

    // ======= memcached =======
    let memcached = if let Some(url) = string_from_env_var("SCCACHE_MEMCACHED")
        .or_else(|| string_from_env_var("SCCACHE_MEMCACHED_ENDPOINT"))
    {
        let username = string_from_env_var("SCCACHE_MEMCACHED_USERNAME");
        let password = string_from_env_var("SCCACHE_MEMCACHED_PASSWORD");

        let expiration = number_from_env_var("SCCACHE_MEMCACHED_EXPIRATION")
            .transpose()?
            .unwrap_or(DEFAULT_MEMCACHED_CACHE_EXPIRATION);

        let key_prefix = key_prefix_from_env_var("SCCACHE_MEMCACHED_KEY_PREFIX");

        let rw_mode = cache_mode_from_env_var("SCCACHE_MEMCACHED_RW_MODE")
            .unwrap_or(CacheModeConfig::ReadWrite);

        Some(MemcachedCacheConfig {
            url,
            username,
            password,
            expiration,
            key_prefix,
            rw_mode,
        })
    } else {
        None
    };

    if env::var_os("SCCACHE_MEMCACHED").is_some()
        && env::var_os("SCCACHE_MEMCACHED_ENDPOINT").is_some()
    {
        bail!(
            "You mustn't set both SCCACHE_MEMCACHED and SCCACHE_MEMCACHED_ENDPOINT. Please, use only SCCACHE_MEMCACHED_ENDPOINT."
        );
    }

    // ======= GCP/GCS =======
    let oauth_url = string_from_env_var("SCCACHE_GCS_OAUTH_URL").is_some();
    if oauth_url && string_from_env_var("SCCACHE_GCS_BUCKET").is_none() {
        bail!(
            "If setting GCS credentials, SCCACHE_GCS_BUCKET and an auth mechanism need to be set."
        );
    }
    let gcs = gcs_config_from_env("SCCACHE_GCS")?.map(|gcs| {
        if oauth_url {
            eprintln!("SCCACHE_GCS_OAUTH_URL has been deprecated");
            eprintln!("if you intend to use vm metadata for auth, please set correct service account instead");
        }
        let rw_mode = cache_mode_from_env_var("SCCACHE_GCS_RW_MODE").unwrap_or_else(|| {
            warn!("No valid SCCACHE_GCS_RW_MODE value was found -- defaulting to READ_ONLY.");
            CacheModeConfig::ReadOnly
        });
        GCSCacheConfig { rw_mode, ..gcs }
    });
    // Attached to the GCS cache once the config file is merged, since that cache
    // can come from either.
    let gcs_fallback = gcs_config_from_env("SCCACHE_GCS_FALLBACK")?.map(GCSFallbackConfig::from);

    // ======= GHA =======
    let gha_rw_mode: CacheModeConfig =
        cache_mode_from_env_var("SCCACHE_GHA_RW_MODE").unwrap_or(CacheModeConfig::ReadWrite);
    // A version alone enables the cache. An explicit SCCACHE_GHA_ENABLED=false
    // still yields a (disabled) config, so that it also overrides [cache.gha].
    let gha = match (
        bool_from_env_var("SCCACHE_GHA_ENABLED")?,
        string_from_env_var("SCCACHE_GHA_VERSION"),
    ) {
        (None, None) => None,
        (enabled, version) => Some(GHACacheConfig {
            enabled: enabled.unwrap_or(true),
            version: version.unwrap_or_default(),
            rw_mode: gha_rw_mode,
        }),
    };

    // ======= Azure =======
    // Azure is enabled whenever a container is configured. Authentication is
    // then selected by presence:
    //   * SCCACHE_AZURE_CONNECTION_STRING                     -> shared-key (legacy) path
    //   * SCCACHE_AZURE_STORAGE_ACCOUNT / SCCACHE_AZURE_ENDPOINT -> Entra ID (passwordless)
    let azure = if let Some(container) = string_from_env_var("SCCACHE_AZURE_BLOB_CONTAINER") {
        let connection_string = string_from_env_var("SCCACHE_AZURE_CONNECTION_STRING");
        let storage_account = string_from_env_var("SCCACHE_AZURE_STORAGE_ACCOUNT");
        let endpoint = string_from_env_var("SCCACHE_AZURE_ENDPOINT");
        let key_prefix = key_prefix_from_env_var("SCCACHE_AZURE_KEY_PREFIX");
        let rw_mode =
            cache_mode_from_env_var("SCCACHE_AZURE_RW_MODE").unwrap_or(CacheModeConfig::ReadWrite);

        let has_entra_source = storage_account.is_some() || endpoint.is_some();
        if connection_string.is_some() && has_entra_source {
            bail!(
                "Set either SCCACHE_AZURE_CONNECTION_STRING (shared key) or SCCACHE_AZURE_STORAGE_ACCOUNT / SCCACHE_AZURE_ENDPOINT (Entra ID), not both."
            );
        }
        if connection_string.is_none() && !has_entra_source {
            // Backwards compatible with the historical behavior where a
            // container without any auth source left the Azure backend disabled
            // (previously the destructure required both the connection string
            // and the container). Warn rather than fail so a stray container
            // variable cannot take down an unrelated cache backend, while still
            // surfacing the misconfiguration. This is deliberately more lenient
            // than a file config: an explicit `[cache.azure]` block with no auth
            // source is a real misconfiguration and errors at operator build
            // (AzureBlobCache::build -> resolve_blob_endpoint), because a config
            // file — unlike an ambient env var — is an unambiguous opt-in.
            warn!(
                "SCCACHE_AZURE_BLOB_CONTAINER is set but no Azure auth source was provided \
                 (SCCACHE_AZURE_CONNECTION_STRING, SCCACHE_AZURE_STORAGE_ACCOUNT or \
                 SCCACHE_AZURE_ENDPOINT); the Azure cache backend is disabled."
            );
            None
        } else {
            Some(AzureCacheConfig {
                connection_string,
                container,
                key_prefix,
                storage_account,
                endpoint,
                rw_mode,
            })
        }
    } else {
        None
    };

    // ======= WebDAV =======
    let webdav = if let Some(endpoint) = string_from_env_var("SCCACHE_WEBDAV_ENDPOINT") {
        let key_prefix = key_prefix_from_env_var("SCCACHE_WEBDAV_KEY_PREFIX");
        let username = string_from_env_var("SCCACHE_WEBDAV_USERNAME");
        let password = string_from_env_var("SCCACHE_WEBDAV_PASSWORD");
        let token = string_from_env_var("SCCACHE_WEBDAV_TOKEN");
        let rw_mode =
            cache_mode_from_env_var("SCCACHE_WEBDAV_RW_MODE").unwrap_or(CacheModeConfig::ReadWrite);
        let disable_create_dir =
            bool_from_env_var("SCCACHE_WEBDAV_DISABLE_CREATE_DIR")?.unwrap_or(false);

        Some(WebdavCacheConfig {
            endpoint,
            key_prefix,
            username,
            password,
            token,
            rw_mode,
            disable_create_dir,
        })
    } else {
        None
    };

    // ======= OSS =======
    let oss = if let Some(bucket) = string_from_env_var("SCCACHE_OSS_BUCKET") {
        let endpoint = string_from_env_var("SCCACHE_OSS_ENDPOINT");
        let key_prefix = key_prefix_from_env_var("SCCACHE_OSS_KEY_PREFIX");

        let no_credentials = oss_no_credentials_from_env()?.unwrap_or(false);

        let rw_mode =
            cache_mode_from_env_var("SCCACHE_OSS_RW_MODE").unwrap_or(CacheModeConfig::ReadWrite);

        Some(OSSCacheConfig {
            bucket,
            endpoint,
            key_prefix,
            no_credentials,
            rw_mode,
        })
    } else {
        None
    };

    // ======= COS =======
    let cos = if let Some(bucket) = string_from_env_var("SCCACHE_COS_BUCKET") {
        let endpoint = string_from_env_var("SCCACHE_COS_ENDPOINT");
        let key_prefix = key_prefix_from_env_var("SCCACHE_COS_KEY_PREFIX");

        let rw_mode =
            cache_mode_from_env_var("SCCACHE_COS_RW_MODE").unwrap_or(CacheModeConfig::ReadWrite);

        Some(COSCacheConfig {
            bucket,
            endpoint,
            key_prefix,
            rw_mode,
        })
    } else {
        None
    };

    // ======= Local =======
    let disk_dir = env::var_os("SCCACHE_DIR").map(PathBuf::from);
    let disk_sz = string_from_env_var("SCCACHE_CACHE_SIZE")
        .map(|v| {
            parse_size(&v).ok_or_else(|| anyhow!("SCCACHE_CACHE_SIZE value is invalid: {v:?}"))
        })
        .transpose()?;

    let mut preprocessor_mode_config = PreprocessorCacheModeConfig::activated();
    let preprocessor_mode_overridden = if let Some(value) = bool_from_env_var("SCCACHE_DIRECT")? {
        preprocessor_mode_config.use_preprocessor_cache_mode = value;
        true
    } else {
        false
    };

    let (disk_rw_mode, disk_rw_mode_overridden) =
        match cache_mode_from_env_var("SCCACHE_LOCAL_RW_MODE") {
            Some(mode) => (mode, true),
            _ => (CacheModeConfig::ReadWrite, false),
        };

    let any_overridden = disk_dir.is_some()
        || disk_sz.is_some()
        || preprocessor_mode_overridden
        || disk_rw_mode_overridden;
    let disk = if any_overridden {
        Some(DiskCacheConfig {
            dir: disk_dir.unwrap_or_else(default_disk_cache_dir),
            size: disk_sz.unwrap_or_else(default_disk_cache_size),
            preprocessor_cache_mode: preprocessor_mode_config,
            rw_mode: disk_rw_mode,
        })
    } else {
        None
    };

    // Parse multi-level cache configuration
    let multilevel = if let Some(chain_str) = string_from_env_var("SCCACHE_MULTILEVEL_CHAIN") {
        let chain: Vec<String> = chain_str.split(',').map(|s| s.trim().to_string()).collect();

        let write_error_policy = string_from_env_var("SCCACHE_MULTILEVEL_WRITE_ERROR_POLICY")
            .and_then(|s| s.parse::<WriteErrorPolicy>().ok())
            .unwrap_or_default();

        Some(MultiLevelConfig {
            chain,
            write_error_policy,
        })
    } else {
        None
    };

    let cache = CacheConfigs {
        azure,
        disk,
        gcs,
        gha,
        memcached,
        redis,
        s3,
        webdav,
        oss,
        cos,
        multilevel,
    };

    let basedirs = env::var_os("SCCACHE_BASEDIRS").map(|s| split_basedirs(&s.to_string_lossy()));

    let dist_cache_dir = env::var_os("SCCACHE_DIST_CLIENT_CACHE_DIR").map(PathBuf::from);
    let client_side_mode = bool_from_env_var("SCCACHE_CLIENT_SIDE")?;
    let error_log_max_size = size_from_env_var("SCCACHE_ERROR_LOG_MAX_SIZE")?;
    let server_startup_timeout_ms =
        number_from_env_var("SCCACHE_SERVER_STARTUP_TIMEOUT_MS").transpose()?;
    if server_startup_timeout_ms == Some(0) {
        bail!("SCCACHE_SERVER_STARTUP_TIMEOUT_MS must be greater than 0");
    }

    Ok(EnvConfig {
        cache,
        gcs_fallback,
        basedirs,
        dist_cache_dir,
        client_side_mode,
        error_log_max_size,
        server_startup_timeout_ms,
    })
}

/// Split a `SCCACHE_BASEDIRS` value on `;` on Windows and `:` elsewhere, like `PATH`.
pub(crate) fn split_basedirs(value: &str) -> Vec<String> {
    #[cfg(target_os = "windows")]
    let split_symbol = ';';
    #[cfg(not(target_os = "windows"))]
    let split_symbol = ':';
    value
        .split(split_symbol)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned())
        .collect()
}

/// Normalize basedirs into the form `strip_basedirs` matches against: absolute,
/// without `.` and `..`, with a trailing `/`, and on Windows with forward slashes
/// and lowercase.
pub(crate) fn normalize_basedirs(raw: Vec<String>) -> Result<Vec<Vec<u8>>> {
    let mut basedirs = Vec::with_capacity(raw.len());
    for d in raw {
        let p = Utf8TypedPathBuf::from(d);
        if !p.is_absolute() {
            bail!("Basedir path must be absolute: {:?}", p);
        }
        let mut bytes = p.normalize().to_string().into_bytes();
        // Only match complete path components.
        bytes.push(b'/');
        #[cfg(target_os = "windows")]
        let bytes = normalize_win_path(&bytes);
        if !basedirs.contains(&bytes) {
            basedirs.push(bytes);
        }
    }
    Ok(basedirs)
}

pub(crate) fn basedirs_display(basedirs: &[Vec<u8>]) -> Vec<Cow<'_, str>> {
    basedirs
        .iter()
        .map(|b| String::from_utf8_lossy(b))
        .collect()
}

pub const BASEDIRS_GIT_ROOT_VAR: &str = "SCCACHE_BASEDIRS_GIT_ROOT";

// The directories crate changed the location of `config_dir` on macos in version 3,
// so we also check the config in `preference_dir` (new in that version), which
// corresponds to the old location, for compatibility with older setups.
fn config_file(env_var: &str, leaf: &str) -> PathBuf {
    if let Some(env_value) = env::var_os(env_var) {
        return env_value.into();
    }
    let dirs =
        ProjectDirs::from("", ORGANIZATION, APP_NAME).expect("Unable to get config directory");
    // If the new location exists, use that.
    let path = dirs.config_dir().join(leaf);
    if path.exists() {
        return path;
    }
    // If the old location exists, use that.
    let path = dirs.preference_dir().join(leaf);
    if path.exists() {
        return path;
    }
    // Otherwise, use the new location.
    dirs.config_dir().join(leaf)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub cache: Option<CacheType>,
    pub cache_configs: CacheConfigs,
    pub fallback_cache: DiskCacheConfig,
    pub dist: DistConfig,
    pub server_startup_timeout: Option<std::time::Duration>,
    pub error_log_max_size: Option<u64>,
    pub skip_cache_check: bool,
    /// Base directory (or directories) to strip from paths for cache key computation.
    /// Similar to ccache's CCACHE_BASEDIR.
    pub basedirs: Vec<Vec<u8>>,
    pub client_side_mode: bool,
}

impl Config {
    pub fn load() -> Result<Self> {
        let env_conf = config_from_env()?;
        let skip_cache_check = skip_cache_check_from_env()?;

        let file_conf_path = config_file("SCCACHE_CONF", "config");
        let mut file_conf: FileConfig = try_read_config_file(&file_conf_path)
            .context("Failed to load config file")?
            .unwrap_or_default();
        file_conf.cache.apply_env_access_overrides()?;

        let mut config = Self::from_env_and_file_configs(env_conf, file_conf)?;
        config.skip_cache_check = skip_cache_check;
        Ok(config)
    }

    fn from_env_and_file_configs(env_conf: EnvConfig, file_conf: FileConfig) -> Result<Self> {
        let mut conf_caches: CacheConfigs = Default::default();

        let FileConfig {
            cache,
            mut dist,
            server_startup_timeout_ms: file_server_startup_timeout_ms,
            error_log_max_size: file_error_log_max_size,
            basedirs: file_basedirs,
            client_side_mode: file_client_side_mode,
        } = file_conf;
        conf_caches.merge(cache);

        let EnvConfig {
            cache,
            gcs_fallback: env_gcs_fallback,
            basedirs: env_basedirs,
            dist_cache_dir: env_dist_cache_dir,
            client_side_mode: env_client_side_mode,
            error_log_max_size: env_error_log_max_size,
            server_startup_timeout_ms: env_server_startup_timeout_ms,
        } = env_conf;
        conf_caches.merge(cache);

        if let Some(fallback) = env_gcs_fallback {
            let Some(gcs) = conf_caches.gcs.as_mut() else {
                bail!(
                    "SCCACHE_GCS_FALLBACK_BUCKET requires a GCS cache: set SCCACHE_GCS_BUCKET or [cache.gcs]."
                );
            };
            gcs.fallback = Some(fallback);
        }

        let server_startup_timeout = env_server_startup_timeout_ms
            .or(file_server_startup_timeout_ms)
            .map(std::time::Duration::from_millis);

        let error_log_max_size = env_error_log_max_size.or(file_error_log_max_size);

        if let Some(cache_dir) = env_dist_cache_dir {
            dist.cache_dir = cache_dir;
        }

        // Environment variable takes precedence over file config if it is set
        let basedirs_raw = if let Some(basedirs) = env_basedirs {
            basedirs
        } else {
            file_basedirs
        };

        let basedirs = normalize_basedirs(basedirs_raw)?;
        if !basedirs.is_empty() && log::log_enabled!(log::Level::Debug) {
            debug!(
                "Using basedirs for path normalization: {:?}",
                basedirs_display(&basedirs)
            );
        }

        let client_side_mode = env_client_side_mode.unwrap_or(file_client_side_mode)
            // Logging always writes to stderr in the client process, disregarding
            // SCCACHE_ERROR_LOG; Even if SCCACHE_ERROR_LOG was handled, there would
            // be write races from multiple processes. Until those are addressed, we
            // can't leave the client mode enabled alongside logging.
            && std::env::var_os(crate::LOGGING_ENV).is_none()
            // Client-side mode is also not compatible with distributed compilation.
            && dist.scheduler_url.is_none();

        let (caches, fallback_cache) = conf_caches.clone().into_fallback();
        Ok(Self {
            cache: caches,
            cache_configs: conf_caches,
            fallback_cache,
            dist,
            server_startup_timeout,
            error_log_max_size,
            skip_cache_check: false,
            basedirs,
            client_side_mode,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct CachedDistConfig {
    pub auth_tokens: HashMap<String, String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct CachedFileConfig {
    pub dist: CachedDistConfig,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CachedConfig(());

impl CachedConfig {
    pub fn load() -> Result<Self> {
        let mut cached_file_config = CACHED_CONFIG.lock().expect("cached config lock poisoned");

        if cached_file_config.is_none() {
            let cfg = Self::load_file_config().context("Unable to initialise cached config")?;
            *cached_file_config = Some(cfg);
        }
        Ok(CachedConfig(()))
    }
    pub fn reload() -> Result<Self> {
        {
            let mut cached_file_config = CACHED_CONFIG.lock().expect("cached config lock poisoned");
            *cached_file_config = None;
        };
        Self::load()
    }
    pub fn with<F: FnOnce(&CachedFileConfig) -> T, T>(&self, f: F) -> T {
        let cached_file_config = CACHED_CONFIG.lock().expect("cached config lock poisoned");
        let cached_file_config = cached_file_config
            .as_ref()
            .expect("a CachedConfig only exists once load() has filled the cache");

        f(cached_file_config)
    }
    pub fn with_mut<F: FnOnce(&mut CachedFileConfig)>(&self, f: F) -> Result<()> {
        let mut cached_file_config = CACHED_CONFIG.lock().expect("cached config lock poisoned");
        let cached_file_config = cached_file_config
            .as_mut()
            .expect("a CachedConfig only exists once load() has filled the cache");

        let mut new_config = cached_file_config.clone();
        f(&mut new_config);
        Self::save_file_config(&new_config)?;
        *cached_file_config = new_config;
        Ok(())
    }

    fn file_config_path() -> PathBuf {
        config_file("SCCACHE_CACHED_CONF", "cached-config")
    }
    fn load_file_config() -> Result<CachedFileConfig> {
        let file_conf_path = &*CACHED_CONFIG_PATH;

        if !file_conf_path.exists() {
            let file_conf_dir = file_conf_path
                .parent()
                .expect("Cached conf file has no parent directory");
            if !file_conf_dir.is_dir() {
                fs::create_dir_all(file_conf_dir)
                    .context("Failed to create dir to hold cached config")?;
            }
            Self::save_file_config(&Default::default()).with_context(|| {
                format!(
                    "Unable to create cached config file at {}",
                    file_conf_path.display()
                )
            })?;
        }
        try_read_config_file(file_conf_path)
            .context("Failed to load cached config file")?
            .with_context(|| format!("Failed to load from {}", file_conf_path.display()))
    }
    fn save_file_config(c: &CachedFileConfig) -> Result<()> {
        let file_conf_path = &*CACHED_CONFIG_PATH;
        let mut file = File::create(file_conf_path).context("Could not open config for writing")?;
        let content = toml::to_string(c).context("Could not serialize cached config")?;
        file.write_all(content.as_bytes()).map_err(Into::into)
    }
}

#[cfg(feature = "dist-server")]
pub mod scheduler {
    use std::net::SocketAddr;
    use std::path::Path;

    use crate::errors::*;

    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(tag = "type")]
    #[serde(deny_unknown_fields)]
    pub enum ClientAuth {
        #[serde(rename = "DANGEROUSLY_INSECURE")]
        Insecure,
        #[serde(rename = "token")]
        Token { token: String },
        #[serde(rename = "jwt_validate")]
        JwtValidate {
            audience: String,
            issuer: String,
            jwks_url: String,
        },
        #[serde(rename = "proxy_token")]
        ProxyToken {
            url: String,
            cache_secs: Option<u64>,
        },
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(tag = "type")]
    #[serde(deny_unknown_fields)]
    pub enum ServerAuth {
        #[serde(rename = "DANGEROUSLY_INSECURE")]
        Insecure,
        #[serde(rename = "jwt_hs256")]
        JwtHS256 { secret_key: String },
        #[serde(rename = "token")]
        Token { token: String },
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Config {
        pub public_addr: SocketAddr,
        pub client_auth: ClientAuth,
        pub server_auth: ServerAuth,
    }

    pub fn from_path(conf_path: &Path) -> Result<Option<Config>> {
        super::try_read_config_file(conf_path).context("Failed to load scheduler config file")
    }
}

#[cfg(feature = "dist-server")]
pub mod server {
    use super::HTTPUrl;
    use serde::{Deserialize, Serialize};
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};

    use crate::errors::*;

    const TEN_GIGS: u64 = 10 * 1024 * 1024 * 1024;
    fn default_toolchain_cache_size() -> u64 {
        TEN_GIGS
    }

    const DEFAULT_POT_CLONE_FROM: &str = "sccache-template";
    const DEFAULT_POT_FS_ROOT: &str = "/opt/pot";
    const DEFAULT_POT_CMD: &str = "pot";
    const DEFAULT_POT_CLONE_ARGS: &[&str] = &["-i", "lo0|127.0.0.2"];

    fn default_pot_clone_from() -> String {
        DEFAULT_POT_CLONE_FROM.to_string()
    }

    fn default_pot_fs_root() -> PathBuf {
        DEFAULT_POT_FS_ROOT.into()
    }

    fn default_pot_cmd() -> PathBuf {
        DEFAULT_POT_CMD.into()
    }

    fn default_pot_clone_args() -> Vec<String> {
        DEFAULT_POT_CLONE_ARGS
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    #[serde(tag = "type")]
    #[serde(deny_unknown_fields)]
    pub enum BuilderType {
        #[serde(rename = "docker")]
        Docker,
        #[serde(rename = "overlay")]
        Overlay {
            build_dir: PathBuf,
            bwrap_path: PathBuf,
        },
        #[serde(rename = "pot")]
        Pot {
            #[serde(default = "default_pot_fs_root")]
            pot_fs_root: PathBuf,
            #[serde(default = "default_pot_clone_from")]
            clone_from: String,
            #[serde(default = "default_pot_cmd")]
            pot_cmd: PathBuf,
            #[serde(default = "default_pot_clone_args")]
            pot_clone_args: Vec<String>,
        },
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    #[serde(tag = "type")]
    #[serde(deny_unknown_fields)]
    pub enum SchedulerAuth {
        #[serde(rename = "DANGEROUSLY_INSECURE")]
        Insecure,
        #[serde(rename = "jwt_token")]
        JwtToken { token: String },
        #[serde(rename = "token")]
        Token { token: String },
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub struct Config {
        pub builder: BuilderType,
        pub cache_dir: PathBuf,
        pub public_addr: SocketAddr,
        pub bind_address: Option<SocketAddr>,
        pub scheduler_url: HTTPUrl,
        pub scheduler_auth: SchedulerAuth,
        #[serde(default = "default_toolchain_cache_size")]
        pub toolchain_cache_size: u64,
    }

    pub fn from_path(conf_path: &Path) -> Result<Option<Config>> {
        super::try_read_config_file(conf_path).context("Failed to load server config file")
    }
}

#[test]
fn test_parse_size() {
    assert_eq!(None, parse_size(""));
    assert_eq!(None, parse_size("bogus value"));
    assert_eq!(Some(100), parse_size("100"));
    assert_eq!(Some(2048), parse_size("2K"));
    assert_eq!(Some(2048), parse_size("2k"));
    assert_eq!(Some(10 * 1024 * 1024), parse_size("10M"));
    assert_eq!(Some(TEN_GIGS), parse_size("10G"));
    assert_eq!(Some(1024 * TEN_GIGS), parse_size("10T"));
    assert_eq!(Some(u64::MAX), parse_size("18446744073709551615"));
    assert_eq!(None, parse_size("18446744073709551615K"));
    assert_eq!(None, parse_size("16777216T"));
}

#[test]
#[serial(config_from_env)]
fn test_env_cache_size() {
    let config = temp_env::with_var("SCCACHE_CACHE_SIZE", Some("2G"), || {
        config_from_env().unwrap()
    });
    assert_eq!(
        config.cache.disk.expect("SCCACHE_CACHE_SIZE is set").size,
        2 * 1024 * 1024 * 1024
    );
}

#[test]
#[serial(config_from_env)]
fn test_env_cache_size_invalid() {
    for value in ["20GB", "1.5G", "10 G", "G", "16777216T"] {
        let error = temp_env::with_var("SCCACHE_CACHE_SIZE", Some(value), config_from_env)
            .expect_err(value);
        assert_eq!(
            format!("SCCACHE_CACHE_SIZE value is invalid: {value:?}"),
            error.to_string()
        );
    }
}

#[test]
fn test_string_from_env_var() {
    let var_name = "TEST_SCCACHE_VAR";
    for value in [None, Some(""), Some("foo")] {
        let result = temp_env::with_var(var_name, value, || string_from_env_var(var_name));

        let expected = match value {
            None | Some("") => None,
            Some(value) => Some(value.to_string()),
        };

        assert_eq!(result, expected);
    }
}

#[test]
#[serial(config_from_env)]
fn test_skip_cache_check_from_env() {
    const ENV_VAR: &str = "SCCACHE_SKIP_CACHE_CHECK";

    assert!(!temp_env::with_var_unset(ENV_VAR, skip_cache_check_from_env).unwrap());

    for (value, expected) in [
        ("true", true),
        ("on", true),
        ("1", true),
        ("false", false),
        ("off", false),
        ("0", false),
    ] {
        assert_eq!(
            temp_env::with_var(ENV_VAR, Some(value), skip_cache_check_from_env).unwrap(),
            expected
        );
    }

    assert_eq!(
        temp_env::with_var(ENV_VAR, Some("invalid"), skip_cache_check_from_env)
            .unwrap_err()
            .to_string(),
        "SCCACHE_SKIP_CACHE_CHECK must be 'true', 'on', '1', 'false', 'off' or '0'."
    );
}

#[test]
fn test_redis_io_timeout_from_file() {
    for (setting, expected) in [
        ("", None),
        ("io_timeout_secs = 1", Some(1)),
        ("io_timeout_secs = 37", Some(37)),
    ] {
        let config: FileConfig = toml::from_str(&format!(
            "[cache.redis]\nendpoint = \"redis://localhost:6379\"\n{setting}"
        ))
        .unwrap();
        assert_eq!(
            config.cache.redis.unwrap().io_timeout_secs,
            expected.and_then(NonZeroU64::new)
        );
    }
}

#[test]
fn test_redis_io_timeout_from_file_invalid() {
    for value in ["0", "-1", "\"invalid\"", "\"1\"", "1.5"] {
        let result = toml::from_str::<FileConfig>(&format!(
            "[cache.redis]\nendpoint = \"redis://localhost:6379\"\nio_timeout_secs = {value}"
        ));
        assert!(result.is_err(), "accepted io_timeout_secs = {value}");
    }
}

#[test]
#[serial(config_from_env)]
fn test_redis_io_timeout_from_env() {
    fn parse_with_timeout(value: Option<&str>) -> Result<EnvConfig> {
        temp_env::with_vars(
            [
                ("SCCACHE_REDIS_ENDPOINT", Some("redis://localhost:6379")),
                ("SCCACHE_REDIS_IO_TIMEOUT_SECS", value),
            ],
            config_from_env,
        )
    }

    for (value, expected) in [
        (None, None),
        (Some(""), None),
        (Some("1"), Some(1)),
        (Some("37"), Some(37)),
        (Some("18446744073709551615"), Some(u64::MAX)),
    ] {
        let result = parse_with_timeout(value);
        assert_eq!(
            result.unwrap().cache.redis.unwrap().io_timeout_secs,
            expected.and_then(NonZeroU64::new)
        );
    }

    for value in ["0", "invalid", "-1", "18446744073709551616"] {
        let result = parse_with_timeout(Some(value));
        assert!(result.is_err(), "accepted Redis IO timeout {value:?}");
    }
}

#[test]
#[serial(config_from_env)]
fn test_redis_sentinel_credentials_from_env() {
    let config = temp_env::with_vars(
        [
            (
                "SCCACHE_REDIS_ENDPOINT",
                Some("redis-sentinel://localhost/cache"),
            ),
            ("SCCACHE_REDIS_USERNAME", Some("user")),
            ("SCCACHE_REDIS_PASSWORD", Some("passwd")),
            ("SCCACHE_REDIS_SENTINEL_USERNAME", Some("sentinel_user")),
            ("SCCACHE_REDIS_SENTINEL_PASSWORD", Some("sentinel_passwd")),
        ],
        config_from_env,
    );
    let redis = config.unwrap().cache.redis.unwrap();
    assert_eq!(redis.username.as_deref(), Some("user"));
    assert_eq!(redis.password.as_deref(), Some("passwd"));
    assert_eq!(redis.sentinel_username.as_deref(), Some("sentinel_user"));
    assert_eq!(redis.sentinel_password.as_deref(), Some("sentinel_passwd"));
}

#[test]
fn config_overrides() {
    let env_conf = EnvConfig {
        cache: CacheConfigs {
            azure: Some(AzureCacheConfig {
                connection_string: None,
                container: String::new(),
                key_prefix: String::new(),
                storage_account: None,
                endpoint: None,
                rw_mode: CacheModeConfig::ReadWrite,
            }),
            disk: Some(DiskCacheConfig {
                dir: "/env-cache".into(),
                size: 5,
                preprocessor_cache_mode: Default::default(),
                rw_mode: CacheModeConfig::ReadWrite,
            }),
            redis: Some(RedisCacheConfig {
                endpoint: Some("myotherredisurl".to_owned()),
                ttl: 24 * 3600,
                key_prefix: "/redis/prefix".into(),
                db: 10,
                username: Some("user".to_owned()),
                password: Some("secret".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        },
        ..Default::default()
    };

    let file_conf = FileConfig {
        cache: CacheConfigs {
            disk: Some(DiskCacheConfig {
                dir: "/file-cache".into(),
                size: 15,
                preprocessor_cache_mode: Default::default(),
                rw_mode: CacheModeConfig::ReadWrite,
            }),
            memcached: Some(MemcachedCacheConfig {
                url: "memurl".to_owned(),
                expiration: 24 * 3600,
                ..Default::default()
            }),
            redis: Some(RedisCacheConfig {
                url: Some("myredisurl".to_owned()),
                ttl: 25 * 3600,
                io_timeout_secs: NonZeroU64::new(9),
                ..Default::default()
            }),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(
        Config::from_env_and_file_configs(env_conf, file_conf).unwrap(),
        Config {
            cache: Some(CacheType::Redis(RedisCacheConfig {
                endpoint: Some("myotherredisurl".to_owned()),
                ttl: 24 * 3600,
                key_prefix: "/redis/prefix".into(),
                db: 10,
                username: Some("user".to_owned()),
                password: Some("secret".to_owned()),
                ..Default::default()
            })),
            cache_configs: CacheConfigs {
                azure: Some(AzureCacheConfig {
                    connection_string: None,
                    container: String::new(),
                    key_prefix: String::new(),
                    storage_account: None,
                    endpoint: None,
                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                disk: Some(DiskCacheConfig {
                    dir: "/env-cache".into(),
                    size: 5,
                    preprocessor_cache_mode: Default::default(),
                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                memcached: Some(MemcachedCacheConfig {
                    url: "memurl".to_owned(),
                    expiration: 24 * 3600,
                    ..Default::default()
                }),
                redis: Some(RedisCacheConfig {
                    endpoint: Some("myotherredisurl".to_owned()),
                    ttl: 24 * 3600,
                    key_prefix: "/redis/prefix".into(),
                    db: 10,
                    username: Some("user".to_owned()),
                    password: Some("secret".to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            fallback_cache: DiskCacheConfig {
                dir: "/env-cache".into(),
                size: 5,
                preprocessor_cache_mode: Default::default(),
                rw_mode: CacheModeConfig::ReadWrite,
            },
            ..Default::default()
        }
    );
}

#[test]
#[serial(config_from_env)]
fn test_server_startup_timeout_from_env() {
    const VAR: &str = "SCCACHE_SERVER_STARTUP_TIMEOUT_MS";

    fn parse_with_timeout(value: Option<&str>) -> Result<EnvConfig> {
        temp_env::with_var(VAR, value, config_from_env)
    }

    for (value, expected) in [
        (None, None),
        (Some(""), None),
        (Some("1"), Some(1)),
        (Some("30000"), Some(30_000)),
    ] {
        let env_conf = parse_with_timeout(value).unwrap();
        assert_eq!(env_conf.server_startup_timeout_ms, expected);
    }

    for value in ["0", "invalid", "-1", "18446744073709551616"] {
        let err = parse_with_timeout(Some(value)).unwrap_err().to_string();
        assert!(err.contains(VAR), "{value:?}: {err}");
    }
}

#[test]
fn config_server_startup_timeout_overrides() {
    for (env_ms, file_ms, expected) in [
        (Some(30_000), None, Some(30_000)),
        (Some(30_000), Some(5_000), Some(30_000)),
        (None, Some(5_000), Some(5_000)),
        // Only the environment variable rejects 0.
        (None, Some(0), Some(0)),
        (None, None, None),
    ] {
        let config = Config::from_env_and_file_configs(
            EnvConfig {
                server_startup_timeout_ms: env_ms,
                ..Default::default()
            },
            FileConfig {
                server_startup_timeout_ms: file_ms,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            config.server_startup_timeout,
            expected.map(std::time::Duration::from_millis)
        );
    }
}

#[test]
#[cfg(target_os = "windows")]
fn config_basedirs_overrides() {
    // Test that env variable takes precedence over file config
    let env_conf = EnvConfig {
        basedirs: vec!["C:/env/basedir".to_string()].into(),
        ..Default::default()
    };

    let file_conf = FileConfig {
        basedirs: vec!["C:/file/basedir".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert_eq!(config.basedirs, vec![b"c:/env/basedir/".to_vec()]);

    // Test that file config is used when env is None
    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["C:/file/basedir".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert_eq!(config.basedirs, vec![b"c:/file/basedir/".to_vec()]);

    // Test that env config is used when env is set but empty
    let env_conf = EnvConfig {
        basedirs: vec![].into(),
        ..Default::default()
    };

    let file_conf = FileConfig {
        basedirs: vec!["C:/file/basedir".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert!(config.basedirs.is_empty());

    // Test that both empty results in empty
    let env_conf = EnvConfig {
        basedirs: vec![].into(),
        ..Default::default()
    };

    let file_conf = FileConfig::default();

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert!(config.basedirs.is_empty());
}

#[test]
#[cfg(not(target_os = "windows"))]
fn config_basedirs_overrides() {
    // Test that env variable takes precedence over file config
    let env_conf = EnvConfig {
        basedirs: vec!["/env/basedir".to_string()].into(),
        ..Default::default()
    };

    let file_conf = FileConfig {
        basedirs: vec!["/file/basedir".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert_eq!(config.basedirs, vec![b"/env/basedir/".to_vec()]);

    // Test that file config is used when env is None
    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/file/basedir".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert_eq!(config.basedirs, vec![b"/file/basedir/".to_vec()]);

    // Test that env config is used when env is set but empty
    let env_conf = EnvConfig {
        basedirs: vec![].into(),
        ..Default::default()
    };

    let file_conf = FileConfig {
        basedirs: vec!["/file/basedir".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert!(config.basedirs.is_empty());

    // Test that both empty results in empty
    let env_conf = EnvConfig {
        basedirs: vec![].into(),
        ..Default::default()
    };

    let file_conf = FileConfig::default();

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert!(config.basedirs.is_empty());
    let env_conf = EnvConfig::default();

    let file_conf = FileConfig::default();

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert!(config.basedirs.is_empty());
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_deserialize_basedirs() {
    // Test array of paths
    let toml = r#"
        basedirs = ["/home/user/project", "/home/user/workspace"]

        [cache.disk]
        dir = "/tmp/cache"
        size = 1073741824

        [dist]
    "#;

    let config: FileConfig = toml::from_str(toml).unwrap();
    assert_eq!(
        config.basedirs,
        vec![
            "/home/user/project".to_string(),
            "/home/user/workspace".to_string()
        ]
    );
}

#[test]
fn test_deserialize_basedirs_missing() {
    // Test no basedirs specified (should default to empty vec)
    let toml = r#"
        [cache.disk]
        dir = "/tmp/cache"
        size = 1073741824

        [dist]
    "#;

    let config: FileConfig = toml::from_str(toml).unwrap();
    assert!(config.basedirs.is_empty());
}

#[test]
fn test_cache_mode_from_env_var() {
    struct CacheEnvCheckInfo {
        env_var_value: Option<String>,
        expected_cache_mode: Option<CacheModeConfig>,
    }

    let env_check_infos = vec![
        CacheEnvCheckInfo {
            env_var_value: None,
            expected_cache_mode: None,
        },
        CacheEnvCheckInfo {
            env_var_value: Some(String::new()),
            expected_cache_mode: None,
        },
        CacheEnvCheckInfo {
            env_var_value: Some("read_only".to_string()),
            expected_cache_mode: Some(CacheModeConfig::ReadOnly),
        },
        CacheEnvCheckInfo {
            env_var_value: Some("read_write".to_string()),
            expected_cache_mode: Some(CacheModeConfig::ReadWrite),
        },
        CacheEnvCheckInfo {
            env_var_value: Some("ReAd_ONly".to_string()),
            expected_cache_mode: Some(CacheModeConfig::ReadOnly),
        },
        CacheEnvCheckInfo {
            env_var_value: Some("read_WRITE".to_string()),
            expected_cache_mode: Some(CacheModeConfig::ReadWrite),
        },
        CacheEnvCheckInfo {
            env_var_value: Some("read_only_typo".to_string()),
            expected_cache_mode: None,
        },
        CacheEnvCheckInfo {
            env_var_value: Some("foo".to_string()),
            expected_cache_mode: None,
        },
        CacheEnvCheckInfo {
            env_var_value: Some("any_unsupported_value".to_string()),
            expected_cache_mode: None,
        },
    ];

    let var_name = "SCCACHE_ANY_CACHE_MODE_ENV_VAR";

    for info in env_check_infos {
        let cache_mode = temp_env::with_var(var_name, info.env_var_value.as_deref(), || {
            cache_mode_from_env_var(var_name)
        });

        assert_eq!(cache_mode, info.expected_cache_mode);
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(not(target_os = "windows"))]
fn test_env_basedirs_single() {
    let config = temp_env::with_var("SCCACHE_BASEDIRS", Some("/home/user/project"), || {
        config_from_env().unwrap()
    });

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec!["/home/user/project".to_string()]
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(target_os = "windows")]
fn test_env_basedirs_single() {
    let config = temp_env::with_var("SCCACHE_BASEDIRS", Some("C:/home/user/project"), || {
        config_from_env().unwrap()
    });

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec!["C:/home/user/project".to_string()]
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(not(target_os = "windows"))]
fn test_env_basedirs_multiple() {
    let config = temp_env::with_var(
        "SCCACHE_BASEDIRS",
        Some("/home/user/project:/home/user/workspace"),
        || config_from_env().unwrap(),
    );

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec![
            "/home/user/project".to_string(),
            "/home/user/workspace".to_string()
        ]
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(target_os = "windows")]
fn test_env_basedirs_multiple() {
    let config = temp_env::with_var(
        "SCCACHE_BASEDIRS",
        Some("C:/home/user/project;C:/home/user/workspace"),
        || config_from_env().unwrap(),
    );

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec![
            "C:/home/user/project".to_string(),
            "C:/home/user/workspace".to_string()
        ]
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(not(target_os = "windows"))]
fn test_env_basedirs_with_spaces() {
    // Test that spaces around paths are not trimmed
    let env_conf = temp_env::with_var(
        "SCCACHE_BASEDIRS",
        Some(" /home/user/project : /home/user/workspace "),
        || config_from_env().unwrap(),
    );

    assert_eq!(
        env_conf.basedirs.clone().expect("SCCACHE_BASEDIRS is set"),
        vec![
            " /home/user/project ".to_string(),
            " /home/user/workspace ".to_string()
        ]
    );
    // The lead to trailing spaces are preserved and server fails to start
    let file_conf = FileConfig::default();
    Config::from_env_and_file_configs(env_conf, file_conf)
        .expect_err("Should fail due to non-absolute path");
}

#[test]
#[serial(config_from_env)]
#[cfg(target_os = "windows")]
fn test_env_basedirs_with_spaces() {
    // Test that spaces around paths are not trimmed
    let env_conf = temp_env::with_var(
        "SCCACHE_BASEDIRS",
        Some(" C:/home/user/project ; C:/home/user/workspace "),
        || config_from_env().unwrap(),
    );

    assert_eq!(
        env_conf.basedirs.clone().expect("SCCACHE_BASEDIRS is set"),
        vec![
            " C:/home/user/project ".to_string(),
            " C:/home/user/workspace ".to_string()
        ]
    );
    // The lead to trailing spaces are preserved and server fails to start
    let file_conf = FileConfig::default();
    Config::from_env_and_file_configs(env_conf, file_conf)
        .expect_err("Should fail due to non-absolute path");
}

#[test]
#[serial(config_from_env)]
#[cfg(not(target_os = "windows"))]
fn test_env_basedirs_empty_entries() {
    // Test that empty entries are filtered out
    let config = temp_env::with_var(
        "SCCACHE_BASEDIRS",
        Some("/home/user/project::/home/user/workspace"),
        || config_from_env().unwrap(),
    );

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec![
            "/home/user/project".to_string(),
            "/home/user/workspace".to_string()
        ]
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(target_os = "windows")]
fn test_env_basedirs_empty_entries() {
    // Test that empty entries are filtered out
    let config = temp_env::with_var(
        "SCCACHE_BASEDIRS",
        Some("c:/home/user/project;;c:/home/user/workspace"),
        || config_from_env().unwrap(),
    );

    assert_eq!(
        config.basedirs.expect("SCCACHE_BASEDIRS is set"),
        vec![
            "c:/home/user/project".to_string(),
            "c:/home/user/workspace".to_string()
        ]
    );
}

#[test]
#[serial(config_from_env)]
fn test_env_basedirs_not_set() {
    let config = temp_env::with_var_unset("SCCACHE_BASEDIRS", config_from_env).unwrap();
    assert!(config.basedirs.is_none());
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "s3")]
fn test_s3_no_credentials_conflict() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_S3_NO_CREDENTIALS", Some("true")),
            ("SCCACHE_BUCKET", Some("my-bucket")),
            ("AWS_ACCESS_KEY_ID", Some("aws-access-key-id")),
            ("AWS_SECRET_ACCESS_KEY", Some("aws-secret-access-key")),
        ],
        config_from_env,
    );

    let error = cfg.unwrap_err();
    assert_eq!(
        "If setting S3 credentials, SCCACHE_S3_NO_CREDENTIALS must not be set.",
        error.to_string()
    );
}

#[test]
#[serial(config_from_env)]
fn test_s3_no_credentials_invalid() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_S3_NO_CREDENTIALS", Some("yes")),
            ("SCCACHE_BUCKET", Some("my-bucket")),
        ],
        config_from_env,
    );

    let error = cfg.unwrap_err();
    assert_eq!(
        "SCCACHE_S3_NO_CREDENTIALS must be 'true', 'on', '1', 'false', 'off' or '0'.",
        error.to_string()
    );
}

#[test]
#[serial(config_from_env)]
fn test_s3_no_credentials_valid_true() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_S3_NO_CREDENTIALS", Some("true")),
            ("SCCACHE_BUCKET", Some("my-bucket")),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.s3 {
        Some(S3CacheConfig {
            ref bucket,
            no_credentials,
            ..
        }) => {
            assert_eq!(bucket, "my-bucket");
            assert!(no_credentials);
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
fn test_s3_no_credentials_valid_false() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_S3_NO_CREDENTIALS", Some("false")),
            ("SCCACHE_BUCKET", Some("my-bucket")),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.s3 {
        Some(S3CacheConfig {
            ref bucket,
            no_credentials,
            ..
        }) => {
            assert_eq!(bucket, "my-bucket");
            assert!(!no_credentials);
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "s3")]
fn test_s3_sse_kms_from_env() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_BUCKET", Some("my-bucket")),
            ("SCCACHE_S3_SERVER_SIDE_ENCRYPTION_AWS_KMS", Some("true")),
            (
                "SCCACHE_S3_SERVER_SIDE_ENCRYPTION_KMS_KEY_ID",
                Some("arn:aws:kms:us-east-1:111:key/abc"),
            ),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.s3 {
        Some(S3CacheConfig {
            server_side_encryption_aws_kms,
            ref server_side_encryption_kms_key_id,
            ..
        }) => {
            assert_eq!(server_side_encryption_aws_kms, Some(true));
            assert_eq!(
                server_side_encryption_kms_key_id.as_deref(),
                Some("arn:aws:kms:us-east-1:111:key/abc")
            );
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "webdav")]
fn test_webdav_disable_create_dir_from_env() {
    let cfg = temp_env::with_vars(
        [
            (
                "SCCACHE_WEBDAV_ENDPOINT",
                Some("https://example.com/webdav"),
            ),
            ("SCCACHE_WEBDAV_DISABLE_CREATE_DIR", Some("true")),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.webdav {
        Some(WebdavCacheConfig {
            disable_create_dir, ..
        }) => {
            assert!(disable_create_dir);
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "webdav")]
fn test_webdav_disable_create_dir_defaults_to_false() {
    let cfg = temp_env::with_vars(
        [
            (
                "SCCACHE_WEBDAV_ENDPOINT",
                Some("https://example.com/webdav"),
            ),
            ("SCCACHE_WEBDAV_DISABLE_CREATE_DIR", None::<&str>),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.webdav {
        Some(WebdavCacheConfig {
            disable_create_dir, ..
        }) => {
            assert!(!disable_create_dir);
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "azure")]
fn test_azure_entra_storage_account_enables() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_AZURE_BLOB_CONTAINER", Some("my-container")),
            ("SCCACHE_AZURE_STORAGE_ACCOUNT", Some("mystorageacct")),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.azure {
        Some(AzureCacheConfig {
            ref connection_string,
            ref container,
            ref storage_account,
            ref endpoint,
            ..
        }) => {
            assert_eq!(container, "my-container");
            assert!(connection_string.is_none());
            assert_eq!(storage_account.as_deref(), Some("mystorageacct"));
            assert!(endpoint.is_none());
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "azure")]
fn test_azure_entra_endpoint_enables() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_AZURE_BLOB_CONTAINER", Some("my-container")),
            (
                "SCCACHE_AZURE_ENDPOINT",
                Some("https://acct.blob.core.usgovcloudapi.net"),
            ),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.azure {
        Some(AzureCacheConfig {
            ref connection_string,
            ref storage_account,
            ref endpoint,
            ..
        }) => {
            assert!(connection_string.is_none());
            assert!(storage_account.is_none());
            assert_eq!(
                endpoint.as_deref(),
                Some("https://acct.blob.core.usgovcloudapi.net")
            );
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "azure")]
fn test_azure_connection_string_still_works() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_AZURE_BLOB_CONTAINER", Some("my-container")),
            (
                "SCCACHE_AZURE_CONNECTION_STRING",
                Some("some-connection-string"),
            ),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.azure {
        Some(AzureCacheConfig {
            ref connection_string,
            ref storage_account,
            ref endpoint,
            ..
        }) => {
            assert_eq!(connection_string.as_deref(), Some("some-connection-string"));
            assert!(storage_account.is_none());
            assert!(endpoint.is_none());
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "azure")]
fn test_azure_conflicting_auth_sources() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_AZURE_BLOB_CONTAINER", Some("my-container")),
            (
                "SCCACHE_AZURE_CONNECTION_STRING",
                Some("some-connection-string"),
            ),
            ("SCCACHE_AZURE_STORAGE_ACCOUNT", Some("mystorageacct")),
        ],
        config_from_env,
    );

    let error = cfg.unwrap_err();
    assert_eq!(
        "Set either SCCACHE_AZURE_CONNECTION_STRING (shared key) or SCCACHE_AZURE_STORAGE_ACCOUNT / SCCACHE_AZURE_ENDPOINT (Entra ID), not both.",
        error.to_string()
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "azure")]
fn test_azure_conflicting_connection_string_and_endpoint() {
    // The other operand of the mutual-exclusivity check: connection string paired
    // with an endpoint (rather than a storage account) must also be rejected.
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_AZURE_BLOB_CONTAINER", Some("my-container")),
            (
                "SCCACHE_AZURE_CONNECTION_STRING",
                Some("some-connection-string"),
            ),
            (
                "SCCACHE_AZURE_ENDPOINT",
                Some("https://acct.blob.core.windows.net"),
            ),
        ],
        config_from_env,
    );

    let error = cfg.unwrap_err();
    assert_eq!(
        "Set either SCCACHE_AZURE_CONNECTION_STRING (shared key) or SCCACHE_AZURE_STORAGE_ACCOUNT / SCCACHE_AZURE_ENDPOINT (Entra ID), not both.",
        error.to_string()
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "azure")]
fn test_azure_no_auth_source_disables_backend() {
    let cfg = temp_env::with_var("SCCACHE_AZURE_BLOB_CONTAINER", Some("my-container"), || {
        config_from_env()
    });

    // A container with no auth source disables Azure (backwards compatible)
    // rather than failing the whole config load.
    let env_cfg = cfg.unwrap();
    assert!(env_cfg.cache.azure.is_none());
}

#[test]
#[cfg(feature = "azure")]
fn test_azure_toml_endpoint_field() {
    let toml = r#"
[cache.azure]
container = "c"
key_prefix = "p"
endpoint = "https://acct.blob.core.usgovcloudapi.net"
"#;
    let file_config: FileConfig = toml::from_str(toml).expect("Is valid toml.");
    assert_eq!(
        file_config.cache.azure,
        Some(AzureCacheConfig {
            connection_string: None,
            container: "c".to_owned(),
            key_prefix: "p".to_owned(),
            storage_account: None,
            endpoint: Some("https://acct.blob.core.usgovcloudapi.net".to_owned()),
            rw_mode: CacheModeConfig::ReadWrite,
        })
    );
}

#[test]
#[cfg(feature = "azure")]
fn test_azure_toml_connection_string_field() {
    let toml = r#"
[cache.azure]
container = "c"
key_prefix = "p"
connection_string = "conn"
"#;
    let file_config: FileConfig = toml::from_str(toml).expect("Is valid toml.");
    assert_eq!(
        file_config
            .cache
            .azure
            .and_then(|a| a.connection_string)
            .as_deref(),
        Some("conn")
    );
}

#[test]
#[cfg(feature = "azure")]
fn test_azure_toml_container_only_deserializes_with_no_auth() {
    // A container-only block is valid TOML and leaves every auth source None
    // (the file surface, unlike the env parser, does not warn-and-disable — the
    // missing-auth error is raised later at operator build, see
    // AzureBlobCache::build's test_build_requires_an_auth_source).
    let toml = r#"
[cache.azure]
container = "c"
key_prefix = "p"
"#;
    let file_config: FileConfig = toml::from_str(toml).expect("Is valid toml.");
    assert_eq!(
        file_config.cache.azure,
        Some(AzureCacheConfig {
            connection_string: None,
            container: "c".to_owned(),
            key_prefix: "p".to_owned(),
            storage_account: None,
            endpoint: None,
            rw_mode: CacheModeConfig::ReadWrite,
        })
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "gcs")]
fn test_gcs_service_account() {
    let cfg = temp_env::with_vars(
        [
            ("SCCACHE_GCS_BUCKET", Some("my-bucket")),
            ("SCCACHE_GCS_SERVICE_ACCOUNT", Some("my@example.com")),
            ("SCCACHE_GCS_RW_MODE", Some("READ_WRITE")),
        ],
        config_from_env,
    );

    let env_cfg = cfg.unwrap();
    match env_cfg.cache.gcs {
        Some(GCSCacheConfig {
            ref bucket,
            service_account,
            rw_mode,
            ..
        }) => {
            assert_eq!(bucket, "my-bucket");
            assert_eq!(service_account, Some("my@example.com".to_string()));
            assert_eq!(rw_mode, CacheModeConfig::ReadWrite);
        }
        None => unreachable!(),
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "gcs")]
fn test_gcs_fallback_from_env() {
    let env_conf = temp_env::with_vars(
        [
            ("SCCACHE_GCS_BUCKET", Some("local-bucket")),
            ("SCCACHE_GCS_RW_MODE", Some("READ_WRITE")),
            ("SCCACHE_GCS_FALLBACK_BUCKET", Some("other-bucket")),
            ("SCCACHE_GCS_FALLBACK_KEY_PREFIX", Some("prefix")),
            (
                "SCCACHE_GCS_FALLBACK_CREDENTIALS_URL",
                Some("http://example.com/creds"),
            ),
        ],
        config_from_env,
    )
    .unwrap();
    let config = Config::from_env_and_file_configs(env_conf, FileConfig::default()).unwrap();

    let gcs = config.cache_configs.gcs.unwrap();
    assert_eq!(gcs.bucket, "local-bucket");
    assert_eq!(gcs.rw_mode, CacheModeConfig::ReadWrite);
    assert_eq!(
        gcs.fallback,
        Some(GCSFallbackConfig {
            bucket: "other-bucket".to_string(),
            key_prefix: "prefix".to_string(),
            cred_path: None,
            service_account: None,
            credential_url: Some("http://example.com/creds".to_string()),
        })
    );
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "gcs")]
fn test_gcs_fallback_from_env_for_the_file_bucket() {
    let env_conf = temp_env::with_vars(
        [("SCCACHE_GCS_FALLBACK_BUCKET", Some("other-bucket"))],
        config_from_env,
    )
    .unwrap();
    let file_conf: FileConfig = toml::from_str(
        r#"
[cache.gcs]
bucket = "file-bucket"
key_prefix = ""
"#,
    )
    .unwrap();
    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    let gcs = config.cache_configs.gcs.unwrap();
    assert_eq!(gcs.bucket, "file-bucket");
    assert_eq!(gcs.fallback.unwrap().bucket, "other-bucket");
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "gcs")]
fn test_gcs_bucket_from_env_keeps_the_file_fallback() {
    let env_conf = temp_env::with_vars(
        [("SCCACHE_GCS_BUCKET", Some("env-bucket"))],
        config_from_env,
    )
    .unwrap();
    let file_conf: FileConfig = toml::from_str(
        r#"
[cache.gcs]
bucket = "file-bucket"
key_prefix = ""

[cache.gcs.fallback]
bucket = "other-bucket"
key_prefix = ""
"#,
    )
    .unwrap();
    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    let gcs = config.cache_configs.gcs.unwrap();
    assert_eq!(gcs.bucket, "env-bucket");
    assert_eq!(gcs.fallback.unwrap().bucket, "other-bucket");
}

#[test]
#[cfg(feature = "gcs")]
fn test_gcs_fallback_toml() {
    let configs: CacheConfigs = toml::from_str(
        r#"
[gcs]
rw_mode = "READ_WRITE"
bucket = "local-bucket"
key_prefix = ""

[gcs.fallback]
bucket = "other-bucket"
key_prefix = "prefix"
"#,
    )
    .unwrap();
    let gcs = configs.gcs.unwrap();
    assert_eq!(gcs.bucket, "local-bucket");
    let fallback = gcs.fallback.unwrap();
    assert_eq!(fallback.bucket, "other-bucket");
    assert_eq!(fallback.key_prefix, "prefix");
}

#[test]
#[cfg(feature = "gcs")]
fn test_gcs_fallback_toml_rejects_rw_mode_and_nesting() {
    for (table, field) in [
        ("rw_mode = \"READ_WRITE\"", "rw_mode"),
        (
            "[gcs.fallback.fallback]\nbucket = \"third-bucket\"",
            "fallback",
        ),
    ] {
        let toml = format!(
            "[gcs]\nbucket = \"local-bucket\"\nkey_prefix = \"\"\n\n[gcs.fallback]\nbucket = \"other-bucket\"\n{table}\n"
        );
        let err = toml::from_str::<CacheConfigs>(&toml)
            .unwrap_err()
            .to_string();
        assert!(err.contains(&format!("unknown field `{field}`")), "{err}");
    }
}

#[test]
#[serial(config_from_env)]
#[cfg(feature = "gcs")]
fn test_gcs_fallback_requires_a_bucket() {
    let without_fallback_bucket = temp_env::with_vars(
        [
            ("SCCACHE_GCS_BUCKET", Some("local-bucket")),
            (
                "SCCACHE_GCS_FALLBACK_CREDENTIALS_URL",
                Some("http://example.com/creds"),
            ),
        ],
        config_from_env,
    );
    assert_eq!(
        without_fallback_bucket.unwrap_err().to_string(),
        "If setting GCS credentials, SCCACHE_GCS_FALLBACK_BUCKET and an auth mechanism need to be set."
    );

    let env_conf = temp_env::with_vars(
        [("SCCACHE_GCS_FALLBACK_BUCKET", Some("other-bucket"))],
        config_from_env,
    )
    .unwrap();
    let without_gcs_bucket = Config::from_env_and_file_configs(env_conf, FileConfig::default());
    assert_eq!(
        without_gcs_bucket.unwrap_err().to_string(),
        "SCCACHE_GCS_FALLBACK_BUCKET requires a GCS cache: set SCCACHE_GCS_BUCKET or [cache.gcs]."
    );
}

#[test]
fn test_size_from_env_var() {
    let var_name = "TEST_SCCACHE_ERROR_LOG_MAX_SIZE";
    for (value, expected) in [
        (None, Ok(None)),
        (Some(""), Ok(None)),
        (Some("4096"), Ok(Some(4096))),
        (Some("2K"), Ok(Some(2048))),
        (Some("10m"), Ok(Some(10 * 1024 * 1024))),
        (Some("bogus"), Err(())),
        (Some("-1"), Err(())),
    ] {
        let parsed = temp_env::with_var(var_name, value, || size_from_env_var(var_name));
        assert_eq!(parsed.map_err(|_| ()), expected, "value: {value:?}");
    }
}

#[test]
fn error_log_max_size_env_overrides_file() {
    let env_conf = |error_log_max_size| EnvConfig {
        error_log_max_size,
        ..Default::default()
    };
    let file_conf = |error_log_max_size| FileConfig {
        error_log_max_size,
        ..Default::default()
    };

    let merged = |env, file| {
        Config::from_env_and_file_configs(env_conf(env), file_conf(file))
            .unwrap()
            .error_log_max_size
    };
    assert_eq!(merged(None, None), None);
    assert_eq!(merged(None, Some(1)), Some(1));
    assert_eq!(merged(Some(2), None), Some(2));
    assert_eq!(merged(Some(2), Some(1)), Some(2));
}

#[test]
fn error_log_max_size_parse() {
    let conf: FileConfig = toml::from_str("error_log_max_size = 4096").unwrap();
    assert_eq!(conf.error_log_max_size, Some(4096));

    let conf: FileConfig = toml::from_str(r#"error_log_max_size = "2K""#).unwrap();
    assert_eq!(conf.error_log_max_size, Some(2048));

    let conf: FileConfig = toml::from_str("").unwrap();
    assert_eq!(conf.error_log_max_size, None);

    assert!(toml::from_str::<FileConfig>(r#"error_log_max_size = "bogus""#).is_err());
    assert!(toml::from_str::<FileConfig>("error_log_max_size = -1").is_err());

    // JSON configs (as written by the test harness) emit `null` for `None`.
    let conf: FileConfig = serde_json::from_str(r#"{"error_log_max_size": null}"#).unwrap();
    assert_eq!(conf.error_log_max_size, None);
    let conf: FileConfig = serde_json::from_str(r#"{"error_log_max_size": "10M"}"#).unwrap();
    assert_eq!(conf.error_log_max_size, Some(10 * 1024 * 1024));

    // A default config must survive a JSON round trip.
    let json = serde_json::to_string(&FileConfig::default()).unwrap();
    let conf: FileConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(conf, FileConfig::default());
}

#[test]
fn full_toml_parse() {
    const CONFIG_STR: &str = r#"
server_startup_timeout_ms = 10000
error_log_max_size = "10M"

[dist]
# where to find the scheduler
scheduler_url = "http://1.2.3.4:10600"
# a set of prepackaged toolchains
toolchains = []
# the maximum size of the toolchain cache in bytes
toolchain_cache_size = 5368709120
cache_dir = "/home/user/.cache/sccache-dist-client"

[dist.auth]
type = "token"
token = "secrettoken"


[cache.azure]
container = "azurecontainer"
key_prefix = "azureprefix"
storage_account = "azureaccount"

[cache.disk]
dir = "/tmp/.cache/sccache"
size = 7516192768 # 7 GiBytes

[cache.gcs]
rw_mode = "READ_ONLY"
# rw_mode = "READ_WRITE"
cred_path = "/psst/secret/cred"
bucket = "bucket"
key_prefix = "prefix"
service_account = "example_service_account"

[cache.gha]
enabled = true
version = "sccache"

[cache.memcached]
# Deprecated alias for `endpoint`
# url = "127.0.0.1:11211"
endpoint = "tcp://127.0.0.1:11211"
# Username and password for authentication
username = "user"
password = "passwd"
expiration = 90000
key_prefix = "/custom/prefix/if/need"

[cache.redis]
url = "redis://user:passwd@1.2.3.4:6379/?db=1"
endpoint = "redis://127.0.0.1:6379"
cluster_endpoints = "tcp://10.0.0.1:6379,redis://10.0.0.2:6379"
username = "another_user"
password = "new_passwd"
sentinel_username = "sentinel_user"
sentinel_password = "sentinel_passwd"
db = 12
expiration = 86400
key_prefix = "/my/redis/cache"

[cache.s3]
bucket = "name"
region = "us-east-2"
endpoint = "s3-us-east-1.amazonaws.com"
use_ssl = true
key_prefix = "s3prefix"
no_credentials = true
server_side_encryption = false
rw_mode = "READ_WRITE"

[cache.webdav]
endpoint = "http://127.0.0.1:8080"
key_prefix = "webdavprefix"
username = "webdavusername"
password = "webdavpassword"
token = "webdavtoken"
disable_create_dir = true

[cache.oss]
bucket = "name"
endpoint = "oss-us-east-1.aliyuncs.com"
key_prefix = "ossprefix"
no_credentials = true
rw_mode = "READ_ONLY"

[cache.cos]
bucket = "name"
endpoint = "cos.na-siliconvalley.myqcloud.com"
key_prefix = "cosprefix"
"#;

    let file_config: FileConfig = toml::from_str(CONFIG_STR).expect("Is valid toml.");
    assert_eq!(
        file_config,
        FileConfig {
            cache: CacheConfigs {
                azure: Some(AzureCacheConfig {
                    connection_string: None,
                    container: "azurecontainer".to_owned(),
                    key_prefix: "azureprefix".to_owned(),
                    storage_account: Some("azureaccount".to_owned()),
                    endpoint: None,
                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                disk: Some(DiskCacheConfig {
                    dir: PathBuf::from("/tmp/.cache/sccache"),
                    size: 7 * 1024 * 1024 * 1024,
                    preprocessor_cache_mode: PreprocessorCacheModeConfig::activated(),
                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                gcs: Some(GCSCacheConfig {
                    bucket: "bucket".to_owned(),
                    cred_path: Some("/psst/secret/cred".to_string()),
                    service_account: Some("example_service_account".to_string()),
                    rw_mode: CacheModeConfig::ReadOnly,
                    key_prefix: "prefix".into(),
                    credential_url: None,
                    fallback: None,
                }),
                gha: Some(GHACacheConfig {
                    enabled: true,
                    version: "sccache".to_string(),

                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                redis: Some(RedisCacheConfig {
                    url: Some("redis://user:passwd@1.2.3.4:6379/?db=1".to_owned()),
                    endpoint: Some("redis://127.0.0.1:6379".to_owned()),
                    cluster_endpoints: Some("tcp://10.0.0.1:6379,redis://10.0.0.2:6379".to_owned()),
                    username: Some("another_user".to_owned()),
                    password: Some("new_passwd".to_owned()),
                    sentinel_username: Some("sentinel_user".to_owned()),
                    sentinel_password: Some("sentinel_passwd".to_owned()),
                    db: 12,
                    ttl: 24 * 3600,
                    io_timeout_secs: None,
                    key_prefix: "/my/redis/cache".into(),
                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                memcached: Some(MemcachedCacheConfig {
                    url: "tcp://127.0.0.1:11211".to_owned(),
                    username: Some("user".to_owned()),
                    password: Some("passwd".to_owned()),
                    expiration: 25 * 3600,
                    key_prefix: "/custom/prefix/if/need".into(),
                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                s3: Some(S3CacheConfig {
                    bucket: "name".to_owned(),
                    region: Some("us-east-2".to_owned()),
                    endpoint: Some("s3-us-east-1.amazonaws.com".to_owned()),
                    use_ssl: Some(true),
                    key_prefix: "s3prefix".into(),
                    no_credentials: true,
                    server_side_encryption: Some(false),
                    server_side_encryption_aws_kms: None,
                    server_side_encryption_kms_key_id: None,
                    enable_virtual_host_style: None,
                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                webdav: Some(WebdavCacheConfig {
                    endpoint: "http://127.0.0.1:8080".to_string(),
                    key_prefix: "webdavprefix".into(),
                    username: Some("webdavusername".to_string()),
                    password: Some("webdavpassword".to_string()),
                    token: Some("webdavtoken".to_string()),
                    rw_mode: CacheModeConfig::ReadWrite,
                    disable_create_dir: true,
                }),
                oss: Some(OSSCacheConfig {
                    bucket: "name".to_owned(),
                    endpoint: Some("oss-us-east-1.aliyuncs.com".to_owned()),
                    key_prefix: "ossprefix".into(),
                    no_credentials: true,
                    rw_mode: CacheModeConfig::ReadOnly,
                }),
                cos: Some(COSCacheConfig {
                    bucket: "name".to_owned(),
                    endpoint: Some("cos.na-siliconvalley.myqcloud.com".to_owned()),
                    key_prefix: "cosprefix".into(),
                    rw_mode: CacheModeConfig::ReadWrite,
                }),
                multilevel: None,
            },
            dist: DistConfig {
                auth: DistAuth::Token {
                    token: "secrettoken".to_owned()
                },
                #[cfg(any_dist)]
                scheduler_url: Some(
                    parse_http_url("http://1.2.3.4:10600")
                        .map(|url| { HTTPUrl::from_url(url) })
                        .expect("Scheduler url must be valid url str")
                ),
                #[cfg(not(any_dist))]
                scheduler_url: Some("http://1.2.3.4:10600".to_owned()),
                cache_dir: PathBuf::from("/home/user/.cache/sccache-dist-client"),
                toolchains: vec![],
                toolchain_cache_size: 5368709120,
                rewrite_includes_only: false,
            },
            server_startup_timeout_ms: Some(10000),
            error_log_max_size: Some(10 * 1024 * 1024),
            basedirs: vec![],
            client_side_mode: false,
        }
    );
}

#[test]
#[cfg(feature = "dist-server")]
fn server_toml_parse() {
    use server::BuilderType;
    use server::SchedulerAuth;
    const CONFIG_STR: &str = r#"
    # This is where client toolchains will be stored.
    cache_dir = "/tmp/toolchains"
    # The maximum size of the toolchain cache, in bytes.
    # If unspecified the default is 10GB.
    toolchain_cache_size = 10737418240
    # A public IP address and port that clients will use to connect to this builder.
    public_addr = "192.168.1.1:10501"
    # The socket address the builder will listen on.
    bind_address = "0.0.0.0:10501"
    # The URL used to connect to the scheduler (should use https, given an ideal
    # setup of a HTTPS server in front of the scheduler)
    scheduler_url = "https://192.168.1.1"

    [builder]
    type = "overlay"
    # The directory under which a sandboxed filesystem will be created for builds.
    build_dir = "/tmp/build"
    # The path to the bubblewrap version 0.3.0+ `bwrap` binary.
    bwrap_path = "/usr/bin/bwrap"

    [scheduler_auth]
    type = "jwt_token"
    # This will be generated by the `generate-jwt-hs256-server-token` command or
    # provided by an administrator of the sccache cluster.
    token = "my server's token"
    "#;

    let server_config: server::Config = toml::from_str(CONFIG_STR).expect("Is valid toml.");
    assert_eq!(
        server_config,
        server::Config {
            builder: BuilderType::Overlay {
                build_dir: PathBuf::from("/tmp/build"),
                bwrap_path: PathBuf::from("/usr/bin/bwrap"),
            },
            cache_dir: PathBuf::from("/tmp/toolchains"),
            public_addr: "192.168.1.1:10501"
                .parse()
                .expect("Public address must be valid socket address"),
            bind_address: Some(
                "0.0.0.0:10501"
                    .parse()
                    .expect("Bind address must be valid socket address")
            ),

            scheduler_url: parse_http_url("https://192.168.1.1")
                .map(|url| { HTTPUrl::from_url(url) })
                .expect("Scheduler url must be valid url str"),
            scheduler_auth: SchedulerAuth::JwtToken {
                token: "my server's token".to_owned()
            },
            toolchain_cache_size: 10737418240,
        }
    );
}

#[test]
fn human_units_parse() {
    const CONFIG_STR: &str = r#"
[dist]
toolchain_cache_size = "5g"

[cache.disk]
size = "7g"
"#;

    let file_config: FileConfig = toml::from_str(CONFIG_STR).expect("Is valid toml.");
    assert_eq!(
        file_config,
        FileConfig {
            cache: CacheConfigs {
                disk: Some(DiskCacheConfig {
                    size: 7 * 1024 * 1024 * 1024,
                    ..Default::default()
                }),
                ..Default::default()
            },
            dist: DistConfig {
                toolchain_cache_size: 5 * 1024 * 1024 * 1024,
                ..Default::default()
            },
            ..Default::default()
        }
    );
}

#[test]
#[serial(config_from_env)]
fn test_dist_client_cache_dir_env_overrides_file_config() {
    for env_cache_dir in [PathBuf::from("/env-dist-cache"), PathBuf::new()] {
        let env_conf = temp_env::with_var(
            "SCCACHE_DIST_CLIENT_CACHE_DIR",
            Some(&env_cache_dir),
            config_from_env,
        )
        .unwrap();

        let config = Config::from_env_and_file_configs(
            env_conf,
            FileConfig {
                dist: DistConfig {
                    cache_dir: PathBuf::from("/file-dist-cache"),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(config.dist.cache_dir, env_cache_dir);
    }
}

// Integration tests: Config normalization + strip_basedirs usage

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_config_normalizes_and_strips() {
    // Test that Config normalizes basedirs and strip_basedirs uses them correctly
    use crate::util::strip_basedirs;
    use std::borrow::Cow;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/home/user/project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Verify config normalized the basedir with trailing slash
    assert_eq!(config.basedirs, vec![b"/home/user/project/"]);

    // Test that strip_basedirs uses the normalized basedir
    let input = b"# 1 \"/home/user/project/src/main.c\"\nint main() { return 0; }";
    let output = strip_basedirs(input, &config.basedirs);

    // Should strip the basedir
    let expected = b"# 1 \"src/main.c\"\nint main() { return 0; }";
    assert_eq!(&*output, expected);
    assert!(matches!(output, Cow::Owned(_)));
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_normalized_path_with_double_slashes() {
    // Test that Config normalizes paths with double slashes
    use crate::util::strip_basedirs;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/home//user///project/".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Config should normalize to single slashes with one trailing slash
    assert_eq!(config.basedirs, vec![b"/home/user/project/"]);

    // Verify it works with strip_basedirs
    let input = b"# 1 \"/home/user/project/src/main.c\"";
    let output = strip_basedirs(input, &config.basedirs);
    assert_eq!(&*output, b"# 1 \"src/main.c\"");
}

#[test]
#[cfg(target_os = "windows")]
fn test_integration_windows_path_normalization() {
    // Test that Config normalizes Windows paths correctly
    use crate::util::strip_basedirs;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["C:\\Users\\Test\\Project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Should be normalized to lowercase with forward slashes
    assert_eq!(config.basedirs, vec![b"c:/users/test/project/"]);

    // Test with mixed case preprocessor output
    let input = b"# 1 \"C:\\Users\\Test\\Project\\src\\main.c\"";
    let output = strip_basedirs(input, &config.basedirs);
    assert_eq!(&*output, b"# 1 \"src\\main.c\"");
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_cow_borrowed_when_no_match() {
    // Test that strip_basedirs returns Cow::Borrowed when no stripping occurs
    use crate::util::strip_basedirs;
    use std::borrow::Cow;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/home/user/project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Input doesn't contain the basedir
    let input = b"# 1 \"/other/path/main.c\"\nint main() { return 0; }";
    let output = strip_basedirs(input, &config.basedirs);

    // Should return borrowed reference (no allocation)
    assert!(matches!(output, Cow::Borrowed(_)));
    assert_eq!(&*output, input);
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_cow_borrowed_when_empty_basedirs() {
    // Test that strip_basedirs returns Cow::Borrowed when basedirs is empty
    use crate::util::strip_basedirs;
    use std::borrow::Cow;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig::default();

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert!(config.basedirs.is_empty());

    let input = b"# 1 \"/home/user/project/src/main.c\"";
    let output = strip_basedirs(input, &config.basedirs);

    // Should return borrowed reference when basedirs is empty
    assert!(matches!(output, Cow::Borrowed(_)));
    assert_eq!(&*output, input);
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_multiple_basedirs_longest_match() {
    // Test that strip_basedirs prefers longest match with normalized basedirs
    use crate::util::strip_basedirs;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/home/user".to_string(), "/home/user/project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Both should be normalized with trailing slashes
    assert_eq!(config.basedirs.len(), 2);
    assert_eq!(config.basedirs[0], b"/home/user/");
    assert_eq!(config.basedirs[1], b"/home/user/project/");

    // Input matches both, but longest should win
    let input = b"# 1 \"/home/user/project/src/main.c\"";
    let output = strip_basedirs(input, &config.basedirs);

    // Should match the longest basedir (/home/user/project/)
    let expected = b"# 1 \"src/main.c\"";
    assert_eq!(&*output, expected);
}

#[test]
#[cfg(not(target_os = "windows"))]
fn test_integration_paths_with_dots_normalized() {
    // Test that paths with . and .. are normalized correctly
    use crate::util::strip_basedirs;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["/home/user/./project/../project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();

    // Should be normalized to remove ./ and ../
    assert_eq!(config.basedirs[0], b"/home/user/project/");

    // Verify it works with strip_basedirs
    let input = b"# 1 \"/home/user/project/src/main.c\"";
    let output = strip_basedirs(input, &config.basedirs);
    let expected = b"# 1 \"src/main.c\"";
    assert_eq!(&*output, expected);
}

#[test]
#[cfg(target_os = "windows")]
fn test_integration_windows_mixed_slashes() {
    // Test Windows path with mixed slashes in preprocessor output
    use crate::util::strip_basedirs;

    let env_conf = EnvConfig::default();

    let file_conf = FileConfig {
        basedirs: vec!["C:\\Users\\test\\project".to_string()],
        ..Default::default()
    };

    let config = Config::from_env_and_file_configs(env_conf, file_conf).unwrap();
    assert_eq!(config.basedirs[0], b"c:/users/test/project/");

    // Preprocessor output with mixed slashes
    let input = b"# 1 \"C:/Users\\test\\project\\src/main.c\"";
    let output = strip_basedirs(input, &config.basedirs);

    // Should strip despite mixed slashes
    let expected = b"# 1 \"src/main.c\"";
    assert_eq!(&*output, expected);
}

#[test]
#[serial(config_from_env)]
#[cfg(not(target_os = "windows"))]
fn test_integration_env_variable_to_strip() {
    // Test full flow: SCCACHE_BASEDIRS env var -> Config -> strip_basedirs
    use crate::util::strip_basedirs;

    let config = temp_env::with_var(
        "SCCACHE_BASEDIRS",
        Some("/home/user/project:/tmp/build"),
        || {
            let env_conf = config_from_env().unwrap();
            let file_conf = FileConfig::default();
            Config::from_env_and_file_configs(env_conf, file_conf).unwrap()
        },
    );

    // Should have two normalized basedirs
    assert_eq!(config.basedirs.len(), 2);
    assert_eq!(config.basedirs[0], b"/home/user/project/");
    assert_eq!(config.basedirs[1], b"/tmp/build/");

    // Test stripping with both
    let input1 = b"# 1 \"/home/user/project/src/main.c\"";
    let output1 = strip_basedirs(input1, &config.basedirs);
    assert_eq!(&*output1, b"# 1 \"src/main.c\"");

    let input2 = b"# 1 \"/tmp/build/obj/file.o\"";
    let output2 = strip_basedirs(input2, &config.basedirs);
    assert_eq!(&*output2, b"# 1 \"obj/file.o\"");
}

#[test]
fn test_cache_levels_parsing() {
    // Test parsing cache levels from config
    let config_str = r#"
[cache.disk]
dir = "/tmp/disk"
size = 1024

[cache.s3]
bucket = "my-bucket"
region = "us-west-2"
no_credentials = false

[cache.redis]
endpoint = "redis://localhost"

[cache.multilevel]
chain = ["disk", "redis", "s3"]
"#;

    let file_config: FileConfig = toml::from_str(config_str).expect("Is valid toml");
    assert!(file_config.cache.multilevel.is_some());
    let ml_config = file_config.cache.multilevel.unwrap();
    assert_eq!(ml_config.chain.len(), 3);
    assert_eq!(ml_config.chain[0], "disk");
    assert_eq!(ml_config.chain[1], "redis");
    assert_eq!(ml_config.chain[2], "s3");
}

#[test]
fn test_cache_levels_backward_compatibility() {
    // Test that configs without levels still work (single cache selection)
    let config_str = r#"
[cache.s3]
bucket = "my-bucket"
region = "us-west-2"
no_credentials = false
"#;

    let file_config: FileConfig = toml::from_str(config_str).expect("Is valid toml");
    assert!(file_config.cache.multilevel.is_none());
    assert!(file_config.cache.s3.is_some());
}

#[test]
fn test_cache_type_by_name_unknown() {
    let err = CacheConfigs::default()
        .cache_type_by_name("Unknown_Cache")
        .unwrap_err();
    assert_eq!(err.to_string(), "Unknown cache level: 'Unknown_Cache'");
}

#[test]
#[cfg(feature = "cos")]
fn test_cache_type_by_name_cos() {
    let cos = COSCacheConfig {
        bucket: "name".to_owned(),
        endpoint: None,
        key_prefix: String::new(),
        rw_mode: CacheModeConfig::ReadWrite,
    };
    let configs = CacheConfigs {
        cos: Some(cos.clone()),
        ..Default::default()
    };

    assert_eq!(
        configs.cache_type_by_name("cos").unwrap(),
        Some(CacheType::COS(cos.clone()))
    );
    assert_eq!(
        configs.cache_type_by_name("COS").unwrap(),
        Some(CacheType::COS(cos))
    );
}

#[test]
#[serial(config_from_env)]
fn test_gha_from_env() {
    let gha = |enabled: Option<&str>, version: Option<&str>| {
        temp_env::with_vars(
            [
                ("SCCACHE_GHA_ENABLED", enabled),
                ("SCCACHE_GHA_VERSION", version),
            ],
            || config_from_env().unwrap().cache.gha,
        )
    };
    let config = |enabled: bool, version: &str| {
        Some(GHACacheConfig {
            enabled,
            version: version.to_owned(),
            rw_mode: CacheModeConfig::ReadWrite,
        })
    };

    assert_eq!(gha(None, None), None);
    assert_eq!(gha(Some("on"), None), config(true, ""));
    assert_eq!(gha(None, Some("v1")), config(true, "v1"));
    assert_eq!(gha(Some("true"), Some("v1")), config(true, "v1"));
    assert_eq!(gha(Some("false"), Some("v1")), config(false, "v1"));
    assert_eq!(gha(Some("off"), None), config(false, ""));
}

#[test]
#[serial(config_from_env)]
fn test_gha_disabled_from_env_overrides_file() {
    let file_conf = || FileConfig {
        cache: CacheConfigs {
            gha: Some(GHACacheConfig {
                enabled: true,
                version: "file".to_owned(),
                rw_mode: CacheModeConfig::ReadWrite,
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let cache = |enabled: Option<&str>| {
        temp_env::with_vars(
            [
                ("SCCACHE_GHA_ENABLED", enabled),
                ("SCCACHE_GHA_VERSION", Some("v1")),
            ],
            || {
                Config::from_env_and_file_configs(config_from_env().unwrap(), file_conf())
                    .unwrap()
                    .cache
            },
        )
    };

    assert!(matches!(cache(None), Some(CacheType::GHA(_))));
    assert_eq!(cache(Some("false")), None);
}

#[test]
#[cfg(all(feature = "gha", feature = "cos"))]
fn test_gha_disabled_in_file() {
    let cos = COSCacheConfig {
        bucket: "name".to_owned(),
        endpoint: None,
        key_prefix: String::new(),
        rw_mode: CacheModeConfig::ReadWrite,
    };
    let config_str = r#"
[cache.gha]
enabled = false
version = "sccache"

[cache.cos]
bucket = "name"
"#;
    let file_config: FileConfig = toml::from_str(config_str).expect("Is valid toml");
    let configs = file_config.cache;

    assert_eq!(configs.cache_type_by_name("gha").unwrap(), None);
    assert_eq!(configs.into_fallback().0, Some(CacheType::COS(cos)));
}

#[test]
fn test_cache_type_by_name_matches_features() {
    let configs = CacheConfigs::default();
    for &(name, enabled) in REMOTE_CACHES {
        let upper = name.to_ascii_uppercase();
        for level in [name, upper.as_str()] {
            let result = configs.cache_type_by_name(level);
            if enabled {
                assert!(matches!(result, Ok(None)), "'{level}': {result:?}");
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    format!("Cache level '{level}' requires the '{name}' feature")
                );
            }
        }
    }
}

#[test]
#[serial(config_from_env)]
fn test_env_overrides_file_remote_cache_access() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config");
    std::fs::write(
        &path,
        r#"
[cache.azure]
container = "file"
key_prefix = ""

[cache.gcs]
bucket = "file"
key_prefix = ""
rw_mode = "READ_WRITE"

[cache.gha]
enabled = true
version = "file"

[cache.memcached]
url = "file"

[cache.redis]
endpoint = "file"

[cache.s3]
bucket = "file"
no_credentials = false

[cache.webdav]
endpoint = "file"

[cache.oss]
bucket = "file"
no_credentials = false

[cache.cos]
bucket = "file"
"#,
    )
    .unwrap();

    let load = |rw_mode: Option<&str>, no_credentials: Option<&str>| {
        let caches = temp_env::with_vars(
            [
                ("SCCACHE_CONF", path.to_str()),
                ("SCCACHE_AZURE_RW_MODE", rw_mode),
                ("SCCACHE_GCS_RW_MODE", rw_mode),
                ("SCCACHE_GHA_RW_MODE", rw_mode),
                ("SCCACHE_MEMCACHED_RW_MODE", rw_mode),
                ("SCCACHE_REDIS_RW_MODE", rw_mode),
                ("SCCACHE_S3_RW_MODE", rw_mode),
                ("SCCACHE_WEBDAV_RW_MODE", rw_mode),
                ("SCCACHE_OSS_RW_MODE", rw_mode),
                ("SCCACHE_COS_RW_MODE", rw_mode),
                ("SCCACHE_S3_NO_CREDENTIALS", no_credentials),
                ("SCCACHE_OSS_NO_CREDENTIALS", no_credentials),
                ("AWS_ACCESS_KEY_ID", None),
                ("AWS_SECRET_ACCESS_KEY", None),
                ("ALIBABA_CLOUD_ACCESS_KEY_ID", None),
                ("ALIBABA_CLOUD_ACCESS_KEY_SECRET", None),
            ],
            || Config::load().unwrap().cache_configs,
        );
        let s3 = caches.s3.unwrap();
        let oss = caches.oss.unwrap();
        (
            [
                ("azure", caches.azure.unwrap().rw_mode),
                ("gcs", caches.gcs.unwrap().rw_mode),
                ("gha", caches.gha.unwrap().rw_mode),
                ("memcached", caches.memcached.unwrap().rw_mode),
                ("redis", caches.redis.unwrap().rw_mode),
                ("s3", s3.rw_mode),
                ("webdav", caches.webdav.unwrap().rw_mode),
                ("oss", oss.rw_mode),
                ("cos", caches.cos.unwrap().rw_mode),
            ],
            [("s3", s3.no_credentials), ("oss", oss.no_credentials)],
        )
    };
    let expected = |rw_mode: CacheModeConfig, no_credentials: bool| {
        (
            [
                "azure",
                "gcs",
                "gha",
                "memcached",
                "redis",
                "s3",
                "webdav",
                "oss",
                "cos",
            ]
            .map(|name| (name, rw_mode)),
            ["s3", "oss"].map(|name| (name, no_credentials)),
        )
    };

    assert_eq!(
        load(None, None),
        expected(CacheModeConfig::ReadWrite, false)
    );
    assert_eq!(
        load(Some("READ_ONLY"), Some("true")),
        expected(CacheModeConfig::ReadOnly, true)
    );
}

#[test]
#[serial(config_from_env)]
fn test_env_no_credentials_conflict_with_file_backend() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config");

    for (section, service, access_key, secret_key) in [
        ("s3", "S3", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
        (
            "oss",
            "OSS",
            "ALIBABA_CLOUD_ACCESS_KEY_ID",
            "ALIBABA_CLOUD_ACCESS_KEY_SECRET",
        ),
    ] {
        std::fs::write(
            &path,
            format!("[cache.{section}]\nbucket = \"file\"\nno_credentials = false\n"),
        )
        .unwrap();
        let no_credentials = format!("SCCACHE_{service}_NO_CREDENTIALS");

        let error = temp_env::with_vars(
            [
                ("SCCACHE_CONF", path.to_str()),
                (no_credentials.as_str(), Some("true")),
                (access_key, Some("access-key")),
                (secret_key, Some("secret-key")),
            ],
            || Config::load().unwrap_err(),
        );

        assert_eq!(
            format!("If setting {service} credentials, {no_credentials} must not be set."),
            error.to_string()
        );
    }
}
