// Copyright 2026 Mozilla Foundation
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

use std::path::PathBuf;
#[cfg(any_cache_remote)]
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::cache::cache_io::{Cache, CacheMode, CacheRead, CacheWrite};
use crate::cache::multilevel::MultiLevelStats;
#[cfg(any_cache_remote)]
use crate::cache::utils::normalize_key;
use crate::compiler::PreprocessorCacheEntry;
use crate::config::PreprocessorCacheModeConfig;
use crate::errors::*;

/// Result of [`Storage::get_path`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GetPathResult {
    /// Cache hit: the entry lives at this filesystem path.
    Found(PathBuf),
    /// Cache miss: the key is not in the cache.
    Miss,
    /// This backend does not support direct file access; use `get`/`get_raw` instead.
    Unsupported,
}

/// An interface to cache storage.
#[async_trait]
pub trait CacheStorage: Send + Sync {
    /// Get a cache entry by `key`.
    ///
    /// If an error occurs, this method should return a `Cache::Error`.
    /// If nothing fails but the entry is not found in the cache,
    /// it should return a `Cache::Miss`.
    /// If the entry is successfully found in the cache, it should
    /// return a `Cache::Hit`.
    async fn get(&self, key: &str) -> Result<Cache>;

    /// Get a parsed cache entry and, when supported, the same entry's raw bytes.
    ///
    /// Multi-level caches use the raw bytes to backfill faster levels. The
    /// default preserves compatibility with existing backends by retaining
    /// the historical second `get_raw()` call; raw-capable backends can
    /// override this to avoid reading a hit twice.
    async fn get_with_raw(&self, key: &str) -> Result<(Cache, Option<Bytes>)> {
        let cache = self.get(key).await?;
        let raw = if matches!(&cache, Cache::Hit(_)) {
            match self.get_raw(key).await {
                Ok(raw) => raw,
                Err(error) => {
                    debug!("Failed to get raw bytes for cache backfill: {}", error);
                    None
                }
            }
        } else {
            None
        };
        Ok((cache, raw))
    }

    /// Put `entry` in the cache under `key`.
    ///
    /// Returns a `Future` that will provide the result or error when the put is
    /// finished.
    async fn put(&self, key: &str, entry: CacheWrite) -> Result<Duration>;

    /// Get raw serialized cache entry bytes by `key` (for multi-level backfill).
    /// Returns `None` if the entry is not found, or if the implementation doesn't support raw access.
    /// This is used by multi-level caches to backfill faster levels.
    async fn get_raw(&self, _key: &str) -> Result<Option<Bytes>> {
        Ok(None)
    }

    /// Put raw serialized cache entry bytes under `key` (for multi-level backfill).
    /// Returns an error if the implementation doesn't support raw access.
    /// This is used by multi-level caches to backfill faster levels.
    async fn put_raw(&self, _key: &str, _data: Bytes) -> Result<Duration> {
        Err(anyhow!("put_raw not implemented for this storage backend"))
    }

    /// Check the cache capability.
    ///
    /// - `Ok(CacheMode::ReadOnly)` means cache can only be used to `get`
    ///   cache.
    /// - `Ok(CacheMode::ReadWrite)` means cache can do both `get` and `put`.
    /// - `Err(err)` means cache is not setup correctly or not match with
    ///   users input (for example, user try to use `ReadWrite` but cache
    ///   is `ReadOnly`).
    ///
    /// We will provide a default implementation which returns
    /// `Ok(CacheMode::ReadWrite)` for service that doesn't
    /// support check yet.
    async fn check(&self) -> Result<CacheMode> {
        Ok(CacheMode::ReadWrite)
    }

    /// Get the storage location.
    fn location(&self) -> String;

    /// Get the cache backend type name (e.g., "disk", "redis", "s3").
    /// Used for statistics and display purposes.
    fn cache_type_name(&self) -> &'static str {
        "unknown"
    }

    /// Get the current storage usage, if applicable.
    async fn current_size(&self) -> Result<Option<u64>>;

    /// Get the maximum storage size, if applicable.
    async fn max_size(&self) -> Result<Option<u64>>;

    /// Get multi-level cache statistics, if this is a multi-level storage.
    fn multilevel_stats(&self) -> Option<MultiLevelStats> {
        None
    }

    /// Return the base directories for path normalization if configured
    fn basedirs(&self) -> &[Vec<u8>] {
        &[]
    }

    /// Return the filesystem path of the cached entry for `key`.
    /// Default impl returns [`GetPathResult::Unsupported`].
    async fn get_path(&self, _key: &str) -> Result<GetPathResult> {
        Ok(GetPathResult::Unsupported)
    }
}

/// An interface for preprocessor cache storage
/// Preprocessor cache will include the source code into the hash.
/// Not all storage supports preprocessor cache, since this requires the underlying file system supports random read/write.
#[async_trait]
pub trait PreprocessorCacheStorage: Send + Sync {
    /// Return the config for preprocessor cache mode if applicable
    fn preprocessor_cache_mode_config(&self) -> PreprocessorCacheModeConfig {
        // Enable by default, only in local mode
        PreprocessorCacheModeConfig::default()
    }

    /// Return the preprocessor cache entry for a given preprocessor key,
    /// if it exists.
    /// Only applicable when using preprocessor cache mode.
    async fn get_preprocessor_cache_entry(
        &self,
        _key: &str,
    ) -> Result<Option<Box<dyn crate::lru_disk_cache::ReadSeek>>> {
        Ok(None)
    }
    /// Insert a preprocessor cache entry at the given preprocessor key,
    /// overwriting the entry if it exists.
    /// Only applicable when using preprocessor cache mode.
    async fn put_preprocessor_cache_entry(
        &self,
        _key: &str,
        _preprocessor_cache_entry: PreprocessorCacheEntry,
    ) -> Result<()> {
        Ok(())
    }
}

pub trait Storage: CacheStorage + PreprocessorCacheStorage {}

impl<T: CacheStorage + PreprocessorCacheStorage> Storage for T {}

#[cfg(any_cache_remote)]
const DEFAULT_CACHE_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a cache write may take, from `SCCACHE_CACHE_WRITE_TIMEOUT_SECS`.
#[cfg(any_cache_remote)]
fn cache_write_timeout() -> Duration {
    let value = std::env::var("SCCACHE_CACHE_WRITE_TIMEOUT_SECS").unwrap_or_default();
    match value.trim().parse() {
        Ok(secs) if secs > 0 => Duration::from_secs(secs),
        _ => {
            if !value.trim().is_empty() {
                warn!("Ignoring invalid SCCACHE_CACHE_WRITE_TIMEOUT_SECS value {value:?}");
            }
            DEFAULT_CACHE_WRITE_TIMEOUT
        }
    }
}

/// Wrapper for opendal::Operator that adds basedirs support
#[cfg(any_cache_remote)]
pub struct RemoteStorage {
    operator: opendal::Operator,
    basedirs: Vec<Vec<u8>>,
    rw_mode: CacheMode,
    skip_cache_check: bool,
    read_timeout: Duration,
    write_timeout: Duration,
    memcached_writes: Option<Arc<tokio::sync::Semaphore>>,
}

#[cfg(any_cache_remote)]
impl RemoteStorage {
    pub fn new(operator: opendal::Operator, basedirs: Vec<Vec<u8>>, rw_mode: CacheMode) -> Self {
        // opendal puts the connection of a cancelled memcached request back in the
        // pool with the reply unread, and later requests would get the wrong replies.
        // So writes that time out keep running, and this caps how many can pile up.
        // The other backends can cancel them.
        let memcached_writes = (operator.info().scheme() == "memcached")
            .then(|| Arc::new(tokio::sync::Semaphore::new(64)));
        Self {
            memcached_writes,
            operator,
            basedirs,
            rw_mode,
            skip_cache_check: false,
            read_timeout: crate::compiler::cache_read_timeout(),
            write_timeout: cache_write_timeout(),
        }
    }

    pub fn with_skip_cache_check(mut self, skip_cache_check: bool) -> Self {
        self.skip_cache_check = skip_cache_check;
        self
    }

    /// Writes to the backend, giving up after the write timeout so that one
    /// which stops answering can't hang the build.
    async fn write(
        &self,
        path: &str,
        data: impl Into<opendal::Buffer> + Send + 'static,
    ) -> opendal::Result<()> {
        use futures::future::OptionFuture;
        use opendal::{Error, ErrorKind};

        let timed_out = || {
            Error::new(
                ErrorKind::Unexpected,
                format!("write timed out after {:?}", self.write_timeout),
            )
        };
        let deadline = tokio::time::Instant::now() + self.write_timeout;
        let slot = OptionFuture::from(
            self.memcached_writes
                .clone()
                .map(|slots| tokio::time::timeout_at(deadline, slots.acquire_owned())),
        )
        .await
        .transpose()
        .map_err(|_| timed_out())?
        .map(|slot| slot.expect("semaphore is never closed"));

        let operator = self.operator.clone();
        let path = path.to_owned();
        let mut write = tokio::spawn(async move {
            let _slot = slot;
            operator.write(&path, data).await
        });

        match tokio::time::timeout_at(deadline, &mut write).await {
            Ok(Ok(result)) => result.map(|_| ()),
            Ok(Err(e)) => Err(Error::new(ErrorKind::Unexpected, "write task failed").set_source(e)),
            Err(_) => {
                // Cancelling a memcached write is not safe, see `RemoteStorage::new`.
                if self.memcached_writes.is_none() {
                    write.abort();
                }
                Err(timed_out())
            }
        }
    }
}

#[cfg(any_cache_remote)]
pub(in crate::cache) fn decode_remote_cache_read(
    result: opendal::Result<opendal::Buffer>,
) -> Result<(Cache, Option<Bytes>)> {
    match result {
        Ok(res) => {
            let data = res.to_bytes();
            let hit = CacheRead::from(std::io::Cursor::new(data.clone()))?;
            Ok((Cache::Hit(hit), Some(data)))
        }
        Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok((Cache::Miss, None)),
        Err(e) => Err(e).context("failed to read remote cache entry"),
    }
}

/// Maps the result of writing `.sccache_check` to the cache mode.
///
/// A rate-limited write means the credentials allow writing: the backend
/// refused this request because of how often the object is written, which
/// happens when many clients start at once and all write the same check
/// object (GCS allows about one write per second to one object). Falling back
/// to read-only would turn every miss of the build into a write error.
#[cfg(any_cache_remote)]
pub(in crate::cache) fn decode_remote_write_check<T>(result: opendal::Result<T>) -> CacheMode {
    use opendal::ErrorKind;

    match result {
        Ok(_) => CacheMode::ReadWrite,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => CacheMode::ReadWrite,
        Err(err) if err.kind() == ErrorKind::RateLimited => {
            eprintln!("cache storage write check: {err:?}, assuming the storage is writable");
            CacheMode::ReadWrite
        }
        // Tolerate all other write errors because we can do read at least.
        Err(err) => {
            eprintln!("storage write check failed: {err:?}");
            CacheMode::ReadOnly
        }
    }
}

/// Implement storage for operator.
#[cfg(any_cache_remote)]
#[async_trait]
impl CacheStorage for RemoteStorage {
    async fn get(&self, key: &str) -> Result<Cache> {
        Ok(self.get_with_raw(key).await?.0)
    }

    async fn get_with_raw(&self, key: &str) -> Result<(Cache, Option<Bytes>)> {
        decode_remote_cache_read(self.operator.read(&normalize_key(key)).await)
    }

    async fn put(&self, key: &str, entry: CacheWrite) -> Result<Duration> {
        trace!("RemoteStorage::put({})", key);
        // Delegate to put_raw after serializing the entry
        let data = entry.finish()?;
        self.put_raw(key, data.into()).await
    }

    async fn check(&self) -> Result<CacheMode> {
        use opendal::ErrorKind;

        if self.skip_cache_check {
            debug!(
                "storage check skipped; using configured cache mode: {:?}",
                self.rw_mode
            );
            return Ok(self.rw_mode);
        }

        let path = ".sccache_check";

        // Read is required, return error directly if we can't read .
        let read = tokio::time::timeout(self.read_timeout, self.operator.read(path))
            .await
            .map_err(|_| {
                anyhow!(
                    "cache storage read check timed out after {:?}",
                    self.read_timeout
                )
            })?;
        match read {
            Ok(_) => (),
            // Read not exist file with not found is ok.
            Err(err) if err.kind() == ErrorKind::NotFound => (),
            // Tricky Part.
            //
            // We tolerate rate limited here to make sccache keep running.
            // For the worse case, we will miss all the cache.
            //
            // In some super rare cases, user could configure storage in wrong
            // and hitting other services rate limit. There are few things we
            // can do, so we will print our the error here to make users know
            // about it.
            Err(err) if err.kind() == ErrorKind::RateLimited => {
                eprintln!("cache storage read check: {err:?}, but we decide to keep running");
            }
            Err(err) => bail!("cache storage failed to read: {:?}", err),
        }

        // No need to check write if we are in manually-set read-only mode
        if self.rw_mode == CacheMode::ReadOnly {
            let mode = CacheMode::ReadOnly;
            debug!("storage check result: {mode:?} (manually set)");
            return Ok(mode);
        }

        let mode = decode_remote_write_check(self.write(path, "Hello, World!").await);

        debug!("storage check result: {mode:?}");

        Ok(mode)
    }

    fn location(&self) -> String {
        let meta = self.operator.info();
        format!(
            "{}, name: {}, prefix: {}",
            meta.scheme(),
            meta.name(),
            meta.root()
        )
    }

    fn cache_type_name(&self) -> &'static str {
        // Use opendal's scheme as the cache type name
        // This returns "s3", "redis", "azure", "gcs", etc.
        self.operator.info().scheme()
    }

    async fn current_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    async fn max_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    fn basedirs(&self) -> &[Vec<u8>] {
        &self.basedirs
    }

    /// Get raw bytes from remote storage for multi-level backfill.
    ///
    /// Unlike `get()` which parses bytes into `CacheRead` (a `ZipArchive<Box<dyn ReadSeek>>`),
    /// this returns the raw bytes without parsing. `CacheRead` is a one-way transformation —
    /// there is no way to extract the original bytes back from the parsed ZIP archive.
    /// For backfill we need the raw bytes to write directly to another cache level.
    async fn get_raw(&self, key: &str) -> Result<Option<Bytes>> {
        trace!("opendal::Operator::get_raw({})", key);
        match self.operator.read(&normalize_key(key)).await {
            Ok(res) => {
                let data = res.to_bytes();
                trace!(
                    "opendal::Operator::get_raw({}): Found {} bytes",
                    key,
                    data.len()
                );
                Ok(Some(data))
            }
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
                trace!("opendal::Operator::get_raw({}): NotFound", key);
                Ok(None)
            }
            Err(e) => {
                warn!("opendal::Operator::get_raw({}): Error: {:?}", key, e);
                // Return error instead of silently returning None
                Err(anyhow!("Failed to read raw bytes: {:?}", e))
            }
        }
    }

    /// Write raw bytes to remote storage for multi-level backfill.
    ///
    /// Unlike `put()` which takes a `CacheWrite` and serializes it, this writes
    /// pre-serialized bytes directly. Paired with `get_raw()` for efficient
    /// level-to-level data transfer without a deserialize/reserialize round-trip.
    async fn put_raw(&self, key: &str, data: Bytes) -> Result<Duration> {
        trace!("opendal::Operator::put_raw({}, {} bytes)", key, data.len());
        let start = std::time::Instant::now();

        if self.rw_mode == CacheMode::ReadOnly {
            bail!("storage is read-only");
        }

        self.write(&normalize_key(key), data).await?;

        Ok(start.elapsed())
    }
}

#[cfg(any_cache_remote)]
#[async_trait]
impl PreprocessorCacheStorage for RemoteStorage {}

#[cfg(test)]
mod test {
    use super::*;

    #[cfg(any_cache_remote)]
    mod remote_storage {
        use super::*;
        use opendal::{Error, ErrorKind};

        /// A write to a server which accepts connections and never answers must fail.
        #[cfg(all(feature = "memcached", feature = "webdav"))]
        #[tokio::test]
        async fn write_to_stalled_server_times_out() {
            use crate::cache::memcached::MemcachedCache;
            use crate::cache::webdav::WebdavCache;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let mut connections = Vec::new();
                loop {
                    connections.push(listener.accept().await.unwrap());
                }
            });

            let operators = [
                MemcachedCache::build(&format!("tcp://{address}"), None, None, "", 0).unwrap(),
                WebdavCache::build(&format!("http://{address}"), "", None, None, None, false)
                    .unwrap(),
            ];

            for operator in operators {
                let scheme = operator.info().scheme();
                let mut storage = RemoteStorage::new(operator, vec![], CacheMode::ReadWrite);
                storage.write_timeout = Duration::from_millis(100);
                assert_eq!(storage.memcached_writes.is_some(), scheme == "memcached");
                if storage.memcached_writes.is_some() {
                    // The first write never finishes, so the second gets no slot.
                    storage.memcached_writes = Some(Arc::new(tokio::sync::Semaphore::new(1)));
                }

                for _ in 0..2 {
                    let error = tokio::time::timeout(
                        Duration::from_secs(5),
                        storage.put_raw("key", Bytes::from_static(b"value")),
                    )
                    .await
                    .unwrap_or_else(|_| panic!("{scheme} write did not time out"))
                    .unwrap_err();
                    assert!(
                        error.to_string().contains("write timed out"),
                        "{scheme}: {error}"
                    );
                }
            }

            server.abort();
        }

        /// The startup check must give up on a server which never answers its read.
        #[cfg(feature = "webdav")]
        #[tokio::test]
        async fn check_fails_when_read_stalls() {
            use crate::cache::webdav::WebdavCache;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let mut connections = Vec::new();
                loop {
                    connections.push(listener.accept().await.unwrap());
                }
            });

            let operator = WebdavCache::build(&endpoint, "", None, None, None, true).unwrap();
            let mut storage = RemoteStorage::new(operator, vec![], CacheMode::ReadWrite);
            storage.read_timeout = Duration::from_millis(100);

            let error = tokio::time::timeout(Duration::from_secs(5), storage.check())
                .await
                .expect("check did not time out")
                .unwrap_err();
            assert!(error.to_string().contains("timed out"), "{error}");

            server.abort();
        }

        /// A server which answers reads but not writes leaves the cache read-only.
        #[cfg(feature = "webdav")]
        #[tokio::test]
        async fn check_is_read_only_when_write_stalls() {
            use crate::cache::webdav::WebdavCache;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    tokio::spawn(async move {
                        let mut request = [0; 4096];
                        while let Ok(length @ 1..) = stream.read(&mut request).await {
                            if request[..length].starts_with(b"GET ") {
                                let response =
                                    b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n";
                                stream.write_all(response).await.unwrap();
                            }
                        }
                    });
                }
            });

            let operator = WebdavCache::build(&endpoint, "", None, None, None, true).unwrap();
            let mut storage = RemoteStorage::new(operator, vec![], CacheMode::ReadWrite);
            storage.write_timeout = Duration::from_millis(100);

            let mode = tokio::time::timeout(Duration::from_secs(5), storage.check())
                .await
                .expect("check did not time out")
                .unwrap();
            assert_eq!(mode, CacheMode::ReadOnly);

            server.abort();
        }

        #[test]
        fn get_returns_miss_for_not_found() {
            let (cache, raw) =
                decode_remote_cache_read(Err(Error::new(ErrorKind::NotFound, "entry not found")))
                    .unwrap();

            assert!(matches!(cache, Cache::Miss));
            assert!(raw.is_none());
        }

        #[test]
        fn get_propagates_unexpected_backend_errors() {
            let error = decode_remote_cache_read(Err(Error::new(
                ErrorKind::Unexpected,
                "injected read failure",
            )))
            .unwrap_err();

            assert_eq!(
                error.downcast_ref::<Error>().map(Error::kind),
                Some(ErrorKind::Unexpected)
            );
        }

        #[test]
        fn write_check_treats_rate_limit_as_writable() {
            for kind in [ErrorKind::RateLimited, ErrorKind::AlreadyExists] {
                assert_eq!(
                    decode_remote_write_check::<()>(Err(Error::new(kind, "injected"))),
                    CacheMode::ReadWrite,
                    "{kind:?}"
                );
            }
            assert_eq!(decode_remote_write_check(Ok(())), CacheMode::ReadWrite);
        }

        #[test]
        fn write_check_falls_back_to_read_only_on_other_errors() {
            for kind in [ErrorKind::PermissionDenied, ErrorKind::Unexpected] {
                assert_eq!(
                    decode_remote_write_check::<()>(Err(Error::new(kind, "injected"))),
                    CacheMode::ReadOnly,
                    "{kind:?}"
                );
            }
        }
    }
}
