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

use crate::cache::{
    Cache, CacheMode, CacheRead, CacheStorage, CacheWrite, GetPathResult, PreprocessorCacheStorage,
};
use crate::compiler::PreprocessorCacheEntry;
use crate::lru_disk_cache::{Error as LruError, LruDiskCache, ReadSeek, Result as LruResult};
use async_trait::async_trait;
use bytes::Bytes;
use std::ffi::OsStr;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::errors::*;

use super::lazy_disk_cache::LazyDiskCache;
use super::utils::normalize_key;
use crate::config::PreprocessorCacheModeConfig;

/// A cache that stores entries at local disk paths.
pub struct DiskCache {
    /// `LruDiskCache` does all the real work here.
    lru: Arc<Mutex<LazyDiskCache>>,
    /// Thread pool to execute disk I/O
    pool: tokio::runtime::Handle,
    preprocessor_cache_mode_config: PreprocessorCacheModeConfig,
    preprocessor_cache: Arc<Mutex<LazyDiskCache>>,
    max_size: u64,
    rw_mode: CacheMode,
    basedirs: Vec<Vec<u8>>,
}

impl DiskCache {
    /// Create a new `DiskCache` rooted at `root`, with `max_size` as the maximum cache size on-disk, in bytes.
    pub fn new<T: AsRef<OsStr>>(
        root: T,
        max_size: u64,
        pool: &tokio::runtime::Handle,
        preprocessor_cache_mode_config: PreprocessorCacheModeConfig,
        rw_mode: CacheMode,
        basedirs: Vec<Vec<u8>>,
    ) -> DiskCache {
        DiskCache {
            lru: Arc::new(Mutex::new(LazyDiskCache::Uninit {
                root: root.as_ref().to_os_string(),
                max_size,
                rw_mode,
            })),
            pool: pool.clone(),
            preprocessor_cache_mode_config,
            preprocessor_cache: Arc::new(Mutex::new(LazyDiskCache::Uninit {
                root: Path::new(root.as_ref())
                    .join("preprocessor")
                    .into_os_string(),
                max_size,
                rw_mode,
            })),
            max_size,
            rw_mode,
            basedirs,
        }
    }
}

/// Open the entry at `key`, leaving its file times alone in a read-only cache (see `get_untouched`).
fn open_entry<K: AsRef<OsStr>>(
    cache: &mut LruDiskCache,
    key: K,
    rw_mode: CacheMode,
) -> LruResult<Box<dyn ReadSeek>> {
    match rw_mode {
        CacheMode::ReadOnly => cache.get_untouched(key),
        CacheMode::ReadWrite => cache.get(key),
    }
}

/// Validate that `key` is a single relative path component with at least
/// `prefix_len` leading ASCII non-dot characters for the bucket directories.
fn validate_key(key: &str, prefix_len: usize) -> Result<()> {
    if key.len() < prefix_len
        || !key.is_ascii()
        || key.as_bytes()[..prefix_len].contains(&b'.')
        || key
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b':' | b'\0'))
    {
        bail!("Invalid cache key: {key:?}");
    }
    Ok(())
}

/// Make a path to the cache entry with key `key`.
fn make_key_path(key: &str) -> Result<PathBuf> {
    validate_key(key, 2)?;
    Ok(Path::new(&key[0..1]).join(&key[1..2]).join(key))
}

/// The path of the preprocessor cache entry for `key`: `normalize_key`'s layout, joined with
/// the platform separator, because a cache loaded from disk indexes entries by their relative
/// path as the platform spells it.
fn preprocessor_key_path(key: &str) -> Result<PathBuf> {
    validate_key(key, 3)?;
    Ok(normalize_key(key).split('/').collect())
}

#[async_trait]
impl CacheStorage for DiskCache {
    async fn get(&self, key: &str) -> Result<Cache> {
        trace!("DiskCache::get({})", key);
        let path = make_key_path(key)?;
        let lru = self.lru.clone();
        let key = key.to_owned();
        let rw_mode = self.rw_mode;

        self.pool
            .spawn_blocking(move || {
                let io = match open_entry(
                    lru.lock()
                        .expect("disk cache lock poisoned")
                        .get_or_init()?,
                    &path,
                    rw_mode,
                ) {
                    Ok(f) => f,
                    Err(LruError::FileNotInCache) => {
                        trace!("DiskCache::get({}): FileNotInCache", key);
                        return Ok(Cache::Miss);
                    }
                    Err(LruError::Io(e)) => {
                        trace!("DiskCache::get({}): IoError: {:?}", key, e);
                        return Err(e.into());
                    }
                    Err(_) => unreachable!(),
                };
                let hit = CacheRead::from(io)?;
                Ok(Cache::Hit(hit))
            })
            .await?
    }

    async fn get_with_raw(&self, key: &str) -> Result<(Cache, Option<Bytes>)> {
        match self.get_raw(key).await? {
            Some(data) => {
                let hit = CacheRead::from(std::io::Cursor::new(data.clone()))?;
                Ok((Cache::Hit(hit), Some(data)))
            }
            None => Ok((Cache::Miss, None)),
        }
    }

    async fn get_raw(&self, key: &str) -> Result<Option<Bytes>> {
        trace!("DiskCache::get_raw({})", key);
        let path = make_key_path(key)?;
        let lru = self.lru.clone();
        let key = key.to_owned();
        let rw_mode = self.rw_mode;

        self.pool
            .spawn_blocking(move || {
                match open_entry(
                    lru.lock()
                        .expect("disk cache lock poisoned")
                        .get_or_init()?,
                    &path,
                    rw_mode,
                ) {
                    Ok(mut io) => {
                        let mut data = Vec::new();
                        io.read_to_end(&mut data)?;
                        trace!("DiskCache::get_raw({}): Found {} bytes", key, data.len());
                        Ok(Some(Bytes::from(data)))
                    }
                    Err(LruError::FileNotInCache) => {
                        trace!("DiskCache::get_raw({}): FileNotInCache", key);
                        Ok(None)
                    }
                    Err(LruError::Io(e)) => {
                        trace!("DiskCache::get_raw({}): IoError: {:?}", key, e);
                        Err(e.into())
                    }
                    Err(_) => unreachable!(),
                }
            })
            .await?
    }

    async fn get_path(&self, key: &str) -> Result<GetPathResult> {
        let rel_path = make_key_path(key)?;
        let lru = self.lru.clone();
        self.pool
            .spawn_blocking(move || {
                let path = lru
                    .lock()
                    .expect("disk cache lock poisoned")
                    .get_or_init()?
                    .get_abs_path(&rel_path);
                Ok(match path {
                    Some(p) => GetPathResult::Found(p),
                    None => GetPathResult::Miss,
                })
            })
            .await?
    }

    async fn put(&self, key: &str, entry: CacheWrite) -> Result<Duration> {
        trace!("DiskCache::put({})", key);
        // Delegate to put_raw after serializing the entry
        let data = entry.finish()?;
        self.put_raw(key, data.into()).await
    }

    async fn put_raw(&self, key: &str, data: Bytes) -> Result<Duration> {
        trace!("DiskCache::put_raw({}, {} bytes)", key, data.len());

        if self.rw_mode == CacheMode::ReadOnly {
            return Err(anyhow!("Cannot write to a read-only cache"));
        }

        let lru = self.lru.clone();
        let key = make_key_path(key)?;

        self.pool
            .spawn_blocking(move || {
                let start = Instant::now();
                let mut f = lru
                    .lock()
                    .expect("disk cache lock poisoned")
                    .get_or_init()?
                    .prepare_add(key, data.len() as u64)?;
                f.as_file_mut().write_all(&data)?;
                lru.lock()
                    .expect("disk cache lock poisoned")
                    .get()
                    .expect("get_or_init above initialized the cache")
                    .commit(f)?;
                Ok(start.elapsed())
            })
            .await?
    }

    async fn check(&self) -> Result<CacheMode> {
        Ok(self.rw_mode)
    }

    fn location(&self) -> String {
        format!(
            "Local disk: {:?}",
            self.lru.lock().expect("disk cache lock poisoned").path()
        )
    }

    fn cache_type_name(&self) -> &'static str {
        "disk"
    }

    async fn current_size(&self) -> Result<Option<u64>> {
        Ok(self
            .lru
            .lock()
            .expect("disk cache lock poisoned")
            .get()
            .map(|l| l.size()))
    }
    async fn max_size(&self) -> Result<Option<u64>> {
        Ok(Some(self.max_size))
    }

    fn basedirs(&self) -> &[Vec<u8>] {
        &self.basedirs
    }
}

#[async_trait]
impl PreprocessorCacheStorage for DiskCache {
    fn preprocessor_cache_mode_config(&self) -> PreprocessorCacheModeConfig {
        self.preprocessor_cache_mode_config
    }
    async fn get_preprocessor_cache_entry(&self, key: &str) -> Result<Option<Box<dyn ReadSeek>>> {
        let key = preprocessor_key_path(key)?;
        Ok(open_entry(
            self.preprocessor_cache
                .lock()
                .expect("disk cache lock poisoned")
                .get_or_init()?,
            key,
            self.rw_mode,
        )
        .ok())
    }
    async fn put_preprocessor_cache_entry(
        &self,
        key: &str,
        preprocessor_cache_entry: PreprocessorCacheEntry,
    ) -> Result<()> {
        if self.rw_mode == CacheMode::ReadOnly {
            return Err(anyhow!("Cannot write to a read-only cache"));
        }

        let key = preprocessor_key_path(key)?;
        let mut f = self
            .preprocessor_cache
            .lock()
            .expect("disk cache lock poisoned")
            .get_or_init()?
            .prepare_add(key, 0)?;
        preprocessor_cache_entry.serialize_to(BufWriter::new(f.as_file_mut()))?;
        Ok(self
            .preprocessor_cache
            .lock()
            .expect("disk cache lock poisoned")
            .get()
            .expect("get_or_init above initialized the cache")
            .commit(f)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lru_disk_cache::{CACHEDIR_TAG_FILE_NAME, TEMPFILE_PREFIX};

    #[test]
    fn test_disk_cache_type_name() {
        let tempdir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let disk = DiskCache::new(
            tempdir.path(),
            1024 * 1024,
            runtime.handle(),
            PreprocessorCacheModeConfig::default(),
            CacheMode::ReadWrite,
            vec![],
        );

        assert_eq!(disk.cache_type_name(), "disk");
    }

    const KEY: &str = "0123456789abcdef";

    fn disk_cache(root: &Path, runtime: &tokio::runtime::Runtime, rw_mode: CacheMode) -> DiskCache {
        sized_disk_cache(root, runtime, rw_mode, 1024 * 1024)
    }

    fn sized_disk_cache(
        root: &Path,
        runtime: &tokio::runtime::Runtime,
        rw_mode: CacheMode,
        max_size: u64,
    ) -> DiskCache {
        DiskCache::new(
            root,
            max_size,
            runtime.handle(),
            PreprocessorCacheModeConfig::default(),
            rw_mode,
            vec![],
        )
    }

    enum Stored {
        CompileEntry,
        PreprocessorEntry,
    }

    /// A cache directory holding one entry under `KEY`, written by a read-write
    /// cache and then backdated, so that any refresh of its times by a later
    /// read is visible.
    struct ReadOnlyFixture {
        dir: tempfile::TempDir,
        runtime: tokio::runtime::Runtime,
        entry: PathBuf,
        old: filetime::FileTime,
    }

    fn read_only_fixture(stored: Stored) -> ReadOnlyFixture {
        let dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let writer = disk_cache(dir.path(), &runtime, CacheMode::ReadWrite);
        let entry = match stored {
            Stored::CompileEntry => {
                runtime
                    .block_on(writer.put(KEY, CacheWrite::new()))
                    .unwrap();
                dir.path().join(make_key_path(KEY).unwrap())
            }
            Stored::PreprocessorEntry => {
                runtime
                    .block_on(
                        writer.put_preprocessor_cache_entry(KEY, PreprocessorCacheEntry::new()),
                    )
                    .unwrap();
                dir.path()
                    .join("preprocessor")
                    .join(preprocessor_key_path(KEY).unwrap())
            }
        };
        let old = filetime::FileTime::from_unix_time(1_000_000_000, 0);
        filetime::set_file_times(&entry, old, old).unwrap();
        ReadOnlyFixture {
            dir,
            runtime,
            entry,
            old,
        }
    }

    impl ReadOnlyFixture {
        fn reader(&self) -> DiskCache {
            disk_cache(self.dir.path(), &self.runtime, CacheMode::ReadOnly)
        }

        fn assert_untouched(&self) {
            let metadata = std::fs::metadata(&self.entry).unwrap();
            assert_eq!(
                filetime::FileTime::from_last_modification_time(&metadata),
                self.old
            );
        }
    }

    #[test]
    fn test_read_only_get_leaves_entry_untouched() {
        let f = read_only_fixture(Stored::CompileEntry);
        let hit = f.runtime.block_on(f.reader().get(KEY)).unwrap();
        assert!(matches!(hit, Cache::Hit(_)));
        f.assert_untouched();
    }

    #[test]
    fn test_read_only_get_raw_leaves_entry_untouched() {
        let f = read_only_fixture(Stored::CompileEntry);
        let reader = f.reader();
        let data = f.runtime.block_on(reader.get_raw(KEY)).unwrap();
        assert_eq!(data.as_deref(), Some(&std::fs::read(&f.entry).unwrap()[..]));
        let (hit, _) = f.runtime.block_on(reader.get_with_raw(KEY)).unwrap();
        assert!(matches!(hit, Cache::Hit(_)));
        f.assert_untouched();
    }

    #[test]
    fn test_read_only_preprocessor_entry_leaves_entry_untouched() {
        let f = read_only_fixture(Stored::PreprocessorEntry);
        let found = f
            .runtime
            .block_on(f.reader().get_preprocessor_cache_entry(KEY))
            .unwrap();
        assert!(found.is_some());
        f.assert_untouched();
    }

    #[test]
    fn test_read_only_lookup_leaves_directory_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let writer = disk_cache(root, &runtime, CacheMode::ReadWrite);
        runtime
            .block_on(writer.put(KEY, CacheWrite::new()))
            .unwrap();
        runtime
            .block_on(writer.put_preprocessor_cache_entry(KEY, PreprocessorCacheEntry::new()))
            .unwrap();
        for dir in [root.to_owned(), root.join("preprocessor")] {
            std::fs::remove_file(dir.join(CACHEDIR_TAG_FILE_NAME)).unwrap();
            std::fs::write(dir.join(format!("{TEMPFILE_PREFIX}123")), "being written").unwrap();
        }
        let files = || {
            let mut paths: Vec<_> = walkdir::WalkDir::new(root)
                .into_iter()
                .map(|e| e.unwrap().into_path())
                .collect();
            paths.sort();
            paths
        };
        let before = files();

        // Both entries are larger than the size limit.
        let reader = sized_disk_cache(root, &runtime, CacheMode::ReadOnly, 1);
        let hit = runtime.block_on(reader.get(KEY)).unwrap();
        assert!(matches!(hit, Cache::Hit(_)));
        let found = runtime
            .block_on(reader.get_preprocessor_cache_entry(KEY))
            .unwrap();
        assert!(found.is_some());
        assert_eq!(files(), before);
        assert_eq!(runtime.block_on(reader.max_size()).unwrap(), Some(1));
    }

    #[test]
    fn test_read_only_lookup_does_not_create_directory() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("cache");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let reader = disk_cache(&root, &runtime, CacheMode::ReadOnly);

        let miss = runtime.block_on(reader.get(KEY)).unwrap();
        assert!(matches!(miss, Cache::Miss));
        assert!(!root.exists());
    }

    #[test]
    fn test_read_only_lookup_reports_unusable_directory() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("cache");
        std::fs::write(&root, "not a directory").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let reader = disk_cache(&root, &runtime, CacheMode::ReadOnly);

        assert!(runtime.block_on(reader.get(KEY)).is_err());
        std::fs::remove_file(&root).unwrap();
        let miss = runtime.block_on(reader.get(KEY)).unwrap();
        assert!(matches!(miss, Cache::Miss));
    }

    #[cfg(unix)]
    #[test]
    fn test_read_only_lookup_treats_unreadable_directory_as_empty() {
        use std::os::unix::fs::PermissionsExt;

        let f = read_only_fixture(Stored::CompileEntry);
        let root = f.dir.path();
        std::fs::set_permissions(root, PermissionsExt::from_mode(0o000)).unwrap();
        // Permissions don't apply to root, so there is nothing to test.
        if std::fs::read_dir(root).is_err() {
            let miss = f.runtime.block_on(f.reader().get(KEY)).unwrap();
            assert!(matches!(miss, Cache::Miss));
        }
        std::fs::set_permissions(root, PermissionsExt::from_mode(0o700)).unwrap();
    }

    #[test]
    fn test_preprocessor_entry_written_by_another_cache_is_found() {
        // A second cache on the same directory loads its index from disk, as an sccache
        // server started later does.
        let f = read_only_fixture(Stored::PreprocessorEntry);
        let reader = disk_cache(f.dir.path(), &f.runtime, CacheMode::ReadWrite);
        let found = f
            .runtime
            .block_on(reader.get_preprocessor_cache_entry(KEY))
            .unwrap();
        assert!(found.is_some());
    }

    #[test]
    fn test_make_key_path_rejects_invalid_keys() {
        for bad in [
            "",
            "a",
            "..",
            "..foo",
            "a.foo",
            "/tmp/outside",
            "ab/../../outside",
            r"ab\..\..\outside",
            "C:outside",
            "ab\0cd",
            "\u{e9}abcdef",
        ] {
            assert!(
                make_key_path(bad).is_err(),
                "make_key_path should reject {bad:?}"
            );
            assert!(
                preprocessor_key_path(bad).is_err(),
                "preprocessor_key_path should reject {bad:?}"
            );
        }
        assert!(preprocessor_key_path("ab").is_err());
        assert!(preprocessor_key_path("ab.foo").is_err());
        assert_eq!(
            make_key_path(KEY).unwrap(),
            Path::new("0").join("1").join(KEY)
        );
        assert_eq!(
            preprocessor_key_path(KEY).unwrap(),
            Path::new("0").join("1").join("2").join(KEY)
        );
    }

    #[test]
    fn test_disk_cache_rejects_path_traversal_keys() {
        let parent = tempfile::tempdir().unwrap();
        let cache_dir = parent.path().join("cache");
        let outside = parent.path().join("outside");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let cache = disk_cache(&cache_dir, &runtime, CacheMode::ReadWrite);

        let abs_key = outside.to_string_lossy().into_owned();
        let rel_key = "ab/../../../outside".to_owned();
        for bad_key in [&abs_key, &rel_key] {
            assert!(
                runtime
                    .block_on(cache.put_raw(bad_key, Bytes::from_static(b"data")))
                    .is_err()
            );
            assert!(runtime.block_on(cache.get(bad_key)).is_err());
            assert!(runtime.block_on(cache.get_raw(bad_key)).is_err());
            assert!(runtime.block_on(cache.get_path(bad_key)).is_err());
            assert!(
                runtime
                    .block_on(cache.get_preprocessor_cache_entry(bad_key))
                    .is_err()
            );
            assert!(
                runtime
                    .block_on(
                        cache.put_preprocessor_cache_entry(bad_key, PreprocessorCacheEntry::new())
                    )
                    .is_err()
            );
        }
        assert!(
            !outside.exists(),
            "cache operation must not write outside the cache directory"
        );
    }
}
