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

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use bytes::Bytes;

    use crate::{
        PreprocessorCacheEntry,
        cache::{
            Cache, CacheMode, CacheStorage, CacheWrite, PreprocessorCacheStorage as _,
            disk::DiskCache,
            utils::{make_key_path, preprocessor_key_path},
        },
        config::PreprocessorCacheModeConfig,
    };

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
        DiskCache::new(
            root,
            1024 * 1024,
            runtime.handle(),
            PreprocessorCacheModeConfig::default(),
            rw_mode,
            vec![],
        )
    }

    pub(in crate::cache) enum Stored {
        CompileEntry,
        PreprocessorEntry,
    }

    /// A cache directory holding one entry under `KEY`, written by a read-write
    /// cache and then backdated, so that any refresh of its times by a later
    /// read is visible.
    pub struct ReadOnlyFixture {
        dir: tempfile::TempDir,
        runtime: tokio::runtime::Runtime,
        entry: PathBuf,
        old: filetime::FileTime,
    }

    pub fn read_only_fixture(stored: Stored) -> ReadOnlyFixture {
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
                dir.path()
                    .join(make_key_path(KEY).expect("Key cannot be converted to key path"))
            }
            Stored::PreprocessorEntry => {
                runtime
                    .block_on(
                        writer.put_preprocessor_cache_entry(KEY, PreprocessorCacheEntry::new()),
                    )
                    .unwrap();
                dir.path().join("preprocessor").join(
                    preprocessor_key_path(KEY)
                        .expect("Key cannot be converted to preprocessor key path"),
                )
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
        pub(in crate::cache) fn reader(&self) -> DiskCache {
            disk_cache(self.dir.path(), &self.runtime, CacheMode::ReadOnly)
        }

        pub(in crate::cache) fn assert_untouched(&self) {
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
