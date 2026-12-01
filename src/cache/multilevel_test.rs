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

use super::*;
use crate::cache::CacheRead;
use crate::cache::disk::DiskCache;
use crate::cache::readonly::ReadOnlyStorage;
use crate::config::Config;
use crate::config::PreprocessorCacheModeConfig;
use async_trait::async_trait;
use bytes::Bytes;
use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tempfile::Builder as TempBuilder;
use tokio::runtime::Builder as RuntimeBuilder;
use tokio::sync::Mutex;
use tokio::time::sleep;

#[test]
fn test_multi_level_storage_get() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let tempdir1 = TempBuilder::new()
        .prefix("sccache_test_l1_")
        .tempdir()
        .unwrap();
    let cache_dir1 = tempdir1.path().join("cache");
    fs::create_dir(&cache_dir1).unwrap();

    let tempdir2 = TempBuilder::new()
        .prefix("sccache_test_l2_")
        .tempdir()
        .unwrap();
    let cache_dir2 = tempdir2.path().join("cache");
    fs::create_dir(&cache_dir2).unwrap();

    let cache1 = DiskCache::new(
        &cache_dir1,
        1024 * 1024 * 100,
        runtime.handle(),
        PreprocessorCacheModeConfig::default(),
        CacheMode::ReadWrite,
        vec![],
    );
    let cache2 = DiskCache::new(
        &cache_dir2,
        1024 * 1024 * 100,
        runtime.handle(),
        PreprocessorCacheModeConfig::default(),
        CacheMode::ReadWrite,
        vec![],
    );

    let cache1_storage: Arc<dyn Storage> = Arc::new(cache1);
    let cache2_storage: Arc<dyn Storage> = Arc::new(cache2);

    let storage = MultiLevelStorage::new(vec![
        Arc::clone(&cache1_storage),
        Arc::clone(&cache2_storage),
    ]);

    runtime.block_on(async {
        // Write directly to level 2 (level 1 is empty)
        {
            let entry = CacheWrite::default();
            cache2_storage.put("test_key", entry).await.unwrap();
        }

        // Now try to read through multi-level storage
        match storage.get("test_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - found at level 2
            }
            _ => panic!("Expected cache hit at level 2"),
        }

        // Try non-existent key
        match storage.get("nonexistent").await.unwrap() {
            Cache::Miss => {
                // Expected
            }
            _ => panic!("Expected cache miss"),
        }
    });
}

#[test]
fn test_multi_level_storage_backfill_on_hit() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let tempdir1 = TempBuilder::new()
        .prefix("sccache_test_bf_l1_")
        .tempdir()
        .unwrap();
    let cache_dir1 = tempdir1.path().join("cache");
    fs::create_dir(&cache_dir1).unwrap();

    let tempdir2 = TempBuilder::new()
        .prefix("sccache_test_bf_l2_")
        .tempdir()
        .unwrap();
    let cache_dir2 = tempdir2.path().join("cache");
    fs::create_dir(&cache_dir2).unwrap();

    let cache1 = DiskCache::new(
        &cache_dir1,
        1024 * 1024 * 100,
        runtime.handle(),
        PreprocessorCacheModeConfig::default(),
        CacheMode::ReadWrite,
        vec![],
    );
    let cache2 = DiskCache::new(
        &cache_dir2,
        1024 * 1024 * 100,
        runtime.handle(),
        PreprocessorCacheModeConfig::default(),
        CacheMode::ReadWrite,
        vec![],
    );

    let cache1_storage: Arc<dyn Storage> = Arc::new(cache1);
    let cache2_storage: Arc<dyn Storage> = Arc::new(cache2);

    let storage = MultiLevelStorage::new(vec![
        Arc::clone(&cache1_storage),
        Arc::clone(&cache2_storage),
    ]);

    runtime.block_on(async {
        // Write directly to level 2 (level 1 is empty)
        {
            let entry = CacheWrite::default();
            cache2_storage.put("backfill_key", entry).await.unwrap();
        }

        // Verify level 1 doesn't have it yet
        match cache1_storage.get("backfill_key").await.unwrap() {
            Cache::Miss => {
                // Expected - level 1 is empty
            }
            _ => panic!("Level 1 should be empty"),
        }

        // Now read through multi-level storage - should hit level 2 and backfill to level 1
        match storage.get("backfill_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - found at level 2
            }
            _ => panic!("Expected cache hit at level 2"),
        }

        // Give background backfill task time to complete
        sleep(Duration::from_millis(200)).await;

        // Now level 1 should have the data (backfilled)
        match cache1_storage.get("backfill_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - backfilled from level 2
            }
            _ => panic!("Level 1 should now have the data (backfilled)"),
        }
    });
}

/// In-memory storage mock for testing multi-level backfill with remote-like backends.
///
/// This is used to test multi-level cache backfill logic without requiring:
/// - Network access to real remote services (S3, Redis, etc.)
/// - Complex mock infrastructure (channels, queues, etc.)
/// - Disk I/O operations
///
/// The mock implements both Storage trait and get_raw() to simulate real backend
/// behavior where remote caches support raw byte retrieval for efficient backfilling.
struct InMemoryStorage {
    data: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    access_log: Arc<Mutex<Vec<String>>>,
    raw_access_log: Arc<Mutex<Vec<String>>>,
}

impl InMemoryStorage {
    fn new() -> Self {
        Self {
            data: Arc::new(Mutex::new(HashMap::new())),
            access_log: Arc::new(Mutex::new(Vec::new())),
            raw_access_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn get_access_log(&self) -> Arc<Mutex<Vec<String>>> {
        Arc::clone(&self.access_log)
    }

    fn get_raw_access_log(&self) -> Arc<Mutex<Vec<String>>> {
        Arc::clone(&self.raw_access_log)
    }
}

#[async_trait]
impl CacheStorage for InMemoryStorage {
    async fn get(&self, key: &str) -> Result<Cache> {
        self.access_log.lock().await.push(format!("get:{}", key));

        let data = self.data.lock().await;
        match data.get(key) {
            Some(bytes) => {
                let cursor = Cursor::new(bytes.clone());
                match CacheRead::from(cursor) {
                    Ok(hit) => Ok(Cache::Hit(hit)),
                    Err(_) => Ok(Cache::Miss),
                }
            }
            None => Ok(Cache::Miss),
        }
    }

    async fn get_with_raw(&self, key: &str) -> Result<(Cache, Option<Bytes>)> {
        let Some(bytes) = self.get_raw(key).await? else {
            return Ok((Cache::Miss, None));
        };
        let raw_bytes = bytes.clone();
        match CacheRead::from(Cursor::new(bytes)) {
            Ok(entry) => Ok((Cache::Hit(entry), Some(raw_bytes))),
            Err(error) => Err(error),
        }
    }

    async fn put(&self, key: &str, entry: CacheWrite) -> Result<Duration> {
        self.access_log.lock().await.push(format!("put:{}", key));

        let data = entry.finish()?;
        self.data.lock().await.insert(key.to_string(), data);
        Ok(Duration::ZERO)
    }

    async fn check(&self) -> Result<CacheMode> {
        Ok(CacheMode::ReadWrite)
    }

    fn location(&self) -> String {
        "InMemory".to_string()
    }

    async fn current_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    async fn max_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    /// Implement get_raw() to enable backfill testing with remote-like backends.
    /// This simulates the behavior of real remote backends (S3, Redis, etc.) that
    /// can efficiently return raw serialized cache entries for backfilling.
    async fn get_raw(&self, key: &str) -> Result<Option<Bytes>> {
        self.raw_access_log
            .lock()
            .await
            .push(format!("get_raw:{}", key));
        Ok(self.data.lock().await.get(key).cloned().map(Bytes::from))
    }

    /// Implement put_raw() to enable backfill writes during testing.
    async fn put_raw(&self, key: &str, data: Bytes) -> Result<Duration> {
        self.data
            .lock()
            .await
            .insert(key.to_string(), data.to_vec());
        Ok(Duration::ZERO)
    }
}

#[async_trait]
impl PreprocessorCacheStorage for InMemoryStorage {}

#[test]
fn test_multilevel_raw_hit_reads_backend_once() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(InMemoryStorage::new());
    let storage = MultiLevelStorage::new(vec![
        l0.clone() as Arc<dyn Storage>,
        l1.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        let entry = CacheWrite::default();
        l1.put("single_read_key", entry).await.unwrap();

        // Ignore setup writes and assert the lookup path itself.  A raw-capable
        // level should be read once, then the same bytes should feed both
        // parsing and the asynchronous backfill.
        l0.get_access_log().lock().await.clear();
        l1.get_access_log().lock().await.clear();
        l1.get_raw_access_log().lock().await.clear();

        assert!(matches!(
            storage.get("single_read_key").await.unwrap(),
            Cache::Hit(_)
        ));

        assert_eq!(
            l1.get_raw_access_log().lock().await.as_slice(),
            &["get_raw:single_read_key"]
        );
    });
}

#[test]
fn test_disk_plus_remote_to_remote_backfill() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // Create multi-level cache: Disk (L0) + Memcached (L1) + Redis (L2) + S3 (L3)
    // This simulates a real-world setup with local disk cache and multiple remote caches
    let tempdir = TempBuilder::new()
        .prefix("sccache_test_multilevel_")
        .tempdir()
        .unwrap();
    let cache_dir = tempdir.path().join("cache");
    fs::create_dir(&cache_dir).unwrap();

    let disk_cache = Arc::new(DiskCache::new(
        &cache_dir,
        1024 * 1024 * 100,
        runtime.handle(),
        PreprocessorCacheModeConfig::default(),
        CacheMode::ReadWrite,
        vec![],
    ));

    let remote_l1 = Arc::new(InMemoryStorage::new()); // Memcached-like
    let remote_l2 = Arc::new(InMemoryStorage::new()); // Redis-like
    let remote_l3 = Arc::new(InMemoryStorage::new()); // S3-like

    let storage = MultiLevelStorage::new(vec![
        disk_cache.clone() as Arc<dyn Storage>,
        remote_l1.clone() as Arc<dyn Storage>,
        remote_l2.clone() as Arc<dyn Storage>,
        remote_l3.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        // Scenario: Data only in S3 (L3), need to backfill all the way to local disk (L0)
        {
            let entry = CacheWrite::default();
            remote_l3.put("global_key", entry).await.unwrap();
        }

        // Verify only L3 has it
        assert!(matches!(
            disk_cache.get("global_key").await.unwrap(),
            Cache::Miss
        ));
        assert!(matches!(
            remote_l1.get("global_key").await.unwrap(),
            Cache::Miss
        ));
        assert!(matches!(
            remote_l2.get("global_key").await.unwrap(),
            Cache::Miss
        ));

        // Read through multi-level storage - should hit L3 and backfill everywhere
        match storage.get("global_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - found at L3
            }
            _ => panic!("Expected cache hit at L3"),
        }

        // Give all background backfill tasks time to complete
        // We have 3 backfill tasks (L3 -> L2, L3 -> L1, L3 -> L0)
        sleep(Duration::from_millis(400)).await;

        // Verify local disk was backfilled (closest to CPU)
        match disk_cache.get("global_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - backfilled from L3 to disk cache
            }
            _ => panic!("Disk cache should be backfilled from L3"),
        }

        // Verify remote L1 was backfilled
        match remote_l1.get("global_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected
            }
            _ => panic!("Remote L1 should be backfilled from L3"),
        }

        // Verify remote L2 was backfilled
        match remote_l2.get("global_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected
            }
            _ => panic!("Remote L2 should be backfilled from L3"),
        }

        // Now reading should hit at L0 (disk) - fastest
        match storage.get("global_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - immediate local disk hit
            }
            _ => panic!("Should hit at disk cache (L0)"),
        }
    });
}

#[test]
fn test_disk_plus_remotes_write_to_all() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // Test write path: ensure data is written to all levels
    let tempdir = TempBuilder::new()
        .prefix("sccache_test_write_all_")
        .tempdir()
        .unwrap();
    let cache_dir = tempdir.path().join("cache");
    fs::create_dir(&cache_dir).unwrap();

    let disk_cache = Arc::new(DiskCache::new(
        &cache_dir,
        1024 * 1024 * 100,
        runtime.handle(),
        PreprocessorCacheModeConfig::default(),
        CacheMode::ReadWrite,
        vec![],
    ));

    let remote_l1 = Arc::new(InMemoryStorage::new());
    let remote_l2 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::new(vec![
        disk_cache.clone() as Arc<dyn Storage>,
        remote_l1.clone() as Arc<dyn Storage>,
        remote_l2.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        // Write through multi-level should go to all levels
        {
            let entry = CacheWrite::default();
            storage.put("write_test_key", entry).await.unwrap();
        }

        // Give async writes time to complete
        sleep(Duration::from_millis(200)).await;

        // Verify disk cache has it
        match disk_cache.get("write_test_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - written to disk synchronously
            }
            _ => panic!("Disk cache should have data after put"),
        }

        // Verify both remote caches have it
        match remote_l1.get("write_test_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - written to L1 asynchronously
            }
            _ => panic!("Remote L1 should have data after put"),
        }

        match remote_l2.get("write_test_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - written to L2 asynchronously
            }
            _ => panic!("Remote L2 should have data after put"),
        }
    });
}

#[test]
fn test_remote_to_remote_backfill() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // Create three in-memory "remote" caches to simulate:
    // L0: Memcached (fast, small)
    // L1: Redis (medium, medium)
    // L2: S3 (slow, large)
    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(InMemoryStorage::new());
    let cache_l2 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::new(vec![
        cache_l0.clone() as Arc<dyn Storage>,
        cache_l1.clone() as Arc<dyn Storage>,
        cache_l2.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        // Simulate cache miss at L0 and L1, hit at L2 (typical scenario)
        {
            let entry = CacheWrite::default();
            cache_l2.put("remote_key", entry).await.unwrap();
        }

        // Verify L0 and L1 are empty (cache misses at those levels)
        match cache_l0.get("remote_key").await.unwrap() {
            Cache::Miss => {}
            _ => panic!("L0 should be empty initially"),
        }
        match cache_l1.get("remote_key").await.unwrap() {
            Cache::Miss => {}
            _ => panic!("L1 should be empty initially"),
        }

        // Read through multi-level storage - should hit L2 and backfill to L0 and L1
        match storage.get("remote_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - found at L2
            }
            _ => panic!("Expected cache hit at L2"),
        }

        // Give background backfill tasks time to complete
        // Multiple levels means multiple concurrent spawn tasks
        sleep(Duration::from_millis(300)).await;

        // Verify L0 was backfilled from L2 (through L1)
        match cache_l0.get("remote_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - backfilled from L2 via L1
            }
            _ => panic!("L0 should be backfilled from L2"),
        }

        // Verify L1 was backfilled from L2
        match cache_l1.get("remote_key").await.unwrap() {
            Cache::Hit(_) => {
                // Expected - backfilled from L2
            }
            _ => panic!("L1 should be backfilled from L2"),
        }
    });
}

#[test]
#[serial_test::serial(multilevel_env)]
fn test_config_validation_invalid_level_name() {
    // Test that invalid level names are rejected
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // Set invalid level name
    let result = temp_env::with_vars(
        [
            ("SCCACHE_MULTILEVEL_CHAIN", Some("disk,invalid_backend,s3")),
            ("SCCACHE_DIR", Some("/tmp/test-cache")),
        ],
        || {
            let config = Config::load().unwrap();
            MultiLevelStorage::from_config(&config, runtime.handle())
        },
    );

    let err = result
        .err()
        .expect("invalid level must be rejected")
        .to_string();
    assert_eq!(err, "Unknown cache level: 'invalid_backend'");
}

#[test]
fn test_config_validation_empty_levels() {
    // Test that empty levels list is handled
    let storage = MultiLevelStorage::new(vec![]);

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    runtime.block_on(async {
        // Get should return miss (no levels to check)
        match storage.get("test_key").await.unwrap() {
            Cache::Miss => {} // Expected
            _ => panic!("Empty levels should always miss"),
        }
    });
}

#[test]
fn test_config_validation_single_level() {
    // Test that single level works (passthrough mode)
    let cache = Arc::new(InMemoryStorage::new());
    let storage = MultiLevelStorage::new(vec![cache.clone() as Arc<dyn Storage>]);

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    runtime.block_on(async {
        let entry = CacheWrite::default();
        storage.put("single_key", entry).await.unwrap();

        match storage.get("single_key").await.unwrap() {
            Cache::Hit(_) => {} // Expected
            _ => panic!("Single level should work as passthrough"),
        }

        // Should not backfill since only one level
        match cache.get("single_key").await.unwrap() {
            Cache::Hit(_) => {} // Expected - data is there
            _ => panic!("Data should be in the single level"),
        }
    });
}

#[test]
#[serial_test::serial(multilevel_env)]
fn test_config_level_not_configured() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // Set level without configuration
    let result = temp_env::with_vars(
        [
            ("SCCACHE_MULTILEVEL_CHAIN", Some("redis")),
            // Don't set SCCACHE_REDIS_ENDPOINT
            ("SCCACHE_REDIS", None),
            ("SCCACHE_REDIS_ENDPOINT", None),
        ],
        || {
            let config = Config::load().unwrap();
            MultiLevelStorage::from_config(&config, runtime.handle())
        },
    );

    let err = result
        .err()
        .expect("unconfigured level must be rejected")
        .to_string();
    #[cfg(feature = "redis")]
    assert_eq!(
        err,
        "Cache level 'redis' specified in SCCACHE_MULTILEVEL_CHAIN but not configured (missing environment variables)"
    );
    #[cfg(not(feature = "redis"))]
    assert_eq!(err, "Cache level 'redis' requires the 'redis' feature");
}

#[test]
fn test_concurrent_reads() {
    // Test multiple simultaneous reads to different levels
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(InMemoryStorage::new());
    let cache_l2 = Arc::new(InMemoryStorage::new());

    let storage = Arc::new(MultiLevelStorage::new(vec![
        cache_l0.clone() as Arc<dyn Storage>,
        cache_l1.clone() as Arc<dyn Storage>,
        cache_l2.clone() as Arc<dyn Storage>,
    ]));

    runtime.block_on(async {
        // Populate different keys at different levels
        cache_l0.put("key_l0", CacheWrite::default()).await.unwrap();
        cache_l1.put("key_l1", CacheWrite::default()).await.unwrap();
        cache_l2.put("key_l2", CacheWrite::default()).await.unwrap();

        // Concurrent reads
        let storage1 = Arc::clone(&storage);
        let storage2 = Arc::clone(&storage);
        let storage3 = Arc::clone(&storage);

        let (r1, r2, r3) = tokio::join!(
            async move { storage1.get("key_l0").await },
            async move { storage2.get("key_l1").await },
            async move { storage3.get("key_l2").await },
        );

        // All should hit
        assert!(matches!(r1.unwrap(), Cache::Hit(_)));
        assert!(matches!(r2.unwrap(), Cache::Hit(_)));
        assert!(matches!(r3.unwrap(), Cache::Hit(_)));
    });
}

#[test]
fn test_concurrent_write_and_read() {
    // Test concurrent writes and reads to same key
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(InMemoryStorage::new());

    let storage = Arc::new(MultiLevelStorage::new(vec![
        cache_l0.clone() as Arc<dyn Storage>,
        cache_l1.clone() as Arc<dyn Storage>,
    ]));

    runtime.block_on(async {
        let storage_write = Arc::clone(&storage);
        let storage_read = Arc::clone(&storage);

        // Concurrent write and read
        let write_task = tokio::spawn(async move {
            storage_write
                .put("concurrent_key", CacheWrite::default())
                .await
        });

        let read_task = tokio::spawn(async move {
            sleep(Duration::from_millis(10)).await;
            storage_read.get("concurrent_key").await
        });

        let (write_result, read_result) = tokio::join!(write_task, read_task);

        // Write should succeed
        write_result.unwrap().unwrap();

        // Read might miss or hit depending on timing (both are valid)
        match read_result.unwrap().unwrap() {
            Cache::Hit(_) | Cache::Miss => {} // Both valid
            _ => panic!("Unexpected cache result"),
        }
    });
}

#[test]
fn test_large_data_handling() {
    // Test with large cache entries
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::new(vec![
        cache_l0.clone() as Arc<dyn Storage>,
        cache_l1.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        // Create large entry (1MB of data)
        let mut entry = CacheWrite::new();
        let large_data = vec![0xAB; 1024 * 1024]; // 1MB of data
        entry.put_stdout(&large_data).unwrap();
        cache_l1.put("large_key", entry).await.unwrap();

        // Read through multi-level - should hit at L1
        match storage.get("large_key").await.unwrap() {
            Cache::Hit(_) => {}
            _ => panic!("Should hit at L1"),
        }

        // Wait for backfill
        sleep(Duration::from_millis(200)).await;

        // Verify L0 was backfilled
        match cache_l0.get("large_key").await.unwrap() {
            Cache::Hit(_) => {} // Expected
            _ => panic!("L0 should have backfilled data from L1"),
        }
    });
}

#[test]
fn test_storage_trait_methods() {
    // Test Storage trait methods: check(), location(), current_size(), max_size()
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::new(vec![
        cache_l0 as Arc<dyn Storage>,
        cache_l1 as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        // Test check() - should return ReadWrite
        match storage.check().await.unwrap() {
            CacheMode::ReadWrite => {} // Expected
            _ => panic!("Expected ReadWrite mode"),
        }

        // Test location() - should return multi-level description
        let location = storage.location();
        assert!(
            location.contains("Multi-level"),
            "Location should mention Multi-level: {}",
            location
        );

        // Test current_size() - should return None or Some
        let _ = storage.current_size().await.unwrap();

        // Test max_size() - should return None or Some
        let _ = storage.max_size().await.unwrap();
    });
}

#[test]
fn test_all_levels_fail_on_put() {
    // Test behavior when all storage levels fail on write
    // In multi-level design, put() succeeds if ANY level succeeds
    // Even if all fail, it should not panic
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // Create ReadOnly storages that will reject writes
    let cache_l0 = Arc::new(ReadOnlyStorage(Arc::new(InMemoryStorage::new())));
    let cache_l1 = Arc::new(ReadOnlyStorage(Arc::new(InMemoryStorage::new())));

    let storage = MultiLevelStorage::new(vec![
        cache_l0 as Arc<dyn Storage>,
        cache_l1 as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        let entry = CacheWrite::new();

        // put() should complete without panic even when all levels fail
        // (writes to L0 are synchronous, L1+ are async background)
        let result = storage.put("fail_key", entry).await;

        assert!(result.is_ok(), "Put should succeed with read-only levels");
    });
}

#[test]
fn test_preprocessor_cache_mode() {
    // Test preprocessor_cache_mode_config() returns first level's config
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let tempdir = TempBuilder::new()
        .prefix("sccache_test_preprocessor_")
        .tempdir()
        .unwrap();
    let cache_dir = tempdir.path().join("cache");
    fs::create_dir(&cache_dir).unwrap();

    let preprocessor_config = PreprocessorCacheModeConfig {
        use_preprocessor_cache_mode: true,
        ..Default::default()
    };

    let disk_cache = Arc::new(DiskCache::new(
        &cache_dir,
        1024 * 1024 * 100,
        runtime.handle(),
        preprocessor_config,
        CacheMode::ReadWrite,
        vec![],
    ));

    let cache_l1 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::new(vec![
        disk_cache as Arc<dyn Storage>,
        cache_l1 as Arc<dyn Storage>,
    ]);

    // Should return first level's config
    let config = storage.preprocessor_cache_mode_config();
    assert!(config.use_preprocessor_cache_mode);
}

#[test]
fn test_empty_levels_new() {
    // Edge case: creating MultiLevelStorage with empty vec
    // This is allowed but from_config prevents it
    let storage = MultiLevelStorage::new(vec![]);

    // Should have zero levels
    assert_eq!(storage.levels.len(), 0);

    // location() should still work
    let location = storage.location();
    assert!(location.contains("0"));
}

#[test]
fn test_preprocessor_cache_methods() {
    // Test get_preprocessor_cache_entry and put_preprocessor_cache_entry
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let tempdir = TempBuilder::new()
        .prefix("sccache_test_prep_")
        .tempdir()
        .unwrap();
    let cache_dir = tempdir.path().join("cache");
    fs::create_dir(&cache_dir).unwrap();

    let disk_cache = Arc::new(DiskCache::new(
        &cache_dir,
        1024 * 1024 * 100,
        runtime.handle(),
        PreprocessorCacheModeConfig::default(),
        CacheMode::ReadWrite,
        vec![],
    ));

    let storage = MultiLevelStorage::new(vec![disk_cache as Arc<dyn Storage>]);

    runtime.block_on(async {
        // Test get_preprocessor_cache_entry - should return None for non-existent key
        let result = storage.get_preprocessor_cache_entry("test_key").await;
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());

        // Test put_preprocessor_cache_entry
        let entry = PreprocessorCacheEntry::default();
        let result = storage
            .put_preprocessor_cache_entry("test_key", entry)
            .await;
        assert!(result.is_ok());
    });
}

#[test]
fn test_readonly_level_in_check() {
    // Test that check() properly detects read-only levels
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let tempdir = TempBuilder::new()
        .prefix("sccache_test_ro_")
        .tempdir()
        .unwrap();
    let cache_dir = tempdir.path().join("cache");
    fs::create_dir(&cache_dir).unwrap();

    let disk_cache = DiskCache::new(
        &cache_dir,
        1024 * 1024 * 100,
        runtime.handle(),
        PreprocessorCacheModeConfig::default(),
        CacheMode::ReadWrite,
        vec![],
    );

    // Wrap in ReadOnly
    let ro_cache = Arc::new(ReadOnlyStorage(Arc::new(disk_cache)));

    let storage = MultiLevelStorage::new(vec![ro_cache as Arc<dyn Storage>]);

    runtime.block_on(async {
        // check() should detect read-only mode
        match storage.check().await.unwrap() {
            CacheMode::ReadOnly => {} // Expected
            _ => panic!("Should detect read-only mode"),
        }
    });
}

#[test]
fn test_mixed_readonly_chain_is_readwrite_in_check() {
    // A chain that contains a writable level must report ReadWrite even
    // when other levels are read-only: put() skips read-only levels, so a
    // read-only remote behind a writable local disk (the documented
    // "read-only fallback" topology) must not demote the whole cache to
    // read-only. Regression test for #2773.
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Writable L0, read-only L1
    let rw_l0 = Arc::new(InMemoryStorage::new());
    let ro_l1 = Arc::new(ReadOnlyStorage(Arc::new(InMemoryStorage::new())));
    let storage =
        MultiLevelStorage::new(vec![rw_l0 as Arc<dyn Storage>, ro_l1 as Arc<dyn Storage>]);
    runtime.block_on(async {
        match storage.check().await.unwrap() {
            CacheMode::ReadWrite => {} // Expected
            _ => panic!("Writable L0 + read-only L1 should be ReadWrite"),
        }
    });

    // Read-only L0, writable L1: still writable (put() skips L0)
    let ro_l0 = Arc::new(ReadOnlyStorage(Arc::new(InMemoryStorage::new())));
    let rw_l1 = Arc::new(InMemoryStorage::new());
    let storage =
        MultiLevelStorage::new(vec![ro_l0 as Arc<dyn Storage>, rw_l1 as Arc<dyn Storage>]);
    runtime.block_on(async {
        match storage.check().await.unwrap() {
            CacheMode::ReadWrite => {} // Expected
            _ => panic!("Read-only L0 + writable L1 should be ReadWrite"),
        }
    });
}

struct CheckFailingStorage;

#[async_trait]
impl CacheStorage for CheckFailingStorage {
    async fn get(&self, _key: &str) -> Result<Cache> {
        Err(anyhow!("intentional check failure"))
    }

    async fn put(&self, _key: &str, _entry: CacheWrite) -> Result<Duration> {
        Err(anyhow!("intentional check failure"))
    }

    async fn check(&self) -> Result<CacheMode> {
        Err(anyhow!("intentional check failure"))
    }

    async fn get_raw(&self, _key: &str) -> Result<Option<Bytes>> {
        Err(anyhow!("intentional raw read failure"))
    }

    fn location(&self) -> String {
        "CheckFailingStorage".to_owned()
    }

    async fn current_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    async fn max_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }
}

#[async_trait]
impl PreprocessorCacheStorage for CheckFailingStorage {}

#[test]
fn test_unavailable_l1_does_not_block_healthy_l0() {
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(CheckFailingStorage);
    let storage = MultiLevelStorage::new(vec![l0 as Arc<dyn Storage>, l1 as Arc<dyn Storage>]);

    runtime.block_on(async {
        assert!(matches!(
            storage.check().await.unwrap(),
            CacheMode::ReadWrite
        ));
    });
}

#[test]
fn test_unavailable_l1_keeps_readonly_l0_chain_potentially_writable() {
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let l0 = Arc::new(ReadOnlyStorage(Arc::new(InMemoryStorage::new())));
    let l1 = Arc::new(CheckFailingStorage);
    let storage = MultiLevelStorage::new(vec![l0 as Arc<dyn Storage>, l1 as Arc<dyn Storage>]);

    runtime.block_on(async {
        assert!(matches!(
            storage.check().await.unwrap(),
            CacheMode::ReadWrite
        ));
    });
}

#[test]
fn test_unavailable_l1_remains_fatal_with_all_write_policy() {
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(CheckFailingStorage);
    let storage = MultiLevelStorage::with_write_error_policy(
        vec![l0 as Arc<dyn Storage>, l1 as Arc<dyn Storage>],
        WriteErrorPolicy::All,
    );

    runtime.block_on(async {
        assert!(storage.check().await.is_err());
    });
}

#[test]
fn test_unavailable_l0_is_tolerated_with_ignore_write_policy() {
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let l0 = Arc::new(CheckFailingStorage);
    let storage = MultiLevelStorage::with_write_error_policy(
        vec![l0 as Arc<dyn Storage>],
        WriteErrorPolicy::Ignore,
    );

    runtime.block_on(async {
        assert!(matches!(
            storage.check().await.unwrap(),
            CacheMode::ReadWrite
        ));
    });
}

#[test]
fn test_unavailable_l0_remains_fatal() {
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let l0 = Arc::new(CheckFailingStorage);
    let l1 = Arc::new(InMemoryStorage::new());
    let storage = MultiLevelStorage::new(vec![l0 as Arc<dyn Storage>, l1 as Arc<dyn Storage>]);

    runtime.block_on(async {
        assert!(storage.check().await.is_err());
    });
}

#[test]
fn test_all_readonly_chain_is_readonly_in_check() {
    // Only a chain in which EVERY level is read-only is itself read-only.
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let ro_l0 = Arc::new(ReadOnlyStorage(Arc::new(InMemoryStorage::new())));
    let ro_l1 = Arc::new(ReadOnlyStorage(Arc::new(InMemoryStorage::new())));
    let storage =
        MultiLevelStorage::new(vec![ro_l0 as Arc<dyn Storage>, ro_l1 as Arc<dyn Storage>]);
    runtime.block_on(async {
        match storage.check().await.unwrap() {
            CacheMode::ReadOnly => {} // Expected
            _ => panic!("All read-only levels should be ReadOnly"),
        }
    });
}

#[test]
fn test_sequential_read_order() {
    // Test that reads happen sequentially (L0, L1, L2, ...), not in parallel
    // This verifies the documented behavior: "check multiple storage backends in sequence"
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Create three storage levels with access tracking
    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(InMemoryStorage::new());
    let l2 = Arc::new(InMemoryStorage::new());

    let l0_log = l0.get_access_log();
    let l1_log = l1.get_access_log();
    let l2_log = l2.get_access_log();
    let l1_raw_log = l1.get_raw_access_log();
    let l2_raw_log = l2.get_raw_access_log();

    // Put data only in L2 (slowest level)
    let key = "test_key_12345678901234567890";
    runtime.block_on(async {
        let mut entry = CacheWrite::default();
        entry.put_stdout(b"test data").unwrap();
        l2.put(key, entry).await.unwrap();
    });

    let storage = MultiLevelStorage::new(vec![
        l0 as Arc<dyn Storage>,
        l1 as Arc<dyn Storage>,
        l2 as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        let result = storage.get(key).await.unwrap();

        assert!(matches!(result, Cache::Hit(_)));

        // Check that all three levels were accessed in order
        let l0_accesses = l0_log.lock().await;
        let l1_accesses = l1_log.lock().await;
        let l2_accesses = l2_log.lock().await;

        // L0 still uses get(); raw-capable lower levels use one get_raw() to
        // both parse and backfill the hit.
        assert_eq!(l0_accesses.len(), 1, "L0 should be checked first");
        assert_eq!(l1_accesses.len(), 0, "L1 should use raw lookup");
        assert_eq!(l2_accesses.len(), 1, "L2 should contain setup put only");
        assert_eq!(
            l1_raw_log.lock().await.as_slice(),
            &[format!("get_raw:{}", key)]
        );
        assert_eq!(
            l2_raw_log.lock().await.as_slice(),
            &[format!("get_raw:{}", key)]
        );

        assert_eq!(l0_accesses[0], format!("get:{}", key));
        assert_eq!(l2_accesses[0], format!("put:{}", key)); // from setup
    });
}

#[test]
fn test_read_stops_at_first_hit_not_parallel() {
    // Test that when L1 has data, L2 is NEVER accessed (proving sequential not parallel)
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(InMemoryStorage::new());
    let l2 = Arc::new(InMemoryStorage::new());

    let l0_log = l0.get_access_log();
    let l1_log = l1.get_access_log();
    let l2_log = l2.get_access_log();
    let l1_raw_log = l1.get_raw_access_log();

    let key = "test_key_early_hit_1234567890ab";

    // Put data in L1
    runtime.block_on(async {
        let mut entry = CacheWrite::default();
        entry.put_stdout(b"L1 data").unwrap();
        l1.put(key, entry).await.unwrap();
    });

    let storage = MultiLevelStorage::new(vec![
        l0 as Arc<dyn Storage>,
        l1 as Arc<dyn Storage>,
        l2 as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        let result = storage.get(key).await.unwrap();

        assert!(matches!(result, Cache::Hit(_)));

        // Verify L0 and L1 were accessed, but L2 was NOT
        let l0_accesses = l0_log.lock().await;
        let l1_accesses = l1_log.lock().await;
        let l2_accesses = l2_log.lock().await;

        assert_eq!(l0_accesses.len(), 1, "L0 should be checked first");
        assert_eq!(
            l1_accesses.len(),
            1,
            "L1: put (setup); lookup uses raw access"
        );
        assert_eq!(
            l1_raw_log.lock().await.as_slice(),
            &[format!("get_raw:{}", key)]
        );
        assert_eq!(
            l2_accesses.len(),
            0,
            "L2 should NOT be checked (sequential read stops at first hit)"
        );
    });
}

/// Storage mock that always fails on write (for testing error handling).
///
/// Unlike ReadOnlyStorage (which is a valid mode), this returns actual errors
/// to simulate real failure scenarios like disk full, network errors, etc.
struct FailingStorage;

#[async_trait]
impl CacheStorage for FailingStorage {
    async fn get(&self, _key: &str) -> Result<Cache> {
        Ok(Cache::Miss)
    }

    async fn put(&self, _key: &str, _entry: CacheWrite) -> Result<Duration> {
        Err(anyhow!("Intentional failure for testing"))
    }

    async fn put_raw(&self, _key: &str, _entry: Bytes) -> Result<Duration> {
        Err(anyhow!("Intentional failure for testing"))
    }

    async fn check(&self) -> Result<CacheMode> {
        Ok(CacheMode::ReadWrite) // It's RW but fails on put
    }

    fn location(&self) -> String {
        "FailingStorage".to_string()
    }

    async fn current_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    async fn max_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }
}

#[async_trait]
impl PreprocessorCacheStorage for FailingStorage {
    fn preprocessor_cache_mode_config(&self) -> PreprocessorCacheModeConfig {
        PreprocessorCacheModeConfig::default()
    }

    async fn get_preprocessor_cache_entry(
        &self,
        _key: &str,
    ) -> Result<Option<Box<dyn crate::lru_disk_cache::ReadSeek>>> {
        Err(anyhow!("Intentional failure for testing"))
    }

    async fn put_preprocessor_cache_entry(
        &self,
        _key: &str,
        _entry: PreprocessorCacheEntry,
    ) -> Result<()> {
        Err(anyhow!("Intentional failure for testing"))
    }
}

#[test]
fn test_put_mode_ignore() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // All levels fail with actual errors
    let cache_l0 = Arc::new(FailingStorage);
    let cache_l1 = Arc::new(FailingStorage);

    let storage = MultiLevelStorage::with_write_error_policy(
        vec![cache_l0 as Arc<dyn Storage>, cache_l1 as Arc<dyn Storage>],
        WriteErrorPolicy::Ignore,
    );

    runtime.block_on(async {
        let entry = CacheWrite::new();
        let result = storage.put("test_key", entry).await;

        assert!(
            result.is_ok(),
            "WriteErrorPolicy::Ignore should never fail, even when all levels error"
        );
    });
}

#[test]
fn test_put_mode_l0_fails_on_error() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // L0 fails with actual error, L1 succeeds
    let cache_l0 = Arc::new(FailingStorage);
    let cache_l1 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::with_write_error_policy(
        vec![cache_l0 as Arc<dyn Storage>, cache_l1 as Arc<dyn Storage>],
        WriteErrorPolicy::L0,
    );

    runtime.block_on(async {
        let entry = CacheWrite::new();
        let result = storage.put("test_key", entry).await;

        assert!(
            result.is_err(),
            "WriteErrorPolicy::L0 should fail when L0 write fails"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Intentional") || err_msg.contains("put_raw not implemented"),
            "Expected failure message, got: {}",
            err_msg
        );
    });
}

#[test]
fn test_put_mode_l0_succeeds_if_l0_ok() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // L0 succeeds, L1 fails (shouldn't matter in L0 mode)
    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(FailingStorage);

    let storage = MultiLevelStorage::with_write_error_policy(
        vec![cache_l0 as Arc<dyn Storage>, cache_l1 as Arc<dyn Storage>],
        WriteErrorPolicy::L0,
    );

    runtime.block_on(async {
        let entry = CacheWrite::new();
        let result = storage.put("test_key", entry).await;

        assert!(
            result.is_ok(),
            "WriteErrorPolicy::L0 should succeed when L0 succeeds, even if L1+ fails"
        );
    });
}

#[test]
fn test_put_mode_all_fails_on_any_error() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // L0 succeeds, L1 fails
    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(FailingStorage);

    let storage = MultiLevelStorage::with_write_error_policy(
        vec![cache_l0 as Arc<dyn Storage>, cache_l1 as Arc<dyn Storage>],
        WriteErrorPolicy::All,
    );

    runtime.block_on(async {
        let entry = CacheWrite::new();
        let result = storage.put("test_key", entry).await;

        // Give background L1 task time to complete and report failure
        sleep(Duration::from_millis(100)).await;

        assert!(
            result.is_err(),
            "WriteErrorPolicy::All should fail when any RW level fails"
        );
    });
}

#[test]
fn test_put_mode_all_succeeds_when_all_ok() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // Both levels succeed
    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::with_write_error_policy(
        vec![
            cache_l0.clone() as Arc<dyn Storage>,
            cache_l1.clone() as Arc<dyn Storage>,
        ],
        WriteErrorPolicy::All,
    );

    runtime.block_on(async {
        let entry = CacheWrite::new();
        let result = storage.put("test_key", entry).await;

        // Give background tasks time to complete
        sleep(Duration::from_millis(100)).await;

        assert!(
            result.is_ok(),
            "WriteErrorPolicy::All should succeed when all levels succeed"
        );

        // Verify both levels have the data
        assert!(matches!(
            cache_l0.get("test_key").await.unwrap(),
            Cache::Hit(_)
        ));
        assert!(matches!(
            cache_l1.get("test_key").await.unwrap(),
            Cache::Hit(_)
        ));
    });
}

#[test]
fn test_put_mode_all_skips_readonly() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    // L0 writable, L1 read-only (should be skipped), L2 writable
    let cache_l0 = Arc::new(InMemoryStorage::new());
    let cache_l1 = Arc::new(ReadOnlyStorage(Arc::new(InMemoryStorage::new())));
    let cache_l2 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::with_write_error_policy(
        vec![
            cache_l0.clone() as Arc<dyn Storage>,
            cache_l1 as Arc<dyn Storage>,
            cache_l2.clone() as Arc<dyn Storage>,
        ],
        WriteErrorPolicy::All,
    );

    runtime.block_on(async {
        let entry = CacheWrite::new();
        let result = storage.put("test_key", entry).await;

        // Give background tasks time to complete
        sleep(Duration::from_millis(100)).await;

        assert!(
            result.is_ok(),
            "WriteErrorPolicy::All should succeed when read-only levels are skipped"
        );

        // Verify writable levels have the data
        assert!(matches!(
            cache_l0.get("test_key").await.unwrap(),
            Cache::Hit(_)
        ));
        assert!(matches!(
            cache_l2.get("test_key").await.unwrap(),
            Cache::Hit(_)
        ));
    });
}

// A Storage that does NOT override get_raw/put_raw, so it inherits the
// default no-op implementations.  Used to verify that MultiLevelStorage
// correctly skips levels that don't support raw access.
struct NoRawStorage {
    inner: InMemoryStorage,
}

impl NoRawStorage {
    fn new() -> Self {
        Self {
            inner: InMemoryStorage::new(),
        }
    }
}

#[async_trait]
impl CacheStorage for NoRawStorage {
    async fn get(&self, key: &str) -> Result<Cache> {
        self.inner.get(key).await
    }
    async fn put(&self, key: &str, entry: CacheWrite) -> Result<Duration> {
        self.inner.put(key, entry).await
    }
    fn location(&self) -> String {
        "NoRaw".to_string()
    }
    async fn current_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    async fn max_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    // get_raw and put_raw are NOT overridden — they inherit the default
    // no-op implementations from the Storage trait.
}

#[async_trait]
impl PreprocessorCacheStorage for NoRawStorage {}

#[test]
fn test_multilevel_get_raw_finds_first_hit() {
    // Verifies that MultiLevelStorage::get_raw iterates levels in order
    // and returns the bytes from the first level that has them.
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let l0 = Arc::new(InMemoryStorage::new()); // empty
    let l1 = Arc::new(InMemoryStorage::new()); // will hold the entry

    let storage = MultiLevelStorage::new(vec![
        l0.clone() as Arc<dyn Storage>,
        l1.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        l1.put("key", CacheWrite::default()).await.unwrap();

        // L0 has nothing — get_raw on L0 directly returns None.
        assert!(l0.get_raw("key").await.unwrap().is_none());

        // MultiLevelStorage::get_raw should skip L0 and find the entry at L1.
        let raw = storage.get_raw("key").await.unwrap();
        assert!(
            raw.is_some(),
            "expected a hit via MultiLevelStorage::get_raw"
        );

        // The bytes should be parseable as a valid cache entry.
        let bytes = raw.unwrap();
        assert!(
            CacheRead::from(std::io::Cursor::new(bytes.to_vec())).is_ok(),
            "get_raw bytes should be a valid zip archive"
        );

        // A key that exists in neither level should return None.
        assert!(storage.get_raw("missing").await.unwrap().is_none());
    });
}

#[test]
fn test_multilevel_get_raw_backfills_lower_levels() {
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(InMemoryStorage::new());
    let storage = MultiLevelStorage::new(vec![
        l0.clone() as Arc<dyn Storage>,
        l1.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        l1.put("key", CacheWrite::default()).await.unwrap();
        assert!(l0.get_raw("key").await.unwrap().is_none());

        assert!(storage.get_raw("key").await.unwrap().is_some());

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if l0.get_raw("key").await.unwrap().is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("L1 raw hit should backfill L0");
    });
}

#[test]
fn test_multilevel_get_raw_skips_levels_without_raw_support() {
    // Verifies that MultiLevelStorage::get_raw gracefully skips a level
    // that inherits the default no-op get_raw (returns Ok(None)) and
    // continues to the next level.  This is the exact scenario that
    // motivated adding get_raw to MultiLevelStorage: without an explicit
    // implementation, calling get_raw on the MultiLevelStorage itself
    // would always return None even when data is present.
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let l0 = Arc::new(NoRawStorage::new()); // no get_raw support
    let l1 = Arc::new(InMemoryStorage::new()); // has get_raw support

    let storage = MultiLevelStorage::new(vec![
        l0.clone() as Arc<dyn Storage>,
        l1.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        // Put data at L1 (also via L0 which stores via its inner InMemoryStorage,
        // but L0::get_raw returns None so the multilevel must reach L1).
        l1.put("key", CacheWrite::default()).await.unwrap();

        // Confirm L0::get_raw truly returns None (the default).
        assert!(l0.get_raw("key").await.unwrap().is_none());

        // MultiLevelStorage::get_raw should fall through L0 and find the entry at L1.
        let raw = storage.get_raw("key").await.unwrap();
        assert!(
            raw.is_some(),
            "expected hit at L1 after skipping L0 (no raw support)"
        );
    });
}

#[test]
fn test_multilevel_get_raw_records_per_level_stats() {
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(InMemoryStorage::new());
    let storage =
        MultiLevelStorage::new(vec![l0 as Arc<dyn Storage>, l1.clone() as Arc<dyn Storage>]);

    runtime.block_on(async {
        l1.put("hit", CacheWrite::default()).await.unwrap();
        assert!(storage.get_raw("hit").await.unwrap().is_some());
    });

    let stats = storage.stats();
    assert_eq!(stats.0[0].hits, 0);
    assert_eq!(stats.0[0].misses, 1);
    assert_eq!(stats.0[1].hits, 1);
    assert_eq!(stats.0[1].misses, 0);
}

#[test]
fn test_multilevel_get_raw_continues_after_level_error() {
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let l0 = Arc::new(CheckFailingStorage);
    let l1 = Arc::new(InMemoryStorage::new());
    let storage =
        MultiLevelStorage::new(vec![l0 as Arc<dyn Storage>, l1.clone() as Arc<dyn Storage>]);

    runtime.block_on(async {
        l1.put("hit", CacheWrite::default()).await.unwrap();
        assert!(storage.get_raw("hit").await.unwrap().is_some());
    });

    let stats = storage.stats();
    assert_eq!(stats.0[0].hits, 0);
    assert_eq!(stats.0[0].misses, 1);
    assert_eq!(stats.0[1].hits, 1);
    assert_eq!(stats.0[1].misses, 0);
}

#[test]
fn test_multilevel_get_raw_records_all_level_misses() {
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(InMemoryStorage::new());
    let storage = MultiLevelStorage::new(vec![l0 as Arc<dyn Storage>, l1 as Arc<dyn Storage>]);

    runtime.block_on(async {
        assert!(storage.get_raw("missing").await.unwrap().is_none());
    });

    let stats = storage.stats();
    assert_eq!(stats.0[0].hits, 0);
    assert_eq!(stats.0[0].misses, 1);
    assert_eq!(stats.0[1].hits, 0);
    assert_eq!(stats.0[1].misses, 1);
}

#[test]
fn test_multilevel_put_raw_writes_to_all_levels() {
    // Verifies that MultiLevelStorage::put_raw propagates the raw bytes
    // to every level, so a subsequent get_raw on any individual level
    // returns the same bytes.
    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();

    let l0 = Arc::new(InMemoryStorage::new());
    let l1 = Arc::new(InMemoryStorage::new());

    let storage = MultiLevelStorage::new(vec![
        l0.clone() as Arc<dyn Storage>,
        l1.clone() as Arc<dyn Storage>,
    ]);

    runtime.block_on(async {
        // Build raw bytes for a valid (empty) cache entry.
        let raw_bytes: Bytes = CacheWrite::default().finish().unwrap().into();

        storage.put_raw("key", raw_bytes.clone()).await.unwrap();

        // Give background writes time to complete.
        sleep(Duration::from_millis(50)).await;

        // Both levels should now hold identical bytes.
        let from_l0 = l0.get_raw("key").await.unwrap();
        let from_l1 = l1.get_raw("key").await.unwrap();
        assert_eq!(
            from_l0.as_deref(),
            Some(raw_bytes.as_ref()),
            "L0 should have the raw bytes"
        );
        assert_eq!(
            from_l1.as_deref(),
            Some(raw_bytes.as_ref()),
            "L1 should have the raw bytes"
        );
    });
}

// ---------------------------------------------------------------------------
// Per-level backoff (backend_backoff) integration through MultiLevelStorage.
// These cover the chain-level contract: the shared read deadline is split
// per level, a stalled level trips only its own gate, and a healthy local
// level keeps serving while the stalled one is skipped.
// ---------------------------------------------------------------------------

/// A level that answers reads with `Cache::Miss` after a fixed sleep.
struct ChainSlowLevel {
    delay: Duration,
    reads: AtomicU32,
}

impl ChainSlowLevel {
    fn new(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            delay,
            reads: AtomicU32::new(0),
        })
    }

    fn reads(&self) -> u32 {
        self.reads.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl CacheStorage for ChainSlowLevel {
    async fn get(&self, _key: &str) -> Result<Cache> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        sleep(self.delay).await;
        Ok(Cache::Miss)
    }

    async fn get_raw(&self, _key: &str) -> Result<Option<Bytes>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        sleep(self.delay).await;
        Ok(None)
    }

    async fn put(&self, _key: &str, _entry: CacheWrite) -> Result<Duration> {
        Ok(Duration::ZERO)
    }

    fn location(&self) -> String {
        "chain-slow".to_owned()
    }

    async fn current_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    async fn max_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }
}

#[async_trait]
impl PreprocessorCacheStorage for ChainSlowLevel {}

#[test]
fn the_read_deadline_splits_by_levels_left() {
    // The split math, pinned: what is left of the deadline, divided by the
    // levels left. A fast first level leaves nearly everything to the rest;
    // a stalled level holds at most its own share.
    use crate::cache::backend_backoff::level_budget;
    let total = Duration::from_secs(60);
    assert_eq!(
        level_budget(total, Duration::ZERO, 3),
        Duration::from_secs(20)
    );
    assert_eq!(
        level_budget(total, Duration::from_millis(100), 2),
        Duration::from_millis(59_900) / 2
    );
    assert_eq!(level_budget(total, Duration::ZERO, 1), total);
    // The last level always gets everything left.
    assert_eq!(
        level_budget(total, Duration::from_secs(59), 1),
        Duration::from_secs(1)
    );
    // An exhausted deadline budgets zero, never panics.
    assert_eq!(level_budget(total, total, 2), Duration::ZERO);
    // Degenerate levels_left is clamped.
    assert_eq!(level_budget(total, Duration::ZERO, 0), total);
}

#[test]
fn a_fully_stalled_chain_probes_every_level_once_and_misses() {
    // Chain smoke over the wrapped levels: every level is probed in order,
    // the lookup reports a miss, and the stalled level's share is bounded
    // (its 5 s stall cannot stack per level the way an unbounded chain
    // would once the deadline is small enough to matter — the split math
    // above pins that).
    let runtime = RuntimeBuilder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let l0 = ChainSlowLevel::new(Duration::from_millis(30));
    let l1 = ChainSlowLevel::new(Duration::from_millis(30));
    let l2 = ChainSlowLevel::new(Duration::from_secs(5));

    let threshold = 3;
    let cooldown = Duration::from_secs(60);
    let build = |inner: Arc<dyn Storage>| -> Arc<dyn Storage> {
        Arc::new(crate::cache::backend_backoff::BackoffStorage::with_policy(
            inner,
            threshold,
            cooldown,
            crate::cache::backend_backoff::TimeBudget::CallerOwned,
        ))
    };
    let wrapped: Vec<Arc<dyn Storage>> =
        vec![build(l0.clone()), build(l1.clone()), build(l2.clone())];
    let storage = MultiLevelStorage::new(wrapped);

    let start = std::time::Instant::now();
    runtime.block_on(async {
        match storage.get("k").await.unwrap() {
            Cache::Miss => {}
            _ => panic!("a fully-stalled chain reports a miss"),
        }
    });
    let wall = start.elapsed();

    assert_eq!(l0.reads(), 1, "L0 probed once");
    assert_eq!(
        l1.reads(),
        1,
        "L1 probed once — a stalled L0 would have starved it"
    );
    assert_eq!(l2.reads(), 1, "L2 probed once");
    assert!(
        wall >= Duration::from_millis(60),
        "the two fast levels paid their reads: {:?}",
        wall
    );

    // With the process-default 60 s deadline the shares are ≥ 20 s, so the
    // 5 s stall fits inside L2's share: no timeout fires here (the
    // deadline-split math is pinned above; the trip path is covered by the
    // real-timeout test below and the seeded cooldown test under it). The
    // smoke proves the probe contract only.
    let stats = storage.stats();
    assert_eq!(stats.0[2].timeouts, 0);
}

#[test]
fn stats_count_a_timeout_a_miss_and_a_skip_the_same_on_both_read_paths() {
    // The stats contract on both read paths (get and get_raw): a level
    // cut by its budget counts a timeout and never a miss; a level that
    // answered counts a miss and never a timeout; a level the gate
    // skipped counts neither.
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let build = |inner: Arc<dyn Storage>| -> Arc<dyn Storage> {
        Arc::new(crate::cache::backend_backoff::BackoffStorage::with_policy(
            inner,
            60,
            Duration::from_secs(60),
            crate::cache::backend_backoff::TimeBudget::CallerOwned,
        ))
    };

    // L0 stalls past its share on get and get_raw; L1 answers.
    let l0 = ChainSlowLevel::new(Duration::from_secs(5));
    let l1 = ChainCountingLevel::new();
    let storage = MultiLevelStorage::with_total_budget_override(
        vec![build(l0.clone()), build(l1.clone())],
        Duration::from_millis(100),
    );

    runtime.block_on(async {
        // get: L0 is cut at its 50 ms share (a timeout), L1 answers a miss.
        match storage.get("k").await {
            Err(error) if error.is::<crate::cache::backend_backoff::LevelTimedOut>() => {}
            other => panic!(
                "expected the timeout marker, got {:?}",
                other.map(|_| ()).map_err(|e| e.to_string())
            ),
        }
        let stats = storage.stats();
        assert_eq!(stats.0[0].timeouts, 1, "the cut level counts a timeout");
        assert_eq!(
            stats.0[0].misses, 0,
            "a timed-out level is never counted as a miss"
        );
        assert_eq!(stats.0[1].misses, 1, "the answered level counts a miss");
        assert_eq!(stats.0[1].timeouts, 0);

        // get_raw: the same shape on the raw path.
        match storage.get_raw("k").await {
            Err(error) if error.is::<crate::cache::backend_backoff::LevelTimedOut>() => {}
            other => panic!(
                "expected the timeout marker on the raw path, got {:?}",
                other.map(|_| ()).map_err(|e| e.to_string())
            ),
        }
        let stats = storage.stats();
        assert_eq!(stats.0[0].timeouts, 2);
        assert_eq!(stats.0[0].misses, 0);
        assert_eq!(stats.0[1].misses, 2);
        assert_eq!(stats.0[1].timeouts, 0);
    });

    // A clean two-level miss on both paths: one miss per probed level per
    // lookup, no timeout anywhere.
    let storage = MultiLevelStorage::with_total_budget_override(
        vec![
            build(ChainCountingLevel::new()),
            build(ChainCountingLevel::new()),
        ],
        Duration::from_millis(100),
    );
    runtime.block_on(async {
        assert!(matches!(storage.get("k").await, Ok(Cache::Miss)));
        assert!(matches!(storage.get_raw("k").await, Ok(None)));
    });
    let stats = storage.stats();
    for level in &stats.0 {
        assert_eq!(level.misses, 2, "one miss per probed level per lookup");
        assert_eq!(level.timeouts, 0);
    }

    // The skip row: a gate-open level counts neither a miss nor a
    // timeout; the healthy level behind it still counts its misses.
    let build_trip = |inner: Arc<dyn Storage>| -> Arc<dyn Storage> {
        Arc::new(crate::cache::backend_backoff::BackoffStorage::with_policy(
            inner,
            1,
            Duration::from_secs(60),
            crate::cache::backend_backoff::TimeBudget::CallerOwned,
        ))
    };
    let storage = MultiLevelStorage::with_total_budget_override(
        vec![
            build_trip(ChainSlowLevel::new(Duration::from_secs(5))),
            build_trip(ChainCountingLevel::new()),
        ],
        Duration::from_millis(100),
    );
    runtime.block_on(async {
        // The first lookup trips L0's threshold-1 gate with a real cut.
        storage.get("k").await.unwrap_err();
        // The second lookup skips L0 by its open gate.
        storage.get("k").await.unwrap_err();
    });
    let stats = storage.stats();
    assert_eq!(stats.0[0].timeouts, 1);
    assert_eq!(stats.0[0].misses, 0, "a skipped level counts no miss");
    assert_eq!(stats.0[1].misses, 2, "the healthy level answered twice");
}

#[test]
fn a_slow_first_level_exceeds_its_share_trips_its_gate_and_a_healthy_level_serves() {
    // The timeout-driven fallback the two neighbors avoid by design: the
    // first level really outlasts the share the chain cuts it at — the
    // chain's own per-level timer cancels the read, the wrapper's drop
    // guard records the timeout, the gate trips, and the same lookup
    // falls through to the healthy second level. No seeded gate state.
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // The lookup deadline is pinned to 100 ms (the cfg(test) budget
    // override, mirroring the wrapper's timeout_override — the process-wide
    // env read cannot be raced from a test), so the two-level chain assigns
    // L0 a 50 ms share; L0's 5 s stall cannot fit inside it.
    let l0 = ChainSlowLevel::new(Duration::from_secs(5));
    let l1 = ChainCountingLevel::new();
    l1.put_entry("hit_key");

    let build = |inner: Arc<dyn Storage>| -> Arc<dyn Storage> {
        Arc::new(crate::cache::backend_backoff::BackoffStorage::with_policy(
            inner,
            1,
            Duration::from_secs(60),
            crate::cache::backend_backoff::TimeBudget::CallerOwned,
        ))
    };
    let storage = MultiLevelStorage::with_total_budget_override(
        vec![build(l0.clone()), build(l1.clone())],
        Duration::from_millis(100),
    );

    runtime.block_on(async {
        // First lookup: L0 is cut at its 50 ms share by the chain's own
        // timer, the guard records the timeout, the threshold-1 gate trips,
        // and the lookup still falls through to L1, which serves the hit.
        let start = std::time::Instant::now();
        match storage.get("hit_key").await.unwrap() {
            Cache::Hit(_) => {}
            _ => panic!("the healthy level must serve the hit"),
        }
        assert_eq!(l0.reads(), 1, "L0 was probed once");
        assert_eq!(l1.reads.load(Ordering::SeqCst), 1, "L1 served the hit");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "the 50 ms cut must bound L0's wait: {:?}",
            start.elapsed()
        );

        // The gate is open now: the next lookup skips L0 without
        // contacting it, and L1 serves again.
        match storage.get("hit_key").await.unwrap() {
            Cache::Hit(_) => {}
            _ => panic!("the healthy level must keep serving"),
        }
        assert_eq!(l0.reads(), 1, "the tripped gate skipped L0");
        assert_eq!(l1.reads.load(Ordering::SeqCst), 2);

        // A missing key reports the skip marker, never a clean miss.
        match storage.get("missing_key").await {
            Err(error) if error.is::<crate::cache::backend_backoff::LevelSkipped>() => {}
            other => panic!(
                "expected the skip marker, got {:?}",
                other.map(|_| ()).map_err(|e| e.to_string())
            ),
        }
        assert_eq!(l0.reads(), 1, "L0 stayed gated");
    });

    let stats = storage.stats();
    assert_eq!(
        stats.0[0].timeouts, 1,
        "the chain counted L0's real timeout"
    );
    assert_eq!(stats.0[0].hits, 0);
    assert_eq!(
        stats.0[0].misses, 0,
        "the timed-out level is counted once, under timeouts"
    );
    assert_eq!(stats.0[1].hits, 2);
    assert_eq!(
        stats.0[1].misses, 1,
        "the level that answered the missing key counts one miss"
    );
}

#[test]
fn local_hits_keep_serving_while_the_remote_level_is_in_cooldown() {
    // THE multilevel case from the proposal: L0 (local) holds the entry,
    // L1 (remote) has tripped its gate. Lookups must still hit L0, the
    // skipped remote must not be contacted, and a lookup that cannot check
    // L1 reports as a timed-out lookup (the marker), never a clean miss.
    // The gate state is seeded directly: the process-wide read deadline is
    // 60 s by default, so no sleep-based stall inside a unit test can trip
    // a gate through real timeouts.
    let runtime = RuntimeBuilder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let l0 = ChainCountingLevel::new();
    let l1 = ChainCountingLevel::new();
    l0.put_entry("hit_key");

    let build_slow =
        |inner: Arc<dyn Storage>| -> Arc<crate::cache::backend_backoff::BackoffStorage> {
            Arc::new(crate::cache::backend_backoff::BackoffStorage::with_policy(
                inner,
                3,
                Duration::from_secs(60),
                crate::cache::backend_backoff::TimeBudget::CallerOwned,
            ))
        };
    let l1_wrapped = build_slow(l1.clone() as Arc<dyn Storage>);
    // Seed the trip: three consecutive timed-out reads opened L1's gate.
    for _ in 0..3 {
        l1_wrapped
            .gate()
            .record_timed_out(crate::cache::backend_backoff::Admission::Read);
    }
    let wrapped: Vec<Arc<dyn Storage>> =
        vec![build_slow(l0.clone() as Arc<dyn Storage>), l1_wrapped];
    let storage = MultiLevelStorage::new(wrapped);

    runtime.block_on(async {
        // Missing keys: L0 misses, L1 is skipped by its open gate — the
        // lookup reports as a timed-out lookup (marker), never a clean miss.
        for i in 0..3 {
            match storage.get(&format!("missing_{i}")).await {
                Err(error) if error.is::<crate::cache::backend_backoff::LevelSkipped>() => {}
                other => panic!(
                    "expected the skip marker for missing_{i}, got {:?}",
                    other.map(|_| ()).map_err(|e| e.to_string())
                ),
            }
        }
        assert_eq!(
            l1.reads.load(Ordering::SeqCst),
            0,
            "the gated remote was never contacted"
        );

        // A HIT key must be served from L0 instantly, with no probe
        // reaching L1 behind it.
        let start = std::time::Instant::now();
        match storage.get("hit_key").await.unwrap() {
            Cache::Hit(_) => {}
            _ => panic!("L0's hit must still be served"),
        }
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "the hit must not wait behind the gated remote: {:?}",
            start.elapsed()
        );
        assert_eq!(
            l1.reads.load(Ordering::SeqCst),
            0,
            "the skipped remote level was not contacted again"
        );
    });
}

/// Counting level serving in-memory entries (the local tier in the test
/// above).
struct ChainCountingLevel {
    data: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    reads: AtomicU32,
}

impl ChainCountingLevel {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            data: std::sync::Mutex::new(std::collections::HashMap::new()),
            reads: AtomicU32::new(0),
        })
    }

    fn put_entry(&self, key: &str) {
        let entry = CacheWrite::default().finish().unwrap().clone();
        self.data.lock().unwrap().insert(key.to_owned(), entry);
    }
}

#[async_trait]
impl CacheStorage for ChainCountingLevel {
    async fn get(&self, key: &str) -> Result<Cache> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let data = self.data.lock().unwrap();
        match data.get(key) {
            Some(bytes) => match CacheRead::from(std::io::Cursor::new(bytes.clone())) {
                Ok(hit) => Ok(Cache::Hit(hit)),
                Err(_) => Ok(Cache::Miss),
            },
            None => Ok(Cache::Miss),
        }
    }

    async fn put(&self, key: &str, entry: CacheWrite) -> Result<Duration> {
        let data = entry.finish()?;
        self.data
            .lock()
            .unwrap()
            .insert(key.to_owned(), data.clone());
        Ok(Duration::ZERO)
    }

    fn location(&self) -> String {
        "chain-counting".to_owned()
    }

    async fn current_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    async fn max_size(&self) -> Result<Option<u64>> {
        Ok(None)
    }
}

#[async_trait]
impl PreprocessorCacheStorage for ChainCountingLevel {}
