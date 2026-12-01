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

use bytes::Bytes;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;

use crate::cache::disk::DiskCache;
use crate::cache::{Cache, CacheMode, CacheStorage, CacheWrite, Storage};
use crate::cache::{PreprocessorCacheStorage, build_single_cache, gcs_fallback_storage};
use crate::compiler::PreprocessorCacheEntry;
use crate::config::{Config, PreprocessorCacheModeConfig, WriteErrorPolicy};
use crate::errors::*;

/// Increment an atomic stats counter, handling the Option check.
/// Usage: `inc_stat!(optional_stats, field_name, value)`
macro_rules! inc_stat {
    ($stats:expr, $field:ident, $value:expr) => {
        if let Some(s) = $stats {
            s.$field.fetch_add($value, Ordering::Relaxed);
        }
    };
}

/// How one level's read inside a chain lookup ended. A skipped or
/// timed-out level was not actually checked, so it is never counted as
/// a miss; a timeout is counted on the level's stats, a skip on
/// neither side.
enum LevelOutcome<R> {
    /// The level's backoff gate is open: passed over without paying
    /// its timeout.
    Skipped,
    /// The level ran out of its share of the lookup deadline, or
    /// reported its own timeout marker: counted under `timeouts`.
    TimedOut,
    /// The level answered - a hit, a miss, or a fast error. The
    /// lookup probed it, so a miss here is a miss.
    Answered(Result<R>),
}

impl<R> LevelOutcome<R> {
    fn map_answered<T>(self, f: impl FnOnce(R) -> T) -> LevelOutcome<T> {
        match self {
            LevelOutcome::Answered(value) => LevelOutcome::Answered(value.map(f)),
            LevelOutcome::Skipped => LevelOutcome::Skipped,
            LevelOutcome::TimedOut => LevelOutcome::TimedOut,
        }
    }
}

/// Lock-free atomic counters for multi-level cache statistics.
/// Stored directly in MultiLevelStorage to avoid mutex contention.
struct AtomicLevelStats {
    name: String,
    location: String,
    hits: AtomicU64,
    misses: AtomicU64,
    timeouts: AtomicU64,
    writes: AtomicU64,
    write_failures: AtomicU64,
    backfills_from: AtomicU64,
    backfills_to: AtomicU64,
    hit_duration_nanos: AtomicU64,
    write_duration_nanos: AtomicU64,
}

impl AtomicLevelStats {
    fn new(name: String, location: String) -> Self {
        Self {
            name,
            location,
            hits: Default::default(),
            misses: Default::default(),
            timeouts: Default::default(),
            writes: Default::default(),
            write_failures: Default::default(),
            backfills_from: Default::default(),
            backfills_to: Default::default(),
            hit_duration_nanos: Default::default(),
            write_duration_nanos: Default::default(),
        }
    }

    /// Create atomic stats for a specific cache level with formatted name
    fn for_level(idx: usize, storage: &Arc<dyn Storage>) -> Self {
        Self::new(
            format!("L{} ({})", idx, storage.cache_type_name()),
            storage.location(),
        )
    }

    /// Create a Vec of atomic stats from a slice of storage backends
    fn from_levels(levels: &[Arc<dyn Storage>]) -> Vec<Arc<Self>> {
        levels
            .iter()
            .enumerate()
            .map(|(idx, level)| Arc::new(Self::for_level(idx, level)))
            .collect()
    }

    /// Take a consistent snapshot of all stats
    fn snapshot(&self) -> LevelStats {
        LevelStats {
            name: self.name.clone(),
            location: self.location.clone(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            writes: self.writes.load(Ordering::Relaxed),
            write_failures: self.write_failures.load(Ordering::Relaxed),
            backfills_from: self.backfills_from.load(Ordering::Relaxed),
            backfills_to: self.backfills_to.load(Ordering::Relaxed),
            hit_duration: Duration::from_nanos(self.hit_duration_nanos.load(Ordering::Relaxed)),
            write_duration: Duration::from_nanos(self.write_duration_nanos.load(Ordering::Relaxed)),
        }
    }
}

/// Statistics for a single cache level (snapshot for display/serialization).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LevelStats {
    /// Human-readable name of this level (e.g., "L0 (disk)")
    pub name: String,
    /// Detailed location string (e.g., "Local disk: \"/path\"" or "s3, name: bucket, prefix: /p/")
    pub location: String,
    /// Number of cache hits at this level
    pub hits: u64,
    /// Number of cache misses (checked but not found) at this level
    pub misses: u64,
    /// Number of reads at this level that ran out of their time budget
    #[serde(default)]
    pub timeouts: u64,
    /// Number of successful writes to this level
    pub writes: u64,
    /// Number of failed writes to this level
    pub write_failures: u64,
    /// Number of times data from this level was backfilled to faster levels
    pub backfills_from: u64,
    /// Number of times data from slower levels was backfilled to this level
    pub backfills_to: u64,
    /// Total time spent reading hits from this level
    pub hit_duration: Duration,
    /// Total time spent writing to this level
    pub write_duration: Duration,
}

/// Per-level statistics for multi-level cache operation.
///
/// Serializes as a flat JSON array of level stats (no wrapper object).
#[derive(Debug, Clone, Default)]
pub struct MultiLevelStats(pub Vec<LevelStats>);

impl Serialize for MultiLevelStats {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for MultiLevelStats {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Vec::<LevelStats>::deserialize(deserializer).map(MultiLevelStats)
    }
}

impl std::ops::AddAssign for LevelStats {
    fn add_assign(&mut self, rhs: Self) {
        // name and location identify the level — keep lhs values
        self.hits += rhs.hits;
        self.misses += rhs.misses;
        self.timeouts += rhs.timeouts;
        self.writes += rhs.writes;
        self.write_failures += rhs.write_failures;
        self.backfills_from += rhs.backfills_from;
        self.backfills_to += rhs.backfills_to;
        self.hit_duration += rhs.hit_duration;
        self.write_duration += rhs.write_duration;
    }
}

impl std::ops::AddAssign for MultiLevelStats {
    fn add_assign(&mut self, rhs: Self) {
        let mut rhs_iter = rhs.0.into_iter();
        for lhs_level in &mut self.0 {
            if let Some(rhs_level) = rhs_iter.next() {
                *lhs_level += rhs_level;
            }
        }
        // Append any extra levels present only in rhs
        self.0.extend(rhs_iter);
    }
}

impl LevelStats {
    /// Calculate hit rate as a percentage
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total > 0 {
            (self.hits as f64 / total as f64) * 100.0
        } else {
            0.0
        }
    }

    /// Calculate average hit latency in milliseconds
    pub fn avg_hit_latency_ms(&self) -> f64 {
        if self.hits > 0 {
            self.hit_duration.as_secs_f64() * 1000.0 / self.hits as f64
        } else {
            0.0
        }
    }

    /// Calculate average write latency in milliseconds
    pub fn avg_write_latency_ms(&self) -> f64 {
        if self.writes > 0 {
            self.write_duration.as_secs_f64() * 1000.0 / self.writes as f64
        } else {
            0.0
        }
    }

    /// Format stats for human-readable display
    /// Returns a vector of (label, value_with_suffix, suffix_length) tuples
    /// suffix_length is used for width calculations in formatting
    /// Order: hits, misses, rate, writes, failures, backfills, write timing, read timing
    pub fn format_stats(&self) -> Vec<(String, String, usize)> {
        let mut stats = vec![];

        // 1. Hits/Misses/Rate
        stats.push((format!("  {} hits", self.name), self.hits.to_string(), 0));
        stats.push((
            format!("  {} misses", self.name),
            self.misses.to_string(),
            0,
        ));
        stats.push((
            format!("  {} timeouts", self.name),
            self.timeouts.to_string(),
            0,
        ));

        let total_checks = self.hits + self.misses;
        if total_checks > 0 {
            stats.push((
                format!("  {} hit rate", self.name),
                format!("{:.2} %", self.hit_rate()),
                2, // " %" is 2 chars
            ));
        } else {
            stats.push((format!("  {} hit rate", self.name), "-".to_string(), 0));
        }

        // 2. Writes and failures
        stats.push((
            format!("  {} writes", self.name),
            self.writes.to_string(),
            0,
        ));
        stats.push((
            format!("  {} write failures", self.name),
            self.write_failures.to_string(),
            0,
        ));

        // 3. Backfills
        stats.push((
            format!("  {} backfills from", self.name),
            self.backfills_from.to_string(),
            0,
        ));
        stats.push((
            format!("  {} backfills to", self.name),
            self.backfills_to.to_string(),
            0,
        ));

        // 4. Timing stats
        let avg_write_duration = if self.writes > 0 {
            self.write_duration / self.writes as u32
        } else {
            Duration::default()
        };
        stats.push((
            format!("  {} avg cache write", self.name),
            crate::util::fmt_duration_as_secs(&avg_write_duration),
            2, // " s" is 2 chars
        ));

        let avg_read_duration = if self.hits > 0 {
            self.hit_duration / self.hits as u32
        } else {
            Duration::default()
        };
        stats.push((
            format!("  {} avg cache read hit", self.name),
            crate::util::fmt_duration_as_secs(&avg_read_duration),
            2, // " s" is 2 chars
        ));

        stats
    }
}

impl MultiLevelStats {
    /// Format all stats for human-readable display.
    /// Returns a vector of (label, value, suffix_type) tuples.
    pub fn format_stats(&self) -> Vec<(String, String, usize)> {
        let mut result = vec![];

        if self.0.is_empty() {
            return result;
        }

        // Global stats
        result.push((
            "Multi-level cache levels".to_string(),
            self.0.len().to_string(),
            0,
        ));

        // Per-level stats
        for level_stats in &self.0 {
            result.extend(level_stats.format_stats());
        }

        result
    }
}

/// A multi-level cache storage that checks multiple storage backends in order.
///
/// This enables hierarchical caching similar to CPU L1/L2/L3 caches:
/// - Fast, small caches (e.g., disk) are checked first (L0)
/// - Slower, larger caches (e.g., S3) are checked on miss
/// - Cache hits trigger automatic async backfill to faster levels
/// - Writes go to all levels in parallel
///
/// Configure via SCCACHE_MULTILEVEL_CHAIN="disk,redis,s3" environment variable.
/// See docs/MultiLevel.md for details.
pub struct MultiLevelStorage {
    levels: Vec<Arc<dyn Storage>>,
    write_error_policy: WriteErrorPolicy,
    /// Cache mode of each level, resolved once and then reused. `check()` can
    /// be expensive (a remote read plus a write of `.sccache_check`), so it
    /// must not run on every cache write.
    level_modes: Vec<OnceCell<CacheMode>>,
    /// Lock-free atomic statistics per level
    atomic_stats: Vec<Arc<AtomicLevelStats>>,
    /// Base directories for path normalization, propagated to compiler pipeline
    basedirs: Vec<Vec<u8>>,
    /// Test-only: pins the lookup deadline (mirrors the wrapper's
    /// `timeout_override`).
    #[cfg(test)]
    total_budget_override: Option<Duration>,
}

impl MultiLevelStorage {
    /// Collect and deduplicate basedirs from all cache levels.
    fn collect_basedirs(levels: &[Arc<dyn Storage>]) -> Vec<Vec<u8>> {
        let mut seen = Vec::new();
        for level in levels {
            for basedir in level.basedirs() {
                if !seen.contains(basedir) {
                    seen.push(basedir.clone());
                }
            }
        }
        seen
    }

    /// Create a new multi-level storage from a list of storage backends.
    ///
    /// Levels are checked in order (L0, L1, L2, ...) during reads.
    /// All levels receive writes in parallel.
    pub fn new(levels: Vec<Arc<dyn Storage>>) -> Self {
        Self::with_write_error_policy(levels, WriteErrorPolicy::default())
    }

    /// Create a new multi-level storage with explicit write error policy.
    pub fn with_write_error_policy(
        levels: Vec<Arc<dyn Storage>>,
        write_error_policy: WriteErrorPolicy,
    ) -> Self {
        let atomic_stats = AtomicLevelStats::from_levels(&levels);
        let basedirs = Self::collect_basedirs(&levels);
        let level_modes = levels.iter().map(|_| OnceCell::new()).collect();

        MultiLevelStorage {
            levels,
            write_error_policy,
            level_modes,
            atomic_stats,
            basedirs,
            #[cfg(test)]
            total_budget_override: None,
        }
    }

    /// Test-only constructor: the chain with the lookup deadline pinned.
    #[cfg(test)]
    pub(crate) fn with_total_budget_override(
        levels: Vec<Arc<dyn Storage>>,
        total_budget: Duration,
    ) -> Self {
        let mut storage = Self::new(levels);
        storage.total_budget_override = Some(total_budget);
        storage
    }

    /// Get a snapshot of current multi-level cache statistics.
    pub fn stats(&self) -> MultiLevelStats {
        MultiLevelStats(self.atomic_stats.iter().map(|s| s.snapshot()).collect())
    }

    /// The read deadline a lookup splits across its levels.
    fn total_read_budget(&self) -> Duration {
        #[cfg(test)]
        if let Some(budget) = self.total_budget_override {
            return budget;
        }
        crate::cache::backend_backoff::read_timeout()
    }

    /// Run one level's read under its share of the lookup deadline and
    /// classify the outcome. A level cut by the timer - or reporting its
    /// own timeout marker - is counted under `timeouts` and marked
    /// unchecked; a gated level is skipped and marked unchecked; a fast
    /// backend error is an answered read the caller probes. The first
    /// skip or timeout a lookup sees is the error it reports.
    async fn gated_level_read<F, R>(
        &self,
        idx: usize,
        budget: Duration,
        start: Instant,
        make_read: impl FnOnce() -> F,
        unchecked: &mut Option<anyhow::Error>,
    ) -> LevelOutcome<R>
    where
        F: Future<Output = Result<R>>,
    {
        let read = make_read();
        tokio::pin!(read);
        let result = match tokio::time::timeout(budget, read.as_mut()).await {
            Ok(result) => result,
            Err(_) => Err(anyhow::Error::new(
                crate::cache::backend_backoff::LevelTimedOut,
            )),
        };
        match result {
            Ok(answered) => LevelOutcome::Answered(Ok(answered)),
            Err(error) if error.is::<crate::cache::backend_backoff::LevelSkipped>() => {
                debug!(
                    "Cache level {} is in backoff, skipping it for this lookup",
                    idx
                );
                unchecked.get_or_insert_with(|| {
                    anyhow::Error::new(crate::cache::backend_backoff::LevelSkipped)
                });
                LevelOutcome::Skipped
            }
            Err(error) if error.is::<crate::cache::backend_backoff::LevelTimedOut>() => {
                warn!(
                    "Cache level {} timed out after {:?}, trying next level",
                    idx,
                    start.elapsed()
                );
                inc_stat!(self.atomic_stats.get(idx), timeouts, 1);
                unchecked.get_or_insert_with(|| {
                    anyhow::Error::new(crate::cache::backend_backoff::LevelTimedOut)
                });
                LevelOutcome::TimedOut
            }
            // Any other error is the level answering with a fast error:
            // probed, and counted as a miss like any other answer.
            Err(error) => LevelOutcome::Answered(Err(error)),
        }
    }

    /// Create a multi-level storage from configuration.
    ///
    /// Returns None if no levels are configured (SCCACHE_MULTILEVEL_CHAIN not set).
    /// Returns an error if levels are specified but can't be built.
    ///
    /// Each level specified in config.cache_configs.multilevel.chain must have its
    /// corresponding configuration present (e.g., SCCACHE_DIR for disk,
    /// SCCACHE_REDIS_ENDPOINT for redis, etc).
    pub fn from_config(config: &Config, pool: &tokio::runtime::Handle) -> Result<Option<Self>> {
        let ml_config = match config.cache_configs.multilevel.as_ref() {
            Some(cfg) if !cfg.chain.is_empty() => cfg,
            _ => return Ok(None),
        };

        debug!(
            "Configuring multi-level cache with {} levels",
            ml_config.chain.len()
        );

        let levels = &ml_config.chain;
        let write_error_policy = ml_config.write_error_policy;

        let mut storages: Vec<Arc<dyn Storage>> = Vec::new();

        // Build caches in the exact order specified in levels
        for level_name in levels {
            let level_name = level_name.trim();

            if level_name.eq_ignore_ascii_case("disk") {
                // Build disk cache from config
                let disk_config = config.cache_configs.disk.as_ref().ok_or_else(|| {
                    anyhow!("Disk cache specified in levels but not configured (set SCCACHE_DIR)")
                })?;
                let preprocessor_cache_mode_config = disk_config.preprocessor_cache_mode;
                let rw_mode = disk_config.rw_mode.into();
                debug!(
                    "Adding disk cache level with dir {:?}, size {}",
                    disk_config.dir, disk_config.size
                );
                let disk_storage: Arc<dyn Storage> = Arc::new(DiskCache::new(
                    &disk_config.dir,
                    disk_config.size,
                    pool,
                    preprocessor_cache_mode_config,
                    rw_mode,
                    config.basedirs.clone(),
                ));
                storages.push(crate::cache::backend_backoff::BackoffStorage::chain_level(
                    disk_storage,
                ));
                trace!("Added disk cache level");
            } else {
                // Build remote cache - get the appropriate CacheType
                let cache_type = config.cache_configs.cache_type_by_name(level_name)?;
                let cache_type = cache_type.ok_or_else(|| {
                    anyhow!(
                        "Cache level '{}' specified in SCCACHE_MULTILEVEL_CHAIN but not configured (missing environment variables)",
                        level_name
                    )
                })?;
                let storage =
                    build_single_cache(&cache_type, &config.basedirs, config.skip_cache_check)
                        .with_context(|| {
                            format!("Failed to build cache for level '{}'", level_name)
                        })?;
                storages.push(crate::cache::backend_backoff::BackoffStorage::chain_level(
                    storage,
                ));
                trace!("Added cache level: {}", level_name);
                // The fallback bucket is a read-only second level. It is NOT
                // individually gated: its levels share the gate through the
                // chain wrapper the same way the paired single-cache form does
                // (gate on the chain, never on an unprefixed tail level).
                if let Some(fallback) =
                    gcs_fallback_storage(&cache_type, &config.basedirs, config.skip_cache_check)?
                {
                    let fallback =
                        crate::cache::backend_backoff::BackoffStorage::chain_level(fallback);
                    storages.push(fallback);
                    trace!("Added the fallback level of: {}", level_name);
                }
            }
        }

        if storages.is_empty() {
            return Err(anyhow!(
                "Multi-level cache configured with {} levels but none could be built",
                levels.len()
            ));
        }

        debug!(
            "Initialized multi-level storage with {} total levels",
            storages.len()
        );

        Ok(Some(MultiLevelStorage::with_write_error_policy(
            storages,
            write_error_policy,
        )))
    }

    /// Cache mode of level `idx`, probing the level at most once.
    ///
    /// The result is reused for the lifetime of the storage, the same way the
    /// single-backend path resolves its mode once at server startup. A level
    /// whose check fails is treated as writable: the write itself then reports
    /// the error and `write_error_policy` decides what to do with it.
    async fn level_mode(&self, idx: usize) -> CacheMode {
        *self.level_modes[idx]
            .get_or_init(|| async {
                match self.levels[idx].check().await {
                    Ok(mode) => mode,
                    Err(error) => {
                        warn!("Cache level {} check failed: {}; trying writes", idx, error);
                        CacheMode::ReadWrite
                    }
                }
            })
            .await
    }

    /// Helper to write cache entry from raw bytes.
    ///
    /// Used during backfill operations to efficiently copy data between levels.
    async fn write_entry_from_bytes(
        level: &Arc<dyn Storage>,
        key: &str,
        data: &Bytes,
    ) -> Result<()> {
        // Bytes::clone() is a cheap ref-count bump, no data copy
        level.put_raw(key, data.clone()).await?;
        Ok(())
    }

    fn record_read_hit(&self, hit_level: usize, duration: Duration, probed: &[usize]) {
        inc_stat!(self.atomic_stats.get(hit_level), hits, 1);
        inc_stat!(
            self.atomic_stats.get(hit_level),
            hit_duration_nanos,
            duration.as_nanos() as u64
        );
        for miss_idx in probed {
            if *miss_idx < hit_level {
                inc_stat!(self.atomic_stats.get(*miss_idx), misses, 1);
            }
        }
    }

    /// Count a miss on every level this lookup actually probed; a level
    /// skipped by its backoff gate was not checked, so it is not a miss.
    fn record_read_misses(&self, probed: &[usize]) {
        for idx in probed {
            inc_stat!(self.atomic_stats.get(*idx), misses, 1);
        }
    }

    fn backfill_raw_hit(&self, key: &str, raw_bytes: &Bytes, hit_level: usize) {
        if hit_level == 0 {
            return;
        }

        inc_stat!(
            self.atomic_stats.get(hit_level),
            backfills_from,
            hit_level as u64
        );

        for backfill_idx in 0..hit_level {
            let key = key.to_owned();
            let raw_bytes = raw_bytes.clone();
            let level = Arc::clone(&self.levels[backfill_idx]);
            let stats = self.atomic_stats.get(backfill_idx).map(Arc::clone);

            tokio::spawn(async move {
                match Self::write_entry_from_bytes(&level, &key, &raw_bytes).await {
                    Ok(_) => {
                        trace!(
                            "Backfilled cache level {} from level {}",
                            backfill_idx, hit_level
                        );
                        inc_stat!(stats.as_deref(), backfills_to, 1);
                    }
                    Err(error) => {
                        debug!(
                            "Background backfill from level {} to level {} failed: {}",
                            hit_level, backfill_idx, error
                        );
                    }
                }
            });
        }
    }

    /// Whether a check failure on level `idx` must fail the whole storage.
    fn is_required_level(&self, idx: usize) -> bool {
        self.write_error_policy == WriteErrorPolicy::All
            || (idx == 0 && self.write_error_policy == WriteErrorPolicy::L0)
    }

    /// Write to levels starting from `start_idx` asynchronously
    async fn write_remaining_levels_async(&self, key: &str, data: &Bytes, start_idx: usize) {
        for (idx, level) in self.levels.iter().enumerate().skip(start_idx) {
            // Check if level is read-only before spawning task
            if self.level_mode(idx).await == CacheMode::ReadOnly {
                debug!("Level {} is read-only, skipping write", idx);
                continue;
            }

            let data = data.clone();
            let key = key.to_string();
            let level = Arc::clone(level);
            let stats_arc = self.atomic_stats.get(idx).map(Arc::clone);

            tokio::spawn(async move {
                let start = Instant::now();
                match Self::write_entry_from_bytes(&level, &key, &data).await {
                    Ok(_) => {
                        let duration = start.elapsed();
                        trace!("Backfilled cache level {} on write in {:?}", idx, duration);
                        inc_stat!(stats_arc.as_deref(), writes, 1);
                        inc_stat!(
                            stats_arc.as_deref(),
                            write_duration_nanos,
                            duration.as_nanos() as u64
                        );
                    }
                    Err(e) => {
                        debug!("Background write to level {} failed: {}", idx, e);
                        inc_stat!(stats_arc.as_deref(), write_failures, 1);
                    }
                }
            });
        }
    }
}

#[async_trait]
impl CacheStorage for MultiLevelStorage {
    async fn get(&self, key: &str) -> Result<Cache> {
        let total_budget = self.total_read_budget();
        let lookup_start = Instant::now();
        let level_count = self.levels.len();
        let mut probed = Vec::with_capacity(level_count);
        // The first level this lookup could not actually check - a gate
        // skip or a level that outlasted its budget. The lookup then ends
        // as a timed-out lookup, never as a clean miss.
        let mut unchecked = None;

        for (idx, level) in self.levels.iter().enumerate() {
            let levels_left = (level_count - idx) as u32;
            let budget = crate::cache::backend_backoff::level_budget(
                total_budget,
                lookup_start.elapsed(),
                levels_left,
            );
            let start = Instant::now();
            let mut raw_bytes_for_backfill = None;
            let read = if idx > 0 {
                self.gated_level_read(
                    idx,
                    budget,
                    start,
                    || level.get_with_raw(key),
                    &mut unchecked,
                )
                .await
                .map_answered(|(cache, raw_bytes)| {
                    raw_bytes_for_backfill = raw_bytes;
                    cache
                })
            } else {
                self.gated_level_read(idx, budget, start, || level.get(key), &mut unchecked)
                    .await
            };

            match read {
                LevelOutcome::Skipped | LevelOutcome::TimedOut => continue,
                LevelOutcome::Answered(cache_result) => {
                    probed.push(idx);
                    match cache_result {
                        Ok(Cache::Hit(entry)) => {
                            let duration = start.elapsed();
                            debug!("Cache hit at level {} in {:?}", idx, duration);

                            self.record_read_hit(idx, duration, &probed);

                            // Raw bytes obtained above are reused for backfilling;
                            // no second read is needed for a raw-capable level.
                            if let Some(raw_bytes) = raw_bytes_for_backfill {
                                self.backfill_raw_hit(key, &raw_bytes, idx);
                            } else if idx > 0 {
                                debug!(
                                    "Cache backend at level {} does not support get_raw(), skipping backfill",
                                    idx
                                );
                            }

                            return Ok(Cache::Hit(entry));
                        }
                        Ok(Cache::Miss) => {
                            trace!("Cache miss at level {}, trying next level", idx);
                        }
                        Ok(other) => {
                            return Ok(other);
                        }
                        Err(e) => {
                            warn!(
                                "Error checking cache level {}: {}, trying next level",
                                idx, e
                            );
                        }
                    }
                }
            }
        }
        debug!("Cache miss at all levels");

        self.record_read_misses(&probed);

        // A lookup that could not check every level reports the way a
        // timed-out lookup reports (the caller maps the markers to
        // `MissType::TimedOut`), so the stats keep counting the lookups
        // the backend never answered.
        if let Some(error) = unchecked {
            return Err(error);
        }

        Ok(Cache::Miss)
    }

    async fn get_raw(&self, key: &str) -> Result<Option<Bytes>> {
        let total_budget = self.total_read_budget();
        let lookup_start = Instant::now();
        let level_count = self.levels.len();
        let mut probed = Vec::with_capacity(level_count);
        let mut unchecked = None;

        for (idx, level) in self.levels.iter().enumerate() {
            let levels_left = (level_count - idx) as u32;
            let budget = crate::cache::backend_backoff::level_budget(
                total_budget,
                lookup_start.elapsed(),
                levels_left,
            );
            let start = Instant::now();
            let read = self
                .gated_level_read(idx, budget, start, || level.get_raw(key), &mut unchecked)
                .await;

            match read {
                LevelOutcome::Skipped | LevelOutcome::TimedOut => continue,
                LevelOutcome::Answered(read_result) => {
                    probed.push(idx);
                    match read_result {
                        Ok(Some(bytes)) => {
                            self.record_read_hit(idx, start.elapsed(), &probed);
                            self.backfill_raw_hit(key, &bytes, idx);
                            return Ok(Some(bytes));
                        }
                        Ok(None) => {}
                        Err(error) => {
                            warn!(
                                "Error checking cache level {}: {}, trying next level",
                                idx, error
                            );
                        }
                    }
                }
            }
        }

        self.record_read_misses(&probed);
        if let Some(error) = unchecked {
            return Err(error);
        }
        Ok(None)
    }

    async fn put(&self, key: &str, entry: CacheWrite) -> Result<Duration> {
        let data: Bytes = entry.finish()?.into();
        self.put_raw(key, data).await
    }

    async fn put_raw(&self, key: &str, data: Bytes) -> Result<Duration> {
        if self.levels.is_empty() {
            return Err(anyhow!("No cache levels configured"));
        }

        let key_str = key.to_string();

        match self.write_error_policy {
            WriteErrorPolicy::Ignore => {
                // Never fail, log warnings only
                self.write_remaining_levels_async(&key_str, &data, 0).await;
                Ok(Duration::ZERO)
            }

            WriteErrorPolicy::L0 => {
                // Fail only if L0 write fails (unless L0 is read-only)
                if let Some(l0) = self.levels.first() {
                    // Check if L0 is read-only before attempting write
                    if self.level_mode(0).await == CacheMode::ReadOnly {
                        debug!("Level 0 is read-only, skipping L0 write");
                    } else {
                        // Attempt write and propagate errors
                        let start = Instant::now();
                        match Self::write_entry_from_bytes(l0, &key_str, &data).await {
                            Ok(_) => {
                                let duration = start.elapsed();
                                trace!("Stored in cache level 0 in {:?}", duration);
                                inc_stat!(self.atomic_stats.first(), writes, 1);
                                inc_stat!(
                                    self.atomic_stats.first(),
                                    write_duration_nanos,
                                    duration.as_nanos() as u64
                                );
                            }
                            Err(e) => {
                                inc_stat!(self.atomic_stats.first(), write_failures, 1);
                                return Err(e);
                            }
                        }
                    }

                    // Background writes for L1+ (best-effort)
                    self.write_remaining_levels_async(&key_str, &data, 1).await;
                }
                Ok(Duration::ZERO)
            }

            WriteErrorPolicy::All => {
                // Fail if any RW level fails
                use tokio::sync::mpsc;
                let (tx, mut rx) = mpsc::channel(self.levels.len());

                for (idx, level) in self.levels.iter().enumerate() {
                    let data = data.clone();
                    let key_str = key_str.clone();
                    let level = Arc::clone(level);
                    let tx = tx.clone();
                    let stats_arc = self.atomic_stats.get(idx).map(Arc::clone);

                    let write_task = async move {
                        let start = Instant::now();
                        let result = Self::write_entry_from_bytes(&level, &key_str, &data).await;
                        let duration = start.elapsed();
                        (idx, result, duration, stats_arc)
                    };

                    if idx == 0 {
                        // L0 synchronous
                        let (idx, result, duration, stats_arc) = write_task.await;
                        if let Err(e) = result {
                            // Check if read-only before failing
                            if self.level_mode(idx).await != CacheMode::ReadOnly {
                                inc_stat!(stats_arc.as_deref(), write_failures, 1);
                                return Err(anyhow!(
                                    "Failed to write to cache level {}: {}",
                                    idx,
                                    e
                                ));
                            }
                        } else {
                            inc_stat!(stats_arc.as_deref(), writes, 1);
                            inc_stat!(
                                stats_arc.as_deref(),
                                write_duration_nanos,
                                duration.as_nanos() as u64
                            );
                        }
                    } else {
                        // L1+ async
                        tokio::spawn(async move {
                            let result = write_task.await;
                            let _ = tx.send(result).await;
                        });
                    }
                }
                drop(tx);

                // Check async results
                while let Some((idx, result, duration, stats_arc)) = rx.recv().await {
                    if let Err(e) = result {
                        // Check if read-only before failing
                        if self.level_mode(idx).await != CacheMode::ReadOnly {
                            inc_stat!(stats_arc.as_deref(), write_failures, 1);
                            return Err(anyhow!("Failed to write to cache level {}: {}", idx, e));
                        }
                    } else {
                        inc_stat!(stats_arc.as_deref(), writes, 1);
                        inc_stat!(
                            stats_arc.as_deref(),
                            write_duration_nanos,
                            duration.as_nanos() as u64
                        );
                    }
                }

                Ok(Duration::ZERO)
            }
        }
    }

    async fn check(&self) -> Result<CacheMode> {
        // The composite is writable when any level is writable: put()
        // already skips read-only levels on writes, so a read-only level
        // must not demote the whole chain (e.g. a writable local disk in
        // front of a read-only shared remote). Only a chain in which
        // every level is read-only is itself read-only.
        let mut result = CacheMode::ReadOnly;
        if self.levels.is_empty() {
            return Ok(CacheMode::ReadWrite);
        }
        for (idx, level) in self.levels.iter().enumerate() {
            let checked = match self.level_modes[idx].get() {
                Some(mode) => Ok(*mode),
                None => level.check().await,
            };
            // Remember the outcome so that writes don't probe the level again.
            // A failed required level is not recorded: the error is returned
            // and the next check() probes it again.
            match &checked {
                Ok(mode) => {
                    let _ = self.level_modes[idx].set(*mode);
                }
                Err(_) if !self.is_required_level(idx) => {
                    let _ = self.level_modes[idx].set(CacheMode::ReadWrite);
                }
                Err(_) => {}
            }
            match checked {
                Ok(CacheMode::ReadOnly) => {
                    debug!("Cache level {} is read-only", idx);
                }
                Ok(CacheMode::ReadWrite) => {
                    result = CacheMode::ReadWrite;
                    trace!("Cache level {} is read-write", idx);
                }
                Err(error) if self.is_required_level(idx) => {
                    warn!("Error checking required cache level {}: {}", idx, error);
                    return Err(error);
                }
                Err(error) => {
                    // A tolerated check failure must not make the composite
                    // permanently read-only. The level may recover and be
                    // writable later; actual write failures are handled by
                    // write_error_policy.
                    result = CacheMode::ReadWrite;
                    warn!("Cache level {} is unavailable: {}; continuing", idx, error);
                }
            }
        }
        debug!("Multi-level cache mode: {:?}", result);
        Ok(result)
    }

    fn location(&self) -> String {
        format!("Multi-level ({} levels)", self.levels.len())
    }

    async fn current_size(&self) -> Result<Option<u64>> {
        let mut total = 0u64;
        for level in &self.levels {
            if let Some(size) = level.current_size().await? {
                total += size;
            }
        }
        if total > 0 { Ok(Some(total)) } else { Ok(None) }
    }

    async fn max_size(&self) -> Result<Option<u64>> {
        let mut total = 0u64;
        for level in &self.levels {
            if let Some(size) = level.max_size().await? {
                total += size;
            }
        }
        if total > 0 { Ok(Some(total)) } else { Ok(None) }
    }

    fn multilevel_stats(&self) -> Option<crate::cache::multilevel::MultiLevelStats> {
        Some(self.stats())
    }

    fn basedirs(&self) -> &[Vec<u8>] {
        &self.basedirs
    }
}

#[async_trait]
impl PreprocessorCacheStorage for MultiLevelStorage {
    fn preprocessor_cache_mode_config(&self) -> PreprocessorCacheModeConfig {
        self.levels
            .first()
            .map(|level| level.preprocessor_cache_mode_config())
            .unwrap_or_default()
    }

    async fn get_preprocessor_cache_entry(
        &self,
        key: &str,
    ) -> Result<Option<Box<dyn crate::lru_disk_cache::ReadSeek>>> {
        for level in &self.levels {
            if let Some(entry) = level.get_preprocessor_cache_entry(key).await? {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    async fn put_preprocessor_cache_entry(
        &self,
        key: &str,
        preprocessor_cache_entry: PreprocessorCacheEntry,
    ) -> Result<()> {
        // Write preprocessor cache to all levels in parallel (best-effort)
        // Unlike regular cache entries, preprocessor cache writes are not critical
        // and shouldn't fail the compilation
        let futures: Vec<_> = self
            .levels
            .iter()
            .enumerate()
            .map(|(idx, level)| {
                let key = key.to_string();
                let entry = preprocessor_cache_entry.clone();
                let level = Arc::clone(level);

                tokio::spawn(async move {
                    if let Err(e) = level.put_preprocessor_cache_entry(&key, entry).await {
                        warn!(
                            "Failed to write preprocessor cache entry to level {}: {}",
                            idx, e
                        );
                    }
                })
            })
            .collect();

        // Wait for all writes to complete (errors are logged, not propagated)
        futures::future::join_all(futures).await;

        Ok(())
    }
}

#[cfg(test)]
#[path = "multilevel_test.rs"]
mod test;
