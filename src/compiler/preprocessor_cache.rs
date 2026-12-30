// Copyright 2023 Mozilla Foundation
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

//! The preprocessor cache entry is a description of all information needed
//! to cache pre-processor output in C-family languages for a given input file.
//! The current implementation is very much inspired from the "manifest"
//! that `ccache` uses for its "direct mode", though the on-disk format is
//! different.

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
    ffi::{OsStr, OsString},
    fs::Metadata,
    hash::Hash,
    io::Write,
    path::{Path, PathBuf},
    sync::LazyLock,
    time::SystemTime,
};

use anyhow::Context;
use chrono::Datelike;
use serde::{Deserialize, Serialize};

use crate::{
    config::PreprocessorCacheModeConfig,
    util::{
        Digest, HashToDigest, MetadataCtimeExt, TimeMacroFinder, Timestamp, basedir_prefix_len,
        decode_path, encode_path, replace_basedirs, strip_basedirs,
    },
};

use super::Language;
use super::c::hash_arguments;

/// Returns true if `digest` is a lowercase BLAKE3 hex digest as produced by `Digest::finish`.
fn is_valid_result_digest(digest: &str) -> bool {
    digest.len() == blake3::OUT_LEN * 2
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The current format is 1 header byte for the version + bincode encoding
/// of the [`PreprocessorCacheEntry`] struct.
const FORMAT_VERSION: u8 = 3;
const MAX_PREPROCESSOR_CACHE_ENTRIES: usize = 100;
const MAX_PREPROCESSOR_CACHE_FILE_INFO_ENTRIES: usize = 10000;

#[derive(Clone, Deserialize, Serialize, Debug, Default, PartialEq, Eq)]
pub struct PreprocessorCacheEntry {
    /// A counter of the overall number of [`IncludeEntry`] in this
    /// preprocessor cache entry, as an optimization when checking
    /// we're not ballooning in size.
    number_of_entries: usize,
    /// The digest of a result is computed by hashing the output of the
    /// C preprocessor. Entries correspond to the included files during the
    /// preprocessing step.
    results: BTreeMap<String, ResultEntry>,
}

/// The included files of one result.
#[derive(Clone, Deserialize, Serialize, Debug, Default, PartialEq, Eq)]
struct ResultEntry {
    valid_for: ValidFor,
    includes: Vec<IncludeEntry>,
}

/// Which compilations a result may be used for.
///
/// A result is pinned to the tree root of the compilation that recorded it
/// when some of its absolute include paths lie under another basedir: a list
/// of basedirs does not say which other basedir belongs with which tree.
#[derive(Clone, Deserialize, Serialize, Debug, Default, PartialEq, Eq)]
enum ValidFor {
    #[default]
    AnyTree,
    /// A tree root as [`comparable_dir`] spells it.
    Tree(Vec<u8>),
    /// Compilations outside every basedir.
    NoTree,
}

impl ValidFor {
    fn pinned_to(tree_root: Option<&[u8]>) -> Self {
        match tree_root {
            Some(root) => Self::Tree(root.to_owned()),
            None => Self::NoTree,
        }
    }

    fn admits(&self, tree_root: Option<&[u8]>) -> bool {
        match (self, tree_root) {
            (Self::AnyTree, _) => true,
            (Self::Tree(pinned), Some(root)) => pinned == root,
            (Self::NoTree, None) => true,
            _ => false,
        }
    }
}

impl PreprocessorCacheEntry {
    pub fn new() -> Self {
        Default::default()
    }

    /// Tries to deserialize a preprocessor cache entry from `contents`
    pub fn read(contents: &[u8]) -> Result<Self, Error> {
        if contents.is_empty() {
            Ok(Self {
                number_of_entries: 0,
                results: Default::default(),
            })
        } else if contents[0] != FORMAT_VERSION {
            Err(Error::UnknownFormat(contents[0]))
        } else {
            Ok(bincode::deserialize(&contents[1..])?)
        }
    }

    /// Serialize the preprocessor cache entry to `buf`
    pub fn serialize_to(&self, mut buf: impl Write) -> Result<(), Error> {
        // Add the starting byte for version check since `bincode` doesn't
        // support it.
        buf.write_all(&[FORMAT_VERSION])?;
        bincode::serialize_into(buf, self)?;
        Ok(())
    }

    /// Insert the full compilation key and included files for a given source file.
    ///
    /// There can be more than one result at once for a source file if one
    /// or more of the include files has changed but not the source file.
    pub fn add_result(
        &mut self,
        compilation_time_start: SystemTime,
        result_key: &str,
        included_files: impl IntoIterator<Item = (String, PathBuf)>,
        basedirs: &[Vec<u8>],
        tree_root: Option<&Path>,
    ) {
        if self.results.len() > MAX_PREPROCESSOR_CACHE_ENTRIES {
            // Normally, there shouldn't be many result entries in the
            // preprocessor cache entry since new entries are added only if
            // an include file has changed but not the source file, and you
            // typically change source files more often than header files.
            // However, it's certainly possible to imagine cases where the
            // preprocessor cache entry will grow large (for instance,
            // a generated header file that changes for every build), and this
            // must be taken care of since processing an ever growing
            // preprocessor cache entry eventually will take too much time.
            // A good way of solving this would be to maintain the
            // result entries in LRU order and discarding the old ones.
            // An easy way is to throw away all entries when there are too many.
            // Let's do that for now.
            debug!(
                "Too many entries in preprocessor cache entry file ({}/{}), starting over",
                self.results.len(),
                MAX_PREPROCESSOR_CACHE_ENTRIES
            );
            self.results.clear();
            self.number_of_entries = 0;
        }
        let tree_root = match tree_root.map(comparable_dir).transpose() {
            Ok(tree_root) => tree_root,
            Err(e) => {
                debug!("Could not add result key {result_key} to preprocessor cache entry: {e}");
                return;
            }
        };
        let tree_root = tree_root.as_deref();
        let mut pinned = false;
        let includes: Result<Vec<_>, std::io::Error> = included_files
            .into_iter()
            .map(|(digest, path)| {
                let meta = std::fs::symlink_metadata(&path)?;
                let mtime: Option<Timestamp> = meta.modified().ok().map(|t| t.into());
                let ctime = meta.ctime_or_creation().ok();

                let should_cache_time = match (mtime, ctime) {
                    (Some(mtime), Some(ctime)) => {
                        Timestamp::from(compilation_time_start) > mtime.max(ctime)
                    }
                    _ => false,
                };
                let (path, is_pinned) = relativize_include(&path, basedirs, tree_root)?;
                pinned |= is_pinned;
                Ok(IncludeEntry {
                    path,
                    digest,
                    file_size: meta.len(),
                    mtime: if should_cache_time { mtime } else { None },
                    ctime: if should_cache_time { ctime } else { None },
                })
            })
            .collect();
        match includes {
            Ok(includes) => {
                let includes = ResultEntry {
                    valid_for: if pinned {
                        ValidFor::pinned_to(tree_root)
                    } else {
                        ValidFor::AnyTree
                    },
                    includes,
                };
                let new_number_of_entries = includes.includes.len() + self.number_of_entries;
                if new_number_of_entries > MAX_PREPROCESSOR_CACHE_FILE_INFO_ENTRIES {
                    // Rarely, entries can grow large in pathological cases
                    // where many included files change, but the main file
                    // does not. This also puts an upper bound on the number
                    // of entries.
                    debug!(
                        "Too many include entries in preprocessor cache entry file ({}/{}), starting over",
                        new_number_of_entries, MAX_PREPROCESSOR_CACHE_FILE_INFO_ENTRIES
                    );
                    self.results.clear();
                }
                match self.results.entry(result_key.to_string()) {
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        self.number_of_entries -= entry.get().includes.len();
                        self.number_of_entries += includes.includes.len();
                        *entry.get_mut() = includes;
                    }
                    std::collections::btree_map::Entry::Vacant(vacant) => {
                        self.number_of_entries += includes.includes.len();
                        vacant.insert(includes);
                    }
                }
                debug!("Added result key {result_key} to preprocessor cache entry");
            }
            Err(e) => {
                debug!("Could not add result key {result_key} to preprocessor cache entry: {e}");
            }
        }
    }

    /// Returns the digest of the first result whose expected included files
    /// are already on disk and have not changed.
    pub fn lookup_result_digest(
        &self,
        config: PreprocessorCacheModeConfig,
        tree_root: Option<&Path>,
    ) -> Option<String> {
        let comparable_root = match tree_root.map(comparable_dir).transpose() {
            Ok(root) => root,
            Err(e) => {
                debug!("Cannot look up preprocessor cache entry: {e}");
                return None;
            }
        };
        // Check newest result first since it's more likely to match.
        for (digest, result) in self.results.iter().rev() {
            if !is_valid_result_digest(digest) {
                debug!("Ignoring invalid result digest {digest:?} in preprocessor cache entry");
                continue;
            }
            if !result.valid_for.admits(comparable_root.as_deref()) {
                debug!("{digest} was recorded for another tree than this compilation's");
                continue;
            }
            if Self::result_matches(&result.includes, config, tree_root) {
                return Some(digest.clone());
            }
        }
        None
    }

    /// A result matches if all of its include files exist on disk and have not changed.
    fn result_matches(
        includes: &[IncludeEntry],
        config: PreprocessorCacheModeConfig,
        tree_root: Option<&Path>,
    ) -> bool {
        for include in includes {
            let Some(path_buf) = include.path_in(tree_root) else {
                debug!(
                    "{} was recorded relative to a tree and this compilation is in none",
                    Path::new(include.path.as_os_str()).display()
                );
                return false;
            };
            let path: &Path = &path_buf;
            let meta = match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.len() != include.file_size {
                        return false;
                    }
                    meta
                }
                Err(e) => {
                    debug!(
                        "{} is in a preprocessor cache entry but can't be read ({})",
                        path.display(),
                        e
                    );
                    return false;
                }
            };

            if config.file_stat_matches {
                match (include.mtime, include.ctime) {
                    (Some(mtime), Some(ctime)) if config.use_ctime_for_stat => {
                        let mtime_matches = meta.modified().map(Into::into).ok() == Some(mtime);
                        let ctime_matches = meta.ctime_or_creation().ok() == Some(ctime);
                        if mtime_matches && ctime_matches {
                            trace!("mtime+ctime hit for {}", path.display());
                            continue;
                        } else {
                            trace!("mtime+ctime miss for {}", path.display());
                        }
                    }
                    (Some(mtime), None) => {
                        let mtime_matches = meta.modified().map(Into::into).ok() == Some(mtime);
                        if mtime_matches {
                            trace!("mtime hit for {}", path.display());
                            continue;
                        } else {
                            trace!("mtime miss for {}", path.display());
                        }
                    }
                    _ => { /* Nothing was recorded, fall back to contents comparison */ }
                }
            }

            let (new_digest, finder) = match file_digest(path, Some(&meta)) {
                Ok(digest) => digest,
                Err(e) => {
                    debug!(
                        "{} is in a preprocessor cache entry but can't be read ({:#})",
                        path.display(),
                        e
                    );
                    return false;
                }
            };

            if config.ignore_time_macros {
                if include.digest != new_digest {
                    return false;
                }
            } else {
                if finder.found_time() {
                    // We don't know for sure that the program actually uses the __TIME__ macro,
                    // but we have to assume it anyway and hash the time stamp. However, that's
                    // not very useful since the chance that we get a cache hit later the same
                    // second should be quite slim... So, just signal back to the caller that
                    // __TIME__ has been found so that the preprocessor cache mode can be disabled.
                    debug!("Found __TIME__ in {}", path.display());
                    return false;
                }
                let mtime = timestamp_mtime(&finder, path);
                if time_macro_adjusted_digest(new_digest, &finder, path, mtime).as_ref()
                    != Some(&include.digest)
                {
                    return false;
                }
            }
        }
        true
    }
}

/// Environment variables that are factored into the preprocessor cache entry cached key.
static CACHED_ENV_VARS: LazyLock<HashSet<&'static OsStr>> = LazyLock::new(|| {
    [
        // SCCACHE_C_CUSTOM_CACHE_BUSTER has no particular meaning behind it,
        // serving as a way for the user to factor custom data into the hash.
        // One can set it to different values for different invocations
        // to prevent cache reuse between them.
        "SCCACHE_C_CUSTOM_CACHE_BUSTER",
        crate::dtlto::INPUTS_DIGEST_VAR,
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "OBJC_INCLUDE_PATH",
        "OBJCPLUS_INCLUDE_PATH",
    ]
    .iter()
    .map(OsStr::new)
    .collect()
});

/// The digest to store and compare for the file at `path`: `content_digest`, with
/// the current date hashed in if the file uses `__DATE__` and its mtime if it uses
/// `__TIMESTAMP__`. `mtime` is the file's, as the caller read it; `None` if the
/// file uses `__TIMESTAMP__` and there is none.
pub fn time_macro_adjusted_digest(
    content_digest: String,
    finder: &TimeMacroFinder,
    path: &Path,
    mtime: Option<Timestamp>,
) -> Option<String> {
    if !finder.found_date() && !finder.found_timestamp() {
        return Some(content_digest);
    }
    let mut m = Digest::new();
    m.update(content_digest.as_bytes());
    if finder.found_date() {
        debug!("found __DATE__ in {}", path.display());
        m.delimiter(b"date");
        let date = chrono::Local::now().date_naive();
        m.update(&date.year().to_le_bytes());
        m.update(&date.month().to_le_bytes());
        m.update(&date.day().to_le_bytes());
        // Hash both SOURCE_DATE_EPOCH and the date: the compiler may not honor the former.
        if let Ok(source_date_epoch) = std::env::var("SOURCE_DATE_EPOCH") {
            m.update(source_date_epoch.as_bytes());
        }
    }
    if finder.found_timestamp() {
        debug!("found __TIMESTAMP__ in {}", path.display());
        m.delimiter(b"timestamp");
        let Some(mtime) =
            mtime.and_then(|mtime| chrono::DateTime::from_timestamp(mtime.seconds(), 0))
        else {
            debug!(
                "Couldn't get mtime of {} which contains __TIMESTAMP__",
                path.display()
            );
            return None;
        };
        let mtime = mtime.with_timezone(&chrono::Local);
        m.update(&mtime.naive_local().and_utc().timestamp().to_le_bytes());
    }
    Some(m.finish())
}

/// The mtime of the file at `path` if it uses `__TIMESTAMP__`, following symlinks
/// as the compiler does.
fn timestamp_mtime(finder: &TimeMacroFinder, path: &Path) -> Option<Timestamp> {
    if !finder.found_timestamp() {
        return None;
    }
    let mtime = std::fs::metadata(path).and_then(|meta| meta.modified());
    mtime.ok().map(Into::into)
}

/// Compute the hash key of compiler preprocessing `input` with `args`.
#[allow(clippy::too_many_arguments)]
pub fn preprocessor_cache_entry_hash_key(
    compiler_digest: &str,
    language: Language,
    arguments: &[OsString],
    extra_hashes: &[String],
    assembler_digest: Option<&str>,
    env_vars: &[(OsString, OsString)],
    input_file: &Path,
    plusplus: bool,
    multiarch: bool,
    config: PreprocessorCacheModeConfig,
    basedirs: &[Vec<u8>],
    git_root: bool,
    tree_root: Option<&Path>,
) -> anyhow::Result<Option<String>> {
    // If you change any of the inputs to the hash, you should change `FORMAT_VERSION`.
    let mut m = Digest::new();
    m.update(compiler_digest.as_bytes());
    // clang and clang++ have different behavior despite being byte-for-byte identical binaries, so
    // we have to incorporate that into the hash as well.
    m.update(&[plusplus as u8]);
    m.update(&[FORMAT_VERSION]);
    m.update(language.as_str().as_bytes());
    // Multi-arch compilations used to be preprocessed in a single pass that
    // missed the code only one architecture sees: don't reuse those entries.
    if multiarch {
        m.update(b"multiarch-per-pass");
    }
    // An entry hands back the object key, which leaves the git root out only when this is set.
    if git_root {
        m.update(b"basedirs-git-root");
    }
    hash_arguments(&mut m, arguments, basedirs);
    for hash in extra_hashes {
        m.update(hash.as_bytes());
    }
    // A hit on a preprocessor cache entry hands back the object cache key that
    // was stored in it, so everything the object key is made of has to be here
    // too or the assembler would be forgotten on that path.
    if let Some(assembler_digest) = assembler_digest {
        m.update(assembler_digest.as_bytes());
    }

    for (var, val) in env_vars.iter() {
        if CACHED_ENV_VARS.contains(var.as_os_str()) {
            var.hash(&mut HashToDigest { digest: &mut m });
            m.update(&b"="[..]);
            val.hash(&mut HashToDigest { digest: &mut m });
        }
    }

    // Hash the input file otherwise:
    // - a/r.h exists.
    // - a/x.c has #include "r.h".
    // - b/x.c is identical to a/x.c.
    // - Compiling a/x.c records a/r.h in the preprocessor cache entry.
    // - Compiling b/x.c results in a false cache hit since a/x.c and b/x.c
    // share preprocessor cache entries and a/r.h exists.
    let mut buf = vec![];
    encode_path(&mut buf, input_file)?;

    // Strip basedirs from the input file path if configured
    let buf_to_hash = strip_basedirs(&buf, basedirs);
    m.update(&buf_to_hash);
    let digest = digest_with_time_macros(input_file, config, tree_root)
        .with_context(|| format!("while hashing the input file '{}'", input_file.display()))?;
    let Some(digest) = digest else {
        // Disable preprocessor cache mode
        return Ok(None);
    };
    m.update(digest.as_bytes());
    Ok(Some(m.finish()))
}

/// The digest of the file at `path`, and of what the time macros in it expand to.
/// `None` if that cannot be known. The names of files in `tree_root` do not count.
pub fn digest_with_time_macros(
    path: &Path,
    config: PreprocessorCacheModeConfig,
    tree_root: Option<&Path>,
) -> anyhow::Result<Option<String>> {
    let (digest, finder) = digest_cache::file_digest_in(tree_root, path, None, SystemTime::now())?;
    if config.ignore_time_macros {
        return Ok(Some(digest));
    }
    if finder.found_time() {
        debug!("Found __TIME__ in {}", path.display());
        return Ok(None);
    }
    let mtime = timestamp_mtime(&finder, path);
    Ok(time_macro_adjusted_digest(digest, &finder, path, mtime))
}

/// Digest of the contents of `path`, and the time macros found in it.
/// `lstat` is the caller's `symlink_metadata` of `path`, if it has one: on Unix,
/// unless `path` is a symlink, it saves stat-ing the file again.
pub(super) fn file_digest(
    path: &Path,
    lstat: Option<&Metadata>,
) -> anyhow::Result<(String, TimeMacroFinder)> {
    digest_cache::file_digest_at(path, lstat, SystemTime::now())
}

mod digest_cache {
    use super::*;
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::Read;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(windows)]
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use std::sync::Mutex;
    use std::time::Duration;
    #[cfg(windows)]
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS, FILE_READ_ATTRIBUTES,
        FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx,
    };

    /// Digests of the files hashed for the preprocessor cache, so that a
    /// direct-mode hit does not re-read and re-hash every header.
    pub(super) static FILE_DIGESTS: LazyLock<Mutex<HashMap<PathBuf, CachedFileDigest>>> =
        LazyLock::new(Default::default);

    /// Bound on the files remembered in [`FILE_DIGESTS`]; it is cleared when reached.
    const MAX_CACHED_FILE_DIGESTS: usize = 100_000;

    /// How old a file's mtime and ctime must be for its digest to be remembered.
    /// File timestamps come from a coarse clock, so a file rewritten right after
    /// being hashed can keep the timestamps it was hashed with.
    const MIN_CACHED_FILE_AGE: Duration = Duration::from_secs(2);

    /// What has to be unchanged for a remembered digest to be reused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct FileStat {
        len: u64,
        mtime: Option<Timestamp>,
        pub(super) ctime: Option<Timestamp>,
        dev: u64,
        ino: u128,
    }

    #[cfg(unix)]
    impl FileStat {
        fn new(meta: &Metadata) -> Self {
            FileStat {
                len: meta.len(),
                mtime: meta.modified().ok().map(Into::into),
                ctime: meta.ctime_or_creation().ok(),
                dev: meta.dev(),
                ino: meta.ino().into(),
            }
        }

        pub(super) fn of_path(path: &Path, lstat: Option<&Metadata>) -> std::io::Result<Self> {
            match lstat {
                Some(meta) if !meta.file_type().is_symlink() => Ok(Self::new(meta)),
                _ => std::fs::metadata(path).map(|meta| Self::new(&meta)),
            }
        }

        fn of_file(file: &File) -> std::io::Result<Self> {
            file.metadata().map(|meta| Self::new(&meta))
        }
    }

    // The metadata has no inode number, and the creation time that stands in for the
    // ctime does not change when a file is rewritten. NTFS has both, though.
    #[cfg(windows)]
    impl FileStat {
        pub(super) fn of_path(path: &Path, _lstat: Option<&Metadata>) -> std::io::Result<Self> {
            let mut options = File::options();
            Self::of_file(&options.access_mode(FILE_READ_ATTRIBUTES).open(path)?)
        }

        fn of_file(file: &File) -> std::io::Result<Self> {
            let meta = file.metadata()?;
            // SAFETY: these are the structs that go with these classes.
            let (basic, id): (FILE_BASIC_INFO, FILE_ID_INFO) = unsafe {
                (
                    file_information(file, FileBasicInfo)?,
                    file_information(file, FileIdInfo)?,
                )
            };
            Ok(FileStat {
                len: meta.len(),
                mtime: meta.modified().ok().map(Into::into),
                ctime: filetime_to_timestamp(basic.ChangeTime),
                dev: id.VolumeSerialNumber,
                ino: u128::from_ne_bytes(id.FileId.Identifier),
            })
        }
    }

    impl FileStat {
        /// Whether the file was last changed long enough before `now` for its
        /// timestamps to tell any later change apart.
        fn is_settled(&self, now: SystemTime) -> bool {
            let Some(limit) = now.checked_sub(MIN_CACHED_FILE_AGE) else {
                return false;
            };
            matches!((self.mtime, self.ctime), (Some(mtime), Some(ctime)) if mtime.max(ctime) < limit.into())
        }
    }

    /// # Safety
    ///
    /// `T` has to be the struct that goes with `class`.
    #[cfg(windows)]
    unsafe fn file_information<T>(
        file: &File,
        class: FILE_INFO_BY_HANDLE_CLASS,
    ) -> std::io::Result<T> {
        let mut information = std::mem::MaybeUninit::<T>::uninit();
        // SAFETY: the handle is open, and the call fills the struct if it succeeds.
        unsafe {
            let ok = GetFileInformationByHandleEx(
                file.as_raw_handle() as _,
                class,
                information.as_mut_ptr().cast(),
                size_of::<T>() as u32,
            );
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(information.assume_init())
        }
    }

    /// `None` for the 0 of a file system that does not record that time.
    #[cfg(windows)]
    pub(super) fn filetime_to_timestamp(filetime: i64) -> Option<Timestamp> {
        const TICKS_PER_SECOND: u64 = 10_000_000;
        const FROM_1601_TO_1970: Duration = Duration::from_secs(11_644_473_600);
        let ticks = u64::try_from(filetime).ok()?;
        let nanos = (ticks % TICKS_PER_SECOND) as u32 * 100;
        let since_1970 =
            Duration::new(ticks / TICKS_PER_SECOND, nanos).checked_sub(FROM_1601_TO_1970)?;
        Some((SystemTime::UNIX_EPOCH + since_1970).into())
    }

    #[derive(Debug)]
    pub(super) struct CachedFileDigest {
        stat: FileStat,
        tree_root: Option<PathBuf>,
        digest: String,
        found_date: bool,
        found_time: bool,
        found_timestamp: bool,
    }

    /// The digest remembered for `path`, if the file has not changed since.
    fn remembered_file_digest(
        tree_root: Option<&Path>,
        path: &Path,
        lstat: Option<&Metadata>,
    ) -> Option<(String, TimeMacroFinder)> {
        // A stat of the path is enough to reuse a digest: it describes the file as
        // it is now, which is what the digest has to match.
        let stat = FileStat::of_path(path, lstat).ok()?;
        let digests = FILE_DIGESTS.lock().unwrap_or_else(|e| e.into_inner());
        let cached = digests
            .get(path)
            .filter(|cached| cached.stat == stat && cached.tree_root.as_deref() == tree_root)?;
        let finder = TimeMacroFinder::with_found(
            cached.found_date,
            cached.found_time,
            cached.found_timestamp,
        );
        Some((cached.digest.clone(), finder))
    }

    /// [`file_digest`], with `now` deciding whether the file is old enough to be
    /// remembered.
    pub(super) fn file_digest_at(
        path: &Path,
        lstat: Option<&Metadata>,
        now: SystemTime,
    ) -> anyhow::Result<(String, TimeMacroFinder)> {
        file_digest_in(None, path, lstat, now)
    }

    /// [`file_digest_at`] of the contents with `tree_root` left out, if there is one.
    pub(super) fn file_digest_in(
        tree_root: Option<&Path>,
        path: &Path,
        lstat: Option<&Metadata>,
        now: SystemTime,
    ) -> anyhow::Result<(String, TimeMacroFinder)> {
        if let Some(cached) = remembered_file_digest(tree_root, path, lstat) {
            return Ok(cached);
        }

        let mut file = File::open(path)?;
        // From the open file rather than the path, so that it describes what is read.
        let stat = FileStat::of_file(&file).ok();
        let (digest, finder) = match tree_root {
            Some(root) => {
                let mut contents = vec![];
                file.read_to_end(&mut contents)?;
                Digest::reader_sync_time_macros(&*mangle_depfile(&contents, root)?)?
            }
            None => Digest::reader_sync_time_macros(&file)?,
        };
        // Not remembered if it changed while being read.
        if let Some(stat) = stat
            && stat.is_settled(now)
            && FileStat::of_file(&file).is_ok_and(|after| after == stat)
        {
            let mut digests = FILE_DIGESTS.lock().unwrap_or_else(|e| e.into_inner());
            if digests.len() >= MAX_CACHED_FILE_DIGESTS {
                digests.clear();
            }
            digests.insert(
                path.to_owned(),
                CachedFileDigest {
                    stat,
                    tree_root: tree_root.map(Path::to_owned),
                    digest: digest.clone(),
                    found_date: finder.found_date(),
                    found_time: finder.found_time(),
                    found_timestamp: finder.found_timestamp(),
                },
            );
        }
        Ok((digest, finder))
    }
}

/// Corresponds to a cached include file used in the pre-processor stage
#[derive(Clone, Deserialize, Serialize, Debug, PartialEq, Eq)]
pub struct IncludeEntry {
    /// Its absolute path, or, if relative, its path relative to the tree root
    /// of the compilation
    #[serde(deserialize_with = "deserialize_os_string")]
    path: OsString,
    /// The hash of its contents, and of what `__DATE__` and `__TIMESTAMP__` expand to if it uses them
    digest: String,
    /// Its file size, in bytes
    file_size: u64,
    /// Its modification time, `None` if not recorded.
    mtime: Option<Timestamp>,
    /// Its status change time, `None` if not recorded.
    ctime: Option<Timestamp>,
}

/// Reads an `OsString` in serde's encoding of it, but its bytes as one buffer
/// rather than one at a time: bincode encodes both the same way.
fn deserialize_os_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<OsString, D::Error> {
    // The other platform's variant is only read to be rejected.
    #[allow(dead_code)]
    #[derive(Deserialize)]
    enum OsStringRepr {
        Unix(Bytes),
        Windows(Vec<u16>),
    }

    match OsStringRepr::deserialize(deserializer)? {
        #[cfg(unix)]
        OsStringRepr::Unix(Bytes(bytes)) => Ok(std::os::unix::ffi::OsStringExt::from_vec(bytes)),
        #[cfg(windows)]
        OsStringRepr::Windows(wide) => Ok(std::os::windows::ffi::OsStringExt::from_wide(&wide)),
        _ => Err(serde::de::Error::custom(
            "cannot deserialize an OsString from another platform",
        )),
    }
}

/// A `Vec<u8>` read as a byte buffer rather than as a sequence of bytes.
// Only `Unix` paths are made of bytes; elsewhere they are only read to be rejected.
#[cfg_attr(not(unix), allow(dead_code))]
struct Bytes(Vec<u8>);

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BytesVisitor;

        impl<'de> serde::de::Visitor<'de> for BytesVisitor {
            type Value = Bytes;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bytes")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(v.to_vec()))
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Bytes, E> {
                Ok(Bytes(v))
            }
        }

        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

impl IncludeEntry {
    /// Where this entry's file lives for the compilation being looked up.
    ///
    /// `None` when the entry was recorded relative to a tree and this
    /// compilation is in none.
    fn path_in(&self, tree_root: Option<&Path>) -> Option<Cow<'_, Path>> {
        // Included files are recorded as absolute paths, so a relative one was
        // made relative to its tree.
        let path = Path::new(self.path.as_os_str());
        if path.is_relative() {
            Some(Cow::Owned(tree_root?.join(path)))
        } else {
            Some(Cow::Borrowed(path))
        }
    }
}

/// The basedir the compilation is being run in, which is the tree its
/// [`IncludeEntry`] paths are re-rooted at.
///
/// The input file decides, since that is the tree being compiled; the working
/// directory is a fallback for a source file that lives outside every basedir.
pub fn compilation_tree_root(
    input_file: &Path,
    cwd: &Path,
    basedirs: &[Vec<u8>],
) -> std::io::Result<Option<PathBuf>> {
    if basedirs.is_empty() {
        return Ok(None);
    }
    for path in [input_file, cwd] {
        let encoded = encode_dir(path)?;
        if let Some(len) = basedir_prefix_len(&encoded, basedirs) {
            return Ok(Some(decode_path(&encoded[..len])?));
        }
    }
    Ok(None)
}

/// Stands for the tree root in a dependency file stored in the cache. A NUL
/// cannot occur in a path, so this never collides with one.
const DEPFILE_ROOT_MARKER: &[u8] = b"\0SCCACHE_BASEDIR\0";

/// Replace `tree_root` in a dependency file with a marker, so that a checkout
/// restoring it from the cache can put its own root back.
pub fn mangle_depfile<'a>(depfile: &'a [u8], tree_root: &Path) -> std::io::Result<Cow<'a, [u8]>> {
    let root = comparable_dir(tree_root)?;
    Ok(replace_basedirs(
        depfile,
        std::slice::from_ref(&root),
        DEPFILE_ROOT_MARKER,
    ))
}

/// Undo [`mangle_depfile`] for a compilation in `tree_root`. `None` if the
/// dependency file names a tree root but the compilation has none, or has one
/// that make would need escaped: the escaping differs between compilers, so
/// leave writing it to the compiler.
pub fn unmangle_depfile<'a>(
    depfile: &'a [u8],
    tree_root: Option<&Path>,
) -> std::io::Result<Option<Cow<'a, [u8]>>> {
    if memchr::memmem::find(depfile, DEPFILE_ROOT_MARKER).is_none() {
        return Ok(Some(Cow::Borrowed(depfile)));
    }
    let Some(tree_root) = tree_root else {
        return Ok(None);
    };
    let root = encode_root(tree_root)?;
    if root.iter().any(|b| b" \t#$".contains(b)) {
        return Ok(None);
    }
    Ok(Some(Cow::Owned(put_back_root(depfile, &root))))
}

/// Undo [`mangle_depfile`] for what a compiler printed: any root can be put back, as
/// make does not read it.
pub fn unmangle_stdout(stdout: Vec<u8>, tree_root: Option<&Path>) -> std::io::Result<Vec<u8>> {
    if memchr::memmem::find(&stdout, DEPFILE_ROOT_MARKER).is_none() {
        return Ok(stdout);
    }
    let root = tree_root.map(encode_root).transpose()?.unwrap_or_default();
    Ok(put_back_root(&stdout, &root))
}

/// Not encode_dir(), whose separator is for comparing: this one is written
/// out and must match the rest of the path on Windows.
fn encode_root(tree_root: &Path) -> std::io::Result<Vec<u8>> {
    let mut root = vec![];
    encode_path(&mut root, tree_root)?;
    if !matches!(root.last(), Some(b'/') | Some(b'\\')) {
        root.extend_from_slice(std::path::MAIN_SEPARATOR_STR.as_bytes());
    }
    Ok(root)
}

fn put_back_root(mangled: &[u8], root: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(mangled.len());
    let mut rest = mangled;
    while let Some(pos) = memchr::memmem::find(rest, DEPFILE_ROOT_MARKER) {
        out.extend_from_slice(&rest[..pos]);
        out.extend_from_slice(root);
        rest = &rest[pos + DEPFILE_ROOT_MARKER.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// Encode `path` with a trailing separator, the way basedirs are spelled so
/// that they only match whole path components.
fn encode_dir(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut encoded = vec![];
    encode_path(&mut encoded, path)?;
    if !matches!(encoded.last(), Some(b'/') | Some(b'\\')) {
        encoded.push(b'/');
    }
    Ok(encoded)
}

/// Split an included file's absolute path at the basedir it lies under, if
/// that is `tree_root`, and tell whether it lies under another basedir.
fn relativize_include(
    path: &Path,
    basedirs: &[Vec<u8>],
    tree_root: Option<&[u8]>,
) -> std::io::Result<(OsString, bool)> {
    let absolute = || path.to_path_buf().into_os_string();
    if basedirs.is_empty() {
        return Ok((absolute(), false));
    }
    let mut encoded = vec![];
    encode_path(&mut encoded, path)?;
    let Some(len) = basedir_prefix_len(&encoded, basedirs) else {
        return Ok((absolute(), false));
    };
    if tree_root.is_some_and(|root| normalize_dir(&encoded[..len]) == root) {
        Ok((decode_path(&encoded[len..])?.into_os_string(), false))
    } else {
        Ok((absolute(), true))
    }
}

/// `dir` spelled so that two spellings of the same directory compare equal.
pub fn comparable_dir(dir: &Path) -> std::io::Result<Vec<u8>> {
    Ok(normalize_dir(&encode_dir(dir)?).into_owned())
}

fn normalize_dir(encoded: &[u8]) -> Cow<'_, [u8]> {
    if cfg!(target_os = "windows") {
        Cow::Owned(crate::util::normalize_win_path(encoded))
    } else {
        Cow::Borrowed(encoded)
    }
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Deserialization(bincode::Error),
    UnknownFormat(u8),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<bincode::Error> for Error {
    fn from(e: bincode::Error) -> Self {
        Self::Deserialization(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Deserialization(e) => e.fmt(f),
            Error::UnknownFormat(format) => f.write_fmt(format_args!(
                "Unknown preprocessor cache entry format {:x}",
                format
            )),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod test {
    use crate::util::{HASH_BUFFER_SIZE, MAX_TIME_MACRO_HAYSTACK_LEN};

    use super::digest_cache::{FILE_DIGESTS, FileStat, file_digest_at, file_digest_in};
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_find_time_macros_empty_file() {
        let buf: Vec<u8> = vec![];
        let hash = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().0;
        assert_eq!(hash, Digest::new().finish());
    }

    #[test]
    fn test_find_time_macros_small_file_no_match() {
        let buf = b"This is a small file, which doesn't contain any time macros.";
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(!finder.found_time_macros());
    }

    #[test]
    fn test_find_time_macros_small_file_match() {
        let buf = b"__TIME__";
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(finder.found_time());
        assert!(!finder.found_timestamp());
        assert!(!finder.found_date());
        let buf = b"__DATE__";
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(!finder.found_time());
        assert!(!finder.found_timestamp());
        assert!(finder.found_date());
        let buf = b"__TIMESTAMP__";
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(!finder.found_time());
        assert!(finder.found_timestamp());
        assert!(!finder.found_date());
    }

    #[test]
    fn test_find_time_macros_small_file_match_multiple() {
        let buf = b"__TIMESTAMP____DATE____TIME__";
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(finder.found_time());
        assert!(finder.found_timestamp());
        assert!(finder.found_date());
    }

    #[test]
    fn test_find_time_macros_time_prefix_without_macro() {
        let buf = b"__TIMEZONE__ __TIMESTAMP_ __TIME_ __DATE_ __TIME";
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(!finder.found_time_macros());

        // The macros are still found after such near misses.
        let buf = b"__TIMEZONE__ __TIMESTAMP_ __TIMESTAMP__ __TIME_ __TIME__";
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time());
        assert!(finder.found_timestamp());
        assert!(!finder.found_date());

        for buf in [&b"__TIME__TIMESTAMP__"[..], b"__TIMESTAMP__TIME__"] {
            let finder = Digest::reader_sync_time_macros(buf).unwrap().1;
            assert!(finder.found_time());
            assert!(finder.found_timestamp());
        }
    }

    #[test]
    fn test_find_time_macros_large_file_no_match() {
        let buf = vec![0; HASH_BUFFER_SIZE * 2];
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(!finder.found_time_macros());
        assert!(!finder.found_time());
        assert!(!finder.found_timestamp());
        assert!(!finder.found_date());
    }

    #[test]
    fn test_find_time_macros_large_file_match_no_overlap() {
        let mut buf = vec![0; HASH_BUFFER_SIZE * 2];
        buf.extend(b"__TIMESTAMP____DATE____TIME__");
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(finder.found_time());
        assert!(finder.found_timestamp());
        assert!(finder.found_date());
    }
    #[test]
    fn test_find_time_macros_large_file_match_overlap() {
        let mut buf = vec![0; HASH_BUFFER_SIZE * 2];
        // Make the pattern overlap two buffer chunks to make sure we account for this
        let start = HASH_BUFFER_SIZE - MAX_TIME_MACRO_HAYSTACK_LEN / 2;
        buf[start..][..b"__TIMESTAMP__".len()].copy_from_slice(b"__TIMESTAMP__");
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(!finder.found_time());
        assert!(finder.found_timestamp());
        assert!(!finder.found_date());

        let mut buf = vec![0; HASH_BUFFER_SIZE * 2];
        // Make the pattern overlap two buffer chunks to make sure we account for this
        let start = HASH_BUFFER_SIZE - MAX_TIME_MACRO_HAYSTACK_LEN / 2;
        buf[start..][..b"__TIME__".len()].copy_from_slice(b"__TIME__");
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(finder.found_time());
        assert!(!finder.found_timestamp());
        assert!(!finder.found_date());

        let mut buf = vec![0; HASH_BUFFER_SIZE * 2];
        // Make the pattern overlap two buffer chunks to make sure we account for this
        let start = HASH_BUFFER_SIZE - MAX_TIME_MACRO_HAYSTACK_LEN / 2;
        buf[start..][..b"__DATE__".len()].copy_from_slice(b"__DATE__");
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(!finder.found_time());
        assert!(!finder.found_timestamp());
        assert!(finder.found_date());
    }

    #[test]
    fn test_find_time_macros_large_file_match_overlap_multiple_pages() {
        let mut buf = vec![0; HASH_BUFFER_SIZE * 3];
        // Make the patterns overlap buffer chunks twice to make sure we account for this
        let start = HASH_BUFFER_SIZE - MAX_TIME_MACRO_HAYSTACK_LEN / 2;
        buf[start..][..b"__TIME__".len()].copy_from_slice(b"__TIME__");
        let start = HASH_BUFFER_SIZE * 2 - MAX_TIME_MACRO_HAYSTACK_LEN / 2;
        buf[start..][..b"__DATE__".len()].copy_from_slice(b"__DATE__");
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(finder.found_time());
        assert!(!finder.found_timestamp());
        assert!(finder.found_date());
    }

    #[test]
    fn test_find_time_macros_large_file_match_overlap_multiple_pages_tiny() {
        let mut buf = vec![0; HASH_BUFFER_SIZE * 3];
        // Make the patterns overlap buffer chunks twice to make sure we account for this
        let start = HASH_BUFFER_SIZE - MAX_TIME_MACRO_HAYSTACK_LEN / 2;
        buf[start..][..b"__TIME__".len()].copy_from_slice(b"__TIME__");
        let start = HASH_BUFFER_SIZE * 2 - MAX_TIME_MACRO_HAYSTACK_LEN / 2;
        buf[start..][..b"__DATE__".len()].copy_from_slice(b"__DATE__");
        // Test overlap with the last chunk being less than the haystack
        buf.extend([0; MAX_TIME_MACRO_HAYSTACK_LEN / 2 + 1]);
        let start = HASH_BUFFER_SIZE * 3 - MAX_TIME_MACRO_HAYSTACK_LEN / 2;
        buf[start..][..b"__TIMESTAMP__".len()].copy_from_slice(b"__TIMESTAMP__");
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(finder.found_time_macros());
        assert!(finder.found_time());
        assert!(finder.found_timestamp());
        assert!(finder.found_date());
    }

    #[test]
    fn test_find_time_macros_ghost_pattern() {
        // Check the (unlikely) case of a pattern being spread between the
        // start of a chunk and its end.
        let mut buf = vec![0; HASH_BUFFER_SIZE * 3];
        buf[HASH_BUFFER_SIZE..HASH_BUFFER_SIZE + b"__TI".len()].copy_from_slice(b"__TI");
        buf[HASH_BUFFER_SIZE * 2 - "ME__".len()..HASH_BUFFER_SIZE * 2].copy_from_slice(b"ME__");
        let finder = Digest::reader_sync_time_macros(buf.as_slice()).unwrap().1;
        assert!(!finder.found_time_macros());
        assert!(!finder.found_time());
        assert!(!finder.found_timestamp());
        assert!(!finder.found_date());
    }

    /// Bytes of a basedir as [`crate::config::Config`] normalizes them: with a
    /// trailing separator, and lowercased slashes on Windows.
    fn basedir_bytes(dir: &Path) -> Vec<u8> {
        let bytes = format!("{}/", dir.display()).into_bytes();
        #[cfg(target_os = "windows")]
        return crate::util::normalize_win_path(&bytes);
        #[cfg(not(target_os = "windows"))]
        bytes
    }

    /// A dependency file written in one checkout names the other checkout's
    /// files once restored there.
    #[test]
    fn test_depfile_moves_between_trees() {
        let tree_a = std::env::temp_dir().join("tree_a");
        let tree_b = std::env::temp_dir().join("tree_b");
        let depfile = |tree: &Path| {
            let (a, b) = (
                tree.join("src").join("foo.c"),
                tree.join("inc").join("foo.h"),
            );
            format!("foo.o: {} \\\n  {}\n", a.display(), b.display()).into_bytes()
        };

        let original = depfile(&tree_a);
        let mangled = mangle_depfile(&original, &tree_a).unwrap();
        let root = format!("{}{}", tree_a.display(), std::path::MAIN_SEPARATOR);
        assert!(memchr::memmem::find(&mangled, root.as_bytes()).is_none());

        let restored = unmangle_depfile(&mangled, Some(&tree_b)).unwrap().unwrap();
        assert_eq!(&*restored, &depfile(&tree_b)[..]);
    }

    /// Only a path starting with the tree root is rewritten, not one that
    /// merely contains it.
    #[test]
    fn test_depfile_root_only_at_path_start() {
        let tree = std::env::temp_dir().join("tree");
        let elsewhere = format!("../build{}", tree.join("foo.h").display());
        let depfile = format!("foo.o: {} {elsewhere}\n", tree.join("foo.c").display());

        let mangled = mangle_depfile(depfile.as_bytes(), &tree).unwrap();
        let expected = format!(
            "foo.o: {}foo.c {elsewhere}\n",
            String::from_utf8_lossy(DEPFILE_ROOT_MARKER),
        );
        assert_eq!(&*mangled, expected.as_bytes());
    }

    /// A dependency file that names no tree root is restored as is, and one
    /// that does cannot be restored outside every basedir.
    #[test]
    fn test_unmangle_depfile_without_root() {
        let tree = std::env::temp_dir().join("tree");
        let plain = b"foo.o: /usr/include/stdio.h foo.c\n";
        assert!(matches!(
            unmangle_depfile(plain, None).unwrap(),
            Some(Cow::Borrowed(d)) if d == plain
        ));
        assert!(matches!(
            unmangle_depfile(plain, Some(&tree)).unwrap(),
            Some(Cow::Borrowed(d)) if d == plain
        ));

        let depfile = format!("foo.o: {}\n", tree.join("foo.c").display());
        let mangled = mangle_depfile(depfile.as_bytes(), &tree).unwrap();
        assert!(unmangle_depfile(&mangled, None).unwrap().is_none());
    }

    #[test]
    fn test_unmangle_depfile_root_needing_escaping() {
        let tree_a = std::env::temp_dir().join("tree_a");
        let depfile = format!("foo.o: {}\n", tree_a.join("foo.c").display());
        let mangled = mangle_depfile(depfile.as_bytes(), &tree_a).unwrap();
        for name in ["tree b", "tree\tb", "tree#b", "tree$b"] {
            let tree_b = std::env::temp_dir().join(name);
            assert!(
                unmangle_depfile(&mangled, Some(&tree_b)).unwrap().is_none(),
                "{name}"
            );
        }
    }

    #[test]
    fn test_unmangle_stdout() {
        let tree = std::env::temp_dir().join("tree a");
        let stdout = |dir: &Path| format!("{}(1): warning\n", dir.join("a.c").display());
        let mangled = mangle_depfile(stdout(&tree).as_bytes(), &tree)
            .unwrap()
            .into_owned();
        let unmangle = |root| unmangle_stdout(mangled.clone(), root).unwrap();
        let other = std::env::temp_dir().join("tree b");
        assert_eq!(unmangle(Some(&other)), stdout(&other).as_bytes());
        assert_eq!(unmangle(None), stdout(Path::new("")).as_bytes());
    }

    fn contents_digest(path: &Path) -> String {
        Digest::reader_sync(std::fs::File::open(path).unwrap()).unwrap()
    }

    const TEST_RESULT_KEY: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn entry_with_header(
        header: &Path,
        basedirs: &[Vec<u8>],
        tree_root: Option<&Path>,
    ) -> PreprocessorCacheEntry {
        let mut entry = PreprocessorCacheEntry::new();
        entry.add_result(
            SystemTime::now(),
            TEST_RESULT_KEY,
            [(contents_digest(header), header.to_path_buf())],
            basedirs,
            tree_root,
        );
        entry
    }

    fn hits(entry: &PreprocessorCacheEntry, tree_root: Option<&Path>) -> bool {
        let digest =
            entry.lookup_result_digest(PreprocessorCacheModeConfig::activated(), tree_root);
        digest.as_deref() == Some(TEST_RESULT_KEY)
    }

    /// Two checkouts listed as basedirs share a preprocessor cache entry, so an
    /// entry written by one must be validated against the other's headers, not
    /// against the ones that wrote it. See issue #2863.
    #[test]
    fn test_result_matches_checks_the_tree_being_compiled() {
        use tempfile::TempDir;

        let root = TempDir::new().unwrap();
        let tree_a = root.path().join("treea");
        let tree_b = root.path().join("treeb");
        for (tree, contents) in [
            (&tree_a, "struct S { int a; int b; };"),
            (&tree_b, "struct S { int a; int pad; int b; };"),
        ] {
            std::fs::create_dir_all(tree.join("inc")).unwrap();
            std::fs::write(tree.join("inc").join("cfg.h"), contents).unwrap();
        }
        let basedirs = vec![basedir_bytes(&tree_a), basedir_bytes(&tree_b)];

        let entry = entry_with_header(&tree_a.join("inc").join("cfg.h"), &basedirs, Some(&tree_a));

        assert!(hits(&entry, Some(&tree_a)));
        assert!(!hits(&entry, Some(&tree_b)), "treeb has a different cfg.h");
        assert!(!hits(&entry, None), "nothing to re-root the entry against");
    }

    /// The trees are interchangeable when they do agree, which is what makes
    /// the shared entry worth having.
    #[test]
    fn test_result_matches_across_identical_trees() {
        use tempfile::TempDir;

        let root = TempDir::new().unwrap();
        let tree_a = root.path().join("treea");
        let tree_b = root.path().join("treeb");
        for tree in [&tree_a, &tree_b] {
            std::fs::create_dir_all(tree.join("inc")).unwrap();
            std::fs::write(tree.join("inc").join("cfg.h"), "struct S { int a; };").unwrap();
        }
        let basedirs = vec![basedir_bytes(&tree_a), basedir_bytes(&tree_b)];

        let entry = entry_with_header(&tree_a.join("inc").join("cfg.h"), &basedirs, Some(&tree_a));

        assert!(hits(&entry, Some(&tree_b)));
    }

    /// An include outside every basedir, a system header say, is not part of
    /// any checkout and stays absolute.
    #[test]
    fn test_include_outside_basedirs_stays_absolute() {
        use tempfile::TempDir;

        let root = TempDir::new().unwrap();
        let tree = root.path().join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        let outside = root.path().join("outside.h");
        std::fs::write(&outside, "struct S { int a; };").unwrap();
        let basedirs = vec![basedir_bytes(&tree)];

        let entry = entry_with_header(&outside, &basedirs, Some(&tree));

        assert!(hits(&entry, Some(&tree)));
    }

    /// A header found in a basedir other than the one holding the source, a
    /// separate build tree say, has no counterpart in another checkout that a
    /// list of basedirs could name, so it is only checked for the tree that
    /// recorded it. Re-rooting it at the source's basedir would check a file
    /// the compiler never opened.
    #[test]
    fn test_include_from_another_basedir_is_pinned_to_its_tree() {
        use tempfile::TempDir;

        let root = TempDir::new().unwrap();
        let src = root.path().join("src");
        let build = root.path().join("build");
        let other = root.path().join("other");
        for dir in [&src, &build, &other] {
            std::fs::create_dir_all(dir.join("gen")).unwrap();
        }
        let header = build.join("gen").join("config.h");
        std::fs::write(&header, "#define CONFIG_VALUE 111").unwrap();
        // Where re-rooting at the source's basedir would look.
        std::fs::write(src.join("gen").join("config.h"), "#define CONFIG_VALUE 111").unwrap();
        let basedirs = vec![
            basedir_bytes(&src),
            basedir_bytes(&build),
            basedir_bytes(&other),
        ];

        let tree_root = |dir: &Path| {
            compilation_tree_root(&dir.join("main.c"), root.path(), &basedirs)
                .unwrap()
                .unwrap()
        };
        let src_root = tree_root(&src);

        let entry = entry_with_header(&header, &basedirs, Some(&src_root));

        assert!(hits(&entry, Some(&src_root)));
        assert!(!hits(&entry, Some(&tree_root(&other))));
        assert!(!hits(&entry, None));

        // A compilation outside every basedir pins its result to no tree.
        let outside = entry_with_header(&header, &basedirs, None);
        assert!(hits(&outside, None));
        assert!(!hits(&outside, Some(&src_root)));

        std::fs::write(&header, "#define CONFIG_VALUE 222").unwrap();
        assert!(
            !hits(&entry, Some(&src_root)),
            "the header the compiler read has changed"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_pinned_tree_matches_another_spelling_of_it() {
        use tempfile::TempDir;

        let root = TempDir::new().unwrap();
        let src = root.path().join("src");
        let build = root.path().join("build");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&build).unwrap();
        let header = build.join("config.h");
        std::fs::write(&header, "#define CONFIG_VALUE 111").unwrap();
        let basedirs = vec![basedir_bytes(&src), basedir_bytes(&build)];

        let entry = entry_with_header(&header, &basedirs, Some(&src));

        let respelled = PathBuf::from(src.display().to_string().to_uppercase().replace('\\', "/"));
        assert!(hits(&entry, Some(&respelled)));
    }

    #[test]
    fn test_compilation_tree_root() {
        use tempfile::TempDir;

        let root = TempDir::new().unwrap();
        let tree = root.path().join("tree");
        let basedirs = vec![basedir_bytes(&tree)];
        let outside = root.path().join("elsewhere");

        let source = tree.join("src").join("main.c");
        assert_eq!(
            compilation_tree_root(&source, &outside, &basedirs).unwrap(),
            Some(PathBuf::from(format!("{}/", tree.display())))
        );
        // The working directory stands in for a source file outside the trees.
        assert_eq!(
            compilation_tree_root(&outside.join("main.c"), &tree, &basedirs).unwrap(),
            Some(PathBuf::from(format!("{}/", tree.display())))
        );
        assert_eq!(
            compilation_tree_root(&outside.join("main.c"), &outside, &basedirs).unwrap(),
            None
        );
        assert_eq!(compilation_tree_root(&source, &tree, &[]).unwrap(), None);
    }

    #[test]
    fn test_preprocessor_cache_result_checks_all_includes_when_ignoring_time_macros() {
        use std::fs;

        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let first_path = dir.path().join("first.h");
        let second_path = dir.path().join("second.h");
        let first_contents = b"first\n";
        let second_contents = b"old2\n";

        fs::write(&first_path, first_contents).unwrap();
        fs::write(&second_path, second_contents).unwrap();

        let includes = vec![
            IncludeEntry {
                path: first_path.into_os_string(),
                digest: Digest::reader_sync(first_contents.as_slice()).unwrap(),
                file_size: first_contents.len() as u64,
                mtime: None,
                ctime: None,
            },
            IncludeEntry {
                path: second_path.clone().into_os_string(),
                digest: Digest::reader_sync(second_contents.as_slice()).unwrap(),
                file_size: second_contents.len() as u64,
                mtime: None,
                ctime: None,
            },
        ];

        fs::write(second_path, b"new2\n").unwrap();

        let config = PreprocessorCacheModeConfig {
            ignore_time_macros: true,
            ..PreprocessorCacheModeConfig::activated()
        };

        assert!(!PreprocessorCacheEntry::result_matches(
            &includes, config, None
        ));
    }

    /// The parameters of [`preprocessor_cache_entry_hash_key`] that tests vary;
    /// the rest are fixed to a plain C compile.
    #[derive(Default)]
    struct EntryKey<'a> {
        arguments: &'a [&'a str],
        env_vars: &'a [(OsString, OsString)],
        multiarch: bool,
        basedirs: &'a [Vec<u8>],
        git_root: bool,
    }

    impl EntryKey<'_> {
        fn of(&self, input: &Path) -> String {
            let arguments: Vec<_> = self.arguments.iter().map(OsString::from).collect();
            preprocessor_cache_entry_hash_key(
                "test_digest",
                Language::C,
                &arguments,
                &[],
                None,
                self.env_vars,
                input,
                false,
                self.multiarch,
                PreprocessorCacheModeConfig::activated(),
                self.basedirs,
                self.git_root,
                None,
            )
            .unwrap()
            .expect("no time macros in the input")
        }
    }

    fn remembered(path: &Path, contents: &[u8]) -> IncludeEntry {
        let (content_digest, finder) = Digest::reader_sync_time_macros(contents).unwrap();
        IncludeEntry {
            path: path.to_owned().into_os_string(),
            digest: time_macro_adjusted_digest(
                content_digest,
                &finder,
                path,
                timestamp_mtime(&finder, path),
            )
            .unwrap(),
            file_size: contents.len() as u64,
            mtime: None,
            ctime: None,
        }
    }

    #[test]
    fn test_preprocessor_cache_result_detects_an_edit_to_a_date_header() {
        use std::fs;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("date.h");
        let before = b"#define VAL 1\nstatic const char *bd = __DATE__;\n";
        let after = b"#define VAL 2\nstatic const char *bd = __DATE__;\n";
        assert_eq!(before.len(), after.len());

        fs::write(&path, before).unwrap();
        let includes = vec![remembered(&path, before)];
        let config = PreprocessorCacheModeConfig::activated();
        assert!(
            PreprocessorCacheEntry::result_matches(&includes, config, None),
            "an unchanged header must still match"
        );

        fs::write(&path, after).unwrap();
        assert!(
            !PreprocessorCacheEntry::result_matches(&includes, config, None),
            "a same-size edit to a header containing __DATE__ must not match"
        );
    }

    #[test]
    fn test_preprocessor_cache_result_detects_a_new_mtime_on_a_timestamp_header() {
        use std::fs;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("stamp.h");
        let contents = b"static const char *bt = __TIMESTAMP__;\n";
        fs::write(&path, contents).unwrap();
        let config = PreprocessorCacheModeConfig::activated();

        let includes = vec![remembered(&path, contents)];
        assert!(
            PreprocessorCacheEntry::result_matches(&includes, config, None),
            "a header whose mtime has not moved must still match"
        );

        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();
        assert!(
            !PreprocessorCacheEntry::result_matches(&includes, config, None),
            "a header containing __TIMESTAMP__ must not match across an mtime change"
        );
    }

    #[test]
    fn test_preprocessor_cache_entry_hash_key_follows_the_input_files_timestamp() {
        use std::fs;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("input.c");
        fs::write(&path, b"const char *s(void) { return __TIMESTAMP__; }\n").unwrap();
        let config = PreprocessorCacheModeConfig::activated();
        let key = |path: &Path| {
            preprocessor_cache_entry_hash_key(
                "compiler-digest",
                Language::C,
                &[],
                &[],
                None,
                &[],
                path,
                false,
                false,
                config,
                &[],
                false,
                None,
            )
            .unwrap()
            .unwrap()
        };

        let before = key(&path);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();
        assert_ne!(
            before,
            key(&path),
            "the key must follow the input file's mtime when it contains __TIMESTAMP__"
        );
    }

    #[test]
    fn test_preprocessor_cache_entry_hash_key_basedirs() {
        #[cfg(target_os = "windows")]
        use crate::util::normalize_win_path;
        use std::fs;
        use tempfile::TempDir;

        // Create two different base directories
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        let dirs = [&dir1, &dir2]
            .iter()
            .map(|dir| {
                let bytes = dir.path().to_string_lossy().into_owned().into_bytes();
                #[cfg(target_os = "windows")]
                return normalize_win_path(&bytes);
                #[cfg(not(target_os = "windows"))]
                bytes
            })
            .collect::<Vec<_>>();

        // Create identical files with the same relative path in each directory
        let file1_path = dir1.path().join("test.c");
        let file2_path = dir2.path().join("test.c");

        let content = b"int main() { return 0; }";
        fs::write(&file1_path, content).unwrap();
        fs::write(&file2_path, content).unwrap();

        let key = |input: &Path, basedirs: &[Vec<u8>]| {
            EntryKey {
                basedirs,
                ..Default::default()
            }
            .of(input)
        };

        // Test 1: With basedirs, hashes should be the same
        assert_eq!(
            key(&file1_path, &dirs),
            key(&file2_path, &dirs),
            "Hashes should be equal when using basedirs with identical files in different directories"
        );

        // Test 2: With basedir1 for first, and basedir2 for second, hashes should be the same
        assert_eq!(
            key(&file1_path, &dirs[..1]),
            key(&file2_path, &dirs[1..]),
            "Hashes should be equal when using basedirs with identical files in different directories"
        );

        // Test 3: Without basedirs, hashes should be different
        assert_ne!(
            key(&file1_path, &[]),
            key(&file2_path, &[]),
            "Hashes should be different without basedirs for files in different directories"
        );
    }

    #[test]
    fn test_preprocessor_cache_entry_hash_key_multiarch() {
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let file = dir.path().join("test.c");
        std::fs::write(&file, b"int main() { return 0; }").unwrap();
        let basedir = dir.path().to_string_lossy().into_owned().into_bytes();
        #[cfg(target_os = "windows")]
        let basedir = crate::util::normalize_win_path(&basedir);
        let key = |arguments: &[&str], multiarch: bool| {
            EntryKey {
                arguments,
                multiarch,
                basedirs: std::slice::from_ref(&basedir),
                ..Default::default()
            }
            .of(&file)
        };

        let fat = ["-arch", "x86_64", "-arch", "arm64"];
        assert_ne!(key(&fat, true), key(&fat, false));
    }

    #[test]
    fn test_preprocessor_cache_entry_hash_key_git_root() {
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let file = dir.path().join("test.c");
        std::fs::write(&file, b"int main() { return 0; }").unwrap();
        let key = |git_root| {
            EntryKey {
                git_root,
                ..Default::default()
            }
            .of(&file)
        };

        assert_ne!(key(true), key(false));
    }

    #[test]
    fn test_preprocessor_cache_entry_hash_key_dtlto_inputs() {
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let file = dir.path().join("test.c");
        std::fs::write(&file, b"int main() { return 0; }").unwrap();
        let key = |digest: Option<&str>| {
            let env_vars: Vec<_> = digest
                .map(|d| (crate::dtlto::INPUTS_DIGEST_VAR.into(), d.into()))
                .into_iter()
                .collect();
            EntryKey {
                env_vars: &env_vars,
                ..Default::default()
            }
            .of(&file)
        };

        assert_ne!(key(None), key(Some("a")));
        assert_ne!(key(Some("a")), key(Some("b")));
    }

    fn is_digest_cached(path: &Path) -> bool {
        FILE_DIGESTS.lock().unwrap().contains_key(path)
    }

    /// Writes `contents` to `path` until its ctime changes: file timestamps come
    /// from a coarse clock, which ticks once a second on some filesystems.
    fn rewrite_with_new_ctime(path: &Path, contents: &[u8]) {
        let ctime = || FileStat::of_path(path, None).unwrap().ctime.unwrap();
        let before = ctime();
        for _ in 0..300 {
            std::thread::sleep(Duration::from_millis(10));
            std::fs::write(path, contents).unwrap();
            if ctime() != before {
                return;
            }
        }
        panic!("the ctime of {} did not change", path.display());
    }

    #[test]
    fn test_file_digest_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("header.h");
        std::fs::write(&path, b"#define A __DATE__\n").unwrap();
        // Far enough ahead for the file to count as settled.
        let later = SystemTime::now() + Duration::from_secs(60);

        let (digest, finder) = file_digest_at(&path, None, later).unwrap();
        assert!(is_digest_cached(&path));
        assert!(finder.found_date() && !finder.found_time());

        let (cached_digest, cached_finder) = file_digest_at(&path, None, later).unwrap();
        assert_eq!(digest, cached_digest);
        assert!(cached_finder.found_date() && !cached_finder.found_time());

        // Same size, different contents, mtime put back: the ctime still changes.
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        rewrite_with_new_ctime(&path, b"#define B __TIME__\n");
        filetime::set_file_mtime(&path, filetime::FileTime::from_system_time(mtime)).unwrap();

        let (new_digest, new_finder) = file_digest_at(&path, None, later).unwrap();
        assert_ne!(digest, new_digest);
        assert_eq!(
            new_digest,
            Digest::reader_sync(&b"#define B __TIME__\n"[..]).unwrap()
        );
        assert!(new_finder.found_time() && !new_finder.found_date());
    }

    #[test]
    fn test_file_digest_cache_with_tree_root() {
        let later = SystemTime::now() + Duration::from_secs(60);
        let trees = ["a", "b"].map(|name| {
            let dir = tempfile::Builder::new().prefix(name).tempdir().unwrap();
            let path = dir.path().join("header.h");
            std::fs::write(&path, format!("// {}\n", path.display())).unwrap();
            (dir, path)
        });
        let digest = |root, path| file_digest_in(root, path, None, later).unwrap().0;
        let [a, b] = trees.each_ref().map(|(dir, path)| {
            let first = digest(Some(dir.path()), path);
            assert!(is_digest_cached(path));
            assert_eq!(digest(Some(dir.path()), path), first);
            // Not the one remembered for another root.
            assert_ne!(digest(None, path), first);
            assert_eq!(digest(Some(dir.path()), path), first);
            first
        });
        assert_eq!(a, b);

        let (dir, path) = &trees[0];
        rewrite_with_new_ctime(path, b"int x;\n");
        assert_ne!(digest(Some(dir.path()), path), a);
    }

    #[test]
    fn test_digest_with_time_macros() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("header.h");
        std::fs::write(&path, "__TIME__").unwrap();
        let mut config = PreprocessorCacheModeConfig::default();
        let digest = |config| digest_with_time_macros(&path, config, None).unwrap();
        assert_eq!(digest(config), None);
        config.ignore_time_macros = true;
        assert!(digest(config).is_some());
    }

    #[test]
    fn test_file_digest_recent_file_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("header.h");
        std::fs::write(&path, b"int x;\n").unwrap();

        let (digest, _) = file_digest(&path, None).unwrap();
        assert_eq!(digest, Digest::reader_sync(&b"int x;\n"[..]).unwrap());
        assert!(!is_digest_cached(&path));
    }

    #[test]
    #[cfg(windows)]
    fn test_filetime_to_timestamp() {
        use super::digest_cache::filetime_to_timestamp;
        let time = SystemTime::UNIX_EPOCH + Duration::new(1, 500_000_100);
        let filetime = 116_444_736_000_000_000 + 15_000_001;
        assert_eq!(filetime_to_timestamp(filetime), Some(time.into()));
        assert_eq!(filetime_to_timestamp(0), None);
    }

    #[test]
    #[cfg(unix)]
    fn test_file_digest_cache_through_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.h");
        let link = dir.path().join("link.h");
        std::fs::write(&target, b"int a;\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let later = SystemTime::now() + Duration::from_secs(60);

        let lstat = std::fs::symlink_metadata(&link).unwrap();
        let (digest, _) = file_digest_at(&link, Some(&lstat), later).unwrap();
        assert!(is_digest_cached(&link));

        // The link itself is untouched, so its lstat is the same: only the
        // target's stat can tell that the contents changed.
        rewrite_with_new_ctime(&target, b"int b;\n");
        let lstat = std::fs::symlink_metadata(&link).unwrap();
        let (new_digest, _) = file_digest_at(&link, Some(&lstat), later).unwrap();
        assert_ne!(digest, new_digest);
        assert_eq!(new_digest, Digest::reader_sync(&b"int b;\n"[..]).unwrap());
    }

    #[test]
    fn test_deserialize_os_string_matches_serde_encoding() {
        #[derive(Deserialize)]
        struct Path(#[serde(deserialize_with = "deserialize_os_string")] OsString);

        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut paths = vec![
            OsString::new(),
            OsString::from("/usr/include/stdio.h"),
            OsString::from("/home/\u{e9}t\u{e9}/header with spaces.h"),
        ];
        #[cfg(unix)]
        paths.push(std::os::unix::ffi::OsStringExt::from_vec(vec![
            b'/', 0xff, 0xfe, b'x',
        ]));
        for path in paths {
            let encoded = bincode::serialize(&path).unwrap();
            let decoded: Path = bincode::deserialize(&encoded).unwrap();
            assert_eq!(decoded.0, path);
        }
    }

    #[test]
    fn test_deserialize_os_string_from_other_platform() {
        #[derive(Deserialize)]
        struct Path(#[serde(deserialize_with = "deserialize_os_string")] OsString);
        #[derive(Serialize)]
        enum OsStringRepr {
            Unix(Vec<u8>),
            Windows(Vec<u16>),
        }

        let other = if cfg!(unix) {
            OsStringRepr::Windows(vec![u16::from(b'a')])
        } else {
            OsStringRepr::Unix(b"a".to_vec())
        };
        let encoded = bincode::serialize(&other).unwrap();
        match bincode::deserialize::<Path>(&encoded) {
            Ok(path) => panic!("read {:?} from another platform", path.0),
            Err(e) => assert!(e.to_string().contains("another platform"), "{e}"),
        }
    }

    #[test]
    fn test_preprocessor_cache_entry_roundtrip() {
        let mut entry = PreprocessorCacheEntry::new();
        let includes = (0..300)
            .map(|i| IncludeEntry {
                path: OsString::from(format!("/usr/include/c++/14/header{i}.h")),
                digest: format!("digest{i}"),
                file_size: i,
                mtime: Some(Timestamp::from(SystemTime::UNIX_EPOCH)),
                ctime: None,
            })
            .collect();
        entry.number_of_entries = 300;
        entry.results.insert(
            "result".to_owned(),
            ResultEntry {
                valid_for: ValidFor::AnyTree,
                includes,
            },
        );

        let mut buf = vec![];
        entry.serialize_to(&mut buf).unwrap();
        assert_eq!(PreprocessorCacheEntry::read(&buf).unwrap(), entry);
    }

    #[test]
    fn test_lookup_result_digest_rejects_invalid_keys() {
        let config = PreprocessorCacheModeConfig::activated();
        let invalid_keys = [
            "",
            "a",
            "..",
            "/tmp/outside",
            "ab/../../outside",
            r"ab\..\..\outside",
            "not-a-digest",
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
        ];

        for key in invalid_keys {
            let mut entry = PreprocessorCacheEntry::new();
            entry.results.insert(
                key.to_owned(),
                ResultEntry {
                    valid_for: ValidFor::AnyTree,
                    includes: vec![],
                },
            );
            let mut buf = vec![];
            entry.serialize_to(&mut buf).unwrap();
            let decoded = PreprocessorCacheEntry::read(&buf).unwrap();
            assert_eq!(
                decoded.lookup_result_digest(config, None),
                None,
                "invalid key {key:?} should not be returned"
            );
        }

        // A corrupt key that sorts after a valid digest must be skipped in favor of the valid one.
        let mut mixed = PreprocessorCacheEntry::new();
        mixed.results.insert(
            TEST_RESULT_KEY.to_owned(),
            ResultEntry {
                valid_for: ValidFor::AnyTree,
                includes: vec![],
            },
        );
        mixed.results.insert(
            "zz/../../outside".to_owned(),
            ResultEntry {
                valid_for: ValidFor::AnyTree,
                includes: vec![],
            },
        );
        assert_eq!(
            mixed.lookup_result_digest(config, None).as_deref(),
            Some(TEST_RESULT_KEY)
        );
    }
}
