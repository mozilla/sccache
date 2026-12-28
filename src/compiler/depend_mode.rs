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

//! Depend mode compiles without preprocessing first, and makes the hash key out of the
//! files that the compile included.
//!
//! The next compile has to know them before it runs, so their names are stored as well,
//! under the key that covers everything else. If their contents lead to a key without a
//! result, a compile can include other files. The names of those are then stored under
//! that key, for the lookup to go on with. Nothing that is stored is ever out of date.

use super::c::{CACHE_VERSION, include_is_too_new};
use super::compiler::{ResolvedKey, cache_read_timeout};
use super::preprocessor_cache::digest_with_time_macros;
use crate::cache::{Cache, CacheRead, CacheWrite, Storage};
use crate::config::PreprocessorCacheModeConfig;
use crate::errors::*;
use crate::util::Digest;
use chrono::{DateTime, Local};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tempfile::TempPath;

const INCLUDED_FILES: &str = "included_files";

pub(super) struct DependMode {
    pub storage: Arc<dyn Storage>,
    pub config: PreprocessorCacheModeConfig,
    pub start_of_compilation: SystemTime,
    pub cwd: PathBuf,
    /// The files that `key` was made of.
    pub inputs: Vec<PathBuf>,
    /// Where the compiler writes what it includes.
    pub report: TempPath,
    /// Covers everything but the included files. Empty if it cannot.
    pub key: String,
    /// The included files that led to `key`, and the key they were stored under.
    pub known: Option<(String, Vec<PathBuf>)>,
}

impl DependMode {
    /// The key to look the result up with, if there can be one.
    pub async fn find_key(&mut self, pool: &tokio::runtime::Handle) -> Result<Option<String>> {
        while let Cache::Hit(entry) = tokio::time::timeout(
            cache_read_timeout(),
            self.storage.get(&included_files_key(&self.key)),
        )
        .await??
        {
            let (key, config, start) = (self.key.clone(), self.config, self.start_of_compilation);
            let (files, next) = pool
                .spawn_blocking(move || {
                    let files = read_included_files(entry)?;
                    let digests = digests(&files, config, start)?;
                    let next = next_key(&key, &files, &digests);
                    anyhow::Ok((files, next))
                })
                .await??;
            self.known = Some((std::mem::replace(&mut self.key, next), files));
        }
        Ok(self.known.is_some().then(|| self.key.clone()))
    }

    /// The key to store the result under, once the compile has succeeded.
    /// `included_files` reads its report.
    pub async fn resolve(
        self,
        included_files: impl FnOnce(&Path) -> Result<Vec<PathBuf>> + Send + 'static,
        pool: tokio::runtime::Handle,
    ) -> Result<ResolvedKey> {
        if self.key.is_empty() {
            bail!("the input file uses a time macro");
        }
        pool.spawn_blocking(move || {
            let files = included_files(&self.report)?;
            let mut files: Vec<_> = files.iter().map(|file| self.cwd.join(file)).collect();
            files.sort_unstable();
            files.dedup();
            let digests = digests(&files, self.config, self.start_of_compilation)?;
            if let Some(i) = digests.iter().position(Option::is_none) {
                bail!("{} is gone", files[i].display());
            }
            for path in &self.inputs {
                let meta = std::fs::metadata(path)?.into();
                if include_is_too_new(path, &meta, self.start_of_compilation) {
                    bail!("{} changed during the compile", path.display());
                }
            }
            // __DATE__ was the one of the compile, but is the one of now in the digests.
            let date = |time| DateTime::<Local>::from(time).date_naive();
            if date(self.start_of_compilation) < date(SystemTime::now()) {
                bail!("the date changed during the compile");
            }
            if let Some((key, _)) = self.known.filter(|(_, known)| *known == files) {
                return Ok(ResolvedKey {
                    key: next_key(&key, &files, &digests),
                    included_files: None,
                });
            }
            Ok(ResolvedKey {
                key: next_key(&self.key, &files, &digests),
                included_files: Some((
                    included_files_key(&self.key),
                    write_included_files(&files)?,
                )),
            })
        })
        .await?
    }
}

/// The digests of `files`, `None` for one that does not exist. An error if one cannot
/// be relied on.
fn digests(
    files: &[PathBuf],
    config: PreprocessorCacheModeConfig,
    start_of_compilation: SystemTime,
) -> Result<Vec<Option<String>>> {
    let digest = |path: &PathBuf| {
        let digest = digest_with_time_macros(path, config)?
            .with_context(|| format!("{} uses a time macro", path.display()))?;
        // Last, so that a change while it was read is noticed.
        let meta = std::fs::metadata(path)?.into();
        if include_is_too_new(path, &meta, start_of_compilation) {
            bail!("{} is too new", path.display());
        }
        Ok(Some(digest))
    };
    let is_missing = |e: &Error| {
        e.downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
    };
    files
        .iter()
        .map(|path| digest(path).or_else(|e| if is_missing(&e) { Ok(None) } else { Err(e) }))
        .collect()
}

/// The key that `key` and the contents of `files` lead to.
fn next_key(key: &str, files: &[PathBuf], digests: &[Option<String>]) -> String {
    let mut m = Digest::new();
    m.update(CACHE_VERSION);
    m.delimiter(b"depend_mode");
    m.update(key.as_bytes());
    for (path, digest) in files.iter().zip(digests) {
        m.delimiter(b"include");
        m.update(path.as_os_str().as_encoded_bytes());
        if let Some(digest) = digest {
            m.delimiter(b"digest");
            m.update(digest.as_bytes());
        }
    }
    m.finish()
}

/// The key to store the names of the files under that a compile with `key` includes.
fn included_files_key(key: &str) -> String {
    let mut m = Digest::new();
    m.delimiter(b"depend_mode_included_files");
    m.update(key.as_bytes());
    m.finish()
}

fn read_included_files(mut entry: CacheRead) -> Result<Vec<PathBuf>> {
    let mut files = vec![];
    entry.get_object(INCLUDED_FILES, &mut files)?;
    Ok(bincode::deserialize(&files)?)
}

fn write_included_files(files: &[PathBuf]) -> Result<CacheWrite> {
    let mut entry = CacheWrite::new();
    entry.put_object(INCLUDED_FILES, &mut &*bincode::serialize(files)?, None)?;
    Ok(entry)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::cache::CacheMode;
    use crate::cache::disk::DiskCache;
    use crate::test::utils::single_threaded_runtime;
    use std::time::Duration;

    struct Tree {
        dir: tempfile::TempDir,
        runtime: tokio::runtime::Runtime,
        storage: Arc<dyn Storage>,
    }

    impl Tree {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let runtime = single_threaded_runtime();
            let storage = Arc::new(DiskCache::new(
                dir.path().join("cache"),
                u64::MAX,
                runtime.handle(),
                PreprocessorCacheModeConfig::default(),
                CacheMode::ReadWrite,
                vec![],
            ));
            let tree = Self {
                dir,
                runtime,
                storage,
            };
            tree.write("a.c", "");
            tree
        }

        fn write(&self, name: &str, contents: &str) {
            let path = self.dir.path().join(name);
            std::fs::write(&path, contents).unwrap();
        }

        fn depend_mode(&self) -> DependMode {
            let path = |name| self.dir.path().join(name);
            DependMode {
                storage: self.storage.clone(),
                config: PreprocessorCacheModeConfig::default(),
                // Later than all the files here.
                start_of_compilation: SystemTime::now() + Duration::from_secs(10),
                cwd: self.dir.path().to_owned(),
                inputs: vec![path("a.c")],
                report: TempPath::try_from_path(path("a.obj.sccache")).unwrap(),
                key: "key".to_owned(),
                known: None,
            }
        }

        fn find_key(&self) -> Result<(DependMode, Option<String>)> {
            let mut depend_mode = self.depend_mode();
            let handle = self.runtime.handle();
            let key = self.runtime.block_on(depend_mode.find_key(handle))?;
            Ok((depend_mode, key))
        }

        /// Look up a compile that would include `files`, and run it on a miss.
        /// Whether it was a hit, and the key.
        fn compile(&self, files: &[&str]) -> Result<(bool, String)> {
            let (depend_mode, key) = self.find_key()?;
            if let Some(key) = key
                && let Cache::Hit(_) = self.runtime.block_on(self.storage.get(&key))?
            {
                return Ok((true, key));
            }
            Ok((false, self.finish(depend_mode, files)?))
        }

        fn finish(&self, depend_mode: DependMode, files: &[&str]) -> Result<String> {
            let files = files.iter().map(PathBuf::from).collect();
            self.runtime.block_on(async {
                let handle = self.runtime.handle().clone();
                let resolved = depend_mode.resolve(|_| Ok(files), handle).await?;
                if let Some((key, included_files)) = resolved.included_files {
                    self.storage.put(&key, included_files).await?;
                }
                self.storage.put(&resolved.key, CacheWrite::new()).await?;
                Ok(resolved.key)
            })
        }
    }

    #[test]
    fn test_every_version_of_the_headers_is_found_again() {
        let tree = Tree::new();
        tree.write("b.h", "");
        // config.h decides what else is included.
        let versions: [(&str, &[&str]); 4] = [
            ("0", &["config.h"]),
            ("1", &["config.h", "b.h"]),
            ("2", &["b.h", "config.h"]),
            ("3", &["config.h", "a.h"]),
        ];
        let compile = |(config, files): (&str, &[&str])| {
            tree.write("config.h", config);
            tree.compile(files).unwrap()
        };
        tree.write("a.h", "");
        let keys = versions.map(|version| {
            let (hit, key) = compile(version);
            assert!(!hit, "{version:?}");
            key
        });
        for (version, key) in versions.into_iter().zip(&keys) {
            assert_eq!(compile(version), (true, key.clone()), "{version:?}");
        }

        tree.write("a.h", "edited");
        assert!(!compile(versions[3]).0);
        assert!(compile(versions[3]).0);
        assert!(compile(versions[0]).0);
    }

    #[test]
    fn test_a_missing_header_is_not_an_unusable_one() {
        let tree = Tree::new();
        tree.write("a.h", "");
        tree.compile(&["a.h"]).unwrap();
        std::fs::remove_file(tree.dir.path().join("a.h")).unwrap();
        assert!(!tree.compile(&[]).unwrap().0);
        assert!(tree.compile(&[]).unwrap().0);
        // Gone since the compile read it.
        assert!(tree.finish(tree.depend_mode(), &["a.h"]).is_err());

        // It is back, but no key can tell what it expands to.
        tree.write("a.h", "__TIME__");
        assert!(tree.find_key().is_err());
        assert!(tree.finish(tree.depend_mode(), &["a.h"]).is_err());
    }

    /// What a compile includes can change without a change to what it included before.
    #[test]
    fn test_the_last_compile_decides_what_is_found() {
        let tree = Tree::new();
        for name in ["a.h", "first.h", "second.h"] {
            tree.write(name, "");
        }
        for files in [["a.h", "first.h"], ["a.h", "second.h"], ["a.h", "first.h"]] {
            // As with SCCACHE_RECACHE, or if the object is gone.
            let (depend_mode, _) = tree.find_key().unwrap();
            let key = tree.finish(depend_mode, &files).unwrap();
            assert_eq!(tree.find_key().unwrap().1, Some(key), "{files:?}");
        }
    }

    #[test]
    fn test_what_changes_during_the_compile_is_not_cached() {
        for changed in ["a.c", "a.h"] {
            let tree = Tree::new();
            tree.write("a.h", "");
            let depend_mode = tree.depend_mode();
            let path = tree.dir.path().join(changed);
            filetime::set_file_mtime(&path, depend_mode.start_of_compilation.into()).unwrap();
            assert!(tree.finish(depend_mode, &["a.h"]).is_err(), "{changed}");
        }
    }
}
