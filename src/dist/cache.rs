use crate::dist::Toolchain;
use crate::lru_disk_cache::Result as LruResult;
use crate::lru_disk_cache::{LruDiskCache, ReadSeek, TEMPFILE_PREFIX};
use anyhow::{Result, anyhow};
use fs_err as fs;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::Mutex as AsyncMutex;

#[cfg(feature = "dist-client")]
pub use self::client::ClientToolchains;
use crate::util::Digest;
use std::io::Read;

#[cfg(feature = "dist-client")]
mod client {
    use crate::config;
    use crate::dist::Toolchain;
    use crate::dist::pkg::ToolchainPackager;
    use crate::lru_disk_cache::Error as LruError;
    use anyhow::{Context, Error, Result, bail};
    use fs_err as fs;
    use std::collections::{HashMap, HashSet};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use super::{TcCache, path_key};

    #[derive(Clone, Debug)]
    pub struct CustomToolchain {
        archive: PathBuf,
        compiler_executable: String,
    }

    // TODO: possibly shouldn't be public
    pub struct ClientToolchains {
        cache_dir: PathBuf,
        cache: Mutex<TcCache>,
        // Lookup from dist toolchain -> path to custom toolchain archive
        custom_toolchain_archives: Mutex<HashMap<Toolchain, PathBuf>>,
        // Lookup from local path -> toolchain details
        // The Option<Toolchain> could be populated on startup, but it's lazy for efficiency
        custom_toolchain_paths: Mutex<HashMap<PathBuf, (CustomToolchain, Option<Toolchain>)>>,
        // Toolchains configured to not be distributed
        disabled_toolchains: HashSet<PathBuf>,
        // Local machine mapping from 'weak' hashes to strong toolchain hashes
        // - Weak hashes are what sccache uses to determine if a compiler has changed
        //   on the local machine - they're fast and 'good enough' (assuming we trust
        //   the local machine), but not safe if other users can update the cache.
        // - Strong hashes (or 'archive ids') are the hash of the complete compiler contents that
        //   will be sent over the wire for use in distributed compilation - it is assumed
        //   that if two of them match, the contents of a compiler archive cannot
        //   have been tampered with
        weak_map: Mutex<HashMap<String, String>>,
    }

    impl ClientToolchains {
        pub fn new(
            cache_dir: &Path,
            cache_size: u64,
            toolchain_configs: &[config::DistToolchainConfig],
        ) -> Result<Self> {
            let cache_dir = cache_dir.to_owned();
            fs::create_dir_all(&cache_dir).context(format!(
                "failed to create top level toolchain cache dir: {}",
                cache_dir.display()
            ))?;

            let toolchain_creation_dir = cache_dir.join("toolchain_tmp");
            if toolchain_creation_dir.exists() {
                fs::remove_dir_all(&toolchain_creation_dir).context(format!(
                    "failed to clean up temporary toolchain creation directory: {}",
                    toolchain_creation_dir.display()
                ))?;
            }
            fs::create_dir(&toolchain_creation_dir).context(format!(
                "failed to create temporary toolchain creation directory: {}",
                toolchain_creation_dir.display()
            ))?;

            let weak_map_path = cache_dir.join("weak_map.json");
            if !weak_map_path.exists() {
                fs::File::create(&weak_map_path)
                    .and_then(|mut f| f.write_all(b"{}"))
                    .context(format!(
                        "failed to create new toolchain weak map file: {}",
                        weak_map_path.display()
                    ))?;
            }
            let weak_map = fs::File::open(&weak_map_path)
                .map_err(Error::from)
                .and_then(|f| serde_json::from_reader(f).map_err(Error::from))
                .context(format!(
                    "failed to load toolchain weak map: {}",
                    weak_map_path.display()
                ))?;

            let tc_cache_dir = cache_dir.join("tc");
            let cache = TcCache::new(&tc_cache_dir, cache_size)
                .map(Mutex::new)
                .context("failed to initialise a toolchain cache")?;

            // Load in toolchain configuration
            let mut custom_toolchain_paths = HashMap::new();
            let mut disabled_toolchains = HashSet::new();
            for ct in toolchain_configs.iter() {
                match ct {
                    config::DistToolchainConfig::PathOverride {
                        compiler_executable,
                        archive,
                        archive_compiler_executable,
                    } => {
                        debug!(
                            "Registering custom toolchain for {}",
                            compiler_executable.display()
                        );
                        let custom_tc = CustomToolchain {
                            archive: archive.clone(),
                            compiler_executable: archive_compiler_executable.clone(),
                        };
                        if custom_toolchain_paths
                            .insert(compiler_executable.clone(), (custom_tc, None))
                            .is_some()
                        {
                            bail!("Multiple toolchains for {}", compiler_executable.display())
                        }
                        if disabled_toolchains.contains(compiler_executable) {
                            bail!(
                                "Override for toolchain {} conflicts with it being disabled",
                                compiler_executable.display()
                            )
                        }
                    }
                    config::DistToolchainConfig::NoDist {
                        compiler_executable,
                    } => {
                        debug!("Disabling toolchain {}", compiler_executable.display());
                        if !disabled_toolchains.insert(compiler_executable.clone()) {
                            bail!(
                                "Disabled toolchain {} multiple times",
                                compiler_executable.display()
                            )
                        }
                        if custom_toolchain_paths.contains_key(compiler_executable) {
                            bail!(
                                "Override for toolchain {} conflicts with it being disabled",
                                compiler_executable.display()
                            )
                        }
                    }
                }
            }
            let custom_toolchain_paths = Mutex::new(custom_toolchain_paths);

            Ok(Self {
                cache_dir,
                cache,
                custom_toolchain_archives: Mutex::new(HashMap::new()),
                custom_toolchain_paths,
                disabled_toolchains,
                // TODO: shouldn't clear on restart, but also should have some
                // form of pruning
                weak_map: Mutex::new(weak_map),
            })
        }

        // Get the bytes of a toolchain tar
        // TODO: by this point the toolchain should be known to exist
        pub fn get_toolchain(&self, tc: &Toolchain) -> Result<Option<fs::File>> {
            // TODO: be more relaxed about path casing and slashes on Windows
            let file = if let Some(custom_tc_archive) = self
                .custom_toolchain_archives
                .lock()
                .expect("custom toolchain archives lock poisoned")
                .get(tc)
            {
                fs::File::open(custom_tc_archive).with_context(|| {
                    format!(
                        "could not open file for toolchain {}",
                        custom_tc_archive.display()
                    )
                })?
            } else {
                match self.cache.lock().expect("cache lock poisoned").get_file(tc) {
                    Ok(file) => file,
                    Err(LruError::FileNotInCache) => return Ok(None),
                    Err(e) => return Err(e).context("error while retrieving toolchain from cache"),
                }
            };
            Ok(Some(file))
        }
        // If the toolchain doesn't already exist, create it and insert into the cache
        pub fn put_toolchain(
            &self,
            compiler_path: &Path,
            weak_key: &str,
            toolchain_packager: Box<dyn ToolchainPackager>,
        ) -> Result<(Toolchain, Option<(String, PathBuf)>)> {
            if self.disabled_toolchains.contains(compiler_path) {
                bail!(
                    "Toolchain distribution for {} is disabled",
                    compiler_path.display()
                )
            }
            if let Some(tc_and_paths) = self.get_custom_toolchain(compiler_path) {
                debug!("Using custom toolchain for {:?}", compiler_path);
                let (tc, compiler_path, archive) = tc_and_paths?;
                return Ok((tc, Some((compiler_path, archive))));
            }
            // Only permit one toolchain creation at a time. Not an issue if there are multiple attempts
            // to create the same toolchain, just a waste of time
            let mut cache = self.cache.lock().expect("cache lock poisoned");
            if let Some(archive_id) = self.weak_to_strong(weak_key) {
                let tc = Toolchain { archive_id };
                match cache.get_file(&tc) {
                    Ok(_) => {
                        debug!("Using cached toolchain {} -> {}", weak_key, tc.archive_id);
                        return Ok((tc, None));
                    }
                    Err(LruError::FileNotInCache) => {}
                    Err(LruError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e).context("error while validating cached toolchain");
                    }
                }
                debug!(
                    "Weak toolchain mapping {} -> {} is stale; repackaging",
                    weak_key, tc.archive_id
                );
            }
            debug!("Weak key {} requires toolchain packaging", weak_key);
            let tmpfile = tempfile::NamedTempFile::new_in(self.cache_dir.join("toolchain_tmp"))?;
            toolchain_packager
                .write_pkg(fs_err::File::from_parts(tmpfile.reopen()?, tmpfile.path()))
                .context("Could not package toolchain")?;
            let tc = cache.insert_file(tmpfile.path())?;
            self.record_weak(weak_key.to_owned(), tc.archive_id.clone())?;
            Ok((tc, None))
        }

        pub fn get_custom_toolchain(
            &self,
            compiler_path: &Path,
        ) -> Option<Result<(Toolchain, String, PathBuf)>> {
            match self
                .custom_toolchain_paths
                .lock()
                .expect("custom toolchain paths lock poisoned")
                .get_mut(compiler_path)
            {
                Some((custom_tc, Some(tc))) => Some(Ok((
                    tc.clone(),
                    custom_tc.compiler_executable.clone(),
                    custom_tc.archive.clone(),
                ))),
                Some((custom_tc, maybe_tc @ None)) => {
                    let archive_id = match path_key(&custom_tc.archive) {
                        Ok(archive_id) => archive_id,
                        Err(e) => return Some(Err(e)),
                    };
                    let tc = Toolchain { archive_id };
                    *maybe_tc = Some(tc.clone());
                    // If this entry already exists, someone has two custom toolchains with the same strong hash
                    if let Some(old_path) = self
                        .custom_toolchain_archives
                        .lock()
                        .expect("custom toolchain archives lock poisoned")
                        .insert(tc.clone(), custom_tc.archive.clone())
                    {
                        // Log a warning if the user has identical toolchains at two different locations - it's
                        // not strictly wrong, but it is a bit odd
                        if old_path != custom_tc.archive {
                            warn!(
                                "Detected interchangeable toolchain archives at {} and {}",
                                old_path.display(),
                                custom_tc.archive.display()
                            );
                        }
                    }
                    Some(Ok((
                        tc,
                        custom_tc.compiler_executable.clone(),
                        custom_tc.archive.clone(),
                    )))
                }
                None => None,
            }
        }

        fn weak_to_strong(&self, weak_key: &str) -> Option<String> {
            self.weak_map
                .lock()
                .expect("weak map lock poisoned")
                .get(weak_key)
                .map(String::to_owned)
        }
        fn record_weak(&self, weak_key: String, key: String) -> Result<()> {
            let mut weak_map = self.weak_map.lock().expect("weak map lock poisoned");
            weak_map.insert(weak_key, key);
            let weak_map_path = self.cache_dir.join("weak_map.json");
            fs::File::create(weak_map_path)
                .map_err(Error::from)
                .and_then(|f| serde_json::to_writer(f, &*weak_map).map_err(Error::from))
                .context("failed to enter toolchain in weak map")
        }
    }

    #[cfg(test)]
    mod test {
        use crate::config;
        use crate::test::utils::create_file;
        use std::io::Write;

        use super::ClientToolchains;

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        mod stale_weak_mapping {
            use super::ClientToolchains;
            use std::io::Write;

            struct StaticToolchainPackager;

            impl crate::dist::pkg::ToolchainPackager for StaticToolchainPackager {
                fn write_pkg(self: Box<Self>, mut f: fs_err::File) -> crate::errors::Result<()> {
                    f.write_all(b"toolchain_contents")?;
                    Ok(())
                }
            }

            fn cached_toolchain() -> anyhow::Result<(
                tempfile::TempDir,
                std::path::PathBuf,
                ClientToolchains,
                crate::dist::Toolchain,
            )> {
                let td = tempfile::Builder::new().prefix("sccache").tempdir()?;
                let cache_dir = td.path().join("cache");
                let client = ClientToolchains::new(&cache_dir, 1024 * 1024, &[])?;
                let (toolchain, _) = client.put_toolchain(
                    "/my/compiler".as_ref(),
                    "weak_key",
                    Box::new(StaticToolchainPackager),
                )?;
                assert!(client.get_toolchain(&toolchain)?.is_some());
                Ok((td, cache_dir, client, toolchain))
            }

            #[test]
            fn stale_weak_mapping_repackages_missing_archive() -> anyhow::Result<()> {
                let (_td, cache_dir, first, toolchain) = cached_toolchain()?;
                drop(first);

                std::fs::remove_dir_all(cache_dir.join("tc"))?;

                let second = ClientToolchains::new(&cache_dir, 1024 * 1024, &[])?;
                let (repacked, _) = second.put_toolchain(
                    "/my/compiler".as_ref(),
                    "weak_key",
                    Box::new(StaticToolchainPackager),
                )?;

                assert_eq!(repacked, toolchain);
                assert!(second.get_toolchain(&repacked)?.is_some());
                Ok(())
            }

            #[test]
            fn missing_archive_file_repackages_without_restart() -> anyhow::Result<()> {
                let (_td, cache_dir, client, toolchain) = cached_toolchain()?;

                let archive_path = cache_dir
                    .join("tc")
                    .join(&toolchain.archive_id[0..1])
                    .join(&toolchain.archive_id[1..2])
                    .join(&toolchain.archive_id);
                std::fs::remove_file(archive_path)?;

                let (repacked, _) = client.put_toolchain(
                    "/my/compiler".as_ref(),
                    "weak_key",
                    Box::new(StaticToolchainPackager),
                )?;
                assert_eq!(repacked, toolchain);
                assert!(client.get_toolchain(&repacked)?.is_some());
                Ok(())
            }
        }

        struct PanicToolchainPackager;
        impl PanicToolchainPackager {
            fn new() -> Box<Self> {
                Box::new(PanicToolchainPackager)
            }
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        impl crate::dist::pkg::ToolchainPackager for PanicToolchainPackager {
            fn write_pkg(self: Box<Self>, _f: super::fs::File) -> crate::errors::Result<()> {
                panic!("should not have called packager")
            }
        }

        #[test]
        fn test_client_toolchains_custom() {
            let td = tempfile::Builder::new()
                .prefix("sccache")
                .tempdir()
                .unwrap();

            let ct1 =
                create_file(td.path(), "ct1", |mut f| f.write_all(b"toolchain_contents")).unwrap();

            let client_toolchains = ClientToolchains::new(
                &td.path().join("cache"),
                1024,
                &[config::DistToolchainConfig::PathOverride {
                    compiler_executable: "/my/compiler".into(),
                    archive: ct1.clone(),
                    archive_compiler_executable: "/my/compiler/in_archive".into(),
                }],
            )
            .unwrap();

            let (_tc, newpath) = client_toolchains
                .put_toolchain(
                    "/my/compiler".as_ref(),
                    "weak_key",
                    PanicToolchainPackager::new(),
                )
                .unwrap();
            assert!(newpath.unwrap() == ("/my/compiler/in_archive".to_string(), ct1));
        }

        #[test]
        fn test_client_toolchains_custom_multiuse_archive() {
            let td = tempfile::Builder::new()
                .prefix("sccache")
                .tempdir()
                .unwrap();

            let ct1 =
                create_file(td.path(), "ct1", |mut f| f.write_all(b"toolchain_contents")).unwrap();

            let client_toolchains = ClientToolchains::new(
                &td.path().join("cache"),
                1024,
                &[
                    config::DistToolchainConfig::PathOverride {
                        compiler_executable: "/my/compiler".into(),
                        archive: ct1.clone(),
                        archive_compiler_executable: "/my/compiler/in_archive".into(),
                    },
                    // Uses the same archive, but a maps a different external compiler to a different archive compiler
                    config::DistToolchainConfig::PathOverride {
                        compiler_executable: "/my/compiler2".into(),
                        archive: ct1.clone(),
                        archive_compiler_executable: "/my/compiler2/in_archive".into(),
                    },
                    // Uses the same archive, but a maps a different external compiler to the same archive compiler as the first
                    config::DistToolchainConfig::PathOverride {
                        compiler_executable: "/my/compiler3".into(),
                        archive: ct1.clone(),
                        archive_compiler_executable: "/my/compiler/in_archive".into(),
                    },
                ],
            )
            .unwrap();

            let (_tc, newpath) = client_toolchains
                .put_toolchain(
                    "/my/compiler".as_ref(),
                    "weak_key",
                    PanicToolchainPackager::new(),
                )
                .unwrap();
            assert!(newpath.unwrap() == ("/my/compiler/in_archive".to_string(), ct1.clone()));
            let (_tc, newpath) = client_toolchains
                .put_toolchain(
                    "/my/compiler2".as_ref(),
                    "weak_key2",
                    PanicToolchainPackager::new(),
                )
                .unwrap();
            assert!(newpath.unwrap() == ("/my/compiler2/in_archive".to_string(), ct1.clone()));
            let (_tc, newpath) = client_toolchains
                .put_toolchain(
                    "/my/compiler3".as_ref(),
                    "weak_key2",
                    PanicToolchainPackager::new(),
                )
                .unwrap();
            assert!(newpath.unwrap() == ("/my/compiler/in_archive".to_string(), ct1));
        }

        #[test]
        fn test_client_toolchains_nodist() {
            let td = tempfile::Builder::new()
                .prefix("sccache")
                .tempdir()
                .unwrap();

            let client_toolchains = ClientToolchains::new(
                &td.path().join("cache"),
                1024,
                &[config::DistToolchainConfig::NoDist {
                    compiler_executable: "/my/compiler".into(),
                }],
            )
            .unwrap();

            assert!(
                client_toolchains
                    .put_toolchain(
                        "/my/compiler".as_ref(),
                        "weak_key",
                        PanicToolchainPackager::new()
                    )
                    .is_err()
            );
        }

        #[test]
        fn test_client_toolchains_custom_nodist_conflict() {
            let td = tempfile::Builder::new()
                .prefix("sccache")
                .tempdir()
                .unwrap();

            let ct1 =
                create_file(td.path(), "ct1", |mut f| f.write_all(b"toolchain_contents")).unwrap();

            let client_toolchains = ClientToolchains::new(
                &td.path().join("cache"),
                1024,
                &[
                    config::DistToolchainConfig::PathOverride {
                        compiler_executable: "/my/compiler".into(),
                        archive: ct1,
                        archive_compiler_executable: "/my/compiler".into(),
                    },
                    config::DistToolchainConfig::NoDist {
                        compiler_executable: "/my/compiler".into(),
                    },
                ],
            );
            assert!(client_toolchains.is_err());
        }
    }
}

pub struct TcCache {
    inner: LruDiskCache,
    uploads: HashMap<Toolchain, Weak<AsyncMutex<()>>>,
}

impl TcCache {
    pub fn new(cache_dir: &Path, cache_size: u64) -> Result<TcCache> {
        trace!("Using TcCache({:?}, {})", cache_dir, cache_size);
        Ok(TcCache {
            inner: LruDiskCache::new(cache_dir, cache_size)?,
            uploads: HashMap::new(),
        })
    }

    pub fn contains_toolchain(&self, tc: &Toolchain) -> bool {
        self.inner.contains_key(make_lru_key_path(&tc.archive_id))
    }

    fn staging_file(&self) -> io::Result<tempfile::NamedTempFile> {
        tempfile::Builder::new()
            .prefix(TEMPFILE_PREFIX)
            .tempfile_in(self.inner.path())
    }

    /// Keep the cache available to other jobs while the client uploads.
    pub async fn insert_stream(
        cache: Arc<Mutex<Self>>,
        tc: Toolchain,
        reader: super::ToolchainReader<'_>,
    ) -> Result<()> {
        // Wait without holding the disk cache lock. If the uploader fails or is
        // cancelled, the next waiter can stage its own copy instead.
        let upload = tokio::task::spawn_blocking({
            let cache = cache.clone();
            let tc = tc.clone();
            move || {
                let mut cache = cache.lock().expect("cache lock poisoned");
                if cache.contains_toolchain(&tc) {
                    return None;
                }
                if let Some(upload) = cache.uploads.get(&tc).and_then(Weak::upgrade) {
                    return Some(upload);
                }
                cache.uploads.retain(|_, upload| upload.strong_count() > 0);
                let upload = Arc::new(AsyncMutex::new(()));
                cache.uploads.insert(tc, Arc::downgrade(&upload));
                Some(upload)
            }
        })
        .await?;
        let Some(upload) = upload else {
            return Ok(());
        };
        let guard = upload.lock_owned().await;
        let staging = tokio::task::spawn_blocking({
            let cache = cache.clone();
            let tc = tc.clone();
            move || {
                let cache = cache.lock().expect("cache lock poisoned");
                if cache.contains_toolchain(&tc) {
                    return Ok(None);
                }
                cache
                    .staging_file()
                    .map(|file| Some((file, cache.inner.capacity(), guard)))
            }
        })
        .await??;
        let Some((tmp, remaining, guard)) = staging else {
            return Ok(());
        };
        let (file, path) = tmp.into_parts();

        let digest = write_file_with_digest(reader, remaining, file).await?;

        tokio::task::spawn_blocking(move || {
            // Move the lock into the blocking task so cancelling the upload
            // cannot release it before the toolchain is added to the cache.
            let _guard = guard;
            let mut cache = cache.lock().expect("cache lock poisoned");
            cache.publish(&tc, path, digest.finish())
        })
        .await?
    }

    #[cfg(all(test, feature = "dist-server"))]
    pub(super) fn has_duplicate_upload(&self, tc: &Toolchain) -> bool {
        self.uploads
            .get(tc)
            .is_some_and(|lock| lock.strong_count() > 1)
    }

    pub fn insert_with<F: FnOnce(fs::File) -> io::Result<()>>(
        &mut self,
        tc: &Toolchain,
        with: F,
    ) -> Result<()> {
        let tmp = self.staging_file()?.into_temp_path();
        with(fs::File::create(&*tmp)?)?;
        let verified_archive_id = file_key(fs::File::open(&*tmp)?)?;
        self.publish(tc, tmp, verified_archive_id)
    }

    fn publish(
        &mut self,
        tc: &Toolchain,
        tmp: tempfile::TempPath,
        verified_archive_id: String,
    ) -> Result<()> {
        // Only a file whose digest matches goes under the archive id: otherwise later jobs
        // for that id would be told it is cached and run another client's upload.
        if verified_archive_id != tc.archive_id {
            return Err(anyhow!("written file does not match expected hash key"));
        }
        // Another job may have finished uploading the same archive first.
        if !self.contains_toolchain(tc) {
            self.inner
                .insert_file(make_lru_key_path(&tc.archive_id), &*tmp)?;
        }
        Ok(())
    }

    pub fn get_file(&mut self, tc: &Toolchain) -> LruResult<fs::File> {
        self.inner.get_file(make_lru_key_path(&tc.archive_id))
    }

    pub fn get(&mut self, tc: &Toolchain) -> LruResult<Box<dyn ReadSeek>> {
        self.inner.get(make_lru_key_path(&tc.archive_id))
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn remove(&mut self, tc: &Toolchain) -> LruResult<()> {
        self.inner.remove(make_lru_key_path(&tc.archive_id))
    }

    #[cfg(feature = "dist-client")]
    fn insert_file(&mut self, path: &Path) -> Result<Toolchain> {
        let archive_id = path_key(path)?;
        self.inner
            .insert_file(make_lru_key_path(&archive_id), path)?;
        Ok(Toolchain { archive_id })
    }
}

async fn write_file_with_digest(
    mut reader: super::ToolchainReader<'_>,
    mut remaining: u64,
    file: std::fs::File,
) -> anyhow::Result<Digest> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut file = tokio::fs::File::from_std(file);
    let mut digest = Digest::new();
    let mut buf = vec![0; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(n as u64)
            .ok_or_else(|| anyhow!("toolchain exceeds cache capacity"))?;
        digest.update(&buf[..n]);
        file.write_all(&buf[..n]).await?;
    }
    file.flush().await?;
    Ok(digest)
}

#[cfg(feature = "dist-client")]
fn path_key(path: &Path) -> Result<String> {
    file_key(fs::File::open(path)?)
}

fn file_key<R: Read>(rdr: R) -> Result<String> {
    Digest::reader_sync(rdr)
}
/// Make a path to the cache entry with key `key`.
fn make_lru_key_path(key: &str) -> PathBuf {
    Path::new(&key[0..1]).join(&key[1..2]).join(key)
}

#[cfg(test)]
mod tc_cache_test {
    use super::{TcCache, file_key};
    use crate::dist::Toolchain;
    use std::io::{self, Write};

    fn upload(cache: &mut TcCache, tc: &Toolchain, contents: &'static [u8]) -> anyhow::Result<()> {
        cache.insert_with(tc, |mut f| f.write_all(contents))
    }

    fn cache_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        walkdir::WalkDir::new(dir)
            .into_iter()
            .map(|e| e.unwrap())
            .filter(|e| e.file_type().is_file() && e.file_name() != "CACHEDIR.TAG")
            .map(|e| e.into_path())
            .collect()
    }

    // An empty cache, and the toolchain whose archive is b"genuine toolchain".
    fn genuine_toolchain_cache() -> (tempfile::TempDir, TcCache, Toolchain) {
        let td = tempfile::tempdir().unwrap();
        let cache = TcCache::new(td.path(), 1024).unwrap();
        let tc = Toolchain {
            archive_id: file_key(&b"genuine toolchain"[..]).unwrap(),
        };
        (td, cache, tc)
    }

    #[test_case::test_case(false; "after successful upload")]
    #[test_case::test_case(true; "after cancelled upload")]
    #[tokio::test]
    async fn concurrent_uploads_stage_only_one_copy_per_archive(cancel_first: bool) {
        use crate::dist::ToolchainReader;
        use futures::{StreamExt, stream::FuturesUnordered};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;

        let (dir, cache, tc) = genuine_toolchain_cache();
        let cache = Arc::new(Mutex::new(cache));
        let (mut writer, reader) = tokio::io::duplex(1);
        let mut first = Box::pin(TcCache::insert_stream(
            cache.clone(),
            tc.clone(),
            ToolchainReader::new(reader),
        ));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            // With a one-byte pipe this cannot finish until the first upload is staged.
            tokio::select! {
                result = &mut first => panic!("upload finished before EOF: {result:?}"),
                result = writer.write_all(b"genuine ") => result.unwrap(),
            }
            let mut duplicates = (0..8).map(|_| {
                TcCache::insert_stream(
                    cache.clone(),
                    tc.clone(),
                    ToolchainReader::new(&b"genuine toolchain"[..]),
                )
            }).collect::<FuturesUnordered<_>>();
            let other = Toolchain {
                archive_id: file_key(&b"other"[..]).unwrap(),
            };
            tokio::select! {
                biased;
                result = duplicates.next() => panic!("duplicate finished before the first: {result:?}"),
                result = TcCache::insert_stream(cache.clone(), other, ToolchainReader::new(&b"other"[..])) => result.unwrap(),
            }
            // Only the unrelated archive and the first, incomplete upload should exist.
            assert_eq!(cache_files(dir.path()).len(), 2);
            assert!(!cache.lock().unwrap().contains_toolchain(&tc));
            if cancel_first {
                drop(first);
            } else {
                let send = async {
                    writer.write_all(b"toolchain").await.unwrap();
                    writer.shutdown().await.unwrap();
                };
                let (result, ()) = tokio::join!(first, send);
                result.unwrap();
            }
            while let Some(result) = duplicates.next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
        assert!(cache.lock().unwrap().contains_toolchain(&tc));
        assert_eq!(cache_files(dir.path()).len(), 2);
    }

    #[test]
    fn test_insert_with_keeps_matching_upload() {
        let (td, mut cache, tc) = genuine_toolchain_cache();
        upload(&mut cache, &tc, b"genuine toolchain").unwrap();
        assert!(cache.contains_toolchain(&tc));
        assert_eq!(cache_files(td.path()).len(), 1);
    }

    #[test]
    fn test_insert_with_drops_upload_failing_hash_check() {
        let (td, mut cache, tc) = genuine_toolchain_cache();
        assert!(upload(&mut cache, &tc, b"another client's toolchain").is_err());
        assert!(!cache.contains_toolchain(&tc));
        assert!(cache_files(td.path()).is_empty());
        // The genuine upload must still be accepted afterwards.
        upload(&mut cache, &tc, b"genuine toolchain").unwrap();
        assert!(cache.contains_toolchain(&tc));
    }

    #[test]
    fn test_insert_with_drops_interrupted_upload() {
        let (td, mut cache, tc) = genuine_toolchain_cache();
        let res = cache.insert_with(&tc, |mut f| {
            f.write_all(b"genuine")?;
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset"))
        });
        assert!(res.is_err());
        assert!(!cache.contains_toolchain(&tc));
        assert!(cache_files(td.path()).is_empty());
    }
}
