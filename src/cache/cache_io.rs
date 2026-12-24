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

use super::utils::{get_file_mode, set_file_mode};
use crate::errors::*;
use fs_err as fs;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{Cursor, ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use zip::read::{ArchiveOffset, Config as ZipReadConfig};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, System, ZipArchive, ZipWriter};

/// Cache object sourced by a file.
#[derive(Clone)]
pub struct FileObjectSource {
    /// Identifier for this object. Should be unique within a compilation unit.
    /// Note that a compilation unit is a single source file in C/C++ and a crate in Rust.
    pub key: String,
    /// Absolute path to the file.
    pub path: PathBuf,
    /// Whether the file must be present on disk and is essential for the compilation.
    pub optional: bool,
}

/// Result of a cache lookup.
pub enum Cache {
    /// Result was found in cache.
    Hit(CacheRead),
    /// Result was not found in cache.
    Miss,
    /// Do not cache the results of the compilation.
    None,
    /// Cache entry should be ignored, force compilation.
    Recache,
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Cache::Hit(_) => write!(f, "Cache::Hit(...)"),
            Cache::Miss => write!(f, "Cache::Miss"),
            Cache::None => write!(f, "Cache::None"),
            Cache::Recache => write!(f, "Cache::Recache"),
        }
    }
}

/// CacheMode is used to represent which mode we are using.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheMode {
    /// Only read cache from storage.
    ReadOnly,
    /// Full support of cache storage: read and write.
    ReadWrite,
}

/// Trait objects can't be bounded by more than one non-builtin trait.
pub trait ReadSeek: Read + Seek + Send {}

impl<T: Read + Seek + Send> ReadSeek for T {}

/// Data stored in the compiler cache.
pub struct CacheRead {
    zip: ZipArchive<Box<dyn ReadSeek>>,
}

/// Represents a failure to decompress stored object data.
#[derive(Debug)]
pub struct DecompressionFailure;

impl std::fmt::Display for DecompressionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "failed to decompress content")
    }
}

impl std::error::Error for DecompressionFailure {}

impl CacheRead {
    /// Create a cache entry from `reader`.
    pub fn from<R>(reader: R) -> Result<CacheRead>
    where
        R: ReadSeek + 'static,
    {
        // Cache entries are standalone ZIP archives written by CacheWrite, so the
        // archive always starts at byte 0. Avoid zip's generic embedded-archive scan.
        let config = ZipReadConfig {
            archive_offset: ArchiveOffset::Known(0),
        };
        let z = ZipArchive::with_config(config, Box::new(reader) as Box<dyn ReadSeek>)
            .context("Failed to parse cache entry")?;
        Ok(CacheRead { zip: z })
    }

    /// Get an object from this cache entry at `name` and write it to `to`.
    /// If the file has stored permissions, return them.
    pub fn get_object<T>(&mut self, name: &str, to: &mut T) -> Result<Option<u32>>
    where
        T: Write + ?Sized,
    {
        let file = self.zip.by_name(name).or(Err(DecompressionFailure))?;
        if file.compression() != CompressionMethod::Stored {
            bail!(DecompressionFailure);
        }
        let mode = file.unix_mode();
        zstd::stream::copy_decode(file, to).or(Err(DecompressionFailure))?;
        Ok(mode)
    }

    /// Get the stdout from this cache entry, if it exists.
    pub fn get_stdout(&mut self) -> Vec<u8> {
        self.get_bytes("stdout")
    }

    /// Get the stderr from this cache entry, if it exists.
    pub fn get_stderr(&mut self) -> Vec<u8> {
        self.get_bytes("stderr")
    }

    fn get_bytes(&mut self, name: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        drop(self.get_object(name, &mut bytes));
        bytes
    }

    pub async fn extract_objects<T>(
        mut self,
        objects: T,
        pool: &tokio::runtime::Handle,
    ) -> Result<()>
    where
        T: IntoIterator<Item = FileObjectSource> + Send + Sync + 'static,
    {
        pool.spawn_blocking(move || {
            for FileObjectSource {
                key,
                path,
                optional,
            } in objects
            {
                write_output(&path, optional, |to| self.get_object(&key, to))?;
            }
            Ok(())
        })
        .await?
    }
}

/// Write an output file with the contents `fill` produces, which returns the
/// file mode to set, if any. If `optional`, a failure of `fill` leaves the file
/// alone instead of failing.
pub fn write_output<F>(path: &Path, optional: bool, mut fill: F) -> Result<()>
where
    F: FnMut(&mut dyn Write) -> Result<Option<u32>>,
{
    if is_path_null(path) {
        // For unix, this is just a fast path to discard such outputs,
        // so it is not an issue if `is_path_null` has false-negatives.
        // But for Windows, since `NUL` looks like a relative path, the
        // temporary file creation logic would happily succeed, creating
        // a temp file in the CWD, but then the subsequent `persist`
        // would fail with `ERROR_ALREADY_EXISTS`, since `NUL` always
        // exists and cannot be `replaced`, so we really need to
        // short-circuit more of such cases on Windows.
        debug!("Skipping output to {}", path.display());
        return Ok(());
    }
    let dir = match path.parent() {
        Some(d) => d,
        None => bail!("Output file without a parent directory!"),
    };
    // Write the cache entry to a tempfile and then atomically
    // move it to its final location so that other rustc invocations
    // happening in parallel don't see a partially-written file.
    match (NamedTempFile::new_in(dir), optional) {
        (Ok(mut tmp), _) => {
            match (fill(&mut tmp), optional) {
                (Ok(mode), _) => {
                    tmp.persist(path)?;
                    if let Some(mode) = mode {
                        set_file_mode(path, mode)?;
                    }
                }
                (Err(e), false) => return Err(e),
                // skip if no object found and it's optional
                (Err(_), true) => {}
            }
        }
        (Err(e), false) => {
            // Fall back to writing directly to the final location
            warn!("Failed to create temp file on the same file system: {e}");
            let mut f = std::fs::File::create(path)?;
            // `optional` is false in this branch, so do not ignore errors
            let mode = fill(&mut f)?;
            if let Some(mode) = mode
                && let Err(e) = set_file_mode(path, mode)
            {
                // Here we ignore errors from setting file mode because
                // if we could not create a temp file in the same directory,
                // we probably can't set the mode either (e.g. /dev/stuff)
                warn!("Failed to reset file mode: {e}");
            }
        }
        // skip if no object found and it's optional
        (Err(_), true) => {}
    }
    Ok(())
}

#[cfg(unix)]
fn is_path_null(path: &Path) -> bool {
    path == Path::new("/dev/null")
}

#[cfg(windows)]
fn is_path_null(path: &Path) -> bool {
    // For Windows, it appears that `NUL` with whatever extension is also a blackhole
    // (at least for `CreateFileX`), so it does not suffice to check for an exact match
    // Also note that gcc, cl.exe, et al. append a correct extension automatically even
    // if the user asks for output to `NUL`.
    let Some(stem) = path.file_stem() else {
        return false;
    };
    stem.eq_ignore_ascii_case("NUL")
}

/// Data to be stored in the compiler cache.
pub struct CacheWrite {
    zip: ZipWriter<Cursor<Vec<u8>>>,
}

impl CacheWrite {
    /// Create a new, empty cache entry.
    pub fn new() -> CacheWrite {
        CacheWrite {
            zip: ZipWriter::new(Cursor::new(vec![])),
        }
    }

    /// Create a new cache entry populated with the contents of `objects`.
    pub async fn from_objects<T>(objects: T, pool: &tokio::runtime::Handle) -> Result<CacheWrite>
    where
        T: IntoIterator<Item = FileObjectSource> + Send + Sync + 'static,
    {
        pool.spawn_blocking(move || {
            let mut entry = CacheWrite::new();
            for FileObjectSource {
                key,
                path,
                optional,
            } in objects
            {
                let f =
                    open_output(&path).with_context(|| format!("failed to open file `{:?}`", path));
                match (f, optional) {
                    (Ok(mut f), _) => {
                        let mode = get_file_mode(&f)?;
                        entry.put_object(&key, &mut f, mode).with_context(|| {
                            format!("failed to put object `{:?}` in cache entry", path)
                        })?;
                    }
                    (Err(e), false) => return Err(e),
                    (Err(_), true) => continue,
                }
            }
            Ok(entry)
        })
        .await?
    }

    /// Add an object containing the contents of `from` to this cache entry at `name`.
    /// If `mode` is `Some`, store the file entry with that mode.
    pub fn put_object<T>(&mut self, name: &str, from: &mut T, mode: Option<u32>) -> Result<()>
    where
        T: Read,
    {
        // We're going to declare the compression method as "stored",
        // but we're actually going to store zstd-compressed blobs.
        // zip 0.6 wrote entries with Unix creator metadata on every platform.
        // Preserve that cache format explicitly with zip 9.
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .system(System::Unix);
        let opts = if let Some(mode) = mode {
            opts.unix_permissions(mode)
        } else {
            opts
        };
        self.zip
            .start_file(name, opts)
            .context("Failed to start cache entry object")?;

        let compression_level = std::env::var("SCCACHE_CACHE_ZSTD_LEVEL")
            .ok()
            .and_then(|value| value.parse::<i32>().ok())
            .unwrap_or(3);
        zstd::stream::copy_encode(from, &mut self.zip, compression_level)?;
        Ok(())
    }

    pub fn put_stdout(&mut self, bytes: &[u8]) -> Result<()> {
        self.put_bytes("stdout", bytes)
    }

    pub fn put_stderr(&mut self, bytes: &[u8]) -> Result<()> {
        self.put_bytes("stderr", bytes)
    }

    fn put_bytes(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        if !bytes.is_empty() {
            let mut cursor = Cursor::new(bytes);
            return self.put_object(name, &mut cursor, None);
        }
        Ok(())
    }

    /// Finish writing data to the cache entry writer, and return the data.
    pub fn finish(self) -> Result<Vec<u8>> {
        let CacheWrite { zip } = self;
        let cur = zip.finish().context("Failed to finish cache entry zip")?;
        Ok(cur.into_inner())
    }
}

impl Default for CacheWrite {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether `path` is a regular file outside procfs, or does not exist. A link is not something the
/// compiler wrote, and storing it would store whatever it points to. Files in procfs, such as
/// server state under /proc, look regular. Links in the directories above `path` are followed.
pub fn is_regular_or_absent(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            meta.is_file()
                && open_output(path).map_or_else(|e| e.kind() != ErrorKind::InvalidInput, |_| true)
        }
        Err(_) => true,
    }
}

/// Opens an output for storing. It must be a regular file outside procfs and not a link, checked
/// on the file that is opened rather than on an earlier look at its path.
pub fn open_output(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use fs_err::os::unix::fs::OpenOptionsExt;
        // Don't follow a link, and don't wait for a writer if this is a FIFO.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "output is not a regular file",
        ));
    }
    if is_on_procfs(&file)? {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "output is in procfs",
        ));
    }
    Ok(file)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
// The types of `f_type` and `PROC_SUPER_MAGIC` differ between targets, so a
// cast that does nothing on one target is needed on another.
#[allow(clippy::unnecessary_cast)]
fn is_on_procfs(file: &fs::File) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;

    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor is open, and `stat` is only read once fstatfs has filled it.
    unsafe {
        if libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(stat.assume_init().f_type as i64 == libc::PROC_SUPER_MAGIC as i64)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn is_on_procfs(_file: &fs::File) -> std::io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_entry_roundtrip_preserves_zip_format() {
        let payload = b"cache payload";
        let mut source = Cursor::new(payload);
        let mut cache_write = CacheWrite::new();
        cache_write
            .put_object("object", &mut source, Some(0o755))
            .unwrap();
        let cache_bytes = cache_write.finish().unwrap();
        assert_eq!(&cache_bytes[..4], b"PK\x03\x04");

        let mut cache_read = CacheRead::from(Cursor::new(cache_bytes)).unwrap();
        let mut output = Vec::new();
        let mode = cache_read
            .get_object("object", &mut output)
            .unwrap()
            .unwrap();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(output, payload);
    }

    #[test]
    fn test_write_output() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let fill = |to: &mut dyn Write| {
            to.write_all(b"contents")?;
            Ok(None)
        };
        write_output(&path, false, fill).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"contents");

        assert!(write_output(Path::new(""), false, fill).is_err());
    }

    #[test]
    fn test_write_output_fill_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let fail = |_: &mut dyn Write| -> Result<Option<u32>> { bail!("no object") };

        write_output(&path, true, fail).unwrap();
        assert!(!path.exists());

        assert!(write_output(&path, false, fail).is_err());
        assert!(!path.exists());
    }

    /// An output in a directory that does not exist is an error, unless it is
    /// optional.
    #[test]
    fn test_write_output_no_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("out");
        let fill = |_: &mut dyn Write| Ok(None);

        write_output(&path, true, fill).unwrap();
        assert!(write_output(&path, false, fill).is_err());
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_extract_object_to_devnull_works() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .worker_threads(1)
            .build()
            .unwrap();

        let pool = runtime.handle();

        let cache_data = CacheWrite::new();
        let cache_read =
            CacheRead::from(std::io::Cursor::new(cache_data.finish().unwrap())).unwrap();

        let objects = vec![FileObjectSource {
            key: "test_key".to_string(),
            path: PathBuf::from("/dev/null"),
            optional: false,
        }];

        let result = runtime.block_on(cache_read.extract_objects(objects, pool));
        assert!(result.is_ok(), "Extracting to /dev/null should succeed");
    }

    #[cfg(unix)]
    #[test]
    fn test_extract_object_to_dev_fd_something() {
        // Open a pipe, write to `/dev/fd/{fd}` and check the other end that the correct data was written.
        use std::os::fd::AsRawFd;
        use tokio::io::AsyncReadExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .worker_threads(1)
            .build()
            .unwrap();
        let pool = runtime.handle();
        let mut cache_data = CacheWrite::new();
        let data = b"test data";
        cache_data.put_bytes("test_key", data).unwrap();
        let cache_read =
            CacheRead::from(std::io::Cursor::new(cache_data.finish().unwrap())).unwrap();
        runtime.block_on(async {
            let (sender, mut receiver) = tokio::net::unix::pipe::pipe().unwrap();
            let sender_fd = sender.into_blocking_fd().unwrap();
            let raw_fd = sender_fd.as_raw_fd();
            let fd_path = PathBuf::from(format!("/dev/fd/{raw_fd}"));
            let objects = vec![FileObjectSource {
                key: "test_key".to_string(),
                path: fd_path.clone(),
                optional: false,
            }];
            // On FreeBSD, `/dev/fd/{fd}` does not always exist (i.e. without mounting `fdescfs`), so we skip this test if we get `ENOENT`.
            if ! fd_path.exists() {
                info!("Skipping test_extract_object_to_dev_fd_something because /dev/fd/{raw_fd} does not exist");
                return;
            }
            let result = cache_read.extract_objects(objects, pool).await;
            assert!(
                result.is_ok(),
                "Extracting to /dev/fd/{raw_fd} should succeed"
            );
            let mut buf = vec![0; data.len()];
            let n = receiver.read_exact(&mut buf).await.unwrap();
            assert_eq!(n, data.len(), "Read the correct number of bytes");
            assert_eq!(buf, data, "Read the correct data from /dev/fd/{raw_fd}");
        });
    }

    #[test]
    fn test_extract_object_to_non_writable_path() {
        // See `test_extract_object_to_dev_fd_something`: we still cannot cover all platforms by the other tests. Here we test a more portable case of creating a file and making its parent directory non-writable, in which case we should still be able to extract the object successfully.

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .worker_threads(1)
            .build()
            .unwrap();

        let pool = runtime.handle();

        let mut cache_data = CacheWrite::new();
        cache_data.put_bytes("test_key", b"real_test_data").unwrap();
        let cache_read =
            CacheRead::from(std::io::Cursor::new(cache_data.finish().unwrap())).unwrap();

        let tmpdir = tempfile::tempdir().unwrap();
        let target_path = tmpdir.path().join("test_file");
        std::fs::write(&target_path, b"test").unwrap();
        // The current Rust fs permissions API is kind of awkward...
        let mut perm = tmpdir.path().metadata().unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(tmpdir.path(), perm.clone()).unwrap();
        // Note that this doesn't guarantee that the a new file cannot be created anymore.
        // For example, as documented in `std::fs::Permissions::set_readonly`, the
        // `FILE_ATTRIBUTE_READONLY` attribute on Windows is entirely ignored for directories.
        // std::fs::File::create(tmpdir.path().join("another_file")).unwrap_err();

        let objects = vec![FileObjectSource {
            key: "test_key".to_string(),
            path: target_path.clone(),
            optional: false,
        }];

        let result = runtime.block_on(cache_read.extract_objects(objects, pool));
        assert!(
            result.is_ok(),
            "Extracting to the target path should succeed"
        );
        // Test the content; make sure the old content is overwritten
        let content = std::fs::read(&target_path).unwrap();
        assert_eq!(
            content, b"real_test_data",
            "Extracted content should be correct"
        );

        // `tempfile` needs us to reset permissions for cleanup to work
        #[allow(
            clippy::permissions_set_readonly_false,
            reason = "The affected directory is immediately deleted with no security implications"
        )]
        perm.set_readonly(false);
        std::fs::set_permissions(tmpdir.path(), perm).unwrap();
        tmpdir.close().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn test_extract_object_to_nul_works() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .worker_threads(1)
            .build()
            .unwrap();

        let pool = runtime.handle();

        let cache_data = CacheWrite::new();
        let cache_read =
            CacheRead::from(std::io::Cursor::new(cache_data.finish().unwrap())).unwrap();

        let objects = vec![FileObjectSource {
            key: "test_key".to_string(),
            path: PathBuf::from("NUL"),
            optional: false,
        }];

        let result = runtime.block_on(cache_read.extract_objects(objects, pool));
        assert!(result.is_ok(), "Extracting to NUL should succeed");
    }
}

#[cfg(all(test, unix))]
mod symlink_tests {
    use super::{CacheWrite, FileObjectSource, is_regular_or_absent, open_output};

    #[test]
    fn symlink_output_is_not_regular() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("foo.o");
        std::fs::write(&file, b"object").unwrap();
        let link = dir.path().join("link.o");
        std::os::unix::fs::symlink(&file, &link).unwrap();

        assert!(is_regular_or_absent(&file));
        assert!(!is_regular_or_absent(&link));
        assert!(is_regular_or_absent(&dir.path().join("missing.o")));
    }

    #[test]
    fn output_below_a_symlinked_directory_is_regular() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("foo.o"), b"object").unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();

        let path = dir.path().join("link").join("foo.o");
        assert!(is_regular_or_absent(&path));
        assert!(open_output(&path).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn procfs_output_is_not_regular() {
        use std::path::PathBuf;

        // -fmodule-output= can name these. Both look like regular files.
        for process in ["self".to_string(), std::process::id().to_string()] {
            let path = PathBuf::from(format!("/proc/{process}/environ"));
            assert!(!is_regular_or_absent(&path), "{path:?}");
            assert!(open_output(&path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn storing_a_symlink_output_fails() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("foo.o");
        std::fs::write(&file, b"object").unwrap();
        let link = dir.path().join("link.o");
        std::os::unix::fs::symlink(&file, &link).unwrap();

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let outputs = vec![FileObjectSource {
            key: "obj".to_string(),
            path: link,
            optional: false,
        }];
        let result = runtime.block_on(CacheWrite::from_objects(outputs, runtime.handle()));
        assert!(result.is_err());
    }
}
