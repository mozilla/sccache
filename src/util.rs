// Copyright 2017 Mozilla Foundation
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

use crate::mock_command::{CommandChild, RunCommand};
use blake3::Hasher as blake3_Hasher;
use byteorder::{BigEndian, ByteOrder};
use fs::File;
use fs_err as fs;
use memchr::memmem;
use object::read::ReadCache;
use object::read::archive::ArchiveFile;
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::{Object as _, ObjectSection as _};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::Cell;
use std::env::consts::DLL_EXTENSION;
use std::ffi::{OsStr, OsString};
use std::hash::{Hash, Hasher};
use std::io::SeekFrom;
use std::io::prelude::*;
use std::path::{Path, PathBuf};
use std::process::{self, Stdio};
use std::str;
use std::sync::LazyLock;
use std::time::Duration;
use std::time::{self, SystemTime};

use crate::errors::*;

/// The url safe engine for base64.
pub const BASE64_URL_SAFE_ENGINE: base64::engine::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub const HASH_BUFFER_SIZE: usize = 128 * 1024;

/// Reads `reader` to the end, passing each chunk read to `f`.
///
/// Goes through `std::io::copy`, whose buffer lives on the stack and is not
/// zeroed for readers that can fill uninitialized memory, such as files and
/// byte slices. Zeroing a buffer for each input costs more than hashing a
/// typical header, which is what direct mode hashes the most, and keeping one
/// around between calls keeps that memory allocated.
fn read_chunks<R: Read + ?Sized>(reader: &mut R, f: impl FnMut(&[u8])) -> Result<()> {
    struct Chunks<F>(F);

    impl<F: FnMut(&[u8])> Write for Chunks<F> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            (self.0)(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    std::io::copy(reader, &mut Chunks(f))?;
    Ok(())
}

/// BLAKE3 `derive_key` context for directories, so that no file contents can hash
/// the same as a directory.
const DIRECTORY_DIGEST_CONTEXT: &str = "mozilla/sccache 2026-12-29 directory digest";

#[derive(Clone)]
pub struct Digest {
    inner: blake3_Hasher,
}

impl Digest {
    pub fn new() -> Digest {
        Digest {
            inner: blake3_Hasher::new(),
        }
    }

    /// Calculate the BLAKE3 digest of the contents of `path`, running
    /// the actual hash computation on a background thread in `pool`.
    pub async fn file<T>(path: T, pool: &tokio::runtime::Handle) -> Result<String>
    where
        T: AsRef<Path>,
    {
        Self::reader(path.as_ref().to_owned(), pool).await
    }

    /// Calculate the BLAKE3 digest of the contents read from `reader`.
    pub fn reader_sync<R: Read>(reader: R) -> Result<String> {
        Self::reader_sync_with(reader, |_| {}).map(|d| d.finish())
    }

    /// Calculate the BLAKE3 digest of the contents read from `reader`, calling
    /// `each` before each time the digest is updated.
    pub fn reader_sync_with<R: Read, F: FnMut(&[u8])>(mut reader: R, mut each: F) -> Result<Self> {
        let mut m = Digest::default();
        read_chunks(&mut reader, |chunk| {
            each(chunk);
            m.update(chunk);
        })?;
        Ok(m)
    }

    /// Calculate the BLAKE3 digest of the contents read from `reader`, while
    /// also checking for the presence of time macros.
    /// See [`TimeMacroFinder`] for more details.
    pub fn reader_sync_time_macros<R: Read>(reader: R) -> Result<(String, TimeMacroFinder)> {
        let mut finder = TimeMacroFinder::new();

        Ok((
            Self::reader_sync_with(reader, |visit| finder.find_time_macros(visit))?.finish(),
            finder,
        ))
    }

    /// Calculate the BLAKE3 digest of the contents of `path`, running
    /// the actual hash computation on a background thread in `pool`.
    pub async fn reader(path: PathBuf, pool: &tokio::runtime::Handle) -> Result<String> {
        pool.spawn_blocking(move || {
            let mut digest = Digest::new();
            if path.is_dir() {
                // For directories (e.g., from
                // proc_macro::tracked_path::path()), recursively hash all file
                // names and contents in sorted order.
                let mut entries = Vec::new();
                Self::collect_dir_entries(&path, &mut entries)?;
                entries.sort();
                digest.inner = blake3_Hasher::new_derive_key(DIRECTORY_DIGEST_CONTEXT);
                for entry in &entries {
                    let rel = entry.strip_prefix(&path).unwrap_or(entry);
                    // The raw bytes with a length prefix, then a fixed-size digest:
                    // file contents can't pass for the start of the next entry.
                    rel.as_os_str().hash(&mut HashToDigest {
                        digest: &mut digest,
                    });
                    let mut contents = Digest::new();
                    contents.update_from_file(entry)?;
                    digest.update(contents.finish().as_bytes());
                }
            } else {
                digest.update_from_file(&path)?;
            }
            Ok(digest.finish())
        })
        .await?
    }

    /// Open `path` and stream its contents into `self`.
    fn update_from_file(&mut self, path: &Path) -> Result<()> {
        let mut file = File::open(path)
            .with_context(|| format!("Failed to open file for hashing: {path:?}"))?;
        read_chunks(&mut file, |chunk| self.update(chunk))
    }

    /// Recursively collect all file paths within a directory.
    fn collect_dir_entries(dir: &Path, entries: &mut Vec<PathBuf>) -> Result<()> {
        for entry in std::fs::read_dir(dir)
            .with_context(|| format!("Failed to read directory for hashing: {dir:?}"))?
        {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                Self::collect_dir_entries(&path, entries)?;
            } else {
                entries.push(path);
            }
        }
        Ok(())
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    pub fn delimiter(&mut self, name: &[u8]) {
        self.update(b"\0SCCACHE\0");
        self.update(name);
        self.update(b"\0");
    }

    pub fn finish(self) -> String {
        hex(self.inner.finalize().as_bytes())
    }
}

impl Default for Digest {
    fn default() -> Self {
        Self::new()
    }
}

/// The longest pattern we're looking for is `__TIMESTAMP__`
const MAX_HAYSTACK_LEN: usize = b"__TIMESTAMP__".len();

#[cfg(test)]
pub const MAX_TIME_MACRO_HAYSTACK_LEN: usize = MAX_HAYSTACK_LEN;

/// Used during the chunked hashing process to check for C preprocessor time
/// macros (namely `__TIMESTAMP__`, `__DATE__`, `__DATETIME__`) while reusing
/// the same buffer as the hashing function, for efficiency.
///
/// See `[Self::find_time_macros]` for details.
#[derive(Debug, Default)]
pub struct TimeMacroFinder {
    found_date: Cell<bool>,
    found_time: Cell<bool>,
    found_timestamp: Cell<bool>,
    overlap_buffer: [u8; MAX_HAYSTACK_LEN * 2],
    /// Counter of chunks of full size we've been through. Partial reads do
    /// not count and are handled separately.
    full_chunks_counter: usize,
    /// Contents of the previous read if it was smaller than `MAX_HAYSTACK_LEN`,
    /// plus MAX_HAYSTACK_LEN bytes of the previous chunk, to account for
    /// the possibility of partial reads splitting a time macro
    /// across two calls.
    previous_small_read: Vec<u8>,
}

impl TimeMacroFinder {
    /// Called for each chunk of a file during the hashing process
    /// in preprocessor cache mode.
    ///
    /// When buffer reading a file, we get something like this:
    ///
    /// `[xxxx....aaaa][bbbb....cccc][dddd....eeee][ffff...]`
    ///
    /// The brackets represent each buffer chunk. We use the fact that the largest
    /// pattern we're looking for is `__TIMESTAMP__` to avoid copying the entire
    /// file to memory and re-searching the entire buffer for each pattern.
    /// We can check inside each chunk for each pattern, and we use an overlap
    /// buffer to keep the last `b"__TIMESTAMP__".len()` bytes around from the
    /// last chunk, to also catch any pattern overlapping two chunks.
    ///
    /// In the above case, the overflow buffer would look like:
    ///
    /// ```text
    ///    Chunk 1
    ///    - aaaa0000
    ///    Chunk 2
    ///    - aaaabbbb
    ///    - cccc0000
    ///    Chunk 3
    ///    - ccccdddd
    ///    - eeee0000
    ///    Chunk 4
    ///    - eeeeffff
    ///    [...]
    /// ```
    ///
    /// We have to be careful to zero out the buffer right after each overlap check,
    /// otherwise we risk the (unlikely) case of a pattern being spread between the
    /// start of a chunk and its end.
    /// Finally, we need to account for partial reads: it's possible that a read
    /// smaller than the haystack hide a time macro because it spreads it across
    /// two calls. This makes the example more complicated and isn't necessary
    /// to get the point of the algorithm across.
    /// See unit tests for some concrete examples.
    pub fn find_time_macros(&mut self, visit: &[u8]) {
        if self.full_chunks_counter == 0 {
            if visit.len() <= MAX_HAYSTACK_LEN {
                // The read is smaller than the largest haystack.
                // We might get called again, if this was an incomplete read.
                if !self.previous_small_read.is_empty() {
                    // In a rare pathological case where all reads are small,
                    // this will grow up to the length of the file.
                    // It is *very* unlikely and of minor performance
                    // importance compared to just getting many small reads.
                    self.previous_small_read.extend(visit);
                } else {
                    visit.clone_into(&mut self.previous_small_read);
                }
                self.find_macros(&self.previous_small_read);
                return;
            }
            // Copy the right side of the visit to the left of the buffer
            let right_half = visit.len() - MAX_HAYSTACK_LEN;
            self.overlap_buffer[..MAX_HAYSTACK_LEN].copy_from_slice(&visit[right_half..]);
        } else {
            if visit.len() < MAX_HAYSTACK_LEN {
                // The read is smaller than the largest haystack.
                // We might get called again, if this was an incomplete read.
                if !self.previous_small_read.is_empty() {
                    self.previous_small_read.extend(visit);
                } else {
                    // Since this isn't the first non-small read (counter != 0)
                    // we need to start from MAX_HAYSTACK_LEN bytes of the previous
                    // read, otherwise we might miss a complete read followed
                    // by a small read.
                    let mut buf = self.overlap_buffer[..MAX_HAYSTACK_LEN].to_owned();
                    buf.extend(visit);
                    self.previous_small_read = buf;
                }

                // zero the right side of the buffer
                self.overlap_buffer[MAX_HAYSTACK_LEN..].copy_from_slice(&[0; MAX_HAYSTACK_LEN]);
                // Copy the visit to the right of the buffer, starting from the middle
                self.overlap_buffer[MAX_HAYSTACK_LEN..MAX_HAYSTACK_LEN + visit.len()]
                    .copy_from_slice(visit);

                // Check both the concatenation with the previous small read
                self.find_macros(&self.previous_small_read);
                // ...and the overlap buffer
                self.find_macros(&self.overlap_buffer);
                return;
            } else {
                // Copy the left side of the visit to the right of the buffer
                let left_half = MAX_HAYSTACK_LEN;
                self.overlap_buffer[left_half..].copy_from_slice(&visit[..left_half]);
                self.find_macros(&self.overlap_buffer);
                // zero the buffer
                self.overlap_buffer = Default::default();
                // Copy the right side of the visit to the left of the buffer
                let right_half = visit.len() - MAX_HAYSTACK_LEN;
                self.overlap_buffer[..MAX_HAYSTACK_LEN].copy_from_slice(&visit[right_half..]);
            }
            self.find_macros(&self.overlap_buffer);
        }
        // Also check the concatenation with the previous small read
        if !self.previous_small_read.is_empty() {
            let mut concatenated = self.previous_small_read.clone();
            concatenated.extend(visit);
            self.find_macros(&concatenated);
        }

        self.find_macros(visit);
        self.full_chunks_counter += 1;
        self.previous_small_read.clear();
    }

    fn find_macros(&self, buffer: &[u8]) {
        // `__TIME` starts both `__TIME__` and `__TIMESTAMP__`, so one pass
        // finds both. Headers are scanned on every compilation that misses
        // the digest cache, and each pass costs about half as much as hashing.
        // Once one of them is found, only the other is looked for, so that a
        // file using one of them a lot does not stop at each use.
        static TIME_PREFIX: LazyLock<memmem::Finder<'static>> =
            LazyLock::new(|| memmem::Finder::new(b"__TIME"));
        static TIME: LazyLock<memmem::Finder<'static>> =
            LazyLock::new(|| memmem::Finder::new(b"__TIME__"));
        static TIMESTAMP: LazyLock<memmem::Finder<'static>> =
            LazyLock::new(|| memmem::Finder::new(b"__TIMESTAMP__"));
        static DATE: LazyLock<memmem::Finder<'static>> =
            LazyLock::new(|| memmem::Finder::new(b"__DATE__"));

        let mut rest = buffer;
        loop {
            match (self.found_time.get(), self.found_timestamp.get()) {
                (true, true) => break,
                (true, false) => {
                    if TIMESTAMP.find(rest).is_some() {
                        self.found_timestamp.set(true);
                    }
                    break;
                }
                (false, true) => {
                    if TIME.find(rest).is_some() {
                        self.found_time.set(true);
                    }
                    break;
                }
                (false, false) => {
                    let Some(pos) = TIME_PREFIX.find(rest) else {
                        break;
                    };
                    rest = &rest[pos + b"__TIME".len()..];
                    if rest.starts_with(b"__") {
                        self.found_time.set(true);
                    } else if rest.starts_with(b"STAMP__") {
                        self.found_timestamp.set(true);
                    }
                }
            }
        }
        if !self.found_date.get() && DATE.find(buffer).is_some() {
            self.found_date.set(true);
        }
    }

    pub fn found_time_macros(&self) -> bool {
        self.found_date() || self.found_time() || self.found_timestamp()
    }

    pub fn found_time(&self) -> bool {
        self.found_time.get()
    }

    pub fn found_date(&self) -> bool {
        self.found_date.get()
    }

    pub fn found_timestamp(&self) -> bool {
        self.found_timestamp.get()
    }

    pub fn new() -> Self {
        Default::default()
    }

    /// A finder for a file already known to contain the given macros.
    pub fn with_found(date: bool, time: bool, timestamp: bool) -> Self {
        let finder = Self::new();
        finder.found_date.set(date);
        finder.found_time.set(time);
        finder.found_timestamp.set(timestamp);
        finder
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        s.push(hex(byte & 0xf));
        s.push(hex((byte >> 4) & 0xf));
    }
    return s;

    fn hex(byte: u8) -> char {
        match byte {
            0..=9 => (b'0' + byte) as char,
            _ => (b'a' + byte - 10) as char,
        }
    }
}

/// Calculate the digest of each file in `files` on background threads in
/// `pool`.
pub async fn hash_all(files: &[PathBuf], pool: &tokio::runtime::Handle) -> Result<Vec<String>> {
    let start = time::Instant::now();
    let count = files.len();
    let iter = files.iter().map(move |f| Digest::file(f, pool));
    let hashes = futures::future::try_join_all(iter).await?;
    trace!(
        "Hashed {} files in {}",
        count,
        fmt_duration_as_secs(&start.elapsed())
    );
    Ok(hashes)
}

/// Build a tokio runtime suitable for the (short-lived) sccache client.
///
/// A multi-threaded runtime would spawn one worker thread per CPU for every
/// client invocation; on a many-core host running many parallel clients that
/// adds up to a large number of short-lived threads. A current-thread runtime
/// is enough for the client's request/response work.
pub fn new_client_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Calculate the digest of each static library archive in `files` on background threads in
/// `pool`.
///
/// The hash is calculated by adding the filename of each archive entry followed
/// by its contents, ignoring headers and other file metadata. This primarily
/// exists because Apple's `ar` tool inserts timestamps for each file with
/// no way to disable this behavior.
pub async fn hash_all_archives(
    files: &[PathBuf],
    pool: &tokio::runtime::Handle,
) -> Result<Vec<String>> {
    let start = time::Instant::now();
    let count = files.len();
    let iter = files.iter().map(|path| {
        let path = path.clone();
        pool.spawn_blocking(move || -> Result<String> {
            let archive_file = File::open(&path)
                .with_context(|| format!("Failed to open file for hashing: {:?}", path))?;
            hash_archive(&archive_file, archive_file.metadata()?.len())
                .with_context(|| format!("Failed to hash archive: {:?}", path))
        })
    });

    let hashes = futures::future::try_join_all(iter)
        .await?
        .into_iter()
        .collect::<Result<Vec<_>>>()?;

    trace!(
        "Hashed {} files in {}",
        count,
        fmt_duration_as_secs(&start.elapsed())
    );
    Ok(hashes)
}

/// Calculate the digest of each `--extern` input in `files`. A dylib, which is how a proc-macro
/// is built, is hashed by its `.rustc` metadata alone, since on macOS the rest embeds its path.
pub async fn hash_all_externs(
    files: &[PathBuf],
    pool: &tokio::runtime::Handle,
) -> Result<Vec<String>> {
    let start = time::Instant::now();
    let count = files.len();
    let iter = files.iter().map(|path| async move {
        if path.extension() != Some(OsStr::new(DLL_EXTENSION)) {
            return Digest::file(path, pool).await;
        }
        let library = path.clone();
        pool.spawn_blocking(move || -> Result<String> {
            let data = fs::read(&library)?;
            let mut m = Digest::new();
            m.update(rustc_metadata_section(&data).unwrap_or(&data));
            Ok(m.finish())
        })
        .await?
    });
    let hashes = futures::future::try_join_all(iter).await?;
    trace!(
        "Hashed {} externs in {}",
        count,
        fmt_duration_as_secs(&start.elapsed())
    );
    Ok(hashes)
}

fn rustc_metadata_section(data: &[u8]) -> Option<&[u8]> {
    let file = object::File::parse(data).ok()?;
    let section = file.section_by_name(".rustc")?;
    section.data().ok().filter(|bytes| !bytes.is_empty())
}

fn hash_archive(file: &File, file_len: u64) -> Result<String> {
    let cache = ReadCache::new(file);
    let mut m = Digest::new();
    let mut hash_fat_arch = |(offset, size): (u64, u64)| -> Result<()> {
        if offset.checked_add(size).is_none_or(|end| end > file_len) {
            bail!("Invalid fat arch offset or size");
        }
        hash_regular_archive(&mut m, file, &cache, offset, size)
    };

    if let Ok(fat) = MachOFatFile32::parse(&cache) {
        for arch in fat.arches() {
            hash_fat_arch(arch.file_range())?;
        }
    } else if let Ok(fat) = MachOFatFile64::parse(&cache) {
        for arch in fat.arches() {
            hash_fat_arch(arch.file_range())?;
        }
    } else {
        // Not a FatHeader at all, regular archive.
        hash_regular_archive(&mut m, file, &cache, 0, file_len)?;
    }

    Ok(m.finish())
}

fn hash_regular_archive(
    m: &mut Digest,
    mut file: &File,
    cache: &ReadCache<&File>,
    base_offset: u64,
    archive_len: u64,
) -> Result<()> {
    let archive = ArchiveFile::parse(cache.range(base_offset, archive_len))?;
    for entry in archive.members() {
        let entry = entry?;
        m.update(entry.name());
        if entry.is_thin() {
            continue;
        }
        let (offset, size) = entry.file_range();
        if offset.checked_add(size).is_none_or(|end| end > archive_len) {
            bail!("Archive member size is too large");
        }
        if size == 0 {
            continue;
        }
        let abs_offset = base_offset
            .checked_add(offset)
            .context("Archive member offset overflow")?;
        file.seek(SeekFrom::Start(abs_offset))?;
        let mut reader = file.take(size);
        read_chunks(&mut reader, |chunk| m.update(chunk))?;
        if reader.limit() != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Archive truncated while hashing",
            )
            .into());
        }
    }
    Ok(())
}

/// Format `duration` as seconds with a fractional component.
pub fn fmt_duration_as_secs(duration: &Duration) -> String {
    format!("{}.{:03} s", duration.as_secs(), duration.subsec_millis())
}

/// Callback invoked with each complete stderr line (including its `\n`) as
/// soon as it is read, before the process has exited.
pub type StderrLineObserver = Box<dyn FnMut(&[u8]) + Send>;

/// If `input`, write it to `child`'s stdin while also reading `child`'s stdout and stderr, then wait on `child` and return its status and output.
///
/// This was lifted from `std::process::Child::wait_with_output` and modified
/// to also write to stdin.
async fn wait_with_input_output<T>(
    mut child: T,
    input: Option<Vec<u8>>,
    mut on_stderr_line: Option<StderrLineObserver>,
) -> Result<process::Output>
where
    T: CommandChild + 'static,
{
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let stdin = input.and_then(|i| {
        child.take_stdin().map(|mut stdin| async move {
            stdin.write_all(&i).await.context("failed to write stdin")
        })
    });
    let stdout = child.take_stdout();
    let stdout = async move {
        match stdout {
            Some(mut stdout) => {
                let mut buf = Vec::new();
                stdout
                    .read_to_end(&mut buf)
                    .await
                    .context("failed to read stdout")?;
                Result::Ok(Some(buf))
            }
            None => Ok(None),
        }
    };

    let stderr = child.take_stderr();
    let stderr = async move {
        match stderr {
            Some(mut stderr) => {
                let mut buf = Vec::new();
                match on_stderr_line.as_mut() {
                    None => {
                        stderr
                            .read_to_end(&mut buf)
                            .await
                            .context("failed to read stderr")?;
                    }
                    Some(observe) => {
                        let mut reader = tokio::io::BufReader::new(stderr);
                        loop {
                            let start = buf.len();
                            // rustc's JSON emitter writes each notification followed by `b"\n"`
                            // so it should be safe to split.
                            // https://github.com/rust-lang/rust/blob/5ceaf6608eb354c2f5bbb3b8d974caa367dac81c/compiler/rustc_errors/src/json.rs#L88
                            let read = reader
                                .read_until(b'\n', &mut buf)
                                .await
                                .context("failed to read stderr")?;
                            if read == 0 {
                                break;
                            }
                            observe(&buf[start..]);
                        }
                    }
                }
                Result::Ok(Some(buf))
            }
            None => Ok(None),
        }
    };

    // Finish writing stdin before waiting, because waiting drops stdin.
    let status = async move {
        if let Some(stdin) = stdin {
            let _ = stdin.await;
        }

        child.wait().await.context("failed to wait for child")
    };

    let (status, stdout, stderr) = futures::future::try_join3(status, stdout, stderr).await?;

    Ok(process::Output {
        status,
        stdout: stdout.unwrap_or_default(),
        stderr: stderr.unwrap_or_default(),
    })
}

/// Run `command`, writing `input` to its stdin if it is `Some` and return the exit status and output.
///
/// If the command returns a non-successful exit status, an error of `SccacheError::ProcessError`
/// will be returned containing the process output.
pub async fn run_input_output<C>(command: C, input: Option<Vec<u8>>) -> Result<process::Output>
where
    C: RunCommand,
{
    run_input_output_observing(command, input, None).await
}

/// Like [`run_input_output`] but additionally hands every complete stderr line
/// to `on_stderr_line` as it arrives.
pub async fn run_input_output_observing<C>(
    mut command: C,
    input: Option<Vec<u8>>,
    on_stderr_line: Option<StderrLineObserver>,
) -> Result<process::Output>
where
    C: RunCommand,
{
    let child = command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .await?;

    wait_with_input_output(child, input, on_stderr_line)
        .await
        .and_then(|output| {
            if output.status.success() {
                Ok(output)
            } else {
                Err(ProcessError(output).into())
            }
        })
}

/// The `ExitStatus` of a process that exited with `code`.
///
/// On Unix `ExitStatus::from_raw` takes a wait status, not an exit code: given an exit code
/// directly, -2 reads as "killed by signal 126" and 1 as signal 1.
#[cfg(unix)]
pub fn exit_status_from_code(code: i32) -> process::ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    process::ExitStatus::from_raw((code & 0xff) << 8)
}

/// The `ExitStatus` of a process that exited with `code`.
#[cfg(windows)]
pub fn exit_status_from_code(code: i32) -> process::ExitStatus {
    use std::os::windows::process::ExitStatusExt;
    process::ExitStatus::from_raw(code as u32)
}

/// Write `data` to `writer` with bincode serialization, prefixed by a `u32` length.
pub fn write_length_prefixed_bincode<W, S>(mut writer: W, data: S) -> Result<()>
where
    W: Write,
    S: Serialize,
{
    // One write: with TCP_NODELAY, writing the length on its own would send it
    // as a separate packet whenever the body overflows the caller's BufWriter.
    let mut bytes = vec![0; 4];
    bincode::serialize_into(&mut bytes, &data)?;
    let len = (bytes.len() - 4) as u32;
    BigEndian::write_u32(&mut bytes[..4], len);
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

pub trait OsStrExt {
    fn starts_with(&self, s: &str) -> bool;
    fn split_prefix(&self, s: &str) -> Option<OsString>;
}

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _OsStrExt;

#[cfg(unix)]
impl OsStrExt for OsStr {
    fn starts_with(&self, s: &str) -> bool {
        self.as_bytes().starts_with(s.as_bytes())
    }

    fn split_prefix(&self, s: &str) -> Option<OsString> {
        let bytes = self.as_bytes();
        if bytes.starts_with(s.as_bytes()) {
            Some(OsStr::from_bytes(&bytes[s.len()..]).to_owned())
        } else {
            None
        }
    }
}

#[cfg(windows)]
use std::os::windows::ffi::{OsStrExt as _OsStrExt, OsStringExt};

#[cfg(windows)]
impl OsStrExt for OsStr {
    fn starts_with(&self, s: &str) -> bool {
        // Attempt to interpret this OsStr as utf-16. This is a pretty "poor
        // man's" implementation, however, as it only handles a subset of
        // unicode characters in `s`. Currently that's sufficient, though, as
        // we're only calling `starts_with` with ascii string literals.
        let u16s = self.encode_wide();
        let mut utf8 = s.chars();

        for codepoint in u16s {
            let to_match = match utf8.next() {
                Some(ch) => ch,
                None => return true,
            };

            let to_match = to_match as u32;
            let codepoint = codepoint as u32;

            // UTF-16 encodes codepoints < 0xd7ff as just the raw value as a
            // u16, and that's all we're matching against. If the codepoint in
            // `s` is *over* this value then just assume it's not in `self`.
            //
            // If `to_match` is the same as the `codepoint` coming out of our
            // u16 iterator we keep going, otherwise we've found a mismatch.
            if to_match < 0xd7ff {
                if to_match != codepoint {
                    return false;
                }
            } else {
                return false;
            }
        }

        // If we ran out of characters to match, then the strings should be
        // equal, otherwise we've got more data to match in `s` so we didn't
        // start with `s`
        utf8.next().is_none()
    }

    fn split_prefix(&self, s: &str) -> Option<OsString> {
        // See comments in the above implementation for what's going on here
        let mut u16s = self.encode_wide().peekable();
        let mut utf8 = s.chars();

        while let Some(&codepoint) = u16s.peek() {
            let to_match = match utf8.next() {
                Some(ch) => ch,
                None => {
                    let codepoints = u16s.collect::<Vec<_>>();
                    return Some(OsString::from_wide(&codepoints));
                }
            };

            let to_match = to_match as u32;
            let codepoint = codepoint as u32;

            if to_match < 0xd7ff {
                if to_match != codepoint {
                    return None;
                }
            } else {
                return None;
            }
            u16s.next();
        }

        if utf8.next().is_none() {
            Some(OsString::new())
        } else {
            None
        }
    }
}

#[cfg(unix)]
pub fn encode_path(dst: &mut dyn Write, path: &Path) -> std::io::Result<()> {
    use std::os::unix::prelude::*;

    let bytes = path.as_os_str().as_bytes();
    dst.write_all(bytes)
}

#[cfg(windows)]
pub fn encode_path(dst: &mut dyn Write, path: &Path) -> std::io::Result<()> {
    use std::os::windows::prelude::*;

    let points = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let bytes = wide_char_to_multi_byte(&points)?; // use_default_char_flag
    dst.write_all(&bytes)
}

#[cfg(unix)]
pub fn decode_path(bytes: &[u8]) -> std::io::Result<PathBuf> {
    use std::os::unix::prelude::*;
    Ok(OsStr::from_bytes(bytes).into())
}

#[cfg(windows)]
pub fn decode_path(bytes: &[u8]) -> std::io::Result<PathBuf> {
    use windows_sys::Win32::Globalization::{CP_OEMCP, MB_ERR_INVALID_CHARS};

    let codepage = CP_OEMCP;
    let flags = MB_ERR_INVALID_CHARS;

    Ok(OsString::from_wide(&multi_byte_to_wide_char(codepage, flags, bytes)?).into())
}

#[cfg(windows)]
pub fn wide_char_to_multi_byte(wide_char_str: &[u16]) -> std::io::Result<Vec<u8>> {
    use windows_sys::Win32::Globalization::{CP_OEMCP, WideCharToMultiByte};

    let codepage = CP_OEMCP;
    let flags = 0;
    // Empty string
    if wide_char_str.is_empty() {
        return Ok(Vec::new());
    }
    // SAFETY: the input pointer and length come from a live slice, the output
    // buffer has the capacity the first call reported, and `set_len` only
    // covers the bytes WideCharToMultiByte says it wrote.
    unsafe {
        // Get length of multibyte string
        let len = WideCharToMultiByte(
            codepage,
            flags,
            wide_char_str.as_ptr(),
            wide_char_str.len() as i32,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        );

        if len > 0 {
            // Convert from UTF-16 to multibyte
            let mut astr: Vec<u8> = Vec::with_capacity(len as usize);
            let len = WideCharToMultiByte(
                codepage,
                flags,
                wide_char_str.as_ptr(),
                wide_char_str.len() as i32,
                astr.as_mut_ptr().cast(),
                len,
                std::ptr::null(),
                std::ptr::null_mut(),
            );
            if len > 0 {
                astr.set_len(len as usize);
                if (len as usize) == astr.len() {
                    return Ok(astr);
                } else {
                    return Ok(astr[0..(len as usize)].to_vec());
                }
            }
        }
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
/// Wrapper for MultiByteToWideChar.
///
/// See https://msdn.microsoft.com/en-us/library/windows/desktop/dd319072(v=vs.85).aspx
/// for more details.
pub fn multi_byte_to_wide_char(
    codepage: u32,
    flags: u32,
    multi_byte_str: &[u8],
) -> std::io::Result<Vec<u16>> {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;

    if multi_byte_str.is_empty() {
        return Ok(vec![]);
    }
    // SAFETY: the input pointer and length come from a live slice, the output
    // buffer has the capacity the first call reported, and `set_len` only
    // covers the characters MultiByteToWideChar says it wrote (0 on failure).
    unsafe {
        // Get length of UTF-16 string
        let len = MultiByteToWideChar(
            codepage,
            flags,
            multi_byte_str.as_ptr(),
            multi_byte_str.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if len > 0 {
            // Convert to UTF-16
            let mut wstr: Vec<u16> = Vec::with_capacity(len as usize);
            let len = MultiByteToWideChar(
                codepage,
                flags,
                multi_byte_str.as_ptr(),
                multi_byte_str.len() as i32,
                wstr.as_mut_ptr(),
                len,
            );
            wstr.set_len(len as usize);
            if len > 0 {
                return Ok(wstr);
            }
        }
        Err(std::io::Error::last_os_error())
    }
}

/// A Unix timestamp with nanoseconds precision
#[derive(Serialize, Deserialize, Debug, Copy, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    seconds: i64,
    /// Always in the `0 .. 1_000_000_000` range.
    nanoseconds: u32,
}

const NSEC_PER_SEC: u32 = 1_000_000_000;

impl From<std::time::SystemTime> for Timestamp {
    fn from(system_time: std::time::SystemTime) -> Self {
        // On Unix, `SystemTime` is a wrapper for the `timespec` C struct:
        // https://www.gnu.org/software/libc/manual/html_node/Time-Types.html#index-struct-timespec
        // On Windows, `SystemTime` wraps a 100ns intervals-based struct.
        // We want to effectively access the inner fields, but the Rust standard
        // library does not expose them. The best we can do is:
        let seconds;
        let nanoseconds;
        match system_time.duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => {
                seconds = duration.as_secs() as i64;
                nanoseconds = duration.subsec_nanos();
            }
            Err(error) => {
                // `system_time` is before `UNIX_EPOCH`.
                // We need to undo this algorithm:
                // https://github.com/rust-lang/rust/blob/6bed1f0bc3cc50c10aab26d5f94b16a00776b8a5/library/std/src/sys/unix/time.rs#L40-L41
                let negative = error.duration();
                let negative_secs = negative.as_secs() as i64;
                let negative_nanos = negative.subsec_nanos();
                if negative_nanos == 0 {
                    seconds = -negative_secs;
                    nanoseconds = 0;
                } else {
                    // For example if `system_time` was 4.3 seconds before
                    // the Unix epoch we get a Duration that represents
                    // `(-4, -0.3)` but we want `(-5, +0.7)`:
                    seconds = -1 - negative_secs;
                    nanoseconds = NSEC_PER_SEC - negative_nanos;
                }
            }
        }
        Self {
            seconds,
            nanoseconds,
        }
    }
}

impl PartialEq<SystemTime> for Timestamp {
    fn eq(&self, other: &SystemTime) -> bool {
        self == &Self::from(*other)
    }
}

impl Timestamp {
    pub fn new(seconds: i64, nanoseconds: u32) -> Self {
        Self {
            seconds,
            nanoseconds,
        }
    }

    pub fn seconds(&self) -> i64 {
        self.seconds
    }
}

/// Adds a fallback for trying Unix's `ctime` semantics on Windows systems.
pub trait MetadataCtimeExt {
    fn ctime_or_creation(&self) -> std::io::Result<Timestamp>;
}

impl MetadataCtimeExt for std::fs::Metadata {
    #[cfg(unix)]
    fn ctime_or_creation(&self) -> std::io::Result<Timestamp> {
        use std::os::unix::prelude::MetadataExt;
        Ok(Timestamp {
            seconds: self.ctime(),
            nanoseconds: self.ctime_nsec().try_into().unwrap_or(0),
        })
    }
    #[cfg(windows)]
    fn ctime_or_creation(&self) -> std::io::Result<Timestamp> {
        // Windows does not have the actual notion of ctime in the Unix sense.
        // Best effort is creation time (also called ctime in windows libs...)
        self.created().map(Into::into)
    }
}

pub struct HashToDigest<'a> {
    pub digest: &'a mut Digest,
}

impl Hasher for HashToDigest<'_> {
    fn write(&mut self, bytes: &[u8]) {
        self.digest.update(bytes);
    }

    fn finish(&self) -> u64 {
        panic!("not supposed to be called");
    }
}

/// Close every file descriptor we inherited from whoever spawned us, keeping
/// stdin/out/err and anything in `preserve`.
#[cfg(not(windows))]
fn close_inherited_fds(preserve: &[std::os::unix::io::RawFd]) {
    use std::os::unix::io::RawFd;

    let keep = |fd: RawFd| fd <= libc::STDERR_FILENO || preserve.contains(&fd);

    // macOS/BSD: /dev/fd; Linux: /proc/self/fd
    let listing = std::fs::read_dir("/dev/fd").or_else(|_| std::fs::read_dir("/proc/self/fd"));
    let victims: Option<Vec<RawFd>> = listing.ok().map(|entries| {
        entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<RawFd>().ok())
            .filter(|fd| !keep(*fd))
            .collect()
    });

    match victims {
        Some(fds) => {
            for fd in fds {
                // SAFETY: called before anything else runs in the daemon, so no
                // Rust object owns these inherited descriptors.
                unsafe { libc::close(fd) };
            }
        }
        // No fd directory to enumerate, so fall back to sweeping the whole
        // range. Bounded by the soft limit rather than the hard one to keep
        // this from turning into a million syscalls.
        None => {
            // SAFETY: sysconf has no preconditions.
            let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
            let max = if max < 0 {
                4096
            } else {
                max.min(65536) as RawFd
            };
            for fd in (libc::STDERR_FILENO + 1)..max {
                if !keep(fd) {
                    // SAFETY: as above; closing an fd that isn't open is
                    // harmless (EBADF).
                    unsafe { libc::close(fd) };
                }
            }
        }
    }
}

/// Pipe `cmd`'s stdio to `/dev/null`, unless a specific env var is set.
///
/// `preserve_fds` lists descriptors the caller opened before daemonizing and
/// still needs afterwards; everything else inherited is closed.
#[cfg(not(windows))]
pub fn daemonize(preserve_fds: &[std::os::unix::io::RawFd]) -> Result<()> {
    use daemonix::Outcome;
    use std::env;

    match env::var("SCCACHE_NO_DAEMON") {
        Ok(ref val) if val == "1" => {}
        _ => match daemonize_with_parent() {
            Outcome::Parent(Ok(parent)) => std::process::exit(parent.first_child_exit_code),
            Outcome::Parent(Err(error)) | Outcome::Child(Err(error)) => {
                return Err(error).context("failed to daemonize");
            }
            Outcome::Child(Ok(_)) => {}
        },
    }

    daemonize_cleanup(preserve_fds)
}

/// Retain the original process so callers can wait for daemon startup.
#[cfg(not(windows))]
pub fn daemonize_with_parent() -> daemonix::Outcome<()> {
    daemonix::Daemonize::new().execute()
}

/// Run after the final fork, before creating worker threads or async runtimes.
#[cfg(not(windows))]
pub fn daemonize_cleanup(preserve_fds: &[std::os::unix::io::RawFd]) -> Result<()> {
    use std::env;
    use std::mem;

    close_inherited_fds(preserve_fds);

    static mut PREV_SIGSEGV: *mut libc::sigaction = std::ptr::null_mut();
    static mut PREV_SIGBUS: *mut libc::sigaction = std::ptr::null_mut();
    static mut PREV_SIGILL: *mut libc::sigaction = std::ptr::null_mut();

    // We don't have a parent process any more once we've reached this point,
    // which means that no one's probably listening for our exit status.
    // In order to assist with debugging crashes of the server we configure our
    // rlimit to allow runtime dumps and we also install a signal handler for
    // segfaults which at least prints out what just happened.
    // SAFETY: this runs once, single-threaded, before the server starts, so
    // nothing else touches the PREV_* statics; they are leaked so the handler
    // can read them for the life of the process. A zeroed sigaction is valid.
    unsafe {
        match env::var("SCCACHE_ALLOW_CORE_DUMPS") {
            Ok(ref val) if val == "1" => {
                let rlim = libc::rlimit {
                    rlim_cur: libc::RLIM_INFINITY,
                    rlim_max: libc::RLIM_INFINITY,
                };
                libc::setrlimit(libc::RLIMIT_CORE, &rlim);
            }
            _ => {}
        }

        PREV_SIGSEGV = Box::into_raw(Box::new(mem::zeroed::<libc::sigaction>()));
        PREV_SIGBUS = Box::into_raw(Box::new(mem::zeroed::<libc::sigaction>()));
        PREV_SIGILL = Box::into_raw(Box::new(mem::zeroed::<libc::sigaction>()));
        let mut new: libc::sigaction = mem::zeroed();
        new.sa_sigaction = (handler as *const libc::c_void).expose_provenance();
        new.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        libc::sigaction(libc::SIGSEGV, &new, &mut *PREV_SIGSEGV);
        libc::sigaction(libc::SIGBUS, &new, &mut *PREV_SIGBUS);
        libc::sigaction(libc::SIGILL, &new, &mut *PREV_SIGILL);
    }

    return Ok(());

    extern "C" fn handler(
        signum: libc::c_int,
        _info: *mut libc::siginfo_t,
        _ptr: *mut libc::c_void,
    ) {
        use std::fmt::{Result, Write};

        struct Stderr;

        impl Write for Stderr {
            fn write_str(&mut self, s: &str) -> Result {
                // SAFETY: the pointer and length come from a live `&str`;
                // write(2) is async-signal-safe.
                unsafe {
                    let bytes = s.as_bytes();
                    libc::write(libc::STDERR_FILENO, bytes.as_ptr().cast(), bytes.len());
                    Ok(())
                }
            }
        }

        // SAFETY: the PREV_* statics were set before the handler was installed
        // and are never written again.
        unsafe {
            let _ = writeln!(Stderr, "signal {} received", signum);

            // Configure the old handler and then resume the program. This'll
            // likely go on to create a runtime dump if one's configured to be
            // created.
            match signum {
                libc::SIGBUS => libc::sigaction(signum, &*PREV_SIGBUS, std::ptr::null_mut()),
                libc::SIGILL => libc::sigaction(signum, &*PREV_SIGILL, std::ptr::null_mut()),
                _ => libc::sigaction(signum, &*PREV_SIGSEGV, std::ptr::null_mut()),
            };
        }
    }
}

/// This is a no-op on Windows.
#[cfg(windows)]
pub fn daemonize(_preserve_fds: &[std::os::windows::io::RawHandle]) -> Result<()> {
    Ok(())
}

#[cfg(all(feature = "reqwest", not(target_os = "android")))]
fn mozilla_root_certificates() -> reqwest::Result<Vec<reqwest::Certificate>> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|cert| reqwest::Certificate::from_der(cert.as_ref()))
        .collect()
}

/// Create an async reqwest client builder using the platform verifier, augmented with
/// Mozilla roots when the verifier supports additional trust anchors.
#[cfg(feature = "reqwest")]
pub(crate) fn new_reqwest_client_builder() -> reqwest::Result<reqwest::ClientBuilder> {
    let builder = reqwest::Client::builder();

    // rustls-platform-verifier's Android backend intentionally has no
    // `new_with_extra_roots`; adding roots there makes reqwest fail at build time.
    #[cfg(target_os = "android")]
    return Ok(builder);

    #[cfg(not(target_os = "android"))]
    Ok(builder.tls_certs_merge(mozilla_root_certificates()?))
}

/// Create a blocking reqwest client builder using the platform verifier, augmented with
/// Mozilla roots when the verifier supports additional trust anchors.
#[cfg(any_dist)]
pub fn new_reqwest_blocking_builder() -> reqwest::Result<reqwest::blocking::ClientBuilder> {
    let builder = reqwest::blocking::Client::builder();

    // See `new_reqwest_client_builder`: Android cannot merge extra verifier roots.
    #[cfg(target_os = "android")]
    return Ok(builder);

    #[cfg(not(target_os = "android"))]
    Ok(builder.tls_certs_merge(mozilla_root_certificates()?))
}

/// Build the blocking HTTP client used by distributed sccache components.
///
/// `sccache-dist` is a separate crate in this package, so this helper is public.
#[cfg(any_dist)]
pub fn new_reqwest_blocking_client() -> reqwest::Result<reqwest::blocking::Client> {
    new_reqwest_blocking_builder()?
        // Disable pooling while sccache uses multiple runtimes; pooled connections can
        // otherwise outlive the runtime that created them. See #1563.
        .pool_max_idle_per_host(0)
        .build()
}

fn unhex(b: u8) -> std::io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid hex digit",
        )),
    }
}

pub fn spawn<F>(future: F) -> tokio_util::task::AbortOnDropHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(future))
}

pub fn spawn_on<F>(
    handle: &tokio::runtime::Handle,
    future: F,
) -> tokio_util::task::AbortOnDropHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio_util::task::AbortOnDropHandle::new(handle.spawn(future))
}

/// A reverse version of std::ascii::escape_default
pub fn ascii_unescape_default(s: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() + 4);
    let mut offset = 0;
    while offset < s.len() {
        let c = s[offset];
        if c == b'\\' {
            offset += 1;
            if offset >= s.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "incomplete escape",
                ));
            }
            let c = s[offset];
            match c {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\'' => out.push(b'\''),
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'x' => {
                    offset += 1;
                    if offset + 1 >= s.len() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "incomplete hex escape",
                        ));
                    }
                    let v = (unhex(s[offset])? << 4) | unhex(s[offset + 1])?;
                    out.push(v);
                    offset += 1;
                }
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "invalid escape",
                    ));
                }
            }
        } else {
            out.push(c);
        }
        offset += 1;
    }
    Ok(out)
}

pub fn num_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// Strip base directories from absolute paths in preprocessor output.
///
/// This function searches for basedir paths in the preprocessor output and
/// replaces them with relative path markers. When multiple basedirs are provided,
/// the longest matching prefix is used. This is similar to ccache's CCACHE_BASEDIR.
///
/// Path matching is case-insensitive to handle various filesystem behaviors and build system
/// configurations uniformly across all operating systems. On Windows, this function also handles
/// paths with mixed forward and backward slashes, which can occur when different build tools
/// produce preprocessor output.
///
/// Only paths that start with one of the basedirs are modified. The paths are expected to be
/// in the format found in preprocessor output (e.g., `# 1 "/path/to/file"`).
pub fn strip_basedirs<'a>(preprocessor_output: &'a [u8], basedirs: &[Vec<u8>]) -> Cow<'a, [u8]> {
    replace_basedirs(preprocessor_output, basedirs, b"")
}

/// Like [`strip_basedirs`], but put `replacement` where each basedir was.
pub fn replace_basedirs<'a>(
    preprocessor_output: &'a [u8],
    basedirs: &[Vec<u8>],
    replacement: &[u8],
) -> Cow<'a, [u8]> {
    if basedirs.is_empty() || preprocessor_output.is_empty() {
        return Cow::Borrowed(preprocessor_output);
    }

    trace!(
        "Replacing basedirs in output with length {}",
        preprocessor_output.len(),
    );

    // Find all potential matches for each basedir using fast substring search
    // Store as (position, length, basedir_idx) sorted by position
    let mut matches: Vec<(usize, usize, usize)> = Vec::new();
    // We must return the original preprocessor output on all platforms,
    // so we only normalize a copy for searching.
    #[cfg(not(target_os = "windows"))]
    let normalized_output = preprocessor_output;
    #[cfg(target_os = "windows")]
    let normalized_output = &normalize_win_path(preprocessor_output);

    for (idx, basedir_bytes) in basedirs.iter().enumerate() {
        let basedir = basedir_bytes.as_slice();

        // On Windows, preprocessor output quotes paths as C string literals
        // (#line directives and GNU linemarkers), so backslash separators
        // appear escaped: `#line 1 "C:\\dir\\file.h"`. normalize_win_path
        // converts each backslash to a forward slash, which turns every
        // escaped separator into a DOUBLE forward slash ("c://dir//file.h").
        // Search for that doubled variant of the basedir as well, otherwise
        // such paths are never stripped.
        #[cfg(target_os = "windows")]
        let doubled_basedir = double_path_separators(basedir);
        #[cfg(target_os = "windows")]
        let needles: [&[u8]; 2] = [basedir, &doubled_basedir];
        #[cfg(not(target_os = "windows"))]
        let needles: [&[u8]; 1] = [basedir];

        for needle in needles {
            // Use memchr's fast substring search
            let finder = memchr::memmem::find_iter(normalized_output, needle);

            for pos in finder {
                // Check if this is a valid boundary (start, whitespace, quote, or '<')
                let is_boundary = pos == 0
                    || normalized_output[pos - 1].is_ascii_whitespace()
                    || normalized_output[pos - 1] == b'"'
                    || normalized_output[pos - 1] == b'<';

                if is_boundary {
                    matches.push((pos, needle.len(), idx));
                }
            }
        }
    }

    if matches.is_empty() {
        return Cow::Borrowed(preprocessor_output);
    }

    // Sort matches by position, then by length descending (longest first for overlaps)
    matches.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));

    // Remove overlapping matches, keeping the longest match at each position
    let mut filtered_matches: Vec<(usize, usize)> = Vec::with_capacity(matches.len());
    let mut last_end = 0;

    for (pos, len, idx) in matches {
        if pos >= last_end {
            filtered_matches.push((pos, len));
            last_end = pos + len;
            trace!(
                "Matched basedir {} at position {} with length {}",
                String::from_utf8_lossy(&basedirs[idx]),
                pos,
                len
            );
        }
    }

    // Build the result in a single pass
    let mut result = Vec::with_capacity(preprocessor_output.len());
    let mut current_pos = 0;

    for (match_pos, match_len) in filtered_matches {
        // Copy everything before the match
        result.extend_from_slice(&preprocessor_output[current_pos..match_pos]);
        // The basedir is replaced including its trailing slash (it is expected, see
        // Config::basedir)
        result.extend_from_slice(replacement);
        current_pos = match_pos + match_len;
    }

    // Copy remaining data
    result.extend_from_slice(&preprocessor_output[current_pos..]);

    Cow::Owned(result)
}

/// The length of the basedir prefix of `path`, if it lies under one.
///
/// `path` is an absolute path encoded by [`encode_path`]. The length covers the
/// trailing separator, so `path[..len]` is the basedir and `path[len..]` is the
/// path relative to it. The longest basedir wins, as everywhere else.
///
/// Unlike [`strip_basedirs`] and [`strip_basedirs_from_arg`], which look for
/// basedirs anywhere in a haystack that also holds non-path text, a path is all
/// path, so this only matches at its start.
pub fn basedir_prefix_len(path: &[u8], basedirs: &[Vec<u8>]) -> Option<usize> {
    #[cfg(not(target_os = "windows"))]
    let haystack: &[u8] = path;
    #[cfg(target_os = "windows")]
    let normalized = normalize_win_path(path);
    #[cfg(target_os = "windows")]
    let haystack: &[u8] = &normalized;

    basedirs
        .iter()
        .filter(|basedir| basedir.ends_with(b"/") && haystack.starts_with(basedir))
        .map(|basedir| basedir.len())
        .max()
}

/// Strip the base directories from a single compiler argument, for hashing.
///
/// [`strip_basedirs`] looks for a basedir where preprocessor output would put
/// one: at the start of a line, after a quote, after whitespace.  A compiler
/// argument spells the same paths differently.  `-I/home/user/project/include`
/// has no boundary at all before the path, and `-ffile-prefix-map` names a
/// directory without a trailing slash, as in
/// `-ffile-prefix-map=/home/user/project=.`, which is what keeps two checkouts
/// of the same tree from agreeing on a hash.
///
/// Only the places where an argument is expected to spell a pathname are
/// considered, rather than any offset that happens to match:
///
/// * the whole argument, as in a source file or the path of a separated
///   option such as `-include-pch <path>`;
/// * the value of an option written with an `=`, as in `--sysroot=<path>` or
///   either half of `-ffile-prefix-map=<path>=<path>`;
/// * the value glued to an option, as in `-I<path>`, `-L<path>` or
///   `-external:I<path>`, also when it starts with a drive letter, as in
///   `-IC:\path` or `/IC:\path`.
///
/// A basedir sitting anywhere else is left alone, so `-DROOT="/home/user/project"`
/// keeps a definition the compiler will bake into the output verbatim.  A match
/// also has to end where a path component ends, so `/home/user/project` does not
/// match the start of `/home/user/project-docs`.  The longest basedir wins, so a
/// nested one takes precedence over the tree that contains it.
pub fn strip_basedirs_from_arg<'a>(arg: &'a [u8], basedirs: &[Vec<u8>]) -> Cow<'a, [u8]> {
    if basedirs.is_empty() || arg.is_empty() {
        return Cow::Borrowed(arg);
    }

    // We must return the original argument on all platforms, so we only
    // normalize a copy for searching.
    #[cfg(not(target_os = "windows"))]
    let haystack: &[u8] = arg;
    #[cfg(target_os = "windows")]
    let normalized = normalize_win_path(arg);
    #[cfg(target_os = "windows")]
    let haystack: &[u8] = &normalized;

    let mut order: Vec<usize> = (0..basedirs.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(basedirs[i].len()));

    let mut result: Option<Vec<u8>> = None;
    let mut copied = 0;
    for pos in pathname_positions(haystack) {
        if pos < copied {
            // Inside a basedir we already stripped.
            continue;
        }
        let rest = &haystack[pos..];
        let mut matched = 0;
        for &i in &order {
            // Basedirs carry a trailing slash, see Config::basedirs. A path
            // component can also end at the end of the argument, or at a
            // separator such as the `=` of -ffile-prefix-map.
            let with_slash = basedirs[i].as_slice();
            let bare = &with_slash[..with_slash.len() - 1];
            if rest.starts_with(with_slash) {
                matched = with_slash.len();
            } else if rest.starts_with(bare) && matches!(rest.get(bare.len()), None | Some(b'=')) {
                matched = bare.len();
            }
            if matched > 0 {
                trace!(
                    "Matched basedir {} at position {} of argument",
                    String::from_utf8_lossy(with_slash),
                    pos
                );
                break;
            }
        }
        if matched > 0 {
            let out = result.get_or_insert_with(|| Vec::with_capacity(arg.len()));
            out.extend_from_slice(&arg[copied..pos]);
            copied = pos + matched;
        }
    }

    match result {
        Some(mut out) => {
            out.extend_from_slice(&arg[copied..]);
            Cow::Owned(out)
        }
        None => Cow::Borrowed(arg),
    }
}

/// The offsets in a compiler argument where a pathname can begin.
///
/// See [`strip_basedirs_from_arg`] for what they are and why the rest of the
/// argument is off limits.
fn pathname_positions(arg: &[u8]) -> impl Iterator<Item = usize> + '_ {
    // The value glued to an option starts where the option name ends:
    // `-I/path` yields 2, `-isystem/path` 8 and `-external:I/path` 11. A drive
    // letter belongs to the value even though it reads like part of the name:
    // `-IC:\path` yields 2. Options spelled with a `/` glue only a drive
    // letter, as in `/IC:\path`; otherwise the `/` starts an absolute path.
    let glued = match arg.first() {
        Some(b'-' | b'/') => {
            let end = 1 + arg[1..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
                .count();
            let drive = end >= 4
                && arg[end - 2].is_ascii_alphabetic()
                && arg[end - 1] == b':'
                && matches!(arg.get(end), Some(b'/' | b'\\'));
            if drive {
                Some(end - 2)
            } else if arg[0] == b'-' {
                Some(end)
            } else {
                None
            }
        }
        _ => None,
    };

    // The whole argument, the value of each `=`-separated option, and the one
    // glued position, in ascending order and without duplicates.
    let equals = arg
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'=')
        .map(|(i, _)| i + 1);

    let mut positions: Vec<usize> = std::iter::once(0).chain(glued).chain(equals).collect();
    positions.sort_unstable();
    positions.dedup();
    positions.into_iter().filter(move |&p| p < arg.len())
}

/// Double every `/` in a normalized path.
///
/// Paths inside preprocessor output are C string literals, so on Windows
/// their backslash separators are escaped (`\\`). After normalize_win_path
/// each backslash becomes a `/`, i.e. every escaped separator ends up as
/// `//`. This produces the matching variant of a basedir for such paths.
#[cfg(target_os = "windows")]
fn double_path_separators(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len() * 2);
    for &b in path {
        out.push(b);
        if b == b'/' {
            out.push(b'/');
        }
    }
    out
}

/// Environment variable names are case-insensitive on Windows.
pub fn env_var_name_matches(key: &OsStr, name: &str) -> bool {
    #[cfg(windows)]
    {
        key.eq_ignore_ascii_case(name)
    }
    #[cfg(not(windows))]
    {
        key == name
    }
}

/// Normalize path for case-insensitive comparison.
/// On Windows: converts all backslashes to forward slashes;
///             lowercases characters for consistency.
/// This function is used for:
///     - basedir_path: already normalized by std::path::absolute
///     - preprocessor_output: plain text that may contain invalid UTF-8
/// Leave it for any platform for testing purposes.
pub fn normalize_win_path(path: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(path.len());
    let mut i = 0;

    while i < path.len() {
        let b = path[i];

        // Fast path: ASCII characters (most common case)
        if b < 128 {
            result.push(match b {
                b'A'..=b'Z' => b + (b'a' - b'A'),
                b'\\' => b'/',
                _ => b,
            });
            i += 1;
            continue;
        }

        // Non-ASCII: try to decode UTF-8 sequence
        // Determine expected length from the first byte
        let char_len = match b {
            0b1100_0000..=0b1101_1111 => 2, // 110xxxxx
            0b1110_0000..=0b1110_1111 => 3, // 1110xxxx
            0b1111_0000..=0b1111_0111 => 4, // 11110xxx
            _ => {
                // Invalid UTF-8 start byte, copy as-is
                result.push(b);
                i += 1;
                continue;
            }
        };

        // Check if we have enough bytes
        if i + char_len > path.len() {
            // Incomplete sequence, copy as-is
            result.push(b);
            i += 1;
            continue;
        }

        // Validate and decode the UTF-8 sequence
        match std::str::from_utf8(&path[i..i + char_len]) {
            Ok(s) => {
                // Valid UTF-8, lowercase it. Callers use offsets in the result to cut the
                // original, so keep a character whose lowercase form has another length.
                let lower = s.to_lowercase();
                let s = if lower.len() == s.len() { &lower } else { s };
                result.extend_from_slice(s.as_bytes());
                i += char_len;
            }
            Err(_) => {
                // Invalid sequence, copy first byte as-is
                result.push(b);
                i += 1;
            }
        }
    }

    result
}

/// Resolve the compiler executable, avoiding ccache/sccache wrappers.
///
/// This function handles scenarios where ccache/sccache might interfere:
/// 1. PATH contains directories like /usr/lib/ccache or /usr/lib64/ccache
///    which contain wrapper scripts that would call ccache
/// 2. The compiler executable itself is a symlink to ccache or sccache
///
/// Searches PATH for the compiler name, skipping any candidate whose path
/// contains wrapper directories or that resolves (via symlink) to ccache/sccache.
/// Returns the absolute path to the first valid match, or the original
/// executable if no valid match is found.
///
/// If the executable is already an absolute path and resolves to a wrapper,
/// PATH is searched for a non-wrapper compiler matching the executable name.
pub fn resolve_compiler_avoiding_wrapper(
    executable: &Path,
    env_vars: &[(OsString, OsString)],
) -> PathBuf {
    const WRAPPER_DIR_COMPONENTS: [&str; 2] = ["ccache", "sccache"];

    // Helper to check if a path points to ccache/sccache (via symlink resolution)
    let resolves_to_wrapper = |path: &Path| -> bool {
        std::fs::canonicalize(path)
            .ok()
            .and_then(|canonical| canonical.file_name().map(|n| n.to_os_string()))
            .map(|name| {
                let name_lower = name.to_string_lossy().to_lowercase();
                name_lower == "ccache"
                    || name_lower.starts_with("ccache.")
                    || name_lower == "sccache"
                    || name_lower.starts_with("sccache.")
            })
            .unwrap_or(false)
    };

    // Helper to check if a path contains wrapper directory components.
    let path_contains_wrapper = |path: &Path| -> bool {
        path.components().any(|c| {
            WRAPPER_DIR_COMPONENTS
                .iter()
                .any(|component| c.as_os_str() == *component)
        })
    };

    // Get the compiler name to search for
    let compiler_name = match executable.file_name() {
        Some(name) => name,
        None => return executable.to_path_buf(),
    };

    // If the path is absolute and does not resolve to a wrapper, return it as-is.
    if executable.is_absolute() && !resolves_to_wrapper(executable) {
        return executable.to_path_buf();
    }

    // Get PATH from env_vars
    let path_value = match env_vars.iter().find(|(key, _)| key == "PATH") {
        Some((_, value)) => value,
        None => return executable.to_path_buf(),
    };

    // Search PATH for a valid compiler, skipping wrapper candidates.
    for dir in std::env::split_paths(path_value) {
        // Skip directories that contain wrapper components in the path.
        if path_contains_wrapper(&dir) {
            continue;
        }

        let candidate = dir.join(compiler_name);
        if candidate.exists() && !resolves_to_wrapper(&candidate) {
            return candidate;
        }
    }

    // No valid match found, return the original
    executable.to_path_buf()
}

/// Creates a named pipe at `path`, for tests of code that must not block on a FIFO.
#[cfg(all(test, unix))]
pub(crate) fn make_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_path` is a valid NUL-terminated string for the duration of the call.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
}

#[cfg(test)]
mod tests {
    use super::{
        Digest, OsStrExt, TimeMacroFinder, exit_status_from_code, hash_all_archives,
        hash_all_externs, hash_archive, resolve_compiler_avoiding_wrapper,
    };
    use crate::test::utils::single_threaded_runtime;
    use object::write::Object as WriteObject;
    use object::{Architecture, BinaryFormat, Endianness, SectionKind};
    use std::env::consts::DLL_EXTENSION;
    use std::ffi::{OsStr, OsString};
    use std::path::Path;

    fn object_with(metadata: &[u8], code: &[u8]) -> Vec<u8> {
        let mut obj = WriteObject::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
        let text = obj.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        obj.append_section_data(text, code, 1);
        let rustc = obj.add_section(Vec::new(), b".rustc".to_vec(), SectionKind::Data);
        obj.append_section_data(rustc, metadata, 1);
        obj.write().unwrap()
    }

    // Dist JWT secrets and PKCE values are stored or sent in this form, so the
    // alphabet and lack of padding must not change.
    #[test]
    fn test_base64_url_safe_engine_output() {
        use base64::Engine;
        let engine = super::BASE64_URL_SAFE_ENGINE;
        assert_eq!(engine.encode([0xfb, 0xff]), "-_8");
        assert_eq!(engine.decode("-_8").unwrap(), [0xfb, 0xff]);
        assert!(engine.decode("-_8=").is_err());
    }

    #[test]
    fn test_hash_all_externs_hashes_a_dylib_by_its_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, bytes: Vec<u8>| {
            let path = dir.path().join(format!("{name}.{DLL_EXTENSION}"));
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let files = [
            write("a", object_with(b"meta", b"code")),
            write("b", object_with(b"meta", b"other code, longer")),
            write("c", object_with(b"changed", b"code")),
        ];

        let runtime = single_threaded_runtime();
        let hashes = runtime
            .block_on(hash_all_externs(&files, runtime.handle()))
            .unwrap();
        assert_eq!(hashes[0], hashes[1]);
        assert_ne!(hashes[0], hashes[2]);
    }

    fn coff_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut archive = b"!<arch>\n".to_vec();
        for (name, data) in members {
            let mut header = [b' '; 60];
            header[..name.len()].copy_from_slice(name.as_bytes());
            let size = data.len().to_string();
            header[48..48 + size.len()].copy_from_slice(size.as_bytes());
            header[58..].copy_from_slice(b"`\n");
            archive.extend_from_slice(&header);
            archive.extend_from_slice(data);
            if data.len() % 2 != 0 {
                archive.push(b'\n');
            }
        }
        archive
    }

    #[test]
    fn test_hash_all_archives_skips_ec_symbol_table() {
        // llvm-ar omits the `//` names table when every member name fits in
        // the header; object < 0.40 then returned `/<ECSYMBOLS>/` as a member.
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, ec_symbols: &[u8], code: &[u8]| {
            let path = dir.path().join(name);
            let archive = coff_archive(&[
                ("/", &[0; 4]),
                ("/", &[0; 4]),
                ("/<ECSYMBOLS>/", ec_symbols),
                ("foo.obj/", code),
            ]);
            std::fs::write(&path, archive).unwrap();
            path
        };
        let files = [
            write("a.lib", &[1, 0, 1, 0], b"code"),
            write("b.lib", &[2, 0, 2, 0], b"code"),
            write("c.lib", &[1, 0, 1, 0], b"changed"),
        ];

        let runtime = single_threaded_runtime();
        let hashes = runtime
            .block_on(hash_all_archives(&files, runtime.handle()))
            .unwrap();
        assert_eq!(hashes[0], hashes[1]);
        assert_ne!(hashes[0], hashes[2]);
    }

    #[test]
    fn test_hash_all_archives_reports_unreadable_file() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.lib");
        std::fs::write(&good, coff_archive(&[("foo.obj/", b"code")])).unwrap();
        let missing = dir.path().join("missing.lib");

        let runtime = single_threaded_runtime();
        let err = runtime
            .block_on(hash_all_archives(&[good, missing], runtime.handle()))
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("missing.lib"),
            "the error should name the file that failed: {err:#}"
        );
    }

    fn fat_archive(is_64: bool, slices: &[&[u8]]) -> Vec<u8> {
        let (magic, arch_size) = if is_64 {
            (object::macho::FAT_MAGIC_64, 32)
        } else {
            (object::macho::FAT_MAGIC, 20)
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(&magic.to_be_bytes());
        buf.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut offset = 8 + slices.len() * arch_size;
        for slice in slices {
            buf.extend_from_slice(&[0; 8]);
            if is_64 {
                buf.extend_from_slice(&(offset as u64).to_be_bytes());
                buf.extend_from_slice(&(slice.len() as u64).to_be_bytes());
                buf.extend_from_slice(&[0; 8]);
            } else {
                buf.extend_from_slice(&(offset as u32).to_be_bytes());
                buf.extend_from_slice(&(slice.len() as u32).to_be_bytes());
                buf.extend_from_slice(&[0; 4]);
            }
            offset += slice.len();
        }
        for slice in slices {
            buf.extend_from_slice(slice);
        }
        buf
    }

    #[test]
    fn test_hash_all_archives_hashes_members_ignoring_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let even = vec![0x5a; 9 * 1024];
        let a = coff_archive(&[
            ("odd.o/", b"abc"),
            ("#1/5", b"bsd.oxyz"),
            ("even.o/", &even),
            ("empty.o/", b""),
        ]);
        let mut b = a.clone();
        // Change the timestamp in the first member header.
        b[8 + 16..8 + 26].copy_from_slice(b"1700000000");

        let path_a = dir.path().join("a.a");
        let path_b = dir.path().join("b.a");
        std::fs::write(&path_a, &a).unwrap();
        std::fs::write(&path_b, &b).unwrap();

        let mut expected = Digest::new();
        expected.update(b"odd.oabcbsd.oxyzeven.o");
        expected.update(&even);
        expected.update(b"empty.o");
        let expected = expected.finish();

        let runtime = single_threaded_runtime();
        let hashes = runtime
            .block_on(hash_all_archives(&[path_a, path_b], runtime.handle()))
            .unwrap();
        assert_eq!(hashes, vec![expected.clone(), expected]);
    }

    #[test]
    fn test_hash_all_archives_fat_universal() {
        let dir = tempfile::tempdir().unwrap();
        let slice1 = coff_archive(&[("x86.o/", b"one")]);
        let slice2 = coff_archive(&[("arm.o/", b"two!")]);
        let fat32 = dir.path().join("fat32.a");
        let fat64 = dir.path().join("fat64.a");
        std::fs::write(&fat32, fat_archive(false, &[&slice1, &slice2])).unwrap();
        std::fs::write(&fat64, fat_archive(true, &[&slice2, &slice1])).unwrap();

        let mut expected32 = Digest::new();
        expected32.update(b"x86.oonearm.otwo!");
        let mut expected64 = Digest::new();
        expected64.update(b"arm.otwo!x86.oone");

        let runtime = single_threaded_runtime();
        let hashes = runtime
            .block_on(hash_all_archives(&[fat32, fat64], runtime.handle()))
            .unwrap();
        assert_eq!(hashes, vec![expected32.finish(), expected64.finish()]);
    }

    #[test]
    fn test_hash_all_archives_thin() {
        let dir = tempfile::tempdir().unwrap();
        // Thin archive headers carry the external file's size, which may exceed
        // the archive file itself, while member data is empty.
        let mut thin = b"!<thin>\n".to_vec();
        for (name, size) in [("first.o/", "99999"), ("second.o/", "4")] {
            let mut header = [b' '; 60];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[48..48 + size.len()].copy_from_slice(size.as_bytes());
            header[58..].copy_from_slice(b"`\n");
            thin.extend_from_slice(&header);
        }
        let path = dir.path().join("thin.a");
        std::fs::write(&path, &thin).unwrap();

        let mut expected = Digest::new();
        expected.update(b"first.osecond.o");

        let runtime = single_threaded_runtime();
        let hashes = runtime
            .block_on(hash_all_archives(&[path], runtime.handle()))
            .unwrap();
        assert_eq!(hashes, vec![expected.finish()]);
    }

    #[test]
    fn test_hash_all_archives_rejects_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let slice = coff_archive(&[("a.o/", b"abcd")]);

        let mut member_past_eof = slice.clone();
        member_past_eof.pop();

        // Removing only the trailing pad byte leaves the odd-sized member intact,
        // so this isolates the fat architecture bounds check.
        let odd_slice = coff_archive(&[("a.o/", b"abc")]);
        let mut fat32_past_eof = fat_archive(false, &[&odd_slice]);
        fat32_past_eof.pop();

        // Slice 1's member extends past slice 1's end even though those bytes
        // still lie inside slice 2 of the outer file.
        let mut spill_slice = slice.clone();
        spill_slice.truncate(spill_slice.len() - 2);
        let fat_slice_spill =
            fat_archive(false, &[&spill_slice, &coff_archive(&[("b.o/", b"efgh")])]);

        let runtime = single_threaded_runtime();
        for (name, data) in [
            ("member_eof.a", member_past_eof.as_slice()),
            ("fat32_eof.a", &fat32_past_eof),
            ("fat_spill.a", &fat_slice_spill),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, data).unwrap();
            let err = runtime
                .block_on(hash_all_archives(&[path], runtime.handle()))
                .unwrap_err();
            assert!(
                format!("{err:#}").contains(name),
                "the error should name the file that failed: {err:#}"
            );
        }
    }

    #[test]
    fn test_hash_archive_rejects_short_member_read() {
        let dir = tempfile::tempdir().unwrap();
        let full = coff_archive(&[("a.o/", b"abcd")]);
        let path = dir.path().join("truncated.a");
        // Simulate truncation after reading the file length.
        std::fs::write(&path, &full[..full.len() - 2]).unwrap();
        let file = fs_err::File::open(&path).unwrap();

        let err = hash_archive(&file, full.len() as u64).unwrap_err();
        let io_err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn test_reader_sync_across_buffer_sizes() {
        use super::HASH_BUFFER_SIZE;
        // `std::io::copy` reads 8KB at a time (std's `DEFAULT_BUF_SIZE`):
        // sizes around the end of the first and second chunks, and around
        // `HASH_BUFFER_SIZE`, the chunk size used before.
        const COPY_CHUNK: usize = 8 * 1024;
        let boundaries = [COPY_CHUNK, 2 * COPY_CHUNK, HASH_BUFFER_SIZE];
        for boundary in boundaries {
            for len in [boundary - 1, boundary, boundary + 1] {
                let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                let mut expected = Digest::new();
                expected.update(&data);
                let expected = expected.finish();
                assert_eq!(Digest::reader_sync(data.as_slice()).unwrap(), expected);
            }
            // A time macro split by the chunk boundary is still found.
            let mut data = vec![0u8; boundary + HASH_BUFFER_SIZE];
            let start = boundary - b"__TIME__".len() / 2;
            data[start..][..b"__TIME__".len()].copy_from_slice(b"__TIME__");
            let finder = Digest::reader_sync_time_macros(data.as_slice()).unwrap().1;
            assert!(finder.found_time());
        }
    }

    #[test]
    fn test_exit_status_from_code() {
        assert!(exit_status_from_code(0).success());
        assert_eq!(exit_status_from_code(1).code(), Some(1));
        assert_eq!(exit_status_from_code(255).code(), Some(255));
    }

    #[cfg(unix)]
    #[test]
    fn test_exit_status_from_code_is_not_a_signal() {
        use std::os::unix::process::ExitStatusExt;
        for code in [1, 2, 126, 127, 255, -2] {
            let status = exit_status_from_code(code);
            assert_eq!(status.signal(), None, "exit code {code}");
            assert_eq!(status.code(), Some(code & 0xff), "exit code {code}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn test_exit_status_from_code_keeps_the_code() {
        assert_eq!(exit_status_from_code(-2).code(), Some(-2));
    }

    #[cfg(all(any_dist, target_os = "linux"))]
    #[test]
    #[serial_test::serial(reqwest_tls_env)]
    fn blocking_http_client_builds_with_invalid_native_ca_paths() -> reqwest::Result<()> {
        temp_env::with_vars(
            [
                ("SSL_CERT_FILE", Some("/sccache-test-no-cert-file.crt")),
                ("SSL_CERT_DIR", Some("/sccache-test-no-cert-dir")),
            ],
            || {
                assert!(
                    reqwest::blocking::Client::builder().build().is_err(),
                    "test environment must reproduce the empty native trust-store failure"
                );
                super::new_reqwest_blocking_client().map(drop)
            },
        )
    }

    #[test]
    fn test_hash_all_externs_hashes_whole_files_without_rustc_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let rlib = dir.path().join("libfoo.rlib");
        let not_an_object = dir.path().join(format!("libbar.{DLL_EXTENSION}"));
        let missing = dir.path().join(format!("libmissing.{DLL_EXTENSION}"));
        std::fs::write(&rlib, b"an rlib").unwrap();
        std::fs::write(&not_an_object, b"not an object file").unwrap();

        let runtime = single_threaded_runtime();
        let pool = runtime.handle();
        let whole = |path| runtime.block_on(Digest::file(path, pool)).unwrap();
        let files = [rlib.clone(), not_an_object.clone()];
        let hashes = runtime.block_on(hash_all_externs(&files, pool)).unwrap();
        assert_eq!(hashes, vec![whole(&rlib), whole(&not_an_object)]);

        let missing_result = runtime.block_on(hash_all_externs(&[missing], pool));
        assert!(missing_result.is_err());
    }

    #[test]
    fn test_resolve_compiler_avoiding_ccache_filters_path() {
        use std::env;

        // Create a PATH with ccache directories
        let path_with_ccache = env::join_paths([
            "/usr/lib64/ccache",
            "/usr/lib/ccache",
            "/usr/bin",
            "/usr/local/bin",
            "/home/user/bin",
        ])
        .unwrap();

        let env_vars = vec![
            (OsString::from("HOME"), OsString::from("/home/user")),
            (OsString::from("PATH"), path_with_ccache),
            (OsString::from("LANG"), OsString::from("en_US.UTF-8")),
        ];

        // When searching for "gcc", it should skip ccache directories
        // and find gcc in /usr/bin (if it exists) or return original
        let resolved = resolve_compiler_avoiding_wrapper(Path::new("gcc"), &env_vars);

        // The resolved path should not contain "ccache" in its path
        let resolved_str = resolved.to_string_lossy();
        assert!(
            !resolved_str.contains("ccache"),
            "Resolved path should not contain ccache: {}",
            resolved_str
        );
    }

    #[test]
    fn test_resolve_compiler_avoiding_ccache_no_path() {
        // No PATH variable at all
        let env_vars = vec![
            (OsString::from("HOME"), OsString::from("/home/user")),
            (OsString::from("LANG"), OsString::from("en_US.UTF-8")),
        ];

        let resolved = resolve_compiler_avoiding_wrapper(Path::new("/usr/bin/gcc"), &env_vars);

        // Should return original when no PATH
        assert_eq!(resolved, Path::new("/usr/bin/gcc"));
    }

    #[test]
    #[cfg(unix)]
    fn test_resolve_compiler_avoiding_ccache_skips_symlink_to_ccache() {
        use std::env;
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let ccache_dir = temp_dir.path().join("ccache_bin");
        let real_dir = temp_dir.path().join("real_bin");
        std::fs::create_dir_all(&ccache_dir).unwrap();
        std::fs::create_dir_all(&real_dir).unwrap();

        // Create a fake "ccache" binary
        let ccache_bin = ccache_dir.join("ccache");
        std::fs::write(&ccache_bin, "fake ccache").unwrap();

        // Create a symlink "gcc" -> "ccache" in ccache_dir
        let gcc_symlink = ccache_dir.join("gcc");
        symlink(&ccache_bin, &gcc_symlink).unwrap();

        // Create a real "gcc" binary in real_dir
        let real_gcc = real_dir.join("gcc");
        std::fs::write(&real_gcc, "real gcc").unwrap();

        // Set up PATH with ccache_dir first, then real_dir
        let path = env::join_paths([&ccache_dir, &real_dir]).unwrap();
        let env_vars = vec![(OsString::from("PATH"), path)];

        let resolved = resolve_compiler_avoiding_wrapper(Path::new("gcc"), &env_vars);

        // Should skip the symlink to ccache and find the real gcc
        assert_eq!(resolved, real_gcc);
    }

    #[test]
    fn test_resolve_compiler_avoiding_ccache_absolute_path_unchanged() {
        use std::env;

        // Create a PATH with ccache directories first
        let path_with_ccache =
            env::join_paths(["/usr/lib64/ccache", "/usr/lib/ccache", "/usr/bin"]).unwrap();

        let env_vars = vec![(OsString::from("PATH"), path_with_ccache)];

        // When given an absolute path, it should be returned as-is without searching PATH
        let absolute_path = Path::new("/some/specific/path/to/gcc");
        let resolved = resolve_compiler_avoiding_wrapper(absolute_path, &env_vars);

        assert_eq!(resolved, absolute_path);
    }

    #[test]
    #[cfg(unix)]
    fn test_resolve_compiler_avoiding_ccache_absolute_symlink_to_sccache() {
        use std::env;
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let wrapper_dir = temp_dir.path().join("sccache");
        let real_dir = temp_dir.path().join("real_bin");
        std::fs::create_dir_all(&wrapper_dir).unwrap();
        std::fs::create_dir_all(&real_dir).unwrap();

        // Create a fake "sccache" binary and a symlink wrapper "gcc" -> "sccache".
        let sccache_bin = wrapper_dir.join("sccache");
        std::fs::write(&sccache_bin, "fake sccache").unwrap();
        let wrapped_gcc = wrapper_dir.join("gcc");
        symlink(&sccache_bin, &wrapped_gcc).unwrap();

        // Real compiler in PATH outside wrapper directories.
        let real_gcc = real_dir.join("gcc");
        std::fs::write(&real_gcc, "real gcc").unwrap();

        let path = env::join_paths([&wrapper_dir, &real_dir]).unwrap();
        let env_vars = vec![(OsString::from("PATH"), path)];

        // Absolute wrapper path should be replaced by real compiler via PATH lookup.
        let resolved = resolve_compiler_avoiding_wrapper(&wrapped_gcc, &env_vars);
        assert_eq!(resolved, real_gcc);
    }

    #[test]
    fn simple_starts_with() {
        let a: &OsStr = "foo".as_ref();
        assert!(a.starts_with(""));
        assert!(a.starts_with("f"));
        assert!(a.starts_with("fo"));
        assert!(a.starts_with("foo"));
        assert!(!a.starts_with("foo2"));
        assert!(!a.starts_with("b"));
        assert!(!a.starts_with("b"));

        let a: &OsStr = "".as_ref();
        assert!(!a.starts_with("a"));
    }

    #[test]
    fn simple_strip_prefix() {
        let a: &OsStr = "foo".as_ref();

        assert_eq!(a.split_prefix(""), Some(OsString::from("foo")));
        assert_eq!(a.split_prefix("f"), Some(OsString::from("oo")));
        assert_eq!(a.split_prefix("fo"), Some(OsString::from("o")));
        assert_eq!(a.split_prefix("foo"), Some(OsString::from("")));
        assert_eq!(a.split_prefix("foo2"), None);
        assert_eq!(a.split_prefix("b"), None);
    }

    #[test]
    fn test_time_macro_short_read() {
        // Normal "read" should succeed
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(b"__TIME__");
        assert!(finder.found_time());

        // So should a partial "read"
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(b"__");
        assert!(!finder.found_time());
        finder.find_time_macros(b"TIME__");
        assert!(finder.found_time());

        // So should a partial "read" later down the line
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(b"Something or other larger than the haystack");
        finder.find_time_macros(b"__");
        assert!(!finder.found_time());
        finder.find_time_macros(b"TIME__");
        assert!(finder.found_time());

        // Even if the last "read" is large
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(b"Something or other larger than the haystack");
        finder.find_time_macros(b"__");
        assert!(!finder.found_time());
        finder.find_time_macros(b"TIME__ something or other larger than the haystack");
        assert!(finder.found_time());

        // Pathological case
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(b"__");
        assert!(!finder.found_time());
        finder.find_time_macros(b"TI");
        assert!(!finder.found_time());
        finder.find_time_macros(b"ME");
        assert!(!finder.found_time());
        finder.find_time_macros(b"__");
        assert!(finder.found_time());

        // Odd-numbered pathological case
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(b"This is larger than the haystack __");
        assert!(!finder.found_time());
        finder.find_time_macros(b"TI");
        assert!(!finder.found_time());
        finder.find_time_macros(b"ME");
        assert!(!finder.found_time());
        finder.find_time_macros(b"__");
        assert!(finder.found_time());

        // Sawtooth length pathological case
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(b"This is larger than the haystack __");
        assert!(!finder.found_time());
        finder.find_time_macros(b"TI");
        assert!(!finder.found_time());
        finder.find_time_macros(b"ME__ This is larger than the haystack");
        assert!(finder.found_time());
        assert!(!finder.found_timestamp());
        finder.find_time_macros(b"__");
        assert!(!finder.found_timestamp());
        finder.find_time_macros(b"TIMESTAMP__ This is larger than the haystack");
        assert!(finder.found_timestamp());

        // Odd-numbered sawtooth length pathological case
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(b"__");
        assert!(!finder.found_time());
        finder.find_time_macros(b"TIME__ This is larger than the haystack");
        assert!(finder.found_time());
        assert!(!finder.found_timestamp());
        finder.find_time_macros(b"__");
        assert!(!finder.found_timestamp());
        finder.find_time_macros(b"TIMESTAMP__ This is larger than the haystack");
        assert!(finder.found_timestamp());
    }

    #[test]
    fn test_ascii_unescape_default() {
        let mut alphabet = r#"\\'"\t\n\r"#.as_bytes().to_vec();
        alphabet.push(b'a');
        alphabet.push(b'1');
        alphabet.push(0);
        alphabet.push(0xff);
        let mut input = vec![];
        let mut output = vec![];
        let mut alphabet_indexes = [0; 3];
        let mut tested_cases = 0;
        // Following loop may test duplicated inputs, but it's not a problem
        loop {
            input.clear();
            output.clear();
            for idx in alphabet_indexes {
                if idx < alphabet.len() {
                    input.push(alphabet[idx]);
                }
            }
            if input.is_empty() {
                break;
            }
            output.extend(input.as_slice().escape_ascii());
            let result = super::ascii_unescape_default(&output).unwrap();
            assert_eq!(input, result, "{:?}", output);
            tested_cases += 1;
            for idx in &mut alphabet_indexes {
                *idx += 1;
                if *idx > alphabet.len() {
                    // Use `>` so we can test various input length.
                    *idx = 0;
                } else {
                    break;
                }
            }
        }
        assert_eq!(tested_cases, (alphabet.len() + 1).pow(3) - 1);
        let empty_result = super::ascii_unescape_default(&[]).unwrap();
        assert!(empty_result.is_empty(), "{:?}", empty_result);
    }

    #[test]
    fn test_strip_basedirs_from_arg() {
        let basedir = b"/home/user/project/".to_vec();
        let strip = |arg: &[u8]| {
            super::strip_basedirs_from_arg(arg, std::slice::from_ref(&basedir)).into_owned()
        };

        // The flag that ties an object file to one checkout: the tree is named
        // without a trailing slash, so the path component ends at the `=`.
        assert_eq!(
            strip(b"-ffile-prefix-map=/home/user/project=."),
            b"-ffile-prefix-map==."
        );
        assert_eq!(
            strip(b"-ffile-prefix-map=/home/user/project/build=."),
            b"-ffile-prefix-map=build=."
        );
        assert_eq!(
            strip(b"-ffile-prefix-map=/home/user/project/build/=build/"),
            b"-ffile-prefix-map=build/=build/"
        );

        // Paths with no boundary before them.
        assert_eq!(strip(b"-I/home/user/project/include"), b"-Iinclude");
        assert_eq!(strip(b"/home/user/project/src/main.c"), b"src/main.c");

        // A sibling directory that merely starts with the same bytes is not a
        // match, in either spelling.
        assert_eq!(
            strip(b"-I/home/user/project-docs/include"),
            b"-I/home/user/project-docs/include"
        );
        assert_eq!(
            strip(b"-ffile-prefix-map=/home/user/project-docs=."),
            b"-ffile-prefix-map=/home/user/project-docs=."
        );

        // Untouched without basedirs, and when nothing matches.
        assert_eq!(
            &*super::strip_basedirs_from_arg(b"-ffile-prefix-map=/home/user/project=.", &[]),
            b"-ffile-prefix-map=/home/user/project=."
        );
        assert_eq!(strip(b"-O2"), b"-O2");
        assert_eq!(strip(b""), b"");
    }

    #[test]
    fn test_strip_basedirs_from_arg_only_at_pathname_positions() {
        let basedir = b"/home/user/project/".to_vec();
        let strip = |arg: &[u8]| {
            super::strip_basedirs_from_arg(arg, std::slice::from_ref(&basedir)).into_owned()
        };

        // A macro definition the compiler bakes into the output verbatim: the
        // path is inside a string literal, not where a pathname is expected.
        assert_eq!(
            strip(b"-DROOT=\"/home/user/project\""),
            b"-DROOT=\"/home/user/project\""
        );

        // Not the value of an option, just a path further along in one.
        assert_eq!(
            strip(b"-Wl,-rpath,/home/user/project/lib"),
            b"-Wl,-rpath,/home/user/project/lib"
        );
        assert_eq!(
            strip(b"-fplugin-arg-p=x/home/user/project/y"),
            b"-fplugin-arg-p=x/home/user/project/y"
        );

        // The value glued to a short option, however long its name.
        assert_eq!(
            strip(b"-isystem/home/user/project/abseil"),
            b"-isystemabseil"
        );
        assert_eq!(strip(b"-L/home/user/project/lib"), b"-Llib");
        assert_eq!(
            strip(b"-external:I/home/user/project/include"),
            b"-external:Iinclude"
        );

        // The value of an =-separated option, and both halves of a prefix map.
        assert_eq!(strip(b"--sysroot=/home/user/project/sys"), b"--sysroot=sys");
        assert_eq!(
            strip(b"-ffile-prefix-map=/home/user/project/build=/home/user/project"),
            b"-ffile-prefix-map=build="
        );
    }

    #[test]
    fn test_strip_basedirs_from_arg_drive_letter() {
        // The basedir and arguments in the form normalize_win_path gives them
        // on Windows, lowercase with forward slashes, so this runs anywhere.
        let basedir = b"c:/users/user/project/".to_vec();
        let strip = |arg: &[u8]| {
            super::strip_basedirs_from_arg(arg, std::slice::from_ref(&basedir)).into_owned()
        };

        // `-external:I` and `/I` are MSVC spellings.
        assert_eq!(strip(b"-ic:/users/user/project/include"), b"-iinclude");
        assert_eq!(
            strip(b"-external:ic:/users/user/project/third_party/include"),
            b"-external:ithird_party/include"
        );
        assert_eq!(strip(b"/ic:/users/user/project/include"), b"/iinclude");

        // A quoted definition and a sibling directory are left alone.
        assert_eq!(
            strip(b"-droot=\"c:/users/user/project\""),
            b"-droot=\"c:/users/user/project\""
        );
        assert_eq!(
            strip(b"-ic:/users/user/project-docs/include"),
            b"-ic:/users/user/project-docs/include"
        );
    }

    #[test]
    fn test_strip_basedirs_from_arg_skips_positions_inside_a_match() {
        // A directory whose name contains an `=` is legal, and it puts one of
        // the positions where an option value could start inside the basedir
        // itself. If a second basedir then matches at that position, the two
        // matches overlap, and the tail of the first directory name must not
        // be stripped a second time.
        let basedirs = vec![b"/home/user/a=/b/".to_vec(), b"/b/".to_vec()];
        let strip = |arg: &[u8]| super::strip_basedirs_from_arg(arg, &basedirs).into_owned();

        assert_eq!(strip(b"-I/home/user/a=/b/include"), b"-Iinclude");
        assert_eq!(strip(b"/home/user/a=/b/src/main.c"), b"src/main.c");
        assert_eq!(strip(b"--sysroot=/home/user/a=/b/sys"), b"--sysroot=sys");
    }

    #[test]
    fn test_strip_basedirs_from_arg_longest_match_wins() {
        // A build directory nested inside the tree, both listed.
        let basedirs = vec![
            b"/home/user/project/".to_vec(),
            b"/home/user/project/build/".to_vec(),
        ];
        assert_eq!(
            &*super::strip_basedirs_from_arg(
                b"-ffile-prefix-map=/home/user/project/build=.",
                &basedirs
            ),
            b"-ffile-prefix-map==."
        );
        assert_eq!(
            &*super::strip_basedirs_from_arg(b"-ffile-prefix-map=/home/user/project=.", &basedirs),
            b"-ffile-prefix-map==."
        );
    }

    #[test]
    fn test_strip_basedir_simple() {
        // Simple cases
        let basedir = b"/home/user/project/".to_vec();
        let input = b"# 1 \"/home/user/project/src/main.c\"\nint main() { return 0; }";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"src/main.c\"\nint main() { return 0; }";
        assert_eq!(&*output, expected);

        // Multiple occurrences
        let input =
            b"# 1 \"/home/user/project/src/main.c\"\n# 2 \"/home/user/project/include/header.h\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"src/main.c\"\n# 2 \"include/header.h\"";
        assert_eq!(&*output, expected);

        // No occurrences
        let input = b"# 1 \"/other/path/main.c\"\nint main() { return 0; }";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        assert_eq!(&*output, input);
    }

    #[test]
    fn test_strip_basedir_empty() {
        // Empty basedir slice
        let input = b"# 1 \"/home/user/project/src/main.c\"";
        let output = super::strip_basedirs(input, &[]);
        assert_eq!(&*output, input);

        // Empty input
        let basedir = b"/home/user/project/".to_vec();
        let input = b"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        assert_eq!(&*output, input);
    }

    #[test]
    fn test_strip_basedir_not_at_boundary() {
        // basedir should only match at word boundaries
        let basedir = b"/home/user/".to_vec();
        let input = b"text/home/user/file.c and \"/home/user/other.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        // Should only replace the second occurrence (after quote)
        let expected = b"text/home/user/file.c and \"other.c\"";
        assert_eq!(&*output, expected);
    }

    #[test]
    fn test_strip_basedir_trailing_slashes() {
        // Without trailing slash
        let basedir = b"/home/user/project".to_vec();
        let input = b"# 1 \"/home/user/project/src/main.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"/src/main.c\""; // Wrong, but expected
        assert_eq!(&*output, expected);

        // Trailing slashes aren't ignored, they must be cleaned in config reader
        let basedir = b"/home/user/project/".to_vec();
        let input = b"# 1 \"/home/user/project/src/main.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"src/main.c\"";
        assert_eq!(&*output, expected);
    }

    #[test]
    fn test_strip_basedirs_multiple() {
        // Multiple basedirs - should match longest first
        let basedirs = vec![
            b"/home/user1/project/".to_vec(),
            b"/home/user2/workspace/".to_vec(),
        ];
        let input =
            b"# 1 \"/home/user1/project/src/main.c\"\n# 2 \"/home/user2/workspace/lib/util.c\"";
        let output = super::strip_basedirs(input, &basedirs);
        let expected = b"# 1 \"src/main.c\"\n# 2 \"lib/util.c\"";
        assert_eq!(&*output, expected);

        // Longest prefix wins
        let basedirs = vec![b"/home/user/".to_vec(), b"/home/user/project/".to_vec()];
        let input = b"# 1 \"/home/user/project/src/main.c\"";
        let output = super::strip_basedirs(input, &basedirs);
        let expected = b"# 1 \"src/main.c\"";
        assert_eq!(&*output, expected);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_strip_basedir_windows_backslashes() {
        // Without trailing backslash
        let basedir = b"c:/users/test/project".to_vec();
        let input = b"# 1 \"C:\\Users\\test\\project\\Src\\Main.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        // normalized backslash to slash
        let expected = b"# 1 \"\\Src\\Main.c\""; // Wrong, but expected
        assert_eq!(&*output, expected);

        // Trailing slashes aren't ignored, they must be cleaned in config reader
        let basedir = b"c:/users/test/project/".to_vec();
        let input = b"# 1 \"C:\\Users\\test\\project\\src\\main.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"src\\main.c\"";
        assert_eq!(&*output, expected);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_strip_basedir_windows_mixed_slashes() {
        // The slashes may be mixed in preprocessor output, but the uncut output
        // should remain untouched.
        // Mixed forward and backslashes in input (common from certain build systems)
        let basedir = b"c:/users/test/project/".to_vec();
        let input = b"# 1 \"C:/Users\\test\\project\\src/main.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"src/main.c\"";
        assert_eq!(&*output, expected, "Failed to strip mixed slash path");

        // Also test the reverse case, it doesn't work, because basedir normalization must be done
        // in advance
        let input = b"# 1 \"C:\\Users/test/project/src\\main.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"src\\main.c\"";
        assert_eq!(
            &*output, expected,
            "Failed to strip reverse mixed slash path"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_strip_basedir_windows_escaped_backslashes() {
        // MSVC (cl -E) and clang on Windows quote paths in #line directives /
        // GNU linemarkers as C string literals, escaping every backslash:
        //     #line 1 "C:\\Users\\test\\project\\src\\main.c"
        // normalize_win_path converts each '\' to '/', so each escaped
        // separator becomes a DOUBLE forward slash ("c://users//...") and must
        // still match the basedir (normalized with single slashes).
        let basedir = b"c:/users/test/project/".to_vec();
        let input = b"#line 1 \"C:\\\\Users\\\\test\\\\project\\\\src\\\\main.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"#line 1 \"src\\\\main.c\"";
        assert_eq!(&*output, &expected[..]);

        // GNU-style linemarker as emitted by clang on Windows
        let input = b"# 1 \"C:\\\\Users\\\\test\\\\project\\\\include\\\\header.h\" 1\nint x;";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"include\\\\header.h\" 1\nint x;";
        assert_eq!(&*output, &expected[..]);

        // Multiple occurrences, plain and escaped forms mixed in one output
        let input =
            b"# 1 \"C:\\\\Users\\\\test\\\\project\\\\a.c\"\n# 2 \"C:/Users/test/project/b.h\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"# 1 \"a.c\"\n# 2 \"b.h\"";
        assert_eq!(&*output, &expected[..]);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_strip_basedir_windows_escaped_unc() {
        // UNC basedir: //server/share/dir/ appears as \\\\server\\share\\dir\\
        // in escaped form
        let basedir = b"//server/share/project/".to_vec();
        let input = b"#line 1 \"\\\\\\\\server\\\\share\\\\project\\\\src\\\\main.c\"";
        let output = super::strip_basedirs(input, std::slice::from_ref(&basedir));
        let expected = b"#line 1 \"src\\\\main.c\"";
        assert_eq!(&*output, &expected[..]);
    }

    #[test]
    fn test_normalize_win_path_ascii() {
        // Test basic ASCII normalization
        let input = b"C:\\Users\\Test\\Project";
        let normalized = super::normalize_win_path(input);
        assert_eq!(normalized, b"c:/users/test/project");

        // Test mixed case
        let input = b"C:\\USERS\\test\\PROJECT";
        let normalized = super::normalize_win_path(input);
        assert_eq!(normalized, b"c:/users/test/project");
    }

    #[test]
    fn test_normalize_win_path_utf8() {
        // Test with UTF-8 characters (e.g., German umlauts)
        let input = "C:\\Users\\Müller\\Projekt".as_bytes();
        let normalized = super::normalize_win_path(input);
        let expected = "c:/users/müller/projekt".as_bytes();
        assert_eq!(normalized, expected);

        // Test with Cyrillic characters
        let input = "C:\\Пользователь\\Проект".as_bytes();
        let normalized = super::normalize_win_path(input);
        let expected = "c:/пользователь/проект".as_bytes();
        assert_eq!(normalized, expected);

        // Test with Turkish İ (special case)
        let input = "C:\\İstanbul\\DİREKTÖRY".as_bytes();
        let normalized = super::normalize_win_path(input);
        // Turkish İ is kept, because its lowercase form is one byte longer
        let expected = "c:/İstanbul/dİrektöry".as_bytes();
        assert_eq!(normalized, expected);
    }

    #[test]
    fn test_normalize_win_path_mixed_ascii_utf8() {
        // Test mixed ASCII and UTF-8
        let input = "C:\\Users\\Test\\Café\\Проект".as_bytes();
        let normalized = super::normalize_win_path(input);
        let expected = "c:/users/test/café/проект".as_bytes();
        assert_eq!(normalized, expected);
    }

    #[test]
    fn test_normalize_win_path_invalid_utf8() {
        // Test with invalid UTF-8 sequence (should preserve as-is)
        let mut input = b"C:\\Users\\".to_vec();
        input.push(0xFF); // Invalid UTF-8
        input.extend_from_slice(b"\\Test");

        let normalized = super::normalize_win_path(&input);

        // Should lowercase ASCII and convert backslashes, but preserve invalid byte
        let mut expected = b"c:/users/".to_vec();
        expected.push(0xFF);
        expected.extend_from_slice(b"/test");
        assert_eq!(normalized, expected);
    }

    #[test]
    fn test_normalize_win_path_incomplete_utf8() {
        // Test with incomplete UTF-8 sequence at the end
        let mut input = b"C:\\Users\\Test".to_vec();
        input.push(0xC3); // Start of 2-byte UTF-8 but incomplete

        let normalized = super::normalize_win_path(&input);

        // Should preserve incomplete byte as-is
        let mut expected = b"c:/users/test".to_vec();
        expected.push(0xC3);
        assert_eq!(normalized, expected);
    }

    #[test]
    fn test_basedir_prefix_len_without_trailing_separator() {
        assert_eq!(
            super::basedir_prefix_len(b"project/x.h", &[b"project".to_vec()]),
            None
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_strip_basedir_windows_lowercase_length_change() {
        let basedir = b"c:/proj/".to_vec();
        // The lowercase form of U+212A is shorter, the one of U+0130 is longer.
        for c in ["\u{212A}", "\u{0130}"] {
            let input = format!("\"{c}\"; int v = 1; \"C:/proj/a.c\"");
            let expected = format!("\"{c}\"; int v = 1; \"a.c\"");
            assert_eq!(
                &*super::strip_basedirs(input.as_bytes(), std::slice::from_ref(&basedir)),
                expected.as_bytes()
            );
            let arg = format!("-D{c}=C:\\proj\\a.c");
            let expected = format!("-D{c}=a.c");
            assert_eq!(
                &*super::strip_basedirs_from_arg(arg.as_bytes(), std::slice::from_ref(&basedir)),
                expected.as_bytes()
            );
        }
    }

    #[test]
    fn test_normalize_win_path_empty() {
        let input = b"";
        let normalized = super::normalize_win_path(input);
        assert_eq!(normalized, b"");
    }

    #[tokio::test]
    async fn test_digest_reader_hashes_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("hello.txt");
        std::fs::write(&path, b"hello, world").unwrap();
        let pool = tokio::runtime::Handle::current();
        let hash = Digest::reader(path, &pool).await.unwrap();
        assert_eq!(hash.len(), 64, "blake3 hex digest is 64 chars");
    }

    // Regression for https://github.com/mozilla/sccache/issues/2653: rustc's
    // dep-info may list a directory path (e.g. from a proc macro that calls
    // `proc_macro::tracked_path::path()` on a directory). The four tests below
    // exercise Digest::reader against directories.

    #[tokio::test]
    async fn test_digest_reader_hashes_directory() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir_all(dir.join("nested/deeper")).unwrap();
        std::fs::write(dir.join("root.txt"), b"root").unwrap();
        std::fs::write(dir.join("nested/inner.txt"), b"inner").unwrap();
        std::fs::write(dir.join("nested/deeper/deep.txt"), b"deep").unwrap();

        let pool = tokio::runtime::Handle::current();
        let hash = Digest::reader(dir.to_path_buf(), &pool).await.unwrap();
        assert_eq!(hash.len(), 64);
    }

    #[tokio::test]
    async fn test_digest_reader_directory_is_deterministic() {
        fn populate(dir: &std::path::Path) {
            std::fs::create_dir_all(dir.join("a/b")).unwrap();
            std::fs::create_dir_all(dir.join("c")).unwrap();
            std::fs::write(dir.join("a/b/one.txt"), b"one").unwrap();
            std::fs::write(dir.join("a/two.txt"), b"two").unwrap();
            std::fs::write(dir.join("c/three.txt"), b"three").unwrap();
            std::fs::write(dir.join("four.txt"), b"four").unwrap();
        }
        let t1 = tempfile::tempdir().unwrap();
        let t2 = tempfile::tempdir().unwrap();
        populate(t1.path());
        populate(t2.path());
        let pool = tokio::runtime::Handle::current();
        let h1 = Digest::reader(t1.path().to_path_buf(), &pool)
            .await
            .unwrap();
        let h2 = Digest::reader(t2.path().to_path_buf(), &pool)
            .await
            .unwrap();
        assert_eq!(h1, h2);
    }

    #[tokio::test]
    async fn test_digest_reader_directory_detects_content_change() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/data.txt"), b"before").unwrap();
        let pool = tokio::runtime::Handle::current();
        let before = Digest::reader(dir.to_path_buf(), &pool).await.unwrap();
        std::fs::write(dir.join("sub/data.txt"), b"after").unwrap();
        let after = Digest::reader(dir.to_path_buf(), &pool).await.unwrap();
        assert_ne!(before, after);
    }

    #[tokio::test]
    async fn test_digest_reader_directory_detects_path_change() {
        // Two dirs with identical file *contents* but different file *names*
        // must hash to different values, because Digest::reader mixes
        // the relative path into the digest.
        let t1 = tempfile::tempdir().unwrap();
        let t2 = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t1.path().join("sub")).unwrap();
        std::fs::create_dir_all(t2.path().join("sub")).unwrap();
        std::fs::write(t1.path().join("sub/a.txt"), b"x").unwrap();
        std::fs::write(t2.path().join("sub/b.txt"), b"x").unwrap();
        let pool = tokio::runtime::Handle::current();
        let h1 = Digest::reader(t1.path().to_path_buf(), &pool)
            .await
            .unwrap();
        let h2 = Digest::reader(t2.path().to_path_buf(), &pool)
            .await
            .unwrap();
        assert_ne!(h1, h2);
    }

    // Regression for https://github.com/mozilla/sccache/issues/3279: different
    // directories, or a directory and a file, must not share a digest.

    #[tokio::test]
    async fn test_digest_reader_directory_separates_files() {
        let t1 = tempfile::tempdir().unwrap();
        let t2 = tempfile::tempdir().unwrap();
        std::fs::write(t1.path().join("a"), b"x\0SCCACHE\0b\0y").unwrap();
        std::fs::write(t2.path().join("a"), b"x").unwrap();
        std::fs::write(t2.path().join("b"), b"y").unwrap();
        let pool = tokio::runtime::Handle::current();
        let h1 = Digest::reader(t1.path().to_path_buf(), &pool)
            .await
            .unwrap();
        let h2 = Digest::reader(t2.path().to_path_buf(), &pool)
            .await
            .unwrap();
        assert_ne!(h1, h2);
    }

    #[tokio::test]
    async fn test_digest_reader_directory_differs_from_file() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("dir");
        let file = temp.path().join("file");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("a"), b"x").unwrap();
        std::fs::write(&file, b"\0SCCACHE\0a\0x").unwrap();
        let pool = tokio::runtime::Handle::current();
        let h1 = Digest::reader(dir, &pool).await.unwrap();
        let h2 = Digest::reader(file, &pool).await.unwrap();
        assert_ne!(h1, h2);

        let empty_dir = temp.path().join("empty_dir");
        let empty_file = temp.path().join("empty_file");
        std::fs::create_dir(&empty_dir).unwrap();
        std::fs::write(&empty_file, b"").unwrap();
        let h1 = Digest::reader(empty_dir, &pool).await.unwrap();
        let h2 = Digest::reader(empty_file, &pool).await.unwrap();
        assert_ne!(h1, h2);
    }

    // macOS refuses to create a file whose name is not valid UTF-8.
    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn test_digest_reader_directory_separates_non_utf8_names() {
        #[cfg(unix)]
        let names = [b"\xfe", b"\xff"]
            .map(|name| <OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name).to_owned());
        #[cfg(windows)]
        let names = [0xd800, 0xd801]
            .map(|unit| <OsString as std::os::windows::ffi::OsStringExt>::from_wide(&[unit]));
        let pool = tokio::runtime::Handle::current();
        let mut hashes = Vec::new();
        for name in names {
            let temp = tempfile::tempdir().unwrap();
            std::fs::write(temp.path().join(name), b"x").unwrap();
            let hash = Digest::reader(temp.path().to_path_buf(), &pool).await;
            hashes.push(hash.unwrap());
        }
        assert_ne!(hashes[0], hashes[1]);
    }

    #[test]
    fn test_write_length_prefixed_bincode_single_write() {
        use super::write_length_prefixed_bincode;
        use byteorder::{BigEndian, ByteOrder};
        use std::io::Write;

        #[derive(Default)]
        struct Writes(Vec<Vec<u8>>);
        impl Write for Writes {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.push(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let data = vec![7u8; 20_000];
        let mut writes = Writes::default();
        write_length_prefixed_bincode(&mut writes, &data).unwrap();

        assert_eq!(writes.0.len(), 1);
        let frame = &writes.0[0];
        let body = bincode::serialize(&data).unwrap();
        assert_eq!(BigEndian::read_u32(&frame[..4]) as usize, body.len());
        assert_eq!(&frame[4..], &body[..]);
    }
}
