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

use crate::cache::{FileObjectSource, Storage};
use crate::compiler::args::*;
use crate::compiler::basedirs::{compile_basedirs, compile_uses_git_root, with_worktree_roots};
use crate::compiler::{
    CCompileCommand, Cacheable, ColorMode, Compilation, CompileCommand, CompileCommandImpl,
    Compiler, CompilerArguments, CompilerHasher, CompilerKind, CompilerProxy, DirectCacheType,
    HashResult, Language, SingleCompileCommand, c::ArtifactDescriptor,
};
#[cfg(feature = "dist-client")]
use crate::compiler::{DistPackagers, NoopOutputsRewriter};
#[cfg(feature = "dist-client")]
use crate::dist::pkg;
use crate::lru_disk_cache::CACHEDIR_TAG_FILE_NAME;
use crate::lru_disk_cache::{LruCache, Meter};
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::{
    Digest, fmt_duration_as_secs, hash_all, hash_all_archives, hash_all_externs, run_input_output,
};
use crate::util::{HashToDigest, OsStrExt, env_var_name_matches, strip_basedirs_from_arg};
use crate::{counted_array, dist};
use async_trait::async_trait;
use filetime::FileTime;
use fs_err as fs;
use log::Level::Trace;
#[cfg(feature = "dist-client")]
use semver::Version;
#[cfg(feature = "dist-client")]
use std::borrow::Borrow;
use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::env::consts::DLL_EXTENSION;
#[cfg(feature = "dist-client")]
use std::env::consts::{DLL_PREFIX, EXE_EXTENSION};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::future::Future;
use std::hash::Hash;
#[cfg(feature = "dist-client")]
use std::io;
use std::io::{BufReader, Read};
use std::iter;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process;
#[cfg(feature = "dist-client")]
use std::sync::Mutex;
use std::sync::{Arc, LazyLock};
use std::time;

use crate::errors::*;

pub(crate) const NO_CRATE_TYPE_PASSED: &str = "No crate-type passed";

#[cfg(feature = "dist-client")]
const RLIB_PREFIX: &str = "lib";
#[cfg(feature = "dist-client")]
const RLIB_EXTENSION: &str = "rlib";

#[cfg(feature = "dist-client")]
const RMETA_EXTENSION: &str = "rmeta";

/// Directory in the sysroot containing binary to which rustc is linked.
#[cfg(feature = "dist-client")]
const BINS_DIR: &str = "bin";

/// Directory in the sysroot containing shared libraries to which rustc is linked.
#[cfg(not(windows))]
const LIBS_DIR: &str = "lib";

/// Directory in the sysroot containing shared libraries to which rustc is linked.
#[cfg(windows)]
const LIBS_DIR: &str = "bin";

/// Entries in `rustlib` that rustc never loads while compiling:
/// src -> the standard library sources
/// etc -> the gdb/lldb pretty-printers.
#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const RUSTLIB_UNUSED_ENTRIES: &[&str] = &["src", "etc"];

/// rustc's `rustlib` directory, from the `--print=target-libdir` output, which
/// points at `$libdir/rustlib/$target/lib`.
///
/// `$libdir` is chosen when rustc is built, so it cannot be assumed to be
/// [`LIBS_DIR`] for a rustc installed into a shared prefix such as `/usr`.
#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn rustlib_dir(target_libdir: &Path) -> Option<&Path> {
    target_libdir.ancestors().nth(2)
}

/// The entries under `rustlib` that need to end up in a toolchain package.
#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn needed_rustlib_entries(rustlib_path: &Path) -> Result<Vec<PathBuf>> {
    let mut entries = vec![];
    for entry in fs::read_dir(rustlib_path)
        .with_context(|| format!("Failed to list rustlib dir `{}`", rustlib_path.display()))?
    {
        let entry = entry?;
        if RUSTLIB_UNUSED_ENTRIES
            .iter()
            .any(|unused| entry.file_name() == **unused)
        {
            continue;
        }
        entries.push(entry.path());
    }
    entries.sort();
    Ok(entries)
}

#[test]
#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn test_rustlib_dir() {
    // A self-contained toolchain, as unpacked by rustup.
    assert_eq!(
        rustlib_dir(Path::new(
            "/Users/user/.rustup/toolchains/stable-aarch64-apple-darwin/lib/rustlib/aarch64-apple-darwin/lib"
        )),
        Some(Path::new(
            "/Users/user/.rustup/toolchains/stable-aarch64-apple-darwin/lib/rustlib"
        ))
    );
    // A rustc installed into a shared prefix.
    assert_eq!(
        rustlib_dir(Path::new("/usr/lib64/rustlib/x86_64-unknown-linux-gnu/lib")),
        Some(Path::new("/usr/lib64/rustlib"))
    );
    assert_eq!(rustlib_dir(Path::new("lib")), None);
}

#[test]
#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn test_needed_rustlib_entries() {
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_test")
        .tempdir()
        .unwrap();
    let rustlib = tempdir.path().join("rustlib");
    for dir in [
        "aarch64-unknown-linux-gnu",
        "wasm32-unknown-unknown",
        "src",
        "etc",
    ] {
        fs::create_dir_all(rustlib.join(dir)).unwrap();
    }
    fs::write(rustlib.join("components"), "rustc\n").unwrap();

    // Every installed target is kept, whichever they are; `src` and `etc` go.
    assert_eq!(
        needed_rustlib_entries(&rustlib).unwrap(),
        vec![
            rustlib.join("aarch64-unknown-linux-gnu"),
            rustlib.join("components"),
            rustlib.join("wasm32-unknown-unknown"),
        ]
    );
}

#[test]
#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn test_toolchain_package_through_symlinked_libdir() {
    use crate::dist::pkg::ToolchainPackager;
    use std::io::Read;

    let tempdir = tempfile::Builder::new()
        .prefix("sccache_test")
        .tempdir()
        .unwrap();
    // `tarify_path` resolves every symlink in the path, so the expectations
    // below have to be built from a path that has none of its own.
    let root = tempdir.path().canonicalize().unwrap();
    let sysroot = root.join("sysroot");

    // A real ELF, so that `add_executable_and_deps` can run ldd against it.
    // Looked up on PATH rather than hardcoded as /bin/true, since not every
    // system (e.g. NixOS) has it there.
    fs::create_dir_all(sysroot.join("bin")).unwrap();
    let true_bin = which::which("true").expect("`true` not found on PATH");
    fs::copy(true_bin, sysroot.join("bin/rustc")).unwrap();

    let rustlib = sysroot.join("lib/rustlib");
    fs::create_dir_all(rustlib.join("fake-target/lib")).unwrap();
    fs::create_dir_all(rustlib.join("src")).unwrap();
    fs::write(rustlib.join("fake-target/lib/libstd.so"), []).unwrap();
    fs::write(rustlib.join("src/lib.rs"), []).unwrap();
    fs::write(rustlib.join("components"), "rustc\n").unwrap();
    // The case this guards: rustc reports a libdir reached through a symlink.
    std::os::unix::fs::symlink("lib", sysroot.join("lib64")).unwrap();

    let pkg = tempdir.path().join("toolchain.tar.gz");
    Box::new(RustToolchainPackager {
        sysroot: sysroot.clone(),
        target_libdir: sysroot.join("lib64/rustlib/fake-target/lib"),
    })
    .write_pkg(fs::File::create(&pkg).unwrap())
    .unwrap();

    let mut buf = vec![];
    flate2::read::GzDecoder::new(fs::File::open(&pkg).unwrap())
        .read_to_end(&mut buf)
        .unwrap();
    let mut archive = tar::Archive::new(buf.as_slice());
    let entries: Vec<(PathBuf, Option<PathBuf>)> = archive
        .entries()
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.path().unwrap().into_owned(),
                e.link_name().unwrap().map(|l| l.into_owned()),
            )
        })
        .collect();

    let tarified = |p: &Path| p.strip_prefix("/").unwrap().to_path_buf();
    let has = |p: &Path| entries.iter().any(|(name, _)| *name == tarified(p));

    // Contents land under the resolved libdir, not the `lib64` spelling.
    assert!(has(&rustlib.join("fake-target/lib/libstd.so")));
    assert!(has(&rustlib.join("components")));
    assert!(has(&sysroot.join("bin/rustc")));
    // ... and `lib64` is recorded as a symlink, so both spellings resolve on
    // the server.
    assert!(entries.iter().any(|(name, link)| {
        *name == tarified(&sysroot.join("lib64")) && link.as_deref() == Some(&sysroot.join("lib"))
    }));
    // `rustlib/src` is still excluded.
    assert!(!has(&rustlib.join("src/lib.rs")));
}

/// A struct on which to hang a `Compiler` impl.
#[derive(Debug, Clone)]
pub struct Rust {
    /// The path to the rustc executable.
    executable: PathBuf,
    /// The host triple for this rustc.
    host: String,
    /// The verbose version for this rustc.
    ///
    /// Hash calculation will take this version into consideration to prevent
    /// cached object broken after version bump.
    ///
    /// Looks like the following:
    ///
    /// ```shell
    /// :) rustc -vV
    /// rustc 1.66.1 (90743e729 2023-01-10)
    /// binary: rustc
    /// commit-hash: 90743e7298aca107ddaa0c202a4d3604e29bfeb6
    /// commit-date: 2023-01-10
    /// host: x86_64-unknown-linux-gnu
    /// release: 1.66.1
    /// LLVM version: 15.0.2
    /// ```
    version: String,
    /// The path to the rustc sysroot.
    sysroot: PathBuf,
    /// The `--print=target-libdir` of this rustc, i.e. `$libdir/rustlib/$target/lib`.
    #[cfg(feature = "dist-client")]
    target_libdir: PathBuf,
    /// The digests of all the shared libraries in rustc's $sysroot/lib (or /bin on Windows).
    compiler_shlibs_digests: Vec<String>,
    /// The custom dist toolchain archive for this rustc, if configured.
    dist_archive: Option<PathBuf>,
    /// A shared, caching reader for rlib dependencies
    #[cfg(feature = "dist-client")]
    rlib_dep_reader: Option<Arc<RlibDepReader>>,
}

/// A struct on which to hang a `CompilerHasher` impl.
#[derive(Debug, Clone)]
pub struct RustHasher {
    /// The path to the rustc executable, not the rustup proxy.
    executable: PathBuf,
    /// The host triple for this rustc.
    host: String,
    /// The version for this rustc.
    version: String,
    /// The path to the rustc sysroot.
    sysroot: PathBuf,
    /// The `--print=target-libdir` of this rustc, i.e. `$libdir/rustlib/$target/lib`.
    #[cfg(feature = "dist-client")]
    target_libdir: PathBuf,
    /// The digests of all the shared libraries in rustc's $sysroot/lib (or /bin on Windows).
    compiler_shlibs_digests: Vec<String>,
    /// The custom dist toolchain archive for this rustc, if configured.
    dist_archive: Option<PathBuf>,
    /// A shared, caching reader for rlib dependencies
    #[cfg(feature = "dist-client")]
    rlib_dep_reader: Option<Arc<RlibDepReader>>,
    /// Parsed arguments from the rustc invocation
    parsed_args: ParsedArguments,
}

/// a lookup proxy for determining the actual compiler used per file or directory
#[derive(Debug, Clone)]
pub struct RustupProxy {
    proxy_executable: PathBuf,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedArguments {
    /// The full commandline, with all parsed arguments
    arguments: Vec<Argument<ArgData>>,
    /// The location of compiler outputs.
    output_dir: PathBuf,
    /// Paths to extern crates used in the compile.
    externs: Vec<PathBuf>,
    /// The directories searched for rlibs
    crate_link_paths: Vec<PathBuf>,
    /// Static libraries linked to in the compile.
    staticlibs: Vec<PathBuf>,
    /// The crate name passed to --crate-name.
    crate_name: String,
    /// The crate types that will be generated
    crate_types: CrateTypes,
    /// If dependency info is being emitted, the name of the dep info file.
    dep_info: Option<PathBuf>,
    /// If `-Z profile` has been enabled, we will use a GCC-compatible, gcov-based
    /// coverage implementation.
    ///
    /// This is not supported in latest stable rust anymore, but we still keep it here
    /// for the old nightly rustc.
    ///
    /// We need to add the profile into our outputs to enable distributed compilation.
    ///
    /// For more information, see https://doc.rust-lang.org/rustc/instrument-coverage.html
    gcno: Option<PathBuf>,
    /// rustc says that emits .rlib for --emit=metadata
    /// https://github.com/rust-lang/rust/issues/54852
    emit: HashSet<String>,
    /// The value of any `--color` option passed on the commandline.
    color_mode: ColorMode,
    /// Whether `--json` was passed to this invocation.
    has_json: bool,
    /// A `--target` parameter that specifies a path to a JSON file.
    target_json: Option<PathBuf>,
    /// The linker of a proc-macro crate, whose contents are hashed.
    linker: Option<PathBuf>,
}

/// A struct on which to hang a `Compilation` impl.
#[derive(Debug, Clone)]
pub struct RustCompilation {
    /// The path to the rustc executable, not the rustup proxy.
    executable: PathBuf,
    /// The host triple for this rustc.
    host: String,
    /// The sysroot for this rustc
    sysroot: PathBuf,
    /// The `--print=target-libdir` of this rustc, i.e. `$libdir/rustlib/$target/lib`.
    #[cfg(feature = "dist-client")]
    target_libdir: PathBuf,
    /// A shared, caching reader for rlib dependencies
    #[cfg(feature = "dist-client")]
    rlib_dep_reader: Option<Arc<RlibDepReader>>,
    /// All arguments passed to rustc
    arguments: Vec<Argument<ArgData>>,
    /// The compiler inputs.
    inputs: Vec<PathBuf>,
    /// The compiler outputs.
    outputs: HashMap<String, ArtifactDescriptor>,
    /// The directories searched for rlibs
    crate_link_paths: Vec<PathBuf>,
    /// The crate name being compiled.
    crate_name: String,
    /// The crate types that will be generated
    crate_types: CrateTypes,
    /// The current working directory
    cwd: PathBuf,
    /// The environment variables
    env_vars: Vec<(OsString, OsString)>,
}

// The selection of crate types for this compilation
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateTypes {
    rlib: bool,
    staticlib: bool,
    proc_macro: bool,
}

/// Emit types that we will cache.
static ALLOWED_EMIT: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| ["link", "metadata", "dep-info"].iter().copied().collect());

/// Version number for cache key.
const CACHE_VERSION: &[u8] = b"7";

/// Run `rustc --emit=dep-info` to get the list of source files and env-deps.
///
/// Also returns the dep-info text, from which the dep-info output is written.
async fn get_source_files_and_env_deps<T>(
    creator: &T,
    crate_name: &str,
    executable: &Path,
    arguments: &[OsString],
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    pool: &tokio::runtime::Handle,
) -> Result<(Vec<PathBuf>, Vec<(OsString, Option<OsString>)>, String)>
where
    T: CommandCreatorSync,
{
    let start = time::Instant::now();
    // Get the full list of source files from rustc's dep-info.
    let temp_dir = tempfile::Builder::new()
        .prefix("sccache")
        .tempdir()
        .context("Failed to create temp dir")?;
    let dep_file = temp_dir.path().join("deps.d");
    let mut dep_info_arguments = arguments.to_vec();
    dep_info_arguments.extend([
        OsString::from("--emit"),
        OsString::from("dep-info"),
        OsString::from("-o"),
        dep_file.clone().into_os_string(),
    ]);
    // The response file lives until rustc has run, see `arguments_for_spawn`.
    let (dep_info_arguments, _response_file) =
        arguments_for_spawn(executable, &dep_info_arguments, COMMAND_LINE_LIMIT)?;
    let mut cmd = creator
        .clone()
        .new_command_with_env(executable, env_vars.iter().cloned());
    cmd.args(&dep_info_arguments).current_dir(cwd);
    trace!("[{}]: get dep-info: {:?}", crate_name, cmd);
    // Output of command is in file under dep_file, so we ignore stdout&stderr
    let _dep_info = run_input_output(cmd, None).await?;
    // Parse the dep-info file, then hash the contents of those files.
    let cwd = cwd.to_owned();
    let name2 = crate_name.to_owned();
    let parsed = pool
        .spawn_blocking(move || {
            parse_dep_file(&dep_file, &cwd)
                .with_context(|| format!("Failed to parse dep info for {}", name2))
        })
        .await?;

    parsed.map(move |(files, env_deps, dep_info)| {
        trace!(
            "[{}]: got {} source files and {} env-deps from dep-info in {}",
            crate_name,
            files.len(),
            env_deps.len(),
            fmt_duration_as_secs(&start.elapsed())
        );
        // Just to make sure we capture temp_dir.
        drop(temp_dir);
        (files, env_deps, dep_info)
    })
}

/// What the `rustc --emit=dep-info` and `rustc --print file-names` runs found,
/// kept so that a later compile with the same inputs can skip them: the first
/// parses and expands the whole crate, and was most of the work of a cache hit.
#[derive(Clone, Debug)]
struct RememberedDepInfo {
    inputs: DepInfoInputs,
    source_files: Vec<PathBuf>,
    source_hashes: Vec<String>,
    env_deps: Vec<(OsString, Option<OsString>)>,
    dep_info: String,
    outputs: Vec<String>,
}

/// The hashes of the externs, static libraries and target spec of a crate.
type DepInfoInputs = (Vec<String>, Vec<String>, Vec<String>);

impl RememberedDepInfo {
    /// Whether the crate is still built against the same inputs, and its
    /// source files still have the same contents.
    async fn is_current(&self, inputs: &DepInfoInputs, pool: &tokio::runtime::Handle) -> bool {
        self.inputs == *inputs
            && hash_all(&self.source_files, pool)
                .await
                .is_ok_and(|hashes| hashes == self.source_hashes)
    }
}

/// [`RememberedDepInfo`] by [`dep_info_key`], least recently used first out.
static REMEMBERED_DEP_INFO: LazyLock<
    std::sync::Mutex<LruCache<String, RememberedDepInfo, RandomState, RememberedDepInfoSize>>,
> = LazyLock::new(|| {
    std::sync::Mutex::new(LruCache::with_meter(
        REMEMBERED_DEP_INFO_CAPACITY,
        RememberedDepInfoSize,
    ))
});

/// Bound on [`REMEMBERED_DEP_INFO`] in bytes. A long-lived server otherwise keeps
/// every key a changing environment produces, each with its full dep-info text.
const REMEMBERED_DEP_INFO_CAPACITY: u64 = 64 * 1024 * 1024;

/// Sizes a remembered entry by the data it holds. The dep-info text is most of
/// it; paths, hashes and environment entries add to it.
struct RememberedDepInfoSize;

impl Meter<String, RememberedDepInfo> for RememberedDepInfoSize {
    type Measure = usize;
    fn measure<Q: ?Sized>(&self, _key: &Q, value: &RememberedDepInfo) -> usize
    where
        String: std::borrow::Borrow<Q>,
    {
        use std::mem;

        // The key (a hex digest) and the struct itself.
        const OVERHEAD: usize = 256;
        let (externs, libs, target) = &value.inputs;
        // Each entry also costs its own header in the Vec, as DepsSize counts the strings of a Vec.
        let strings = |items: &[String]| {
            items
                .iter()
                .map(|item| mem::size_of::<String>() + item.len())
                .sum::<usize>()
        };
        OVERHEAD
            + value.dep_info.len()
            + value
                .source_files
                .iter()
                .map(|path| mem::size_of::<PathBuf>() + path.as_os_str().len())
                .sum::<usize>()
            + strings(&value.source_hashes)
            + strings(&value.outputs)
            + strings(externs)
            + strings(libs)
            + strings(target)
            + value
                .env_deps
                .iter()
                .map(|(var, val)| {
                    mem::size_of::<(OsString, Option<OsString>)>()
                        + var.len()
                        + val.as_ref().map_or(0, |val| val.len())
                })
                .sum::<usize>()
    }
}

/// Environment variables left out of [`dep_info_key`]: they hold jobserver
/// file descriptors, which change on every build.
const DEP_INFO_KEY_IGNORED_ENV: &[&str] = &["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"];

/// Everything the dep-info and file-names runs get besides the files they
/// read. The whole environment is included, not just what the cache key uses,
/// since a proc macro could pick the files it reads from any variable. The
/// [`DepInfoInputs`] are not, so that rustc does not have to wait for them when
/// there is nothing to reuse.
fn dep_info_key(
    compiler_shlibs_digests: &[String],
    version: &str,
    arguments: &[OsString],
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
) -> String {
    let mut m = Digest::new();
    m.update(b"rust-dep-info-1");
    for d in compiler_shlibs_digests {
        m.update(d.as_bytes());
    }
    m.delimiter(b"version");
    m.update(version.as_bytes());
    m.delimiter(b"arguments");
    for arg in arguments {
        arg.hash(&mut HashToDigest { digest: &mut m });
    }
    m.delimiter(b"cwd");
    // Hash the raw bytes with a length prefix. `Path`'s own Hash skips the
    // separators, so `crates/payments/auth` and `cratespaym/ent/sauth` would collide.
    cwd.as_os_str().hash(&mut HashToDigest { digest: &mut m });
    m.delimiter(b"env");
    let mut env_vars: Vec<_> = env_vars
        .iter()
        .filter(|(var, _)| !DEP_INFO_KEY_IGNORED_ENV.iter().any(|v| var == v))
        .collect();
    env_vars.sort();
    for (var, val) in env_vars {
        var.hash(&mut HashToDigest { digest: &mut m });
        val.hash(&mut HashToDigest { digest: &mut m });
    }
    m.finish()
}

fn remembered_dep_info(key: &str) -> Option<RememberedDepInfo> {
    REMEMBERED_DEP_INFO
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(key)
        .cloned()
}

type SourcesAndEnvDeps = (
    Vec<PathBuf>,
    Vec<String>,
    Vec<(OsString, Option<OsString>)>,
    String,
);

fn remember_dep_info(
    key: String,
    inputs: DepInfoInputs,
    (source_files, source_hashes, env_deps, dep_info): &SourcesAndEnvDeps,
    outputs: &[String],
) {
    // Their values are not in the key, so they could change on reuse.
    if env_deps
        .iter()
        .any(|(var, _)| DEP_INFO_KEY_IGNORED_ENV.iter().any(|v| var == v))
    {
        return;
    }
    let dep_info = RememberedDepInfo {
        inputs,
        source_files: source_files.clone(),
        source_hashes: source_hashes.clone(),
        env_deps: env_deps.clone(),
        dep_info: dep_info.clone(),
        outputs: outputs.to_vec(),
    };
    let mut remembered = REMEMBERED_DEP_INFO
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    remembered.insert(key, dep_info);
}

/// Parse dependency info from `file` and return a Vec of files mentioned, the env-deps,
/// and the raw text. Treat paths as relative to `cwd`.
fn parse_dep_file<T, U>(
    file: T,
    cwd: U,
) -> Result<(Vec<PathBuf>, Vec<(OsString, Option<OsString>)>, String)>
where
    T: AsRef<Path>,
    U: AsRef<Path>,
{
    let mut f = fs::File::open(file.as_ref())?;
    let mut deps = String::new();
    f.read_to_string(&mut deps)?;
    Ok((parse_dep_info(&deps, cwd), parse_env_dep_info(&deps), deps))
}

fn parse_dep_info<T>(dep_info: &str, cwd: T) -> Vec<PathBuf>
where
    T: AsRef<Path>,
{
    let cwd = cwd.as_ref();
    // Just parse the first line, which should have the dep-info file and all
    // source files.
    let line = match dep_info.lines().next() {
        None => return vec![],
        Some(l) => l,
    };
    let pos = match line.find(": ") {
        None => return vec![],
        Some(p) => p,
    };

    let mut deps = Vec::new();
    let mut current_dep = String::new();

    let mut iter = line[pos + 2..].chars().peekable();

    loop {
        match iter.next() {
            Some('\\') => {
                if iter.peek() == Some(&' ') {
                    current_dep.push(' ');
                    iter.next();
                } else {
                    current_dep.push('\\');
                }
            }
            Some(' ') => {
                deps.push(current_dep);
                current_dep = String::new();
            }
            Some(c) => current_dep.push(c),
            None => {
                if !current_dep.is_empty() {
                    deps.push(current_dep);
                }

                break;
            }
        }
    }

    let mut deps = deps.iter().map(|s| cwd.join(s)).collect::<Vec<_>>();
    deps.sort();
    deps
}

/// The value is `None` for a variable that was unset, which rustc writes as `NAME`
/// rather than `NAME=` for one set to the empty string.
fn parse_env_dep_info(dep_info: &str) -> Vec<(OsString, Option<OsString>)> {
    let mut env_deps = Vec::new();
    for line in dep_info.lines() {
        if let Some(env_dep) = line.strip_prefix("# env-dep:") {
            let mut split = env_dep.splitn(2, '=');
            match (split.next(), split.next()) {
                (Some(var), Some(val)) => {
                    env_deps.push((
                        unescape_dep_env(var).into(),
                        Some(unescape_dep_env(val).into()),
                    ));
                }
                _ => env_deps.push((unescape_dep_env(env_dep).into(), None)),
            }
        }
    }
    env_deps
}

/// Undo rustc's escaping of `\`, newlines and carriage returns
/// in env-dep names and values.
fn unescape_dep_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(c) => out.push(c),
            None => out.push('\\'),
        }
    }
    out
}

/// Rewrite the dep-info of a `--emit dep-info -o <file>` invocation
/// into one with a rule per `targets`.
///
/// The dep-info-only invocation has a single rule, naming `<file>`.
/// It is replaced by one rule per `targets`, with the same prerequisites;
/// the rest is kept verbatim.
///
/// Like rustc, targets are unescaped and prerequisites have spaces escaped. See
/// <https://github.com/rust-lang/rust/blob/1d81eb4ad9cd207e3e638bd32b17ec4fce8412a6/compiler/rustc_interface/src/passes.rs#L712-L726>
///
/// `extra_prerequisites` are added to every rule, each with a phony rule.
fn dep_info_with_targets<'a>(
    dep_info: &str,
    targets: impl IntoIterator<Item = &'a Path>,
    extra_prerequisites: impl IntoIterator<Item = &'a Path>,
) -> Result<String> {
    if dep_info.trim().is_empty() {
        bail!("dep-info written by rustc is empty");
    }
    let (rule, rest) = dep_info.split_once('\n').unwrap_or((dep_info, ""));
    let (prerequisites, rest) = match rule.split_once(": ") {
        Some((_, prerequisites)) => (prerequisites.to_owned(), rest),
        // With -Zdep-info-omit-d-target, the dep-info-only invocation has no
        // output to name, so rustc writes only the phony rules of the prerequisites.
        None if rule.ends_with(':') => {
            let prerequisites = dep_info
                .lines()
                .map_while(|line| line.strip_suffix(':'))
                .collect::<Vec<_>>()
                .join(" ");
            (prerequisites, dep_info)
        }
        None => {
            // Show what rustc wrote, so a format change can be diagnosed from the error alone.
            const MAX_LEN: usize = 200;
            let first_line = match rule.char_indices().nth(MAX_LEN) {
                Some((i, _)) => format!("{}...", &rule[..i]),
                None => rule.to_owned(),
            };
            bail!(
                "dep-info does not start with a `<target>: <prerequisites>` rule; \
                 its first line is {first_line:?}"
            )
        }
    };
    let extra_prerequisites = extra_prerequisites
        .into_iter()
        .map(|p| p.to_string_lossy().replace(' ', "\\ "))
        .collect::<Vec<_>>();
    let prerequisites = extra_prerequisites
        .iter()
        .map(String::as_str)
        .chain((!prerequisites.is_empty()).then_some(prerequisites.as_str()))
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::new();
    for target in targets {
        out.push_str(&target.to_string_lossy());
        out.push_str(": ");
        out.push_str(&prerequisites);
        out.push_str("\n\n");
    }
    for prerequisite in &extra_prerequisites {
        out.push_str(prerequisite);
        out.push_str(":\n");
    }
    out.push_str(rest.strip_prefix('\n').unwrap_or(rest));
    Ok(out)
}

/// Run `rustc --print file-names` to get the outputs of compilation.
async fn get_compiler_outputs<T>(
    creator: &T,
    executable: &Path,
    arguments: Vec<OsString>,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
) -> Result<Vec<String>>
where
    T: Clone + CommandCreatorSync,
{
    let start = time::Instant::now();
    let mut arguments = arguments;
    arguments.extend([OsString::from("--print"), OsString::from("file-names")]);
    // The response file lives until rustc has run, see `arguments_for_spawn`.
    let (arguments, _response_file) =
        arguments_for_spawn(executable, &arguments, COMMAND_LINE_LIMIT)?;
    let mut cmd = creator
        .clone()
        .new_command_with_env(executable, env_vars.iter().cloned());
    cmd.args(&arguments).current_dir(cwd);
    trace!("get_compiler_outputs: {:?}", cmd);
    let outputs = run_input_output(cmd, None).await?;

    let outstr = String::from_utf8(outputs.stdout).context("Error parsing rustc output")?;
    let outputs = outstr.lines().map(|l| l.to_owned()).collect::<Vec<_>>();
    trace!(
        "get_compiler_outputs: got {} outputs in {}: {:?}",
        outputs.len(),
        fmt_duration_as_secs(&start.elapsed()),
        outstr,
    );
    Ok(outputs)
}

impl Rust {
    /// Create a new Rust compiler instance, calculating the hashes of
    /// all the shared libraries in its sysroot.
    pub async fn new<T>(
        mut creator: T,
        executable: PathBuf,
        env_vars: &[(OsString, OsString)],
        rustc_verbose_version: &str,
        dist_archive: Option<PathBuf>,
        pool: tokio::runtime::Handle,
    ) -> Result<Rust>
    where
        T: CommandCreatorSync,
    {
        // Taken from Cargo
        let host = rustc_verbose_version
            .lines()
            .find(|l| l.starts_with("host: "))
            .map(|l| &l[6..])
            .context("rustc verbose version didn't have a line for `host:`")?
            .to_string();

        // it's fine to use the `executable` directly no matter if proxied or not
        let mut cmd = creator.new_command_with_env(&executable, env_vars.iter().cloned());
        cmd.stdout(process::Stdio::piped())
            .stderr(process::Stdio::null())
            .arg("--print=sysroot")
            .arg("--print=target-libdir");
        let hashed_archive = dist_archive.clone();
        let sysroot_and_libs = async move {
            let output = run_input_output(cmd, None).await?;
            //debug!("output.and_then: {}", output);
            let outstr = String::from_utf8(output.stdout).context("Error parsing sysroot")?;
            let mut lines = outstr.lines();
            let sysroot = PathBuf::from(lines.next().context("rustc didn't print a sysroot")?);
            let target_libdir =
                PathBuf::from(lines.next().context("rustc didn't print a target-libdir")?);
            let libs_path = sysroot.join(LIBS_DIR);
            let mut libs = fs::read_dir(&libs_path)
                .with_context(|| format!("Failed to list rustc sysroot: `{:?}`", libs_path))?
                .filter_map(|e| {
                    e.ok().and_then(|e| {
                        e.file_type().ok().and_then(|t| {
                            let p = e.path();
                            if (t.is_file() || t.is_symlink() && p.is_file())
                                && p.extension().map(|e| e == DLL_EXTENSION).unwrap_or(false)
                            {
                                Some(p)
                            } else {
                                None
                            }
                        })
                    })
                })
                .collect::<Vec<_>>();
            if let Some(path) = hashed_archive {
                trace!("Hashing {:?} along with rustc libs.", path);
                libs.push(path);
            }
            libs.sort();
            Result::Ok((sysroot, target_libdir, libs))
        };

        #[cfg(feature = "dist-client")]
        {
            use futures::TryFutureExt;
            let rlib_dep_reader = {
                let executable = executable.clone();
                let env_vars = env_vars.to_owned();
                pool.spawn_blocking(move || RlibDepReader::new_with_check(executable, &env_vars))
                    .map_err(anyhow::Error::from)
            };

            let ((sysroot, target_libdir, libs), rlib_dep_reader) =
                futures::future::try_join(sysroot_and_libs, rlib_dep_reader).await?;

            let rlib_dep_reader = match rlib_dep_reader {
                Ok(r) => Some(Arc::new(r)),
                Err(e) => {
                    warn!(
                        "Failed to initialise RlibDepDecoder, distributed compiles will be inefficient: {}",
                        e
                    );
                    None
                }
            };
            hash_all(&libs, &pool).await.map(move |digests| Rust {
                executable,
                host,
                version: rustc_verbose_version.to_string(),
                sysroot,
                target_libdir,
                compiler_shlibs_digests: digests,
                dist_archive,
                rlib_dep_reader,
            })
        }

        #[cfg(not(feature = "dist-client"))]
        {
            let (sysroot, _target_libdir, libs) = sysroot_and_libs.await?;
            hash_all(&libs, &pool).await.map(move |digests| Rust {
                executable,
                host,
                version: rustc_verbose_version.to_string(),
                sysroot,
                compiler_shlibs_digests: digests,
                dist_archive,
            })
        }
    }
}

impl<T> Compiler<T> for Rust
where
    T: CommandCreatorSync,
{
    fn kind(&self) -> CompilerKind {
        CompilerKind::Rust
    }
    #[cfg(feature = "dist-client")]
    fn get_toolchain_packager(&self) -> Box<dyn pkg::ToolchainPackager> {
        Box::new(RustToolchainPackager {
            sysroot: self.sysroot.clone(),
            target_libdir: self.target_libdir.clone(),
        })
    }
    /// Parse `arguments` as rustc command-line arguments, determine if
    /// we can cache the result of compilation. This is only intended to
    /// cover a subset of rustc invocations, primarily focused on those
    /// that will occur when cargo invokes rustc.
    ///
    /// Caveats:
    /// * We don't support compilation from stdin.
    /// * We require --emit.
    /// * We only support `link` and `dep-info` in --emit (and don't support *just* 'dep-info')
    /// * We require `--out-dir`.
    /// * We don't support `-o file`.
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<Box<dyn CompilerHasher<T> + 'static>> {
        match parse_arguments(arguments, cwd, env_vars, &self.host) {
            CompilerArguments::Ok(args) => CompilerArguments::Ok(Box::new(RustHasher {
                executable: self.executable.clone(), // if rustup exists, this must already contain the true resolved compiler path
                host: self.host.clone(),
                version: self.version.clone(),
                sysroot: self.sysroot.clone(),
                #[cfg(feature = "dist-client")]
                target_libdir: self.target_libdir.clone(),
                compiler_shlibs_digests: self.compiler_shlibs_digests.clone(),
                dist_archive: self.dist_archive.clone(),
                #[cfg(feature = "dist-client")]
                rlib_dep_reader: self.rlib_dep_reader.clone(),
                parsed_args: args,
            })),
            CompilerArguments::NotCompilation => CompilerArguments::NotCompilation,
            CompilerArguments::CannotCache(why, extra_info) => {
                CompilerArguments::CannotCache(why, extra_info)
            }
        }
    }

    fn box_clone(&self) -> Box<dyn Compiler<T>> {
        Box::new((*self).clone())
    }
}

impl<T> CompilerProxy<T> for RustupProxy
where
    T: CommandCreatorSync,
{
    fn resolve_proxied_executable(
        &self,
        mut creator: T,
        cwd: PathBuf,
        env: &[(OsString, OsString)],
    ) -> Pin<Box<dyn Future<Output = Result<(PathBuf, FileTime)>> + Send>> {
        let mut child = creator.new_command_with_env(&self.proxy_executable, env.iter().cloned());
        child.current_dir(&cwd).args(&["which", "rustc"]);

        Box::pin(async move {
            let output = run_input_output(child, None)
                .await
                .context("Failed to execute rustup which rustc")?;

            let stdout = String::from_utf8(output.stdout)
                .context("Failed to parse output of rustup which rustc")?;

            let proxied_compiler = PathBuf::from(stdout.trim());
            trace!("proxy: rustup which rustc produced: {:?}", proxied_compiler);
            // TODO: Delegate FS access to a thread pool if possible
            let attr = fs::metadata(proxied_compiler.as_path())
                .context("Failed to obtain metadata of the resolved, true rustc")?;

            if attr.is_file() {
                Ok(FileTime::from_last_modification_time(&attr))
            } else {
                Err(anyhow!(
                    "proxy: rustup resolved compiler is not of type file"
                ))
            }
            .map(move |filetime| (proxied_compiler, filetime))
        })
    }

    fn box_clone(&self) -> Box<dyn CompilerProxy<T>> {
        Box::new((*self).clone())
    }
}

impl RustupProxy {
    pub fn new<P>(proxy_executable: P) -> Result<Self>
    where
        P: AsRef<Path>,
    {
        let proxy_executable = proxy_executable.as_ref().to_owned();
        Ok(Self { proxy_executable })
    }

    pub async fn find_proxy_executable<T>(
        compiler_executable: &Path,
        proxy_name: &str,
        mut creator: T,
        env: &[(OsString, OsString)],
    ) -> Result<Result<Option<Self>>>
    where
        T: CommandCreatorSync,
    {
        enum ProxyPath {
            Candidate(PathBuf),
            ToBeDiscovered,
            None,
        }

        // verification if rustc is a proxy or not
        //
        // the process is multistaged
        //
        // if it is determined that rustc is a proxy,
        // then check if there is a rustup binary next to rustc
        // if not then check if which() knows about a rustup and use that.
        //
        // The produced candidate is then tested if it is a rustup.
        //
        //
        // The test for rustc being a proxy or not is done as follows
        // and follow firefox rustc detection closely:
        //
        // https://searchfox.org/mozilla-central/rev/c79c0d65a183d9d38676855f455a5c6a7f7dadd3/build/moz.configure/rust.configure#23-80
        //
        // which boils down to
        //
        // `rustc +stable` returns retcode 0 if it is the rustup proxy
        // `rustc +stable` returns retcode 1 (!=0) if it is installed via i.e. rpm packages

        // verify rustc is proxy
        let mut child = creator.new_command_with_env(compiler_executable, env.iter().cloned());
        child.args(&["+stable"]);
        let state = run_input_output(child, None).await.map(move |output| {
            if output.status.success() {
                trace!("proxy: Found a compiler proxy managed by rustup");
                ProxyPath::ToBeDiscovered
            } else {
                trace!("proxy: Found a regular compiler");
                ProxyPath::None
            }
        });

        let state = match state {
            Ok(ProxyPath::Candidate(_)) => unreachable!("Q.E.D."),
            Ok(ProxyPath::ToBeDiscovered) => {
                // simple check: is there a rustup in the same parent dir as rustc?
                // that would be the preferred one
                Ok(match compiler_executable.parent().map(Path::to_owned) {
                    Some(parent) => {
                        let proxy_candidate = parent.join(proxy_name);
                        if proxy_candidate.exists() {
                            trace!(
                                "proxy: Found a compiler proxy at {}",
                                proxy_candidate.display()
                            );
                            ProxyPath::Candidate(proxy_candidate)
                        } else {
                            ProxyPath::ToBeDiscovered
                        }
                    }
                    None => ProxyPath::ToBeDiscovered,
                })
            }
            x => x,
        };
        let state = match state {
            Ok(ProxyPath::ToBeDiscovered) => {
                // still no rustup found, use which crate to find one
                match which::which(proxy_name) {
                    Ok(proxy_candidate) => {
                        warn!(
                            "proxy: rustup found, but not where it was expected (next to rustc {})",
                            compiler_executable.display()
                        );
                        Ok(ProxyPath::Candidate(proxy_candidate))
                    }
                    Err(e) => {
                        trace!("proxy: rustup is not present: {}", e);
                        Ok(ProxyPath::ToBeDiscovered)
                    }
                }
            }
            x => x,
        };

        match state {
            Err(e) => Err(e),
            Ok(ProxyPath::ToBeDiscovered) => Ok(Err(anyhow!(
                "Failed to discover a rustup executable, but rustc behaves like a proxy"
            ))),
            Ok(ProxyPath::None) => Ok(Ok(None)),
            Ok(ProxyPath::Candidate(proxy_executable)) => {
                // verify the candidate is a rustup
                let mut child =
                    creator.new_command_with_env(&proxy_executable, env.iter().cloned());
                child.args(&["--version"]);
                let rustup_candidate_check = run_input_output(child, None).await?;

                let stdout = String::from_utf8(rustup_candidate_check.stdout)
                    .map_err(|_e| anyhow!("Response of `rustup --version` is not valid UTF-8"))?;
                Ok(if stdout.trim().starts_with("rustup ") {
                    trace!("PROXY rustup --version produced: {}", stdout);
                    Self::new(&proxy_executable).map(Some)
                } else {
                    Err(anyhow!("Unexpected output or `rustup --version`"))
                })
            }
        }
    }
}

macro_rules! make_os_string {
    ($( $v:expr ),*) => {{
        let mut s = OsString::new();
        $(
            s.push($v);
        )*
        s
    }};
}

#[derive(Clone, Debug, PartialEq)]
struct ArgCrateTypes {
    rlib: bool,
    staticlib: bool,
    others: HashSet<String>,
}
impl FromArg for ArgCrateTypes {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        let arg = String::process(arg)?;
        let mut crate_types = ArgCrateTypes {
            rlib: false,
            staticlib: false,
            others: HashSet::new(),
        };
        for ty in arg.split(',') {
            match ty {
                // It is assumed that "lib" always refers to "rlib", which
                // is true right now but may not be in the future
                "lib" | "rlib" => crate_types.rlib = true,
                "staticlib" => crate_types.staticlib = true,
                other => {
                    crate_types.others.insert(other.to_owned());
                }
            }
        }
        Ok(crate_types)
    }
}
impl IntoArg for ArgCrateTypes {
    fn into_arg_os_string(self) -> OsString {
        let ArgCrateTypes {
            rlib,
            staticlib,
            others,
        } = self;
        let mut types: Vec<_> = others
            .iter()
            .map(String::as_str)
            .chain(if rlib { Some("rlib") } else { None })
            .chain(if staticlib { Some("staticlib") } else { None })
            .collect();
        types.sort_unstable();
        let types_string = types.join(",");
        types_string.into()
    }
    fn into_arg_string(self, _transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        let ArgCrateTypes {
            rlib,
            staticlib,
            others,
        } = self;
        let mut types: Vec<_> = others
            .iter()
            .map(String::as_str)
            .chain(if rlib { Some("rlib") } else { None })
            .chain(if staticlib { Some("staticlib") } else { None })
            .collect();
        types.sort_unstable();
        let types_string = types.join(",");
        Ok(types_string)
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ArgLinkLibrary {
    kind: Option<String>,
    name: String,
}
impl FromArg for ArgLinkLibrary {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        let (kind, name) = match split_os_string_arg(arg, "=")? {
            (kind, Some(name)) => (Some(kind), name),
            (name, None) => (None, name),
        };
        Ok(ArgLinkLibrary { kind, name })
    }
}
impl IntoArg for ArgLinkLibrary {
    fn into_arg_os_string(self) -> OsString {
        let ArgLinkLibrary { kind, name } = self;
        if let Some(kind) = kind {
            make_os_string!(kind, "=", name)
        } else {
            make_os_string!(name)
        }
    }
    fn into_arg_string(self, _transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        let ArgLinkLibrary { kind, name } = self;
        if let Some(kind) = kind {
            Ok(format!("{}={}", kind, name))
        } else {
            Ok(name)
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ArgLinkPath {
    kind: String,
    path: PathBuf,
}
impl FromArg for ArgLinkPath {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        let (kind, path) = match split_os_string_arg(arg, "=")? {
            (kind, Some(path)) => (kind, path),
            // If no kind is specified, the path is used to search for all kinds
            (path, None) => ("all".to_owned(), path),
        };
        Ok(ArgLinkPath {
            kind,
            path: path.into(),
        })
    }
}
impl IntoArg for ArgLinkPath {
    fn into_arg_os_string(self) -> OsString {
        let ArgLinkPath { kind, path } = self;
        make_os_string!(kind, "=", path)
    }
    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        let ArgLinkPath { kind, path } = self;
        Ok(format!("{}={}", kind, path.into_arg_string(transformer)?))
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ArgCodegen {
    opt: String,
    value: Option<String>,
}
impl FromArg for ArgCodegen {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        let (opt, value) = split_os_string_arg(arg, "=")?;
        Ok(ArgCodegen { opt, value })
    }
}
impl IntoArg for ArgCodegen {
    fn into_arg_os_string(self) -> OsString {
        let ArgCodegen { opt, value } = self;
        if let Some(value) = value {
            make_os_string!(opt, "=", value)
        } else {
            make_os_string!(opt)
        }
    }
    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        let ArgCodegen { opt, value } = self;
        Ok(if let Some(value) = value {
            format!("{}={}", opt, value.into_arg_string(transformer)?)
        } else {
            opt
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ArgUnstable {
    opt: String,
    value: Option<String>,
}
impl FromArg for ArgUnstable {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        let (opt, value) = split_os_string_arg(arg, "=")?;
        Ok(ArgUnstable { opt, value })
    }
}
impl IntoArg for ArgUnstable {
    fn into_arg_os_string(self) -> OsString {
        let ArgUnstable { opt, value } = self;
        if let Some(value) = value {
            make_os_string!(opt, "=", value)
        } else {
            make_os_string!(opt)
        }
    }
    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        let ArgUnstable { opt, value } = self;
        Ok(if let Some(value) = value {
            format!("{}={}", opt, value.into_arg_string(transformer)?)
        } else {
            opt
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ArgExtern {
    name: String,
    /// `None` for `proc_macro`, which comes from the sysroot.
    path: Option<PathBuf>,
}
impl FromArg for ArgExtern {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        match split_os_string_arg(arg, "=")? {
            (name, Some(path)) => Ok(ArgExtern {
                name,
                path: Some(path.into()),
            }),
            (name, None) if name == "proc_macro" => Ok(ArgExtern { name, path: None }),
            _ => Err(ArgParseError::Other("no path for extern")),
        }
    }
}
impl IntoArg for ArgExtern {
    fn into_arg_os_string(self) -> OsString {
        match self {
            ArgExtern {
                name,
                path: Some(path),
            } => make_os_string!(name, "=", path),
            ArgExtern { name, path: None } => name.into(),
        }
    }
    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        Ok(match self {
            ArgExtern {
                name,
                path: Some(path),
            } => format!("{}={}", name, path.into_arg_string(transformer)?),
            ArgExtern { name, path: None } => name,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
enum ArgTarget {
    Name(String),
    Path(PathBuf),
    Unsure(OsString),
}
impl FromArg for ArgTarget {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        // Is it obviously a json file path?
        if Path::new(&arg)
            .extension()
            .map(|ext| ext == "json")
            .unwrap_or(false)
        {
            return Ok(ArgTarget::Path(arg.into()));
        }
        // Time for clever detection - if we append .json (even if it's clearly
        // a directory, i.e. resulting in /my/dir/.json), does the path exist?
        let mut path = arg.clone();
        path.push(".json");
        if Path::new(&path).is_file() {
            // Unfortunately, we're now not sure what will happen without having
            // a list of all the built-in targets handy, as they don't get .json
            // auto-added for target json discovery
            return Ok(ArgTarget::Unsure(arg));
        }
        // The file doesn't exist so it can't be a path, safe to assume it's a name
        Ok(ArgTarget::Name(
            arg.into_string().map_err(ArgParseError::InvalidUnicode)?,
        ))
    }
}
impl IntoArg for ArgTarget {
    fn into_arg_os_string(self) -> OsString {
        match self {
            ArgTarget::Name(s) => s.into(),
            ArgTarget::Path(p) => p.into(),
            ArgTarget::Unsure(s) => s,
        }
    }
    fn into_arg_string(self, transformer: PathTransformerFn<'_>) -> ArgToStringResult {
        Ok(match self {
            ArgTarget::Name(s) => s,
            ArgTarget::Path(p) => p.into_arg_string(transformer)?,
            ArgTarget::Unsure(s) => s.into_arg_string(transformer)?,
        })
    }
}

ArgData! {
    TooHardFlag,
    TooHardPath(PathBuf),
    NotCompilationFlag,
    NotCompilation(OsString),
    LinkLibrary(ArgLinkLibrary),
    LinkPath(ArgLinkPath),
    Emit(String),
    Extern(ArgExtern),
    Color(String),
    Json(String),
    CrateName(String),
    CrateType(ArgCrateTypes),
    OutDir(PathBuf),
    CodeGen(ArgCodegen),
    PassThrough(OsString),
    Target(ArgTarget),
    Unstable(ArgUnstable),
}

use self::ArgData::*;

use super::CacheControl;

// These are taken from https://github.com/rust-lang/rust/blob/b671c32ddc8c36d50866428d83b7716233356721/src/librustc/session/config.rs#L1186
counted_array!(static ARGS: [ArgInfo<ArgData>; _] = [
    flag!("-", TooHardFlag),
    take_arg!("--allow", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--cap-lints", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--cfg", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--check-cfg", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--codegen", ArgCodegen, CanBeSeparated(b'='), CodeGen),
    take_arg!("--color", String, CanBeSeparated(b'='), Color),
    take_arg!("--crate-name", String, CanBeSeparated(b'='), CrateName),
    take_arg!("--crate-type", ArgCrateTypes, CanBeSeparated(b'='), CrateType),
    take_arg!("--deny", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--diagnostic-width", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--emit", String, CanBeSeparated(b'='), Emit),
    take_arg!("--error-format", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--explain", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!("--extern", ArgExtern, CanBeSeparated(b'='), Extern),
    take_arg!("--forbid", OsString, CanBeSeparated(b'='), PassThrough),
    flag!("--help", NotCompilationFlag),
    take_arg!("--json", String, CanBeSeparated(b'='), Json),
    take_arg!("--out-dir", PathBuf, CanBeSeparated(b'='), OutDir),
    take_arg!("--pretty", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!("--print", OsString, CanBeSeparated(b'='), NotCompilation),
    take_arg!("--remap-path-prefix", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("--sysroot", PathBuf, CanBeSeparated(b'='), TooHardPath),
    take_arg!("--target", ArgTarget, CanBeSeparated(b'='), Target),
    take_arg!("--unpretty", OsString, CanBeSeparated(b'='), NotCompilation),
    flag!("--version", NotCompilationFlag),
    take_arg!("--warn", OsString, CanBeSeparated(b'='), PassThrough),
    take_arg!("-A", OsString, CanBeSeparated, PassThrough),
    take_arg!("-C", ArgCodegen, CanBeSeparated, CodeGen),
    take_arg!("-D", OsString, CanBeSeparated, PassThrough),
    take_arg!("-F", OsString, CanBeSeparated, PassThrough),
    take_arg!("-L", ArgLinkPath, CanBeSeparated, LinkPath),
    flag!("-V", NotCompilationFlag),
    take_arg!("-W", OsString, CanBeSeparated, PassThrough),
    take_arg!("-Z", ArgUnstable, CanBeSeparated, Unstable),
    take_arg!("-l", ArgLinkLibrary, CanBeSeparated, LinkLibrary),
    take_arg!("-o", PathBuf, CanBeSeparated, TooHardPath),
    // cargo's version probe. Listed so it isn't taken for clustered short options.
    flag!("-vV", NotCompilationFlag),
]);

/// Split the contents of a rustc `@response` file into arguments.
///
/// rustc reads response files by splitting on newlines, trimming whitespace,
/// and skipping empty lines.  It does not support quoting or backslash escaping
/// (unlike GCC), and does not recursively expand `@file` directives found
/// inside a response file.
///
/// Rustc reference: https://github.com/rust-lang/rust/blob/main/compiler/rustc_driver_impl/src/args.rs
fn split_rust_response_file_args(contents: &str) -> Vec<OsString> {
    contents
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .map(OsString::from)
        .collect()
}

pub struct ExpandResponseFile<'a> {
    cwd: &'a Path,
    stack: Vec<OsString>,
}

impl<'a> ExpandResponseFile<'a> {
    pub fn new(cwd: &'a Path, args: &[OsString]) -> Self {
        ExpandResponseFile {
            stack: args.iter().rev().map(|a| a.to_owned()).collect(),
            cwd,
        }
    }
}

impl Iterator for ExpandResponseFile<'_> {
    type Item = OsString;

    fn next(&mut self) -> Option<OsString> {
        loop {
            let arg = self.stack.pop()?;
            let file = match arg.split_prefix("@") {
                Some(arg) => self.cwd.join(arg),
                None => return Some(arg),
            };

            let mut contents = String::new();
            let res = fs_err::File::open(&file)
                .and_then(|f| BufReader::new(f).read_to_string(&mut contents));
            if let Err(e) = res {
                debug!("failed to read @-file `{}`: {}", file.display(), e);
                return Some(arg);
            }
            let new_args = split_rust_response_file_args(&contents);
            self.stack.extend(new_args.into_iter().rev());
        }
    }
}

/// Windows takes 32,767 characters with the nul (os error 206); this leaves some room.
#[cfg(windows)]
const COMMAND_LINE_LIMIT: Option<usize> = Some(32_000);

/// Unix's `ARG_MAX` is megabytes, far above what a rustc command line reaches.
#[cfg(not(windows))]
const COMMAND_LINE_LIMIT: Option<usize> = None;

/// An upper bound: every `\` and `"` counts as escaped, which overcounts paths a lot.
fn command_line_len(executable: &Path, arguments: &[OsString]) -> usize {
    let len = |arg: &OsStr| {
        let bytes = arg.as_encoded_bytes();
        bytes.len() + 3 + bytes.iter().filter(|b| matches!(b, b'"' | b'\\')).count()
    };
    len(executable.as_os_str()) + arguments.iter().map(|arg| len(arg)).sum::<usize>()
}

/// A response file rustc reads `arguments` back from unchanged, if any: rustc trims and
/// skips empty lines and does not expand `@file` inside one.
fn response_file_contents(arguments: &[OsString]) -> Option<String> {
    let mut contents = String::new();
    for arg in arguments {
        let arg = arg.to_str()?;
        if arg.starts_with('@') {
            return None;
        }
        contents.push_str(arg);
        contents.push('\n');
    }
    (split_rust_response_file_args(&contents) == arguments).then_some(contents)
}

/// Like cargo, passes a command line too long to spawn as one `@file`, which must live
/// until rustc has run. Arguments a response file would change are left as they are.
fn arguments_for_spawn(
    executable: &Path,
    arguments: &[OsString],
    limit: Option<usize>,
) -> Result<(Vec<OsString>, Option<tempfile::NamedTempFile>)> {
    let len = command_line_len(executable, arguments);
    if !matches!(limit, Some(limit) if len > limit) {
        return Ok((arguments.to_vec(), None));
    }
    let Some(contents) = response_file_contents(arguments) else {
        warn!(
            "a command line of {len} characters is too long for this platform, and holds an \
             argument no response file can pass to rustc"
        );
        return Ok((arguments.to_vec(), None));
    };
    use std::io::Write;
    let mut file = tempfile::Builder::new()
        .prefix("sccache-args")
        .suffix(".rsp")
        .tempfile()
        .context("Failed to create a response file")?;
    file.write_all(contents.as_bytes())
        .and_then(|()| file.flush())
        .context("Failed to write a response file")?;
    debug!(
        "a command line of {len} characters is too long for this platform: rustc reads its \
         {} arguments from {}",
        arguments.len(),
        file.path().display()
    );
    let mut arg = OsString::from("@");
    arg.push(file.path());
    Ok((vec![arg], Some(file)))
}

/// Keeps the response file of [`arguments_for_spawn`] until the compile has run.
struct WithResponseFile<C> {
    inner: C,
    _response_file: Option<tempfile::NamedTempFile>,
}

#[async_trait]
impl<C: CompileCommandImpl> CompileCommandImpl for WithResponseFile<C> {
    fn get_executable(&self) -> PathBuf {
        self.inner.get_executable()
    }
    fn get_arguments(&self) -> Vec<OsString> {
        self.inner.get_arguments()
    }
    fn get_env_vars(&self) -> Vec<(OsString, OsString)> {
        self.inner.get_env_vars()
    }
    fn get_cwd(&self) -> PathBuf {
        self.inner.get_cwd()
    }

    async fn execute<T>(
        &self,
        service: &crate::server::SccacheService<T>,
        creator: &T,
    ) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        self.inner.execute(service, creator).await
    }
}

fn is_incremental_arg(arg: &Argument<ArgData>) -> bool {
    matches!(arg.get_data(), Some(CodeGen(ArgCodegen { opt, .. })) if opt == "incremental")
}

/// The CPU arguments to hand back to rustc to expand a `native` CPU, if the
/// effective CPU is `native`.
///
/// `native` means the host CPU, so the literal argument does not say what
/// code rustc will generate: machines with different CPUs sharing a cache
/// would get the same key for different code. The last `target-cpu` and
/// `tune-cpu` win, as in rustc, so an explicit CPU after `native` needs no
/// expansion. `target-feature` goes along so the expansion reflects it.
fn native_cpu_args(arguments: &[Argument<ArgData>]) -> Option<Vec<OsString>> {
    let mut target_cpu = None;
    let mut tune_cpu = None;
    let mut cpu_args = vec![];
    for arg in arguments {
        let (flag, opt, value) = match arg.get_data() {
            Some(CodeGen(ArgCodegen { opt, value })) => ("-C", opt, value),
            Some(Unstable(ArgUnstable { opt, value })) => ("-Z", opt, value),
            _ => continue,
        };
        // rustc takes `-C target_cpu` as well as `-C target-cpu`.
        let opt = opt.replace('_', "-");
        match (flag, opt.as_str()) {
            ("-C", "target-cpu") => target_cpu = value.as_deref(),
            ("-C", "target-feature") => {}
            ("-Z", "tune-cpu") => tune_cpu = value.as_deref(),
            _ => continue,
        }
        cpu_args.push(flag.into());
        cpu_args.push(match value {
            Some(value) => format!("{opt}={value}").into(),
            None => opt.into(),
        });
    }
    (target_cpu == Some("native") || tune_cpu == Some("native")).then_some(cpu_args)
}

/// `SCCACHE_CACHE_PROC_MACROS=1`: proc-macro crates are cached, though rustc links them.
fn cache_proc_macros(env_vars: &[(OsString, OsString)]) -> bool {
    env_vars
        .iter()
        .any(|(k, v)| env_var_name_matches(k, "SCCACHE_CACHE_PROC_MACROS") && v == "1")
}

/// The linker rustc runs for a proc-macro, built for its `host`, when `-C linker` isn't
/// passed. With MSVC, rustc finds `link.exe` in the Visual Studio installation rather
/// than on `PATH`, so there is none.
fn default_linker(host: &str) -> Option<&'static str> {
    if host.ends_with("-msvc") {
        None
    } else {
        Some("cc")
    }
}

/// `SCCACHE_ALLOW_INCREMENTAL=cache`; with `1` incremental compiles only go uncached.
fn cache_incremental(env_vars: &[(OsString, OsString)]) -> bool {
    env_vars
        .iter()
        .any(|(k, v)| env_var_name_matches(k, "SCCACHE_ALLOW_INCREMENTAL") && v == "cache")
}

/// `host` is rustc's host triple.
fn parse_arguments(
    arguments: &[OsString],
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    host: &str,
) -> CompilerArguments<ParsedArguments> {
    let mut args = vec![];

    let mut emit: Option<HashSet<String>> = None;
    let mut input = None;
    let mut output_dir = None;
    let mut crate_name = None;
    let mut crate_types = CrateTypes {
        rlib: false,
        staticlib: false,
        proc_macro: false,
    };
    let mut extra_filename = None;
    let mut linker = None;
    let mut unbundled_library = None;
    let mut link_arg = None;
    let mut externs = vec![];
    let mut crate_link_paths = vec![];
    let mut static_lib_names = vec![];
    let mut static_link_paths: Vec<PathBuf> = vec![];
    let mut color_mode = ColorMode::Auto;
    let mut has_json = false;
    let mut gcno = false;
    let mut target_json = None;

    // Custom iterator to expand `@` arguments which stand for reading a file
    // and interpreting it as a list of more arguments.
    let it = ExpandResponseFile::new(cwd, arguments);

    for (idx, arg) in ArgsIter::new(it, &ARGS[..]).enumerate() {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        match arg.get_data() {
            Some(TooHardFlag) | Some(TooHardPath(_)) => {
                cannot_cache!(arg.flag_str().expect("Can't be Argument::Raw/UnknownFlag",))
            }
            Some(NotCompilationFlag) | Some(NotCompilation(_)) => {
                return CompilerArguments::NotCompilation;
            }
            Some(LinkLibrary(ArgLinkLibrary { kind, name })) => {
                // Link modifiers follow the kind (e.g. `static:+bundle`), and `-bundle` libraries
                // aren't copied into the rlib, so they don't change the output.
                // Libraries without a kind are never bundled.
                let bundled_static = kind.as_deref().is_some_and(|kind| {
                    matches!(
                        kind.split_once(':').unwrap_or((kind, "")),
                        ("static", modifiers) if !modifiers.split(',').any(|m| m == "-bundle")
                    )
                });
                if bundled_static {
                    static_lib_names.push(name.to_owned());
                } else {
                    unbundled_library = Some(name.to_owned());
                }
            }
            Some(LinkPath(ArgLinkPath { kind, path })) => {
                // "crate" is not typically necessary as cargo will normally
                // emit explicit --extern arguments
                if kind == "crate" || kind == "dependency" || kind == "all" {
                    crate_link_paths.push(cwd.join(path));
                }
                if kind == "native" || kind == "all" {
                    static_link_paths.push(cwd.join(path));
                }
            }
            Some(Emit(value)) => {
                if emit.is_some() {
                    // We don't support passing --emit more than once.
                    cannot_cache!("more than one --emit");
                }
                emit = Some(value.split(',').map(str::to_owned).collect());
            }
            Some(CrateType(ArgCrateTypes {
                rlib,
                staticlib,
                others,
            })) => {
                // We can't cache non-rlib/staticlib crates, because rustc invokes the
                // system linker to link them, and we don't know about all the linker inputs.
                // Proc-macros are the exception, when opted in: they only run in rustc.
                if others.len() == 1 && others.contains("proc-macro") && cache_proc_macros(env_vars)
                {
                    crate_types.proc_macro = true;
                } else if !others.is_empty() {
                    let mut others: Vec<&str> = others.iter().map(String::as_str).collect();
                    others.sort_unstable();
                    let others_string = others.join(",");
                    cannot_cache!("crate-type", others_string)
                }
                crate_types.rlib |= rlib;
                crate_types.staticlib |= staticlib;
            }
            Some(CrateName(value)) => crate_name = Some(value.clone()),
            Some(OutDir(value)) => output_dir = Some(value.clone()),
            Some(Extern(ArgExtern { path, .. })) => externs.extend(path.clone()),
            Some(CodeGen(ArgCodegen { opt, value })) => {
                // rustc takes `-C extra_filename` as well as `-C extra-filename`.
                match (opt.replace('_', "-").as_str(), value) {
                    ("extra-filename", Some(value)) => extra_filename = Some(value.to_owned()),
                    ("extra-filename", None) => cannot_cache!("extra-filename"),
                    ("linker", Some(value)) => linker = Some(value.to_owned()),
                    ("link-arg" | "link-args", value) => link_arg = value.clone(),
                    // Not cached by default: rustc reusing the incremental directory is
                    // likely faster than a cache hit. See #236.
                    ("incremental", Some(_)) if cache_incremental(env_vars) => {}
                    ("incremental", _) => cannot_cache!("incremental"),
                    (_, _) => (),
                }
            }
            Some(Unstable(ArgUnstable { opt, value })) => match value.as_deref() {
                Some("y") | Some("yes") | Some("on") | None if opt == "profile" => {
                    gcno = true;
                }
                _ => (),
            },
            Some(Color(value)) => {
                // We'll just assume the last specified value wins.
                color_mode = match value.as_ref() {
                    "always" => ColorMode::On,
                    "never" => ColorMode::Off,
                    _ => ColorMode::Auto,
                };
            }
            Some(Json(_)) => {
                has_json = true;
            }
            Some(PassThrough(_)) => (),
            Some(Target(target)) => match target {
                ArgTarget::Path(json_path) => target_json = Some(json_path.to_owned()),
                ArgTarget::Unsure(_) => cannot_cache!("target unsure"),
                ArgTarget::Name(_) => (),
            },
            None => {
                match arg {
                    Argument::Raw(ref val) => {
                        if idx == 0
                            && let Some(value) = val.to_str()
                            && value == "rustc"
                        {
                            // If the first argument is rustc, it's likely called via clippy-driver,
                            // so it's not actually an input file, which means we should discount it.
                            continue;
                        }
                        if input.is_some() {
                            // Can't cache compilations with multiple inputs.
                            cannot_cache!(
                                "multiple input files",
                                format!("prev = {input:?}, next = {arg:?}")
                            );
                        }
                        input = Some(val.clone());
                    }
                    Argument::UnknownFlag(ref flag) => {
                        // getopts also accepts clustered short options (`-Olstatic=foo`) and
                        // one letter long options (`--l=static=foo`). `ARGS` doesn't decode
                        // either, so an input they name would be left out of the cache key.
                        let flag = flag.to_string_lossy();
                        let undecoded = match flag.strip_prefix("--") {
                            Some(long) => long.find('=').unwrap_or(long.len()) == 1,
                            None => flag.len() > 2,
                        };
                        if undecoded {
                            cannot_cache!("clustered or one letter long option", flag.into_owned());
                        }
                    }
                    _ => unreachable!(),
                }
            }
        }
        // We'll drop --color arguments, we're going to pass --color=always and the client will
        // strip colors if necessary.
        match arg.get_data() {
            Some(Color(_)) => {}
            _ => {
                let arg = arg.normalize(NormalizedDisposition::Separated);
                // Re-emitting a joined option as `--flag @file` makes rustc expand the file.
                if arg.emits_at_file() {
                    cannot_cache!("@");
                }
                args.push(arg);
            }
        }
    }

    // Unwrap required values.
    macro_rules! req {
        ($x:ident) => {
            let $x = if let Some($x) = $x {
                $x
            } else {
                debug!("Can't cache compilation, missing `{}`", stringify!($x));
                cannot_cache!(concat!("missing ", stringify!($x)));
            };
        };
    }
    // We don't actually save the input value, but there needs to be one.
    req!(input);
    drop(input);
    req!(output_dir);
    req!(emit);
    req!(crate_name);
    // We won't cache invocations that are not producing
    // binary output.
    if !emit.is_empty() && !emit.contains("link") && !emit.contains("metadata") {
        return CompilerArguments::NotCompilation;
    }
    // If it's not an rlib and not a staticlib then crate-type wasn't passed,
    // so it will usually be inferred as a binary, though the `#![crate_type`
    // annotation may dictate otherwise - either way, we don't know what to do.
    if let CrateTypes {
        rlib: false,
        staticlib: false,
        proc_macro: false,
    } = crate_types
    {
        cannot_cache!("crate-type", NO_CRATE_TYPE_PASSED.to_owned())
    }
    let linker = if crate_types.proc_macro {
        // The linker finds a native library itself, so its contents aren't hashed.
        if let Some(name) = unbundled_library {
            cannot_cache!("proc-macro native library", name)
        }
        // What the linker reads from them isn't hashed either.
        if let Some(arg) = link_arg {
            cannot_cache!("proc-macro link-arg", arg)
        }
        let Some(linker) = linker.or_else(|| default_linker(host).map(str::to_owned)) else {
            cannot_cache!("proc-macro linker", "default".to_owned())
        };
        let path = env_vars
            .iter()
            .find(|(k, _)| env_var_name_matches(k, "PATH"))
            .map(|(_, v)| v.clone());
        match which::which_in(&linker, path, cwd) {
            Ok(path) => Some(path),
            Err(_) => cannot_cache!("proc-macro linker", linker),
        }
    } else {
        None
    };
    // We won't cache invocations that are outputting anything but
    // linker output and dep-info.
    if emit.iter().any(|e| !ALLOWED_EMIT.contains(e.as_str())) {
        cannot_cache!("unsupported --emit");
    }

    // rustc names the dep-info and gcno files by replacing the extension of the crate name plus
    // extra-filename, so `-C extra-filename=-1.2.3` gives `<crate>-1.2.d`.
    let mut file_stem = crate_name.clone();
    if let Some(extra_filename) = extra_filename {
        file_stem.push_str(&extra_filename);
    }
    let with_extension = |extension: &str| {
        Path::new(&file_stem)
            .with_extension(extension)
            .to_string_lossy()
            .into_owned()
    };

    // Figure out the dep-info filename, if emitting dep-info.
    let dep_info = emit.contains("dep-info").then(|| with_extension("d"));

    // Figure out the gcno filename, if producing gcno files with `-Zprofile`.
    let gcno = (gcno && emit.contains("link")).then(|| with_extension("gcno"));

    // Locate all static libs specified on the commandline.
    let staticlibs = static_lib_names
        .into_iter()
        .filter_map(|name| {
            for path in static_link_paths.iter() {
                for f in &[
                    format_args!("lib{}.a", name),
                    format_args!("{}.lib", name),
                    format_args!("{}.a", name),
                ] {
                    let lib_path = path.join(fmt::format(*f));
                    if lib_path.exists() {
                        return Some(lib_path);
                    }
                }
            }
            // rustc will just error if there's a missing static library, so don't worry about
            // it too much.
            None
        })
        .collect();
    // We'll figure out the source files and outputs later in
    // `generate_hash_key` where we can run rustc.
    // Cargo doesn't deterministically order --externs, and we need the hash inputs in a
    // deterministic order.
    externs.sort();
    CompilerArguments::Ok(ParsedArguments {
        arguments: args,
        output_dir,
        crate_types,
        externs,
        crate_link_paths,
        staticlibs,
        crate_name,
        dep_info: dep_info.map(|s| s.into()),
        gcno: gcno.map(|s| s.into()),
        emit,
        color_mode,
        has_json,
        target_json,
        linker,
    })
}

fn rust_dist_toolchain_weak_key(base: &Digest, sysroot: &Path) -> String {
    let mut weak = base.clone();
    // Distributed Rust toolchain archives preserve the sysroot's absolute layout.
    // The weak map must therefore distinguish identical toolchain contents installed
    // at different paths even though ordinary compile cache keys can remain portable.
    sysroot.hash(&mut HashToDigest { digest: &mut weak });
    weak.finish()
}

/// `value` with the basedirs stripped from where a pathname can start, see
/// [`strip_basedirs_from_arg`]. A value that is not valid UTF-8 is kept as is.
///
/// A stripped value starts with a NUL, which no environment variable, argument
/// or path can contain, so it never hashes like an unstripped one: a value equal
/// to a basedir is not keyed like an unset `option_env!`.
fn strip_basedirs_os<'a>(value: &'a OsStr, basedirs: &[Vec<u8>]) -> Cow<'a, OsStr> {
    match strip_basedirs_from_arg(value.as_encoded_bytes(), basedirs) {
        Cow::Owned(stripped) => String::from_utf8(stripped).map_or(Cow::Borrowed(value), |s| {
            Cow::Owned(format!("\0{s}").into())
        }),
        Cow::Borrowed(_) => Cow::Borrowed(value),
    }
}

/// The Cargo build directory holding `output_dir`, as a basedir: its nearest ancestor with
/// `.rustc_info.json` or `CACHEDIR.TAG`. Cargo writes both there, but either can be missing.
fn cargo_build_root_basedir(output_dir: &Path) -> Option<Vec<u8>> {
    let root = output_dir.ancestors().find(|dir| {
        dir.join(".rustc_info.json").is_file() || dir.join(CACHEDIR_TAG_FILE_NAME).is_file()
    })?;
    let mut b = root.to_str()?.as_bytes().to_vec();
    b.push(b'/');
    Some(if cfg!(windows) {
        crate::util::normalize_win_path(&b)
    } else {
        b
    })
}

/// Whether an env-dep is listed in `SCCACHE_BASEDIRS_VERBATIM_ENV_DEPS`. rustc lists the
/// name as the crate wrote it, which on Windows can differ in case from the listed one.
fn basedirs_verbatim_env_deps<'a>(
    env_vars: &'a [(OsString, OsString)],
    basedirs: &[Vec<u8>],
) -> impl Fn(&OsStr) -> bool + 'a {
    const VAR: &str = "SCCACHE_BASEDIRS_VERBATIM_ENV_DEPS";
    let mut names = vec![];
    if !basedirs.is_empty()
        && let Some((_, value)) = env_vars.iter().find(|(k, _)| env_var_name_matches(k, VAR))
    {
        match value.to_str() {
            Some(value) => names.extend(value.split(',').map(str::trim).filter(|n| !n.is_empty())),
            None => warn!("Ignoring {VAR}: not valid UTF-8: {value:?}"),
        }
    }
    move |var| names.iter().any(|name| env_var_name_matches(var, name))
}

#[allow(clippy::suspicious_else_formatting)] // False positive
#[async_trait]
impl<T> CompilerHasher<T> for RustHasher
where
    T: CommandCreatorSync,
{
    async fn generate_hash_key(
        &mut self,
        creator: &T,
        cwd: PathBuf,
        env_vars: Vec<(OsString, OsString)>,
        _may_dist: bool,
        pool: &tokio::runtime::Handle,
        _rewrite_includes_only: bool,
        storage: Arc<dyn Storage>,
        _cache_control: CacheControl,
    ) -> Result<HashResult<T>> {
        trace!("[{}]: generate_hash_key", self.parsed_args.crate_name);
        let output_dir = cwd.join(&self.parsed_args.output_dir);
        let basedirs = compile_basedirs(&env_vars, storage.basedirs());
        let uses_git_root = compile_uses_git_root(&env_vars);
        let basedirs = if uses_git_root {
            with_worktree_roots(&basedirs, &[&output_dir, &cwd])
        } else {
            Cow::Borrowed(&*basedirs)
        };
        // Keep the incremental directory out of the key, and out of the dep-info and
        // file-names runs so they don't touch it.
        let incremental = self.parsed_args.arguments.iter().any(is_incremental_arg);
        // TODO: this doesn't produce correct arguments if they should be concatenated - should use iter_os_strings
        let os_string_arguments: Vec<(OsString, Option<OsString>)> = self
            .parsed_args
            .arguments
            .iter()
            .filter(|arg| !is_incremental_arg(arg))
            .map(|arg| {
                (
                    arg.to_os_string(),
                    arg.get_data().cloned().map(IntoArg::into_arg_os_string),
                )
            })
            .collect();
        // `filtered_arguments` omits --emit, --out-dir and -C extra-filename arguments.
        // It's used for invoking rustc with `--emit=dep-info` to get the list of
        // source files for this crate. That run passes `-o`, which makes rustc warn
        // that it ignores extra-filename.
        let filtered_arguments = os_string_arguments
            .iter()
            .filter_map(|(arg, val)| {
                let extra_filename = val
                    .as_ref()
                    .is_some_and(|v| v.to_string_lossy().starts_with("extra-filename="));
                if arg == "--emit" || arg == "--out-dir" || extra_filename {
                    None
                } else {
                    Some((arg, val))
                }
            })
            .flat_map(|(arg, val)| Some(arg).into_iter().chain(val))
            .cloned()
            .collect::<Vec<_>>();

        // Turn arguments into a simple Vec<OsString> to calculate outputs.
        let flat_os_string_arguments: Vec<OsString> = os_string_arguments
            .iter()
            .cloned()
            .flat_map(|(arg, val)| iter::once(arg).chain(val))
            .collect();
        let dep_info_key_arguments = flat_os_string_arguments.clone();
        let outputs = get_compiler_outputs(
            creator,
            &self.executable,
            flat_os_string_arguments,
            &cwd,
            &env_vars,
        );

        // Hash the contents of the externs listed on the commandline.
        trace!(
            "[{}]: hashing {} externs",
            self.parsed_args.crate_name,
            self.parsed_args.externs.len()
        );
        let abs_externs = self
            .parsed_args
            .externs
            .iter()
            .map(|e| cwd.join(e))
            .collect::<Vec<_>>();
        let extern_hashes = hash_all_externs(&abs_externs, pool);
        // Hash the contents of the staticlibs listed on the commandline.
        trace!(
            "[{}]: hashing {} staticlibs",
            self.parsed_args.crate_name,
            self.parsed_args.staticlibs.len()
        );
        let abs_staticlibs = self
            .parsed_args
            .staticlibs
            .iter()
            .map(|s| cwd.join(s))
            .collect::<Vec<_>>();
        let staticlib_hashes = hash_all_archives(&abs_staticlibs, pool);

        // Hash the content of the specified target json file, if any.
        let mut target_json_files = Vec::new();
        if let Some(path) = &self.parsed_args.target_json {
            trace!(
                "[{}]: hashing target json file {}",
                self.parsed_args.crate_name,
                path.display()
            );
            let abs_target_json = cwd.join(path);
            target_json_files.push(abs_target_json);
        }

        let target_json_hash = hash_all(&target_json_files, pool);
        let inputs =
            async { futures::try_join!(extern_hashes, staticlib_hashes, target_json_hash) };

        // Find all the source files and hash them, and the outputs, reusing what
        // earlier runs with the same inputs found if those files are unchanged.
        let dep_info_key = dep_info_key(
            &self.compiler_shlibs_digests,
            &self.version,
            &dep_info_key_arguments,
            &cwd,
            &env_vars,
        );
        let source_files_and_hashes_and_env_deps = async {
            let (source_files, env_deps, dep_info) = get_source_files_and_env_deps(
                creator,
                &self.parsed_args.crate_name,
                &self.executable,
                &filtered_arguments,
                &cwd,
                &env_vars,
                pool,
            )
            .await?;
            let source_hashes = hash_all(&source_files, pool).await?;
            Ok::<_, Error>((source_files, source_hashes, env_deps, dep_info))
        };

        let (inputs, (source_files, source_hashes, mut env_deps, dep_info_text), mut outputs) =
            match remembered_dep_info(&dep_info_key) {
                Some(remembered) => {
                    let inputs = inputs.await?;
                    if remembered.is_current(&inputs, pool).await {
                        // Never polled, so neither rustc run happens.
                        drop(source_files_and_hashes_and_env_deps);
                        drop(outputs);
                        trace!(
                            "[{}]: reusing the dep-info and outputs of earlier runs",
                            self.parsed_args.crate_name
                        );
                        let RememberedDepInfo {
                            inputs,
                            source_files,
                            source_hashes,
                            env_deps,
                            dep_info,
                            outputs,
                        } = remembered;
                        (
                            inputs,
                            (source_files, source_hashes, env_deps, dep_info),
                            outputs,
                        )
                    } else {
                        let (sources, outputs) =
                            futures::try_join!(source_files_and_hashes_and_env_deps, outputs)?;
                        remember_dep_info(dep_info_key, inputs.clone(), &sources, &outputs);
                        (inputs, sources, outputs)
                    }
                }
                None => {
                    // Nothing to reuse: invoke the compiler and perform all
                    // hashing operations on the files at once.
                    let (inputs, sources, outputs) =
                        futures::try_join!(inputs, source_files_and_hashes_and_env_deps, outputs)?;
                    remember_dep_info(dep_info_key, inputs.clone(), &sources, &outputs);
                    (inputs, sources, outputs)
                }
            };
        let (extern_hashes, staticlib_hashes, target_json_hash) = inputs;
        let linker_hash = match &self.parsed_args.linker {
            Some(linker) => hash_all(std::slice::from_ref(linker), pool).await?.pop(),
            None => None,
        };
        // `-C target-cpu=native` (or `-Z tune-cpu=native`) generates code for
        // the host CPU, which the literal argument hashed below does not
        // identify. Ask rustc what `native` expands to for this target: the
        // CPU it resolves to and the `cfg(target_feature)` set.
        let native_cpu_expansion = match native_cpu_args(&self.parsed_args.arguments) {
            Some(cpu_args) => {
                let mut cmd = creator
                    .clone()
                    .new_command_with_env(&self.executable, env_vars.iter().cloned());
                cmd.current_dir(&cwd)
                    .arg("--print=target-cpus")
                    .arg("--print=cfg");
                for arg in &self.parsed_args.arguments {
                    if let Some(Target(target)) = arg.get_data() {
                        cmd.arg("--target").arg(target.clone().into_arg_os_string());
                    }
                }
                cmd.args(&cpu_args);
                trace!(
                    "[{}]: expanding native CPU: {:?}",
                    self.parsed_args.crate_name, cmd
                );
                Some(run_input_output(cmd, None).await?.stdout)
            }
            None => None,
        };

        // If you change any of the inputs to the hash, you should change `CACHE_VERSION`.
        let mut m = Digest::new();
        // Hash inputs:
        // 1. A version
        m.update(CACHE_VERSION);
        // 2. compiler_shlibs_digests
        for d in &self.compiler_shlibs_digests {
            m.update(d.as_bytes());
        }
        let weak_toolchain_key = rust_dist_toolchain_weak_key(&m, &self.sysroot);
        // 3. The full commandline (self.arguments)
        // TODO: there will be full paths here, it would be nice to
        // normalize them so we can get cross-machine cache hits.
        // A few argument types are not passed in a deterministic order
        // by cargo: --extern, -L, --cfg. We'll filter those out, sort them,
        // and append them to the rest of the arguments.
        let args = {
            let (mut sortables, rest): (Vec<_>, Vec<_>) = os_string_arguments
                .iter()
                // We exclude a few arguments from the hash:
                //   -L, --extern, --out-dir, --diagnostic-width
                // These contain paths which aren't relevant to the output, and the compiler inputs
                // in those paths (rlibs and static libs used in the compilation) are used as hash
                // inputs below.
                .filter(|&(arg, _)| {
                    !(arg == "--extern"
                        || arg == "-L"
                        || arg == "--check-cfg"
                        || arg == "--out-dir"
                        || arg == "--diagnostic-width")
                })
                // We also exclude `--target` if it specifies a path to a .json file. The file content
                // is used as hash input below.
                // If `--target` specifies a string, it continues to be hashed as part of the arguments.
                .filter(|&(arg, _)| self.parsed_args.target_json.is_none() || arg != "--target")
                // A few argument types were not passed in a deterministic order
                // by older versions of cargo: --extern, -L, --cfg. We'll filter the rest of those
                // out, sort them, and append them to the rest of the arguments.
                .partition(|&(arg, _)| arg == "--cfg");
            sortables.sort();
            rest.into_iter()
                .chain(sortables)
                .flat_map(|(arg, val)| iter::once(arg).chain(val.as_ref()))
                .fold(OsString::new(), |mut a, b| {
                    a.push(strip_basedirs_os(b, &basedirs));
                    a
                })
        };
        args.hash(&mut HashToDigest { digest: &mut m });
        // rustc's outputs differ when incremental, e.g. in the default codegen-units.
        if incremental {
            m.delimiter(b"incremental");
        }
        // 4. The digest of all source files (this includes src file from cmdline).
        // 5. The digest of all files listed on the commandline (self.externs).
        // 6. The digest of all static libraries listed on the commandline (self.staticlibs).
        // 7. The digest of the content of the target json file specified via `--target` (if any).
        for h in source_hashes
            .into_iter()
            .chain(extern_hashes)
            .chain(staticlib_hashes)
            .chain(target_json_hash)
        {
            m.update(h.as_bytes());
        }
        // 8. Environment variables: Hash all environment variables listed in the rustc dep-info
        //    output. Additionally also has all environment variables starting with `CARGO_`,
        //    since those are not listed in dep-info but affect cacheability.
        //    A crate that bakes a listed env-dep such as `env!("CARGO_MANIFEST_DIR")` into its
        //    outputs must not hit across checkouts. Stripped values start with a NUL, unlike these.
        //    With basedirs configured, the compile's Cargo build root counts as one more for
        //    env-deps: a build script's `OUT_DIR` lives there, outside any checkout.
        //    Also with SCCACHE_BASEDIRS_GIT_ROOT on, even when it finds no root.
        env_deps.sort();
        let env_dep_basedirs: Cow<'_, [Vec<u8>]> = match &*basedirs {
            // No env-deps, nothing to strip: skip the stat calls.
            all if (all.is_empty() && !uses_git_root) || env_deps.is_empty() => Cow::Borrowed(all),
            all => match cargo_build_root_basedir(&output_dir) {
                Some(root) => Cow::Owned(all.iter().cloned().chain([root]).collect()),
                None => Cow::Borrowed(all),
            },
        };
        let verbatim = basedirs_verbatim_env_deps(&env_vars, &env_dep_basedirs);
        for (var, val) in env_deps.iter() {
            var.hash(&mut HashToDigest { digest: &mut m });
            let Some(val) = val else {
                // `option_env!` yields `None` for an unset variable and `Some("")` for an
                // empty one, so the two must not share a key.
                m.update(b"\0");
                continue;
            };
            m.update(b"=");
            if verbatim(var) {
                val.hash(&mut HashToDigest { digest: &mut m });
            } else {
                strip_basedirs_os(val, &env_dep_basedirs)
                    .hash(&mut HashToDigest { digest: &mut m });
            }
        }
        let mut env_vars: Vec<_> = env_vars
            .iter()
            // Filter out RUSTC_COLOR since we control color usage with command line flags.
            // rustc reports an error when both are present.
            .filter(|(k, _)| k != "RUSTC_COLOR")
            .cloned()
            .collect();
        env_vars.sort();
        for (var, val) in env_vars.iter() {
            if !var.starts_with("CARGO_") {
                continue;
            }

            // CARGO_MAKEFLAGS will have jobserver info which is extremely non-cacheable.
            // CARGO_REGISTRIES_*_TOKEN contains non-cacheable secrets.
            // Registry override config doesn't need to be hashed, because deps' package IDs
            // already uniquely identify the relevant registries.
            // CARGO_TARGET_DIR and CARGO_BUILD_* configure Cargo. What they change for rustc
            // arrives as arguments, which are hashed. A crate that reads one with `env!` gets it
            // through dep-info, also hashed.
            // CARGO_TRIM_PATHS_* are for build scripts to forward to the tools they run.
            // rustc does not read them
            // CARGO_ENCODED_RUSTFLAGS is already cached in argument list
            if var == "CARGO_MAKEFLAGS"
                || var.starts_with("CARGO_REGISTRIES_")
                || var == "CARGO_TARGET_DIR"
                || var.starts_with("CARGO_BUILD_")
                || var.starts_with("CARGO_TRIM_PATHS_")
                || var == "CARGO_ENCODED_RUSTFLAGS"
            {
                continue;
            }

            var.hash(&mut HashToDigest { digest: &mut m });
            m.update(b"=");
            strip_basedirs_os(val, &basedirs).hash(&mut HashToDigest { digest: &mut m });
        }
        // 9. The cwd of the compile. This will wind up in the rlib.
        Path::new(&strip_basedirs_os(cwd.as_os_str(), &basedirs))
            .hash(&mut HashToDigest { digest: &mut m });
        // 10. The version of the compiler.
        self.version.hash(&mut HashToDigest { digest: &mut m });
        // 11. The linker of a proc-macro.
        if let Some(h) = linker_hash {
            m.delimiter(b"linker");
            m.update(h.as_bytes());
        }
        // 12. What `native` expands to on this host, when it is used. Only
        // such compiles get this input, so their old keys, which did not
        // depend on the CPU, are not reused.
        if let Some(expansion) = native_cpu_expansion {
            m.delimiter(b"native-cpu");
            m.update(&expansion);
        }

        // metadata / dep-info don't ever generate binaries, but
        // rustc still makes them appear in the --print
        // file-names output (see
        // https://github.com/rust-lang/rust/pull/68799).
        //
        // So if we see a binary in the rustc output and figure
        // out that we're not _actually_ generating it, then we
        // can avoid generating everything that isn't an rlib /
        // rmeta.
        //
        // This can go away once the above rustc PR makes it in.
        let emit_generates_only_metadata = !self.parsed_args.emit.is_empty()
            && self
                .parsed_args
                .emit
                .iter()
                .all(|e| e == "metadata" || e == "dep-info");

        if emit_generates_only_metadata {
            outputs.retain(|o| o.ends_with(".rlib") || o.ends_with(".rmeta"));
        }

        if self.parsed_args.emit.contains("metadata") {
            // rustc currently does not report rmeta outputs with --print file-names
            // --emit metadata the rlib is printed, and with --emit metadata,link
            // only the rlib is printed.
            let rlibs: HashSet<_> = outputs
                .iter()
                .filter(|&p| p.ends_with(".rlib"))
                .cloned()
                .collect();
            for lib in rlibs {
                let rmeta = lib.replacen(".rlib", ".rmeta", 1);
                // Do this defensively for future versions of rustc that may
                // be fixed.
                if !outputs.contains(&rmeta) {
                    outputs.push(rmeta);
                }
                if !self.parsed_args.emit.contains("link") {
                    outputs.retain(|p| *p != lib);
                }
            }
        }

        // Write dep-info from this invocation rather than restoring it from the cache,
        // which may come from another directory or machine (mozilla/sccache#984).
        //
        // Like rustc, it is written before compiling, so a failed compile leaves it behind.
        // cargo reads dep-info only after rustc succeeds. See
        //
        // * https://github.com/rust-lang/rust/blob/1d81eb4ad9cd207/compiler/rustc_driver_impl/src/lib.rs#L311-L325
        // * https://github.com/rust-lang/cargo/blob/29c5daa1afc2623/src/compiler/mod.rs#L529-L551
        if let Some(dep_info) = &self.parsed_args.dep_info {
            let dep_info = self.parsed_args.output_dir.join(dep_info);
            let targets = std::iter::once(dep_info.clone())
                .chain(outputs.iter().map(|o| self.parsed_args.output_dir.join(o)))
                .collect::<Vec<_>>();
            // Add the custom dist toolchain archive, if any, as a prerequisite,
            // so swapping it out would trigger a rebuild.
            // A local compile doesn't use the archive, and rustc overwrites this file anyway.
            let text = dep_info_with_targets(
                &dep_info_text,
                targets.iter().map(|p| p.as_path()),
                self.dist_archive.as_deref(),
            )
            .with_context(|| {
                format!(
                    "Failed to derive dep-info for {}",
                    self.parsed_args.crate_name
                )
            })?;
            let path = cwd.join(&dep_info);
            fs::write(&path, text)
                .with_context(|| format!("Failed to write dep-info to {}", path.display()))?;
        }

        // Convert output files into a map of basename -> full
        // path, and remove some unneeded / non-existing ones,
        // see https://github.com/rust-lang/rust/pull/68799.
        let mut outputs = outputs
            .into_iter()
            .map(|o| {
                let p = self.parsed_args.output_dir.join(&o);
                (
                    o,
                    ArtifactDescriptor {
                        path: p,
                        optional: false,
                    },
                )
            })
            .collect::<HashMap<_, _>>();
        // An MSVC proc-macro also has an import library, an export file and a PDB.
        if self.parsed_args.crate_types.proc_macro {
            let dlls: Vec<_> = outputs
                .keys()
                .filter_map(|o| o.strip_suffix(".dll"))
                .map(str::to_owned)
                .collect();
            for stem in dlls {
                for extra in [
                    format!("{stem}.dll.lib"),
                    format!("{stem}.dll.exp"),
                    format!("{stem}.pdb"),
                ] {
                    let path = self.parsed_args.output_dir.join(&extra);
                    outputs.insert(
                        extra,
                        ArtifactDescriptor {
                            path,
                            optional: true,
                        },
                    );
                }
            }
        }
        if let Some(gcno) = &self.parsed_args.gcno {
            let p = self.parsed_args.output_dir.join(gcno);
            outputs.insert(
                gcno.to_string_lossy().into_owned(),
                ArtifactDescriptor {
                    path: p,
                    optional: true,
                },
            );
        }
        let mut arguments = self.parsed_args.arguments.clone();
        // Request color output unless json was requested. The client will strip colors if needed.
        if !self.parsed_args.has_json {
            arguments.push(Argument::WithValue(
                "--color",
                ArgData::Color("always".into()),
                ArgDisposition::Separated,
            ));
        }

        let inputs = source_files
            .into_iter()
            .chain(abs_externs)
            .chain(abs_staticlibs)
            .collect();

        Ok(HashResult {
            key: m.finish(),
            compilation: Box::new(RustCompilation {
                executable: self.executable.clone(),
                host: self.host.clone(),
                sysroot: self.sysroot.clone(),
                #[cfg(feature = "dist-client")]
                target_libdir: self.target_libdir.clone(),
                arguments,
                inputs,
                outputs,
                crate_link_paths: self.parsed_args.crate_link_paths.clone(),
                crate_name: self.parsed_args.crate_name.clone(),
                crate_types: self.parsed_args.crate_types.clone(),
                cwd,
                env_vars,
                #[cfg(feature = "dist-client")]
                rlib_dep_reader: self.rlib_dep_reader.clone(),
            }),
            weak_toolchain_key,
            direct_cache_type: DirectCacheType::NotAttempted,
        })
    }

    fn color_mode(&self) -> ColorMode {
        self.parsed_args.color_mode
    }

    fn output_pretty(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.parsed_args.crate_name)
    }

    fn box_clone(&self) -> Box<dyn CompilerHasher<T>> {
        Box::new((*self).clone())
    }

    fn language(&self) -> Language {
        Language::Rust
    }
}

impl<T: CommandCreatorSync> Compilation<T> for RustCompilation {
    fn generate_compile_commands(
        &self,
        path_transformer: &mut dist::PathTransformer,
        _rewrite_includes_only: bool,
    ) -> Result<(
        Box<dyn CompileCommand<T>>,
        Option<dist::CompileCommand>,
        Cacheable,
    )> {
        let RustCompilation {
            ref executable,
            ref arguments,
            ref crate_name,
            ref cwd,
            ref env_vars,
            ref host,
            ref sysroot,
            ref crate_types,
            ..
        } = *self;

        // Ignore unused variables
        #[cfg(not(feature = "dist-client"))]
        {
            let _ = path_transformer;
            let _ = host;
            let _ = sysroot;
            let _ = crate_types;
        }

        trace!("[{}]: compile", crate_name);

        let spawn_arguments: Vec<OsString> = arguments
            .iter()
            .flat_map(|arg| arg.iter_os_strings())
            .collect();
        // The response file lives as long as the command, see `arguments_for_spawn`.
        let (spawn_arguments, response_file) =
            arguments_for_spawn(executable, &spawn_arguments, COMMAND_LINE_LIMIT)?;
        let command = SingleCompileCommand {
            executable: executable.to_owned(),
            arguments: spawn_arguments,
            env_vars: env_vars.to_owned(),
            cwd: cwd.to_owned(),
            // rustc reads `CARGO_MAKEFLAGS` and runs codegen on a thread pool
            // sized by the jobserver. Without one, every concurrent rustc
            // spawns as many threads as there are CPUs, which is the
            // oversubscription sccache's own jobserver exists to prevent.
            share_jobserver: true,
        };

        #[cfg(not(feature = "dist-client"))]
        let dist_command = None;
        #[cfg(feature = "dist-client")]
        let dist_command = (|| {
            macro_rules! try_string_arg {
                ($e:expr) => {
                    match $e {
                        Ok(s) => s,
                        Err(e) => {
                            debug!("Conversion failed for distributed compile argument: {}", e);
                            return None;
                        }
                    }
                };
            }

            // The incremental directory is local state.
            if arguments.iter().any(is_incremental_arg) {
                return None;
            }
            // The linker is local.
            if crate_types.proc_macro {
                return None;
            }
            // `native` would expand to the server's CPU, not the one hashed
            // into the key.
            if native_cpu_args(arguments).is_some() {
                return None;
            }

            let mut dist_arguments = vec![];
            let mut saw_target = false;

            // flat_map would be nice but the lifetimes don't work out
            for argument in arguments.iter() {
                let path_transformer_fn = &mut |p: &Path| path_transformer.as_dist(p);
                if let Argument::Raw(input_path) = argument {
                    // Need to explicitly handle the input argument as it's not parsed as a path
                    let input_path = Path::new(input_path).to_owned();
                    dist_arguments.push(try_string_arg!(
                        input_path.into_arg_string(path_transformer_fn)
                    ));
                } else {
                    if let Some(Target(_)) = argument.get_data() {
                        saw_target = true;
                    }
                    for string_arg in argument.iter_strings(path_transformer_fn) {
                        dist_arguments.push(try_string_arg!(string_arg));
                    }
                }
            }

            // We can't rely on the packaged toolchain necessarily having the same default target triple
            // as us (typically host triple), so make sure to always explicitly specify a target.
            if !saw_target {
                dist_arguments.push(format!("--target={}", host));
            }

            // Convert the paths of some important environment variables
            let mut env_vars = dist::osstring_tuples_to_strings(env_vars)?;
            let mut changed_out_dir: Option<PathBuf> = None;
            for (k, v) in env_vars.iter_mut() {
                match k.as_str() {
                    // We round-tripped from path to string and back to path, but it should be lossless
                    "OUT_DIR" => {
                        let dist_out_dir = path_transformer.as_dist(Path::new(v))?;
                        if dist_out_dir != *v {
                            changed_out_dir = Some(v.to_owned().into());
                        }
                        *v = dist_out_dir;
                    }
                    "TMPDIR" => {
                        // The server will need to find its own tempdir.
                        *v = String::new();
                    }
                    "CARGO" | "CARGO_MANIFEST_DIR" => {
                        *v = path_transformer.as_dist(Path::new(v))?;
                    }
                    _ => (),
                }
            }
            // OUT_DIR was changed during transformation, check if this compilation is relying on anything
            // inside it - if so, disallow distributed compilation (there are sometimes hardcoded paths present)
            if let Some(out_dir) = changed_out_dir
                && self.inputs.iter().any(|input| input.starts_with(&out_dir))
            {
                return None;
            }

            // Add any necessary path transforms - although we haven't packaged up inputs yet, we've
            // probably seen all drives (e.g. on Windows), so let's just transform those rather than
            // trying to do every single path.
            let mut remapped_disks = HashSet::new();
            for (local_path, dist_path) in get_path_mappings(path_transformer) {
                let local_path = local_path.to_str()?;
                // "The from=to parameter is scanned from right to left, so from may contain '=', but to may not."
                if local_path.contains('=') {
                    return None;
                }
                if remapped_disks.contains(&dist_path) {
                    continue;
                }
                dist_arguments.push(format!("--remap-path-prefix={}={}", dist_path, local_path));
                remapped_disks.insert(dist_path);
            }

            let sysroot_executable = sysroot
                .join(BINS_DIR)
                .join("rustc")
                .with_extension(EXE_EXTENSION);

            Some(dist::CompileCommand {
                executable: path_transformer.as_dist(&sysroot_executable)?,
                arguments: dist_arguments,
                env_vars,
                cwd: path_transformer.as_dist_abs(cwd)?,
            })
        })();

        let command = WithResponseFile {
            inner: command,
            _response_file: response_file,
        };
        Ok((CCompileCommand::new(command), dist_command, Cacheable::Yes))
    }

    #[cfg(feature = "dist-client")]
    fn into_dist_packagers(
        self: Box<Self>,
        path_transformer: dist::PathTransformer,
    ) -> Result<DistPackagers> {
        let RustCompilation {
            inputs,
            crate_link_paths,
            sysroot,
            target_libdir,
            crate_types,
            rlib_dep_reader,
            env_vars,
            ..
        } = *{ self };
        trace!(
            "Dist inputs: inputs={:?} crate_link_paths={:?}",
            inputs, crate_link_paths
        );

        let inputs_packager = Box::new(RustInputsPackager {
            env_vars,
            crate_link_paths,
            crate_types,
            inputs,
            path_transformer,
            rlib_dep_reader,
        });
        let toolchain_packager = Box::new(RustToolchainPackager {
            sysroot,
            target_libdir,
        });
        let outputs_rewriter = Box::new(NoopOutputsRewriter);

        Ok((inputs_packager, toolchain_packager, outputs_rewriter))
    }

    fn outputs<'a>(&'a self) -> Box<dyn Iterator<Item = FileObjectSource> + 'a> {
        Box::new(self.outputs.iter().map(|(k, v)| FileObjectSource {
            key: k.clone(),
            path: v.path.clone(),
            optional: v.optional,
        }))
    }
}

// TODO: we do end up with slashes facing the wrong way, but Windows is agnostic so it's
// mostly ok. We currently don't get mappings for every single path because it means we need to
// figure out all prefixes and send them over the wire.
#[cfg(feature = "dist-client")]
fn get_path_mappings(
    path_transformer: &dist::PathTransformer,
) -> impl Iterator<Item = (PathBuf, String)> {
    path_transformer.disk_mappings()
}

#[cfg(feature = "dist-client")]
struct RustInputsPackager {
    env_vars: Vec<(OsString, OsString)>,
    crate_link_paths: Vec<PathBuf>,
    crate_types: CrateTypes,
    inputs: Vec<PathBuf>,
    path_transformer: dist::PathTransformer,
    rlib_dep_reader: Option<Arc<RlibDepReader>>,
}

#[cfg(feature = "dist-client")]
fn can_trim_this(input_path: &Path) -> bool {
    trace!("can_trim_this: input_path={:?}", input_path);
    // A dependency that also emits a linkable artifact is handed to its
    // dependents as a whole rlib rather than as metadata, so trimming it to
    // metadata strands the remote compile.
    // https://bugzilla.mozilla.org/show_bug.cgi?id=1760743
    input_path
        .extension()
        .map(|e| e == RLIB_EXTENSION)
        .unwrap_or(false)
        && !has_link_artifact_sibling(input_path)
}

/// Whether `rlib` sits beside a staticlib, cdylib or dylib built from the same crate.
#[cfg(feature = "dist-client")]
fn has_link_artifact_sibling(rlib: &Path) -> bool {
    const LINK_EXTENSIONS: &[&str] = &["a", "so", "dylib", "dll", "wasm"];
    let (Some(dir), Some(stem)) = (rlib.parent(), rlib.file_stem().and_then(|s| s.to_str())) else {
        return false;
    };
    // Only some of the artifacts carry the `lib` prefix the rlib has.
    let unprefixed = stem.strip_prefix("lib").unwrap_or(stem);
    LINK_EXTENSIONS.iter().any(|ext| {
        dir.join(format!("{stem}.{ext}")).exists()
            || dir.join(format!("{unprefixed}.{ext}")).exists()
    })
}

#[test]
#[cfg(feature = "dist-client")]
fn test_can_trim_this() {
    use crate::test::utils::create_file;
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_test")
        .tempdir()
        .unwrap();
    let tempdir = tempdir.path();

    // With only one rlib file we should be fine
    let rlib_file = create_file(tempdir, "libtest.rlib", |_f| Ok(())).unwrap();
    assert!(can_trim_this(&rlib_file));

    // Adding an ar from a staticlib (i.e., crate-type = ["staticlib", "rlib"]
    // we need to refuse to allow trimming
    let _ar_file = create_file(tempdir, "libtest.a", |_f| Ok(())).unwrap();
    assert!(!can_trim_this(&rlib_file));

    // Same for a cdylib, whose artifact shares the rlib's stem
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_test")
        .tempdir()
        .unwrap();
    let tempdir = tempdir.path();
    let rlib_file = create_file(tempdir, "libtest.rlib", |_f| Ok(())).unwrap();
    assert!(can_trim_this(&rlib_file));
    let _so_file = create_file(tempdir, "libtest.so", |_f| Ok(())).unwrap();
    assert!(!can_trim_this(&rlib_file));

    // A wasm cdylib is the same case, minus the `lib` prefix
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_test")
        .tempdir()
        .unwrap();
    let tempdir = tempdir.path();
    let rlib_file = create_file(tempdir, "libtest.rlib", |_f| Ok(())).unwrap();
    assert!(can_trim_this(&rlib_file));
    let _wasm_file = create_file(tempdir, "test.wasm", |_f| Ok(())).unwrap();
    assert!(!can_trim_this(&rlib_file));
}

/// Extract the crate name and extension from a library file path in a crate
/// link directory.
///
/// Filenames are normally `lib<crate>-<metadata-hash>.<ext>`, but some Rust
/// library artifacts can have no metadata hash (for example, an observed
/// `libcrc_fast.rlib`). In that case `rsplitn(2, '-')` yields a single element,
/// so the whole filename is the libname.
#[cfg(feature = "dist-client")]
fn crate_name_and_ext_from_lib_path(path: &Path) -> Option<(&str, &str, bool)> {
    let ext = path.extension()?.to_str()?;
    let stem = path.file_stem()?.to_str()?;
    let mut rev_name_split = stem.rsplitn(2, '-');
    let suffix_or_name = rev_name_split.next()?;
    let (libname, hashless) = match rev_name_split.next() {
        Some(name) => (name, false),
        None => (suffix_or_name, true),
    };
    if libname.starts_with(DLL_PREFIX) && ext == DLL_EXTENSION {
        Some((&libname[DLL_PREFIX.len()..], ext, hashless))
    } else if libname.starts_with(RLIB_PREFIX) && (ext == RLIB_EXTENSION || ext == RMETA_EXTENSION)
    {
        Some((&libname[RLIB_PREFIX.len()..], ext, hashless))
    } else {
        None
    }
}

#[test]
#[cfg(feature = "dist-client")]
fn test_crate_name_and_ext_from_lib_path() {
    let dynamic_hashed = format!("{DLL_PREFIX}foo-abc123.{DLL_EXTENSION}");
    let dynamic_hashless = format!("{DLL_PREFIX}crc_fast.{DLL_EXTENSION}");
    let cases = [
        ("libfoo-abc123.rlib", Some(("foo", "rlib", false))),
        ("libfoo-abc123.rmeta", Some(("foo", "rmeta", false))),
        ("libcrc_fast.rmeta", Some(("crc_fast", "rmeta", true))),
        ("libcrc_fast.rlib", Some(("crc_fast", "rlib", true))),
        (dynamic_hashed.as_str(), Some(("foo", DLL_EXTENSION, false))),
        (
            dynamic_hashless.as_str(),
            Some(("crc_fast", DLL_EXTENSION, true)),
        ),
        ("foo.txt", None),
        (
            "libxai_file_utils-abc123.rmeta",
            Some(("xai_file_utils", "rmeta", false)),
        ),
    ];

    for (path, expected) in cases {
        assert_eq!(crate_name_and_ext_from_lib_path(Path::new(path)), expected);
    }
}

#[cfg(feature = "dist-client")]
fn maybe_add_cargo_toml(input_path: &Path, verify: bool) -> Option<PathBuf> {
    let lib_rs = PathBuf::new().join("src").join("lib.rs");
    if input_path.ends_with(lib_rs) {
        let cargo_toml_path = input_path
            .parent()
            .expect("No parent")
            .parent()
            .expect("No parent")
            .join("Cargo.toml");
        // We want to:
        //  - either make sure the file exists (verify=true)
        //  - just return the path (verify=false)
        if cargo_toml_path.is_file() || !verify {
            Some(cargo_toml_path)
        } else {
            None
        }
    } else {
        None
    }
}

#[test]
#[cfg(feature = "dist-client")]
fn test_maybe_add_cargo_toml() {
    let (root, result_cargo_toml_path) = if cfg!(windows) {
        (
            r"C:\mozilla-source\mozilla-unified\third_party\rust",
            r"C:\mozilla-source\mozilla-unified\third_party\rust\wgpu-core\Cargo.toml",
        )
    } else {
        (
            "/home/user/mozilla-source/mozilla-unified/third_party/rust",
            "/home/user/mozilla-source/mozilla-unified/third_party/rust/wgpu-core/Cargo.toml",
        )
    };

    let wgpu_core = PathBuf::from(&root)
        .join("wgpu-core")
        .join("src")
        .join("core.rs");
    let wgpu_lib = PathBuf::from(&root)
        .join("wgpu-core")
        .join("src")
        .join("lib.rs");
    assert!(maybe_add_cargo_toml(&wgpu_core, false).is_none());
    assert!(maybe_add_cargo_toml(&wgpu_core, true).is_none());
    assert!(
        maybe_add_cargo_toml(&wgpu_lib, false)
            == Some(PathBuf::from(&root).join("wgpu-core").join("Cargo.toml"))
    );
    assert!(
        maybe_add_cargo_toml(&wgpu_lib, false).unwrap().to_str() == Some(result_cargo_toml_path)
    );
    assert!(maybe_add_cargo_toml(&wgpu_lib, true).is_none());
}

#[cfg(feature = "dist-client")]
impl pkg::InputsPackager for RustInputsPackager {
    #[allow(clippy::cognitive_complexity)] // TODO simplify this method.
    fn write_inputs(self: Box<Self>, wtr: &mut dyn io::Write) -> Result<dist::PathTransformer> {
        debug!("Packaging compile inputs for compile");
        let RustInputsPackager {
            crate_link_paths,
            crate_types,
            inputs,
            mut path_transformer,
            rlib_dep_reader,
            env_vars,
        } = *{ self };

        // If this is a cargo build, we can assume all immediate `extern crate` dependencies
        // have been passed on the command line, allowing us to scan them all and find the
        // complete list of crates we might need.
        // If it's not a cargo build, we can't to extract the `extern crate` statements and
        // so have no way to build a list of necessary crates - send all rlibs.
        let is_cargo = env_vars.iter().any(|(k, _)| k == "CARGO_PKG_NAME");
        let mut rlib_dep_reader_and_names = if is_cargo {
            rlib_dep_reader.map(|r| (r, HashSet::new()))
        } else {
            None
        };

        let mut tar_inputs = vec![];
        let mut traversed_dirs = vec![];
        for input_path in inputs {
            let input_path = pkg::simplify_path_and_dirs(&input_path, &mut traversed_dirs)?;
            if let Some(ext) = input_path.extension() {
                if !super::CAN_DIST_DYLIBS && ext == DLL_EXTENSION {
                    bail!(
                        "Cannot distribute dylib input {} on this platform",
                        input_path.display()
                    )
                } else if (ext == RLIB_EXTENSION || ext == RMETA_EXTENSION)
                    && let Some((ref rlib_dep_reader, ref mut dep_crate_names)) =
                        rlib_dep_reader_and_names
                {
                    dep_crate_names.extend(
                        rlib_dep_reader
                            .discover_rlib_deps(&env_vars, &input_path)
                            .with_context(|| {
                                format!("Failed to read deps of {}", input_path.display())
                            })?,
                    );
                }
            }

            if let Some(cargo_toml_path) = maybe_add_cargo_toml(&input_path, true) {
                let dist_cargo_toml_path = path_transformer
                    .as_dist(&cargo_toml_path)
                    .with_context(|| {
                        format!(
                            "unable to transform input path {}",
                            cargo_toml_path.display()
                        )
                    })?;
                tar_inputs.push((cargo_toml_path, dist_cargo_toml_path));
            }

            let dist_input_path = path_transformer.as_dist(&input_path).with_context(|| {
                format!("unable to transform input path {}", input_path.display())
            })?;

            tar_inputs.push((input_path, dist_input_path));
        }

        if log_enabled!(Trace)
            && let Some((_, ref dep_crate_names)) = rlib_dep_reader_and_names
        {
            trace!("Identified dependency crate names: {:?}", dep_crate_names);
        }

        // Given the link paths, find the things we need to send over the wire to the remote machine. If
        // we've been able to use a dependency searcher then we can filter down just candidates for that
        // crate, otherwise we need to send everything.
        let mut tar_crate_libs = vec![];
        for crate_link_path in crate_link_paths {
            let crate_link_path =
                pkg::simplify_path_and_dirs(&crate_link_path, &mut traversed_dirs)?;
            let dir_entries = match fs::read_dir(crate_link_path) {
                Ok(iter) => iter,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).context("Failed to read dir entries in crate link path"),
            };
            for entry in dir_entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => return Err(e).context("Error during iteration over crate link path"),
                };
                let path = entry.path();

                {
                    // Take a look at the path and see if it's something we care about
                    let (crate_name, ext, hashless) = match crate_name_and_ext_from_lib_path(&path)
                    {
                        Some(c) => c,
                        None => continue,
                    };
                    // Without rustc dependency names, a hashless native library such as
                    // libz.so is indistinguishable from a hashless Rust artifact.
                    if hashless && rlib_dep_reader_and_names.is_none() {
                        continue;
                    }
                    if let Some((_, ref dep_crate_names)) = rlib_dep_reader_and_names {
                        // We have a list of crate names we care about, see if this lib is a candidate
                        if !dep_crate_names.contains(crate_name) {
                            continue;
                        }
                    }
                    if !path.is_file() {
                        continue;
                    } else if !super::CAN_DIST_DYLIBS && ext == DLL_EXTENSION {
                        bail!(
                            "Cannot distribute dylib input {} on this platform",
                            path.display()
                        )
                    }
                }

                // This is a lib that may be of interest during compilation
                let dist_path = path_transformer
                    .as_dist(&path)
                    .with_context(|| format!("unable to transform lib path {}", path.display()))?;
                tar_crate_libs.push((path, dist_path));
            }
        }

        let mut all_tar_inputs: Vec<_> = tar_inputs.into_iter().chain(tar_crate_libs).collect();
        all_tar_inputs.sort();
        // There are almost certainly duplicates from explicit externs also within the lib search paths
        all_tar_inputs.dedup();

        // Resolving `a/b/../../c` on Unix walks into `a/b` before `..`, so any
        // traversed directory must exist on the server even when no files are
        // packaged beneath it.
        traversed_dirs.sort();
        traversed_dirs.dedup();

        // If we're just creating an rlib then the only thing inspected inside dependency rlibs is the
        // metadata, in which case we can create a trimmed rlib (which is actually a .a) with the metadata
        let can_trim_rlibs = matches!(
            crate_types,
            CrateTypes {
                rlib: true,
                staticlib: false,
                proc_macro: false,
            }
        );

        let mut builder = tar::Builder::new(wtr);

        for dir_path in &traversed_dirs {
            let dist_dir_path = path_transformer
                .as_dist(dir_path)
                .with_context(|| format!("unable to transform input dir {}", dir_path.display()))?;
            pkg::append_tar_dir(&mut builder, dir_path, &dist_dir_path)?;
        }

        for (input_path, dist_input_path) in all_tar_inputs.iter() {
            let mut file_header = pkg::make_tar_header(input_path, dist_input_path)?;
            let file = fs::File::open(input_path)?;
            if can_trim_rlibs && can_trim_this(input_path) {
                let mut archive = ar::Archive::new(file);

                while let Some(entry_result) = archive.next_entry() {
                    let mut entry = entry_result?;
                    if entry.header().identifier() != b"rust.metadata.bin" {
                        continue;
                    }
                    let mut metadata_ar = vec![];
                    {
                        let mut ar_builder = ar::Builder::new(&mut metadata_ar);
                        let header = entry.header().clone();
                        ar_builder.append(&header, &mut entry)?;
                    }
                    file_header.set_size(metadata_ar.len() as u64);
                    file_header.set_cksum();
                    builder.append(&file_header, metadata_ar.as_slice())?;
                    break;
                }
            } else {
                file_header.set_cksum();
                builder.append(&file_header, file)?;
            }
        }

        // Finish archive
        let _ = builder.into_inner()?;
        Ok(path_transformer)
    }
}

#[cfg(feature = "dist-client")]
#[allow(unused)]
struct RustToolchainPackager {
    sysroot: PathBuf,
    target_libdir: PathBuf,
}

#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl pkg::ToolchainPackager for RustToolchainPackager {
    fn write_pkg(self: Box<Self>, f: fs::File) -> Result<()> {
        info!(
            "Packaging Rust compiler for sysroot {}",
            self.sysroot.display()
        );
        let RustToolchainPackager {
            sysroot,
            target_libdir,
        } = *self;

        let mut package_builder = pkg::ToolchainPackageBuilder::new();
        package_builder.add_common()?;

        // The server only ever runs rustc, so the rest of `$sysroot/bin` (cargo,
        // rustdoc, rust-analyzer, ...) is left out.
        let sysroot_executable = sysroot
            .join(BINS_DIR)
            .join("rustc")
            .with_extension(EXE_EXTENSION);
        package_builder.add_executable_and_deps(sysroot_executable)?;

        // rustlib holds everything rustc loads at runtime: the target libraries,
        // `rust-lld` and the llvm-tools. Packaging the whole libdir instead would,
        // for example, drag in all of `/usr/lib` for a rustc installed into /usr.
        let rustlib_path = rustlib_dir(&target_libdir)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| sysroot.join(LIBS_DIR).join("rustlib"));

        for path in needed_rustlib_entries(&rustlib_path)? {
            // Ignore anything that is neither a directory nor a file, such as a
            // dangling symlink, as `add_dir_contents` does.
            if path.is_dir() {
                package_builder.add_dir_contents(&path)?;
            } else if path.is_file() {
                package_builder.add_file(path)?;
            }
        }

        package_builder.into_compressed_tar(f)
    }
}

#[cfg(feature = "dist-client")]
#[derive(Debug)]
struct RlibDepsDetail {
    deps: Vec<String>,
    mtime: time::SystemTime,
}

#[cfg(feature = "dist-client")]
struct DepsSize;
#[cfg(feature = "dist-client")]
impl Meter<PathBuf, RlibDepsDetail> for DepsSize {
    type Measure = usize;
    fn measure<Q: ?Sized>(&self, _k: &Q, v: &RlibDepsDetail) -> usize
    where
        PathBuf: Borrow<Q>,
    {
        use std::mem;

        // TODO: unfortunately there is exactly nothing you can do with the k given the
        // current trait bounds. Just use some kind of sane value;
        //let k_size = mem::size_of::<PathBuf>() + k.capacity();
        let k_size = 3 * 8 + 100;

        let crate_names_size: usize = v.deps.iter().map(|s| s.capacity()).sum();
        let v_size: usize = mem::size_of::<RlibDepsDetail>() + // Systemtime and vec itself
            v.deps.capacity() * mem::size_of::<String>() + // Each string in the vec
            crate_names_size; // Contents of all strings

        k_size + v_size
    }
}

#[cfg(feature = "dist-client")]
#[derive(Debug)]
struct RlibDepReader {
    cache: Mutex<LruCache<PathBuf, RlibDepsDetail, RandomState, DepsSize>>,
    executable: PathBuf,
    ls_arg: String,
}

#[cfg(feature = "dist-client")]
impl RlibDepReader {
    fn new_with_check(executable: PathBuf, env_vars: &[(OsString, OsString)]) -> Result<Self> {
        let temp_dir = tempfile::Builder::new()
            .prefix("sccache-rlibreader")
            .tempdir()
            .context("Could not create temporary directory for rlib output")?;
        let temp_rlib = temp_dir.path().join("x.rlib");

        let mut cmd = process::Command::new(&executable);
        cmd.arg("--crate-type=rlib")
            .arg("-o")
            .arg(&temp_rlib)
            .arg("-")
            .env_clear()
            .envs(env_vars.to_vec());

        let process::Output {
            status,
            stdout,
            stderr,
        } = cmd.output()?;

        if !stdout.is_empty() {
            bail!(
                "rustc stdout non-empty when compiling a minimal rlib: {:?}",
                String::from_utf8_lossy(&stdout)
            )
        }
        if !stderr.is_empty() {
            bail!(
                "rustc stderr non-empty when compiling a minimal rlib: {:?}",
                String::from_utf8_lossy(&stderr)
            )
        }
        if !status.success() {
            bail!(
                "Failed to compile a minimal rlib with {}",
                executable.display()
            )
        }

        // The goal of this cache is to avoid repeated lookups when building a single project. Let's budget 3MB.
        // Allowing for a 100 byte path, 50 dependencies per rlib and 20 characters per crate name, this roughly
        // approximates to `path_size + path + vec_size + num_deps * (systemtime_size + string_size + crate_name_len)`
        //                 `   3*8    +  100 +   3*8    +    50    * (      8         +     3*8     +       20      )`
        //                 `2748` bytes per crate
        // Allowing for possible overhead of up to double (for unused space in allocated memory), this means we
        // can cache information from about 570 rlibs - easily enough for a single project.
        const CACHE_SIZE: u64 = 3 * 1024 * 1024;
        let cache = LruCache::with_meter(CACHE_SIZE, DepsSize);
        let rustc_version = Self::get_rustc_version(&executable, env_vars)?;

        let rlib_dep_reader = RlibDepReader {
            cache: Mutex::new(cache),
            executable,
            ls_arg: Self::get_correct_ls_arg(rustc_version),
        };
        if let Err(e) = rlib_dep_reader.discover_rlib_deps(env_vars, &temp_rlib) {
            bail!("Failed to read deps from minimal rlib: {}", e)
        }

        Ok(rlib_dep_reader)
    }

    fn get_rustc_version(
        executable: &PathBuf,
        env_vars: &[(OsString, OsString)],
    ) -> Result<Version> {
        let mut cmd = process::Command::new(executable);
        cmd.arg("--version").env_clear().envs(env_vars.to_vec());

        let process::Output {
            status,
            stdout,
            stderr,
        } = cmd.output()?;

        if !status.success() {
            bail!("Failed to get rustc version with {}", executable.display())
        }
        if stdout.is_empty() {
            bail!("rustc stdout empty when parsing version")
        }
        if !stderr.is_empty() {
            bail!(
                "rustc stderr non-empty when parsing version: {:?}",
                String::from_utf8_lossy(&stderr)
            )
        }

        Self::parse_rustc_version(&stdout)
    }

    fn parse_rustc_version(stdout: &[u8]) -> Result<Version> {
        let stdout_string = String::from_utf8_lossy(stdout);
        let rustc_version: Vec<&str> = stdout_string.split_whitespace().collect();
        if rustc_version[0] != "rustc" {
            bail!(
                "Expected rustc string in rustc version with {:?}",
                String::from_utf8_lossy(stdout)
            )
        }

        Ok(Version::parse(rustc_version[1])?)
    }

    fn get_correct_ls_arg(version: Version) -> String {
        if version.major <= 1 && version.minor <= 74 {
            String::from("ls")
        } else {
            String::from("ls=root")
        }
    }

    fn discover_rlib_deps(
        &self,
        env_vars: &[(OsString, OsString)],
        rlib: &Path,
    ) -> Result<Vec<String>> {
        let rlib_mtime = fs::metadata(rlib)
            .and_then(|m| m.modified())
            .context("Unable to get rlib modified time")?;

        {
            let mut cache = self.cache.lock().expect("cache lock poisoned");
            if let Some(deps_detail) = cache.get(rlib)
                && rlib_mtime == deps_detail.mtime
            {
                return Ok(deps_detail.deps.clone());
            }
        }

        trace!("Discovering dependencies of {}", rlib.display());

        let mut cmd = process::Command::new(&self.executable);
        cmd.args(["-Z", &self.ls_arg])
            .arg(rlib)
            .env_clear()
            .envs(env_vars.to_vec())
            .env("RUSTC_BOOTSTRAP", "1"); // TODO: this is fairly naughty

        let process::Output {
            status,
            stdout,
            stderr,
        } = cmd.output()?;

        if !status.success() {
            bail!(format!("Failed to list deps of {}", rlib.display()))
        }
        if !stderr.is_empty() {
            bail!(
                "rustc -Z ls stderr non-empty: {:?}",
                String::from_utf8_lossy(&stderr)
            )
        }

        let stdout = String::from_utf8(stdout).context("Error parsing rustc -Z ls output")?;
        let deps: Vec<_> = parse_rustc_z_ls(&stdout)
            .map(|deps| deps.into_iter().map(|dep| dep.to_owned()).collect())?;

        {
            // This will behave poorly if the rlib is changing under our feet, but in that case rustc
            // will also do the wrong thing, so the user has bigger issues to deal with.
            let mut cache = self.cache.lock().expect("cache lock poisoned");
            cache.insert(
                rlib.to_owned(),
                RlibDepsDetail {
                    deps: deps.clone(),
                    mtime: rlib_mtime,
                },
            );
        }
        Ok(deps)
    }
}

// Parse output like the following:
//
// ```
// =External Dependencies=
// 1 std-08a5bd1ca58a28ee
// 2 core-ed31c38c1a60e6f9
// 3 compiler_builtins-6bd92a903b271497
// 4 alloc-5184f4fa2c87f835
// 5 alloc_system-7a70df28ae5ce6c3
// 6 libc-fb97b8e8c331f065
// 7 unwind-3fec89e45492b583
// 8 alloc_jemalloc-3e9fce05c4bf31e5
// 9 panic_unwind-376f1801255ba526
// 10 bitflags-f482823cbc05f4d7
// 11 cfg_if-cf72e166fff77ced
// ```
#[cfg(feature = "dist-client")]
fn parse_rustc_z_ls(stdout: &str) -> Result<Vec<&str>> {
    let mut lines = stdout.lines();
    loop {
        match lines.next() {
            Some("=External Dependencies=") => break,
            Some(_s) => {}
            None => bail!("No output from rustc -Z ls"),
        }
    }

    let mut dep_names = vec![];

    for line in &mut lines {
        if line.is_empty() {
            break;
        }

        let mut line_splits = line.splitn(2, ' ');
        let num: usize = line_splits
            .next()
            .expect("Zero strings from line split")
            .parse()
            .context("Could not parse number from rustc -Z ls")?;
        let libstring = line_splits
            .next()
            .context("No lib string on line from rustc -Z ls")?;
        // Ignore metadata after the crate name.
        let libstring = libstring
            .split_whitespace()
            .next()
            .context("No lib string on line from rustc -Z ls")?;
        if num != dep_names.len() + 1 {
            bail!(
                "Unexpected numbering of {} in rustc -Z ls output",
                libstring
            )
        }
        assert!(line_splits.next().is_none());

        let mut libstring_splits = libstring.rsplitn(2, '-');
        // Most things get printed as ${LIBNAME}-${HASH} but for some things
        // (native code-only libraries?), ${LIBNAME} is all you get.
        let libname = {
            let maybe_hash = libstring_splits
                .next()
                .context("Nothing in lib string from `rustc -Z ls`")?;
            if let Some(name) = libstring_splits.next() {
                name
            } else {
                maybe_hash
            }
        };
        assert!(libstring_splits.next().is_none());

        dep_names.push(libname);
    }

    for line in lines {
        if !line.is_empty() {
            bail!("Trailing non-blank lines in rustc -Z ls output")
        }
    }

    Ok(dep_names)
}

/// Whether `line` is rustc's `--json=artifacts` notification for a `.rmeta`.
pub fn is_rmeta_artifact_notification(line: &[u8]) -> bool {
    // Cheap reject before parsing as most stderr lines are diagnostics.
    if memchr::memmem::find(line, b".rmeta").is_none() {
        return false;
    }
    #[derive(serde::Deserialize)]
    struct ArtifactNotification<'a> {
        // `Cow` as Windows path may need escapes
        #[serde(borrow)]
        artifact: std::borrow::Cow<'a, str>,
    }
    serde_json::from_slice::<ArtifactNotification<'_>>(line)
        .map(|n| n.artifact.ends_with(".rmeta"))
        .unwrap_or(false)
}

#[cfg(test)]
mod test {
    use super::*;

    use crate::compiler::*;
    use crate::mock_command::*;
    use crate::test::mock_storage::MockStorage;
    use crate::test::utils::*;
    use fs::File;
    use itertools::Itertools;
    use std::ffi::OsStr;
    use std::io::{self, Write};
    use std::mem;
    use std::sync::{Arc, Mutex};
    use test_case::test_case;

    fn empty_dep_info() -> RememberedDepInfo {
        RememberedDepInfo {
            inputs: Default::default(),
            source_files: vec![],
            source_hashes: vec![],
            env_deps: vec![],
            dep_info: String::new(),
            outputs: vec![],
        }
    }

    #[test]
    fn test_remembered_dep_info_is_bounded_in_bytes() {
        let entry = |size: usize| RememberedDepInfo {
            dep_info: "x".repeat(size),
            ..empty_dep_info()
        };
        let mut cache = LruCache::with_meter(1000, RememberedDepInfoSize);
        cache.insert("first".to_string(), entry(400));
        cache.insert("second".to_string(), entry(400));
        // Together they are over the cap, so the least recently used one goes.
        assert!(cache.get("first").is_none());
        assert!(cache.get("second").is_some());
        assert!(cache.size() <= cache.capacity());
    }

    #[test]
    fn test_remembered_dep_info_counts_every_field() {
        let key = "k".to_string();
        let base = RememberedDepInfoSize.measure(&key, &empty_dep_info());
        // How much the measure grows with one field holding 400 bytes of content.
        let grows_by = |edit: fn(&mut RememberedDepInfo)| {
            let mut value = empty_dep_info();
            edit(&mut value);
            RememberedDepInfoSize.measure(&key, &value) - base
        };
        assert!(grows_by(|v| v.dep_info = "x".repeat(400)) >= 400);
        assert!(grows_by(|v| v.source_files = vec![PathBuf::from("s".repeat(400))]) >= 400);
        assert!(grows_by(|v| v.source_hashes = vec!["h".repeat(400)]) >= 400);
        assert!(grows_by(|v| v.outputs = vec!["o".repeat(400)]) >= 400);
        assert!(grows_by(|v| v.inputs.0 = vec!["e".repeat(400)]) >= 400);
        assert!(
            grows_by(|v| v.env_deps =
                vec![(OsString::from("VAR"), Some(OsString::from("v".repeat(400))))])
                >= 400
        );
        // Each entry in a Vec costs its own header, not only its contents.
        assert!(grows_by(|v| v.outputs = vec![String::new(); 10]) >= 10 * mem::size_of::<String>());
    }

    #[test]
    fn test_dep_info_key_separates_cwd_components() {
        let key = |cwd: &str| dep_info_key(&[], "1.0", &[], Path::new(cwd), &[]);
        assert_eq!(key("crates/payments/auth"), key("crates/payments/auth"));
        assert_ne!(key("crates/payments/auth"), key("cratespaym/ent/sauth"));
    }

    #[test]
    fn rust_dist_toolchain_weak_key_tracks_sysroot_path() {
        let mut base = Digest::new();
        base.update(b"same-toolchain-contents");

        let first = rust_dist_toolchain_weak_key(&base, Path::new("toolchains/first"));
        let repeated = rust_dist_toolchain_weak_key(&base, Path::new("toolchains/first"));
        let second = rust_dist_toolchain_weak_key(&base, Path::new("toolchains/second"));

        assert_eq!(first, repeated);
        assert_ne!(first, second);
    }

    fn _parse_arguments(arguments: &[String]) -> CompilerArguments<ParsedArguments> {
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        parse_arguments(&arguments, ".".as_ref(), &[], TEST_HOST)
    }

    /// A lib compile, with `-C incremental=<dir>` when `dir` is given.
    fn lib_args(dir: Option<&str>) -> Vec<OsString> {
        let mut args = [
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
        ]
        .map(OsString::from)
        .to_vec();
        if let Some(dir) = dir {
            args.extend(["-C".into(), format!("incremental={dir}").into()]);
        }
        args
    }

    macro_rules! parses {
        ( $( $s:expr ),* ) => {
            match _parse_arguments(&[ $( $s.to_string(), )* ]) {
                CompilerArguments::Ok(a) => a,
                o => panic!("Got unexpected parse result: {:?}", o),
            }
        }
    }

    macro_rules! fails {
        ( $( $s:expr ),* ) => {
            match _parse_arguments(&[ $( $s.to_string(), )* ]) {
                CompilerArguments::Ok(_) => panic!("Should not have parsed ok: `{}`", stringify!($( $s, )*)),

                o => o,
            }
        }
    }

    const TEST_RUSTC_VERSION: &str = r#"
rustc 1.66.1 (90743e729 2023-01-10)
binary: rustc
commit-hash: 90743e7298aca107ddaa0c202a4d3604e29bfeb6
commit-date: 2023-01-10
host: x86_64-unknown-linux-gnu
release: 1.66.1
LLVM version: 15.0.2
"#;

    #[test]
    fn test_parse_arguments_dep_info_and_gcno_names_follow_extension() {
        // rustc replaces the extension of the crate-name plus extra-filename.
        let h = parses!(
            "--emit",
            "link,dep-info",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "answer",
            "--crate-type",
            "lib",
            "-C",
            "extra-filename=-1.2.3"
        );
        assert_eq!(h.dep_info.unwrap().to_str(), Some("answer-1.2.d"));
        // rustc accepts underscores in -C option names too.
        let h = parses!(
            "--emit",
            "link,dep-info",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "answer",
            "--crate-type",
            "lib",
            "-C",
            "extra_filename=-abc"
        );
        assert_eq!(h.dep_info.unwrap().to_str(), Some("answer-abc.d"));
        let h = parses!(
            "--emit",
            "link",
            "-Zprofile",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "answer",
            "--crate-type",
            "lib",
            "-C",
            "extra-filename=-1.2.3"
        );
        assert_eq!(h.gcno.unwrap().to_str(), Some("answer-1.2.gcno"));
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn test_parse_arguments_simple() {
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );
        assert_eq!(h.output_dir.to_str(), Some("out"));
        assert!(h.dep_info.is_none());
        assert!(h.externs.is_empty());
        let h = parses!(
            "--emit=link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        assert_eq!(h.output_dir.to_str(), Some("out"));
        assert!(h.dep_info.is_none());
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir=out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        assert_eq!(h.output_dir.to_str(), Some("out"));
        assert_eq!(
            parses!(
                "--emit",
                "link",
                "-C",
                "opt-level=1",
                "foo.rs",
                "--out-dir",
                "out",
                "--crate-name",
                "foo",
                "--crate-type",
                "lib"
            ),
            parses!(
                "--emit=link",
                "-Copt-level=1",
                "foo.rs",
                "--out-dir=out",
                "--crate-name=foo",
                "--crate-type=lib"
            )
        );
        let h = parses!(
            "--emit",
            "link,dep-info",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "my_crate",
            "--crate-type",
            "lib",
            "-C",
            "extra-filename=-abcxyz"
        );
        assert_eq!(h.output_dir.to_str(), Some("out"));
        assert_eq!(h.dep_info.unwrap().to_str().unwrap(), "my_crate-abcxyz.d");
        fails!(
            "--emit",
            "link",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "link",
            "foo.rs",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "asm",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "asm,link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "asm,link,dep-info",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo",
            "--crate-type=lib"
        );
        fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name=foo"
        );
        fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-type=lib"
        );
        // From an actual cargo compilation, with some args shortened:
        let h = parses!(
            "--crate-name",
            "foo",
            "src/lib.rs",
            "--crate-type",
            "lib",
            "--emit=dep-info,link",
            "-C",
            "debuginfo=2",
            "-C",
            "metadata=d6ae26f5bcfb7733",
            "-C",
            "extra-filename=-d6ae26f5bcfb7733",
            "--out-dir",
            "/foo/target/debug/deps",
            "-L",
            "dependency=/foo/target/debug/deps",
            "--extern",
            "libc=/foo/target/debug/deps/liblibc-89a24418d48d484a.rlib",
            "--extern",
            "log=/foo/target/debug/deps/liblog-2f7366be74992849.rlib"
        );
        assert_eq!(h.output_dir.to_str(), Some("/foo/target/debug/deps"));
        assert_eq!(h.crate_name, "foo");
        assert_eq!(
            h.dep_info.unwrap().to_str().unwrap(),
            "foo-d6ae26f5bcfb7733.d"
        );
        assert_eq!(
            h.externs,
            ovec![
                "/foo/target/debug/deps/liblibc-89a24418d48d484a.rlib",
                "/foo/target/debug/deps/liblog-2f7366be74992849.rlib"
            ]
        );
    }

    #[test]
    fn test_parse_arguments_non_cacheable_crate_types_are_deterministic() {
        let result = fails!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "proc-macro,bin"
        );
        assert_eq!(
            result,
            CompilerArguments::CannotCache("crate-type", Some("bin,proc-macro".to_string()))
        );
    }

    const TEST_HOST: &str = "x86_64-unknown-linux-gnu";

    /// The arguments cargo passes to rustc for a crate of `crate_type`.
    fn crate_args(crate_type: &str, linker: Option<&str>, extra: &[&str]) -> Vec<OsString> {
        let mut args = vec![
            "--emit",
            "dep-info,link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            crate_type,
            "--extern",
            "proc_macro",
        ];
        let linker = linker.map(|linker| format!("linker={linker}"));
        if let Some(linker) = &linker {
            args.extend(["-C", linker]);
        }
        args.extend(extra);
        args.into_iter().map(OsString::from).collect()
    }

    fn proc_macro_args(extra: &[&str]) -> Vec<OsString> {
        crate_args("proc-macro", Some("linker"), extra)
    }

    fn proc_macro_env(f: &TestFixture) -> Vec<(OsString, OsString)> {
        vec![
            ("PATH".into(), f.tempdir.path().into()),
            ("SCCACHE_CACHE_PROC_MACROS".into(), "1".into()),
        ]
    }

    #[test]
    fn test_parse_arguments_proc_macro() {
        let f = TestFixture::new();
        let env_vars = proc_macro_env(&f);
        let parse_on = |args: &[OsString], env_vars: &[(OsString, OsString)], host: &str| {
            parse_arguments(args, f.tempdir.path(), env_vars, host)
        };
        let parse = |extra: &[&str]| parse_on(&proc_macro_args(extra), &env_vars, TEST_HOST);
        assert_eq!(
            parse_on(&proc_macro_args(&[]), &env_vars[..1], TEST_HOST),
            CompilerArguments::CannotCache("crate-type", Some("proc-macro".to_owned()))
        );
        assert_eq!(
            parse(&[]),
            CompilerArguments::CannotCache("proc-macro linker", Some("linker".to_owned()))
        );
        let linker = f.mk_bin("linker").unwrap();
        match parse(&[]) {
            CompilerArguments::Ok(a) => {
                assert!(a.crate_types.proc_macro);
                // `mk_bin` canonicalizes, `which_in` doesn't: `/var` -> `/private/var` on
                // macOS, the short names and `\\?\` prefix on Windows.
                let found = a.linker.expect("linker").canonicalize().unwrap();
                assert_eq!(found, linker.canonicalize().unwrap());
            }
            o => panic!("Got unexpected parse result: {:?}", o),
        }
        assert!(matches!(
            parse(&["-l", "static=bar"]),
            CompilerArguments::Ok(_)
        ));
        for lib in ["bar", "dylib=bar", "static:-bundle=bar"] {
            assert_eq!(
                parse(&["-l", lib]),
                CompilerArguments::CannotCache("proc-macro native library", Some("bar".to_owned()))
            );
        }
        for (flag, value) in [
            ("link-arg=-lbar", "-lbar"),
            ("link-args=-lbar -lbaz", "-lbar -lbaz"),
        ] {
            assert_eq!(
                parse(&["-C", flag]),
                CompilerArguments::CannotCache("proc-macro link-arg", Some(value.to_owned()))
            );
        }

        // The default linker depends on rustc's host, not on sccache's.
        let default_linker = crate_args("proc-macro", None, &[]);
        assert_eq!(
            parse_on(&default_linker, &env_vars, "x86_64-pc-windows-msvc"),
            CompilerArguments::CannotCache("proc-macro linker", Some("default".to_owned()))
        );
        assert_eq!(
            parse_on(&default_linker, &env_vars, TEST_HOST),
            CompilerArguments::CannotCache("proc-macro linker", Some("cc".to_owned()))
        );
        f.mk_bin("cc").unwrap();
        assert!(matches!(
            parse_on(&default_linker, &env_vars, TEST_HOST),
            CompilerArguments::Ok(_)
        ));
        assert!(matches!(
            parse_on(&default_linker, &env_vars, "x86_64-pc-windows-gnu"),
            CompilerArguments::Ok(_)
        ));

        // Only `proc_macro` comes from the sysroot, other crates need a path to be hashed.
        assert!(matches!(
            parse(&["--extern", "bar"]),
            CompilerArguments::CannotCache("argument parse", _)
        ));
        // Only proc-macros: other linked crates still go uncached.
        assert_eq!(
            parse_on(
                &crate_args("bin", Some("linker"), &[]),
                &env_vars,
                TEST_HOST
            ),
            CompilerArguments::CannotCache("crate-type", Some("bin".to_owned()))
        );
    }

    #[test]
    fn test_hash_key_proc_macro_linker() {
        let f = TestFixture::new();
        f.mk_bin("linker").unwrap();
        // `RUN` is in the dep-info key only, so each list of outputs is found anew.
        let result = |linker: &'static [u8], file_names: &[&str]| {
            let mut env_vars = proc_macro_env(&f);
            env_vars.push(("RUN".into(), file_names[0].into()));
            hash_result_with_outputs(
                &f,
                &proc_macro_args(&[]),
                &env_vars,
                &[],
                |root| {
                    fs::create_dir_all(root.join("out"))?;
                    mk_bin_contents(root, "linker", |mut f| f.write_all(linker))?;
                    Ok(())
                },
                MockStorage::new(None, false),
                file_names,
            )
        };
        let res = result(b"v1", &["libfoo.so"]);
        let (_, dist_command, cacheable) = res
            .compilation
            .generate_compile_commands(&mut dist::PathTransformer::new(), false)
            .unwrap();
        assert!(dist_command.is_none());
        assert_eq!(cacheable, Cacheable::Yes);
        assert_eq!(result(b"v1", &["libfoo.so"]).key, res.key);
        assert_ne!(result(b"v2", &["libfoo.so"]).key, res.key);

        let res = result(b"v1", &["foo.dll"]);
        let mut outputs: Vec<_> = res
            .compilation
            .outputs()
            .map(|o| (o.key, o.optional))
            .collect();
        outputs.sort();
        assert_eq!(
            outputs,
            [
                ("foo.dll", false),
                ("foo.dll.exp", true),
                ("foo.dll.lib", true),
                ("foo.pdb", true)
            ]
            .map(|(key, optional)| (key.to_owned(), optional))
        );
    }

    #[test]
    fn test_parse_arguments_incremental() {
        let parse = |dir: Option<&str>, var: &str, val: &str| {
            let env_vars = [(var.into(), val.into())];
            parse_arguments(&lib_args(dir), ".".as_ref(), &env_vars, TEST_HOST)
        };
        assert!(matches!(parse(None, "", ""), CompilerArguments::Ok(_)));
        let cannot_cache = CompilerArguments::CannotCache("incremental", None);
        for val in ["", "0", "1", "true", "Cache"] {
            assert_eq!(
                parse(Some("/foo"), "SCCACHE_ALLOW_INCREMENTAL", val),
                cannot_cache
            );
        }
        match parse(Some("/foo"), "SCCACHE_ALLOW_INCREMENTAL", "cache") {
            CompilerArguments::Ok(a) => assert!(a.arguments.iter().any(is_incremental_arg)),
            o => panic!("Got unexpected parse result: {:?}", o),
        }
        // The client reads it with `env::var`, which ignores case on Windows.
        assert_eq!(
            matches!(
                parse(Some("/foo"), "sccache_allow_incremental", "cache"),
                CompilerArguments::Ok(_)
            ),
            cfg!(windows)
        );
    }

    #[test]
    fn test_parse_arguments_dep_info_no_extra_filename() {
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out"
        );
        assert_eq!(h.dep_info, Some("foo.d".into()));
    }

    #[test]
    fn test_parse_arguments_native_libs() {
        parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib,staticlib",
            "--emit",
            "link",
            "-l",
            "bar",
            "foo.rs",
            "--out-dir",
            "out"
        );
        parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib,staticlib",
            "--emit",
            "link",
            "-l",
            "static=bar",
            "foo.rs",
            "--out-dir",
            "out"
        );
        parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib,staticlib",
            "--emit",
            "link",
            "-l",
            "dylib=bar",
            "foo.rs",
            "--out-dir",
            "out"
        );
    }

    /// getopts accepts these spellings of `-l`, `-L` and `-C`, which `ARGS` doesn't decode.
    #[test_case("-Olstatic=bar" ; "clustered link library")]
    #[test_case("-gLnative=dir" ; "clustered link path")]
    #[test_case("-vCincremental=dir" ; "clustered codegen")]
    #[test_case("--l=static=bar" ; "one letter long with value")]
    #[test_case("--C" ; "one letter long without value")]
    fn test_parse_arguments_undecoded_short_option_spellings(flag: &str) {
        let o = fails!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--emit",
            "link",
            flag,
            "foo.rs",
            "--out-dir",
            "out"
        );
        assert!(matches!(o, CompilerArguments::CannotCache(..)), "{o:?}");
    }

    #[test]
    fn test_parse_arguments_version_probe() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            _parse_arguments(&["-vV".into()])
        );
    }

    #[test_case("-g" ; "debuginfo")]
    #[test_case("-O" ; "optimize")]
    #[test_case("-v" ; "verbose")]
    #[test_case("--test" ; "long flag")]
    fn test_parse_arguments_value_less_flags(flag: &str) {
        parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--emit",
            "link",
            flag,
            "foo.rs",
            "--out-dir",
            "out"
        );
    }

    /// `-l` reaches rustc as it was given. In particular a library without a kind must not
    /// become `dylib`: rustc picks the kind per target (e.g. static with `crt-static`).
    #[test_case("bar" ; "without kind")]
    #[test_case("static=bar" ; "static kind")]
    #[test_case("static:-bundle=bar" ; "static with modifiers")]
    #[test_case("dylib=bar" ; "dylib")]
    fn test_parse_arguments_link_library_is_passed_unchanged(lib: &str) {
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--emit",
            "link",
            "-l",
            lib,
            "foo.rs",
            "--out-dir",
            "out"
        );
        let arguments: Vec<OsString> = h
            .arguments
            .iter()
            .flat_map(|arg| arg.iter_os_strings())
            .collect();
        let position = arguments.iter().position(|arg| arg == "-l").unwrap();
        assert_eq!(arguments[position + 1], lib);
    }

    #[test_case("static", true ; "without modifiers")]
    #[test_case("static:+bundle", true ; "with bundle")]
    #[test_case("static:+whole-archive", true ; "with whole-archive")]
    #[test_case("static:-bundle", false ; "without bundle")]
    #[test_case("static:+whole-archive,-bundle", false ; "with whole-archive, without bundle")]
    #[test_case("static:-bundle,+whole-archive", false ; "without bundle, with whole-archive")]
    #[test_case("dylib", false ; "dylib, without modifiers")]
    #[test_case("dylib:+as-needed", false ; "dylib, with as-needed")]
    fn test_parse_arguments_static_lib_with_link_modifiers(kind: &str, hashed: bool) {
        let f = TestFixture::new();
        let lib = f.touch("libbar.a").unwrap();
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--emit",
            "link",
            "-L",
            format!("native={}", lib.parent().unwrap().display()),
            "-l",
            format!("{kind}=bar"),
            "foo.rs",
            "--out-dir",
            "out"
        );
        let expected = if hashed { vec![lib] } else { vec![] };
        assert_eq!(h.staticlibs, expected);
    }

    #[test]
    fn test_parse_arguments_non_rlib_crate() {
        parses!(
            "--crate-type",
            "rlib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        parses!(
            "--crate-type",
            "lib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        parses!(
            "--crate-type",
            "staticlib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        parses!(
            "--crate-type",
            "rlib,staticlib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        fails!(
            "--crate-type",
            "bin",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
        fails!(
            "--crate-type",
            "rlib,dylib",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo"
        );
    }

    #[test]
    fn test_parse_arguments_color() {
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );
        assert_eq!(h.color_mode, ColorMode::Auto);
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--color=always"
        );
        assert_eq!(h.color_mode, ColorMode::On);
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--color=never"
        );
        assert_eq!(h.color_mode, ColorMode::Off);
        let h = parses!(
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "--color=auto"
        );
        assert_eq!(h.color_mode, ColorMode::Auto);
    }

    #[test]
    fn test_parse_arguments_multiple_inputs() {
        fails!(
            "huh.rs",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );

        // Having `rustc` as the first argument is indicative of clippy
        parses!(
            "rustc",
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        );
    }

    #[test]
    fn test_get_compiler_outputs() {
        let creator = new_creator();
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), "foo\nbar\nbaz", "")),
        );
        let outputs = get_compiler_outputs(
            &creator,
            "rustc".as_ref(),
            ovec!("a", "b"),
            "cwd".as_ref(),
            &[],
        )
        .wait()
        .unwrap();
        assert_eq!(outputs, &["foo", "bar", "baz"]);
    }

    #[test]
    fn test_get_compiler_outputs_fail() {
        let creator = new_creator();
        next_command(&creator, Ok(MockChild::new(exit_status(1), "", "error")));
        assert!(
            get_compiler_outputs(
                &creator,
                "rustc".as_ref(),
                ovec!("a", "b"),
                "cwd".as_ref(),
                &[]
            )
            .wait()
            .is_err()
        );
    }

    #[test]
    fn test_parse_dep_info() {
        let deps = "foo: baz.rs abc.rs bar.rs

baz.rs:

abc.rs:

bar.rs:
";
        assert_eq!(
            pathvec!["abc.rs", "bar.rs", "baz.rs"],
            parse_dep_info(deps, "")
        );
    }

    #[test]
    fn test_parse_env_dep_info_unescapes() {
        let deps = "# env-dep:OUT_DIR=C:\\\\dir\\\\out\n# env-dep:X=a\\nb\\rc=d\n# env-dep:Y\n";
        assert_eq!(
            parse_env_dep_info(deps),
            [
                ("OUT_DIR".into(), Some(r"C:\dir\out".into())),
                ("X".into(), Some("a\nb\rc=d".into())),
                ("Y".into(), None),
            ]
        );
    }

    #[test]
    fn test_dep_info_with_targets() {
        // What `rustc --emit dep-info -o /tmp/x/deps.d` writes.
        let deps = "/tmp/x/deps.d: src/lib.rs src/../LICENSE

src/lib.rs:
src/../LICENSE:

# env-dep:FOO=bar
# env-dep:BAZ
";
        let targets = [
            Path::new("out/foo-abc.d"),
            Path::new("out/libfoo-abc.rlib"),
            Path::new("out/libfoo-abc.rmeta"),
        ];
        assert_eq!(
            dep_info_with_targets(deps, targets, []).unwrap(),
            "out/foo-abc.d: src/lib.rs src/../LICENSE

out/libfoo-abc.rlib: src/lib.rs src/../LICENSE

out/libfoo-abc.rmeta: src/lib.rs src/../LICENSE

src/lib.rs:
src/../LICENSE:

# env-dep:FOO=bar
# env-dep:BAZ
"
        );
    }

    #[test]
    fn test_dep_info_with_targets_does_not_escape_targets() {
        let deps = "/tmp/x/deps.d: a\\ b.rs\n\na\\ b.rs:\n";
        assert_eq!(
            dep_info_with_targets(deps, [Path::new("out dir/foo.d")], []).unwrap(),
            "out dir/foo.d: a\\ b.rs\n\na\\ b.rs:\n"
        );
    }

    #[test]
    fn test_dep_info_with_targets_extra_prerequisites() {
        let deps = "/tmp/x/deps.d: src/lib.rs\n\nsrc/lib.rs:\n\n# env-dep:FOO=a: b\n";
        assert_eq!(
            dep_info_with_targets(
                deps,
                [Path::new("out/foo.d"), Path::new("out/libfoo.rlib")],
                [Path::new("/toolchains/my rust.tar.gz")],
            )
            .unwrap(),
            "out/foo.d: /toolchains/my\\ rust.tar.gz src/lib.rs

out/libfoo.rlib: /toolchains/my\\ rust.tar.gz src/lib.rs

/toolchains/my\\ rust.tar.gz:
src/lib.rs:

# env-dep:FOO=a: b
"
        );
    }

    #[test]
    fn test_dep_info_with_targets_requires_a_rule() {
        let err = dep_info_with_targets("", [Path::new("foo.d")], []).unwrap_err();
        assert_eq!(err.to_string(), "dep-info written by rustc is empty");
        let err = dep_info_with_targets("# env-dep:FOO\n", [Path::new("foo.d")], []).unwrap_err();
        assert_eq!(
            err.to_string(),
            "dep-info does not start with a `<target>: <prerequisites>` rule; \
             its first line is \"# env-dep:FOO\""
        );
        let long = format!("{}\n", "x".repeat(300));
        let err = dep_info_with_targets(&long, [Path::new("foo.d")], []).unwrap_err();
        assert!(
            err.to_string()
                .ends_with(&format!("\"{}...\"", "x".repeat(200)))
        );
    }

    // mozilla/sccache#2945
    #[test]
    fn test_dep_info_with_targets_omit_d_target() {
        // What `rustc -Zdep-info-omit-d-target --emit dep-info -o deps.d` writes.
        let deps = "src/lib.rs:\nsrc/a\\ b.rs:\n\n# env-dep:FOO=bar\n";
        assert_eq!(
            dep_info_with_targets(deps, [Path::new("foo.d"), Path::new("libfoo.rlib")], [])
                .unwrap(),
            "foo.d: src/lib.rs src/a\\ b.rs

libfoo.rlib: src/lib.rs src/a\\ b.rs

src/lib.rs:
src/a\\ b.rs:

# env-dep:FOO=bar
"
        );
    }

    #[test]
    fn test_parse_dep_info_with_escaped_spaces() {
        let deps = r#"foo: baz.rs abc\ def.rs

baz.rs:

abc def.rs:
"#;
        assert_eq!(pathvec!["abc def.rs", "baz.rs"], parse_dep_info(deps, ""));
    }

    #[cfg(not(windows))]
    #[test]
    fn test_parse_dep_info_cwd() {
        let deps = "foo: baz.rs abc.rs bar.rs

baz.rs:

abc.rs:

bar.rs:
";
        assert_eq!(
            pathvec!["foo/abc.rs", "foo/bar.rs", "foo/baz.rs"],
            parse_dep_info(deps, "foo/")
        );

        assert_eq!(
            pathvec!["/foo/bar/abc.rs", "/foo/bar/bar.rs", "/foo/bar/baz.rs"],
            parse_dep_info(deps, "/foo/bar/")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn test_parse_dep_info_abs_paths() {
        let deps = "/foo/foo: /foo/baz.rs /foo/abc.rs /foo/bar.rs

/foo/baz.rs:

/foo/abc.rs:

/foo/bar.rs:
";
        assert_eq!(
            pathvec!["/foo/abc.rs", "/foo/bar.rs", "/foo/baz.rs"],
            parse_dep_info(deps, "/bar/")
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_parse_dep_info_cwd() {
        let deps = "foo: baz.rs abc.rs bar.rs

baz.rs:

abc.rs:

bar.rs:
";
        assert_eq!(
            pathvec!["foo/abc.rs", "foo/bar.rs", "foo/baz.rs"],
            parse_dep_info(deps, "foo/")
        );

        assert_eq!(
            pathvec![
                "c:/foo/bar/abc.rs",
                "c:/foo/bar/bar.rs",
                "c:/foo/bar/baz.rs"
            ],
            parse_dep_info(deps, "c:/foo/bar/")
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_parse_dep_info_abs_paths() {
        let deps = "c:/foo/foo: c:/foo/baz.rs c:/foo/abc.rs c:/foo/bar.rs

c:/foo/baz.rs: c:/foo/bar.rs
c:/foo/abc.rs:
c:/foo/bar.rs:
";
        assert_eq!(
            pathvec!["c:/foo/abc.rs", "c:/foo/bar.rs", "c:/foo/baz.rs"],
            parse_dep_info(deps, "c:/bar/")
        );
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn test_parse_rustc_z_ls_pre_1_55() {
        let output = "=External Dependencies=
1 lucet_runtime
2 lucet_runtime_internals-1ff6232b6940e924
3 lucet_runtime_macros-c18e1952b835769e


";
        let res = parse_rustc_z_ls(output);
        assert!(res.is_ok());
        let res = res.unwrap();
        assert_eq!(res.len(), 3);
        assert_eq!(res[0], "lucet_runtime");
        assert_eq!(res[1], "lucet_runtime_internals");
        assert_eq!(res[2], "lucet_runtime_macros");
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn test_parse_rustc_z_ls_post_1_55() {
        // This was introduced in rust 1.55 by
        // https://github.com/rust-lang/rust/commit/cef3ab75b12155e0582dd8b7710b7b901215fdd6
        let output = "Crate info:
name lucet_runtime
hash 6c42566fc9757bba stable_crate_id StableCrateId(11157525371370257329)
proc_macro false
=External Dependencies=
1 lucet_runtime
2 lucet_runtime_internals-1ff6232b6940e924
3 lucet_runtime_macros-c18e1952b835769e


";
        let res = parse_rustc_z_ls(output);
        assert!(res.is_ok());
        let res = res.unwrap();
        assert_eq!(res.len(), 3);
        assert_eq!(res[0], "lucet_runtime");
        assert_eq!(res[1], "lucet_runtime_internals");
        assert_eq!(res[2], "lucet_runtime_macros");
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn test_parse_rustc_z_ls_modern_no_hash_suffix() {
        // Modern rustc (1.75+) prints extended metadata per dep line:
        //   N libname[-hash] hash HASH host_hash ... kind ... public
        // Crates without a -HASH suffix (as observed for crc_fast) appear as:
        //   N crc_fast hash 05bce6... host_hash None kind Unconditional public
        // The parser must extract just "crc_fast", not the entire trailing
        // metadata, so that RustInputsPackager can match it against rmeta
        // files in crate_link_paths.
        let output = "Crate info:
name xai_file_utils
hash 42fac6f0 stable_crate_id StableCrateId(12206970385906972588)
=External Dependencies=
1 std-453218b5e9634890 hash c76be37888b32288681053863554e618 host_hash None kind Unconditional public
2 core-5f5c0031517c19c4 hash 4e0d60221dfd8f9efa10e2a33c921b61 host_hash None kind Unconditional public
3 crc_fast hash 05bce60290e56777e3ae6d3ddcc01e6c host_hash None kind Unconditional public
4 crc-8c7d86e779319534 hash 49e85fac7c830ee1def0dd1674e740b0 host_hash None kind Unconditional public
5 aws_sdk_s3-c49a342c963fe6e9 hash 119191ef3d4a8059aee3abebc4c4b5bf host_hash None kind Unconditional public

";
        let res = parse_rustc_z_ls(output).expect("modern rustc -Z ls output should parse");
        assert_eq!(res.len(), 5);
        assert_eq!(res[0], "std");
        assert_eq!(res[1], "core");
        assert_eq!(res[2], "crc_fast");
        assert_eq!(res[3], "crc");
        assert_eq!(res[4], "aws_sdk_s3");
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn test_rlib_dep_reader_call() {
        let mut env_vars = vec![];
        if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME") {
            env_vars.push(("RUSTUP_HOME".into(), rustup_home));
        }

        // Try to find rustc via which first, then check CARGO_HOME.
        // This handles both standard development setups (rustc in PATH)
        // and CI environments (rustc only in CARGO_HOME/bin).
        let rustc_path = if let Ok(path) = which::which("rustc") {
            path
        } else if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
            PathBuf::from(cargo_home).join("bin").join("rustc")
        } else {
            panic!("rustc not found in PATH or CARGO_HOME")
        };

        let rlib_dep_reader = RlibDepReader::new_with_check(rustc_path, &env_vars);
        let is_ok = rlib_dep_reader.is_ok();
        // Unwrap so the error is reported in the test output
        let _ = rlib_dep_reader.unwrap();
        assert!(is_ok);
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn test_rlib_dep_reader_parse_rustc_version() {
        let v0 = RlibDepReader::parse_rustc_version("rustc 1.2.3 aaaa".as_bytes());
        assert!(v0.is_ok());
        let v0 = v0.unwrap();
        assert_eq!(v0.major, 1);
        assert_eq!(v0.minor, 2);
        assert_eq!(v0.patch, 3);

        assert!(RlibDepReader::parse_rustc_version("rutc 1.2.3 aaaa".as_bytes()).is_err());
        assert!(RlibDepReader::parse_rustc_version("1.2.3".as_bytes()).is_err());
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn test_rlib_dep_reader_get_correct_ls_arg() {
        assert_eq!(
            RlibDepReader::get_correct_ls_arg(Version::new(0, 73, 0)),
            "ls"
        );
        assert_eq!(
            RlibDepReader::get_correct_ls_arg(Version::new(1, 73, 0)),
            "ls"
        );
        assert_eq!(
            RlibDepReader::get_correct_ls_arg(Version::new(1, 73, 1)),
            "ls"
        );
        assert_eq!(
            RlibDepReader::get_correct_ls_arg(Version::new(1, 74, 0)),
            "ls"
        );
        assert_eq!(
            RlibDepReader::get_correct_ls_arg(Version::new(1, 74, 1)),
            "ls"
        );
        assert_eq!(
            RlibDepReader::get_correct_ls_arg(Version::new(1, 75, 0)),
            "ls=root"
        );
        assert_eq!(
            RlibDepReader::get_correct_ls_arg(Version::new(2, 73, 0)),
            "ls=root"
        );
        assert_eq!(
            RlibDepReader::get_correct_ls_arg(Version::new(2, 74, 0)),
            "ls=root"
        );
    }

    /// What rustc writes for an env-dep value.
    fn escape_dep_env(val: &OsStr) -> String {
        val.to_str()
            .unwrap()
            .replace('\\', r"\\")
            .replace('\n', r"\n")
            .replace('\r', r"\r")
    }

    /// rustc's runs for the cache key must not touch the incremental directory.
    fn assert_no_incremental_dir(args: &[OsString]) {
        let incremental = |a: &OsString| a.to_string_lossy().starts_with("incremental=");
        assert!(!args.iter().any(incremental), "{args:?}");
    }

    fn mock_dep_info(creator: &Arc<Mutex<MockCommandCreator>>, dep_srcs: &[&str]) {
        mock_dep_info_with_env(creator, dep_srcs, &[]);
    }

    fn mock_dep_info_with_env(
        creator: &Arc<Mutex<MockCommandCreator>>,
        dep_srcs: &[&str],
        env_deps: &[(&str, Option<OsString>)],
    ) {
        // Mock the `rustc --emit=dep-info` process by writing
        // a dep-info file.
        let mut sorted_deps = dep_srcs
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<String>>();
        sorted_deps.sort();
        // rustc writes `NAME` for a variable that was unset and `NAME=` for an empty one.
        let env_deps = env_deps
            .iter()
            .map(|(var, val)| match val {
                Some(val) => format!("# env-dep:{var}={}", escape_dep_env(val)),
                None => format!("# env-dep:{var}"),
            })
            .collect::<Vec<String>>();
        next_command_calls(creator, move |args| {
            // A long command line comes as a response file, see `arguments_for_spawn`.
            let args: Vec<OsString> = ExpandResponseFile::new(Path::new(""), args).collect();
            assert_no_incremental_dir(&args);
            // rustc warns that `-o` makes it ignore extra-filename.
            let extra = |a: &OsString| a.to_string_lossy().starts_with("extra-filename=");
            assert!(!args.iter().any(extra), "{args:?}");
            let mut dep_info_path = None;
            let mut it = args.iter();
            while let Some(a) = it.next() {
                if a == "-o" {
                    dep_info_path = it.next();
                    break;
                }
            }
            let dep_info_path = dep_info_path.unwrap();
            let mut f = File::create(dep_info_path)?;
            writeln!(f, "blah: {}", sorted_deps.iter().join(" "))?;
            for d in sorted_deps.iter() {
                writeln!(f, "{}:", d)?;
            }
            for e in env_deps.iter() {
                writeln!(f, "{}", e)?;
            }
            Ok(MockChild::new(exit_status(0), "", ""))
        });
    }

    fn mock_file_names(creator: &Arc<Mutex<MockCommandCreator>>, filenames: &[&str]) {
        // Mock the `rustc --print=file-names` process output.
        let stdout = filenames.iter().join("\n");
        next_command_calls(creator, move |args| {
            let args: Vec<OsString> = ExpandResponseFile::new(Path::new(""), args).collect();
            assert_no_incremental_dir(&args);
            Ok(MockChild::new(exit_status(0), stdout.clone(), ""))
        });
    }

    #[test]
    fn test_native_cpu_args() {
        let native_cpu = |extra: &[&str]| {
            let mut args: Vec<String> = [
                "--emit",
                "link",
                "foo.rs",
                "--out-dir",
                "out",
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            args.extend(extra.iter().map(|s| s.to_string()));
            match _parse_arguments(&args) {
                CompilerArguments::Ok(h) => native_cpu_args(&h.arguments).map(|args| {
                    args.iter()
                        .map(|a| a.to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                }),
                o => panic!("Got unexpected parse result: {:?}", o),
            }
        };
        let some = |args: &[&str]| Some(args.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(native_cpu(&[]), None);
        assert_eq!(
            native_cpu(&["-C", "target-cpu=native"]),
            some(&["-C", "target-cpu=native"])
        );
        assert_eq!(
            native_cpu(&["-Ctarget-cpu=native"]),
            some(&["-C", "target-cpu=native"])
        );
        // rustc accepts underscores in -C option names too.
        assert_eq!(
            native_cpu(&["-C", "target_cpu=native"]),
            some(&["-C", "target-cpu=native"])
        );
        assert_eq!(
            native_cpu(&["--codegen", "target-cpu=native"]),
            some(&["-C", "target-cpu=native"])
        );
        assert_eq!(
            native_cpu(&["-Z", "tune-cpu=native"]),
            some(&["-Z", "tune-cpu=native"])
        );
        // The last CPU wins: an explicit one after `native` is already
        // fully described by the literal argument in the key.
        assert_eq!(
            native_cpu(&["-C", "target-cpu=native", "-C", "target-cpu=x86-64-v2"]),
            None
        );
        assert_eq!(
            native_cpu(&["-Z", "tune-cpu=native", "-Z", "tune-cpu=generic"]),
            None
        );
        assert!(native_cpu(&["-C", "target-cpu=x86-64-v2", "-C", "target-cpu=native"]).is_some());
        assert!(native_cpu(&["-C", "target-cpu=x86-64-v2", "-Z", "tune-cpu=native"]).is_some());
        // Explicit features are literal in the key; with `native` they go
        // to the expansion so it reflects them.
        assert_eq!(native_cpu(&["-C", "target-feature=+avx2"]), None);
        assert_eq!(
            native_cpu(&["-C", "target-cpu=native", "-C", "target-feature=-avx2"]),
            some(&["-C", "target-cpu=native", "-C", "target-feature=-avx2"])
        );
        // rustc does not recognize these as the host CPU.
        assert_eq!(native_cpu(&["-C", "target-cpu=Native"]), None);
        assert_eq!(native_cpu(&["-C", "target-cpu="]), None);
        assert_eq!(native_cpu(&["-C", "target-cpu=generic"]), None);
    }

    #[test]
    fn test_generate_hash_key_native_cpu_expansion() {
        drop(env_logger::try_init());
        let f = TestFixture::new();
        f.touch("foo.rs").unwrap();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        // The same `-C target-cpu=native` compile on two hosts: only what
        // rustc expands `native` to differs, so the keys must differ too.
        let key_for_expansion = |expansion: &str, first: bool| {
            let parsed_args = parses!(
                "--emit",
                "link",
                "foo.rs",
                "--out-dir",
                "out",
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "-C",
                "target-cpu=native"
            );
            let mut hasher = Box::new(RustHasher {
                executable: "rustc".into(),
                host: TEST_HOST.to_owned(),
                version: TEST_RUSTC_VERSION.to_string(),
                sysroot: f.tempdir.path().join("sysroot"),
                #[cfg(feature = "dist-client")]
                target_libdir: f.tempdir.path().join("sysroot/lib/rustlib/fake-target/lib"),
                compiler_shlibs_digests: vec![],
                dist_archive: None,
                #[cfg(feature = "dist-client")]
                rlib_dep_reader: None,
                parsed_args,
            });
            let creator = new_creator();
            if first {
                mock_dep_info(&creator, &["foo.rs"]);
                mock_file_names(&creator, &["foo.rlib"]);
            }
            let expansion = expansion.to_owned();
            next_command_calls(&creator, move |args| {
                let args: Vec<String> = args
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect();
                assert!(args.iter().any(|a| a == "--print=target-cpus"), "{args:?}");
                assert!(args.iter().any(|a| a == "--print=cfg"), "{args:?}");
                assert!(args.iter().any(|a| a == "target-cpu=native"), "{args:?}");
                Ok(MockChild::new(exit_status(0), expansion.clone(), ""))
            });
            hasher
                .generate_hash_key(
                    &creator,
                    f.tempdir.path().to_owned(),
                    vec![],
                    false,
                    &pool,
                    false,
                    Arc::new(MockStorage::new(None, false)),
                    CacheControl::Default,
                )
                .wait()
                .unwrap()
                .key
        };
        let znver2 = key_for_expansion(
            "native - Select the CPU of the current host (currently znver2).\ntarget_feature=\"avx2\"\n",
            true,
        );
        let generic = key_for_expansion(
            "native - Select the CPU of the current host (currently generic).\ntarget_feature=\"sse2\"\n",
            false,
        );
        assert_ne!(znver2, generic);
        // The same expansion again (dep-info now remembered) keeps the key.
        let znver2_again = key_for_expansion(
            "native - Select the CPU of the current host (currently znver2).\ntarget_feature=\"avx2\"\n",
            false,
        );
        assert_eq!(znver2, znver2_again);
    }

    #[test_case(true ; "with preprocessor cache")]
    #[test_case(false ; "without preprocessor cache")]
    fn test_generate_hash_key(preprocessor_cache_mode: bool) {
        use ar::{Builder, Header};
        drop(env_logger::try_init());
        let f = TestFixture::new();
        const FAKE_DIGEST: &str = "abcd1234";
        const BAZ_O_SIZE: u64 = 1024;
        // We'll just use empty files for each of these.
        for s in ["foo.rs", "bar.rs", "bar.rlib"].iter() {
            f.touch(s).unwrap();
        }
        // libbaz.a needs to be a valid archive.
        create_file(f.tempdir.path(), "libbaz.a", |f| {
            let mut builder = Builder::new(f);
            let hdr = Header::new(b"baz.o".to_vec(), BAZ_O_SIZE);
            builder.append(&hdr, io::repeat(0).take(BAZ_O_SIZE))?;
            Ok(())
        })
        .unwrap();
        let mut m = Digest::new();
        m.update(b"baz.o");
        m.update(&vec![0; BAZ_O_SIZE as usize]);
        let libbaz_a_digest = m.finish();

        let mut emit = HashSet::new();
        emit.insert("link".to_string());
        emit.insert("metadata".to_string());
        let mut hasher = Box::new(RustHasher {
            executable: "rustc".into(),
            host: "x86-64-unknown-unknown-unknown".to_owned(),
            version: TEST_RUSTC_VERSION.to_string(),
            sysroot: f.tempdir.path().join("sysroot"),
            #[cfg(feature = "dist-client")]
            target_libdir: f.tempdir.path().join("sysroot/lib/rustlib/fake-target/lib"),
            compiler_shlibs_digests: vec![FAKE_DIGEST.to_owned()],
            dist_archive: None,
            #[cfg(feature = "dist-client")]
            rlib_dep_reader: None,
            parsed_args: ParsedArguments {
                arguments: vec![
                    Argument::Raw("a".into()),
                    Argument::WithValue(
                        "--cfg",
                        ArgData::PassThrough("xyz".into()),
                        ArgDisposition::Separated,
                    ),
                    Argument::Raw("b".into()),
                    Argument::WithValue(
                        "--cfg",
                        ArgData::PassThrough("abc".into()),
                        ArgDisposition::Separated,
                    ),
                ],
                output_dir: "foo/".into(),
                externs: vec!["bar.rlib".into()],
                crate_link_paths: vec![],
                staticlibs: vec![f.tempdir.path().join("libbaz.a")],
                crate_name: "foo".into(),
                crate_types: CrateTypes {
                    rlib: true,
                    staticlib: false,
                    proc_macro: false,
                },
                dep_info: None,
                emit,
                color_mode: ColorMode::Auto,
                has_json: false,
                gcno: None,
                target_json: None,
                linker: None,
            },
        });
        let creator = new_creator();
        mock_dep_info(&creator, &["foo.rs", "bar.rs"]);
        mock_file_names(&creator, &["foo.rlib", "foo.a"]);
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let res = hasher
            .generate_hash_key(
                &creator,
                f.tempdir.path().to_owned(),
                [
                    (OsString::from("CARGO_PKG_NAME"), OsString::from("foo")),
                    (OsString::from("FOO"), OsString::from("bar")),
                    (OsString::from("CARGO_BLAH"), OsString::from("abc")),
                    (
                        OsString::from("CARGO_REGISTRIES_A_TOKEN"),
                        OsString::from("ignored"),
                    ),
                    (
                        OsString::from("CARGO_BUILD_JOBS"),
                        OsString::from("ignored"),
                    ),
                    (
                        OsString::from("CARGO_TARGET_DIR"),
                        OsString::from("ignored"),
                    ),
                    (
                        OsString::from("CARGO_BUILD_BUILD_DIR"),
                        OsString::from("ignored"),
                    ),
                    (
                        OsString::from("CARGO_TRIM_PATHS_SCOPE"),
                        OsString::from("ignored"),
                    ),
                    (
                        OsString::from("CARGO_TRIM_PATHS_REMAP"),
                        OsString::from("ignored"),
                    ),
                ]
                .to_vec(),
                false,
                &pool,
                false,
                Arc::new(MockStorage::new(None, preprocessor_cache_mode)),
                CacheControl::Default,
            )
            .wait()
            .unwrap();
        let m = Digest::new();
        let empty_digest = m.finish();

        let mut m = Digest::new();
        // Version.
        m.update(CACHE_VERSION);
        // sysroot shlibs digests.
        m.update(FAKE_DIGEST.as_bytes());
        // Arguments, with cfgs sorted at the end.
        OsStr::new("ab--cfgabc--cfgxyz").hash(&mut HashToDigest { digest: &mut m });
        // bar.rs (source file, from dep-info)
        m.update(empty_digest.as_bytes());
        // foo.rs (source file, from dep-info)
        m.update(empty_digest.as_bytes());
        // bar.rlib (extern crate, from externs)
        m.update(empty_digest.as_bytes());
        // libbaz.a (static library, from staticlibs), containing a single
        // file, baz.o, consisting of 1024 bytes of zeroes.
        m.update(libbaz_a_digest.as_bytes());
        // Env vars
        OsStr::new("CARGO_BLAH").hash(&mut HashToDigest { digest: &mut m });
        m.update(b"=");
        OsStr::new("abc").hash(&mut HashToDigest { digest: &mut m });
        OsStr::new("CARGO_PKG_NAME").hash(&mut HashToDigest { digest: &mut m });
        m.update(b"=");
        OsStr::new("foo").hash(&mut HashToDigest { digest: &mut m });
        f.tempdir.path().hash(&mut HashToDigest { digest: &mut m });
        TEST_RUSTC_VERSION.hash(&mut HashToDigest { digest: &mut m });
        let digest = m.finish();
        assert_eq!(res.key, digest);
        let mut out = res.compilation.outputs().map(|k| k.key).collect::<Vec<_>>();
        out.sort();
        assert_eq!(out, vec!["foo.a", "foo.rlib", "foo.rmeta"]);
    }

    #[test]
    fn test_generate_hash_key_reuses_dep_info() {
        drop(env_logger::try_init());
        let f = TestFixture::new();
        for s in ["foo.rs", "bar.rs", "bar.rlib"] {
            f.touch(s).unwrap();
        }
        let hasher = || {
            Box::new(RustHasher {
                executable: "rustc".into(),
                host: "x86-64-unknown-unknown-unknown".to_owned(),
                version: TEST_RUSTC_VERSION.to_string(),
                sysroot: f.tempdir.path().join("sysroot"),
                #[cfg(feature = "dist-client")]
                target_libdir: f.tempdir.path().join("sysroot/lib/rustlib/fake-target/lib"),
                compiler_shlibs_digests: vec!["abcd1234".to_owned()],
                dist_archive: None,
                #[cfg(feature = "dist-client")]
                rlib_dep_reader: None,
                parsed_args: ParsedArguments {
                    arguments: vec![Argument::Raw("a".into())],
                    output_dir: "foo/".into(),
                    externs: vec!["bar.rlib".into()],
                    crate_link_paths: vec![],
                    staticlibs: vec![],
                    crate_name: "foo".into(),
                    crate_types: CrateTypes {
                        rlib: true,
                        staticlib: false,
                        proc_macro: false,
                    },
                    dep_info: None,
                    emit: ["link".to_string()].into_iter().collect(),
                    color_mode: ColorMode::Auto,
                    has_json: false,
                    gcno: None,
                    target_json: None,
                    linker: None,
                },
            })
        };
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let creator = new_creator();
        let key = |env: &str| {
            hasher()
                .generate_hash_key(
                    &creator,
                    f.tempdir.path().to_owned(),
                    vec![(OsString::from("FOO"), OsString::from(env))],
                    false,
                    &pool,
                    false,
                    Arc::new(MockStorage::new(None, false)),
                    CacheControl::Default,
                )
                .wait()
                .unwrap()
                .key
        };

        let rustc_runs = |key: &dyn Fn() -> String| {
            mock_dep_info(&creator, &["foo.rs", "bar.rs"]);
            mock_file_names(&creator, &["foo.rlib"]);
            let k = key();
            assert_eq!(creator.lock().unwrap().children.len(), 0);
            k
        };

        let first = rustc_runs(&|| key("1"));
        // Nothing queued: running rustc again would panic.
        assert_eq!(key("1"), first);

        // A source file changed: rustc runs again, and the key changes.
        fs::write(f.tempdir.path().join("foo.rs"), b"fn main() {}").unwrap();
        let edited = rustc_runs(&|| key("1"));
        assert_ne!(edited, first);
        assert_eq!(key("1"), edited);

        // So does an extern.
        fs::write(f.tempdir.path().join("bar.rlib"), b"changed").unwrap();
        let relinked = rustc_runs(&|| key("1"));
        assert_ne!(relinked, edited);
        assert_eq!(key("1"), relinked);

        // And the environment, even a variable the cache key does not use.
        rustc_runs(&|| key("2"));
        assert_eq!(key("2"), key("2"));
    }

    #[test]
    fn test_generate_hash_key_dep_info() {
        let f = TestFixture::new();
        f.touch("foo.rs").unwrap();
        fs::create_dir(f.tempdir.path().join("out")).unwrap();
        let emit = ["dep-info", "link", "metadata"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut hasher = Box::new(RustHasher {
            executable: "rustc".into(),
            host: "x86-64-unknown-unknown-unknown".to_owned(),
            version: TEST_RUSTC_VERSION.to_string(),
            sysroot: f.tempdir.path().join("sysroot"),
            #[cfg(feature = "dist-client")]
            target_libdir: f.tempdir.path().join("sysroot/lib/rustlib/fake-target/lib"),
            compiler_shlibs_digests: vec![],
            dist_archive: Some("/toolchains/rust.tar.gz".into()),
            #[cfg(feature = "dist-client")]
            rlib_dep_reader: None,
            parsed_args: ParsedArguments {
                arguments: vec![Argument::WithValue(
                    "-C",
                    ArgData::CodeGen(ArgCodegen {
                        opt: "extra-filename".to_owned(),
                        value: Some("-abc".to_owned()),
                    }),
                    ArgDisposition::Separated,
                )],
                output_dir: "out".into(),
                externs: vec![],
                crate_link_paths: vec![],
                staticlibs: vec![],
                crate_name: "foo".into(),
                crate_types: CrateTypes {
                    rlib: true,
                    staticlib: false,
                    proc_macro: false,
                },
                dep_info: Some("foo-abc.d".into()),
                emit,
                color_mode: ColorMode::Auto,
                has_json: false,
                gcno: None,
                target_json: None,
                linker: None,
            },
        });
        let creator = new_creator();
        mock_dep_info(&creator, &["foo.rs"]);
        mock_file_names(&creator, &["libfoo-abc.rlib"]);
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let res = hasher
            .generate_hash_key(
                &creator,
                f.tempdir.path().to_owned(),
                vec![],
                false,
                &pool,
                false,
                Arc::new(MockStorage::new(None, false)),
                CacheControl::Default,
            )
            .wait()
            .unwrap();

        let mut out = res.compilation.outputs().map(|k| k.key).collect::<Vec<_>>();
        out.sort();
        assert_eq!(out, ["libfoo-abc.rlib", "libfoo-abc.rmeta"]);
        let out_dir = Path::new("out");
        assert_eq!(
            fs::read_to_string(f.tempdir.path().join("out/foo-abc.d")).unwrap(),
            format!(
                "{d}: /toolchains/rust.tar.gz foo.rs

{rlib}: /toolchains/rust.tar.gz foo.rs

{rmeta}: /toolchains/rust.tar.gz foo.rs

/toolchains/rust.tar.gz:
foo.rs:
",
                d = out_dir.join("foo-abc.d").display(),
                rlib = out_dir.join("libfoo-abc.rlib").display(),
                rmeta = out_dir.join("libfoo-abc.rmeta").display(),
            )
        );
    }

    #[test]
    fn test_generate_hash_key_profile_use() {
        // The profile is an input: rustc lists it in its dep-info, which is how its
        // contents reach the key. As an output it was rewritten on every cache hit, and
        // the new mtime made cargo rebuild every crate that had read it.
        let f = TestFixture::new();
        f.touch("foo.rs").unwrap();
        let key_and_outputs = |profile: &[u8]| {
            create_file(f.tempdir.path(), "merged.profdata", |mut f| {
                f.write_all(profile)
            })
            .unwrap();
            let parsed_args = parses!(
                "--emit",
                "link",
                "foo.rs",
                "--out-dir",
                "out",
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "-C",
                "profile-use=merged.profdata"
            );
            let mut hasher = Box::new(RustHasher {
                executable: "rustc".into(),
                host: "x86-64-unknown-unknown-unknown".to_owned(),
                version: TEST_RUSTC_VERSION.to_string(),
                sysroot: f.tempdir.path().join("sysroot"),
                #[cfg(feature = "dist-client")]
                target_libdir: f.tempdir.path().join("sysroot/lib/rustlib/fake-target/lib"),
                compiler_shlibs_digests: vec![],
                dist_archive: None,
                #[cfg(feature = "dist-client")]
                rlib_dep_reader: None,
                parsed_args,
            });
            let creator = new_creator();
            mock_dep_info(&creator, &["foo.rs", "merged.profdata"]);
            mock_file_names(&creator, &["libfoo.rlib"]);
            let runtime = single_threaded_runtime();
            let pool = runtime.handle().clone();
            let res = hasher
                .generate_hash_key(
                    &creator,
                    f.tempdir.path().to_owned(),
                    vec![],
                    false,
                    &pool,
                    false,
                    Arc::new(MockStorage::new(None, false)),
                    CacheControl::Default,
                )
                .wait()
                .unwrap();
            let outputs = res.compilation.outputs().map(|k| k.key).collect::<Vec<_>>();
            (res.key, outputs)
        };

        let (key, outputs) = key_and_outputs(b"one profile");
        assert_eq!(outputs, ["libfoo.rlib"]);
        assert_eq!(key, key_and_outputs(b"one profile").0);
        assert_ne!(key, key_and_outputs(b"another profile").0);
    }

    fn hash_key<F>(
        f: &TestFixture,
        args: &[&'static str],
        env_vars: &[(OsString, OsString)],
        pre_func: F,
        preprocessor_cache_mode: bool,
    ) -> String
    where
        F: Fn(&Path) -> Result<()>,
    {
        hash_key_with(
            f,
            args,
            env_vars,
            &[],
            pre_func,
            MockStorage::new(None, preprocessor_cache_mode),
        )
    }

    fn hash_key_with<A, F>(
        f: &TestFixture,
        args: &[A],
        env_vars: &[(OsString, OsString)],
        env_deps: &[(&str, Option<OsString>)],
        pre_func: F,
        storage: MockStorage,
    ) -> String
    where
        A: AsRef<OsStr>,
        F: Fn(&Path) -> Result<()>,
    {
        hash_result_with(f, args, env_vars, env_deps, pre_func, storage).key
    }

    fn hash_result_with<A, F>(
        f: &TestFixture,
        args: &[A],
        env_vars: &[(OsString, OsString)],
        env_deps: &[(&str, Option<OsString>)],
        pre_func: F,
        storage: MockStorage,
    ) -> HashResult<Arc<Mutex<MockCommandCreator>>>
    where
        A: AsRef<OsStr>,
        F: Fn(&Path) -> Result<()>,
    {
        hash_result_with_outputs(
            f,
            args,
            env_vars,
            env_deps,
            pre_func,
            storage,
            &["foo.rlib"],
        )
    }

    fn hash_result_with_outputs<A, F>(
        f: &TestFixture,
        args: &[A],
        env_vars: &[(OsString, OsString)],
        env_deps: &[(&str, Option<OsString>)],
        pre_func: F,
        storage: MockStorage,
        file_names: &[&str],
    ) -> HashResult<Arc<Mutex<MockCommandCreator>>>
    where
        A: AsRef<OsStr>,
        F: Fn(&Path) -> Result<()>,
    {
        let oargs = args
            .iter()
            .map(|a| a.as_ref().to_owned())
            .collect::<Vec<OsString>>();
        let parsed_args = match parse_arguments(&oargs, f.tempdir.path(), env_vars, TEST_HOST) {
            CompilerArguments::Ok(parsed_args) => parsed_args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        // Just use empty files for sources.
        {
            let src = &"foo.rs";
            let s = format!("Failed to create {}", src);
            f.touch(src).expect(&s);
        }
        // as well as externs
        for e in parsed_args.externs.iter() {
            let s = format!("Failed to create {:?}", e);
            f.touch(e.to_str().unwrap()).expect(&s);
        }
        pre_func(f.tempdir.path()).expect("Failed to execute pre_func");
        let mut hasher = Box::new(RustHasher {
            executable: "rustc".into(),
            host: "x86-64-unknown-unknown-unknown".to_owned(),
            version: TEST_RUSTC_VERSION.to_string(),
            sysroot: f.tempdir.path().join("sysroot"),
            #[cfg(feature = "dist-client")]
            target_libdir: f.tempdir.path().join("sysroot/lib/rustlib/fake-target/lib"),
            compiler_shlibs_digests: vec![],
            dist_archive: None,
            #[cfg(feature = "dist-client")]
            rlib_dep_reader: None,
            parsed_args,
        });

        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();

        mock_dep_info_with_env(&creator, &["foo.rs"], env_deps);
        mock_file_names(&creator, file_names);
        hasher
            .generate_hash_key(
                &creator,
                f.tempdir.path().to_owned(),
                env_vars.to_owned(),
                false,
                &pool,
                false,
                Arc::new(storage),
                CacheControl::Default,
            )
            .wait()
            .unwrap()
    }

    #[allow(clippy::unnecessary_unwrap)]
    fn nothing(_path: &Path) -> Result<()> {
        Ok(())
    }

    /// `root` the way `Config` normalizes a basedir.
    fn basedir(root: &Path) -> Vec<u8> {
        let mut b = root.to_str().unwrap().as_bytes().to_vec();
        b.push(b'/');
        if cfg!(windows) {
            crate::util::normalize_win_path(&b)
        } else {
            b
        }
    }

    /// The same crate in two checkouts, keyed alike once both roots are basedirs.
    #[test]
    fn test_equal_hashes_basedirs() {
        // The root shows up in the cwd, an argument, a `CARGO_*` variable
        // and an env-dep (`include!(concat!(env!("OUT_DIR"), ...))`).
        fn key(f: &TestFixture, outside: &str, basedirs: Vec<Vec<u8>>) -> String {
            let root = f.tempdir.path();
            hash_key_with(
                f,
                &[
                    OsString::from("--emit"),
                    "link".into(),
                    "foo.rs".into(),
                    "--out-dir".into(),
                    "out".into(),
                    "--crate-name".into(),
                    "foo".into(),
                    "--crate-type".into(),
                    "lib".into(),
                    "-C".into(),
                    format!("linker={}", root.join("link").display()).into(),
                ],
                &[
                    ("CARGO_MANIFEST_DIR".into(), root.into()),
                    ("CARGO_OUTSIDE".into(), outside.into()),
                ],
                &[("OUT_DIR", Some(root.join("target").join("out").into()))],
                nothing,
                MockStorage::new(None, false).with_basedirs(basedirs),
            )
        }

        let a = TestFixture::new();
        let b = TestFixture::new();
        let both = vec![basedir(a.tempdir.path()), basedir(b.tempdir.path())];
        assert_ne!(key(&a, "x", vec![]), key(&b, "x", vec![]));
        assert_eq!(key(&a, "x", both.clone()), key(&b, "x", both.clone()));
        // A difference outside the basedirs still counts.
        assert_ne!(key(&a, "x", both.clone()), key(&b, "y", both));
        // A basedir nothing lives under leaves the key as it was.
        let elsewhere = basedir(&std::env::temp_dir().join("sccache-elsewhere"));
        assert_eq!(key(&a, "x", vec![]), key(&a, "x", vec![elsewhere]));
    }

    /// `SCCACHE_BASEDIRS` in the compile environment replaces the configured basedirs.
    #[test]
    fn test_hash_basedirs_from_compile_env() {
        fn key(f: &TestFixture, env_basedirs: Option<&OsStr>, configured: Vec<Vec<u8>>) -> String {
            let root = f.tempdir.path();
            let mut env_vars: Vec<(OsString, OsString)> =
                vec![("CARGO_MANIFEST_DIR".into(), root.into())];
            env_vars.extend(env_basedirs.map(|v| ("SCCACHE_BASEDIRS".into(), v.into())));
            hash_key_with(
                f,
                &[
                    "--emit",
                    "link",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                ],
                &env_vars,
                &[],
                nothing,
                MockStorage::new(None, false).with_basedirs(configured),
            )
        }

        let a = TestFixture::new();
        let b = TestFixture::new();
        let a_root = a.tempdir.path().as_os_str();
        let b_root = b.tempdir.path().as_os_str();
        let both = vec![basedir(a.tempdir.path()), basedir(b.tempdir.path())];
        // Each checkout names only its own root and still shares the key.
        assert_eq!(key(&a, Some(a_root), vec![]), key(&b, Some(b_root), vec![]));
        assert_eq!(key(&a, Some(a_root), vec![]), key(&a, None, both.clone()));
        // An empty value turns the configured basedirs off.
        assert_ne!(
            key(&a, Some(OsStr::new("")), both.clone()),
            key(&b, Some(OsStr::new("")), both.clone())
        );
        assert_eq!(
            key(&a, Some(OsStr::new("")), both.clone()),
            key(&a, None, vec![])
        );
        // A relative path is ignored in favor of the configured basedirs.
        let relative = Some(OsStr::new("relative"));
        assert_eq!(key(&a, relative, both.clone()), key(&b, relative, both));
    }

    #[test]
    fn test_hash_key_cache_incremental() {
        let f = TestFixture::new();
        // `RUN` is in the dep-info key only: a value used before reuses that dep-info.
        let key_with = |dir: Option<&str>, run: &str, env: &[(&str, &str)]| {
            let mut env_vars: Vec<(OsString, OsString)> = vec![("RUN".into(), run.into())];
            env_vars.extend(env.iter().map(|(k, v)| ((*k).into(), (*v).into())));
            let res = hash_result_with(
                &f,
                &lib_args(dir),
                &env_vars,
                &[],
                nothing,
                MockStorage::new(None, false),
            );
            let (command, dist_command, _) = res
                .compilation
                .generate_compile_commands(&mut dist::PathTransformer::new(), false)
                .unwrap();
            let incremental_arg = dir.map(|dir| OsString::from(format!("incremental={dir}")));
            assert_eq!(
                command
                    .get_arguments()
                    .into_iter()
                    .find(|a| a.to_string_lossy().starts_with("incremental=")),
                incremental_arg
            );
            assert_eq!(
                dist_command.is_some(),
                cfg!(feature = "dist-client") && dir.is_none()
            );
            res.key
        };
        let allow = ("SCCACHE_ALLOW_INCREMENTAL", "cache");
        let key = |dir: Option<&str>, run: &str| key_with(dir, run, &[allow]);
        let plain = key(None, "1");
        let incremental = key(Some("/inc/a"), "2");
        assert_ne!(incremental, plain);
        assert_eq!(key(Some("/inc/b"), "3"), incremental);
        // Reusing the dep-info of a non-incremental compile, and the other way around.
        assert_eq!(key(Some("/inc/c"), "1"), incremental);
        assert_eq!(key(None, "2"), plain);
        // The opt-in alone doesn't change the key.
        assert_eq!(key_with(None, "4", &[]), plain);
        // `CARGO_INCREMENTAL=1` and the profile's default give different keys.
        let forced = key_with(Some("/inc/d"), "5", &[allow, ("CARGO_INCREMENTAL", "1")]);
        assert_ne!(forced, incremental);
    }

    /// Two workspaces whose Cargo build directories lie outside every basedir (one shared
    /// `build-dir` per workspace hash) key a build script's `OUT_DIR` alike once any basedir
    /// is configured, and stay apart without one or without a build directory marker.
    #[test]
    fn test_equal_hashes_out_dir_in_cargo_build_root() {
        fn key(f: &TestFixture, ws: &str, marker: Option<&str>, basedirs: Vec<Vec<u8>>) -> String {
            let build_root = f.tempdir.path().join(ws);
            fs::create_dir_all(build_root.join("debug/build/foo-1/out")).unwrap();
            if let Some(marker) = marker {
                fs::write(build_root.join(marker), "{}").unwrap();
            }
            hash_key_with(
                f,
                &[
                    OsString::from("--emit"),
                    "link".into(),
                    "foo.rs".into(),
                    "--out-dir".into(),
                    // Relative, so the compile's cwd (the fixture's tempdir) must resolve it.
                    Path::new(ws).join("debug/deps").into(),
                    "--crate-name".into(),
                    "foo".into(),
                    "--crate-type".into(),
                    "lib".into(),
                ],
                &[],
                &[(
                    "OUT_DIR",
                    Some(build_root.join("debug/build/foo-1/out").into()),
                )],
                nothing,
                MockStorage::new(None, false).with_basedirs(basedirs),
            )
        }

        for marker in [".rustc_info.json", CACHEDIR_TAG_FILE_NAME] {
            let f = TestFixture::new();
            let key = |ws, basedirs| key(&f, ws, Some(marker), basedirs);
            assert_ne!(key("ws-a", vec![]), key("ws-b", vec![]));
            let any = vec![basedir(&f.tempdir.path().join("checkouts"))];
            assert_eq!(key("ws-a", any.clone()), key("ws-b", any));
        }
        let f = TestFixture::new();
        let any = vec![basedir(&f.tempdir.path().join("checkouts"))];
        assert_ne!(
            key(&f, "ws-a", None, any.clone()),
            key(&f, "ws-b", None, any)
        );
    }

    /// `option_env!("Y")` is `None` when `Y` is unset and `Some("")` when it is empty,
    /// which rustc writes as `# env-dep:Y` and `# env-dep:Y=`. A crate that read it in
    /// one state must not be served the output of another, whether that is an empty
    /// value, some other value or one equal to a basedir.
    #[test]
    fn test_hash_unset_env_dep_is_keyed_apart() {
        let f = TestFixture::new();
        let root = f.tempdir.path().to_owned();
        // rustc reads `Y` from the environment, so a set `Y` is there too. Without
        // it both compiles share a dep-info key and the second reuses the first's.
        let key = |val: Option<OsString>| {
            let env_vars: Vec<(OsString, OsString)> =
                val.iter().map(|v| ("Y".into(), v.clone())).collect();
            hash_key_with(
                &f,
                &[
                    "--emit",
                    "link",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                ],
                &env_vars,
                &[("Y", val)],
                nothing,
                MockStorage::new(None, false).with_basedirs(vec![basedir(&root)]),
            )
        };
        let unset = key(None);
        let empty = key(Some("".into()));
        assert_ne!(unset, empty);
        assert_ne!(unset, key(Some("x".into())));
        assert_ne!(unset, key(Some(root.clone().into())));
        assert_ne!(empty, key(Some("x".into())));
        // The same state keeps its key.
        assert_eq!(unset, key(None));
        assert_eq!(empty, key(Some("".into())));
    }

    /// SCCACHE_BASEDIRS_VERBATIM_ENV_DEPS keeps a crate that read a listed env-dep keyed
    /// per checkout; other crates still share their key across checkouts.
    #[test]
    fn test_hash_basedirs_verbatim_env_deps() {
        // `reads` is the name the crate read `CARGO_MANIFEST_DIR` under, if any.
        fn key(
            f: &TestFixture,
            verbatim: Option<(&str, &OsStr)>,
            reads: Option<&'static str>,
            basedirs: &[Vec<u8>],
        ) -> String {
            let root = f.tempdir.path();
            let mut env_vars: Vec<(OsString, OsString)> = vec![
                ("CARGO_MANIFEST_DIR".into(), root.into()),
                // Keeps the remembered dep-info of the kinds of crate apart.
                ("READS".into(), reads.unwrap_or_default().into()),
            ];
            env_vars.extend(verbatim.map(|(var, v)| (var.into(), v.into())));
            let mut env_deps = vec![("OUT_DIR", Some(root.join("target").join("out").into()))];
            env_deps.extend(reads.map(|name| (name, Some(root.into()))));
            hash_key_with(
                f,
                &[
                    "--emit",
                    "link",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                ],
                &env_vars,
                &env_deps,
                nothing,
                MockStorage::new(None, false).with_basedirs(basedirs.to_vec()),
            )
        }

        let a = TestFixture::new();
        let b = TestFixture::new();
        let both = [basedir(a.tempdir.path()), basedir(b.tempdir.path())];
        const VAR: &str = "SCCACHE_BASEDIRS_VERBATIM_ENV_DEPS";
        let list = OsStr::new(" CARGO_MANIFEST_DIR,,CARGO_MANIFEST_PATH");
        let names = Some((VAR, list));
        let reads = Some("CARGO_MANIFEST_DIR");
        // Unset, the env-dep is stripped and the checkouts share a key.
        assert_eq!(key(&a, None, reads, &both), key(&b, None, reads, &both));
        // Listed, a crate that read it is keyed per checkout...
        assert_ne!(key(&a, names, reads, &both), key(&b, names, reads, &both));
        // ...one that did not keeps the key it has when unset, as does every crate
        // without basedirs.
        assert_eq!(key(&a, names, None, &both), key(&b, None, None, &both));
        assert_eq!(key(&a, names, reads, &[]), key(&a, None, reads, &[]));
        // `env!("cargo_manifest_dir")` reads the same variable on Windows only.
        let lower = Some("cargo_manifest_dir");
        assert_eq!(
            key(&a, names, lower, &both) != key(&b, names, lower, &both),
            cfg!(windows)
        );
        // On Windows the list's own variable also matches in lowercase.
        let lower_var = Some(("sccache_basedirs_verbatim_env_deps", list));
        assert_eq!(
            key(&a, lower_var, reads, &both) != key(&b, lower_var, reads, &both),
            cfg!(windows)
        );
        // An empty or invalid value is ignored.
        #[cfg(unix)]
        let invalid = <OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&[0xff]);
        #[cfg(windows)]
        let invalid: &OsStr =
            &<OsString as std::os::windows::ffi::OsStringExt>::from_wide(&[0xd800]);
        for value in [OsStr::new(""), invalid] {
            assert_eq!(
                key(&a, Some((VAR, value)), reads, &both),
                key(&b, None, reads, &both)
            );
        }
    }

    #[test_case(true ; "with preprocessor cache")]
    #[test_case(false ; "without preprocessor cache")]
    fn test_equal_hashes_externs(preprocessor_cache_mode: bool) {
        // Put some content in the extern rlibs so we can verify that the content hashes are
        // used in the right order.
        fn mk_files(tempdir: &Path) -> Result<()> {
            create_file(tempdir, "a.rlib", |mut f| f.write_all(b"this is a.rlib"))?;
            create_file(tempdir, "b.rlib", |mut f| f.write_all(b"this is b.rlib"))?;
            Ok(())
        }
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "foo.rs",
                    "--extern",
                    "a=a.rlib",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "--extern",
                    "b=b.rlib"
                ],
                &[],
                mk_files,
                preprocessor_cache_mode,
            ),
            hash_key(
                &f,
                &[
                    "--extern",
                    "b=b.rlib",
                    "--emit",
                    "link",
                    "--extern",
                    "a=a.rlib",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib"
                ],
                &[],
                mk_files,
                preprocessor_cache_mode,
            )
        );
    }

    #[test_case(true ; "with preprocessor cache")]
    #[test_case(false ; "without preprocessor cache")]
    fn test_equal_hashes_link_paths(preprocessor_cache_mode: bool) {
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "-L",
                    "y=y"
                ],
                &[],
                nothing,
                preprocessor_cache_mode,
            ),
            hash_key(
                &f,
                &[
                    "-L",
                    "y=y",
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib"
                ],
                &[],
                nothing,
                preprocessor_cache_mode,
            )
        );
    }

    #[test_case(true ; "with preprocessor cache")]
    #[test_case(false ; "without preprocessor cache")]
    fn test_equal_hashes_ignored_args(preprocessor_cache_mode: bool) {
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--diagnostic-width=1",
                    "--extern",
                    "a=1",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "-L",
                    "y=y"
                ],
                &[],
                nothing,
                preprocessor_cache_mode,
            ),
            hash_key(
                &f,
                &[
                    "-L",
                    "y=a",
                    "--emit",
                    "link",
                    "-L",
                    "x=b",
                    "foo.rs",
                    "--extern",
                    "a=2",
                    "--out-dir",
                    "out2",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib"
                ],
                &[],
                nothing,
                preprocessor_cache_mode,
            )
        );
    }

    #[test_case(true ; "with preprocessor cache")]
    #[test_case(false ; "without preprocessor cache")]
    fn test_equal_hashes_ignored_check_cfg_arg(preprocessor_cache_mode: bool) {
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                ],
                &[],
                nothing,
                preprocessor_cache_mode,
            ),
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "-L",
                    "x=x",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "--check-cfg",
                    "cfg(verbose)",
                ],
                &[],
                nothing,
                preprocessor_cache_mode,
            )
        );
    }

    #[test_case(true ; "with preprocessor cache")]
    #[test_case(false ; "without preprocessor cache")]
    fn test_equal_hashes_cfg_features(preprocessor_cache_mode: bool) {
        let f = TestFixture::new();
        assert_eq!(
            hash_key(
                &f,
                &[
                    "--emit",
                    "link",
                    "--cfg",
                    "feature=a",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "--cfg",
                    "feature=b"
                ],
                &[],
                nothing,
                preprocessor_cache_mode,
            ),
            hash_key(
                &f,
                &[
                    "--cfg",
                    "feature=b",
                    "--emit",
                    "link",
                    "--cfg",
                    "feature=a",
                    "foo.rs",
                    "--out-dir",
                    "out",
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib"
                ],
                &[],
                nothing,
                preprocessor_cache_mode,
            )
        );
    }

    #[test]
    fn test_parse_unstable_profile_flag() {
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out",
            "-Zprofile"
        );

        assert_eq!(h.gcno, Some("foo.gcno".into()));

        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "-C",
            "extra-filename=-a1b6419f8321841f",
            "--out-dir",
            "/out",
            "-Zprofile"
        );

        assert_eq!(h.gcno, Some("foo-a1b6419f8321841f.gcno".into()));
    }

    #[test]
    fn test_parse_remap_path_prefix() {
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out",
            "--remap-path-prefix",
            "/home/test=~",
            "--remap-path-prefix",
            "/root=~"
        );
        assert!(h.arguments.contains(&Argument::WithValue(
            "--remap-path-prefix",
            ArgData::PassThrough(OsString::from("/home/test=~")),
            ArgDisposition::Separated
        )));
        assert!(h.arguments.contains(&Argument::WithValue(
            "--remap-path-prefix",
            ArgData::PassThrough(OsString::from("/root=~")),
            ArgDisposition::Separated
        )));
    }

    #[test]
    fn test_parse_target() {
        // Parse a --target argument that is a string (not a path to a .json file).
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out",
            "--target",
            "string"
        );
        assert!(h.arguments.contains(&Argument::WithValue(
            "--target",
            ArgData::Target(ArgTarget::Name("string".to_owned())),
            ArgDisposition::Separated
        )));
        assert!(h.target_json.is_none());

        // Parse a --target argument that is a path.
        let h = parses!(
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "./src/lib.rs",
            "--emit=dep-info,link",
            "--out-dir",
            "/out",
            "--target",
            "/path/to/target.json"
        );
        assert!(h.arguments.contains(&Argument::WithValue(
            "--target",
            ArgData::Target(ArgTarget::Path(PathBuf::from("/path/to/target.json"))),
            ArgDisposition::Separated
        )));
        assert_eq!(h.target_json, Some(PathBuf::from("/path/to/target.json")));
    }

    #[test]
    fn test_split_rust_response_file_args() {
        // Simple one arg per line.
        assert_eq!(
            ovec!["--emit", "link", "foo.rs"],
            split_rust_response_file_args("--emit\nlink\nfoo.rs\n")
        );
        // Lines are trimmed.
        assert_eq!(
            ovec!["--emit", "link", "foo.rs"],
            split_rust_response_file_args("  --emit  \n\tlink\n  foo.rs\n")
        );
        // Empty lines are skipped.
        assert_eq!(
            ovec!["--emit", "foo.rs"],
            split_rust_response_file_args("--emit\n\n\nfoo.rs\n")
        );
        // Empty input.
        assert!(split_rust_response_file_args("").is_empty());
        assert!(split_rust_response_file_args("\n\n  \n\t\n").is_empty());
        // Carriage returns are trimmed.
        assert_eq!(
            ovec!["--emit", "foo.rs"],
            split_rust_response_file_args("--emit\r\nfoo.rs\r\n")
        );
    }

    #[test]
    fn test_command_line_len() {
        let len = |args: &[&str]| {
            command_line_len(
                Path::new("rustc"),
                &args.iter().map(OsString::from).collect::<Vec<_>>(),
            )
        };
        // The executable alone: its own bytes, a separator and both quotes.
        assert_eq!(len(&[]), "rustc".len() + 3);
        // An argument adds its bytes, a separator and both quotes...
        assert_eq!(len(&["--crate-name"]), len(&[]) + "--crate-name".len() + 3);
        // ...and an escape for every byte Windows may have to escape.
        assert_eq!(len(&[r"a\b"]), len(&["axb"]) + 1);
        assert_eq!(len(&["a\"b"]), len(&["axb"]) + 1);
    }

    fn long_arguments() -> Vec<OsString> {
        (0..1000)
            .map(|i| OsString::from(format!("--cfg=feature=\"some-feature-{i}\"")))
            .collect()
    }

    #[test]
    fn test_arguments_for_spawn() {
        let rustc = Path::new("rustc");
        let short = ovec!["--emit", "link", "foo.rs"];
        let long = long_arguments();
        let spawn = |arguments: &[OsString], limit: Option<usize>| {
            arguments_for_spawn(rustc, arguments, limit).unwrap()
        };
        // Under the limit, and with no limit at all, the arguments are spawned as they are.
        let (arguments, file) = spawn(&short, Some(100));
        assert_eq!(arguments, short);
        assert!(file.is_none());
        let (arguments, file) = spawn(&long, None);
        assert_eq!(arguments, long);
        assert!(file.is_none());
        // Over the limit, rustc reads the same arguments back from one `@file`.
        assert!(command_line_len(rustc, &long) > 32_000);
        let (arguments, file) = spawn(&long, Some(32_000));
        let file = file.expect("the arguments went in a response file");
        assert_eq!(arguments.len(), 1);
        let path = arguments[0]
            .to_str()
            .unwrap()
            .strip_prefix('@')
            .expect("the argument names the response file")
            .to_owned();
        assert_eq!(Path::new(&path), file.path());
        let contents = fs::read_to_string(file.path()).unwrap();
        assert_eq!(split_rust_response_file_args(&contents), long);
        assert!(command_line_len(rustc, &arguments) <= 32_000);
    }

    /// An argument a response file would change leaves the command line as it is.
    #[test]
    fn test_arguments_for_spawn_keeps_arguments_a_response_file_would_change() {
        let rustc = Path::new("rustc");
        let long = long_arguments();
        let with = |arg: OsString| {
            let mut arguments = long.clone();
            arguments.push(arg.clone());
            let (spawned, file) = arguments_for_spawn(rustc, &arguments, Some(32_000)).unwrap();
            assert!(file.is_none(), "{arg:?} went in a response file");
            assert!(spawned == arguments, "{arg:?} was not spawned as it is");
        };
        // rustc splits on newlines, trims, skips empty lines and does not expand `@file`.
        with(OsString::from("--cfg=feature=\"a\nb\""));
        with(OsString::from("--cfg=feature=\"a\"\r"));
        with(OsString::from(" --cfg=feature=\"a\""));
        with(OsString::from("--cfg=feature=\"a\" "));
        with(OsString::from(""));
        with(OsString::from("@more-args"));
        // It reads the file as UTF-8.
        #[cfg(unix)]
        with({
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(vec![b'-', b'-', 0x80])
        });
        #[cfg(windows)]
        with({
            use std::os::windows::ffi::OsStringExt;
            OsString::from_wide(&[0x2d, 0x2d, 0xd800])
        });
        // The same arguments without the one that cannot be written do get a response file.
        let (_, file) = arguments_for_spawn(rustc, &long, Some(32_000)).unwrap();
        assert!(file.is_some());
    }

    /// A crate with a thousand features compiles through a response file that is deleted
    /// with the command.
    #[cfg(windows)]
    #[test]
    fn test_generate_compile_commands_response_file() {
        let f = TestFixture::new();
        let mut args: Vec<OsString> = ovec![
            "--emit",
            "link",
            "foo.rs",
            "--out-dir",
            "out",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib"
        ];
        let cfgs: Vec<String> = (0..1000)
            .map(|i| format!("feature=\"some-feature-{i}\""))
            .collect();
        for cfg in &cfgs {
            args.push(OsString::from("--cfg"));
            args.push(OsString::from(cfg));
        }
        let result = hash_result_with(&f, &args, &[], &[], nothing, MockStorage::new(None, false));
        let (command, _, _) = result
            .compilation
            .generate_compile_commands(&mut dist::PathTransformer::new(), false)
            .unwrap();
        let arguments = command.get_arguments();
        assert_eq!(
            arguments.len(),
            1,
            "spawned with one @file rather than {} arguments",
            arguments.len()
        );
        let path = PathBuf::from(
            arguments[0]
                .to_str()
                .unwrap()
                .strip_prefix('@')
                .expect("the argument names a response file"),
        );
        let read_back = split_rust_response_file_args(&fs::read_to_string(&path).unwrap());
        // What rustc reads is the command line that could not be spawned.
        assert!(command_line_len(Path::new("rustc"), &read_back) > 32_000);
        for cfg in &cfgs {
            assert!(
                read_back.contains(&OsString::from(cfg)),
                "the compile asked for --cfg {cfg}"
            );
        }
        assert!(read_back.contains(&OsString::from("foo.rs")));
        assert!(read_back.contains(&OsString::from("foo")));
        // The file lives as long as the command that names it, and no longer.
        drop(command);
        assert!(!path.exists());
    }

    #[test]
    fn test_parse_arguments_response_file() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        File::create(td.path().join("args"))
            .unwrap()
            .write_all(b"--emit\nlink,dep-info\nfoo.rs\n--out-dir\nout\n--crate-name\nfoo\n--crate-type\nlib\n")
            .unwrap();
        let arg = format!("@{}", td.path().join("args").display());
        let args: Vec<OsString> = vec![OsString::from(arg)];
        let result = parse_arguments(&args, td.path(), &[], TEST_HOST);
        let parsed = match result {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(parsed.output_dir.to_str(), Some("out"));
        assert!(parsed.dep_info.is_some());
        assert!(parsed.externs.is_empty());
    }

    #[test]
    fn test_parse_arguments_split_option_at_file() {
        let parse = |arg: &str| {
            let args = ovec![
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "--emit",
                "link",
                "--out-dir",
                "out",
                arg,
                "foo.rs"
            ];
            parse_arguments(&args, Path::new("."), &[], TEST_HOST)
        };
        for arg in [
            "--diagnostic-width=@args",
            "--out-dir=@args",
            "--check-cfg=@args",
            "-l@args",
        ] {
            assert_eq!(
                CompilerArguments::CannotCache("@", None),
                parse(arg),
                "{arg}"
            );
        }
        // `-L@args` is emitted as `-L all=@args`, which rustc does not expand.
        assert!(matches!(parse("-L@args"), CompilerArguments::Ok(_)));
    }

    #[test]
    fn test_parse_arguments_response_file_missing() {
        // When the @file cannot be read, the raw @-arg passes through.
        // Without other required flags it becomes the input file, leading
        // to missing --out-dir / --emit etc.
        let cwd = Path::new("/nonexistent");
        let args: Vec<OsString> = vec![OsString::from("@missing_file")];
        let result = parse_arguments(&args, cwd, &[], TEST_HOST);
        assert!(matches!(result, CompilerArguments::CannotCache(..)));
    }

    #[test]
    fn test_is_rmeta_artifact_notification() {
        // rmeta notification
        assert!(is_rmeta_artifact_notification(
            br#"{"artifact":"/t/deps/libdep-1234.rmeta","emit":"metadata"}"#
        ));
        assert!(is_rmeta_artifact_notification(
            b"{\"artifact\":\"/t/deps/libdep-1234.rmeta\",\"emit\":\"metadata\"}\n"
        ));
        // Paths with JSON escapes: Windows separators, or an escaped quote.
        assert!(is_rmeta_artifact_notification(
            br#"{"artifact":"C:\\t\\deps\\libdep-1234.rmeta","emit":"metadata"}"#
        ));
        assert!(is_rmeta_artifact_notification(
            br#"{"artifact":"/t/de\"ps/libdep-1234.rmeta","emit":"metadata"}"#
        ));

        // not rmeta notification
        assert!(!is_rmeta_artifact_notification(
            br#"{"artifact":"/t/deps/libdep-1234.rlib","emit":"link"}"#
        ));
        assert!(!is_rmeta_artifact_notification(
            br#"{"artifact":"/t/deps/dep-1234.d","emit":"dep-info"}"#
        ));
        assert!(!is_rmeta_artifact_notification(
            br#"{"$message_type":"diagnostic","message":"unused variable","level":"warning"}"#
        ));
        assert!(!is_rmeta_artifact_notification(b"not json\n"));
        assert!(!is_rmeta_artifact_notification(b""));
    }

    #[cfg(feature = "dist-client")]
    #[test]
    fn test_write_inputs_parent_dir_components() {
        use crate::dist::pkg::InputsPackager;

        let tempdir = tempfile::Builder::new()
            .prefix("sccache_test")
            .tempdir()
            .unwrap();
        let root = tempdir.path();

        fs::create_dir_all(root.join("sysdeps/nptl/bits")).unwrap();
        fs::create_dir_all(root.join("sysdeps/nptl/bits-other")).unwrap();
        fs::create_dir_all(root.join("sysdeps/x86/nptl/bits")).unwrap();
        fs::create_dir_all(root.join("src/sub")).unwrap();
        fs::create_dir_all(root.join("deps/empty_link_sub")).unwrap();
        fs::write(root.join("sysdeps/nptl/mod.rs"), b"mod struct_mutex;\n").unwrap();
        fs::write(
            root.join("sysdeps/nptl/bits-other/sibling.rs"),
            b"pub struct Sibling;\n",
        )
        .unwrap();
        fs::write(
            root.join("sysdeps/x86/nptl/bits/struct_mutex.rs"),
            b"pub struct Mutex;\n",
        )
        .unwrap();
        fs::write(
            root.join("sysdeps/x86/nptl/bits/cond.rs"),
            b"pub struct Cond;\n",
        )
        .unwrap();
        fs::write(root.join("src/sub/helper.rs"), b"pub fn h() {}\n").unwrap();
        fs::write(root.join("src/lib.rs"), b"mod sub;\n").unwrap();

        let packager = RustInputsPackager {
            env_vars: vec![],
            crate_link_paths: vec![root.join("deps/empty_link_sub/..")],
            crate_types: CrateTypes {
                rlib: true,
                staticlib: false,
                proc_macro: false,
            },
            inputs: vec![
                root.join("sysdeps/nptl/mod.rs"),
                root.join("sysdeps/nptl/bits-other/sibling.rs"),
                root.join("sysdeps/nptl/bits/../../x86/nptl/bits/struct_mutex.rs"),
                root.join("sysdeps/nptl/bits/../../x86/nptl/bits/cond.rs"),
                root.join("src/sub/helper.rs"),
                root.join("src/sub/../lib.rs"),
            ],
            path_transformer: dist::PathTransformer::new(),
            rlib_dep_reader: None,
        };

        let mut tar_bytes = vec![];
        Box::new(packager).write_inputs(&mut tar_bytes).unwrap();

        let mut pt = dist::PathTransformer::new();
        let mut dist_rel =
            |rel: &str| PathBuf::from(pt.as_dist(&root.join(rel)).unwrap().trim_start_matches('/'));
        let bits_dir = dist_rel("sysdeps/nptl/bits");
        let link_sub_dir = dist_rel("deps/empty_link_sub");
        let nptl_dir = dist_rel("sysdeps/nptl");
        let sub_dir = dist_rel("src/sub");

        let mut entries = vec![];
        for entry in tar::Archive::new(tar_bytes.as_slice()).entries().unwrap() {
            let entry = entry.unwrap();
            let header = entry.header();
            entries.push((
                entry.path().unwrap().into_owned(),
                header.entry_type(),
                header.mode().unwrap(),
            ));
        }

        let dir_paths: Vec<_> = entries
            .iter()
            .filter(|(_, kind, _)| *kind == tar::EntryType::Directory)
            .map(|(p, _, mode)| {
                assert_eq!(mode & 0o700, 0o700);
                p.clone()
            })
            .collect();
        assert_eq!(
            dir_paths,
            vec![
                link_sub_dir.clone(),
                sub_dir.clone(),
                nptl_dir.clone(),
                bits_dir.clone(),
            ]
        );

        let unpack_dir = tempfile::Builder::new()
            .prefix("sccache_unpack")
            .tempdir()
            .unwrap();
        tar::Archive::new(tar_bytes.as_slice())
            .unpack(unpack_dir.path())
            .unwrap();

        assert!(unpack_dir.path().join(&bits_dir).is_dir());
        assert!(unpack_dir.path().join(&link_sub_dir).is_dir());
        let unsimplified = unpack_dir
            .path()
            .join(&nptl_dir)
            .join("bits/../../x86/nptl/bits/struct_mutex.rs");
        assert_eq!(
            fs::read_to_string(unsimplified).unwrap(),
            "pub struct Mutex;\n"
        );
    }
}
