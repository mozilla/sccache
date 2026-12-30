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

use crate::compiler::args::*;
use crate::compiler::c::{ArtifactDescriptor, CCompilerImpl, CCompilerKind, ParsedArguments};
use crate::compiler::preprocessor_cache::file_digest;
use crate::compiler::response_file::{
    COMMAND_LINE_LIMIT, WithResponseFile, arguments_for_spawn_with,
};
use crate::compiler::{
    CCompileCommand, Cacheable, ColorMode, CompileCommand, CompileCommandImpl, CompilerArguments,
    Language, SingleCompileCommand, clang, gcc, write_temp_file,
};
use crate::config::{PreprocessorCacheModeConfig, parse_bool};
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::{
    Digest, OsStrExt, TimeMacroFinder, encode_path, env_var_name_matches, hash_all,
    run_input_output,
};
use crate::{counted_array, dist, server};
use async_trait::async_trait;
use fs::File;
use fs_err as fs;
use log::Level::Debug;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{LazyLock, Mutex};

use crate::errors::*;

/// A struct on which to implement `CCompilerImpl`.
///
/// Needs a little bit of state just to persist `includes_prefix`.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Msvc {
    /// The prefix used in the output of `-showIncludes`.
    pub includes_prefix: String,
    pub is_clang: bool,
    pub version: Option<String>,
    /// Whether it has `/sourceDependencies`, which came with Visual Studio 2019 16.7.
    pub has_source_dependencies: bool,
}

#[async_trait]
impl CCompilerImpl for Msvc {
    fn kind(&self) -> CCompilerKind {
        CCompilerKind::Msvc
    }
    fn plusplus(&self) -> bool {
        false
    }
    fn version(&self) -> Option<String> {
        self.version.clone()
    }
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments> {
        let Ok(prefix) = cl_env_args(env_vars, "CL") else {
            return CompilerArguments::CannotCache("CL environment variable value broken", None);
        };
        let Ok(suffix) = cl_env_args(env_vars, "_CL_") else {
            return CompilerArguments::CannotCache("_CL_ environment variable value broken", None);
        };
        let mut combined = prefix;
        combined.extend_from_slice(arguments);
        combined.extend(suffix);
        let parsed = parse_arguments(&combined, cwd, self.is_clang);
        if let CompilerArguments::Ok(parsed_args) = &parsed
            && let Some(pch) = &parsed_args.msvc_pch
        {
            if self.depend_mode_arg(parsed_args, env_vars, cwd).is_none() {
                cannot_cache!("precompiled header without depend mode");
            }
            // For cl.exe to report.
            if !parsed_args.outputs.contains_key("pch") && !pch.exists() {
                cannot_cache!("missing precompiled header");
            }
        }
        parsed
    }

    #[allow(clippy::too_many_arguments)]
    async fn preprocess<T>(
        &self,
        creator: &T,
        executable: &Path,
        parsed_args: &ParsedArguments,
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
        may_dist: bool,
        rewrite_includes_only: bool,
        preprocessor_cache_mode: bool,
    ) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        preprocess(
            creator,
            executable,
            parsed_args,
            cwd,
            env_vars,
            may_dist,
            &self.includes_prefix,
            rewrite_includes_only,
            preprocessor_cache_mode,
            self.is_clang,
        )
        .await
    }

    async fn extra_hashes(
        &self,
        parsed_args: &ParsedArguments,
        pool: &tokio::runtime::Handle,
    ) -> Result<Vec<String>> {
        let mut files = parsed_args.extra_hash_files.clone();
        let Some(used_pch) = used_pch(parsed_args).map(Path::to_owned) else {
            return hash_all(&files, pool).await;
        };
        files.retain(|file| *file != used_pch);
        let mut hashes = hash_all(&files, pool).await?;
        // The compiles of a target share one, which is often over 100 MiB.
        let (digest, _) = pool
            .spawn_blocking(move || file_digest(&used_pch, None))
            .await??;
        hashes.push(digest);
        Ok(hashes)
    }

    fn include_paths(
        &self,
        parsed_args: &ParsedArguments,
        env_vars: &[(OsString, OsString)],
    ) -> Vec<PathBuf> {
        include_paths(parsed_args, env_vars)
    }

    fn depend_mode_arg(
        &self,
        parsed_args: &ParsedArguments,
        env_vars: &[(OsString, OsString)],
        cwd: &Path,
    ) -> Option<(OsString, PathBuf)> {
        let is_on = env_vars.iter().any(|(key, value)| {
            key == "SCCACHE_DEPEND" && value.to_str().and_then(parse_bool) == Some(true)
        });
        // Managed code refers to more than headers.
        let is_managed = parsed_args.common_args.iter().any(|arg| {
            let arg = arg.to_string_lossy();
            let arg = arg.trim_start_matches(['-', '/']);
            arg == "ZW" || arg.starts_with("clr")
        });
        if !is_on
            || self.is_clang
            || is_managed
            || parsed_args.too_hard_for_preprocessor_cache_mode.is_some()
            || has_time_macro(&parsed_args.preprocessor_args)
        {
            return None;
        }
        let report = depend_mode_report(parsed_args)?;
        // cl.exe fails if it cannot write it.
        const MAX_PATH: usize = 260;
        if cwd.join(&report).as_os_str().len() >= MAX_PATH {
            return None;
        }
        if !self.has_source_dependencies {
            return Some((SHOW_INCLUDES.into(), report));
        }
        let mut arg = OsString::from("-sourceDependencies");
        arg.push(&report);
        Some((arg, report))
    }

    fn included_files(
        &self,
        report: &Path,
        parsed_args: &ParsedArguments,
        config: PreprocessorCacheModeConfig,
    ) -> Result<Vec<PathBuf>> {
        let used_pch = used_pch(parsed_args);
        if !config.ignore_time_macros
            && let Some(pch) = used_pch
            && has_time_macro_in_pch(pch)?
        {
            bail!("a macro in {} may use a time macro", pch.display());
        }
        let report = fs::read(report)?;
        if self.has_source_dependencies {
            included_files(&report, used_pch)
        } else {
            shown_includes(&report, &self.includes_prefix)
        }
    }

    fn cached_stdout(
        &self,
        parsed_args: &ParsedArguments,
        stdout: Vec<u8>,
        preprocessor_stderr: &[u8],
    ) -> Vec<u8> {
        if !parsed_args.msvc_show_includes {
            return stdout;
        }
        // Include paths are not part of the cache key, so the entry may come
        // from a compile in another directory. Report the includes that this
        // compile's own preprocessor run found instead of the stored ones.
        replace_show_includes(&stdout, preprocessor_stderr, &self.includes_prefix)
    }

    fn generate_compile_commands<T>(
        &self,
        path_transformer: &mut dist::PathTransformer,
        executable: &Path,
        parsed_args: &ParsedArguments,
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
        _rewrite_includes_only: bool,
    ) -> Result<(
        Box<dyn CompileCommand<T>>,
        Option<dist::CompileCommand>,
        Cacheable,
    )>
    where
        T: CommandCreatorSync,
    {
        let (mut command, dist_command, cacheable) =
            generate_compile_commands(path_transformer, executable, parsed_args, cwd, env_vars)?;
        let (arguments, response_file) = arguments_for_spawn_with(
            executable,
            &command.arguments,
            COMMAND_LINE_LIMIT,
            response_file_contents,
        )?;
        command.arguments = arguments;
        let command = WithResponseFile {
            inner: command,
            _response_file: response_file,
        };
        let command = match depend_mode_report(parsed_args) {
            Some(report) if parsed_args.unhashed_args.iter().any(|a| a == SHOW_INCLUDES) => {
                CCompileCommand::new(ShowIncludesCommand {
                    command,
                    includes_prefix: self.includes_prefix.clone(),
                    report: cwd.join(report),
                    is_shown: parsed_args.msvc_show_includes,
                })
            }
            _ => CCompileCommand::new(command),
        };
        Ok((command, dist_command, cacheable))
    }
}

const SHOW_INCLUDES: &str = "-showIncludes";

/// Where depend mode has the included files written to. Not a temporary file, as /Z7
/// puts the arguments in the object.
fn depend_mode_report(parsed_args: &ParsedArguments) -> Option<PathBuf> {
    let mut report = parsed_args
        .outputs
        .get("obj")?
        .path
        .clone()
        .into_os_string();
    report.push(".sccache");
    Some(report.into())
}

/// A compile with [`SHOW_INCLUDES`], which writes what that prints to `report`.
struct ShowIncludesCommand<C> {
    command: C,
    includes_prefix: String,
    report: PathBuf,
    /// Whether the user wants to see it too.
    is_shown: bool,
}

#[async_trait]
impl<C: CompileCommandImpl> CompileCommandImpl for ShowIncludesCommand<C> {
    fn get_executable(&self) -> PathBuf {
        self.command.get_executable()
    }
    fn get_arguments(&self) -> Vec<OsString> {
        self.command.get_arguments()
    }
    fn get_env_vars(&self) -> Vec<(OsString, OsString)> {
        self.command.get_env_vars()
    }
    fn get_cwd(&self) -> PathBuf {
        self.command.get_cwd()
    }

    async fn execute<T>(
        &self,
        service: &server::SccacheService<T>,
        creator: &T,
    ) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        let (succeeded, mut output) = match self.command.execute(service, creator).await {
            Ok(output) => {
                fs::write(&self.report, &output.stdout)?;
                (true, output)
            }
            Err(e) => (false, e.downcast::<ProcessError>()?.0),
        };
        if !self.is_shown {
            output.stdout = replace_show_includes(&output.stdout, b"", &self.includes_prefix);
        }
        if !succeeded {
            bail!(ProcessError(output));
        }
        Ok(output)
    }
}

#[cfg(not(windows))]
fn from_local_codepage(multi_byte_str: &[u8]) -> io::Result<String> {
    String::from_utf8(multi_byte_str.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

#[cfg(windows)]
pub fn from_local_codepage(multi_byte_str: &[u8]) -> io::Result<String> {
    use windows_sys::Win32::Globalization::{CP_OEMCP, MB_ERR_INVALID_CHARS, MultiByteToWideChar};

    let codepage = CP_OEMCP;
    let flags = MB_ERR_INVALID_CHARS;

    // Empty string
    if multi_byte_str.is_empty() {
        return Ok(String::new());
    }
    // SAFETY: the input pointer and length come from a live slice, the output
    // buffer has the capacity the first call reported, and `set_len` only
    // covers the characters MultiByteToWideChar says it wrote.
    unsafe {
        // Get length of UTF-16 string
        let len = MultiByteToWideChar(
            codepage,
            flags,
            multi_byte_str.as_ptr().cast(),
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
                multi_byte_str.as_ptr().cast(),
                multi_byte_str.len() as i32,
                wstr.as_mut_ptr().cast(),
                len,
            );
            if len > 0 {
                // wstr's contents have now been initialized
                wstr.set_len(len as usize);
                return String::from_utf16(&wstr[0..(len as usize)])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
            }
        }
        Err(io::Error::last_os_error())
    }
}

/// Detect the prefix included in the output of MSVC's -showIncludes output.
pub async fn detect_showincludes_prefix<T>(
    creator: &T,
    exe: &OsStr,
    is_clang: bool,
    env: Vec<(OsString, OsString)>,
    pool: &tokio::runtime::Handle,
) -> Result<String>
where
    T: CommandCreatorSync,
{
    let (tempdir, input) =
        write_temp_file(pool, "test.c".as_ref(), b"#include \"test.h\"\n".to_vec()).await?;

    let exe = exe.to_os_string();
    let mut creator = creator.clone();
    let pool = pool.clone();

    let header = tempdir.path().join("test.h");
    let tempdir = pool
        .spawn_blocking(move || {
            let mut file = File::create(&header)?;
            file.write_all(b"/* empty */\n")?;
            Ok::<_, std::io::Error>(tempdir)
        })
        .await?
        .context("Failed to write temporary file")?;

    let mut cmd = creator.new_command_sync(&exe);
    // clang.exe on Windows reports the same set of built-in preprocessor defines as clang-cl,
    // but it doesn't accept MSVC commandline arguments unless you pass --driver-mode=cl.
    // clang-cl.exe will accept this argument as well, so always add it in this case.
    if is_clang {
        cmd.arg("--driver-mode=cl");
    }
    cmd.args(&["-nologo", "-showIncludes", "-c", "-Fonul", "-I.", "-E"])
        .arg(&input)
        .current_dir(tempdir.path());
    for (k, v) in env {
        cmd.env(k, v);
    }
    trace!("detect_showincludes_prefix: {:?}", cmd);

    let output = run_input_output(cmd, None).await?;

    if !output.status.success() {
        warn!(
            "Failed to detect showIncludes prefix (status: {:?})",
            output.status.code().unwrap_or(-1)
        );
    }

    let process::Output {
        stderr: stderr_bytes,
        ..
    } = output;
    let preprocessor_output = from_local_codepage(&stderr_bytes)
        .context("Failed to convert compiler stderr while detecting showIncludes prefix")?;

    for line in preprocessor_output.lines() {
        if !line.ends_with("test.h") {
            continue;
        }
        for (i, c) in line.char_indices().rev() {
            if c != ' ' {
                continue;
            }
            let path = tempdir.path().join(&line[i + 1..]);
            // See if the rest of this line is a full pathname.
            if path.exists() {
                // Everything from the beginning of the line
                // to this index is the prefix.
                return Ok(line[..=i].to_owned());
            }
        }
    }
    drop(tempdir);

    debug!(
        "failed to detect showIncludes prefix with output: {}",
        preprocessor_output
    );

    bail!("Failed to detect showIncludes prefix")
}

/// Where headers are looked for, and the files that `/FI` includes.
fn include_paths(parsed_args: &ParsedArguments, env_vars: &[(OsString, OsString)]) -> Vec<PathBuf> {
    let mut paths = vec![];
    let mut args = parsed_args
        .preprocessor_args
        .iter()
        .chain(&parsed_args.common_args)
        .filter_map(|arg| arg.to_str())
        .filter(|arg| *arg != "-Xclang")
        .map(|arg| arg.strip_prefix("-clang:").unwrap_or(arg));
    let flags = [
        "external:I",
        "imsvc",
        "winsysroot",
        "winsdkdir",
        "vctoolsdir",
        "FI",
        "I",
        // Of clang-cl, most of them with `/clang:` or `-Xclang`.
        "isystem",
        "idirafter",
        "iquote",
        "include",
        "-include-directory=",
        "-include-directory",
        "-sysroot=",
        "resource-dir=",
    ];
    let mut vars = vec!["INCLUDE", "EXTERNAL_INCLUDE"];
    while let Some(arg) = args.next() {
        let Some(arg) = arg.strip_prefix(['-', '/']) else {
            // The value of a flag that is not listed, which can be a path.
            paths.push(arg.into());
            continue;
        };
        if let Some(path) = flags.iter().find_map(|flag| arg.strip_prefix(flag)) {
            if path.is_empty() {
                paths.extend(args.next().map(PathBuf::from));
            } else {
                paths.push(path.into());
            }
        } else if let Some(var) = arg.strip_prefix("external:env:") {
            vars.push(var);
        }
    }
    for (var, dirs) in env_vars {
        let is_one_of = |names: &[&str]| names.iter().any(|name| env_var_name_matches(var, name));
        if is_one_of(&vars) {
            // Not split_paths(), as clang-cl does not split these on `:` on Linux either.
            paths.extend(dirs.to_string_lossy().split(';').map(PathBuf::from));
        } else if is_one_of(&["CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"]) {
            // Only clang-cl reads them.
            paths.extend(std::env::split_paths(dirs));
        }
    }
    paths.retain(|path| !path.as_os_str().is_empty());
    paths
}

/// Whether a macro defined in `args` expands to the time of the compile, which neither
/// they nor the included files show.
fn has_time_macro(args: &[OsString]) -> bool {
    args.iter().any(|arg| {
        let mut finder = TimeMacroFinder::new();
        finder.find_time_macros(arg.as_encoded_bytes());
        finder.found_time_macros()
    })
}

/// Whether a macro in a precompiled header can expand to the time of the compile that
/// uses it, which the source file does not show.
fn has_time_macro_in_pch(path: &Path) -> Result<bool> {
    /// The answers by the digest of the file, which takes long to search.
    static KNOWN: LazyLock<Mutex<HashMap<String, bool>>> = LazyLock::new(Default::default);
    let (digest, _) = file_digest(path, None)?;
    if let Some(known) = KNOWN.lock().unwrap().get(&digest) {
        return Ok(*known);
    }
    let file = fs::File::open(path)?;
    // SAFETY: the mapping is read-only, and Windows does not let anyone truncate a
    // mapped file.
    let pch = unsafe { memmap2::Mmap::map(&file)? };
    // cl.exe 14.42 to 14.51 writes the names once, among those of the predefined
    // macros, and keeps the macros that a header defines as text. If another version
    // does not, a single name can be the one in a header.
    let found = ["__DATE__", "__TIME__", "__TIMESTAMP__"]
        .iter()
        .any(|name| memchr::memmem::find_iter(&pch, name).take(2).count() != 1);
    // Not `digest`, as the file can have changed since.
    let digest = Digest::reader_sync(&*pch)?;
    KNOWN.lock().unwrap().insert(digest, found);
    Ok(found)
}

/// The precompiled header that the compile reads.
fn used_pch(parsed_args: &ParsedArguments) -> Option<&Path> {
    parsed_args
        .msvc_pch
        .as_deref()
        .filter(|_| !parsed_args.outputs.contains_key("pch"))
}

/// The headers named in what `/sourceDependencies` wrote. Those in the precompiled
/// header `used_pch` are not.
fn included_files(report: &[u8], used_pch: Option<&Path>) -> Result<Vec<PathBuf>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Report {
        data: Data,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Data {
        includes: Vec<PathBuf>,
        #[serde(default, rename = "PCH")]
        pch: String,
        /// Modules, for example. Not all versions have the same.
        #[serde(flatten)]
        others: HashMap<String, Value>,
    }

    let Data {
        includes,
        pch,
        others,
    } = serde_json::from_slice::<Report>(report)?.data;
    let is_expected = match used_pch {
        Some(used_pch) => used_pch.canonicalize()? == Path::new(&pch).canonicalize()?,
        None => pch.is_empty(),
    };
    if !is_expected {
        bail!("used the precompiled header {pch:?} instead of {used_pch:?}");
    }
    if let Some((name, value)) = others
        .iter()
        .find(|(name, value)| *name != "Source" && **value != json!("") && **value != json!([]))
    {
        bail!("cannot tell when {name} {value} changes");
    }
    check_type_libraries(&includes)?;
    Ok(includes)
}

/// Fails if one of `includes` was generated from a type library, which `cl.exe` does
/// not always name.
fn check_type_libraries(includes: &[PathBuf]) -> Result<()> {
    if let Some(header) = includes.iter().find(|path| {
        path.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tlh") || ext.eq_ignore_ascii_case("tli"))
    }) {
        bail!("{} comes from a type library", header.display());
    }
    Ok(())
}

/// The headers named in `stdout`, which `/showIncludes` printed.
fn shown_includes(stdout: &[u8], includes_prefix: &str) -> Result<Vec<PathBuf>> {
    let stdout = from_local_codepage(stdout)?;
    let includes: Vec<_> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix(includes_prefix))
        // Indented by how deep the #include is.
        .map(|path| PathBuf::from(path.trim()))
        .collect();
    // The prefix is translated, and the language can have changed since it was
    // detected. The name of the source file is always there.
    if includes.is_empty() && stdout.lines().count() > 1 {
        bail!("cannot tell the included files from other output");
    }
    check_type_libraries(&includes)?;
    Ok(includes)
}

fn replace_show_includes(
    stdout: &[u8],
    preprocessor_stderr: &[u8],
    includes_prefix: &str,
) -> Vec<u8> {
    let is_include =
        |line: &[u8]| from_local_codepage(line).is_ok_and(|line| line.starts_with(includes_prefix));

    let current_includes = preprocessor_stderr
        .split_inclusive(|&b| b == b'\n')
        .filter(|line| is_include(line));

    let mut lines = stdout.split_inclusive(|&b| b == b'\n').collect::<Vec<_>>();
    // cl.exe echoes the source file name before the includes, both when
    // compiling and when preprocessing. clang-cl does not.
    let position = lines
        .iter()
        .position(|line| is_include(line))
        .unwrap_or_else(|| {
            let first_stderr_line = preprocessor_stderr.split_inclusive(|&b| b == b'\n').next();
            usize::from(!lines.is_empty() && lines.first() == first_stderr_line.as_ref())
        });
    lines.retain(|line| !is_include(line));
    lines.splice(position..position, current_includes);
    lines.concat()
}

ArgData! {
    TooHardFlag,
    TooHard(OsString),
    TooHardPath(PathBuf),
    PreprocessorArgument(OsString),
    PreprocessorArgumentPath(PathBuf),
    SuppressCompilation,
    DoCompilation,
    ShowIncludes,
    Output(PathBuf),
    DepFile(PathBuf),
    ProgramDatabase(PathBuf),
    PchFile(PathBuf),
    PchCreate(OsString),
    PchUse(OsString),
    PchDisable,
    DebugInfo,
    DebugInfoInObject,
    PassThrough, // Miscellaneous flags that don't prevent caching.
    PassThroughWithPath(PathBuf), // As above, recognised by prefix.
    PassThroughWithSuffix(OsString), // As above, recognised by prefix.
    Ignore, // The flag is not passed to the compiler.
    IgnoreWithSuffix(OsString), // As above, recognized by prefix.
    ExtraHashFile(PathBuf),
    XClang(OsString), // -Xclang ...
    Clang(OsString), // -clang:...
    ExternalIncludePath(PathBuf),
    CInput(PathBuf), // /Tc
    CxxInput(PathBuf), // /Tp
    ClangModuleFile(OsString),
    ClangModuleOutput(OsString),
    ClangLanguage(OsString),
    ClangProfileGenerate(OsString),
    ClangProfileUse(PathBuf),
}

use self::ArgData::*;

macro_rules! msvc_args {
    (static ARGS: [$t:ty; _] = [$($macro:ident ! ($($v:tt)*),)*]) => {
        counted_array!(static ARGS: [$t; _] = [$(msvc_args!(@one "-", $macro!($($v)*)),)*]);
        counted_array!(static SLASH_ARGS: [$t; _] = [$(msvc_args!(@one "/", $macro!($($v)*)),)*]);
    };
    (@one $prefix:expr, msvc_take_arg!($s:expr, $($t:tt)*)) => {
        take_arg!(concat!($prefix, $s), $($t)+)
    };
    (@one $prefix:expr, msvc_flag!($s:expr, $($t:tt)+)) => {
        flag!(concat!($prefix, $s), $($t)+)
    };
    (@one $prefix:expr, $other:expr) => { $other };
}

// Reference:
// https://docs.microsoft.com/en-us/cpp/build/reference/compiler-options-listed-alphabetically?view=vs-2019
msvc_args!(static ARGS: [ArgInfo<ArgData>; _] = [
    msvc_flag!("?", SuppressCompilation),
    msvc_flag!("Brepro", PassThrough),
    msvc_flag!("C", PassThrough), // Ignored unless a preprocess-only flag is specified.
    msvc_take_arg!("D", OsString, CanBeSeparated, PreprocessorArgument),
    msvc_flag!("E", SuppressCompilation),
    msvc_take_arg!("EH", OsString, Concatenated, PassThroughWithSuffix), // /EH[acsr\-]+ - TODO: use a regex?
    msvc_flag!("EP", SuppressCompilation),
    msvc_take_arg!("F", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("FA", OsString, Concatenated, TooHard),
    msvc_flag!("FC", PassThrough), // Use absolute paths in error messages, does not affect caching, only the debug output of the build
    msvc_take_arg!("FI", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    msvc_take_arg!("FR", PathBuf, Concatenated, TooHardPath),
    msvc_flag!("FS", Ignore),
    msvc_take_arg!("FU", PathBuf, CanBeSeparated, TooHardPath),
    msvc_take_arg!("Fa", PathBuf, Concatenated, TooHardPath),
    msvc_take_arg!("Fd", PathBuf, Concatenated, ProgramDatabase),
    msvc_take_arg!("Fe", PathBuf, Concatenated, TooHardPath),
    msvc_take_arg!("Fi", PathBuf, Concatenated, TooHardPath),
    msvc_take_arg!("Fm", PathBuf, Concatenated, PassThroughWithPath), // No effect if /c is specified.
    msvc_take_arg!("Fo", PathBuf, Concatenated, Output),
    msvc_take_arg!("Fp", PathBuf, Concatenated, PchFile), // allows users to specify the name for a PCH (when using /Yu or /Yc)
    msvc_take_arg!("Fr", PathBuf, Concatenated, TooHardPath),
    msvc_take_arg!("Ft", PathBuf, Concatenated, TooHardPath), // #import include paths - not yet supported.
    msvc_flag!("Fx", TooHardFlag),
    msvc_flag!("GA", PassThrough),
    msvc_flag!("GF", PassThrough),
    msvc_flag!("GH", PassThrough),
    msvc_flag!("GL", PassThrough),
    msvc_flag!("GL-", PassThrough),
    msvc_flag!("GR", PassThrough),
    msvc_flag!("GR-", PassThrough),
    msvc_flag!("GS", PassThrough),
    msvc_flag!("GS-", PassThrough),
    msvc_flag!("GT", PassThrough),
    msvc_flag!("GX", PassThrough),
    msvc_flag!("GX-", PassThrough),
    msvc_flag!("GZ", PassThrough),
    msvc_flag!("Gd", PassThrough),
    msvc_flag!("Ge", PassThrough),
    msvc_flag!("Gh", PassThrough),
    msvc_flag!("Gm", TooHardFlag), // enable minimal rebuild, we do not support this
    msvc_flag!("Gm-", PassThrough), // disable minimal rebuild; we prefer no minimal rebuild, so marking it as disabled is fine
    msvc_flag!("Gr", PassThrough),
    msvc_take_arg!("Gs", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("Gu", PassThrough),
    msvc_flag!("Gu-", PassThrough),
    msvc_flag!("Gv", PassThrough),
    msvc_flag!("Gw", PassThrough),
    msvc_flag!("Gw-", PassThrough),
    msvc_flag!("Gy", PassThrough),
    msvc_flag!("Gy-", PassThrough),
    msvc_flag!("Gz", PassThrough),
    msvc_take_arg!("H", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("HELP", SuppressCompilation),
    msvc_take_arg!("I", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    msvc_flag!("J", PassThrough),
    msvc_flag!("JMC", PassThrough),
    msvc_flag!("JMC-", PassThrough),
    msvc_flag!("LD", PassThrough),
    msvc_flag!("LDd", PassThrough),
    msvc_flag!("LN", PassThrough),
    msvc_flag!("MD", PassThrough),
    msvc_flag!("MDd", PassThrough),
    msvc_take_arg!("MP", OsString, Concatenated, IgnoreWithSuffix),
    msvc_flag!("MT", PassThrough),
    msvc_flag!("MTd", PassThrough),
    msvc_flag!("O1", PassThrough),
    msvc_flag!("O2", PassThrough),
    msvc_flag!("Ob0", PassThrough),
    msvc_flag!("Ob1", PassThrough),
    msvc_flag!("Ob2", PassThrough),
    msvc_flag!("Ob3", PassThrough),
    msvc_flag!("Od", PassThrough),
    msvc_flag!("Og", PassThrough),
    msvc_flag!("Oi", PassThrough),
    msvc_flag!("Oi-", PassThrough),
    msvc_flag!("Os", PassThrough),
    msvc_flag!("Ot", PassThrough),
    msvc_flag!("Ox", PassThrough),
    msvc_flag!("Oy", PassThrough),
    msvc_flag!("Oy-", PassThrough),
    msvc_flag!("P", SuppressCompilation),
    msvc_flag!("PD", PassThrough),
    msvc_flag!("PH", PassThrough),
    msvc_flag!("QIfist", PassThrough),
    msvc_flag!("QIntel-jcc-erratum", PassThrough),
    msvc_flag!("Qfast_transcendentals", PassThrough),
    msvc_flag!("Qimprecise_fwaits", PassThrough),
    msvc_flag!("Qpar", PassThrough),
    msvc_flag!("Qpar-", PassThrough),
    msvc_flag!("Qpar-report:1", PassThrough),
    msvc_flag!("Qpar-report:2", PassThrough),
    msvc_flag!("Qsafe_fp_loads", PassThrough),
    msvc_flag!("Qspectre", PassThrough),
    msvc_flag!("Qspectre-", PassThrough),
    msvc_flag!("Qspectre-load", PassThrough),
    msvc_flag!("Qspectre-load-cf", PassThrough),
    msvc_flag!("Qvec-report:1", PassThrough),
    msvc_flag!("Qvec-report:2", PassThrough),
    msvc_take_arg!("RTC", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("TC", PassThrough), // TODO: disable explicit language check, hope for the best for now?
    msvc_flag!("TP", PassThrough), // As above.
    msvc_take_arg!("Tc", PathBuf, CanBeSeparated, CInput),
    msvc_take_arg!("Tp", PathBuf, CanBeSeparated, CxxInput),
    msvc_take_arg!("U", OsString, Concatenated, PreprocessorArgument),
    msvc_take_arg!("V", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("W0", PassThrough),
    msvc_flag!("W1", PassThrough),
    msvc_flag!("W2", PassThrough),
    msvc_flag!("W3", PassThrough),
    msvc_flag!("W4", PassThrough),
    msvc_flag!("WL", PassThrough),
    msvc_flag!("WX", PassThrough),
    msvc_flag!("WX-", PassThrough),
    msvc_flag!("Wall", PassThrough),
    msvc_take_arg!("Wv:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("X", PassThrough),
    msvc_take_arg!("Xclang", OsString, Separated, XClang),
    msvc_flag!("Y-", PchDisable), // Disable another PCH options
    msvc_take_arg!("YI", OsString, Concatenated, PassThroughWithSuffix), // Has no effect without /Yc
    msvc_flag!("YI-", PassThrough), // Has no effect without /Yc
    msvc_take_arg!("Yc", OsString, Concatenated, PchCreate),
    msvc_flag!("Yd", PassThrough),
    msvc_take_arg!("Yu", OsString, Concatenated, PchUse),
    msvc_flag!("Z7", DebugInfoInObject), // Add debug info to .obj files.
    msvc_take_arg!("ZH:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("ZI", DebugInfo), // Implies /FC, which puts absolute paths in error messages -> TooHardFlag?
    msvc_flag!("ZW", PassThrough),
    msvc_flag!("Za", PassThrough),
    msvc_take_arg!("Zc:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("Ze", PassThrough),
    msvc_flag!("Zf", PassThrough),
    msvc_flag!("Zi", DebugInfo),
    msvc_flag!("Zl", PassThrough), // omit default library name in .obj
    msvc_take_arg!("Zm", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("Zo", PassThrough),
    msvc_flag!("Zo-", PassThrough),
    msvc_flag!("Zp1", PassThrough),
    msvc_flag!("Zp16", PassThrough),
    msvc_flag!("Zp2", PassThrough),
    msvc_flag!("Zp4", PassThrough),
    msvc_flag!("Zp8", PassThrough),
    msvc_flag!("Zs", SuppressCompilation),
    msvc_flag!("analyze", PassThrough),
    msvc_flag!("analyze-", PassThrough),
    msvc_take_arg!("analyze:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("arch:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("arm64EC", PassThrough),
    msvc_flag!("await", PassThrough),
    msvc_flag!("await:strict", PassThrough),
    msvc_flag!("bigobj", PassThrough),
    msvc_flag!("c", DoCompilation),
    msvc_take_arg!("cgthreads", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("clang:", OsString, Concatenated, Clang),
    msvc_flag!("clr", PassThrough),
    msvc_take_arg!("clr:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("constexpr:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("d1nodatetime", PassThrough),
    msvc_take_arg!("d1trimfile:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("d20bforceinline", PassThrough),
    msvc_take_arg!("deps", PathBuf, Concatenated, DepFile),
    msvc_take_arg!("diagnostics:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("doc", PathBuf, Concatenated, TooHardPath), // Creates an .xdc file.
    msvc_flag!("dynamicdeopt", TooHardFlag), // Dynamic deoptimization is not supported.
    msvc_take_arg!("dynamicdeopt:suffix", OsString, Separated, TooHard), // Dynamic deoptimization is not supported.
    msvc_flag!("dynamicdeopt:sync", TooHardFlag), // Dynamic deoptimization is not supported.
    msvc_take_arg!("errorReport:", OsString, Concatenated, PassThroughWithSuffix), // Deprecated.
    msvc_take_arg!("execution-charset:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("experimental:c11atomics", PassThrough),
    msvc_flag!("experimental:deterministic", PassThrough),
    msvc_flag!("experimental:external", PassThrough),
    msvc_take_arg!("experimental:log", PathBuf, Concatenated, TooHardPath), // SARIF logging is not supported.
    msvc_flag!("experimental:module", TooHardFlag),
    msvc_flag!("experimental:module-", PassThrough), // Explicitly disabled modules.
    msvc_take_arg!("experimental:preprocessor", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("external:I", PathBuf, CanBeSeparated, ExternalIncludePath),
    msvc_flag!("external:W0", PassThrough),
    msvc_flag!("external:W1", PassThrough),
    msvc_flag!("external:W2", PassThrough),
    msvc_flag!("external:W3", PassThrough),
    msvc_flag!("external:W4", PassThrough),
    msvc_flag!("external:anglebrackets", PassThrough),
    msvc_flag!("external:templates-", PassThrough),
    msvc_flag!("fastfail", PassThrough),
    msvc_take_arg!("favor:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("feature:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("fmodule-file", OsString, Concatenated(b'='), ClangModuleFile),
    msvc_take_arg!("fmodule-output", OsString, Concatenated(b'='), ClangModuleOutput),
    msvc_flag!("fno-sanitize-address-asan-compat-lib", PassThrough),
    msvc_flag!("fno-sanitize-address-vcasan-lib", PassThrough),
    msvc_take_arg!("fno-sanitize-coverage", OsString, Concatenated(b'='), PassThroughWithSuffix),
    msvc_flag!("forceInterlockedFunctions", PassThrough),
    msvc_flag!("forceInterlockedFunctions-", PassThrough),
    msvc_take_arg!("fp:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("fpcvt:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("fprofile-instr-generate", OsString, Concatenated(b'='), ClangProfileGenerate),
    msvc_take_arg!("fprofile-instr-use", PathBuf, Concatenated(b'='), ClangProfileUse),
    msvc_take_arg!("fprofile-use", PathBuf, Concatenated(b'='), ClangProfileUse),
    msvc_flag!("fsanitize-address-asan-compat-lib", PassThrough),
    msvc_flag!("fsanitize-address-use-after-return", PassThrough),
    msvc_take_arg!("fsanitize-blacklist", PathBuf, Concatenated(b'='), ExtraHashFile),
    msvc_take_arg!("fsanitize-coverage", OsString, Concatenated(b'='), PassThroughWithSuffix),
    msvc_take_arg!("fsanitize=", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("fsyntax-only", SuppressCompilation),
    msvc_take_arg!("guard:cf", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("guard:ehcont", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("homeparams", PassThrough),
    msvc_flag!("hotpatch", PassThrough),
    // New: C++20 msvc modules flags.
    // TODO: Add support for msvc modules
    // See https://github.com/mozilla/sccache/issues/2629
    msvc_take_arg!("ifcMap", PathBuf, Separated, TooHardPath),
    msvc_flag!("ifcOnly", TooHardFlag),
    msvc_take_arg!("ifcOutput", PathBuf, Separated, TooHardPath),
    msvc_take_arg!("ifcSearchDir", PathBuf, Separated, TooHardPath),
    msvc_take_arg!("imsvc", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    msvc_flag!("interface", TooHardFlag),
    msvc_flag!("internalPartition", TooHardFlag),
    msvc_flag!("jumptablerdata", PassThrough),
    msvc_flag!("kernel", PassThrough),
    msvc_flag!("kernel-", PassThrough),
    msvc_flag!("nologo", PassThrough),
    msvc_take_arg!("o", PathBuf, Separated, Output), // Deprecated but valid
    msvc_flag!("openmp", PassThrough),
    msvc_flag!("openmp-", PassThrough),
    msvc_take_arg!("openmp:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("options:strict", PassThrough),
    msvc_take_arg!("pathmap:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("permissive", PassThrough),
    msvc_flag!("permissive-", PassThrough),
    msvc_flag!("presetPadding", PassThrough),
    msvc_take_arg!("reference", OsString, Separated, TooHard),
    msvc_flag!("sdl", PassThrough),
    msvc_flag!("sdl-", PassThrough),
    msvc_flag!("showIncludes", ShowIncludes),
    msvc_take_arg!("source-charset:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("sourceDependencies", PathBuf, CanBeSeparated, DepFile),
    msvc_take_arg!("std:", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("stdIfcDir", PathBuf, Separated, TooHardPath),
    msvc_flag!("u", PassThrough),
    msvc_flag!("utf-8", PassThrough),
    msvc_flag!("validate-charset", PassThrough),
    msvc_flag!("validate-charset-", PassThrough),
    msvc_flag!("vd0", PassThrough),
    msvc_flag!("vd1", PassThrough),
    msvc_flag!("vd2", PassThrough),
    msvc_flag!("vlen", PassThrough),
    msvc_take_arg!("vlen=", OsString, Concatenated, PassThroughWithSuffix),
    msvc_flag!("vmb", PassThrough),
    msvc_flag!("vmg", PassThrough),
    msvc_flag!("vmm", PassThrough),
    msvc_flag!("vms", PassThrough),
    msvc_flag!("vmv", PassThrough),
    msvc_flag!("volatile:iso", PassThrough),
    msvc_flag!("volatile:ms", PassThrough),
    msvc_flag!("volatileMetadata", PassThrough),
    msvc_flag!("volatileMetadata-", PassThrough),
    msvc_flag!("w", PassThrough),
    msvc_take_arg!("w1", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("w2", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("w3", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("w4", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("wd", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("we", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("winsysroot", PathBuf, CanBeSeparated, PassThroughWithPath),
    msvc_take_arg!("wo", OsString, Concatenated, PassThroughWithSuffix),
    msvc_take_arg!("x", OsString, CanBeSeparated, ClangLanguage),
    take_arg!("@", PathBuf, Concatenated, TooHardPath),
]);

/// Options from `CL` are prepended and options from `_CL_` are appended.
/// The first `#` in each token stands for `=`.
fn cl_env_args(
    env_vars: &[(OsString, OsString)],
    name: &str,
) -> std::result::Result<Vec<OsString>, &'static str> {
    let Some((_, value)) = env_vars
        .iter()
        .find(|(key, _)| env_var_name_matches(key, name))
    else {
        return Ok(Vec::new());
    };
    let Some(value) = value.to_str() else {
        let error_message = match name {
            "CL" => "non-utf8 CL environment variable value",
            "_CL_" => "non-utf8 _CL_ environment variable value",
            _ => "non-utf8 value of unexpected environment variable",
        };
        return Err(error_message);
    };
    let value = value.to_owned();
    Ok(SplitMsvcResponseFileArgs::from(&value)
        .map(OsString::from)
        .collect())
}

fn is_cl_env_var(key: &OsStr) -> bool {
    env_var_name_matches(key, "CL") || env_var_name_matches(key, "_CL_")
}

/// `cl` applies `CL` and `_CL_` itself, so drop them after they have been
/// folded into the command line.
///
/// `VS_UNICODE_OUTPUT` is dropped too: MSBuild sets it to a handle of its own
/// process, and `cl` writes its diagnostics to that handle instead of stdout.
/// The handle is not valid in a compiler spawned by the sccache server, so the
/// diagnostics would be lost.
fn without_cl_env_vars(env_vars: &[(OsString, OsString)]) -> Vec<(OsString, OsString)> {
    env_vars
        .iter()
        .filter(|(key, _)| !is_cl_env_var(key) && !env_var_name_matches(key, "VS_UNICODE_OUTPUT"))
        .cloned()
        .collect()
}

pub fn parse_arguments(
    arguments: &[OsString],
    cwd: &Path,
    is_clang: bool,
) -> CompilerArguments<ParsedArguments> {
    let mut output_arg = None;
    let mut input_arg = None;
    let mut explicit_language = None;
    let mut double_dash_input = false;
    let mut common_args = vec![];
    let mut unhashed_args = vec![];
    let mut preprocessor_args = vec![];
    let mut dependency_args = vec![];
    let mut extra_hash_files = vec![];
    let mut compilation = false;
    let mut compilation_flag = OsString::new();
    let mut debug_info = false;
    let mut pdb = None;
    let mut pch_file = None;
    let mut pch_create = false;
    let mut pch_use = false;
    let mut pch_disable = false;
    let mut depfile = None;
    let mut too_hard_for_preprocessor_cache_mode = None;
    let mut show_includes = false;
    let mut xclangs: Vec<OsString> = vec![];
    let mut clangs: Vec<OsString> = vec![];
    let mut profile_generate = false;
    let mut module_output = None;
    let mut cxx_module = false;
    let mut multiple_input = false;
    let mut multiple_input_files = Vec::new();

    // Custom iterator to expand `@` arguments which stand for reading a file
    // and interpreting it as a list of more arguments.
    let it = ExpandIncludeFile::new(cwd, arguments, is_clang);
    let mut it = ArgsIter::new(it, (&ARGS[..], &SLASH_ARGS[..]));
    if is_clang {
        it = it.with_double_dashes();
    }
    for arg in it {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        match arg.get_data() {
            Some(PassThrough) | Some(PassThroughWithPath(_)) | Some(PassThroughWithSuffix(_)) => {}
            Some(TooHardFlag) | Some(TooHard(_)) | Some(TooHardPath(_)) => {
                cannot_cache!(arg.flag_str().expect("Can't be Argument::Raw/UnknownFlag",))
            }
            Some(DoCompilation) => {
                compilation = true;
                compilation_flag =
                    OsString::from(arg.flag_str().expect("Compilation flag expected"));
            }
            Some(ShowIncludes) => {
                show_includes = true;
                // hashed: a hit must replay the include lines
                common_args.push(arg.to_os_string());
            }
            Some(Output(out)) => {
                output_arg = Some(out.clone());
                // Can't usefully cache output that goes to nul anyway,
                // and it breaks reading entries from cache.
                if out.as_os_str() == "nul" {
                    cannot_cache!("output to nul")
                }
            }
            Some(DepFile(p)) => {
                depfile = Some(p.clone());
                // The preprocessor writes the dependency file, and a preprocessor cache hit skips it.
                too_hard_for_preprocessor_cache_mode = Some(arg.to_os_string());
            }
            Some(ProgramDatabase(p)) => pdb = Some(p.clone()),
            // The last one counts.
            Some(DebugInfo) => debug_info = true,
            Some(DebugInfoInObject) => debug_info = false,
            Some(PchFile(p)) => pch_file = Some(p.clone()),
            Some(PchCreate(_)) => pch_create = true,
            Some(PchUse(_)) => pch_use = true,
            Some(PchDisable) => pch_disable = true,
            Some(PreprocessorArgument(_))
            | Some(PreprocessorArgumentPath(_))
            | Some(ExtraHashFile(_))
            | Some(Ignore)
            | Some(IgnoreWithSuffix(_))
            | Some(ExternalIncludePath(_)) => {}
            Some(SuppressCompilation) => {
                return CompilerArguments::NotCompilation;
            }
            Some(XClang(s)) => xclangs.push(s.clone()),
            Some(Clang(s)) => clangs.push(s.clone()),
            Some(CInput(path)) | Some(CxxInput(path)) => {
                if path.as_os_str().is_empty() {
                    cannot_cache!("no input file");
                }
                if input_arg.is_some() {
                    multiple_input = true;
                    multiple_input_files.push(path.clone().into_os_string());
                }
                input_arg = Some(path.clone().into_os_string());
            }
            Some(ClangModuleFile(val)) if is_clang && !val.is_empty() => {
                extra_hash_files.push(cwd.join(gcc::module_file_path(val)));
            }
            Some(ClangModuleOutput(p)) if !p.is_empty() => module_output = Some(PathBuf::from(p)),
            Some(ClangLanguage(lang)) if is_clang && lang == "c++-module" => cxx_module = true,
            Some(ClangProfileGenerate(_)) if is_clang => profile_generate = true,
            Some(ClangProfileUse(path)) if is_clang => {
                extra_hash_files.push(clang::resolve_profile_use_path(path, cwd));
            }
            Some(ClangProfileGenerate(_))
            | Some(ClangProfileUse(_))
            | Some(ClangModuleFile(_))
            | Some(ClangModuleOutput(_))
            | Some(ClangLanguage(_)) => {
                cannot_cache!(arg.flag_str().expect("Can't be Argument::Raw/UnknownFlag"))
            }
            None => {
                match arg {
                    Argument::Raw(ref val) if val == "--" => {
                        if input_arg.is_none() {
                            double_dash_input = true;
                        }
                    }
                    Argument::Raw(ref val) => {
                        if input_arg.is_some() {
                            // Can't cache compilations with multiple inputs.
                            multiple_input = true;
                            multiple_input_files.push(val.clone());
                        }
                        input_arg = Some(val.clone());
                    }
                    Argument::UnknownFlag(ref flag) => common_args.push(flag.clone()),
                    _ => unreachable!(),
                }
            }
        }
        match arg.get_data() {
            Some(PreprocessorArgument(_)) | Some(PreprocessorArgumentPath(_)) => preprocessor_args
                .extend(
                    arg.normalize(NormalizedDisposition::Concatenated)
                        .iter_os_strings(),
                ),
            Some(ProgramDatabase(_))
            | Some(PchFile(_))
            | Some(PchCreate(_))
            | Some(PchUse(_))
            | Some(PchDisable)
            | Some(ClangProfileGenerate(_))
            | Some(ClangProfileUse(_))
            | Some(ClangModuleFile(_))
            | Some(ClangModuleOutput(_))
            | Some(ClangLanguage(_))
            | Some(DebugInfo)
            | Some(DebugInfoInObject)
            | Some(PassThrough)
            | Some(PassThroughWithPath(_))
            | Some(PassThroughWithSuffix(_)) => common_args.extend(
                arg.normalize(NormalizedDisposition::Concatenated)
                    .iter_os_strings(),
            ),
            Some(ExtraHashFile(path)) => {
                extra_hash_files.push(cwd.join(path));
                common_args.extend(
                    arg.normalize(NormalizedDisposition::Concatenated)
                        .iter_os_strings(),
                );
            }
            Some(ExternalIncludePath(_)) => {
                let arg = arg.normalize(NormalizedDisposition::Separated);
                // Splitting `/external:I@file` makes clang-cl expand the file.
                if arg.emits_at_file() {
                    cannot_cache!("@");
                }
                common_args.extend(arg.iter_os_strings());
            }
            // We ignore -MP and -FS and never pass them down to the compiler.
            //
            // -MP tells the compiler to build with multiple processes and is used
            // to spread multiple compilations when there are multiple inputs.
            // Either we have multiple inputs on the command line, and we're going
            // to bail out and not cache, or -MP is not going to be useful.
            // -MP also implies -FS.
            //
            // -FS forces synchronous access to PDB files via a MSPDBSRV process.
            // This option is only useful when multiple compiler invocations are going
            // to share the same PDB file, which is not supported by sccache. So either
            // -Fd was passed with a pdb that is not shared and sccache is going to
            // handle the compile, in which case -FS is not needed, or -Fd was not passed
            // and we're going to bail out and not cache.
            //
            // In both cases, the flag is not going to be useful if we are going to cache,
            // so we just skip them entirely. -FS may also have a side effect of creating
            // race conditions in which we may try to read the PDB before MSPDBSRC is done
            // writing it, so we're better off ignoring the flags.
            Some(Ignore) | Some(IgnoreWithSuffix(_)) => {}
            Some(CInput(_)) => explicit_language = Some(Language::C),
            Some(CxxInput(_)) => explicit_language = Some(Language::Cxx),
            _ => {}
        }
    }

    // TODO: doing this here reorders the arguments, hopefully that doesn't affect the meaning
    fn xclang_append(arg: OsString, args: &mut Vec<OsString>) {
        args.push("-Xclang".into());
        args.push(arg);
    }

    fn dash_clang_append(arg: OsString, args: &mut Vec<OsString>) {
        let mut a = OsString::from("-clang:");
        a.push(arg);
        args.push(a);
    }

    for (args, append_fn, is_xclang) in [
        (
            &xclangs,
            xclang_append as fn(OsString, &mut Vec<OsString>),
            true,
        ),
        (
            &clangs,
            dash_clang_append as fn(OsString, &mut Vec<OsString>),
            false,
        ),
    ] {
        let it = gcc::ExpandIncludeFile::new(cwd, args);
        let mut follows_plugin_arg = false;
        for arg in ArgsIter::new(it, (&gcc::ARGS[..], &clang::ARGS[..])) {
            let arg = try_or_cannot_cache!(arg, "argument parse");
            // A raw value after -plugin-arg-NAME is the plugin's argument, as in gcc.rs.
            let value_of_plugin_arg = std::mem::replace(
                &mut follows_plugin_arg,
                arg.flag_str() == Some("-plugin-arg"),
            );
            // Eagerly bail if it looks like we need to do more complicated work
            use crate::compiler::gcc::ArgData::*;
            let args = match arg.get_data() {
                Some(SplitDwarf)
                | Some(TestCoverage)
                | Some(Coverage)
                | Some(DoCompilation)
                | Some(Language(_))
                | Some(Output(_))
                | Some(TooHardFlag)
                | Some(XClang(_))
                | Some(ClangModuleOutput(_))
                | Some(ExtraHashFileClangModuleFile(_))
                | Some(ModuleOnlyFlag)
                | Some(IntegratedAs)
                | Some(NoIntegratedAs)
                | Some(ThinLtoIndex(_))
                | Some(TooHard(_)) => cannot_cache!(
                    arg.flag_str()
                        .unwrap_or("Can't handle complex arguments through clang",)
                ),
                // An unknown -Xclang value may name a file (a plugin or a bitcode
                // link), and it would be hashed as text. gcc::parse_arguments
                // refuses it for the same reason.
                None => match arg {
                    Argument::Raw(_) if value_of_plugin_arg => &mut common_args,
                    Argument::Raw(_) | Argument::UnknownFlag(_) if !is_xclang => &mut common_args,
                    Argument::Raw(flag) | Argument::UnknownFlag(flag) => cannot_cache!(
                        "Can't handle Raw or UnknownFlag arguments with -Xclang",
                        flag.to_str().unwrap_or("").to_string()
                    ),
                    _ => unreachable!(),
                },
                Some(DiagnosticsColor(_))
                | Some(DiagnosticsColorFlag)
                | Some(NoDiagnosticsColorFlag)
                | Some(Arch(_))
                | Some(PassThroughFlag)
                | Some(PassThrough(_))
                | Some(PassThroughPath(_))
                | Some(PedanticFlag)
                | Some(Standard(_))
                | Some(SerializeDiagnostics(_)) => &mut common_args,
                Some(UnhashedFlag) | Some(Unhashed(_)) => &mut unhashed_args,

                Some(ProfileGenerate | ProfileGenerateWithPath(_)) => {
                    profile_generate = true;
                    &mut common_args
                }

                Some(ClangProfileUse(path)) => {
                    extra_hash_files.push(clang::resolve_profile_use_path(path, cwd));
                    &mut common_args
                }

                Some(ExtraHashFile(path)) => {
                    extra_hash_files.push(cwd.join(path));
                    &mut common_args
                }
                Some(PreprocessorArgumentFlag)
                | Some(PreprocessorArgument(_))
                | Some(PreprocessorArgumentPath(_)) => &mut preprocessor_args,
                Some(DepArgumentPath(_)) | Some(DepTarget(_)) | Some(NeedDepTarget) => {
                    &mut dependency_args
                }
            };
            // Normalize attributes such as "-I foo", "-D FOO=bar", as
            // "-Ifoo", "-DFOO=bar", etc. and "-includefoo", "idirafterbar" as
            // "-include foo", "-idirafter bar", etc.
            let norm = match arg.flag_str() {
                Some(s) if s.len() == 2 => NormalizedDisposition::Concatenated,
                _ => NormalizedDisposition::Separated,
            };
            let arg = arg.normalize(norm);
            if arg.emits_at_file() {
                cannot_cache!("@");
            }
            for arg in arg.iter_os_strings() {
                append_fn(arg, args);
            }
        }
    }

    // We only support compilation.
    if !compilation {
        return CompilerArguments::NotCompilation;
    }
    // Can't cache compilations with multiple inputs.
    if multiple_input {
        cannot_cache!(
            "multiple input files",
            format!("{:?}", multiple_input_files)
        );
    }
    // Either flag alone leaves clang-cl's BMI unwritten or untracked.
    if cxx_module != module_output.is_some() {
        cannot_cache!("-x c++-module without -fmodule-output= or vice versa");
    }
    // clang-cl drops -x c++-module and -fmodule-output= for a /Tc or /Tp input.
    if cxx_module && explicit_language.is_some() {
        cannot_cache!("-x c++-module with /Tc or /Tp");
    }
    let (input, language) = match input_arg {
        Some(i) if cxx_module => (i.clone(), Language::CxxModule),
        Some(i) => match explicit_language.or_else(|| Language::from_file_name(Path::new(&i))) {
            Some(l) => (i.clone(), l),
            None => cannot_cache!("unknown source language"),
        },
        // We can't cache compilation without an input.
        None => cannot_cache!("no input file"),
    };
    let mut outputs = HashMap::new();
    match output_arg {
        // If output file name is not given, use default naming rule
        None => {
            outputs.insert(
                "obj",
                ArtifactDescriptor {
                    path: Path::new(&input).with_extension("obj"),
                    optional: false,
                },
            );
        }
        Some(o) => {
            if o.as_os_str()
                .to_string_lossy()
                // On Windows, both '\' and '/' are valid path separators
                // and accepted by `cl.exe` as a delimiter
                .ends_with(['\\', '/'])
            {
                match Path::new(&input).file_name() {
                    Some(i) => outputs.insert(
                        "obj",
                        ArtifactDescriptor {
                            path: o.join(Path::new(i)).with_extension("obj"),
                            optional: false,
                        },
                    ),
                    None => cannot_cache!("invalid input file"),
                };
            } else if o.extension().is_none() {
                outputs.insert(
                    "obj",
                    ArtifactDescriptor {
                        path: o.with_extension("obj"),
                        optional: false,
                    },
                );
            } else {
                outputs.insert(
                    "obj",
                    ArtifactDescriptor {
                        path: o,
                        optional: false,
                    },
                );
            }
        }
    }
    if let Some(path) = module_output {
        outputs.insert(
            "module",
            ArtifactDescriptor {
                path,
                optional: false,
            },
        );
    }
    if language == Language::Cxx
        && let Some(obj) = outputs.get("obj")
    {
        // MSVC can produce "type library headers"[1], with the extensions "tlh" and "tli".
        // These files can be used in later compilation steps to interact with COM interfaces.
        //
        // These files are only created when the `#import` directive is used.
        // Figuring out if an import directive is used would require parsing C++, which would be a lot of work.
        // To avoid that problem, we just optionally cache these headers if they happen to be produced.
        // This isn't perfect, but it is easy!
        //
        // [1]: https://learn.microsoft.com/en-us/cpp/preprocessor/hash-import-directive-cpp?view=msvc-170#_predir_the_23import_directive_header_files_created_by_import
        let tlh = obj.path.with_extension("tlh");
        let tli = obj.path.with_extension("tli");

        // Primary type library header
        outputs.insert(
            "tlh",
            ArtifactDescriptor {
                path: tlh,
                optional: true,
            },
        );

        // Secondary type library header
        outputs.insert(
            "tli",
            ArtifactDescriptor {
                path: tli,
                optional: true,
            },
        );
    }
    let analyze: Vec<_> = common_args
        .iter()
        .filter_map(|arg| {
            arg.to_str()?
                .trim_start_matches(['-', '/'])
                .strip_prefix("analyze")
        })
        .collect();
    let is_analyzed = !is_clang && analyze.last().is_some_and(|option| *option != "-");
    if is_analyzed {
        // The report goes to another file, or there is no object.
        if analyze.iter().any(|option| {
            option.starts_with(":log")
                || option.starts_with(":only")
                || (option.starts_with(":autolog") && *option != ":autolog-")
        }) {
            cannot_cache!("-analyze");
        }
        if !analyze.contains(&":autolog-")
            && let Some(obj) = outputs.get("obj")
        {
            let path = obj.path.with_extension("nativecodeanalysis.xml");
            outputs.insert(
                "analysis",
                ArtifactDescriptor {
                    path,
                    optional: true,
                },
            );
        }
    }
    // -Fd is not taken into account unless -Zi or -ZI are given
    // Clang is currently unable to generate PDB files
    if debug_info && !is_clang {
        match pdb {
            Some(p) => {
                // A trailing separator makes cl.exe write a shared vc<NNN>.pdb
                // inside that directory, like the -Fd-less case below, so the
                // program database cannot be tracked as a per-compilation
                // artifact.
                if p.as_os_str().to_string_lossy().ends_with(['\\', '/']) {
                    cannot_cache!("shared pdb");
                }
                // Append the default .pdb prefix if none was given, like how MSVC does.
                let path = if p.extension().is_none() {
                    let mut path = p;
                    path.set_extension("pdb");
                    path
                } else {
                    p
                };

                outputs.insert(
                    "pdb",
                    ArtifactDescriptor {
                        path,
                        optional: false,
                    },
                )
            }
            None => {
                // -Zi and -ZI without -Fd defaults to vcxxx.pdb (where xxx depends on the
                // MSVC version), and that's used for all compilations with the same
                // working directory. We can't cache such a pdb.
                cannot_cache!("shared pdb");
            }
        };
    }

    let mut msvc_pch = None;
    if pch_create || pch_use {
        let flag = if pch_create { "-Yc" } else { "-Yu" };
        // The default name depends on the compiler version and the project.
        let path = pch_file.map(|path| {
            // cl.exe takes `/Fp:name` too.
            let name = path.as_os_str().to_string_lossy();
            PathBuf::from(name.strip_prefix(':').unwrap_or(&name))
        });
        match path.filter(|path| !path.to_string_lossy().ends_with(['\\', '/'])) {
            Some(mut path)
                if pch_create != pch_use
                    && !pch_disable
                    // It checks the modification times of the headers.
                    && !is_clang
                    // All that share a precompiled header have to share the pdb too.
                    && !debug_info
                    // This makes another file next to the precompiled header.
                    && !is_analyzed
                    && language.needs_c_preprocessing()
                    && !path.as_os_str().is_empty() =>
            {
                if path.extension().is_none() {
                    path.set_extension("pch");
                }
                msvc_pch = Some(cwd.join(&path));
                if pch_create {
                    outputs.insert(
                        "pch",
                        ArtifactDescriptor {
                            path,
                            optional: false,
                        },
                    );
                } else {
                    extra_hash_files.push(cwd.join(path));
                }
            }
            _ => cannot_cache!(flag),
        }
    } else if pch_file.is_some() {
        cannot_cache!("-Fp");
    }

    CompilerArguments::Ok(ParsedArguments {
        input: input.into(),
        double_dash_input,
        language,
        compilation_flag,
        depfile,
        outputs,
        dependency_args,
        preprocessor_args,
        common_args,
        arch_args: vec![],
        unhashed_args,
        extra_dist_files: vec![],
        extra_hash_files,
        uses_external_assembler: false,
        msvc_show_includes: show_includes,
        msvc_explicit_language: explicit_language.is_some(),
        msvc_pch,
        profile_generate,
        // FIXME: implement color_mode for msvc.
        color_mode: ColorMode::Auto,
        suppress_rewrite_includes_only: false,
        too_hard_for_preprocessor_cache_mode,
    })
}

#[cfg(windows)]
fn normpath(path: &str) -> String {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    File::open(path)
        .and_then(|f| {
            let handle = f.as_raw_handle() as _;
            // SAFETY: `handle` belongs to the open `f`; a null buffer of size 0
            // only asks for the required length.
            let size = unsafe { GetFinalPathNameByHandleW(handle, ptr::null_mut(), 0, 0) };
            if size == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut wchars = vec![0; size as usize];
            // SAFETY: the buffer is valid for `wchars.len()` UTF-16 units.
            if unsafe {
                GetFinalPathNameByHandleW(handle, wchars.as_mut_ptr(), wchars.len() as u32, 0)
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            // The return value of GetFinalPathNameByHandleW uses the
            // '\\?\' prefix.
            let o = OsString::from_wide(&wchars[4..wchars.len() - 1]);
            o.into_string()
                .map(|s| s.replace('\\', "/"))
                .map_err(|_| io::Error::other("Error converting string"))
        })
        .unwrap_or_else(|_| path.replace('\\', "/"))
}

#[cfg(not(windows))]
fn normpath(path: &str) -> String {
    path.to_owned()
}

// An input given with /Tc or /Tp has to keep the flag attached, otherwise
// cl.exe falls back to guessing the language from the extension.
fn msvc_input_arg(parsed_args: &ParsedArguments, input: &OsStr) -> OsString {
    let mut arg = OsString::new();
    if parsed_args.msvc_explicit_language {
        match parsed_args.language {
            Language::C => arg.push("-Tc"),
            Language::Cxx => arg.push("-Tp"),
            _ => {}
        }
    }
    arg.push(input);
    arg
}

/// A response file cl.exe and clang-cl read `arguments` back from unchanged, if any. Both want
/// an option and its value on one line, and cl.exe needs UTF-16 for what its code page lacks.
fn response_file_contents(arguments: &[OsString]) -> Option<Vec<u8>> {
    let mut contents = String::from("\u{feff}");
    for arg in arguments {
        let arg = arg.to_str()?;
        if arg.starts_with('@') || arg.contains(['\r', '\n']) {
            return None;
        }
        contents.push('"');
        // Only the backslashes in front of a quote are escaped.
        let mut backslashes = 0;
        for c in arg.chars() {
            if c == '"' {
                contents.extend(std::iter::repeat_n('\\', backslashes + 1));
            }
            backslashes = if c == '\\' { backslashes + 1 } else { 0 };
            contents.push(c);
        }
        contents.extend(std::iter::repeat_n('\\', backslashes));
        contents.push_str("\" ");
    }
    Some(contents.encode_utf16().flat_map(u16::to_le_bytes).collect())
}

fn preprocess_args(
    parsed_args: &ParsedArguments,
    may_dist: bool,
    rewrite_includes_only: bool,
    preprocessor_cache_mode: bool,
    is_clang: bool,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![];
    // When performing distributed compilation, line number info is important for error
    // reporting and to not cause spurious compilation failure (e.g. no exceptions build
    // fails due to exceptions transitively included in the stdlib).
    // With -fprofile-generate line number information is important, so use -E.
    // The preprocessor cache needs the #line markers of -E to find the included files.
    // Otherwise, use -EP to maximize cache hits (because no absolute file paths are
    // emitted) and improve performance.
    if may_dist || parsed_args.profile_generate || preprocessor_cache_mode {
        args.push("-E".into());
    } else {
        args.push("-EP".into());
    }

    args.push("-nologo".into());
    args.extend_from_slice(&parsed_args.preprocessor_args);
    args.extend_from_slice(&parsed_args.dependency_args);
    args.extend_from_slice(&parsed_args.common_args);

    if is_clang {
        if parsed_args.depfile.is_some() && !parsed_args.msvc_show_includes {
            args.push("-showIncludes".into());
        }
    } else {
        // cl.exe can product the dep list itself, in a JSON format that some tools will be expecting.
        if let Some(ref depfile) = parsed_args.depfile {
            args.push("/sourceDependencies".into());
            args.push(depfile.into());
        }
        // Windows SDK generates C4668 during preprocessing, but compiles fine.
        // Read for more info: https://github.com/mozilla/sccache/issues/1725
        // And here: https://github.com/mozilla/sccache/issues/2250
        args.push("/WX-".into());
    }

    if rewrite_includes_only && is_clang {
        args.push("-clang:-frewrite-includes".into());
    }

    if parsed_args.double_dash_input {
        args.push("--".into());
    }
    args.push(msvc_input_arg(parsed_args, parsed_args.input.as_os_str()));
    args
}

#[allow(clippy::too_many_arguments)]
pub async fn preprocess<T>(
    creator: &T,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    may_dist: bool,
    includes_prefix: &str,
    rewrite_includes_only: bool,
    preprocessor_cache_mode: bool,
    is_clang: bool,
) -> Result<process::Output>
where
    T: CommandCreatorSync,
{
    let args = preprocess_args(
        parsed_args,
        may_dist,
        rewrite_includes_only,
        preprocessor_cache_mode,
        is_clang,
    );
    // The response file lives until the preprocessor has run.
    let (args, _response_file) = arguments_for_spawn_with(
        executable,
        &args,
        COMMAND_LINE_LIMIT,
        response_file_contents,
    )?;
    let mut cmd = creator
        .clone()
        .new_command_with_env(executable, without_cl_env_vars(env_vars));
    cmd.args(&args).current_dir(cwd);

    if log_enabled!(Debug) {
        debug!("preprocess: {:?}", cmd);
    }

    let parsed_args = parsed_args.clone();
    let includes_prefix = includes_prefix.to_string();
    let cwd = cwd.to_owned();

    let output = run_input_output(cmd, None).await?;

    if !is_clang {
        return Ok(output);
    }

    let parsed_args = &parsed_args;
    if let (Some(obj), Some(depfile)) = (parsed_args.outputs.get("obj"), &parsed_args.depfile) {
        let objfile = &obj.path;
        let f = File::create(cwd.join(depfile))?;
        let mut f = BufWriter::new(f);

        encode_path(&mut f, objfile)
            .with_context(|| format!("Couldn't encode objfile filename: '{:?}'", objfile))?;
        write!(f, ": ")?;
        encode_path(&mut f, &parsed_args.input)
            .with_context(|| format!("Couldn't encode input filename: '{:?}'", objfile))?;
        write!(f, " ")?;
        let process::Output {
            status,
            stdout,
            stderr: stderr_bytes,
        } = output;
        let stderr =
            from_local_codepage(&stderr_bytes).context("Failed to convert preprocessor stderr")?;
        let mut deps = HashSet::new();
        let mut stderr_bytes = vec![];
        for line in stderr.lines() {
            if line.starts_with(&includes_prefix) {
                let dep = normpath(line[includes_prefix.len()..].trim());
                trace!("included: {}", dep);
                if deps.insert(dep.clone()) && !dep.contains(' ') {
                    write!(f, "{} ", dep)?;
                }
                if !parsed_args.msvc_show_includes {
                    continue;
                }
            }
            stderr_bytes.extend_from_slice(line.as_bytes());
            stderr_bytes.push(b'\n');
        }
        writeln!(f)?;
        // Write extra rules for each dependency to handle
        // removed files.
        encode_path(&mut f, &parsed_args.input)
            .with_context(|| format!("Couldn't encode filename: '{:?}'", parsed_args.input))?;
        writeln!(f, ":")?;
        let mut sorted = deps.into_iter().collect::<Vec<_>>();
        sorted.sort();
        for dep in sorted {
            if !dep.contains(' ') {
                writeln!(f, "{}:", dep)?;
            }
        }
        Ok(process::Output {
            status,
            stdout,
            stderr: stderr_bytes,
        })
    } else {
        Ok(output)
    }
}

fn generate_compile_commands(
    path_transformer: &mut dist::PathTransformer,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
) -> Result<(
    SingleCompileCommand,
    Option<dist::CompileCommand>,
    Cacheable,
)> {
    #[cfg(not(feature = "dist-client"))]
    let _ = path_transformer;

    let env_vars = without_cl_env_vars(env_vars);

    trace!("compile");
    let out_file = match parsed_args.outputs.get("obj") {
        Some(obj) => &obj.path,
        None => bail!("Missing object file output"),
    };

    // See if this compilation will produce a PDB.
    let cacheable = parsed_args
        .outputs
        .get("pdb")
        .map_or(Cacheable::Yes, |pdb| {
            // If the PDB exists, we don't know if it's shared with another
            // compilation. If it is, we can't cache.
            if Path::new(&cwd).join(pdb.path.clone()).exists() {
                Cacheable::No
            } else {
                Cacheable::Yes
            }
        });

    let mut fo = OsString::from("-Fo");
    fo.push(out_file);

    let mut arguments: Vec<OsString> = vec![parsed_args.compilation_flag.clone(), fo];
    arguments.extend_from_slice(&parsed_args.preprocessor_args);
    arguments.extend_from_slice(&parsed_args.dependency_args);
    arguments.extend_from_slice(&parsed_args.unhashed_args);
    arguments.extend_from_slice(&parsed_args.common_args);
    if parsed_args.double_dash_input {
        arguments.push("--".into());
    }
    arguments.push(msvc_input_arg(parsed_args, parsed_args.input.as_os_str()));
    let command = SingleCompileCommand {
        executable: executable.to_owned(),
        arguments,
        env_vars: env_vars.clone(),
        cwd: cwd.to_owned(),
        share_jobserver: false,
    };

    #[cfg(not(feature = "dist-client"))]
    let dist_command = None;
    #[cfg(feature = "dist-client")]
    let dist_command = (|| {
        // The build server neither has nor returns a precompiled header.
        if parsed_args.msvc_pch.is_some() {
            return None;
        }
        // http://releases.llvm.org/6.0.0/tools/clang/docs/UsersManual.html#clang-cl
        // TODO: Use /T... for language?
        let mut fo = String::from("-Fo");
        fo.push_str(&path_transformer.as_dist(out_file)?);

        let mut arguments: Vec<String> =
            vec![parsed_args.compilation_flag.clone().into_string().ok()?, fo];
        // It's important to avoid preprocessor_args because of things like /FI which
        // forcibly includes another file. This does mean we're potentially vulnerable
        // to misidentification of flags like -DYNAMICBASE (though in that specific
        // case we're safe as it only applies to link time, which sccache avoids).
        arguments.extend(dist::osstrings_to_strings(&parsed_args.common_args)?);

        if parsed_args.double_dash_input {
            arguments.push("--".into());
        }
        let input = path_transformer.as_dist(&parsed_args.input)?;
        arguments.push(
            msvc_input_arg(parsed_args, input.as_ref())
                .into_string()
                .ok()?,
        );

        Some(dist::CompileCommand {
            executable: path_transformer.as_dist(executable)?,
            arguments,
            env_vars: dist::osstring_tuples_to_strings(&env_vars)?,
            cwd: path_transformer.as_dist(cwd)?,
        })
    })();

    Ok((command, dist_command, cacheable))
}

/// Iterator that expands @response files in-place.
///
/// According to MSDN [1], @file means:
///
/// ```text
///   A text file containing compiler commands.
///
///   A response file can contain any commands that you would specify on the
///   command line. This can be useful if your command-line arguments exceed
///   127 characters.
///
///   It is not possible to specify the @ option from within a response file.
///   That is, a response file cannot embed another response file.
///
///   From the command line you can specify as many response file options (for
///   example, @respfile.1 @respfile.2) as you want.
/// ```
///
/// Per Microsoft [2], response files are used by MSBuild:
///
/// ```text
///   Response (.rsp) files are text files that contain MSBuild.exe
///   command-line switches. Each switch can be on a separate line or all
///   switches can be on one line. Comment lines are prefaced with a # symbol.
///   The @ switch is used to pass another response file to MSBuild.exe.
///
///   The autoresponse file is a special .rsp file that MSBuild.exe automatically
///   uses when building a project. This file, MSBuild.rsp, must be in the same
///   directory as MSBuild.exe, otherwise it will not be found. You can edit
///   this file to specify default command-line switches to MSBuild.exe.
///   For example, if you use the same logger every time you build a project,
///   you can add the -logger switch to MSBuild.rsp, and MSBuild.exe will
///   use the logger every time a project is built.
/// ```
///
/// Note that, in order to conform to the spec, response files are not
/// recursively expanded.
///
/// [1]: https://docs.microsoft.com/en-us/cpp/build/reference/at-specify-a-compiler-response-file
/// [2]: https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-response-files?view=vs-2019
struct ExpandIncludeFile<'a> {
    cwd: &'a Path,
    /// Arguments provided during initialization, which may include response-file directives (@).
    /// Order is reversed from the iterator provided,
    /// so they can be visited in front-to-back order by popping from the end.
    args: Vec<OsString>,
    /// Arguments found in provided response-files.
    /// These are also reversed compared to the order in the response file,
    /// so they can be visited in front-to-back order by popping from the end.
    stack: Vec<OsString>,
    /// clang-cl reads response files as UTF-8, where cl.exe uses the code page.
    is_clang: bool,
}

impl<'a> ExpandIncludeFile<'a> {
    pub fn new(cwd: &'a Path, args: &[OsString], is_clang: bool) -> Self {
        ExpandIncludeFile {
            // Reverse the provided iterator so we can pop from end to visit in the original order.
            args: args.iter().rev().map(|a| a.to_owned()).collect(),
            stack: Vec::new(),
            cwd,
            is_clang,
        }
    }
}

impl Iterator for ExpandIncludeFile<'_> {
    type Item = OsString;

    fn next(&mut self) -> Option<OsString> {
        loop {
            // Visit all arguments found in the most recently read response file.
            // Since response files are not recursive, we do not need to worry
            // about these containing additional @ directives.
            if let Some(response_file_arg) = self.stack.pop() {
                return Some(response_file_arg);
            }

            // Visit the next argument provided by the original command iterator.
            let arg = self.args.pop()?;
            let file_arg = match arg.split_prefix("@") {
                Some(file_arg) => file_arg,
                None => return Some(arg),
            };
            let file_path = self.cwd.join(file_arg);
            // Read the contents of the response file, accounting for non-utf8 encodings.
            let content = match File::open(&file_path)
                .and_then(|mut file| read_text(&mut file, self.is_clang))
            {
                Ok(content) => content,
                Err(err) => {
                    debug!("failed to read @-file `{}`: {}", file_path.display(), err);
                    // If we failed to read the file content, return the original arg (including the `@` directive).
                    return Some(arg);
                }
            };

            trace!("Expanded response file {:?} to {:?}", file_path, content);

            // Parse the response file contents, taking into account quote-wrapped strings and new-line separators.
            // Special implementation to account for MSVC response file format.
            let resp_file_args = SplitMsvcResponseFileArgs::from(&content).collect::<Vec<_>>();
            // Pump arguments back to the stack, in reverse order so we can `Vec::pop` and visit in original front-to-back order.
            let rev_args = resp_file_args.iter().rev().map(|s| s.into());
            self.stack.extend(rev_args);
        }
    }
}

#[cfg(windows)]
fn decode_with_codepage(codepage: u32, buf: &[u8]) -> io::Result<String> {
    use windows_sys::Win32::Globalization::MB_ERR_INVALID_CHARS;

    let wide = crate::util::multi_byte_to_wide_char(codepage, MB_ERR_INVALID_CHARS, buf)?;
    String::from_utf16(&wide).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Reads text with a UTF-8 or UTF-16 BOM; without a BOM, uses the Windows ANSI code page
/// (GetACP) on Windows and Windows-1252 on other platforms. clang-cl reads it as UTF-8 instead.
/// Text that doesn't decode is an error, so the `@file` is left for the compiler to read.
fn read_text<R>(reader: &mut R, is_clang: bool) -> io::Result<String>
where
    R: Read,
{
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;

    // Without a BOM, cl.exe reads response files in the system ANSI code page.
    #[cfg(windows)]
    if !is_clang && encoding_rs::Encoding::for_bom(&buf).is_none() {
        return decode_with_codepage(windows_sys::Win32::Globalization::CP_ACP, &buf);
    }

    let encoding = if is_clang {
        encoding_rs::UTF_8
    } else {
        encoding_rs::WINDOWS_1252
    };
    let (result, _, has_error) = encoding.decode(&buf);

    if has_error {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "failed to decode text",
        ))
    } else {
        Ok(result.to_string())
    }
}

/// An iterator over the arguments in a Windows command line.
///
/// This produces results identical to `CommandLineToArgvW` except in the
/// following cases:
///
///  1. When passed an empty string, CommandLineToArgvW returns the path to the
///     current executable file. Here, the iterator will simply be empty.
///  2. CommandLineToArgvW interprets the first argument differently than the
///     rest. Here, all arguments are treated in identical fashion.
///
/// Parsing rules:
///
///  - Arguments are delimited by whitespace (either a space or tab).
///  - A string surrounded by double quotes is interpreted as a single argument.
///  - Backslashes are interpreted literally unless followed by a double quote.
///  - 2n backslashes followed by a double quote reduce to n backslashes and we
///    enter the "in quote" state.
///  - 2n+1 backslashes followed by a double quote reduces to n backslashes,
///    we do *not* enter the "in quote" state, and the double quote is
///    interpreted literally.
///
/// References:
///  - https://msdn.microsoft.com/en-us/library/windows/desktop/bb776391(v=vs.85).aspx
///  - https://msdn.microsoft.com/en-us/library/windows/desktop/17w5ykft(v=vs.85).aspx
#[derive(Clone, Debug)]
struct SplitMsvcResponseFileArgs<'a> {
    /// String slice of the file content that is being parsed.
    /// Slice is mutated as this iterator is executed.
    file_content: &'a str,
}

impl<'a, T> From<&'a T> for SplitMsvcResponseFileArgs<'a>
where
    T: AsRef<str> + 'static,
{
    fn from(file_content: &'a T) -> Self {
        Self {
            file_content: file_content.as_ref(),
        }
    }
}

impl SplitMsvcResponseFileArgs<'_> {
    /// Appends backslashes to `target` by decrementing `count`.
    /// If `step` is >1, then `count` is decremented by `step`, resulting in 1 backslash appended for every `step`.
    fn append_backslashes_to(target: &mut String, count: &mut usize, step: usize) {
        while *count >= step {
            target.push('\\');
            *count -= step;
        }
    }
}

impl Iterator for SplitMsvcResponseFileArgs<'_> {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let mut in_quotes = false;
        let mut backslash_count: usize = 0;

        // Strip any leading whitespace before relevant characters
        let is_whitespace = |c| matches!(c, ' ' | '\t' | '\n' | '\r');
        self.file_content = self.file_content.trim_start_matches(is_whitespace);

        if self.file_content.is_empty() {
            return None;
        }

        // The argument string to return, built by analyzing the current slice in the iterator.
        let mut arg = String::new();
        // All characters still in the string slice. Will be mutated by consuming
        // values until the current arg is built.
        let mut chars = self.file_content.chars();
        // Build the argument by evaluating each character in the string slice.
        for c in &mut chars {
            match c {
                // In order to handle the escape character based on the char(s) which come after it,
                // they are counted instead of appended literally, until a non-backslash character is encountered.
                '\\' => backslash_count += 1,
                // Either starting or ending a quoted argument, or appending a literal character (if the quote was escaped).
                '"' => {
                    // Only append half the number of backslashes encountered, because this is an escaped string.
                    // This will reduce `backslash_count` to either 0 or 1.
                    Self::append_backslashes_to(&mut arg, &mut backslash_count, 2);
                    match backslash_count == 0 {
                        // If there are no remaining encountered backslashes,
                        // then we have found either the start or end of a quoted argument.
                        true => in_quotes = !in_quotes,
                        // The quote character is escaped, so it is treated as a literal and appended to the arg string.
                        false => {
                            backslash_count = 0;
                            arg.push('"');
                        }
                    }
                }
                // If whitespace is encountered, only preserve it if we are currently in quotes.
                // Otherwise it marks the end of the current argument.
                ' ' | '\t' | '\n' | '\r' => {
                    Self::append_backslashes_to(&mut arg, &mut backslash_count, 1);
                    // If not in a quoted string, then this is the end of the argument.
                    if !in_quotes {
                        break;
                    }
                    // Otherwise, the whitespace must be preserved in the argument.
                    arg.push(c);
                }
                // All other characters treated as is
                _ => {
                    Self::append_backslashes_to(&mut arg, &mut backslash_count, 1);
                    arg.push(c);
                }
            }
        }

        // Flush any backslashes at the end of the string.
        Self::append_backslashes_to(&mut arg, &mut backslash_count, 1);
        // Save the current remaining characters for the next step in the iterator.
        self.file_content = chars.as_str();

        Some(arg)
    }
}

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use super::*;
    use crate::compiler::*;
    use crate::mock_command::*;
    use crate::server;
    use crate::test::mock_storage::MockStorage;
    use crate::test::utils::*;
    use test_case::test_case;

    fn parse_arguments(arguments: Vec<OsString>) -> CompilerArguments<ParsedArguments> {
        super::parse_arguments(&arguments, &std::env::current_dir().unwrap(), false)
    }

    fn preprocess_cmd(
        cmd: &mut MockCommand,
        parsed_args: &ParsedArguments,
        cwd: &Path,
        may_dist: bool,
        rewrite_includes_only: bool,
        preprocessor_cache_mode: bool,
        is_clang: bool,
    ) {
        cmd.args(&preprocess_args(
            parsed_args,
            may_dist,
            rewrite_includes_only,
            preprocessor_cache_mode,
            is_clang,
        ))
        .current_dir(cwd);
    }

    fn parse_arguments_clang(arguments: Vec<OsString>) -> CompilerArguments<ParsedArguments> {
        super::parse_arguments(&arguments, &std::env::current_dir().unwrap(), true)
    }

    #[test]
    fn test_detect_showincludes_prefix() {
        drop(env_logger::try_init());
        let creator = new_creator();
        let runtime = single_threaded_runtime();
        let pool = runtime.handle().clone();
        let f = TestFixture::new();
        let srcfile = f.touch("test.h").unwrap();
        let mut s = srcfile.to_str().unwrap();
        if s.starts_with("\\\\?\\") {
            s = &s[4..];
        }
        let stderr = format!("blah: {}\r\n", s);
        let stdout = String::from("some\r\nstdout\r\n");
        next_command(&creator, Ok(MockChild::new(exit_status(0), stdout, stderr)));
        assert_eq!(
            "blah: ",
            detect_showincludes_prefix(&creator, "cl.exe".as_ref(), false, Vec::new(), &pool)
                .wait()
                .unwrap()
        );
    }

    #[test]
    fn test_replace_show_includes() {
        let stdout = b"foo.c\r\nNote: including file: C:\\a\\inc\\h.h\r\nwarning text\r\n";
        let preprocessor_stderr = b"foo.c\r\nNote: including file: C:\\b\\inc\\h.h\r\n";
        let includes_prefix = "Note: including file: ";
        assert_eq!(
            replace_show_includes(stdout, preprocessor_stderr, includes_prefix),
            b"foo.c\r\nNote: including file: C:\\b\\inc\\h.h\r\nwarning text\r\n".to_vec()
        );
        let stdout = b"foo.c\r\nwarning text\r\n";
        assert_eq!(
            replace_show_includes(stdout, preprocessor_stderr, includes_prefix),
            b"foo.c\r\nNote: including file: C:\\b\\inc\\h.h\r\nwarning text\r\n".to_vec()
        );
        let preprocessor_stderr = b"Note: including file: .\\h.h\n";
        assert_eq!(
            replace_show_includes(b"", preprocessor_stderr, includes_prefix),
            preprocessor_stderr.to_vec()
        );
    }

    #[test]
    fn test_parse_arguments_simple() {
        let args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            compilation_flag,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_eq!(Some("-c"), compilation_flag.to_str());
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_cl_env() {
        let msvc = Msvc {
            includes_prefix: String::new(),
            is_clang: false,
            version: None,
            has_source_dependencies: true,
        };
        let cwd = std::env::current_dir().unwrap();
        let args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        let env = vec![
            ("CL".into(), "/Zp2 /Ox /Ipath /DDEBUG#1 /DFOO#A#B".into()),
            ("_CL_".into(), "/Foother.obj".into()),
        ];
        let ParsedArguments {
            outputs,
            preprocessor_args,
            common_args,
            ..
        } = match msvc.parse_arguments(&args, &cwd, &env) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(common_args, ovec!["/Zp2", "/Ox"]);
        assert_eq!(preprocessor_args, ovec!["/Ipath", "/DDEBUG#1", "/DFOO#A#B"]);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("other.obj"),
                    optional: false
                }
            )
        );
    }

    #[test]
    #[cfg(windows)]
    fn test_parse_arguments_cl_env_lowercase() {
        let msvc = Msvc {
            includes_prefix: String::new(),
            is_clang: false,
            version: None,
            has_source_dependencies: true,
        };
        let cwd = std::env::current_dir().unwrap();
        let args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        let env = vec![
            ("cl".into(), "/Zp2 /Ox /Ipath /DDEBUG#1".into()),
            ("_cl_".into(), "/Foother.obj".into()),
        ];
        let ParsedArguments {
            outputs,
            preprocessor_args,
            common_args,
            ..
        } = match msvc.parse_arguments(&args, &cwd, &env) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(common_args, ovec!["/Zp2", "/Ox"]);
        assert_eq!(preprocessor_args, ovec!["/Ipath", "/DDEBUG#1"]);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("other.obj"),
                    optional: false
                }
            )
        );
    }

    fn non_utf8_os_string() -> OsString {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            // Unpaired surrogate: not valid Unicode.
            OsString::from_wide(&[0xD800])
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(vec![0xFF])
        }
    }

    #[test]
    fn test_cl_env_args_non_utf8() {
        let value = non_utf8_os_string();
        assert_eq!(
            cl_env_args(&[("CL".into(), value.clone())], "CL"),
            Err("non-utf8 CL environment variable value")
        );
        assert_eq!(
            cl_env_args(&[("_CL_".into(), value.clone())], "_CL_"),
            Err("non-utf8 _CL_ environment variable value")
        );
        assert_eq!(
            cl_env_args(&[("OTHER".into(), value)], "OTHER"),
            Err("non-utf8 value of unexpected environment variable")
        );
    }

    #[test]
    fn test_cpp_parse_arguments_collects_type_library_headers() {
        let args = ovec!["-c", "foo.cpp", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.cpp"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            ),
            (
                "tlh",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.tlh"),
                    optional: true
                }
            ),
            (
                "tli",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.tli"),
                    optional: true
                }
            )
        );
    }

    #[test]
    fn test_c_parse_arguments_does_not_collect_type_library_headers() {
        let args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
    }

    #[test]
    fn test_parse_compile_flag() {
        let args = ovec!["/c", "foo.c", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            compilation_flag,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_eq!(Some("/c"), compilation_flag.to_str());
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_default_name() {
        let args = ovec!["-c", "foo.c"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_explicit_language_input() {
        for (args, expected_input, expected_language) in [
            (ovec!["-c", "-Tp", "foo.cc"], "foo.cc", Language::Cxx),
            (ovec!["/c", "/Tp", "foo.cc"], "foo.cc", Language::Cxx),
            (ovec!["-c", "-Tpfoo.cc"], "foo.cc", Language::Cxx),
            (ovec!["/c", "/Tpsrc/foo.cpp"], "src/foo.cpp", Language::Cxx),
            (ovec!["-c", "-Tp", "foo.c"], "foo.c", Language::Cxx),
            (ovec!["-c", "-Tc", "foo.cpp"], "foo.cpp", Language::C),
            (ovec!["/c", "/Tcfoo.cpp"], "foo.cpp", Language::C),
            (ovec!["-c", "-Tcfoo.inc"], "foo.inc", Language::C),
        ] {
            let ParsedArguments {
                input,
                language,
                common_args,
                ..
            } = match parse_arguments(args.clone()) {
                CompilerArguments::Ok(parsed) => parsed,
                o => panic!("Got unexpected parse result for {:?}: {:?}", args, o),
            };
            assert_eq!(Some(expected_input), input.to_str(), "{:?}", args);
            assert_eq!(expected_language, language, "{:?}", args);
            assert!(common_args.is_empty(), "{:?}", args);
        }
    }

    #[test]
    fn test_parse_arguments_explicit_language_input_not_cacheable() {
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments(ovec!["-c", "-Tp", "foo.cc", "bar.c"])
        );
        assert_eq!(
            CompilerArguments::CannotCache("no input file", None),
            parse_arguments(ovec!["-c", "-Tp"])
        );
    }

    #[test]
    fn test_parse_arguments_double_dash() {
        let args = ovec!["-c", "-Fofoo.obj", "--", "foo.c"];
        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments(args.clone()) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        // MSVC doesn't support double dashes. If we got one, we'll pass them
        // through to MSVC for it to error out.
        assert!(!double_dash_input);
        assert_eq!(ovec!["--"], common_args);

        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_clang(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert!(double_dash_input);
        assert!(common_args.is_empty());

        let args = ovec!["-c", "-Fofoo.obj", "foo.c", "--"];
        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_clang(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        // Double dash after input file is ignored.
        assert!(!double_dash_input);
        assert!(common_args.is_empty());

        let args = ovec!["-c", "-Fofoo.obj", "foo.c", "--", "bar.c"];
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments_clang(args)
        );

        let args = ovec!["-c", "-Fofoo.obj", "foo.c", "--", "-fPIC"];
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"-fPIC\"]".to_string())),
            parse_arguments_clang(args)
        );
    }

    #[test]
    fn parse_clang_response_file_is_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let rsp = dir.path().join("args.rsp");
        // UTF-8 "é" without a BOM: clang-cl reads it as one character.
        std::fs::write(&rsp, "-DFOO=café\n").unwrap();
        let at_file = OsString::from(format!("@{}", rsp.display()));
        let args = vec![OsString::from("-c"), OsString::from("foo.c"), at_file];
        let ParsedArguments {
            preprocessor_args, ..
        } = match parse_arguments_clang(args.clone()) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(ovec!["-DFOO=café"], preprocessor_args);

        // A BOM names another encoding.
        let utf16: Vec<u8> = "\u{feff}-DFOO=café\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        std::fs::write(&rsp, utf16).unwrap();
        let ParsedArguments {
            preprocessor_args, ..
        } = match parse_arguments_clang(args.clone()) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(ovec!["-DFOO=café"], preprocessor_args);

        // Bytes that aren't UTF-8 are left to the compiler: the @file is not expanded.
        std::fs::write(&rsp, b"-DFOO=caf\xe9\n").unwrap();
        assert_eq!(
            CompilerArguments::CannotCache("@", None),
            parse_arguments_clang(args)
        );
    }

    #[test]
    fn parse_argument_slashes() {
        let args = ovec!["-c", "foo.c", "/Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn parse_deps_arguments() {
        let arg_sets = vec![
            ovec!["-c", "foo.c", "/Fofoo.obj", "/depsfoo.obj.json"],
            ovec![
                "-c",
                "foo.c",
                "/Fofoo.obj",
                "/sourceDependenciesfoo.obj.json"
            ],
            ovec![
                "-c",
                "foo.c",
                "/Fofoo.obj",
                "/sourceDependencies",
                "foo.obj.json"
            ],
        ];

        for args in arg_sets {
            let ParsedArguments {
                input,
                language,
                outputs,
                preprocessor_args,
                msvc_show_includes,
                common_args,
                depfile,
                too_hard_for_preprocessor_cache_mode,
                ..
            } = match parse_arguments(args) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            assert_eq!(Some("foo.c"), input.to_str());
            assert_eq!(Language::C, language);
            assert_eq!(Some(PathBuf::from_str("foo.obj.json").unwrap()), depfile);
            assert!(too_hard_for_preprocessor_cache_mode.is_some());
            assert_map_contains!(
                outputs,
                (
                    "obj",
                    ArtifactDescriptor {
                        path: PathBuf::from("foo.obj"),
                        optional: false
                    }
                )
            );
            assert!(preprocessor_args.is_empty());
            assert!(common_args.is_empty());
            assert!(!msvc_show_includes);
        }
    }

    #[test]
    fn test_parse_arguments_clang_profile_generate() {
        for flag in [
            "-fprofile-instr-generate",
            "-fprofile-instr-generate=training.profraw",
            "-clang:-fprofile-instr-generate=training.profraw",
        ] {
            let CompilerArguments::Ok(parsed) = parse_arguments_clang(ovec!["-c", "foo.c", flag])
            else {
                panic!("Expected cacheable clang-cl arguments for {flag}");
            };
            // Passing the flag through is not enough: profile_generate selects -E
            // instead of -EP so preprocessing preserves line markers.
            assert!(parsed.profile_generate, "{flag}");
            assert_eq!(parsed.common_args, ovec![flag]);
        }
    }

    #[test]
    fn test_parse_arguments_clang_profile_use() {
        let cwd = std::env::current_dir().unwrap();
        for flag in ["-fprofile-instr-use", "-fprofile-use"] {
            let option = format!("{flag}=profile.profdata");
            let args = ovec!["-c", "foo.c", option.clone()];
            let parsed = match parse_arguments_clang(args.clone()) {
                CompilerArguments::Ok(parsed) => parsed,
                other => panic!("Unexpected parse result: {other:?}"),
            };
            assert_eq!(parsed.common_args, ovec![option]);
            assert_eq!(parsed.extra_hash_files, vec![cwd.join("profile.profdata")]);
            assert!(matches!(
                parse_arguments(args),
                CompilerArguments::CannotCache(..)
            ));
        }
    }

    #[test]
    fn test_parse_arguments_xclang_plugin_arg_value_cacheable() {
        let a = match parse_arguments_clang(ovec![
            "-c",
            "-Xclang",
            "-add-plugin",
            "-Xclang",
            "blink-gc-plugin",
            "-Xclang",
            "-plugin-arg-blink-gc-plugin",
            "-Xclang",
            "no-members-in-stack-allocated",
            "foo.c"
        ]) {
            CompilerArguments::Ok(a) => a,
            other => panic!("Unexpected parse result: {other:?}"),
        };
        assert_eq!(
            ovec![
                "-Xclang",
                "-add-plugin",
                "-Xclang",
                "blink-gc-plugin",
                "-Xclang",
                "-plugin-arg-blink-gc-plugin",
                "-Xclang",
                "no-members-in-stack-allocated"
            ],
            a.common_args
        );
    }

    #[test]
    fn test_parse_arguments_xclang_unknown_value_not_cacheable() {
        let args = ovec![
            "-c",
            "-Xclang",
            "-mlink-bitcode-file",
            "-Xclang",
            "policy.bc",
            "foo.c"
        ];
        assert!(matches!(
            parse_arguments_clang(args),
            CompilerArguments::CannotCache(
                "Can't handle Raw or UnknownFlag arguments with -Xclang",
                _
            )
        ));
    }

    #[test]
    fn test_parse_arguments_clang_passthrough() {
        let args = ovec![
            "-Fohost_dictionary.obj",
            "-c",
            "-Xclang",
            "-MP",
            "-Xclang",
            "-dependency-file",
            "-Xclang",
            ".deps/host_dictionary.obj.pp",
            "-Xclang",
            "-MT",
            "-Xclang",
            "host_dictionary.obj",
            "-clang:-fprofile-generate",
            "-clang:-fprofile-use=xyz.profdata",
            "dictionary.c"
        ];
        let ParsedArguments {
            dependency_args,
            preprocessor_args,
            common_args,
            profile_generate,
            extra_hash_files,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert!(profile_generate);
        assert!(preprocessor_args.is_empty());
        assert_eq!(
            dependency_args,
            ovec!(
                "-Xclang",
                "-MP",
                "-Xclang",
                "-dependency-file",
                "-Xclang",
                ".deps/host_dictionary.obj.pp",
                "-Xclang",
                "-MT",
                "-Xclang",
                "host_dictionary.obj"
            )
        );
        assert_eq!(
            common_args,
            ovec!(
                "-clang:-fprofile-generate",
                "-clang:-fprofile-use=xyz.profdata"
            )
        );
        assert_eq!(
            extra_hash_files,
            ovec!(std::env::current_dir().unwrap().join("xyz.profdata"))
        );
    }

    #[test]
    fn test_parse_arguments_clang_cl_cxx20_modules() {
        let args = ovec![
            "-c",
            "-x",
            "c++-module",
            "-fmodule-output=m.pcm",
            "-fmodule-file=n=n.pcm",
            "-fmodule-file=o.pcm",
            "m.cpp"
        ];
        let a = match parse_arguments_clang(args.clone()) {
            CompilerArguments::Ok(a) => a,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Language::CxxModule, a.language);
        assert_eq!(Path::new("m.pcm"), a.outputs["module"].path);
        assert!(!a.outputs["module"].optional);
        // Two-letter flags are normalized to their joined form.
        assert_eq!(
            ovec![
                "-xc++-module",
                "-fmodule-output=m.pcm",
                "-fmodule-file=n=n.pcm",
                "-fmodule-file=o.pcm"
            ],
            a.common_args
        );
        let joined = ovec![
            "-c",
            "-xc++-module",
            "-fmodule-output=m.pcm",
            "-fmodule-file=n=n.pcm",
            "-fmodule-file=o.pcm",
            "m.cpp"
        ];
        assert_eq!(
            parse_arguments_clang(args.clone()),
            parse_arguments_clang(joined)
        );
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            ovec![cwd.join("n.pcm"), cwd.join("o.pcm")],
            a.extra_hash_files
        );
        let a = match parse_arguments_clang(ovec!["-c", "-fmodule-file=o.pcm", "u.cpp"]) {
            CompilerArguments::Ok(a) => a,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(ovec![cwd.join("o.pcm")], a.extra_hash_files);

        let paired = "-x c++-module without -fmodule-output= or vice versa";
        for (args, why) in [
            (ovec!["-c", "-x", "c++-module", "m.cpp"], paired),
            (ovec!["-c", "-xc++-module", "m.cpp"], paired),
            (ovec!["-c", "-fmodule-output=m.pcm", "m.cppm"], paired),
            (
                ovec![
                    "-c",
                    "-x",
                    "c++-module",
                    "-fmodule-output=m.pcm",
                    "-Tpm.cpp"
                ],
                "-x c++-module with /Tc or /Tp",
            ),
            (ovec!["-c", "-fmodule-output", "m.cppm"], "-fmodule-output"),
            (ovec!["-c", "-fmodule-file=", "u.cpp"], "-fmodule-file"),
            (ovec!["-c", "-x", "c++", "m.cpp"], "-x"),
        ] {
            assert_eq!(
                CompilerArguments::CannotCache(why, None),
                parse_arguments_clang(args)
            );
        }
        for (args, why) in [
            (ovec!["-c", "-fmodule-file=m.pcm", "u.cpp"], "-fmodule-file"),
            (args, "-x"),
        ] {
            assert_eq!(
                CompilerArguments::CannotCache(why, None),
                parse_arguments(args)
            );
        }
    }

    #[test]
    fn test_parse_arguments_extra() {
        let args = ovec!["-c", "foo.c", "-foo", "-Fofoo.obj", "-bar"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["-foo", "-bar"]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_values() {
        let args = ovec![
            "-c",
            "foo.c",
            "-FI",
            "file",
            "-imsvc",
            "/a/b/c",
            "-Fofoo.obj",
            "/showIncludes",
            "/winsysroot../../some/dir"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert_eq!(preprocessor_args, ovec!["-FIfile", "-imsvc/a/b/c"]);
        // /showIncludes changes the stdout a cache hit must replay, so it belongs
        // in common_args, which is hashed into the cache key.
        assert!(dependency_args.is_empty());
        assert_eq!(
            common_args,
            ovec!["/showIncludes", "/winsysroot../../some/dir"]
        );
        assert!(msvc_show_includes);
    }

    #[test]
    #[cfg(windows)]
    fn parse_argument_output_file_trailing_backslash() {
        let args = ovec!["-c", "foo.c", "/Fomyrelease\\folder\\"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("myrelease/folder/foo.obj"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    #[cfg(windows)]
    fn parse_argument_output_file_trailing_slash_multi_extension() {
        let args = ovec!["/c", "foo.pb.c", "-Fomyrelease\\folder/"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.pb.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("myrelease/folder/foo.pb.obj"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_pdb() {
        let args = ovec!["-c", "foo.c", "-Zi", "-Fdfoo.pdb", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            ),
            (
                "pdb",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.pdb"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["-Zi", "-Fdfoo.pdb"]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_pdb_no_extension() {
        // Test that .pdb extension is appended when /Fd argument lacks an extension
        let args = ovec!["-c", "foo.c", "-Zi", "-Fdfoo", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            ),
            (
                "pdb",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.pdb"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["-Zi", "-Fdfoo"]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_pdb_with_extension() {
        // Test that .pdb extension is NOT duplicated when already present
        let args = ovec!["-c", "foo.c", "-Zi", "-Fdfoo.pdb", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            ),
            (
                "pdb",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.pdb"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["-Zi", "-Fdfoo.pdb"]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_pdb_custom_extension() {
        // Test that custom extensions are preserved
        let args = ovec!["-c", "foo.c", "-Zi", "-Fdfoo.db", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            ),
            (
                "pdb",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.db"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["-Zi", "-Fdfoo.db"]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_pdb_path_with_extension() {
        // Test that .pdb is appended only to the filename when path is given
        let args = ovec!["-c", "foo.c", "-Zi", "-Fdoutput/foo", "-Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            ),
            (
                "pdb",
                ArtifactDescriptor {
                    path: PathBuf::from("output/foo.pdb"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["-Zi", "-Fdoutput/foo"]);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_split_option_at_file() {
        for args in [
            ovec!["-c", "foo.c", "-Fofoo.obj", "-external:I@rsp"],
            ovec!["-c", "foo.c", "-Fofoo.obj", "-Xclang", "-include@rsp"],
            ovec!["-c", "foo.c", "-Fofoo.obj", "-clang:-include@rsp"],
        ] {
            assert_eq!(
                CompilerArguments::CannotCache("@", None),
                parse_arguments(args.clone()),
                "{args:?}"
            );
        }
    }

    #[test]
    fn test_parse_arguments_external_include() {
        // Parsing -external:I relies on -experimental:external being parsed
        // and placed into common_args.
        let args = ovec![
            "-c",
            "foo.c",
            "-Fofoo.obj",
            "-experimental:external",
            "-external:templates-",
            "-external:I",
            "path/to/system/includes"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false
                }
            )
        );
        assert_eq!(1, outputs.len());
        assert!(preprocessor_args.is_empty());
        assert_eq!(
            common_args,
            ovec![
                "-experimental:external",
                "-external:templates-",
                "-external:I",
                "path/to/system/includes"
            ]
        );
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_external_warning_suppression_forward_slashes() {
        // Parsing /external:W relies on /experimental:external being parsed
        // and placed into common_args.
        for n in 0..5 {
            let args = ovec![
                "-c",
                "foo.c",
                "/Fofoo.obj",
                "/experimental:external",
                format!("/external:W{}", n)
            ];
            let ParsedArguments {
                input,
                language,
                outputs,
                preprocessor_args,
                msvc_show_includes,
                common_args,
                ..
            } = match parse_arguments(args) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            assert_eq!(Some("foo.c"), input.to_str());
            assert_eq!(Language::C, language);
            assert_map_contains!(
                outputs,
                (
                    "obj",
                    ArtifactDescriptor {
                        path: PathBuf::from("foo.obj"),
                        optional: false
                    }
                )
            );
            assert_eq!(1, outputs.len());
            assert!(preprocessor_args.is_empty());
            assert_eq!(
                common_args,
                ovec!["/experimental:external", format!("/external:W{}", n)]
            );
            assert!(!msvc_show_includes);
        }
    }

    #[test]
    fn test_parse_arguments_experimental_c11atomics() {
        let args = ovec!["/experimental:c11atomics", "-c", "foo.c", "/Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_eq!(common_args, ovec!["/experimental:c11atomics"]);
    }

    #[test]
    fn test_parse_arguments_feature() {
        let args = ovec!["/feature:rcpc", "-c", "foo.c", "/Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false,
                }
            )
        );
        assert_eq!(1, outputs.len());
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["/feature:rcpc"]);
    }

    #[test]
    fn test_parse_arguments_openmp() {
        let args = ovec!["/openmp:llvm", "-c", "foo.c", "/Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false,
                }
            )
        );
        assert_eq!(1, outputs.len());
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["/openmp:llvm"]);
    }

    #[test]
    fn test_parse_arguments_zl() {
        let args = ovec!["/Zl", "-c", "foo.c", "/Fofoo.obj"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            common_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.obj"),
                    optional: false,
                }
            )
        );
        assert_eq!(1, outputs.len());
        assert!(preprocessor_args.is_empty());
        assert_eq!(common_args, ovec!["/Zl"]);
    }

    #[test]
    fn test_parse_arguments_empty_args() {
        assert_eq!(CompilerArguments::NotCompilation, parse_arguments(vec![]));
    }

    #[test]
    fn test_parse_arguments_not_compile() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments(ovec!["-Fofoo", "foo.c"])
        );
    }

    #[test]
    fn test_parse_arguments_passthrough() {
        let args = ovec![
            "-Oy",
            "-Qpar",
            "-Qpar-",
            "-Gw",
            "/arm64EC",
            "/fastfail",
            "/d1nodatetime",
            "/d20bforceinline",
            "-EHa",
            "-await:strict",
            "/YI",
            "-Y-",
            "/YI-",
            "-Zf",
            "-Fmdictionary-map",
            "-c",
            "-Fohost_dictionary.obj",
            "dictionary.c"
        ];
        let ParsedArguments {
            input,
            common_args,
            dependency_args,
            preprocessor_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("dictionary.c"), input.to_str());
        assert!(preprocessor_args.is_empty());
        assert!(dependency_args.is_empty());
        assert!(!common_args.is_empty());
        assert_eq!(
            common_args,
            ovec!(
                "-Oy",
                "-Qpar",
                "-Qpar-",
                "-Gw",
                "/arm64EC",
                "/fastfail",
                "/d1nodatetime",
                "/d20bforceinline",
                "-EHa",
                "-await:strict",
                "/YI",
                "-Y-",
                "/YI-",
                "-Zf",
                "-Fmdictionary-map"
            )
        );
    }

    /// They change the paths in the debug information, which the preprocessor does not
    /// show, so the key needs them.
    #[test]
    fn test_parse_arguments_path_mapping() {
        let flags = ovec![
            "/experimental:deterministic",
            r"/pathmap:C:\checkout=X:\src",
            r"-pathmap:C:\other=X:\other",
            r"/d1trimfile:C:\checkout\",
            r"-d1trimfile:C:\other\"
        ];
        let mut args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        args.extend_from_slice(&flags);
        let CompilerArguments::Ok(parsed) = parse_arguments(args) else {
            panic!("not cacheable")
        };
        assert_eq!(parsed.common_args, flags);
        assert!(parsed.preprocessor_args.is_empty());
    }

    #[test]
    fn test_parse_arguments_passthrough_additional() {
        let args = ovec![
            "-GX-",
            "-Gu",
            "-Gu-",
            "-LN",
            "-PD",
            "-PH",
            "-Qpar-report:1",
            "-Qpar-report:2",
            "-Qspectre-",
            "-external:templates-",
            "-forceInterlockedFunctions",
            "-forceInterlockedFunctions-",
            "-fpcvt:IA",
            "/fpcvt:BC",
            "-guard:ehcont",
            "/guard:ehcont-",
            "-jumptablerdata",
            "-options:strict",
            "-presetPadding",
            "-vlen",
            "-vlen=256",
            "-volatileMetadata",
            "-volatileMetadata-",
            "-c",
            "-Fofoo.obj",
            "foo.c"
        ];
        let ParsedArguments {
            input,
            common_args,
            dependency_args,
            preprocessor_args,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert!(preprocessor_args.is_empty());
        assert!(dependency_args.is_empty());
        assert_eq!(
            common_args,
            ovec!(
                "-GX-",
                "-Gu",
                "-Gu-",
                "-LN",
                "-PD",
                "-PH",
                "-Qpar-report:1",
                "-Qpar-report:2",
                "-Qspectre-",
                "-external:templates-",
                "-forceInterlockedFunctions",
                "-forceInterlockedFunctions-",
                "-fpcvt:IA",
                "/fpcvt:BC",
                "-guard:ehcont",
                "/guard:ehcont-",
                "-jumptablerdata",
                "-options:strict",
                "-presetPadding",
                "-vlen",
                "-vlen=256",
                "-volatileMetadata",
                "-volatileMetadata-"
            )
        );
    }

    #[test]
    fn test_parse_arguments_dynamicdeopt() {
        assert_eq!(
            CompilerArguments::CannotCache("-dynamicdeopt", None),
            parse_arguments(ovec!["-c", "foo.c", "-Fofoo.obj", "-dynamicdeopt"])
        );
    }

    #[test]
    fn test_parse_arguments_dynamicdeopt_suffix() {
        assert_eq!(
            CompilerArguments::CannotCache("-dynamicdeopt:suffix", None),
            parse_arguments(ovec![
                "-c",
                "foo.c",
                "-Fofoo.obj",
                "-dynamicdeopt:suffix",
                "foo"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_dynamicdeopt_sync() {
        assert_eq!(
            CompilerArguments::CannotCache("-dynamicdeopt:sync", None),
            parse_arguments(ovec!["-c", "foo.c", "-Fofoo.obj", "-dynamicdeopt:sync"])
        );
    }

    #[test]
    fn test_parse_arguments_experimental_log_file() {
        assert_eq!(
            CompilerArguments::CannotCache("-experimental:log", None),
            parse_arguments(ovec![
                "-c",
                "foo.c",
                "-Fofoo.obj",
                "-experimental:log",
                "foo"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_experimental_log_directory() {
        assert_eq!(
            CompilerArguments::CannotCache("-experimental:log", None),
            parse_arguments(ovec![
                "-c",
                "foo.c",
                "-Fofoo.obj",
                "-experimental:log",
                "foo\\"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_ft() {
        assert_eq!(
            CompilerArguments::CannotCache("-Ft", None),
            parse_arguments(ovec!["-c", "foo.c", "-Fofoo.obj", "-Ft/hello/world"])
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs_single() {
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments(ovec!["-c", "foo.c", "-Fofoo.obj", "bar.c"])
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs_multiple() {
        assert_eq!(
            CompilerArguments::CannotCache(
                "multiple input files",
                Some("[\"bar.c\", \"baz.c\"]".to_string())
            ),
            parse_arguments(ovec!["-c", "foo.c", "-Fofoo.obj", "bar.c", "baz.c"])
        );
    }

    #[test]
    fn test_parse_arguments_unsupported() {
        assert_eq!(
            CompilerArguments::CannotCache("-FA", None),
            parse_arguments(ovec!["-c", "foo.c", "-Fofoo.obj", "-FA"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-Fa", None),
            parse_arguments(ovec!["-Fa", "-c", "foo.c", "-Fofoo.obj"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-FR", None),
            parse_arguments(ovec!["-c", "foo.c", "-FR", "-Fofoo.obj"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-Fp", None),
            parse_arguments(ovec!["-c", "-Fpfoo.h", "foo.c"])
        );

        assert_eq!(
            CompilerArguments::CannotCache("-Yc", None),
            parse_arguments(ovec!["-c", "-Ycfoo.h", "foo.c"])
        );
    }

    #[test]
    fn test_include_paths() {
        let include_paths = |args: &[&str], env_vars: &[(&str, &str)]| {
            let mut arguments = ovec!["-c", "-Foa.obj", "a.cpp"];
            arguments.extend(args.iter().map(OsString::from));
            let CompilerArguments::Ok(parsed) = parse_arguments_clang(arguments) else {
                panic!("not cacheable: {args:?}");
            };
            let env_vars: Vec<_> = env_vars
                .iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect();
            let msvc = Msvc {
                includes_prefix: String::new(),
                is_clang: true,
                version: None,
                has_source_dependencies: false,
            };
            msvc.include_paths(&parsed, &env_vars)
        };
        let paths = ["a", "b", "c.h", "d"].map(PathBuf::from);
        let args = ["-Ia", "/I", "b", "-FIc.h", "/external:Id"];
        assert_eq!(include_paths(&args, &[]), paths);
        for args in [
            &["-imsvc", "dir"][..],
            &["/winsysroot", "dir"],
            &["/winsysrootdir"],
            &["/clang:-Idir"],
            &["/clang:-isystem", "/clang:dir"],
            &["/clang:-isystemdir"],
            &["/clang:-idirafterdir"],
            &["/clang:-iquotedir"],
            &["-Xclang", "-include", "-Xclang", "dir"],
            &["-Xclang", "-ivfsoverlay", "-Xclang", "dir"],
            &["/clang:-imacros", "/clang:dir"],
            &["/clang:--include-directory=dir"],
            &["/clang:--include-directory", "/clang:dir"],
            &["-resource-dir=dir"],
            &["-vctoolsdirdir"],
            &["-winsdkdirdir"],
            &["--sysroot=dir"],
        ] {
            assert_eq!(include_paths(args, &[]), [Path::new("dir")], "{args:?}");
        }
        let env_vars = [
            ("INCLUDE", r"C:\a;;b"),
            ("EXTERNAL_INCLUDE", "c"),
            ("LIB", "d"),
        ];
        let paths = [r"C:\a", "b", "c"].map(PathBuf::from);
        assert_eq!(include_paths(&[], &env_vars), paths);
        assert_eq!(
            include_paths(&["-external:env:LIB"], &env_vars[2..]),
            ["d"].map(PathBuf::from)
        );

        // An absolute path looks like a flag on Linux.
        let args = ["/clang:--include-directory", "/clang:/dir"];
        assert_eq!(include_paths(&args, &[]), [Path::new("/dir")]);

        let dirs = std::env::join_paths(["a", "b"]).unwrap();
        for name in ["CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"] {
            let env_vars = [(name, dirs.to_str().unwrap())];
            let paths = ["a", "b"].map(PathBuf::from);
            assert_eq!(include_paths(&[], &env_vars), paths, "{name}");
        }
    }

    #[test]
    fn test_depend_mode_arg() {
        let depend_mode_arg = |has_source_dependencies, value: &str, extra: &[&str]| {
            let msvc = Msvc {
                includes_prefix: String::new(),
                is_clang: false,
                version: None,
                has_source_dependencies,
            };
            let mut args = ovec!["-c", "a.cpp", "-Foout/a.obj"];
            args.extend(extra.iter().map(OsString::from));
            let CompilerArguments::Ok(parsed) = parse_arguments(args) else {
                panic!("not cacheable: {extra:?}");
            };
            let env_vars = [("SCCACHE_DEPEND".into(), value.into())];
            msvc.depend_mode_arg(&parsed, &env_vars, Path::new("cwd"))
        };
        assert_eq!(
            depend_mode_arg(true, "1", &["-DA"]),
            Some((
                "-sourceDependenciesout/a.obj.sccache".into(),
                "out/a.obj.sccache".into()
            ))
        );
        assert_eq!(
            depend_mode_arg(false, "1", &["-DA"]),
            Some(("-showIncludes".into(), "out/a.obj.sccache".into()))
        );
        assert_eq!(depend_mode_arg(true, "0", &[]), None);
        let long_path = format!("-Fo{}.obj", "a".repeat(250));
        for extra in [
            &["-DNOW=__TIME__"][..],
            &["/sourceDependencies", "a.json"],
            &["/clr"],
            &["-clr:pure"],
            &["/ZW"],
            &[&long_path],
        ] {
            assert_eq!(depend_mode_arg(true, "1", extra), None, "{extra:?}");
        }
    }

    #[test_case(true, 0 ; "asked for")]
    #[test_case(false, 0 ; "not asked for")]
    #[test_case(false, 2 ; "failed")]
    fn test_show_includes_command(is_shown: bool, status: ExitStatusValue) {
        let f = TestFixture::new();
        let creator = new_creator();
        let stdout = "a.cpp\nNote: including file: b.h\na.cpp(1): warning\n";
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(status), stdout, "")),
        );
        let runtime = single_threaded_runtime();
        let storage = std::sync::Arc::new(MockStorage::new(None, false));
        let service = server::SccacheService::mock_with_storage(storage, runtime.handle().clone());
        let command = ShowIncludesCommand {
            command: SingleCompileCommand {
                executable: f.bins[0].clone(),
                arguments: vec![],
                env_vars: vec![],
                cwd: f.tempdir.path().to_owned(),
                share_jobserver: false,
            },
            includes_prefix: "Note: including file: ".to_owned(),
            report: f.tempdir.path().join("a.obj.sccache"),
            is_shown,
        };
        let output = match command.execute(&service, &creator).wait() {
            Ok(output) => output,
            Err(e) => e.downcast::<ProcessError>().unwrap().0,
        };
        let hidden = "a.cpp\na.cpp(1): warning\n";
        let expected = if is_shown { stdout } else { hidden };
        assert_eq!(output.stdout, expected.as_bytes());
        let report = fs::read(&command.report).ok();
        assert_eq!(report, (status == 0).then(|| stdout.into()));
    }

    #[test]
    fn test_shown_includes() {
        let includes = |stdout: &[u8]| shown_includes(stdout, "Note: including file: ");
        let stdout =
            b"a.cpp\r\nNote: including file: C:\\b.h\r\nNote: including file:  C:\\c d.h\r\n\
            a.cpp(3): warning C4189: 'i'\r\n";
        assert_eq!(
            includes(stdout).unwrap(),
            ["C:\\b.h", "C:\\c d.h"].map(PathBuf::from)
        );
        assert!(includes(b"a.cpp\r\n").unwrap().is_empty());
        assert!(includes(b"a.cpp\r\nHinweis: Einlesen der Datei: C:\\b.h\r\n").is_err());
        assert!(includes(b"a.cpp\r\nNote: including file: C:\\a.tlh\r\n").is_err());
    }

    #[test]
    fn test_has_time_macro_in_pch() {
        let dir = tempfile::tempdir().unwrap();
        let pch = dir.path().join("a.pch");
        let predefined = "__DATE__ __TIME__ __TIMESTAMP__ ";
        // Twice, as the answers are remembered.
        for (macros, expected) in [("#define A 1", false), ("#define A __TIME__", true)].repeat(2) {
            fs::write(&pch, format!("{predefined}{macros}")).unwrap();
            for _ in 0..2 {
                assert_eq!(has_time_macro_in_pch(&pch).unwrap(), expected, "{macros}");
            }
        }
        // Without the predefined macros, it cannot be known.
        for contents in ["#define A 1", "__DATE__ __TIMESTAMP__ #define A 1"] {
            fs::write(&pch, contents).unwrap();
            assert!(has_time_macro_in_pch(&pch).unwrap(), "{contents}");
        }
    }

    #[test]
    fn test_included_files() {
        let files = |data: Value| {
            let report = json!({ "Version": "1.2", "Data": data }).to_string();
            included_files(report.as_bytes(), None)
        };
        assert_eq!(
            files(json!({
                "Source": "a.cpp",
                "ProvidedModule": "",
                "Includes": ["b.h", "\u{e9}.h"],
                "ImportedModules": []
            }))
            .unwrap(),
            ["b.h", "\u{e9}.h"].map(PathBuf::from)
        );
        for unsupported in [
            json!({ "Includes": [], "ImportedModules": [{ "Name": "std" }] }),
            json!({ "Includes": [], "PCH": "a.pch" }),
            json!({ "Includes": ["a.TLH"] }),
            json!({}),
        ] {
            assert!(files(unsupported.clone()).is_err(), "{unsupported}");
        }
    }

    #[test]
    fn test_included_files_with_a_pch() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = ["a.pch", "b.pch"].map(|name| dir.path().join(name));
        for pch in [&a, &b] {
            std::fs::write(pch, "").unwrap();
        }
        let report = json!({ "Data": { "Includes": ["a.h"], "PCH": a } }).to_string();
        let files = |used_pch| included_files(report.as_bytes(), used_pch);
        assert_eq!(files(Some(&a)).unwrap(), [Path::new("a.h")]);
        assert!(files(Some(&b)).is_err());
        assert!(files(None).is_err());
    }

    #[test]
    fn test_parse_arguments_pch() {
        let cwd = std::env::current_dir().unwrap();
        for (fp, name) in [
            ("-Fpout/a.pch", "out/a.pch"),
            // cl.exe adds the extension, and takes a colon.
            ("/Fpout/a", "out/a.pch"),
            ("-Fp:a.pch", "a.pch"),
        ] {
            let parse = |flag: &str| {
                let args = ovec!["-c", "-Z7", flag, fp, "-Foa.obj", "a.cpp"];
                let CompilerArguments::Ok(parsed) = parse_arguments(args) else {
                    panic!("not cacheable: {flag} {fp}");
                };
                assert_eq!(parsed.msvc_pch, Some(cwd.join(name)));
                assert_eq!(parsed.common_args, ovec!["-Z7", flag, fp]);
                parsed
            };
            let create = parse("-Ycpch.h");
            assert_eq!(create.outputs["pch"].path, Path::new(name));
            assert!(create.extra_hash_files.is_empty());
            let using = parse("/Yupch.h");
            assert!(!using.outputs.contains_key("pch"));
            assert_eq!(using.extra_hash_files, [cwd.join(name)]);
        }
    }

    #[test_case(&["-Yupch.h"], "-Yu" ; "the default name")]
    #[test_case(&["-Yupch.h", "-Fpout/"], "-Yu" ; "the default name in a directory")]
    #[test_case(&["-Yupch.h", "-Fpa.pch", "-Ycpch.h"], "-Yc" ; "both flags")]
    #[test_case(&["-Yupch.h", "-Fpa.pch", "/Y-"], "-Yu" ; "turned off")]
    #[test_case(&["-Yupch.h", "-Fpa.pch", "-Zi", "-Fda.pdb"], "-Yu" ; "a pdb")]
    #[test_case(&["-Yupch.h", "-Fpa.pch", "/analyze:WX-"], "-Yu" ; "code analysis")]
    fn test_parse_arguments_pch_unsupported(args: &[&str], why: &'static str) {
        let mut all = ovec!["-c", "-Foa.obj", "a.cpp"];
        all.extend(args.iter().map(OsString::from));
        assert_eq!(
            parse_arguments(all),
            CompilerArguments::CannotCache(why, None)
        );
    }

    #[test]
    fn test_pch_needs_depend_mode() {
        let msvc = Msvc {
            includes_prefix: String::new(),
            is_clang: false,
            version: None,
            has_source_dependencies: true,
        };
        let cwd = std::env::current_dir().unwrap();
        let args = ovec!["-c", "-Ycpch.h", "-Fpa.pch", "-Foa.obj", "a.cpp"];
        let on = [("SCCACHE_DEPEND".into(), "1".into())];
        let parsed = CCompilerImpl::parse_arguments(&msvc, &args, &cwd, &on);
        assert!(matches!(parsed, CompilerArguments::Ok(_)));
        assert_eq!(
            CCompilerImpl::parse_arguments(&msvc, &args, &cwd, &[]),
            CompilerArguments::CannotCache("precompiled header without depend mode", None)
        );
        let args = ovec!["-c", "-Yupch.h", "-Fpmissing.pch", "-Foa.obj", "a.cpp"];
        assert_eq!(
            CCompilerImpl::parse_arguments(&msvc, &args, &cwd, &on),
            CompilerArguments::CannotCache("missing precompiled header", None)
        );
    }

    #[test]
    fn test_parse_arguments_cxx20_modules_unsupported() {
        // C++20 modules are not yet supported in MSVC mode

        // /interface - indicates the input is a module interface
        assert_eq!(
            CompilerArguments::CannotCache("-interface", None),
            parse_arguments(ovec!["-c", "foo.ixx", "-Fofoo.obj", "-interface"])
        );

        // /internalPartition - indicates the input is an internal partition
        assert_eq!(
            CompilerArguments::CannotCache("-internalPartition", None),
            parse_arguments(ovec!["-c", "foo.ixx", "-Fofoo.obj", "-internalPartition"])
        );

        // /ifcOutput - specifies output path for IFC (module interface)
        assert_eq!(
            CompilerArguments::CannotCache("-ifcOutput", None),
            parse_arguments(ovec![
                "-c",
                "foo.ixx",
                "-Fofoo.obj",
                "-ifcOutput",
                "foo.ifc"
            ])
        );

        // /ifcOnly - only produce IFC, no object file
        assert_eq!(
            CompilerArguments::CannotCache("-ifcOnly", None),
            parse_arguments(ovec!["-c", "foo.ixx", "-ifcOnly"])
        );

        // /ifcSearchDir - directory to search for IFC files
        assert_eq!(
            CompilerArguments::CannotCache("-ifcSearchDir", None),
            parse_arguments(ovec![
                "-c",
                "foo.cpp",
                "-Fofoo.obj",
                "-ifcSearchDir",
                "/path/to/ifcs"
            ])
        );

        // /reference - reference a named module IFC
        assert_eq!(
            CompilerArguments::CannotCache("-reference", None),
            parse_arguments(ovec![
                "-c",
                "foo.cpp",
                "-Fofoo.obj",
                "-reference",
                "mymodule=mymodule.ifc"
            ])
        );

        // /stdIfcDir - directory for standard library IFCs
        assert_eq!(
            CompilerArguments::CannotCache("-stdIfcDir", None),
            parse_arguments(ovec![
                "-c",
                "foo.cpp",
                "-Fofoo.obj",
                "-stdIfcDir",
                "/path/to/std/ifcs"
            ])
        );

        // /ifcMap - specifies a module map file
        assert_eq!(
            CompilerArguments::CannotCache("-ifcMap", None),
            parse_arguments(ovec![
                "-c",
                "foo.cpp",
                "-Fofoo.obj",
                "-ifcMap",
                "module.map"
            ])
        );
    }

    #[test]
    fn test_responsefile_missing() {
        assert_eq!(
            CompilerArguments::CannotCache("@", None),
            parse_arguments(ovec!["-c", "foo.c", "@foo", "-Fofoo.obj"])
        );
    }

    #[test]
    fn test_responsefile_absolute_path() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        let cmd_file_path = td.path().join("foo");
        {
            let mut file = File::create(&cmd_file_path).unwrap();
            let content = b"-c foo.c -o foo.o";
            file.write_all(content).unwrap();
        }
        let arg = format!("@{}", cmd_file_path.display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(ovec![arg]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Failed to parse @-file, err: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_response_file_contents() {
        let args = ovec![
            "/I",
            r"C:\with space\",
            r#"/DA="b\\c""#,
            r#"/DD=e\""#,
            "",
            "tab\tand/slash",
            "/Iкаталог"
        ];
        let contents = response_file_contents(&args).unwrap();
        let mut contents = contents.as_slice();
        let contents = read_text(&mut contents, false).unwrap();
        assert!(contents.starts_with(r#""/I" "C:\with space\\" "/DA=\"b\\c\"" "/DD=e\\\"" "" "#));
        let read_back: Vec<_> = SplitMsvcResponseFileArgs::from(&contents)
            .map(OsString::from)
            .collect();
        assert_eq!(read_back, args);

        // An option ends at the end of the line, and clang-cl expands a nested `@file`.
        assert!(response_file_contents(&["/DA=b\nc".into()]).is_none());
        assert!(response_file_contents(&["/I".into(), "@dir".into()]).is_none());
    }

    /// Both commands get the same arguments as without the limit of the platform.
    #[test]
    fn test_long_command_line() {
        let mut args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        args.extend((0..3000).map(|i| format!("-Imissing/{i:05}").into()));
        let CompilerArguments::Ok(parsed_args) = parse_arguments(args) else {
            panic!("not cacheable")
        };
        let f = TestFixture::new();
        let (executable, cwd) = (&f.bins[0], f.tempdir.path());
        // The arguments in `CL` are among the parsed ones already.
        let env_vars = [("CL", "/DA"), ("INCLUDE", "inc")].map(|(k, v)| (k.into(), v.into()));
        let creator = new_creator();
        let next_command_gets = |expected: Vec<OsString>| {
            creator.lock().unwrap().next_command_inspects(move |cmd| {
                assert_eq!(cmd.env, [("INCLUDE".into(), "inc".into())]);
                if cfg!(windows) {
                    let [arg] = &*cmd.args else {
                        panic!("{} arguments", cmd.args.len())
                    };
                    let mut file = File::open(arg.to_str().unwrap().strip_prefix('@').unwrap())?;
                    let contents = read_text(&mut file, false)?;
                    let args = SplitMsvcResponseFileArgs::from(&contents).map(OsString::from);
                    assert!(args.eq(expected.iter().cloned()));
                } else {
                    assert_eq!(cmd.args, expected);
                }
                Ok(MockChild::new(exit_status(0), "", ""))
            });
        };

        next_command_gets(preprocess_args(&parsed_args, false, false, false, false));
        preprocess(
            &creator,
            executable,
            &parsed_args,
            cwd,
            &env_vars,
            false,
            "",
            false,
            false,
            false,
        )
        .wait()
        .unwrap();

        let transformer = &mut dist::PathTransformer::new();
        let (command, ..) =
            generate_compile_commands(transformer, executable, &parsed_args, cwd, &env_vars)
                .unwrap();
        next_command_gets(command.arguments);
        let msvc = Msvc {
            includes_prefix: String::new(),
            is_clang: false,
            version: None,
            has_source_dependencies: true,
        };
        let (command, ..) = msvc
            .generate_compile_commands(transformer, executable, &parsed_args, cwd, &env_vars, false)
            .unwrap();
        assert_eq!(command.get_cwd(), cwd);
        assert_eq!(command.get_env_vars(), [("INCLUDE".into(), "inc".into())]);
        let runtime = single_threaded_runtime();
        let storage = std::sync::Arc::new(MockStorage::new(None, false));
        let service = server::SccacheService::mock_with_storage(storage, runtime.handle().clone());
        command.execute(&service, &creator).wait().unwrap();
    }

    #[test]
    fn test_responsefile_relative_path() {
        // Generate the tempdir in the currentdir so we can use a relative path in this test.
        // MSVC allows relative paths to response files, so we must support that.
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir_in("./")
            .unwrap();
        let relative_to_tmp = td
            .path()
            .strip_prefix(std::env::current_dir().unwrap())
            .unwrap();
        let cmd_file_path = relative_to_tmp.join("foo");
        {
            let mut file = File::create(&cmd_file_path).unwrap();
            let content = b"-c foo.c -o foo.o";
            file.write_all(content).unwrap();
        }
        let arg = format!("@{}", cmd_file_path.display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(ovec![arg]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Failed to parse @-file, err: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_responsefile_with_quotes() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        let cmd_file_path = td.path().join("foo");
        {
            let mut file = File::create(&cmd_file_path).unwrap();
            let content = b"-c \"Foo Bar.c\" -o foo.o";
            file.write_all(content).unwrap();
        }
        let arg = format!("@{}", cmd_file_path.display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(ovec![arg]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Failed to parse @-file, err: {:?}", o),
        };
        assert_eq!(Some("Foo Bar.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_responsefile_multiline() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        let cmd_file_path = td.path().join("foo");
        {
            let mut file = File::create(&cmd_file_path).unwrap();
            let content = b"\n-c foo.c\n-o foo.o";
            file.write_all(content).unwrap();
        }
        let arg = format!("@{}", cmd_file_path.display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(ovec![arg]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Failed to parse @-file, err: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_responsefile_multiline_cr() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        let cmd_file_path = td.path().join("foo");
        {
            let mut file = File::create(&cmd_file_path).unwrap();
            let content = b"\r-c foo.c\r-o foo.o";
            file.write_all(content).unwrap();
        }
        let arg = format!("@{}", cmd_file_path.display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(ovec![arg]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Failed to parse @-file, err: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_responsefile_encoding_utf16le() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        let cmd_file_path = td.path().join("foo");
        {
            let mut file = File::create(&cmd_file_path).unwrap();
            // pre-encoded with utf16le
            let content: [u8; 0x26] = [
                0xFF, 0xFE, // little endian BOM
                // `-c foo€.c -o foo.o`
                0x2D, 0x00, 0x63, 0x00, 0x20, 0x00, 0x66, 0x00, 0x6F, 0x00, 0x6F, 0x00, 0xAC, 0x20,
                0x2E, 0x00, 0x63, 0x00, 0x20, 0x00, 0x2D, 0x00, 0x6F, 0x00, 0x20, 0x00, 0x66, 0x00,
                0x6F, 0x00, 0x6F, 0x00, 0x2E, 0x00, 0x6F, 0x00,
            ];
            file.write_all(&content).unwrap();
        }
        let arg = format!("@{}", cmd_file_path.display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(ovec![arg]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Failed to parse @-file, err: {:?}", o),
        };
        assert_eq!(Some("foo€.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    #[cfg(windows)]
    fn test_responsefile_decode_with_codepage_932() {
        // `-ID:\tmp\depbug\日本語` encoded as Shift-JIS (code page 932), no BOM
        let content = b"-ID:\\tmp\\depbug\\\x93\xfa\x96\x7b\x8c\xea";
        assert_eq!(
            decode_with_codepage(932, content).unwrap(),
            r"-ID:\tmp\depbug\日本語"
        );
    }

    #[test]
    #[cfg(windows)]
    fn test_responsefile_decode_with_codepage_932_invalid_sequence() {
        assert!(decode_with_codepage(932, b"\x82").is_err());
    }

    #[test]
    #[cfg(not(windows))]
    fn test_responsefile_encoding_win1252() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        let cmd_file_path = td.path().join("foo");
        {
            let mut file = File::create(&cmd_file_path).unwrap();
            // pre-encoded with Windows 1252
            let content: [u8; 0x12] = [
                // `-c foo€.c -o foo.o`
                // the euro symbol is 0x80 in Windows 1252 (and undefined in ISO-8859-1)
                0x2D, 0x63, 0x20, 0x66, 0x6F, 0x6F, 0x80, 0x2E, 0x63, 0x20, 0x2D, 0x6F, 0x20, 0x66,
                0x6F, 0x6F, 0x2E, 0x6F,
            ];
            file.write_all(&content).unwrap();
        }
        let arg = format!("@{}", cmd_file_path.display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments(ovec![arg]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Failed to parse @-file, err: {:?}", o),
        };
        assert_eq!(Some("foo€.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(common_args.is_empty());
        assert!(!msvc_show_includes);
    }

    #[test]
    #[cfg(windows)]
    fn test_responsefile_encoding_win1252_windows() {
        assert_eq!(
            decode_with_codepage(1252, b"-c foo\x80.c -o foo.o").unwrap(),
            "-c foo€.c -o foo.o"
        );
    }

    #[test]
    fn test_parse_arguments_missing_pdb() {
        assert_eq!(
            CompilerArguments::CannotCache("shared pdb", None),
            parse_arguments(ovec!["-c", "foo.c", "-Zi", "-Fofoo.obj"])
        );
    }

    #[test]
    fn test_parse_arguments_missing_edit_and_continue_pdb() {
        assert_eq!(
            CompilerArguments::CannotCache("shared pdb", None),
            parse_arguments(ovec!["-c", "foo.c", "-ZI", "-Fofoo.obj"])
        );
    }

    #[test]
    fn test_the_last_debug_information_format_counts() {
        for (args, has_pdb) in [
            (["-Zi", "-Z7"], false),
            (["-ZI", "-Z7"], false),
            (["-Z7", "-Zi"], true),
        ] {
            let mut arguments = ovec!["-c", "foo.c", "-Fdfoo.pdb", "-Fofoo.obj"];
            arguments.extend(args.map(OsString::from));
            let CompilerArguments::Ok(parsed) = parse_arguments(arguments) else {
                panic!("not cacheable: {args:?}");
            };
            assert_eq!(parsed.outputs.contains_key("pdb"), has_pdb, "{args:?}");
            assert_eq!(parsed.common_args[1..], args.map(OsString::from));
        }
    }

    #[test]
    fn test_analysis_report() {
        let report = |extra: &[&str]| {
            let mut args = ovec!["-c", "foo.c", "-Foout/foo.obj"];
            args.extend(extra.iter().map(OsString::from));
            match parse_arguments(args) {
                CompilerArguments::Ok(parsed) => {
                    Some(parsed.outputs.get("analysis").map(|a| a.path.clone()))
                }
                _ => None,
            }
        };
        let path = PathBuf::from("out/foo.nativecodeanalysis.xml");
        for (extra, expected) in [
            (&["/analyze"][..], Some(Some(path.clone()))),
            (&["-analyze:WX-"], Some(Some(path.clone()))),
            (&["/analyze-", "/analyze"], Some(Some(path))),
            (&[], Some(None)),
            (&["/analyze", "/analyze-"], Some(None)),
            (&["/analyze", "/analyze:autolog-"], Some(None)),
            (&["/analyze", "/analyze:logfoo.xml"], None),
            (&["/analyze:autolog"], None),
            (&["/analyze:only"], None),
        ] {
            assert_eq!(report(extra), expected, "{extra:?}");
        }
    }

    #[test]
    fn test_parse_arguments_pdb_directory() {
        // A trailing separator makes cl.exe write a shared vc<NNN>.pdb in that
        // directory, which cannot be cached as part of this compilation.
        for args in [
            ovec!["-c", "foo.c", "-Zi", "-Fdpdb\\", "-Fofoo.obj"],
            ovec!["-c", "foo.c", "-Zi", "-Fdpdb/", "-Fofoo.obj"],
        ] {
            assert_eq!(
                CompilerArguments::CannotCache("shared pdb", None),
                parse_arguments(args)
            );
        }

        // Without debug information cl.exe ignores -Fd entirely.
        let a = match parse_arguments(ovec!["-c", "foo.c", "-Fdpdb\\", "-Fofoo.obj"]) {
            CompilerArguments::Ok(a) => a,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert!(!a.outputs.contains_key("pdb"));

        // An explicit file name is a per-compilation artifact and can be cached.
        let a = match parse_arguments(ovec!["-c", "foo.c", "-Zi", "-Fdpdb\\foo.pdb", "-Fofoo.obj"])
        {
            CompilerArguments::Ok(a) => a,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Path::new("pdb\\foo.pdb"), a.outputs["pdb"].path);
    }

    #[test]
    fn test_preprocess_double_dash_input() {
        let args = ovec!["-c", "-Fofoo.o.bj", "--", "foo.c"];
        let parsed_args = match parse_arguments_clang(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            Path::new(""),
            true,
            true,
            false,
            true,
        );
        let expected_args = ovec!["-E", "-nologo", "-clang:-frewrite-includes", "--", "foo.c"];
        assert_eq!(cmd.args, expected_args);
    }

    #[test]
    fn test_preprocess_with_a_depfile() {
        let dir = tempfile::tempdir().unwrap();
        let preprocess_with = |arg: &str, is_clang, expected: Vec<OsString>| {
            let args = ovec!["-c", "foo.c", "-Fofoo.obj", arg];
            let CompilerArguments::Ok(parsed_args) =
                super::parse_arguments(&args, dir.path(), is_clang)
            else {
                panic!("not cacheable: {arg}")
            };
            let creator = new_creator();
            creator.lock().unwrap().next_command_inspects(move |cmd| {
                assert_eq!(cmd.args, expected);
                let includes = "Note: including file: a.h\n";
                Ok(MockChild::new(exit_status(0), "int foo;", includes))
            });
            let prefix = "Note: including file: ";
            preprocess(
                &creator,
                Path::new("cl"),
                &parsed_args,
                dir.path(),
                &[],
                false,
                prefix,
                false,
                false,
                is_clang,
            )
            .wait()
            .unwrap()
        };

        let expected = ovec![
            "-EP",
            "-nologo",
            "/sourceDependencies",
            "foo.json",
            "/WX-",
            "foo.c"
        ];
        let output = preprocess_with("-sourceDependenciesfoo.json", false, expected);
        assert_eq!(output.stdout, b"int foo;");

        // clang-cl cannot write it itself.
        let expected = ovec!["-EP", "-nologo", "-showIncludes", "foo.c"];
        let output = preprocess_with("-depsfoo.d", true, expected);
        assert!(output.stderr.is_empty());
        assert_eq!(
            fs::read_to_string(dir.path().join("foo.d")).unwrap(),
            "foo.obj: foo.c a.h \nfoo.c:\na.h:\n"
        );
    }

    #[test]
    fn test_preprocess_keeps_line_markers_for_preprocessor_cache() {
        let parsed_args = match parse_arguments(ovec!["-c", "foo.c", "-Fofoo.obj"]) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let preprocess_flag = |preprocessor_cache_mode| {
            let mut cmd = MockCommand::default();
            preprocess_cmd(
                &mut cmd,
                &parsed_args,
                Path::new(""),
                false,
                false,
                preprocessor_cache_mode,
                false,
            );
            cmd.args[0].clone()
        };
        assert_eq!(preprocess_flag(true), "-E");
        assert_eq!(preprocess_flag(false), "-EP");
    }

    #[test]
    fn test_compile_simple() {
        let creator = new_creator();
        let f = TestFixture::new();
        let parsed_args = ParsedArguments {
            input: "foo.c".into(),
            double_dash_input: false,
            language: Language::C,
            compilation_flag: "-c".into(),
            depfile: None,
            outputs: vec![(
                "obj",
                ArtifactDescriptor {
                    path: "foo.obj".into(),
                    optional: false,
                },
            )]
            .into_iter()
            .collect(),
            dependency_args: vec![],
            preprocessor_args: vec![],
            common_args: vec![],
            arch_args: vec![],
            unhashed_args: vec![],
            extra_dist_files: vec![],
            extra_hash_files: vec![],
            uses_external_assembler: false,
            msvc_show_includes: false,
            msvc_explicit_language: false,
            msvc_pch: None,
            profile_generate: false,
            color_mode: ColorMode::Auto,
            suppress_rewrite_includes_only: false,
            too_hard_for_preprocessor_cache_mode: None,
        };
        let runtime = single_threaded_runtime();
        let storage = MockStorage::new(None, false);
        let storage: std::sync::Arc<MockStorage> = std::sync::Arc::new(storage);
        let service = server::SccacheService::mock_with_storage(storage, runtime.handle().clone());
        let compiler = &f.bins[0];
        // Compiler invocation.
        next_command(&creator, Ok(MockChild::new(exit_status(0), "", "")));
        let mut path_transformer = dist::PathTransformer::new();
        let (command, dist_command, cacheable) = generate_compile_commands(
            &mut path_transformer,
            compiler,
            &parsed_args,
            f.tempdir.path(),
            &[],
        )
        .unwrap();
        #[cfg(feature = "dist-client")]
        assert!(dist_command.is_some());
        #[cfg(not(feature = "dist-client"))]
        assert!(dist_command.is_none());
        let _ = command.execute(&service, &creator).wait();
        assert_eq!(Cacheable::Yes, cacheable);
        // Ensure that we ran all processes.
        assert_eq!(0, creator.lock().unwrap().children.len());
    }

    #[test]
    fn test_compile_double_dash_input() {
        let args = ovec!["-c", "-Fofoo.obj", "--", "foo.c"];
        let parsed_args = match parse_arguments_clang(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let f = TestFixture::new();
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let (command, _, _) = generate_compile_commands(
            &mut path_transformer,
            compiler,
            &parsed_args,
            f.tempdir.path(),
            &[],
        )
        .unwrap();
        let expected_args = ovec!["-c", "-Fofoo.obj", "--", "foo.c"];
        assert_eq!(command.arguments, expected_args);
    }

    #[test]
    fn test_preprocess_explicit_language_input() {
        for (args, expected_input) in [
            (ovec!["-c", "-Fofoo.obj", "-Tp", "foo.cc"], "-Tpfoo.cc"),
            (ovec!["/c", "/Fofoo.obj", "/Tpfoo.cc"], "-Tpfoo.cc"),
            (ovec!["-c", "-Fofoo.obj", "-Tc", "foo.cpp"], "-Tcfoo.cpp"),
        ] {
            let parsed_args = match parse_arguments(args) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            let mut cmd = MockCommand::default();
            preprocess_cmd(
                &mut cmd,
                &parsed_args,
                Path::new(""),
                false,
                false,
                false,
                false,
            );
            let expected_args = ovec!["-EP", "-nologo", "/WX-", expected_input];
            assert_eq!(cmd.args, expected_args);
        }
    }

    #[test]
    fn test_compile_explicit_language_input() {
        let args = ovec!["-c", "-Fofoo.obj", "-Tp", "foo.cc"];
        let parsed_args = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let f = TestFixture::new();
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let (command, dist_command, _) = generate_compile_commands(
            &mut path_transformer,
            compiler,
            &parsed_args,
            f.tempdir.path(),
            &[],
        )
        .unwrap();
        let expected_args = ovec!["-c", "-Fofoo.obj", "-Tpfoo.cc"];
        assert_eq!(command.arguments, expected_args);
        #[cfg(feature = "dist-client")]
        assert_eq!(
            dist_command.expect("dist command").arguments,
            stringvec!["-c", "-Fofoo.obj", "-Tpfoo.cc"]
        );
        #[cfg(not(feature = "dist-client"))]
        assert!(dist_command.is_none());
    }

    #[test]
    fn test_compile_strips_cl_env() {
        let msvc = Msvc {
            includes_prefix: String::new(),
            is_clang: false,
            version: None,
            has_source_dependencies: true,
        };
        let cwd = std::env::current_dir().unwrap();
        let args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        let env = vec![
            ("CL".into(), "/Ox".into()),
            ("INCLUDE".into(), "C:\\inc".into()),
            ("_CL_".into(), "/Gy".into()),
        ];
        let parsed_args = match msvc.parse_arguments(&args, &cwd, &env) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let f = TestFixture::new();
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let (command, dist_command, _) = generate_compile_commands(
            &mut path_transformer,
            compiler,
            &parsed_args,
            f.tempdir.path(),
            &env,
        )
        .unwrap();
        assert!(command.arguments.iter().any(|arg| arg == "/Ox"));
        assert!(command.arguments.iter().any(|arg| arg == "/Gy"));
        assert!(
            command
                .env_vars
                .iter()
                .all(|(key, _)| key != "CL" && key != "_CL_")
        );
        assert!(
            command
                .env_vars
                .iter()
                .any(|(key, value)| key == "INCLUDE" && value == "C:\\inc")
        );
        #[cfg(feature = "dist-client")]
        {
            let dist_command = dist_command.expect("dist command");
            assert!(
                dist_command
                    .env_vars
                    .iter()
                    .all(|(key, _)| key != "CL" && key != "_CL_")
            );
            assert!(
                dist_command
                    .env_vars
                    .iter()
                    .any(|(key, value)| key == "INCLUDE" && value == "C:\\inc")
            );
        }
        #[cfg(not(feature = "dist-client"))]
        assert!(dist_command.is_none());
    }

    #[test]
    fn test_compile_strips_vs_unicode_output() {
        let msvc = Msvc {
            includes_prefix: String::new(),
            is_clang: false,
            version: None,
            has_source_dependencies: true,
        };
        let cwd = std::env::current_dir().unwrap();
        let args = ovec!["-c", "foo.c", "-Fofoo.obj"];
        let env = vec![
            ("VS_UNICODE_OUTPUT".into(), "1956".into()),
            ("INCLUDE".into(), "C:\\inc".into()),
        ];
        let parsed_args = match msvc.parse_arguments(&args, &cwd, &env) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let f = TestFixture::new();
        let compiler = &f.bins[0];
        let mut path_transformer = dist::PathTransformer::new();
        let (command, dist_command, _) = generate_compile_commands(
            &mut path_transformer,
            compiler,
            &parsed_args,
            f.tempdir.path(),
            &env,
        )
        .unwrap();
        assert!(
            command
                .env_vars
                .iter()
                .all(|(key, _)| key != "VS_UNICODE_OUTPUT"),
            "VS_UNICODE_OUTPUT reached the compile command: {:?}",
            command.env_vars
        );
        assert!(
            command
                .env_vars
                .iter()
                .any(|(key, value)| key == "INCLUDE" && value == "C:\\inc")
        );
        #[cfg(feature = "dist-client")]
        {
            let dist_command = dist_command.expect("dist command");
            assert!(
                dist_command
                    .env_vars
                    .iter()
                    .all(|(key, _)| key != "VS_UNICODE_OUTPUT")
            );
        }
        #[cfg(not(feature = "dist-client"))]
        assert!(dist_command.is_none());
    }

    #[test]
    fn test_compile_not_cacheable_pdb() {
        let creator = new_creator();
        let f = TestFixture::new();
        let pdb = f.touch("foo.pdb").unwrap();
        let parsed_args = ParsedArguments {
            input: "foo.c".into(),
            double_dash_input: false,
            language: Language::C,
            compilation_flag: "/c".into(),
            depfile: None,
            outputs: vec![
                (
                    "obj",
                    ArtifactDescriptor {
                        path: "foo.obj".into(),
                        optional: false,
                    },
                ),
                (
                    "pdb",
                    ArtifactDescriptor {
                        path: pdb,
                        optional: false,
                    },
                ),
            ]
            .into_iter()
            .collect(),
            dependency_args: vec![],
            preprocessor_args: vec![],
            common_args: vec![],
            arch_args: vec![],
            unhashed_args: vec![],
            extra_dist_files: vec![],
            extra_hash_files: vec![],
            uses_external_assembler: false,
            msvc_show_includes: false,
            msvc_explicit_language: false,
            msvc_pch: None,
            profile_generate: false,
            color_mode: ColorMode::Auto,
            suppress_rewrite_includes_only: false,
            too_hard_for_preprocessor_cache_mode: None,
        };
        let runtime = single_threaded_runtime();
        let storage = MockStorage::new(None, false);
        let storage: std::sync::Arc<MockStorage> = std::sync::Arc::new(storage);
        let service = server::SccacheService::mock_with_storage(storage, runtime.handle().clone());
        let compiler = &f.bins[0];
        // Compiler invocation.
        next_command(&creator, Ok(MockChild::new(exit_status(0), "", "")));
        let mut path_transformer = dist::PathTransformer::new();
        let (command, dist_command, cacheable) = generate_compile_commands(
            &mut path_transformer,
            compiler,
            &parsed_args,
            f.tempdir.path(),
            &[],
        )
        .unwrap();
        #[cfg(feature = "dist-client")]
        assert!(dist_command.is_some());
        #[cfg(not(feature = "dist-client"))]
        assert!(dist_command.is_none());
        let _ = command.execute(&service, &creator).wait();
        assert_eq!(Cacheable::No, cacheable);
        // Ensure that we ran all processes.
        assert_eq!(0, creator.lock().unwrap().children.len());
    }

    #[test]
    fn test_parse_fsanitize() {
        let args = ovec![
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-fsanitize=address",
            "-fsanitize=kernel-address",
            "/fsanitize=fuzzer",
            "/fsanitize-coverage=edge",
            "/fno-sanitize-coverage=inline-8bit-counters"
        ];
        let ParsedArguments { common_args, .. } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {o:?}"),
        };
        assert_eq!(
            ovec![
                "-fsanitize=address",
                "-fsanitize=kernel-address",
                "/fsanitize=fuzzer",
                "/fsanitize-coverage=edge",
                "/fno-sanitize-coverage=inline-8bit-counters"
            ],
            common_args
        );
    }

    #[test]
    fn test_parse_fsanitize_blacklist() {
        let args = ovec![
            "-c",
            "foo.c",
            "-o",
            "foo.o",
            "-fsanitize-blacklist=list.txt"
        ];
        let ParsedArguments {
            common_args,
            extra_hash_files,
            ..
        } = match parse_arguments(args) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(ovec!["-fsanitize-blacklist=list.txt"], common_args);
        assert_eq!(
            ovec![std::env::current_dir().unwrap().join("list.txt")],
            extra_hash_files
        );
    }

    #[test]
    #[cfg(windows)]
    fn local_oem_codepage_conversions() {
        use crate::util::wide_char_to_multi_byte;
        use windows_sys::Win32::Globalization::GetOEMCP;

        // SAFETY: GetOEMCP has no preconditions.
        let current_oemcp = unsafe { GetOEMCP() };
        // We don't control the local OEM codepage so test only if it is one of:
        // United Stats, Latin-1 and Latin-1 + euro symbol
        if current_oemcp == 437 || current_oemcp == 850 || current_oemcp == 858 {
            // Non-ASCII characters
            const INPUT_STRING: &str = "ÇüéâäàåçêëèïîìÄÅ";

            // The characters in INPUT_STRING encoded per the OEM codepage
            const INPUT_BYTES: [u8; 16] = [
                128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
            ];

            // Test the conversion from the OEM codepage to UTF-8
            assert_eq!(from_local_codepage(&INPUT_BYTES).unwrap(), INPUT_STRING);

            // The characters in INPUT_STRING encoded in UTF-16
            const INPUT_WORDS: [u16; 16] = [
                199, 252, 233, 226, 228, 224, 229, 231, 234, 235, 232, 239, 238, 236, 196, 197,
            ];

            // Test the conversion from UTF-16 to the OEM codepage
            assert_eq!(wide_char_to_multi_byte(&INPUT_WORDS).unwrap(), INPUT_BYTES);
        }
    }
}
