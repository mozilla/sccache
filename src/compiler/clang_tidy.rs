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

//! clang-tidy support for sccache.
//!
//! clang-tidy is a static analysis tool, not a compiler. It produces
//! diagnostics output (stdout/stderr) rather than object files.
//!
//! ## Caching Strategy
//!
//! The cache key is computed from:
//! - clang-tidy binary digest and `--version`
//! - `--dump-config` stdout
//! - Preprocessed source from the underlying compiler's `-E` invocation, with
//!   `__clang_analyzer__` defined as clang-tidy does
//! - Contents of every file that preprocessing read, since checks also look at
//!   what it removes: comments (`NOLINT`), macro definitions, skipped blocks
//! - `.clang-tidy` files that apply to those files, as some checks use the
//!   configuration of the header they look at, and to the working directory
//! - Contents of `--config-file=<path>` and `--load=<path>` arguments
//!
//! Only runs that report nothing are cached. Those don't write the
//! `--export-fixes` file, so there is no output to store.

use crate::compiler::c::{
    CCompilerImpl, CCompilerKind, ParsedArguments, normalize_path, unescape_line_marker_path,
};
use crate::compiler::{
    CCompileCommand, Cacheable, CompileCommand, CompileCommandImpl, CompilerArguments, Language,
    SingleCompileCommand,
};
use crate::dist;
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::server;
use crate::util::{Digest, exit_status_from_code, run_input_output};
use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{self, Stdio};

use crate::errors::*;

/// A unit struct on which to implement `CCompilerImpl`.
#[derive(Clone, Debug)]
pub struct ClangTidy {
    pub version: Option<String>,
}

#[async_trait]
impl CCompilerImpl for ClangTidy {
    fn kind(&self) -> CCompilerKind {
        CCompilerKind::ClangTidy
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
        _env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments> {
        parse_arguments(arguments, cwd)
    }

    #[allow(clippy::too_many_arguments)]
    async fn preprocess<T>(
        &self,
        creator: &T,
        executable: &Path,
        parsed_args: &ParsedArguments,
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
        _may_dist: bool,
        _rewrite_includes_only: bool,
        _preprocessor_cache_mode: bool,
    ) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        preprocess(creator, executable, parsed_args, cwd, env_vars).await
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
        generate_compile_commands(path_transformer, executable, parsed_args, cwd, env_vars)
    }

    fn should_cache_output(&self, output: &process::Output) -> bool {
        output.stdout.is_empty() && output.stderr.is_empty()
    }
}

/// Split a command line at the first `--`, into the arguments for clang-tidy and
/// the compile command.
fn split_command_line(args: &[OsString]) -> Option<(&[OsString], &[OsString])> {
    let separator = args.iter().position(|arg| arg == "--")?;
    Some((&args[..separator], &args[separator + 1..]))
}

/// Parse clang-tidy arguments.
///
/// Options that aren't known to be safe to cache run uncached: they may read or
/// write files that sccache doesn't track.
pub fn parse_arguments(arguments: &[OsString], cwd: &Path) -> CompilerArguments<ParsedArguments> {
    macro_rules! cannot_cache {
        ($why:expr, $extra:expr) => {
            return CompilerArguments::CannotCache($why, Some($extra.to_string()))
        };
    }

    let Some((tidy_args, compile_command)) = split_command_line(arguments) else {
        cannot_cache!("no --", "the compile command comes from a database");
    };
    let compiler = match compile_command.first() {
        Some(arg) if is_likely_compiler_path(&arg.to_string_lossy()) => arg,
        _ => cannot_cache!("no compiler after --", "nothing to preprocess with"),
    };
    if let Some(arg) = compile_command
        .iter()
        .find(|arg| uses_untracked_files(&arg.to_string_lossy()))
    {
        cannot_cache!("compile flag", arg.to_string_lossy());
    }

    let selects_cl_mode = |arg: &OsString| arg.to_string_lossy().contains("--driver-mode=cl");
    if is_cl_like(&file_stem(compiler)) && !arguments.iter().any(selects_cl_mode) {
        // clang-tidy reads the flags as those of a gcc: `-MT` takes a value,
        // `-FI` is a framework directory.
        cannot_cache!("no --driver-mode=cl", compiler.to_string_lossy());
    }
    if !flags_select_cl_mode(compile_command)
        && let Some(arg) = compile_command
            .iter()
            .find(|arg| loses_value(&arg.to_string_lossy()))
    {
        cannot_cache!("compile flag", arg.to_string_lossy());
    }

    let mut common_args = vec![];
    let mut extra_hash_files = vec![];
    let mut input_file: Option<PathBuf> = None;

    for arg in tidy_args {
        let Some(text) = arg.to_str() else {
            cannot_cache!("argument parse", arg.to_string_lossy());
        };
        let Some(option) = text.strip_prefix("--").or_else(|| text.strip_prefix('-')) else {
            if input_file.is_some() {
                cannot_cache!("multiple input files", text);
            }
            input_file = Some(PathBuf::from(arg));
            continue;
        };
        let (name, value) = match option.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (option, None),
        };
        match (name, value) {
            (
                "checks"
                | "config"
                | "header-filter"
                | "exclude-header-filter"
                | "line-filter"
                | "warnings-as-errors"
                | "format-style"
                | "export-fixes",
                Some(_),
            )
            | ("quiet" | "system-headers" | "use-color" | "allow-no-checks", _) => {}
            ("extra-arg" | "extra-arg-before", Some(value)) => {
                if uses_untracked_files(value)
                    || preprocessor_extra_arg(compiler, value) == ExtraArg::Unsupported
                {
                    cannot_cache!("--extra-arg", value);
                }
            }
            ("config-file" | "load", Some(path)) => {
                let path = cwd.join(path);
                if !path.is_file() {
                    cannot_cache!("missing file", text);
                }
                extra_hash_files.push(path);
            }
            ("fix" | "fix-errors" | "fix-notes", _) => {
                cannot_cache!("-fix", "clang-tidy modifies source files")
            }
            ("p", _) => cannot_cache!("-p", "compile_commands.json is not supported"),
            _ => cannot_cache!("clang-tidy option", text),
        }
        common_args.push(arg.clone());
    }

    let Some(input) = input_file else {
        cannot_cache!("no source file", "No source file specified");
    };

    let language = Language::from_file_name(&input).unwrap_or(Language::Cxx);
    if !language.needs_c_preprocessing() {
        cannot_cache!("preprocessed input", input.display());
    }

    common_args.push(OsString::from("--"));
    common_args.extend_from_slice(compile_command);

    CompilerArguments::Ok(ParsedArguments {
        input,
        double_dash_input: false,
        language,
        compilation_flag: OsString::new(), // clang-tidy doesn't use -c
        depfile: None,
        outputs: HashMap::new(),
        dependency_args: vec![],
        preprocessor_args: vec![],
        common_args,
        arch_args: vec![],
        unhashed_args: vec![],
        extra_dist_files: vec![],
        extra_hash_files,
        uses_external_assembler: false,
        msvc_show_includes: false,
        msvc_explicit_language: false,
        profile_generate: false,
        color_mode: crate::compiler::ColorMode::Auto,
        suppress_rewrite_includes_only: true,
        too_hard_for_preprocessor_cache_mode: Some(OsString::from("clang-tidy")),
    })
}

/// Run clang-tidy `--dump-config` and preprocess the source file. The combined
/// output is what we hash to determine cache hits. clang-tidy has no `-E` mode,
/// so `run_preprocessor` runs the underlying compiler from after `--`.
async fn preprocess<T>(
    creator: &T,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
) -> Result<process::Output>
where
    T: CommandCreatorSync,
{
    let config_output = run_dump_config(creator, executable, parsed_args, cwd, env_vars).await?;
    let mut combined = config_output.stdout;
    let config = String::from_utf8_lossy(&combined).into_owned();

    // Keep going if preprocessing fails, so that the actual clang-tidy run can
    // surface the real diagnostics.
    let mut stdout = vec![];
    let mut preprocessor_stderr = vec![];
    let files = match run_preprocessor(creator, parsed_args, cwd, env_vars).await {
        Ok(output) => {
            stdout = output.stdout;
            preprocessor_stderr = output.stderr;
            if ["ExtraArgs", "ExtraArgsBefore", "RemovedArgs"]
                .iter()
                .any(|key| config_value(&config, key).is_some())
            {
                Err(anyhow!("the configuration changes the compile command"))
            } else {
                describe_read_files(&stdout, parsed_args, cwd).await
            }
        }
        Err(err) => Err(match err.downcast::<ProcessError>() {
            Ok(ProcessError(output)) => {
                preprocessor_stderr = output.stderr;
                anyhow!(
                    "the preprocessor exited with status {:?}: {}",
                    output.status.code(),
                    String::from_utf8_lossy(&preprocessor_stderr).trim()
                )
            }
            Err(err) => err,
        }),
    };

    combined.extend_from_slice(b"\n---PREPROCESSED---\n");
    combined.extend_from_slice(&stdout);

    let status = match files {
        Ok(files) => {
            combined.extend_from_slice(b"\n---FILES---\n");
            combined.extend_from_slice(files.as_bytes());
            config_output.status
        }
        // Without knowing everything clang-tidy reads, a stable key would replay
        // stale results. The status keeps the result out of the cache, the
        // unique key keeps older entries from being used.
        Err(err) => {
            warn!("clang-tidy: not caching {:?}: {err:#}", parsed_args.input);
            combined.extend_from_slice(b"\n---NOT-CACHEABLE---\n");
            combined.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
            exit_status_from_code(1)
        }
    };

    if depends_on_checkout_path(&config, &parsed_args.common_args) {
        // A digest, as basedirs would strip the path itself.
        let mut digest = Digest::new();
        for path in [cwd, &cwd.join(&parsed_args.input)] {
            digest.delimiter(b"path");
            digest.update(path.to_string_lossy().as_bytes());
        }
        combined.extend_from_slice(b"\n---CHECKOUT---\n");
        combined.extend_from_slice(digest.finish().as_bytes());
    }

    // Combine stderr from both steps
    let mut stderr = config_output.stderr;
    if !preprocessor_stderr.is_empty() {
        if !stderr.is_empty() {
            stderr.extend_from_slice(b"\n");
        }
        stderr.extend_from_slice(&preprocessor_stderr);
    }

    Ok(process::Output {
        status,
        stdout: combined,
        stderr,
    })
}

/// The value of a top-level `key` in the output of `--dump-config`, or `None` if
/// it is absent or empty. For a list this is its first item.
fn config_value<'a>(config: &'a str, key: &str) -> Option<&'a str> {
    let mut lines = config.lines();
    let value = lines.find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))?;
    let value = match value.trim() {
        "" => lines.next()?.strip_prefix("  - ")?,
        value => value,
    };
    let value = value.trim().trim_matches(['\'', '"']);
    (!value.is_empty() && value != "[]").then_some(value)
}

/// Whether the last glob in `checks` that matches `name` enables it.
fn is_check_enabled(checks: &str, name: &str) -> bool {
    fn matches(glob: &str, name: &str) -> bool {
        match glob.split_once('*') {
            None => glob == name,
            Some((head, tail)) => name
                .strip_prefix(head)
                .is_some_and(|rest| (0..=rest.len()).any(|i| matches(tail, &rest[i..]))),
        }
    }
    // `--dump-config` escapes the line breaks of a multi-line list.
    checks
        .replace("\\n", ",")
        .split(',')
        .map(str::trim)
        .fold(false, |enabled, item| {
            let glob = item.strip_prefix('-').unwrap_or(item);
            if matches(glob, name) {
                glob == item
            } else {
                enabled
            }
        })
}

/// Whether what is reported depends on the path of the checkout.
fn depends_on_checkout_path(config: &str, common_args: &[OsString]) -> bool {
    ["HeaderFilterRegex", "ExcludeHeaderFilterRegex"]
        .iter()
        .any(|key| config_value(config, key).is_some_and(|regex| regex != ".*"))
        // The guard it wants is made from the absolute path.
        || config_value(config, "Checks")
            .is_some_and(|checks| is_check_enabled(checks, "llvm-header-guard"))
        || config.lines().any(|line| {
            line.split_once(": ").is_some_and(|(key, value)| {
                (key.ends_with(".IgnoreHeaders") || key.ends_with(".IgnoredFilesList"))
                    && !value.trim().trim_matches(['\'', '"']).is_empty()
            })
        })
        || split_command_line(common_args).is_some_and(|(tidy_args, _)| {
            tidy_args.iter().any(|arg| {
                arg.to_string_lossy()
                    .trim_start_matches('-')
                    .starts_with("line-filter=")
            })
        })
}

/// Whether a clang-tidy configuration names another file to read.
/// `--dump-config` leaves this option out.
fn names_taint_config(config: &[u8]) -> bool {
    String::from_utf8_lossy(config).contains("TaintPropagation:Config")
}

/// List the working directory, the input, the files that `preprocessed` says were
/// included and the `.clang-tidy` files above all of them, each file with the
/// digest of its contents.
async fn describe_read_files(
    preprocessed: &[u8],
    parsed_args: &ParsedArguments,
    cwd: &Path,
) -> Result<String> {
    if parsed_args
        .common_args
        .iter()
        .any(|arg| names_taint_config(arg.to_string_lossy().as_bytes()))
    {
        bail!("the configuration names a taint configuration file");
    }
    let mut paths =
        included_files(preprocessed).context("can't tell which files were preprocessed")?;
    paths.insert(parsed_args.input.clone());
    // Only the label is normalized: `link/../x.h` may be another file than `x.h`.
    let files: BTreeMap<PathBuf, PathBuf> = paths
        .into_iter()
        .map(|path| cwd.join(path))
        .map(|path| (path.clone(), normalize_path(&path)))
        .collect();
    let extra_files = parsed_args.extra_hash_files.clone();
    let cwd = normalize_path(cwd);

    tokio::task::spawn_blocking(move || {
        // Older releases take the header filter from the working directory.
        let dirs: BTreeSet<&Path> = files
            .values()
            .flat_map(|label| label.ancestors().skip(1))
            .chain(cwd.ancestors())
            .collect();
        let configs: Vec<PathBuf> = dirs
            .into_iter()
            .map(|dir| dir.join(".clang-tidy"))
            .filter(|config| config.is_file())
            .collect();
        for path in configs.iter().chain(&extra_files) {
            let contents = std::fs::read(path).with_context(|| format!("can't read {path:?}"))?;
            if names_taint_config(&contents) {
                bail!("{path:?} names a taint configuration file");
            }
        }
        // One at a time: a single source can include more files than a process
        // may have open.
        let digests: String = files
            .iter()
            .chain(configs.iter().map(|config| (config, config)))
            .map(|(path, label)| {
                let file = File::open(path).with_context(|| format!("can't open {path:?}"))?;
                let digest = Digest::reader_sync(file)?;
                // Quoted, so that basedirs are recognized in it.
                Ok(format!("\"{}\" {digest}\n", label.display()))
            })
            .collect::<Result<_>>()?;
        // Basedirs only match with a separator after them.
        Ok(format!("\"{}\"\n{digests}", cwd.join("").display()))
    })
    .await?
}

/// The files that line markers in `preprocessed` say were entered, or `None` if
/// it has no line markers at all.
///
/// GCC and clang write `# 1 "file" 1`, where the flag tells an included file
/// from a `#line` directive in the source. cl writes `#line 1 "file"`.
fn included_files(preprocessed: &[u8]) -> Option<BTreeSet<PathBuf>> {
    let mut files = BTreeSet::new();
    let mut has_markers = false;
    for line in preprocessed.split(|&b| b == b'\n') {
        let (marker, is_cl) = match (line.strip_prefix(b"# "), line.strip_prefix(b"#line ")) {
            (Some(marker), _) => (marker, false),
            (_, Some(marker)) => (marker, true),
            _ => continue,
        };
        let Some(open) = marker.iter().position(|&b| b == b'"') else {
            continue;
        };
        let Some(close) = marker
            .iter()
            .rposition(|&b| b == b'"')
            .filter(|&c| c > open)
        else {
            continue;
        };
        has_markers = true;
        let entered = if is_cl {
            marker[..open].trim_ascii() == b"1"
        } else {
            marker[close + 1..]
                .split(|b| b.is_ascii_whitespace())
                .any(|flag| flag == b"1")
        };
        let name = &marker[open + 1..close];
        if !entered || name.starts_with(b"<") {
            continue;
        }
        let name = unescape_line_marker_path(name);
        // clang writes UTF-8 on Windows, cl the ANSI code page.
        let path = match std::str::from_utf8(&name) {
            Ok(name) => PathBuf::from(name),
            Err(_) => decode_ansi_path(&name).ok()?,
        };
        files.insert(path);
    }
    has_markers.then_some(files)
}

#[cfg(windows)]
fn decode_ansi_path(bytes: &[u8]) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Globalization::{CP_ACP, MB_ERR_INVALID_CHARS};

    let wide = crate::util::multi_byte_to_wide_char(CP_ACP, MB_ERR_INVALID_CHARS, bytes)?;
    Ok(OsString::from_wide(&wide).into())
}

#[cfg(not(windows))]
fn decode_ansi_path(bytes: &[u8]) -> std::io::Result<PathBuf> {
    crate::util::decode_path(bytes)
}

/// Run clang-tidy --dump-config to get the effective configuration.
async fn run_dump_config<T>(
    creator: &T,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
) -> Result<process::Output>
where
    T: CommandCreatorSync,
{
    let mut cmd = creator.clone().new_command_sync(executable);
    cmd.current_dir(cwd)
        .env_clear()
        .envs(env_vars.iter().map(|(k, v)| (k, v)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    cmd.arg("--dump-config");

    let (tidy_args, compile_command) =
        split_command_line(&parsed_args.common_args).context("no compile command")?;

    // This includes --extra-arg: without its --driver-mode, clang-tidy may fail
    // to parse the compile flags.
    for arg in tidy_args {
        if affects_dump_config(&arg.to_string_lossy()) {
            cmd.arg(arg);
        }
    }

    // Add the source file - config resolution depends on the file path
    cmd.arg(&parsed_args.input);

    cmd.arg("--");
    cmd.args(compile_command);

    trace!("clang-tidy --dump-config: {:?}", cmd);
    run_input_output(cmd, None).await
}

/// Preprocess the source file with the compiler named after `--`, using the flags
/// that clang-tidy would act on.
async fn run_preprocessor<T>(
    creator: &T,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
) -> Result<process::Output>
where
    T: CommandCreatorSync,
{
    let (tidy_args, compile_command) =
        split_command_line(&parsed_args.common_args).context("no compile command")?;
    let (compiler, compile_flags) = compile_command.split_first().context("no compiler")?;

    let mut cmd = creator.clone().new_command_sync(compiler);
    cmd.current_dir(cwd)
        .env_clear()
        .envs(
            env_vars
                .iter()
                .filter(|(name, _)| !adds_compiler_flags(name))
                .map(|(k, v)| (k, v)),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Check if MSVC driver mode is active (affects which preprocess flag to use)
    let flags_select_cl_mode = flags_select_cl_mode(compile_flags);
    let is_driver_mode_cl = flags_select_cl_mode
        || tidy_args
            .iter()
            .any(|arg| arg.to_string_lossy().contains("--driver-mode=cl"))
        || is_cl_like(&file_stem(compiler));
    let preprocess_flag = if is_driver_mode_cl { "/E" } else { "-E" };

    // clang-tidy contract: --extra-arg-before precedes compile flags;
    // --extra-arg follows the input. Misplacement breaks positional flags like -x.
    let mut extra_arg_before: Vec<String> = Vec::new();
    let mut extra_arg_after: Vec<String> = Vec::new();
    for arg in tidy_args {
        let s = arg.to_string_lossy();
        let Some((name, val)) = s.split_once('=') else {
            continue;
        };
        let args = match name.trim_start_matches('-') {
            "extra-arg-before" => &mut extra_arg_before,
            "extra-arg" => &mut extra_arg_after,
            _ => continue,
        };
        if preprocessor_extra_arg(compiler, val) == ExtraArg::Forward {
            args.push(val.to_owned());
        }
    }

    // clang-tidy defines this itself.
    cmd.arg("-D__clang_analyzer__");
    if !is_driver_mode_cl {
        // Some macros change nothing else, such as one that depends on
        // `__has_include`.
        cmd.arg("-dD");
        // clang-tidy goes by the file name and the driver mode, not by whether
        // the compiler is a gcc or a g++.
        if matches!(parsed_args.language, Language::C | Language::GenericHeader) {
            let is_cxx = parsed_args
                .common_args
                .iter()
                .any(|arg| arg.to_string_lossy().contains("--driver-mode=g++"));
            cmd.args(&["-x", if is_cxx { "c++" } else { "c" }]);
        }
    }
    for val in &extra_arg_before {
        cmd.arg(val);
    }

    // clang-tidy takes `/DFOO` for an input file and ignores it, unless the
    // compile command itself selects the driver mode.
    let ignores_slash_flags = is_driver_mode_cl && !flags_select_cl_mode;

    let mut skip_next = false;
    let mut is_value = false;
    for arg in compile_flags {
        if skip_next {
            skip_next = false;
            continue;
        }
        if is_value {
            is_value = false;
            cmd.arg(arg);
            continue;
        }

        let s = arg.to_string_lossy();

        is_value = matches!(
            &*s,
            "-I" | "-D"
                | "-U"
                | "-isystem"
                | "-iquote"
                | "-idirafter"
                | "-include"
                | "-imacros"
                | "-Xclang"
        );
        if ignores_slash_flags && s.starts_with('/') {
            skip_next = matches!(&*s, "/I" | "/D" | "/U" | "/FI" | "/external:I");
            continue;
        }

        // The preprocess flag has to stay in front of any `--`.
        if s == "-c" || s == "/c" || s == "--" {
            continue;
        }
        // In cl mode `-MD` and `-MT` select the runtime library.
        if s == "-o" || (!is_driver_mode_cl && matches!(&*s, "-MF" | "-MT" | "-MQ" | "-MJ")) {
            skip_next = true;
            continue;
        }
        if !is_driver_mode_cl && (s.starts_with("-M") || s.starts_with("-Wp,-M")) {
            continue;
        }
        if is_concatenated_output_flag(&s) || s.starts_with("-ftime-trace") {
            continue;
        }
        // The input is appended below; passing it twice preprocesses it twice.
        if Path::new(arg) == parsed_args.input {
            continue;
        }

        cmd.arg(arg);
    }

    cmd.arg(preprocess_flag);
    cmd.arg(&parsed_args.input);
    // clang-tidy also adds these after the input, where `-x` has no effect.
    for val in &extra_arg_after {
        cmd.arg(val);
    }

    trace!("preprocessing for clang-tidy: {:?}", cmd);
    run_input_output(cmd, None).await
}

/// Variables with flags for the compiler that clang-tidy doesn't look at.
fn adds_compiler_flags(name: &OsString) -> bool {
    ["CL", "_CL_", "CCC_OVERRIDE_OPTIONS"]
        .iter()
        .any(|flags| name.eq_ignore_ascii_case(flags))
}

fn file_stem(compiler: &OsString) -> String {
    Path::new(compiler)
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_cl_like(stem: &str) -> bool {
    stem == "cl" || stem.starts_with("clang-cl")
}

/// Whether the compile command itself selects the driver mode, which makes
/// clang-tidy parse the rest of it as flags of cl.
fn flags_select_cl_mode(compile_command: &[OsString]) -> bool {
    compile_command.iter().any(|arg| arg == "--driver-mode=cl")
}

/// Flags of cl with a separate value. clang-tidy takes the value for an input
/// file and removes it, so the flag uses the next argument instead.
fn loses_value(arg: &str) -> bool {
    matches!(
        arg,
        "-external:I"
            | "-imsvc"
            | "-FI"
            | "-Tc"
            | "-Tp"
            | "-winsysroot"
            | "-winsdkdir"
            | "-vctoolsdir"
    )
}

/// What to do with an `--extra-arg` when preprocessing.
#[derive(Debug, PartialEq, Eq)]
enum ExtraArg {
    Forward,
    /// Can't change what gets preprocessed.
    Drop,
    /// May change what gets preprocessed, but can't be passed to the compiler.
    Unsupported,
}

/// `--extra-arg` flags are meant for the clang inside clang-tidy, so other
/// compilers may not understand them.
fn preprocessor_extra_arg(compiler: &OsString, arg: &str) -> ExtraArg {
    let stem = file_stem(compiler);
    if arg.starts_with("-ftime-trace") {
        return ExtraArg::Drop;
    }
    // Would write a dependency file. For cl these select the runtime library.
    if !is_cl_like(&stem) && (arg.starts_with("-M") || arg.starts_with("-Wp,-M")) {
        return ExtraArg::Unsupported;
    }
    if stem.starts_with("clang") {
        return ExtraArg::Forward;
    }

    let is_cl = stem == "cl";
    let is_warning_flag = |flag: &str| {
        (flag.starts_with('W') && !["Wp,", "Wa,", "Wl,"].iter().any(|p| flag.starts_with(p)))
            || flag == "w"
    };
    if arg.starts_with("--driver-mode=")
        || arg.starts_with("-ferror-limit=")
        || arg == "-Qunused-arguments"
        || arg.strip_prefix('-').is_some_and(is_warning_flag)
        || (is_cl && arg.strip_prefix('/').is_some_and(is_warning_flag))
    {
        return ExtraArg::Drop;
    }

    if !is_cl {
        // GCC fails on flags it doesn't know, which leaves the run uncached.
        return ExtraArg::Forward;
    }
    // cl only warns about most flags it doesn't know, so list the ones it does.
    let known = arg.strip_prefix(['-', '/']).is_some_and(|flag| {
        ["D", "U", "I", "FI", "external:I", "std:", "EH", "Zc:"]
            .iter()
            .any(|p| flag.len() > p.len() && flag.starts_with(p))
    });
    if known {
        ExtraArg::Forward
    } else {
        ExtraArg::Unsupported
    }
}

/// Whether a compile flag makes clang-tidy read files that don't show up in the
/// preprocessor output (response files, clang configuration files and plugins,
/// ignore lists, warning suppressions and C++ or clang modules) or write one
/// (serialized diagnostics).
fn uses_untracked_files(arg: &str) -> bool {
    arg.starts_with('@')
        || [
            "--config",
            "-fmodule",
            "-fprebuilt-module",
            "-fplugin",
            "-fpass-plugin",
            "-fsanitize-ignorelist",
            "--warning-suppression-mappings",
            "-warning-suppression-mappings",
            "--serialize-diagnostics",
            "-serialize-diagnostics",
        ]
        .iter()
        .any(|flag| arg.starts_with(flag))
        || arg.strip_prefix(['-', '/']).is_some_and(|flag| {
            flag.starts_with("reference")
                || flag.starts_with("headerUnit")
                || flag.starts_with("ifcSearchDir")
        })
}

/// Check if the first argument after `--` looks like a compiler path rather than a flag.
///
/// In `clang-tidy file.cpp -- [compiler] [flags...]`, the compiler is optional.
/// When present, it's a path like `C:\MSVC\cl.exe` or `/usr/bin/g++`.
/// When absent, the first thing after `--` is a flag like `-std=c++17` or `/W4`,
/// or a second source file like `b.cpp`.
fn is_likely_compiler_path(arg: &str) -> bool {
    // '-': flag. '@': response file.
    if arg.starts_with('-') || arg.starts_with('@') {
        return false;
    }
    // Guards against `clang-tidy a.cpp -- b.cpp` misclassifying b.cpp.
    if let Some(ext) = Path::new(arg).extension().and_then(|e| e.to_str())
        && matches!(
            ext.to_ascii_lowercase().as_str(),
            "c" | "cc" | "cpp" | "cxx" | "c++" | "h" | "hh" | "hpp" | "hxx" | "h++" | "m" | "mm"
        )
    {
        return false;
    }
    // Contains backslash → Windows path (e.g. C:\MSVC\cl.exe)
    if arg.contains('\\') {
        return true;
    }
    // Drive letter prefix → Windows path (e.g. C:/MSVC/cl.exe)
    if arg.len() >= 2 && arg.as_bytes()[0].is_ascii_alphabetic() && arg.as_bytes()[1] == b':' {
        return true;
    }
    // Starts with / → could be a Unix path or an MSVC-style flag
    if let Some(rest) = arg.strip_prefix('/') {
        // Unix paths have multiple / (like /usr/bin/gcc), MSVC flags don't
        return rest.contains('/');
    }
    // Bare name without flag prefix (e.g. "gcc", "cl.exe") → likely a compiler on PATH
    true
}

/// Runs clang-tidy, leaving out its summary if it succeeds.
#[derive(Debug)]
struct ClangTidyCompileCommand(SingleCompileCommand);

#[async_trait]
impl CompileCommandImpl for ClangTidyCompileCommand {
    fn get_executable(&self) -> PathBuf {
        self.0.get_executable()
    }
    fn get_arguments(&self) -> Vec<OsString> {
        self.0.get_arguments()
    }
    fn get_env_vars(&self) -> Vec<(OsString, OsString)> {
        self.0.get_env_vars()
    }
    fn get_cwd(&self) -> PathBuf {
        self.0.get_cwd()
    }

    async fn execute<T>(
        &self,
        service: &server::SccacheService<T>,
        creator: &T,
    ) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        let mut output = self.0.execute(service, creator).await?;
        output.stderr = without_summary(&output.stderr);
        Ok(output)
    }
}

/// Drop the summary that clang-tidy prints even if there is nothing to report,
/// such as "12 warnings generated." for warnings that it suppressed.
fn without_summary(stderr: &[u8]) -> Vec<u8> {
    let rest: Vec<u8> = stderr
        .split_inclusive(|&b| b == b'\n')
        .filter(|line| {
            let line = String::from_utf8_lossy(line);
            let line = line.trim_end();
            let generated = line
                .strip_suffix(" warnings generated.")
                .or_else(|| line.strip_suffix(" warning generated."))
                .is_some_and(|count| count.parse::<u64>().is_ok());
            !(generated
                || (line.starts_with("Suppressed ") && line.contains(" warnings ("))
                || line.starts_with("Use -header-filter=.* "))
        })
        .flatten()
        .copied()
        .collect();
    if rest.trim_ascii().is_empty() {
        vec![]
    } else {
        rest
    }
}

/// Returns true for clang-tidy flags whose values change `--dump-config`
/// output. Short prefixes subsume long forms (`--config` covers `--config-file`,
/// `--extra-arg` covers `--extra-arg-before`).
fn affects_dump_config(arg: &str) -> bool {
    arg.starts_with("--checks")
        || arg.starts_with("-checks")
        || arg.starts_with("--config")
        || arg.starts_with("-config")
        || arg.starts_with("--extra-arg")
        || arg.starts_with("-extra-arg")
        || arg.contains("header-filter=")
}

/// Concatenated output-file flags: `-o<file>`, `/Fo*`, `/Fe*`, `/Fi*`, `/Fd*`.
fn is_concatenated_output_flag(s: &str) -> bool {
    (s.starts_with("-o") && s.len() > 2 && !s.starts_with("-openmp"))
        || s.starts_with("/Fo")
        || s.starts_with("/Fe")
        || s.starts_with("/Fi")
        || s.starts_with("/Fd")
}

/// Generate the actual clang-tidy command.
fn generate_compile_commands<T>(
    _path_transformer: &mut dist::PathTransformer,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
) -> Result<(
    Box<dyn CompileCommand<T>>,
    Option<dist::CompileCommand>,
    Cacheable,
)>
where
    T: CommandCreatorSync,
{
    let mut args = vec![parsed_args.input.clone().into_os_string()];
    args.extend_from_slice(&parsed_args.common_args);

    let command = ClangTidyCompileCommand(SingleCompileCommand {
        executable: executable.to_path_buf(),
        arguments: args,
        env_vars: env_vars.to_vec(),
        cwd: cwd.to_path_buf(),
        share_jobserver: false,
    });

    // clang-tidy doesn't support distributed compilation
    Ok((CCompileCommand::new(command), None, Cacheable::Yes))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::mock_command::*;
    use crate::test::utils::*;

    fn parse_args(args: &[&str]) -> CompilerArguments<ParsedArguments> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        parse_arguments(&args, &std::env::current_dir().unwrap())
    }

    #[test]
    fn test_parse_simple() {
        match parse_args(&["foo.cpp", "--", "g++"]) {
            CompilerArguments::Ok(args) => {
                assert_eq!(args.input, PathBuf::from("foo.cpp"));
                assert_eq!(args.language, Language::Cxx);
            }
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_with_checks() {
        match parse_args(&["-checks=-*,clang-analyzer-*", "foo.cpp", "--", "g++"]) {
            CompilerArguments::Ok(args) => {
                assert_eq!(args.input, PathBuf::from("foo.cpp"));
                assert!(
                    args.common_args
                        .iter()
                        .any(|a| a.to_string_lossy().contains("checks"))
                );
            }
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_with_compile_flags() {
        match parse_args(&["foo.cpp", "--", "g++", "-std=c++17", "-I/usr/include"]) {
            CompilerArguments::Ok(args) => {
                assert_eq!(args.input, PathBuf::from("foo.cpp"));
                // Compile flags should be in common_args after --
                let args_str: Vec<String> = args
                    .common_args
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect();
                assert!(args_str.contains(&"--".to_string()));
                assert!(args_str.contains(&"-std=c++17".to_string()));
            }
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_fix_uncacheable() {
        match parse_args(&["-fix", "foo.cpp", "--", "g++"]) {
            CompilerArguments::CannotCache(reason, _) => {
                assert_eq!(reason, "-fix");
            }
            other => panic!("Expected CannotCache, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_fix_errors_uncacheable() {
        match parse_args(&["--fix-errors", "foo.cpp", "--", "g++"]) {
            CompilerArguments::CannotCache(reason, _) => {
                assert_eq!(reason, "-fix");
            }
            other => panic!("Expected CannotCache, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_compile_commands_uncacheable() {
        match parse_args(&["-p=build", "foo.cpp", "--", "g++"]) {
            CompilerArguments::CannotCache(reason, _) => {
                assert_eq!(reason, "-p");
            }
            other => panic!("Expected CannotCache, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_export_fixes() {
        match parse_args(&["--export-fixes=fixes.yaml", "foo.cpp", "--", "g++"]) {
            CompilerArguments::Ok(args) => {
                assert_eq!(args.input, PathBuf::from("foo.cpp"));
                assert!(args.outputs.is_empty());
            }
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_load_plugin() {
        let dir = tempfile::tempdir().unwrap();
        let plugin = dir.path().join("plugin.so");
        let load = format!("--load={}", plugin.display());
        let args = ["foo.cpp", &load, "--", "g++"];
        match parse_args(&args) {
            CompilerArguments::CannotCache(reason, _) => assert_eq!(reason, "missing file"),
            other => panic!("Expected CannotCache, got {:?}", other),
        }
        std::fs::write(&plugin, "").unwrap();
        match parse_args(&args) {
            CompilerArguments::Ok(args) => assert_eq!(args.extra_hash_files, [plugin]),
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_no_source_file() {
        match parse_args(&["-checks=-*", "--", "g++"]) {
            CompilerArguments::CannotCache(reason, _) => {
                assert_eq!(reason, "no source file");
            }
            other => panic!("Expected CannotCache, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_with_msvc_compile_flags() {
        // Simulate a typical Windows clang-tidy invocation with MSVC flags
        match parse_args(&[
            "--extra-arg-before=--driver-mode=cl",
            "foo.cpp",
            "--",
            "C:\\MSVC\\cl.exe",
            "/nologo",
            "/TP",
            "-DFOO",
            "-IC:\\include",
            "-external:IC:\\ext",
            "/W4",
            "/wd4100",
            "-std:c++20",
            "-MDd",
            "/Zi",
            "/showIncludes",
            "/Fofoo.obj",
            "/Fdfoo.pdb",
            "/FS",
            "-c",
            "foo.cpp",
        ]) {
            CompilerArguments::Ok(args) => {
                assert_eq!(args.input, PathBuf::from("foo.cpp"));
                // All compile flags should be in common_args after --
                let args_str: Vec<String> = args
                    .common_args
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect();
                assert!(args_str.contains(&"--".to_string()));
                assert!(args_str.contains(&"--extra-arg-before=--driver-mode=cl".to_string()));
                assert!(args_str.contains(&"-DFOO".to_string()));
            }
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_split_command_line() {
        let args = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            split_command_line(&args(&["-q", "--", "g++", "-c", "--", "a.cpp"])),
            Some((&args(&["-q"])[..], &args(&["g++", "-c", "--", "a.cpp"])[..]))
        );
        assert_eq!(split_command_line(&args(&["-q"])), None);
    }

    #[test]
    fn test_affects_dump_config_forwards_extra_arg() {
        // Should affect dump_config
        assert!(affects_dump_config("--extra-arg-before=--driver-mode=g++"));
        assert!(affects_dump_config("-extra-arg-before=--driver-mode=g++"));
        assert!(affects_dump_config("--extra-arg=-Wno-error"));
        assert!(affects_dump_config("-extra-arg=-Wno-error"));
        assert!(affects_dump_config("--checks=-*"));
        assert!(affects_dump_config("-checks=-*"));
        assert!(affects_dump_config("--config-file=.clang-tidy"));
        assert!(affects_dump_config("--config=Checks: '*'"));
        assert!(affects_dump_config("--header-filter=.*"));
        assert!(affects_dump_config("-exclude-header-filter=.*"));

        // Should not affect dump_config
        assert!(!affects_dump_config("--quiet"));
        assert!(!affects_dump_config("-system-headers"));
        assert!(!affects_dump_config("--warnings-as-errors=*"));
    }

    #[test]
    fn test_parse_preserves_extra_arg_before_for_dump_config() {
        match parse_args(&[
            "--extra-arg-before=--driver-mode=g++",
            "foo.cpp",
            "--",
            "g++",
        ]) {
            CompilerArguments::Ok(args) => {
                let (tidy_args, _) = split_command_line(&args.common_args).unwrap();
                assert!(
                    tidy_args
                        .iter()
                        .any(|a| affects_dump_config(&a.to_string_lossy())
                            && a.to_string_lossy().contains("--driver-mode=g++"))
                );
            }
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_preprocess_swallows_preprocessor_process_error() {
        use std::sync::Arc;
        let creator = new_creator();
        // --dump-config succeeds, underlying -E fails.
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), b"Checks: '*'", b"")),
        );
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(1), b"", b"fatal error: oops")),
        );

        let parsed = ParsedArguments {
            input: "foo.cpp".into(),
            double_dash_input: false,
            language: Language::Cxx,
            compilation_flag: OsString::new(),
            depfile: None,
            outputs: HashMap::new(),
            dependency_args: vec![],
            preprocessor_args: vec![],
            common_args: vec![
                OsString::from("--"),
                OsString::from("/usr/bin/g++"),
                OsString::from("-DFOO"),
            ],
            arch_args: vec![],
            unhashed_args: vec![],
            extra_dist_files: vec![],
            extra_hash_files: vec![],
            uses_external_assembler: false,
            msvc_show_includes: false,
            msvc_explicit_language: false,
            profile_generate: false,
            color_mode: crate::compiler::ColorMode::Auto,
            suppress_rewrite_includes_only: true,
            too_hard_for_preprocessor_cache_mode: Some(OsString::from("clang-tidy")),
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(preprocess(
            &Arc::clone(&creator),
            Path::new("clang-tidy"),
            &parsed,
            Path::new("."),
            &[],
        ));

        let output = result.expect("preprocess must swallow preprocessor ProcessError");
        let stdout_str = String::from_utf8_lossy(&output.stdout);
        assert!(stdout_str.contains("Checks: '*'"), "config dump in stdout");
        let stderr_str = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr_str.contains("fatal error: oops"),
            "preprocessor stderr surfaced to caller, got: {stderr_str}"
        );
    }

    const CL_MODE: &str = "--extra-arg-before=--driver-mode=cl";

    fn parsed_with_common_args(common_args: &[&str]) -> ParsedArguments {
        match parse_args(common_args) {
            CompilerArguments::Ok(args) => args,
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    /// Runs `preprocess` in `cwd` with a succeeding `--dump-config` and returns
    /// the hash input plus the args the underlying compiler was invoked with.
    fn run_preprocess_in(
        cwd: &Path,
        args: &[&str],
        preprocessor_status: ExitStatusValue,
        preprocessor_stdout: &[u8],
    ) -> (Vec<u8>, Vec<String>) {
        use std::sync::{Arc, Mutex};
        let creator = new_creator();
        next_command(
            &creator,
            Ok(MockChild::new(exit_status(0), b"Checks: '*'", b"")),
        );
        let seen = Arc::new(Mutex::new(vec![]));
        let seen_in_call = Arc::clone(&seen);
        let preprocessor_stdout = preprocessor_stdout.to_vec();
        next_command_calls(&creator, move |args| {
            *seen_in_call.lock().unwrap() = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            Ok(MockChild::new(
                exit_status(preprocessor_status),
                &preprocessor_stdout,
                b"",
            ))
        });

        let parsed = parsed_with_common_args(args);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let output = runtime
            .block_on(preprocess(
                &creator,
                Path::new("clang-tidy"),
                &parsed,
                cwd,
                &[],
            ))
            .expect("preprocess succeeds");
        let seen = seen.lock().unwrap().clone();
        (output.stdout, seen)
    }

    fn preprocessor_args(args: &[&str]) -> Vec<String> {
        run_preprocess_in(Path::new("."), args, 0, b"").1
    }

    #[test]
    fn test_preprocess_cl_receives_only_known_extra_args() {
        let cl_args = preprocessor_args(&[
            "--extra-arg-before=--driver-mode=cl",
            "--extra-arg=-Wmissing-braces",
            "--extra-arg=/FIforced.h",
            "foo.cpp",
            "--",
            "C:\\MSVC\\cl.exe",
            "/nologo",
            "-c",
            "foo.cpp",
        ]);
        assert_eq!(
            cl_args,
            vec!["-D__clang_analyzer__", "/E", "foo.cpp", "/FIforced.h"]
        );
    }

    #[test]
    fn test_preprocess_clang_receives_extra_args() {
        let clang_args = preprocessor_args(&[
            "--extra-arg-before=--driver-mode=g++",
            "--extra-arg=-Wno-error",
            "foo.cpp",
            "--",
            "/usr/bin/clang++",
            "-DFOO",
            "-c",
            "foo.cpp",
        ]);
        assert_eq!(
            clang_args,
            vec![
                "-D__clang_analyzer__",
                "-dD",
                "--driver-mode=g++",
                "-DFOO",
                "-E",
                "foo.cpp",
                "-Wno-error"
            ]
        );
    }

    #[test]
    fn test_preprocess_drops_dependency_flags() {
        let flags = [
            "-MD",
            "-MMD",
            "-MP",
            "-MT",
            "a.o",
            "-MF",
            "a.d",
            "-Wp,-MD,b.d",
            "-ftime-trace",
        ];
        let args = [&["a.cpp", "--", "g++"][..], &flags, &["-DX", "--", "a.cpp"]].concat();
        assert_eq!(
            preprocessor_args(&args),
            ["-D__clang_analyzer__", "-dD", "-DX", "-E", "a.cpp"]
        );
        for cl in ["cl", "C:/x/cl.exe"] {
            assert_eq!(
                preprocessor_args(&[CL_MODE, "a.cpp", "--", cl, "-MD", "-DX", "-c", "a.cpp"]),
                ["-D__clang_analyzer__", "-MD", "-DX", "/E", "a.cpp"]
            );
        }
    }

    #[test]
    fn test_preprocess_cl_drops_flags_that_clang_tidy_ignores() {
        assert_eq!(
            preprocessor_args(&[
                CL_MODE, "a.cpp", "--", "cl", "/DX", "/TP", "/I", "a", "/D", "Z", "-I", "/inc",
                "/O2", "-DY"
            ]),
            ["-D__clang_analyzer__", "-I", "/inc", "-DY", "/E", "a.cpp"]
        );
        for compiler in ["cl", "clang"] {
            assert_eq!(
                preprocessor_args(&["a.cpp", "--", compiler, "--driver-mode=cl", "-MT", "/DX"]),
                [
                    "-D__clang_analyzer__",
                    "--driver-mode=cl",
                    "-MT",
                    "/DX",
                    "/E",
                    "a.cpp"
                ]
            );
        }
    }

    #[test]
    fn test_preprocess_c_sources_as_c() {
        for input in ["a.c", "a.h"] {
            assert_eq!(
                preprocessor_args(&[input, "--", "mpicxx", "-DX"]),
                ["-D__clang_analyzer__", "-dD", "-x", "c", "-DX", "-E", input]
            );
        }
        for compiler in ["gcc", "g++"] {
            assert_eq!(
                preprocessor_args(&[
                    "--extra-arg-before=--driver-mode=g++",
                    "a.c",
                    "--",
                    compiler
                ]),
                ["-D__clang_analyzer__", "-dD", "-x", "c++", "-E", "a.c"]
            );
        }
        assert_eq!(
            preprocessor_args(&["--extra-arg=-xc++", "a.c", "--", "g++"]),
            [
                "-D__clang_analyzer__",
                "-dD",
                "-x",
                "c",
                "-E",
                "a.c",
                "-xc++"
            ]
        );
        let args = [CL_MODE, "a.c", "--", "clang-cl"];
        assert!(!preprocessor_args(&args).contains(&"-x".to_owned()));
    }

    #[test]
    fn test_preprocess_keeps_values_that_look_like_flags() {
        assert_eq!(
            preprocessor_args(&["a.cpp", "--", "g++", "-isystem", "/Foo/inc", "-I", "/c"]),
            [
                "-D__clang_analyzer__",
                "-dD",
                "-isystem",
                "/Foo/inc",
                "-I",
                "/c",
                "-E",
                "a.cpp"
            ]
        );
    }

    #[test]
    fn test_adds_compiler_flags() {
        for name in ["CL", "cl", "_CL_", "CCC_OVERRIDE_OPTIONS"] {
            assert!(adds_compiler_flags(&name.into()), "{name}");
        }
        for name in ["INCLUDE", "CPATH", "CLANG"] {
            assert!(!adds_compiler_flags(&name.into()), "{name}");
        }
    }

    #[test]
    fn test_config_value() {
        let config = "Checks: '-*'\nHeaderFilterRegex: ''\nExcludeHeaderFilterRegex: 'a'\n\
                      ExtraArgs:\n  - '-DX'\nExtraArgsBefore: []\nSystemHeaders:   false\n";
        assert_eq!(config_value(config, "HeaderFilterRegex"), None);
        assert_eq!(config_value(config, "ExcludeHeaderFilterRegex"), Some("a"));
        assert_eq!(config_value(config, "ExtraArgs"), Some("-DX"));
        assert_eq!(config_value(config, "ExtraArgsBefore"), None);
        assert_eq!(config_value(config, "RemovedArgs"), None);
        assert_eq!(config_value(config, "SystemHeaders"), Some("false"));
    }

    #[test]
    fn test_is_check_enabled() {
        for (checks, expected) in [
            ("clang-diagnostic-*,-*,llvm-*", true),
            ("*", true),
            ("-*,*-header-guard", true),
            ("llvm-*,-llvm-header-guard", false),
            ("-*,llvm-header", false),
            ("clang-diagnostic-*,-*, llvm-*\\n", true),
            ("llvm-*\\n-*\\n", false),
        ] {
            assert_eq!(
                is_check_enabled(checks, "llvm-header-guard"),
                expected,
                "{checks}"
            );
        }
    }

    #[test]
    fn test_depends_on_checkout_path() {
        let args = |arg: &str| vec![arg.into(), "--".into(), "g++".into()];
        for (config, expected) in [
            ("HeaderFilterRegex: ''\n", false),
            ("HeaderFilterRegex: '.*'\n", false),
            ("HeaderFilterRegex: '/a/'\n", true),
            ("Checks: '-*,llvm-*'\n", true),
            ("Checks: '-*,misc-*'\n", false),
            ("  misc-include-cleaner.IgnoreHeaders: ''\n", false),
            ("  misc-include-cleaner.IgnoreHeaders: 'a/b.h'\n", true),
        ] {
            assert_eq!(
                depends_on_checkout_path(config, &args("-quiet")),
                expected,
                "{config}"
            );
        }
        assert!(depends_on_checkout_path("", &args("--line-filter=[]")));
    }

    #[test]
    fn test_preprocess_key_covers_files_read() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, contents: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        };
        write("foo.cpp", "#include \"inc/a.h\"\nint *p = 0; // NOLINT\n");
        write("inc/a.h", "#define K 1\n");
        let gcc = b"# 0 \"foo.cpp\"\n# 1 \"inc/a.h\" 1\n# 2 \"foo.cpp\" 2\nint *p = 0;\n";
        let key = |status, stdout: &[u8]| {
            run_preprocess_in(dir.path(), &["foo.cpp", "--", "g++"], status, stdout).0
        };

        let first = key(0, gcc);
        assert_eq!(first, key(0, gcc));

        write("foo.cpp", "#include \"inc/a.h\"\nint *p = 0;\n");
        let without_nolint = key(0, gcc);
        assert_ne!(first, without_nolint);

        write("inc/a.h", "#define K 2\n");
        let other_macro = key(0, gcc);
        assert_ne!(without_nolint, other_macro);

        write("inc/.clang-tidy", "Checks: '-*'\n");
        let header_config = key(0, gcc);
        assert_ne!(other_macro, header_config);

        write(
            "inc/.clang-tidy",
            "CheckOptions: {'clang-analyzer-optin.taint.TaintPropagation:Config': t.yaml}\n",
        );
        assert_ne!(key(0, gcc), key(0, gcc));
        write("inc/.clang-tidy", "Checks: '-*'\n");
        assert_eq!(header_config, key(0, gcc));

        // Never a stable key when it isn't known what was read.
        for (status, stdout) in [
            (2, &b""[..]),
            (0, b"int x;\n"),
            (0, b"# 1 \"gone.h\" 1\nint x;\n"),
        ] {
            assert_ne!(key(status, stdout), key(status, stdout));
        }
    }

    #[test]
    fn test_included_files() {
        let files = |text: &[u8]| {
            included_files(text).map(|files| {
                files
                    .into_iter()
                    .map(|f| f.to_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(files(b"int x;\n#pragma once\n"), None);
        assert_eq!(
            files(
                b"# 0 \"a.cpp\"\n# 1 \"<built-in>\" 1\n# 1 \"/usr/include/x.h\" 1 3 4\n\
                  # 2 \"a.cpp\" 2\n# 1 \"gen.y\"\n# 1 \"d\\303\\251.h\" 1\n"
            ),
            Some(ovec_str(&["/usr/include/x.h", "d\u{e9}.h"]))
        );
        assert_eq!(
            files(b"#line 1 \"a.cpp\"\r\n#line 1 \"C:\\\\s\\\\b.h\"\r\n#line 7 \"c.y\"\r\n"),
            Some(ovec_str(&["C:\\s\\b.h", "a.cpp"]))
        );
    }

    fn ovec_str(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_preprocessor_extra_arg() {
        use ExtraArg::*;
        for (compiler, arg, expected) in [
            ("/usr/bin/clang++", "-Wfoo", Forward),
            ("clang-18", "--driver-mode=g++", Forward),
            ("clang-cl.exe", "-imsvcinc", Forward),
            ("clang-cl", "-MD", Forward),
            ("clang++", "-MD", Unsupported),
            ("g++", "-Wp,-MD,a.d", Unsupported),
            ("clang++", "-ftime-trace=t.json", Drop),
            ("/usr/bin/g++", "-DFOO", Forward),
            ("/usr/bin/g++", "-Wp,-DFOO", Forward),
            ("/usr/bin/g++", "-Wmissing-braces", Drop),
            ("/usr/bin/g++", "--driver-mode=g++", Drop),
            ("cl.exe", "-Wmissing-braces", Drop),
            ("cl.exe", "/W4", Drop),
            ("cl.exe", "--driver-mode=cl", Drop),
            ("cl", "/FIforced.h", Forward),
            ("CL.exe", "-DFOO", Forward),
            ("cl.exe", "-include", Unsupported),
            ("cl.exe", "-isystemfoo", Unsupported),
            ("cl.exe", "forced.h", Unsupported),
        ] {
            assert_eq!(
                preprocessor_extra_arg(&compiler.into(), arg),
                expected,
                "{compiler} {arg}"
            );
        }
    }

    #[test]
    fn test_parse_uncacheable() {
        for (args, expected) in [
            (&["foo.cpp"][..], "no --"),
            (&["foo.ii", "--", "g++"], "preprocessed input"),
            (
                &["a.cpp", "--", "clang++", "--config=c.cfg"],
                "compile flag",
            ),
            (&["a.cpp", "--", "clang++", "-fplugin=p.so"], "compile flag"),
            (&["foo.cpp", "--"], "no compiler after --"),
            (&["foo.cpp", "--", "-std=c++17"], "no compiler after --"),
            (&["foo.cpp", "--", "b.cpp"], "no compiler after --"),
            (&["a.cpp", "b.cpp", "--", "g++"], "multiple input files"),
            (&["-fix-notes", "a.cpp", "--", "g++"], "-fix"),
            (
                &["--vfsoverlay=v", "a.cpp", "--", "g++"],
                "clang-tidy option",
            ),
            (
                &["--checks", "-*", "a.cpp", "--", "g++"],
                "clang-tidy option",
            ),
            (&["a.cpp", "--", "g++", "@args.rsp"], "compile flag"),
            (&["a.cpp", "--", "g++", "-fmodules-ts"], "compile flag"),
            (
                &["a.cpp", "--", "g++", "--warning-suppression-mappings=w"],
                "compile flag",
            ),
            (&["a.cpp", "--", "cl", "-DX"], "no --driver-mode=cl"),
            (&["a.cpp", "--", "clang-cl.exe"], "no --driver-mode=cl"),
            (
                &[CL_MODE, "a.cpp", "--", "cl", "-external:I", "ext"],
                "compile flag",
            ),
            (
                &[CL_MODE, "a.cpp", "--", "clang-cl", "-imsvc", "ext"],
                "compile flag",
            ),
            (
                &["a.cpp", "--", "clang++", "--serialize-diagnostics", "a.dia"],
                "compile flag",
            ),
            (&["--extra-arg=-MD", "a.cpp", "--", "g++"], "--extra-arg"),
            (
                &[CL_MODE, "--extra-arg=-include", "a.cpp", "--", "cl.exe"],
                "--extra-arg",
            ),
        ] {
            match parse_args(args) {
                CompilerArguments::CannotCache(reason, _) => assert_eq!(reason, expected),
                other => panic!("Expected CannotCache for {args:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_is_concatenated_output_flag() {
        assert!(is_concatenated_output_flag("-ofoo.o"));
        assert!(is_concatenated_output_flag("/Fofoo.obj"));
        assert!(!is_concatenated_output_flag("/FIforced.h"));
        assert!(!is_concatenated_output_flag("-openmp"));
    }

    #[test]
    fn test_without_summary() {
        assert!(
            without_summary(
                b"1203 warnings generated.\r\n\
                  Suppressed 1203 warnings (1203 in non-user code).\n\
                  Use -header-filter=.* to display errors from all non-system headers.\n"
            )
            .is_empty()
        );
        assert_eq!(
            without_summary(b"1 warning generated.\nerror: oops\n"),
            b"error: oops\n"
        );
    }

    #[test]
    fn test_is_likely_compiler_path_rejects_source_extensions() {
        // Arguments / sources
        assert!(!is_likely_compiler_path("b.cpp"));
        assert!(!is_likely_compiler_path("foo.cxx"));
        assert!(!is_likely_compiler_path("x.hpp"));
        assert!(!is_likely_compiler_path("X.HPP"));
        assert!(!is_likely_compiler_path("file.c"));
        assert!(!is_likely_compiler_path("Bar.mm"));
        assert!(!is_likely_compiler_path("@responses.rsp"));
        assert!(!is_likely_compiler_path("-std=c++17"));
        assert!(!is_likely_compiler_path("/W4"));

        // Compilers
        assert!(is_likely_compiler_path("gcc"));
        assert!(is_likely_compiler_path("cl"));
        assert!(is_likely_compiler_path("cl.exe"));
        assert!(is_likely_compiler_path("clang++"));
        assert!(is_likely_compiler_path("C:\\MSVC\\cl.exe"));
        assert!(is_likely_compiler_path("/usr/bin/g++"));
    }
}
