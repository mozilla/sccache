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
use crate::compiler::{
    CCompileCommand, Cacheable, ColorMode, CompileCommand, CompilerArguments, Language,
    SingleCompileCommand, clang,
};
use crate::mock_command::{CommandCreatorSync, RunCommand};
use crate::util::{OsStrExt, run_input_output};
use crate::{counted_array, dist};
use async_trait::async_trait;
use fs::File;
use fs_err as fs;
use log::Level::Trace;
use std::collections::HashMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process;

use crate::errors::*;

/// A struct on which to implement `CCompilerImpl`.
#[derive(Clone, Debug)]
pub struct Gcc {
    pub gplusplus: bool,
    pub version: Option<String>,
    pub assembler_digest: Option<String>,
}

#[async_trait]
impl CCompilerImpl for Gcc {
    fn kind(&self) -> CCompilerKind {
        CCompilerKind::Gcc
    }
    fn plusplus(&self) -> bool {
        self.gplusplus
    }
    fn version(&self) -> Option<String> {
        self.version.clone()
    }
    async fn assembler_digest<T>(
        &self,
        _creator: &T,
        _pool: &tokio::runtime::Handle,
    ) -> Option<String>
    where
        T: CommandCreatorSync,
    {
        self.assembler_digest.clone()
    }
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        _env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments> {
        parse_arguments(arguments, cwd, &ARGS[..], self.gplusplus, self.kind())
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
        let ignorable_whitespace_flags = if preprocessor_cache_mode {
            vec![]
        } else {
            vec!["-P".to_string()]
        };
        preprocess(
            creator,
            executable,
            parsed_args,
            cwd,
            env_vars,
            may_dist,
            self.kind(),
            rewrite_includes_only,
            ignorable_whitespace_flags,
            language_to_gcc_arg,
        )
        .await
    }

    fn generate_compile_commands<T>(
        &self,
        path_transformer: &mut dist::PathTransformer,
        executable: &Path,
        parsed_args: &ParsedArguments,
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
        rewrite_includes_only: bool,
    ) -> Result<(
        Box<dyn CompileCommand<T>>,
        Option<dist::CompileCommand>,
        Cacheable,
    )>
    where
        T: CommandCreatorSync,
    {
        generate_compile_commands(
            path_transformer,
            executable,
            parsed_args,
            cwd,
            env_vars,
            self.kind(),
            rewrite_includes_only,
            language_to_gcc_arg,
        )
        .map(|(command, dist_command, cacheable)| {
            (CCompileCommand::new(command), dist_command, cacheable)
        })
    }
}

ArgData! { pub
    TooHardFlag,
    TooHard(OsString),
    DiagnosticsColor(OsString),
    DiagnosticsColorFlag,
    NoDiagnosticsColorFlag,
    // Should only be necessary for -Xclang flags - unknown flags not hidden behind
    // that are assumed to not affect compilation
    PassThroughFlag,
    PassThrough(OsString),
    PassThroughPath(PathBuf),
    PreprocessorArgumentFlag,
    PreprocessorArgument(OsString),
    PreprocessorArgumentPath(PathBuf),
    // Used for arguments that shouldn't affect the computed hash
    UnhashedFlag,
    Unhashed(OsString),
    DoCompilation,
    Output(PathBuf),
    NeedDepTarget,
    // Though you might think this should be a path as it's a Makefile target,
    // it's not treated as a path by the compiler - it's just written wholesale
    // (including any funny make syntax) into the dep file.
    DepTarget(OsString),
    DepArgumentPath(PathBuf),
    Language(OsString),
    SplitDwarf,
    ProfileGenerate,
    ProfileGenerateWithPath(OsString),
    ClangProfileUse(PathBuf),
    TestCoverage,
    Coverage,
    ModuleOnlyFlag,
    ExtraHashFile(PathBuf),
    // Only valid for clang, but this needs to be here since clang shares gcc's arg parsing.
    // For -fmodule-file which can be either "path" or "name=path"
    ExtraHashFileClangModuleFile(OsString),
    // For -fmodule-output
    ClangModuleOutput(OsString),
    XClang(OsString),
    Arch(OsString),
    PedanticFlag,
    Standard(OsString),
    SerializeDiagnostics(PathBuf),
    // Only valid for clang, but this needs to be here since clang shares gcc's
    // arg parsing.
    IntegratedAs,
    NoIntegratedAs,
    // Only valid for clang. lld names the index after its own PID, so the path
    // stays out of the hash; the index records a hash of every module it
    // imports from, so its content pins them.
    ThinLtoIndex(PathBuf),
}

use self::ArgData::*;

pub(crate) const ARCH_FLAG: &str = "-arch";

// Mostly taken from https://github.com/ccache/ccache/blob/master/src/ccache/compopt.cpp#L52-L183
counted_array!(pub static ARGS: [ArgInfo<ArgData>; _] = [
    flag!("-", TooHardFlag),
    flag!("--coverage", Coverage),
    take_arg!("--param", OsString, Separated, PassThrough),
    flag!("--save-temps", TooHardFlag),
    flag!("--save-temps=cwd", TooHardFlag),
    flag!("--save-temps=obj", TooHardFlag),
    take_arg!("--serialize-diagnostics", PathBuf, Separated, SerializeDiagnostics),
    take_arg!("--sysroot", PathBuf, CanBeSeparated(b'='), PassThroughPath),
    take_arg!("-A", OsString, Separated, PassThrough),
    take_arg!("-B", PathBuf, CanBeSeparated, PassThroughPath),
    take_arg!("-D", OsString, CanBeSeparated, PassThrough),
    flag!("-E", TooHardFlag),
    take_arg!("-F", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-G", OsString, Separated, PassThrough),
    take_arg!("-I", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-L", OsString, Separated, PassThrough),
    flag!("-M", TooHardFlag),
    flag!("-MD", NeedDepTarget),
    take_arg!("-MF", PathBuf, Separated, DepArgumentPath),
    flag!("-MM", TooHardFlag),
    flag!("-MMD", NeedDepTarget),
    flag!("-MP", NeedDepTarget),
    take_arg!("-MQ", OsString, Separated, DepTarget),
    take_arg!("-MT", OsString, Separated, DepTarget),
    flag!("-P", TooHardFlag),
    take_arg!("-U", OsString, CanBeSeparated, PassThrough),
    take_arg!("-V", OsString, Separated, PassThrough),
    flag!("-Werror=pedantic", PedanticFlag),
    take_arg!("-Wp", OsString, Concatenated(b','), PreprocessorArgument),
    flag!("-Wpedantic", PedanticFlag),
    take_arg!("-Xassembler", OsString, Separated, PassThrough),
    take_arg!("-Xlinker", OsString, Separated, PassThrough),
    take_arg!("-Xpreprocessor", OsString, Separated, PreprocessorArgument),
    take_arg!(ARCH_FLAG, OsString, Separated, Arch),
    take_arg!("-aux-info", OsString, Separated, PassThrough),
    take_arg!("-b", OsString, Separated, PassThrough),
    flag!("-c", DoCompilation),
    take_arg!("-fcallgraph-info", OsString, Concatenated(b'='), TooHard),
    take_arg!("-fdiagnostics-color", OsString, Concatenated(b'='), DiagnosticsColor),
    // Old: gcc/clang header module flag.
    flag!("-fmodules", TooHardFlag),
    // New: C++20 gcc modules flag.
    // TODO: Add support for GCC modules
    // See https://github.com/mozilla/sccache/issues/2630
    flag!("-fmodules-ts", TooHardFlag),
    flag!("-fno-diagnostics-color", NoDiagnosticsColorFlag),
    flag!("-fno-profile-generate", TooHardFlag),
    flag!("-fno-profile-use", TooHardFlag),
    flag!("-fno-working-directory", PreprocessorArgumentFlag),
    take_arg!("-fplugin", OsString, Concatenated(b'='), TooHard),
    flag!("-fprofile-arcs", ProfileGenerate),
    flag!("-fprofile-generate", ProfileGenerate),
    take_arg!("-fprofile-use", OsString, Concatenated, TooHard),
    flag!("-frepo", TooHardFlag),
    flag!("-fstack-usage", TooHardFlag),
    flag!("-fsyntax-only", TooHardFlag),
    flag!("-ftest-coverage", TestCoverage),
    flag!("-fworking-directory", PreprocessorArgumentFlag),
    flag!("-gsplit-dwarf", SplitDwarf),
    take_arg!("-idirafter", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-iframework", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-imacros", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-imultilib", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-include", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-index-store-path", OsString, Separated, TooHard),
    take_arg!("-install_name", OsString, Separated, PassThrough),
    take_arg!("-iprefix", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-iquote", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-isysroot", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-isystem", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-ivfsstatcache", PathBuf, CanBeSeparated, PassThroughPath),
    take_arg!("-iwithprefix", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    take_arg!("-iwithprefixbefore", PathBuf, CanBeSeparated, PreprocessorArgumentPath),
    flag!("-nostdinc", PreprocessorArgumentFlag),
    flag!("-nostdinc++", PreprocessorArgumentFlag),
    take_arg!("-o", PathBuf, CanBeSeparated, Output),
    flag!("-pedantic", PedanticFlag),
    flag!("-pedantic-errors", PedanticFlag),
    flag!("-pipe", UnhashedFlag),
    flag!("-remap", PreprocessorArgumentFlag),
    flag!("-save-temps", TooHardFlag),
    flag!("-save-temps=cwd", TooHardFlag),
    flag!("-save-temps=obj", TooHardFlag),
    take_arg!("-std", OsString, Concatenated(b'='), Standard),
    take_arg!("-stdlib", OsString, Concatenated(b'='), PreprocessorArgument),
    flag!("-trigraphs", PreprocessorArgumentFlag),
    take_arg!("-u", OsString, CanBeSeparated, PassThrough),
    take_arg!("-x", OsString, CanBeSeparated, Language),
    take_arg!("-z", OsString, CanBeSeparated, PassThrough),
    take_arg!("@", OsString, Concatenated, TooHard),
]);

fn starts_comma_item_with_at(items: &[u8]) -> bool {
    items
        .split(|&b| b == b',')
        .any(|item| item.starts_with(b"@"))
}

/// The path `p` names once symbolic links are followed. A link that dangles, because its
/// target is not written yet, is followed too: its target is taken as it is written.
fn resolve_path(p: &Path, depth: u32) -> PathBuf {
    if let Ok(resolved) = fs::canonicalize(p) {
        return resolved;
    }
    if depth < 40
        && let Ok(target) = fs::read_link(p)
    {
        let target = match p.parent() {
            Some(dir) if target.is_relative() => dir.join(target),
            _ => target,
        };
        return resolve_path(&target, depth + 1);
    }
    // Not a link, or a link to nothing: resolve the directory and keep the name.
    match (p.parent(), p.file_name()) {
        (Some(dir), Some(name)) => fs::canonicalize(dir)
            .map(|dir| dir.join(name))
            .unwrap_or_else(|_| p.to_path_buf()),
        _ => p.to_path_buf(),
    }
}

/// Whether `a` and `b` name the same file, literally or through symbolic links, which may dangle.
fn same_file(cwd: &Path, a: &Path, b: &Path) -> bool {
    a == b || resolve_path(&cwd.join(a), 0) == resolve_path(&cwd.join(b), 0)
}

/// Parse `arguments`, determining whether it is supported.
///
/// If any of the entries in `arguments` result in a compilation that
/// cannot be cached, return `CompilerArguments::CannotCache`.
/// If the commandline described by `arguments` is not compilation,
/// return `CompilerArguments::NotCompilation`.
/// Otherwise, return `CompilerArguments::Ok(ParsedArguments)`, with
/// the `ParsedArguments` struct containing information parsed from
/// `arguments`.
pub fn parse_arguments<S>(
    arguments: &[OsString],
    cwd: &Path,
    arg_info: S,
    plusplus: bool,
    kind: CCompilerKind,
) -> CompilerArguments<ParsedArguments>
where
    S: SearchableArgInfo<ArgData>,
{
    let mut output_arg = None;
    let mut module_output_path = None;
    let mut module_only_flag = false;
    let mut input_arg = None;
    let mut double_dash_input = false;
    let mut dep_target = None;
    let mut dep_flag = OsString::from("-MT");
    let mut common_args = vec![];
    let mut arch_args = vec![];
    let mut unhashed_args = vec![];
    let mut preprocessor_args = vec![];
    let mut dependency_args = vec![];
    let mut extra_hash_files = vec![];
    let mut compilation = false;
    let mut multiple_input = false;
    let mut multiple_input_files = Vec::new();
    let mut pedantic_flag = false;
    let mut language_extensions = true; // by default, GCC allows extensions
    let mut split_dwarf = false;
    let mut need_explicit_dep_target = false;
    let mut dep_path = None;
    enum DepArgumentRequirePath {
        NotNeeded,
        Missing,
        Provided,
    }
    let mut need_explicit_dep_argument_path = DepArgumentRequirePath::NotNeeded;
    let mut language = None;
    // Clang assembles in-process unless told otherwise; the other compilers
    // parsed here always hand off to a separate assembler.
    let mut integrated_assembler = kind == CCompilerKind::Clang;
    let mut compilation_flag = OsString::new();
    let mut profile_generate = false;
    let mut outputs_gcno = false;
    let mut xclangs: Vec<OsString> = vec![];
    let mut color_mode = ColorMode::Auto;
    let mut seen_arch = None;
    let mut serialize_diagnostics = None;
    let mut thinlto_index = false;
    let dont_cache_multiarch = env::var("SCCACHE_CACHE_MULTIARCH").is_err();

    // Custom iterator to expand `@` arguments which stand for reading a file
    // and interpreting it as a list of more arguments.
    let it = ExpandIncludeFile::new(cwd, arguments);

    let mut too_hard_for_preprocessor_cache_mode = None;

    let mut args_iter = ArgsIter::new(it, arg_info);
    if kind == CCompilerKind::Clang {
        args_iter = args_iter.with_double_dashes();
    }
    for arg in args_iter {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        // Check if the value part of this argument begins with '@'. If so, we either
        // failed to expand it, or it was a concatenated argument - either way, bail.
        // We refuse to cache concatenated arguments (like "-include@foo") because they're a
        // mess. See https://github.com/mozilla/sccache/issues/150#issuecomment-318586953
        match arg {
            Argument::WithValue(_, ref v, ArgDisposition::Separated)
            | Argument::WithValue(_, ref v, ArgDisposition::CanBeConcatenated(_))
            | Argument::WithValue(_, ref v, ArgDisposition::CanBeSeparated(_)) => {
                if v.clone().into_arg_os_string().starts_with("@") {
                    cannot_cache!("@");
                }
            }
            // The driver doesn't expand '@' in concatenated arguments, but the tools it
            // starts do: cc1 in `-Wp,@file`, GNU as in `-Wa,@file` or
            // `--for-assembler=@file`. The file's contents would be missing from the hash.
            Argument::WithValue(_, ref v, ArgDisposition::Concatenated(Some(b','))) => {
                if starts_comma_item_with_at(v.clone().into_arg_os_string().as_encoded_bytes()) {
                    cannot_cache!("@");
                }
            }
            Argument::UnknownFlag(ref flag) => {
                let flag = flag.as_encoded_bytes();
                let passes_file = match flag.strip_prefix(b"-Wa,") {
                    Some(items) => starts_comma_item_with_at(items),
                    None => flag
                        .iter()
                        .position(|&b| b == b'=')
                        .is_some_and(|i| flag.get(i + 1) == Some(&b'@')),
                };
                if passes_file {
                    cannot_cache!("@");
                }
            }
            Argument::WithValue(_, _, ArgDisposition::Concatenated(_))
            | Argument::Raw(_)
            | Argument::Flag(_, _) => {}
        }

        match arg.get_data() {
            Some(TooHardFlag) | Some(TooHard(_)) => {
                cannot_cache!(arg.flag_str().expect("Can't be Argument::Raw/UnknownFlag",))
            }
            Some(ModuleOnlyFlag) => module_only_flag = true,
            Some(PedanticFlag) => pedantic_flag = true,
            // standard values vary, but extension values all start with "gnu"
            Some(Standard(version)) => language_extensions = version.starts_with("gnu"),
            Some(SplitDwarf) => split_dwarf = true,
            Some(DoCompilation) => {
                compilation = true;
                compilation_flag =
                    OsString::from(arg.flag_str().expect("Compilation flag expected"));
            }
            Some(ProfileGenerate | ProfileGenerateWithPath(_)) => profile_generate = true,
            Some(ClangProfileUse(path)) => {
                extra_hash_files.push(clang::resolve_profile_use_path(path, cwd));
            }
            Some(TestCoverage) => outputs_gcno = true,
            Some(Coverage) => {
                outputs_gcno = true;
                profile_generate = true;
            }
            Some(IntegratedAs) => integrated_assembler = true,
            Some(NoIntegratedAs) => integrated_assembler = false,
            Some(DiagnosticsColorFlag) => color_mode = ColorMode::On,
            Some(NoDiagnosticsColorFlag) => color_mode = ColorMode::Off,
            Some(DiagnosticsColor(value)) => {
                color_mode = match value.to_str().unwrap_or("auto") {
                    "" | "always" => ColorMode::On,
                    "never" => ColorMode::Off,
                    _ => ColorMode::Auto,
                };
            }
            Some(Output(p)) => output_arg = Some(p.clone()),
            Some(ClangModuleOutput(p)) => {
                if let Some(p) = p.split_prefix("=") {
                    module_output_path = Some(Some(PathBuf::from(p)));
                } else if p.is_empty() {
                    module_output_path = Some(None);
                } else {
                    cannot_cache!(
                        "unknown module output format",
                        p.to_string_lossy().into_owned()
                    );
                }
            }
            Some(NeedDepTarget) => {
                need_explicit_dep_target = true;
                if let DepArgumentRequirePath::NotNeeded = need_explicit_dep_argument_path {
                    need_explicit_dep_argument_path = DepArgumentRequirePath::Missing;
                }
            }
            Some(DepTarget(s)) => {
                dep_flag = OsString::from(arg.flag_str().expect("Dep target flag expected"));
                dep_target = Some(s.clone());
            }
            Some(DepArgumentPath(path)) => {
                need_explicit_dep_argument_path = DepArgumentRequirePath::Provided;
                dep_path = Some(path.clone());
            }
            Some(SerializeDiagnostics(path)) => {
                serialize_diagnostics = Some(path.clone());
            }
            Some(ThinLtoIndex(_)) => thinlto_index = true,
            Some(ExtraHashFile(_))
            | Some(ExtraHashFileClangModuleFile(_))
            | Some(PassThroughFlag)
            | Some(PreprocessorArgumentFlag)
            | Some(PreprocessorArgument(_))
            | Some(PreprocessorArgumentPath(_))
            | Some(PassThrough(_))
            | Some(PassThroughPath(_))
            | Some(UnhashedFlag)
            | Some(Unhashed(_)) => {}
            Some(Language(lang)) => {
                language = match lang.to_string_lossy().as_ref() {
                    // From https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html
                    // and https://github.com/llvm/llvm-project/blob/main/clang/include/clang/Driver/Types.def
                    "assembler" => Some(Language::Assembler),
                    "assembler-with-cpp" => Some(Language::AssemblerToPreprocess),
                    "c" => Some(Language::C),
                    "c-header" => Some(Language::CHeader),
                    "c++" => Some(Language::Cxx),
                    "c++-header" => Some(Language::CxxHeader),
                    "c++-module" => Some(Language::CxxModule),
                    "objective-c" => Some(Language::ObjectiveC),
                    "objective-c-header" => Some(Language::ObjectiveCHeader),
                    "objective-c++" => Some(Language::ObjectiveCxx),
                    "objective-c++-header" => Some(Language::ObjectiveCxxHeader),
                    "cu" => Some(Language::Cuda),
                    "rs" => Some(Language::Rust),
                    "cuda" => Some(Language::Cuda),
                    "hip" => Some(Language::Hip),
                    "ir" if kind == CCompilerKind::Clang => Some(Language::LlvmIr),
                    _ => cannot_cache!("-x"),
                };
            }
            Some(Arch(arch)) => {
                match seen_arch {
                    Some(s) if &s != arch && dont_cache_multiarch => {
                        cannot_cache!(
                            "multiple different -arch, and SCCACHE_CACHE_MULTIARCH not set"
                        )
                    }
                    _ => {}
                }
                seen_arch = Some(arch.clone());
            }
            Some(XClang(s)) => xclangs.push(s.clone()),
            None => match arg {
                Argument::Raw(ref val) if val == "--" => {
                    if input_arg.is_none() {
                        double_dash_input = true;
                    }
                }
                Argument::Raw(ref val) => {
                    if input_arg.is_some() {
                        multiple_input = true;
                        multiple_input_files.push(val.clone());
                    }
                    input_arg = Some(val.clone());
                }
                Argument::UnknownFlag(_) => {}
                _ => unreachable!(),
            },
        }
        let args = match arg.get_data() {
            Some(SplitDwarf)
            | Some(ModuleOnlyFlag)
            | Some(PedanticFlag)
            | Some(Standard(_))
            | Some(ProfileGenerate)
            | Some(ProfileGenerateWithPath(_))
            | Some(ClangProfileUse(_))
            | Some(TestCoverage)
            | Some(Coverage)
            | Some(DiagnosticsColor(_))
            | Some(DiagnosticsColorFlag)
            | Some(NoDiagnosticsColorFlag)
            | Some(PassThroughFlag)
            | Some(PassThrough(_))
            | Some(ClangModuleOutput(_))
            | Some(IntegratedAs)
            | Some(NoIntegratedAs)
            | Some(PassThroughPath(_)) => &mut common_args,
            Some(UnhashedFlag) | Some(Unhashed(_)) => &mut unhashed_args,
            Some(Arch(_)) => &mut arch_args,
            Some(ExtraHashFile(path)) => {
                // clang < 20 accepts and ignores bare -fauto-profile and -fprofile-sample-use.
                if !path.as_os_str().is_empty() {
                    extra_hash_files.push(cwd.join(path));
                }
                &mut common_args
            }
            Some(ThinLtoIndex(path)) => {
                extra_hash_files.push(cwd.join(path));
                &mut unhashed_args
            }
            Some(ExtraHashFileClangModuleFile(val)) => {
                extra_hash_files.push(cwd.join(module_file_path(val)));
                &mut common_args
            }
            Some(PreprocessorArgument(_)) => {
                too_hard_for_preprocessor_cache_mode = match arg.flag_str() {
                    Some(s) if s == "-Xpreprocessor" || s == "-Wp" => Some(arg.to_os_string()),
                    _ => None,
                };
                &mut preprocessor_args
            }
            Some(PreprocessorArgumentFlag) | Some(PreprocessorArgumentPath(_)) => {
                &mut preprocessor_args
            }
            Some(DepArgumentPath(_)) | Some(NeedDepTarget) => &mut dependency_args,
            Some(DoCompilation)
            | Some(Language(_))
            | Some(Output(_))
            | Some(XClang(_))
            | Some(DepTarget(_))
            | Some(SerializeDiagnostics(_)) => continue,
            Some(TooHardFlag) | Some(TooHard(_)) => unreachable!(),
            None => match arg {
                Argument::Raw(_) => continue,
                Argument::UnknownFlag(_) => &mut common_args,
                _ => unreachable!(),
            },
        };

        // Normalize attributes such as "-I foo", "-D FOO=bar", as
        // "-Ifoo", "-DFOO=bar", etc. and "-includefoo", "idirafterbar" as
        // "-include foo", "-idirafter bar", etc.
        let norm = match arg.flag_str() {
            Some(s) if s.len() == 2 => NormalizedDisposition::Concatenated,
            _ => NormalizedDisposition::Separated,
        };

        match arg.get_data() {
            Some(DiagnosticsColor(_)) | Some(DiagnosticsColorFlag) => {}
            _ => args.extend(arg.normalize(norm).iter_os_strings()),
        }
    }

    let xclang_it = ExpandIncludeFile::new(cwd, &xclangs);
    let mut follows_plugin_arg = false;
    for arg in ArgsIter::new(xclang_it, (&ARGS[..], &clang::ARGS[..])) {
        let arg = try_or_cannot_cache!(arg, "argument parse");
        let args = match arg.get_data() {
            Some(SplitDwarf)
            | Some(ModuleOnlyFlag)
            | Some(PedanticFlag)
            | Some(Standard(_))
            | Some(ProfileGenerate)
            | Some(ProfileGenerateWithPath(_))
            | Some(ClangProfileUse(_))
            | Some(TestCoverage)
            | Some(Coverage)
            | Some(DoCompilation)
            | Some(Language(_))
            | Some(Output(_))
            | Some(ClangModuleOutput(_))
            | Some(TooHardFlag)
            | Some(XClang(_))
            | Some(IntegratedAs)
            | Some(NoIntegratedAs)
            | Some(ThinLtoIndex(_))
            | Some(TooHard(_)) => cannot_cache!(
                arg.flag_str()
                    .unwrap_or("Can't handle complex arguments through clang",)
            ),
            None => match arg {
                Argument::Raw(_) if follows_plugin_arg => &mut common_args,
                Argument::Raw(flag) => cannot_cache!(
                    "Can't handle Raw arguments with -Xclang",
                    flag.to_str().unwrap_or("").to_string()
                ),
                Argument::UnknownFlag(flag) => {
                    cannot_cache!(
                        "Can't handle UnknownFlag arguments with -Xclang",
                        flag.to_str().unwrap_or("").to_string()
                    )
                }
                _ => unreachable!(),
            },
            Some(DiagnosticsColor(_))
            | Some(DiagnosticsColorFlag)
            | Some(NoDiagnosticsColorFlag)
            | Some(Arch(_))
            | Some(PassThrough(_))
            | Some(PassThroughFlag)
            | Some(PassThroughPath(_))
            | Some(SerializeDiagnostics(_)) => &mut common_args,
            Some(UnhashedFlag) | Some(Unhashed(_)) => &mut unhashed_args,
            Some(ExtraHashFile(path)) => {
                if !path.as_os_str().is_empty() {
                    extra_hash_files.push(cwd.join(path));
                }
                &mut common_args
            }
            Some(ExtraHashFileClangModuleFile(val)) => {
                extra_hash_files.push(cwd.join(module_file_path(val)));
                &mut common_args
            }
            Some(PreprocessorArgumentFlag)
            | Some(PreprocessorArgument(_))
            | Some(PreprocessorArgumentPath(_)) => &mut preprocessor_args,
            Some(DepTarget(_)) | Some(DepArgumentPath(_)) | Some(NeedDepTarget) => {
                &mut dependency_args
            }
        };
        follows_plugin_arg = match arg.flag_str() {
            Some(s) => s == "-plugin-arg",
            _ => false,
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
            args.push("-Xclang".into());
            args.push(arg);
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
    let input = match input_arg {
        Some(i) => i,
        // We can't cache compilation without an input.
        None => cannot_cache!("no input file"),
    };
    let language = match (language, thinlto_index) {
        (None, true)
            if matches!(
                Path::new(&input).extension().and_then(OsStr::to_str),
                Some("o" | "obj" | "bc" | "ll")
            ) =>
        {
            Some(Language::LlvmIr)
        }
        (Some(Language::LlvmIr), true) | (_, false) => language,
        (_, true) => cannot_cache!("-fthinlto-index with a non-IR input"),
    };
    let language = match language {
        None => {
            let mut lang = Language::from_file_name(Path::new(&input));
            if let (Some(Language::C), true) = (lang, plusplus) {
                lang = Some(Language::Cxx);
            }
            lang
        }
        l => l,
    };
    let language = match language {
        Some(l) => l,
        None => cannot_cache!("unknown source language"),
    };
    let mut outputs = HashMap::new();
    let output = match output_arg {
        // We can't cache compilation that doesn't go to a file
        None => match Path::new(&input).with_extension("o").file_name() {
            Some(name) => PathBuf::from(name),
            None => cannot_cache!("input has no file name"),
        },
        Some(o) => o,
    };
    if split_dwarf {
        let dwo = output.with_extension("dwo");
        if same_file(cwd, &dwo, &output) {
            // The object is written to the .dwo path and comes out empty, and -o
            // is not in the key, so the empty object would be served later.
            cannot_cache!("-gsplit-dwarf writes the object to the .dwo path");
        }
        let mut define = OsString::from("-D_gsplit_dwarf_path=");
        define.push(&dwo);
        common_args.push(define);
        // -gsplit-dwarf doesn't guarantee .dwo file if no -g is specified
        outputs.insert(
            "dwo",
            ArtifactDescriptor {
                path: dwo,
                optional: true,
            },
        );
    }
    let suppress_rewrite_includes_only = match kind {
        CCompilerKind::Gcc => language_extensions && pedantic_flag,
        _ => false,
    };
    if outputs_gcno {
        let gcno = output.with_extension("gcno");
        outputs.insert(
            "gcno",
            ArtifactDescriptor {
                path: gcno,
                optional: false,
            },
        );
        profile_generate = true;
    }

    // If the language doesn't need preprocessing, it doesn't generate a dependency file. See issue #2664
    if language.needs_c_preprocessing() {
        if need_explicit_dep_target {
            dependency_args.push(dep_flag);
            dependency_args.push(dep_target.unwrap_or_else(|| output.clone().into_os_string()));
        }
        if let DepArgumentRequirePath::Missing = need_explicit_dep_argument_path {
            dependency_args.push(OsString::from("-MF"));
            dependency_args.push(Path::new(&output).with_extension("d").into_os_string());
        }

        if let Some(path) = dep_path {
            outputs.insert(
                "d",
                ArtifactDescriptor {
                    path: path.clone(),
                    optional: false,
                },
            );
        }
    }

    if let Some(path) = serialize_diagnostics {
        outputs.insert(
            "dia",
            ArtifactDescriptor {
                path: path.clone(),
                optional: false,
            },
        );
    }

    if !module_only_flag {
        outputs.extend(module_output_path.into_iter().map(|p| {
            (
                "module",
                module_artifact_descriptor(Path::new(&input), &output, p.as_deref()),
            )
        }));
    }

    // Sometimes if this is precompiled this will be a module file,
    // however we call it an object because there MUST be an object file output.
    outputs.insert(
        "obj",
        ArtifactDescriptor {
            path: output,
            optional: false,
        },
    );

    // The expansion of `native` covers the host, not a device it compiles for.
    for (prefix, arg) in native_cpu_args(&common_args) {
        if let Some(prefix) = prefix.and_then(|p| p.to_str())
            && (prefix.starts_with("-Xopenmp-target") || prefix == "-Xarch_device")
        {
            cannot_cache!(
                "native CPU of a device",
                format!("{prefix} {}", arg.display())
            );
        }
    }

    // Two declared outputs that are the same file overwrite each other, and the entry would
    // hold whichever was written last. Such a compile is not cached.
    let declared: Vec<(&str, &Path)> = outputs
        .iter()
        .map(|(key, artifact)| (*key, artifact.path.as_path()))
        .collect();
    for (i, (key_a, path_a)) in declared.iter().enumerate() {
        for (key_b, path_b) in &declared[i + 1..] {
            if same_file(cwd, path_a, path_b) {
                cannot_cache!("outputs name the same file", format!("{key_a} and {key_b}"));
            }
        }
    }

    CompilerArguments::Ok(ParsedArguments {
        input: input.into(),
        double_dash_input,
        language,
        compilation_flag,
        depfile: None,
        outputs,
        dependency_args,
        preprocessor_args,
        common_args,
        arch_args,
        unhashed_args,
        extra_dist_files: vec![],
        extra_hash_files,
        uses_external_assembler: !integrated_assembler,
        msvc_show_includes: false,
        msvc_explicit_language: false,
        profile_generate,
        color_mode,
        suppress_rewrite_includes_only,
        too_hard_for_preprocessor_cache_mode,
    })
}

/// The module file a `-fmodule-file=` value names, given as either `path` or `name=path`.
pub(crate) fn module_file_path(val: &OsStr) -> PathBuf {
    match val.to_string_lossy().split_once('=') {
        Some((_, path)) => PathBuf::from(path),
        None => PathBuf::from(val),
    }
}

fn module_artifact_descriptor(
    input: &Path,
    output: &Path,
    module_output_path: Option<&Path>,
) -> ArtifactDescriptor {
    let empty_os_string = OsString::new();

    let path = module_output_path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| {
            let input_file_name = input.file_name().unwrap_or(&empty_os_string);
            let mut path = output.with_file_name(input_file_name);
            let mut ext = path
                .extension()
                .map(|e| e.to_os_string())
                .unwrap_or_default();
            ext.push(".pcm");
            path.set_extension(ext);
            path
        });

    ArtifactDescriptor {
        path,
        optional: false,
    }
}

pub fn language_to_gcc_arg(lang: Language) -> Option<&'static str> {
    lang.to_gcc_arg()
}

#[allow(clippy::too_many_arguments)]
fn preprocess_cmd<F, T>(
    cmd: &mut T,
    parsed_args: &ParsedArguments,
    arch_args: &[OsString],
    cwd: &Path,
    may_dist: bool,
    kind: CCompilerKind,
    rewrite_includes_only: bool,
    ignorable_whitespace_flags: Vec<String>,
    language_to_arg: F,
) where
    F: Fn(Language) -> Option<&'static str>,
    T: RunCommand,
{
    let language = language_to_arg(parsed_args.language);
    if let Some(lang) = &language {
        cmd.arg("-x").arg(lang);
    }
    cmd.arg("-E");
    // When performing distributed compilation, line number info is important for error
    // reporting and to not cause spurious compilation failure (e.g. no exceptions build
    // fails due to exceptions transitively included in the stdlib).
    // With -fprofile-generate line number information is important, so don't use -P.
    if !may_dist && !parsed_args.profile_generate {
        cmd.args(&ignorable_whitespace_flags);
    }
    if rewrite_includes_only {
        if parsed_args.suppress_rewrite_includes_only {
            if log_enabled!(Trace) {
                trace!("preprocess: pedantic arguments disable rewrite_includes_only");
            }
        } else {
            match kind {
                CCompilerKind::Clang => {
                    cmd.arg("-frewrite-includes");
                }
                CCompilerKind::Gcc => {
                    cmd.arg("-fdirectives-only");
                }
                _ => {}
            }
        }
    }

    // With `--offload-compress`, clang compresses the offload bundle that a HIP
    // or CUDA `-E` writes, so the preprocessor output becomes binary data that
    // sccache can't scan for includes (#2762). The flag only changes the
    // compiled output, so it stays in the hash and the compile command.
    let common_args: Vec<&OsString> = parsed_args
        .common_args
        .iter()
        .filter(|arg| *arg != "--offload-compress")
        .collect();
    cmd.args(&parsed_args.preprocessor_args)
        .args(&parsed_args.dependency_args)
        .args(&common_args)
        .args(arch_args);
    if parsed_args.double_dash_input {
        cmd.arg("--");
    }
    cmd.arg(&parsed_args.input).current_dir(cwd);
}

#[allow(clippy::too_many_arguments)]
pub async fn preprocess<F, T>(
    creator: &T,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    may_dist: bool,
    kind: CCompilerKind,
    rewrite_includes_only: bool,
    ignorable_whitespace_flags: Vec<String>,
    language_to_arg: F,
) -> Result<process::Output>
where
    F: Fn(Language) -> Option<&'static str>,
    T: CommandCreatorSync,
{
    trace!("preprocess");
    let run_pass = |parsed_args: &ParsedArguments, arch_args: &[OsString], may_dist: bool| {
        let mut cmd = creator
            .clone()
            .new_command_with_env(executable, env_vars.iter().cloned());
        preprocess_cmd(
            &mut cmd,
            parsed_args,
            arch_args,
            cwd,
            may_dist,
            kind.clone(),
            rewrite_includes_only,
            ignorable_whitespace_flags.clone(),
            &language_to_arg,
        );
        if log_enabled!(Trace) {
            trace!("preprocess: {:?}", cmd);
        }
        run_input_output(cmd, None)
    };
    if !parsed_args.is_multiarch() {
        return run_pass(parsed_args, &parsed_args.arch_args, may_dist).await;
    }

    // Like ccache, one pass per architecture so each output sees the macros that
    // target defines. No dist line markers: multi-arch is never distributed.
    // The passes run concurrently and would all write the same depfile and
    // diagnostics, so only the last one does, which is also what clang leaves
    // behind for a multi-arch compilation.
    let archs = parsed_args.archs();
    let (last, others) = archs
        .split_last()
        .expect("a multi-arch compilation has several architectures");
    let writing_no_file = ParsedArguments {
        dependency_args: vec![],
        common_args: without_output_files(&parsed_args.common_args),
        preprocessor_args: without_output_files(&parsed_args.preprocessor_args),
        ..parsed_args.clone()
    };
    let passes = futures::future::join_all(
        others
            .iter()
            .map(|arch| {
                run_pass(
                    &writing_no_file,
                    &[ARCH_FLAG.into(), (*arch).clone()],
                    false,
                )
            })
            .chain(std::iter::once(run_pass(
                parsed_args,
                &[ARCH_FLAG.into(), (*last).clone()],
                false,
            ))),
    )
    .await;
    let mut output = process::Output {
        status: Default::default(),
        stdout: vec![],
        stderr: vec![],
    };
    let mut failed = None;
    for (arch, pass) in archs.iter().zip(passes) {
        let mut pass = match pass {
            Ok(pass) => pass,
            Err(e) => match e.downcast::<ProcessError>() {
                Ok(ProcessError(mut pass)) => {
                    output.stderr.append(&mut pass.stderr);
                    failed.get_or_insert(pass);
                    continue;
                }
                Err(e) => return Err(e),
            },
        };
        if pass.stdout.last() != Some(&b'\n') {
            pass.stdout.push(b'\n');
        }
        // Counting lines rather than bytes keeps the boundaries unambiguous
        // without depending on the basedirs stripped from the paths later.
        let lines = pass.stdout.iter().filter(|&&b| b == b'\n').count();
        output.stdout.extend_from_slice(
            format!("#pragma sccache arch {} {lines}\n", arch.to_string_lossy()).as_bytes(),
        );
        output.stdout.append(&mut pass.stdout);
        output.status = pass.status;
        output.stderr.append(&mut pass.stderr);
    }
    if let Some(mut failed) = failed {
        failed.stderr = output.stderr;
        return Err(ProcessError(failed).into());
    }
    Ok(output)
}

/// Drops the arguments that make the preprocessor write a file.
fn without_output_files(args: &[OsString]) -> Vec<OsString> {
    let writes_file = |arg: &OsString| arg.to_str().is_some_and(|arg| arg.starts_with("-M"));
    let mut kept = vec![];
    let mut args = args.iter().peekable();
    while let Some(arg) = args.next() {
        if arg == "--serialize-diagnostics" {
            args.next();
        } else if arg == "-Xpreprocessor" && args.peek().is_some_and(|next| writes_file(next)) {
            let flag = args.next().expect("peeked");
            if ["-MF", "-MT", "-MQ"].iter().any(|f| flag == f)
                && args.next_if(|next| *next == "-Xpreprocessor").is_some()
            {
                args.next();
            }
        } else if !arg
            .to_str()
            .and_then(|arg| arg.strip_prefix("-Wp,"))
            .is_some_and(|wp| wp.split(',').any(|part| part.starts_with("-M")))
        {
            kept.push(arg.clone());
        }
    }
    kept
}

/// The arguments that ask for the host CPU, such as `-march=native`, each with
/// the `-X` argument before it, which limits it to one target.
fn native_cpu_args(common_args: &[OsString]) -> Vec<(Option<&OsString>, &OsString)> {
    let is_native = |arg: &OsString| {
        ["-march=", "-mcpu=", "-mtune="]
            .iter()
            .find_map(|flag| arg.to_str()?.strip_prefix(flag))
            // Arm takes features after the CPU, as in `-mcpu=native+crypto`.
            .is_some_and(|cpu| cpu == "native" || cpu.starts_with("native+"))
    };
    let mut previous = None;
    let mut native_args = vec![];
    for arg in common_args {
        if is_native(arg) {
            native_args.push((previous.filter(|p: &&OsString| p.starts_with("-X")), arg));
        }
        previous = Some(arg);
    }
    native_args
}

/// The arguments for every command that shows what `-march=native` and the like
/// mean on this machine. Empty when no argument asks for the host CPU.
pub fn native_cpu_probes(parsed_args: &ParsedArguments) -> Vec<Vec<OsString>> {
    let native_args = native_cpu_args(&parsed_args.common_args);
    if native_args.is_empty() {
        return vec![];
    }

    // `-###` prints the commands the driver would run. `-E` keeps the names of
    // temporary files out of them.
    let mut probe: Vec<OsString> = ["-###", "-E", "-x", "c"].map(OsString::from).to_vec();
    let mut args = parsed_args.common_args.iter();
    while let Some(arg) = args.next() {
        if arg.starts_with("--target=") {
            probe.push(arg.clone());
        } else if arg == "--target" || arg == "-target" {
            probe.push(arg.clone());
            probe.extend(args.next().cloned());
        }
    }
    for (prefix, arg) in native_args {
        probe.extend(prefix.cloned());
        probe.push(arg.clone());
    }

    // clang refuses `-E` with several architectures.
    let arch_passes: Vec<Vec<OsString>> = if parsed_args.is_multiarch() {
        parsed_args
            .archs()
            .into_iter()
            .map(|arch| vec![ARCH_FLAG.into(), arch.clone()])
            .collect()
    } else {
        vec![parsed_args.arch_args.clone()]
    };
    arch_passes
        .into_iter()
        .map(|arch_args| [probe.clone(), arch_args, vec!["-".into()]].concat())
        .collect()
}

/// What the driver expands `-march=native` and the like to on this machine.
///
/// The argument itself says nothing about the CPU, so without this machines
/// with different CPUs would share cache entries.
pub async fn native_cpu_expansion<T>(
    creator: &T,
    executable: &Path,
    probes: &[Vec<OsString>],
    env_vars: &[(OsString, OsString)],
) -> Result<Vec<u8>>
where
    T: CommandCreatorSync,
{
    let mut expansion = vec![];
    for args in probes {
        let mut cmd = creator
            .clone()
            .new_command_with_env(executable, env_vars.iter().cloned());
        cmd.args(args);
        trace!("expanding the native CPU: {:?}", cmd);
        let output = run_input_output(cmd, None).await?;
        expansion.extend(without_paths(&output.stderr));
    }
    Ok(expansion)
}

/// Drop the paths from the commands the driver printed, which would keep
/// installs and checkouts from sharing entries.
fn without_paths(commands: &[u8]) -> Vec<u8> {
    let mut kept = vec![];
    for line in String::from_utf8_lossy(commands).lines() {
        match shlex::split(line) {
            Some(args) => {
                for arg in args.iter().filter(|arg| !arg.contains(['/', '\\'])) {
                    kept.extend_from_slice(arg.as_bytes());
                    kept.push(0);
                }
            }
            // It may name the CPU, so keep all of it.
            None => kept.extend_from_slice(line.as_bytes()),
        }
        kept.push(b'\n');
    }
    kept
}

#[allow(clippy::too_many_arguments)]
pub fn generate_compile_commands<F>(
    path_transformer: &mut dist::PathTransformer,
    executable: &Path,
    parsed_args: &ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    kind: CCompilerKind,
    rewrite_includes_only: bool,
    language_to_arg: F,
) -> Result<(
    SingleCompileCommand,
    Option<dist::CompileCommand>,
    Cacheable,
)>
where
    F: Fn(Language) -> Option<&'static str>,
{
    // Unused arguments
    #[cfg(not(feature = "dist-client"))]
    {
        let _ = path_transformer;
        let _ = kind;
        let _ = rewrite_includes_only;
    }

    let out_file = match parsed_args.outputs.get("obj") {
        Some(obj) => &obj.path,
        None => return Err(anyhow!("Missing object file output")),
    };

    // Pass the language explicitly as we might have gotten it from the
    // command line.
    let language = language_to_arg(parsed_args.language);
    let mut arguments: Vec<OsString> = vec![];
    if let Some(lang) = &language {
        arguments.extend(vec!["-x".into(), lang.into()]);
    }
    arguments.extend(vec![
        parsed_args.compilation_flag.clone(),
        "-o".into(),
        out_file.into(),
    ]);
    arguments.extend_from_slice(&parsed_args.preprocessor_args);
    arguments.extend_from_slice(&parsed_args.dependency_args);
    arguments.extend_from_slice(&parsed_args.unhashed_args);
    arguments.extend_from_slice(&parsed_args.common_args);
    arguments.extend_from_slice(&parsed_args.arch_args);

    // clang reports -fdiagnostics-color as unused on plain assembler input,
    // which -Werror turns into an error, so only pass it there when asked to.
    let wants_color = match parsed_args.color_mode {
        ColorMode::On => true,
        ColorMode::Auto => parsed_args.language != Language::Assembler,
        ColorMode::Off => false,
    };
    if wants_color {
        arguments.push("-fdiagnostics-color=always".into());
    }
    if parsed_args.double_dash_input {
        arguments.push("--".into());
    }
    arguments.push(parsed_args.input.clone().into());

    trace!(
        "compile: {} {}",
        executable.to_string_lossy(),
        arguments.join(OsStr::new(" ")).to_string_lossy()
    );

    #[cfg(feature = "dist-client")]
    let has_verbose_flag = arguments.contains(&OsString::from("-v"))
        || arguments.contains(&OsString::from("--verbose"));

    let command = SingleCompileCommand {
        executable: executable.to_owned(),
        arguments,
        env_vars: env_vars.to_owned(),
        cwd: cwd.to_owned(),
        share_jobserver: false,
    };

    #[cfg(not(feature = "dist-client"))]
    let dist_command = None;
    #[cfg(feature = "dist-client")]
    // 1. Compilations with -v|--verbose must be run locally, since the verbose
    //    output is parsed by tools like CMake and must reflect the local toolchain
    // 2. ClangCUDA cannot be dist-compiled because Clang has separate host and
    //    device preprocessor outputs and cannot compile preprocessed CUDA files.
    // 3. The dist command does not carry the -arch flags, so a multi-arch
    //    compilation would come back with a single-arch object.
    // 4. A ThinLTO backend reads the modules it imports from by the paths in
    //    its index, and those are not shipped.
    // 5. `-march=native` would mean the build server's CPU, not the one in the
    //    cache key.
    let dist_command = if has_verbose_flag
        || parsed_args.language == Language::Cuda
        || parsed_args.language == Language::LlvmIr
        || parsed_args.is_multiarch()
        || !native_cpu_args(&parsed_args.common_args).is_empty()
    {
        None
    } else {
        (|| {
            // https://gcc.gnu.org/onlinedocs/gcc-4.9.0/gcc/Overall-Options.html
            let mut language: Option<String> =
                language_to_arg(parsed_args.language).map(|lang| lang.into());
            // The gcc driver forces -fno-directives-only for assembly, so the
            // client output is already fully preprocessed. Running it through
            // cpp again with -fpreprocessed breaks the first linemarker, which
            // the assembler then rejects. clang's -frewrite-includes keeps the
            // macros, so clang assembly still needs the server-side cpp pass.
            let rewrite_includes_only = rewrite_includes_only
                && !(kind == CCompilerKind::Gcc
                    && parsed_args.language == Language::AssemblerToPreprocess);
            if rewrite_includes_only || parsed_args.language.is_c_like_header() {
            } else if let Some(processed_lang) = parsed_args.language.to_c_preprocessed_language() {
                language = Some(language_to_arg(processed_lang)?.into());
            } else if parsed_args.language.needs_c_preprocessing() {
                language.as_mut()?.push_str("-cpp-output");
            }

            let mut arguments: Vec<String> = vec![];
            // Language needs to be before input
            if let Some(lang) = &language {
                arguments.extend(vec!["-x".into(), lang.into()]);
            }
            arguments.extend(vec![
                parsed_args.compilation_flag.clone().into_string().ok()?,
                path_transformer.as_dist(&parsed_args.input)?,
                "-o".into(),
                path_transformer.as_dist(out_file)?,
            ]);
            if let CCompilerKind::Gcc = kind {
                // From https://gcc.gnu.org/onlinedocs/gcc/Preprocessor-Options.html:
                //
                // -fdirectives-only
                //
                //     [...]
                //
                //     With -fpreprocessed, predefinition of command line and most
                //     builtin macros is disabled. Macros such as __LINE__, which
                //     are contextually dependent, are handled normally. This
                //     enables compilation of files previously preprocessed with -E
                //     -fdirectives-only.
                //
                // Which is exactly what we do :-)
                if rewrite_includes_only && !parsed_args.suppress_rewrite_includes_only {
                    arguments.push("-fdirectives-only".into());
                }
                arguments.push("-fpreprocessed".into());
            }
            arguments.extend(dist::osstrings_to_strings(&parsed_args.common_args)?);
            Some(dist::CompileCommand {
                executable: path_transformer.as_dist(executable)?,
                arguments,
                env_vars: dist::osstring_tuples_to_strings(env_vars)?,
                cwd: path_transformer.as_dist_abs(cwd)?,
            })
        })()
    };

    Ok((command, dist_command, Cacheable::Yes))
}

pub struct ExpandIncludeFile<'a> {
    cwd: &'a Path,
    stack: Vec<OsString>,
}

impl<'a> ExpandIncludeFile<'a> {
    pub fn new(cwd: &'a Path, args: &[OsString]) -> Self {
        ExpandIncludeFile {
            stack: args.iter().rev().map(|a| a.to_owned()).collect(),
            cwd,
        }
    }
}

impl Iterator for ExpandIncludeFile<'_> {
    type Item = OsString;

    fn next(&mut self) -> Option<OsString> {
        loop {
            let arg = self.stack.pop()?;
            let file = match arg.split_prefix("@") {
                Some(arg) => self.cwd.join(arg),
                None => return Some(arg),
            };

            // According to gcc [1], @file means:
            //
            //     Read command-line options from file. The options read are
            //     inserted in place of the original @file option. If file does
            //     not exist, or cannot be read, then the option will be
            //     treated literally, and not removed.
            //
            //     Options in file are separated by whitespace. A
            //     whitespace character may be included in an option by
            //     surrounding the entire option in either single or double
            //     quotes. Any character (including a backslash) may be
            //     included by prefixing the character to be included with
            //     a backslash. The file may itself contain additional
            //     @file options; any such options will be processed
            //     recursively.
            //
            // So here we interpret any I/O errors as "just return this
            // argument". On a successful read the contents are tokenized using
            // the same rules GCC and Clang apply (quotes group an argument and
            // a backslash escapes the next character) and spliced into the
            // argument stream in place of the original `@file`. Because the
            // local and distributed commands are later reconstructed from the
            // parsed (expanded) arguments, the response file never needs to
            // exist on a remote machine, so such compilations can be both
            // cached and distributed.
            //
            // If the read fails we return the original `@file` argument, which
            // the parser treats as `TooHard` and refuses to cache, so we fall
            // back to invoking the compiler directly.
            //
            // [1]: https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html#Overall-Options
            let mut contents = String::new();
            let res = File::open(&file).and_then(|mut f| f.read_to_string(&mut contents));
            if let Err(e) = res {
                debug!("failed to read @-file `{}`: {}", file.display(), e);
                return Some(arg);
            }
            let new_args = split_gnu_response_file_args(&contents);
            self.stack.extend(new_args.into_iter().rev());
        }
    }
}

/// Split the contents of a GCC/Clang `@response` file into arguments.
///
/// This mirrors `llvm::cl::TokenizeGNUCommandLine`, the routine Clang (and,
/// equivalently, GCC) uses to parse response files:
///
///  - Arguments are separated by whitespace.
///  - A single- or double-quoted string is part of a single argument; the
///    surrounding quotes are removed and may abut unquoted text (`a"b"c` is one
///    argument `abc`).
///  - A backslash escapes the following character, which is taken literally.
///    Backslashes are literal inside single quotes, but still escape inside
///    double quotes.
///  - Empty quoted strings (`""`) produce no argument. This matches Clang;
///    GCC's `buildargv` would instead emit an empty argument, but a bare `""`
///    argument is meaningless to a compiler so the difference is immaterial.
///
/// Whitespace is restricted to ASCII, matching the compilers' own tokenizers
/// (a non-ASCII Unicode space inside a filename must not split an argument).
fn split_gnu_response_file_args(contents: &str) -> Vec<OsString> {
    let mut args = Vec::new();
    let mut token = String::new();
    let mut chars = contents.chars();

    while let Some(c) = chars.next() {
        match c {
            c if c.is_ascii_whitespace() => {
                if !token.is_empty() {
                    args.push(OsString::from(std::mem::take(&mut token)));
                }
            }
            '\\' => {
                // A backslash escapes the next character, if any.
                if let Some(next) = chars.next() {
                    token.push(next);
                }
            }
            '\'' | '"' => {
                let quote = c;
                while let Some(qc) = chars.next() {
                    if qc == quote {
                        break;
                    }
                    // Backslash escapes inside double-quoted strings only.
                    if quote == '"' && qc == '\\' {
                        if let Some(next) = chars.next() {
                            token.push(next);
                        }
                    } else {
                        token.push(qc);
                    }
                }
            }
            c => token.push(c),
        }
    }

    if !token.is_empty() {
        args.push(OsString::from(token));
    }

    args
}

#[cfg(test)]
mod test {
    use fs::File;
    use itertools::assert_equal;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::compiler::*;
    use crate::mock_command::*;
    use crate::server;
    use crate::test::mock_storage::MockStorage;
    use crate::test::utils::*;

    use temp_env::{with_var, with_var_unset};

    fn parse_arguments_(
        arguments: Vec<String>,
        plusplus: bool,
    ) -> CompilerArguments<ParsedArguments> {
        let args = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        parse_arguments(&args, ".".as_ref(), &ARGS[..], plusplus, CCompilerKind::Gcc)
    }

    fn parse_arguments_clang(
        arguments: Vec<String>,
        plusplus: bool,
    ) -> CompilerArguments<ParsedArguments> {
        let args = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        parse_arguments(
            &args,
            ".".as_ref(),
            &ARGS[..],
            plusplus,
            CCompilerKind::Clang,
        )
    }

    #[test]
    fn test_parse_arguments_sysroot() {
        let parse = |args| match parse_arguments_(args, false) {
            CompilerArguments::Ok(ParsedArguments { common_args, .. }) => common_args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(
            ovec!["--sysroot", "/opt/sysroot"],
            parse(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "--sysroot",
                "/opt/sysroot"
            ])
        );
        assert_eq!(
            ovec!["--sysroot", "/opt/sysroot"],
            parse(stringvec![
                "-c",
                "foo.c",
                "-o",
                "foo.o",
                "--sysroot=/opt/sysroot"
            ])
        );
    }

    #[test]
    fn test_parse_arguments_simple() {
        let args = stringvec!["-c", "foo.c", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            compilation_flag,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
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
    fn test_parse_arguments_external_assembler() {
        // GCC has no integrated assembler, so `as` is always part of what
        // produced the object file.
        let args = stringvec!["-c", "foo.c", "-o", "foo.o"];
        match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => assert!(args.uses_external_assembler),
            o => panic!("Got unexpected parse result: {:?}", o),
        }
    }

    #[test]
    fn test_parse_arguments_default_name() {
        let args = stringvec!["-c", "foo.c"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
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
    fn test_parse_arguments_default_outputdir() {
        let args = stringvec!["-c", "/tmp/foo.c"];
        let ParsedArguments { outputs, .. } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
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
    }

    #[test]
    fn test_parse_arguments_objc_header_language() {
        let args = stringvec!["-x", "objective-c-header", "-c", "foo.h", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            compilation_flag,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.h"), input.to_str());
        assert_eq!(Language::ObjectiveCHeader, language);
        assert_eq!(Some("-c"), compilation_flag.to_str());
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
    fn test_parse_arguments_split_dwarf_output_is_dwo() {
        assert!(matches!(
            parse_arguments_(
                stringvec!["-o", "x.dwo", "-gsplit-dwarf", "-c", "foo.cpp"],
                false
            ),
            CompilerArguments::CannotCache("-gsplit-dwarf writes the object to the .dwo path", _)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_parse_arguments_split_dwarf_output_symlinked_to_dwo() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x.dwo"), b"").unwrap();
        std::os::unix::fs::symlink(dir.path().join("x.dwo"), dir.path().join("x.o")).unwrap();
        let args = stringvec!["-o", "x.o", "-gsplit-dwarf", "-c", "foo.cpp"]
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        assert!(matches!(
            parse_arguments(&args, dir.path(), &ARGS[..], false, CCompilerKind::Gcc),
            CompilerArguments::CannotCache(..)
        ));
    }

    #[test]
    fn test_parse_arguments_split_dwarf() {
        let args = stringvec!["-gsplit-dwarf", "-c", "foo.cpp", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut common_and_arch_args = common_args.clone();
        common_and_arch_args.extend(common_args.clone());
        debug!("common_and_arch_args: {:?}", common_and_arch_args);
        assert_eq!(Some("foo.cpp"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "dwo",
                ArtifactDescriptor {
                    path: "foo.dwo".into(),
                    optional: true
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert!(
            common_args.contains(&"-gsplit-dwarf".into())
                && common_args.contains(&"-D_gsplit_dwarf_path=foo.dwo".into())
        );
        assert!(!msvc_show_includes);
    }

    #[test]
    #[cfg(unix)]
    fn test_parse_arguments_split_dwarf_non_utf8_output() {
        use std::os::unix::ffi::OsStringExt;
        let output = OsString::from_vec(b"f\xffo.o".to_vec());
        let args = vec![
            OsString::from("-gsplit-dwarf"),
            "-c".into(),
            "foo.cpp".into(),
            "-o".into(),
            output,
        ];
        let common_args =
            match parse_arguments(&args, ".".as_ref(), &ARGS[..], false, CCompilerKind::Gcc) {
                CompilerArguments::Ok(args) => args.common_args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
        let mut define = OsString::from("-D_gsplit_dwarf_path=");
        define.push(OsString::from_vec(b"f\xffo.dwo".to_vec()));
        assert!(common_args.contains(&define));
    }

    #[test]
    fn test_parse_arguments_input_without_file_name() {
        let args = stringvec!["-x", "c", "-c", ".."];
        assert_eq!(
            CompilerArguments::CannotCache("input has no file name", None),
            parse_arguments_(args, false)
        );
    }

    #[test]
    fn test_parse_arguments_linker_options() {
        let args = stringvec![
            // is basically the same as `-z deps`
            "-Wl,--unresolved-symbols=report-all",
            "-z",
            "call-nop=suffix-nop",
            "-z",
            "deps",
            "-c",
            "foo.c",
            "-o",
            "foo.o"
        ];

        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(3, common_args.len());
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_coverage_outputs_gcno() {
        let args = stringvec!["--coverage", "-c", "foo.cpp", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            profile_generate,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "gcno",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.gcno"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(ovec!["--coverage"], common_args);
        assert!(!msvc_show_includes);
        assert!(profile_generate);
    }

    #[test]
    fn test_parse_arguments_depfile_for_raw_assembly_gcc() {
        let args = stringvec!["-c", "foo.s", "-o", "foo.o", "-MD", "-MF", "foo.d"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.s"), input.to_str());
        assert_eq!(Language::Assembler, language);
        assert_equal(
            outputs,
            vec![(
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false,
                },
            )],
        );
        assert!(preprocessor_args.is_empty());
    }

    #[test]
    fn test_parse_arguments_depfile_for_preprocessed_c_clang() {
        let args = stringvec!["-c", "foo.i", "-o", "foo.o", "-MD", "-MF", "foo.d"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            ..
        } = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.i"), input.to_str());
        assert_eq!(Language::CPreprocessed, language);
        assert_equal(
            outputs,
            vec![(
                "obj",
                ArtifactDescriptor {
                    path: "foo.o".into(),
                    optional: false,
                },
            )],
        );
        assert!(preprocessor_args.is_empty());
    }

    #[test]
    fn test_parse_arguments_test_coverage_outputs_gcno() {
        let args = stringvec!["-ftest-coverage", "-c", "foo.cpp", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            profile_generate,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "gcno",
                ArtifactDescriptor {
                    path: PathBuf::from("foo.gcno"),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(ovec!["-ftest-coverage"], common_args);
        assert!(!msvc_show_includes);
        assert!(profile_generate);
    }

    #[test]
    fn test_parse_arguments_profile_generate() {
        let args = stringvec!["-fprofile-generate", "-c", "foo.cpp", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            profile_generate,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(ovec!["-fprofile-generate"], common_args);
        assert!(!msvc_show_includes);
        assert!(profile_generate);
    }

    #[test]
    fn test_parse_arguments_extra() {
        let args = stringvec!["-c", "foo.cc", "-fabc", "-o", "foo.o", "-mxyz"];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.cc"), input.to_str());
        assert_eq!(Language::Cxx, language);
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
        assert_eq!(ovec!["-fabc", "-mxyz"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_values() {
        let args = stringvec![
            "-c", "foo.cxx", "-fabc", "-I", "include", "-o", "foo.o", "-include", "file"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.cxx"), input.to_str());
        assert_eq!(Language::Cxx, language);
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
        assert_eq!(ovec!["-Iinclude", "-include", "file"], preprocessor_args);
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_preprocessor_args() {
        let args = stringvec![
            "-c",
            "foo.c",
            "-fabc",
            "-MF",
            "foo.o.d",
            "-o",
            "foo.o",
            "-MQ",
            "abc",
            "-nostdinc"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-MF", "foo.o.d"], dependency_args);
        assert_eq!(ovec!["-nostdinc"], preprocessor_args);
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_unhashed() {
        let unhashed_flags = stringvec!["-pipe"];

        for flag in unhashed_flags {
            let args = stringvec!["-c", "foo.c", "-o", "foo.o", flag];

            let a = match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?} for flag: {:?}", o, flag),
            };

            assert_eq!(Language::C, a.language);
            assert!(a.preprocessor_args.is_empty());
            assert!(a.common_args.is_empty());
            assert_eq!(ovec![flag], a.unhashed_args,);
        }
    }

    #[test]
    fn test_parse_arguments_double_dash() {
        let args = stringvec!["-c", "-o", "foo.o", "--", "foo.c"];
        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_(args.clone(), false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        // GCC doesn't support double dashes. If we got one, we'll pass them
        // through to GCC for it to error out.
        assert!(!double_dash_input);
        assert_eq!(ovec!["--"], common_args);

        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert!(double_dash_input);
        assert!(common_args.is_empty());

        let args = stringvec!["-c", "-o", "foo.o", "foo.c", "--"];
        let ParsedArguments {
            input,
            double_dash_input,
            common_args,
            ..
        } = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        // Double dash after input file is ignored.
        assert!(!double_dash_input);
        assert!(common_args.is_empty());

        let args = stringvec!["-c", "-o", "foo.o", "foo.c", "--", "bar.c"];
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments_clang(args, false)
        );

        let args = stringvec!["-c", "-o", "foo.o", "foo.c", "--", "-fPIC"];
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"-fPIC\"]".to_string())),
            parse_arguments_clang(args, false)
        );
    }

    #[test]
    fn test_parse_arguments_too_hard() {
        let too_hard_flags = stringvec![
            "-fstack-usage",
            "-fcallgraph-info",
            "-save-temps",
            "-save-temps=cwd",
            "-save-temps=obj",
            "--save-temps",
            "--save-temps=cwd",
            "--save-temps=obj"
        ];

        for flag in too_hard_flags {
            let args = stringvec!["-c", "foo.c", "-o", "foo.o", flag];

            match parse_arguments_(args, false) {
                CompilerArguments::CannotCache(reason, None) => {
                    assert_eq!(reason, &flag);
                }
                o => {
                    panic!("Got unexpected parse result: {:?} for flag: {:?}", o, flag);
                }
            }
        }
    }

    #[test]
    fn test_parse_arguments_explicit_dep_target() {
        let args = stringvec![
            "-c", "foo.c", "-MT", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-MF", "foo.o.d"], dependency_args);
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_explicit_dep_target_needed() {
        let args = stringvec![
            "-c", "foo.c", "-MT", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec!["-MF", "foo.o.d", "-MD", "-MT", "depfile"],
            dependency_args
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_explicit_mq_dep_target_needed() {
        let args = stringvec![
            "-c", "foo.c", "-MQ", "depfile", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec!["-MF", "foo.o.d", "-MD", "-MQ", "depfile"],
            dependency_args
        );
        assert!(preprocessor_args.is_empty());
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_diagnostics_color() {
        fn get_color_mode(color_flag: &str) -> ColorMode {
            let args = stringvec!["-c", "foo.c", color_flag];
            match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args.color_mode,
                o => panic!("Got unexpected parse result: {:?}", o),
            }
        }

        assert_eq!(get_color_mode("-fdiagnostics-color=always"), ColorMode::On);
        assert_eq!(get_color_mode("-fdiagnostics-color=never"), ColorMode::Off);
        assert_eq!(get_color_mode("-fdiagnostics-color=auto"), ColorMode::Auto);
        assert_eq!(get_color_mode("-fno-diagnostics-color"), ColorMode::Off);
        assert_eq!(get_color_mode("-fdiagnostics-color"), ColorMode::On);
    }

    #[test]
    fn color_mode_preprocess() {
        let args = stringvec!["-c", "foo.c", "-fdiagnostics-color"];
        let args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };

        assert!(!args.common_args.contains(&"-fdiagnostics-color".into()));
    }

    fn preprocess_archs<A>(
        archs: &[&str],
        answer: A,
    ) -> (Result<process::Output>, Vec<Vec<OsString>>)
    where
        A: Fn(&[OsString]) -> Result<MockChild> + Clone + Send + 'static,
    {
        preprocess_archs_with(archs, &[], answer)
    }

    fn preprocess_archs_with<A>(
        archs: &[&str],
        extra_args: &[&str],
        answer: A,
    ) -> (Result<process::Output>, Vec<Vec<OsString>>)
    where
        A: Fn(&[OsString]) -> Result<MockChild> + Clone + Send + 'static,
    {
        let mut args = archs
            .iter()
            .flat_map(|arch| ["-arch".to_owned(), arch.to_string()])
            .collect::<Vec<_>>();
        args.extend(stringvec!["-c", "foo.c"]);
        args.extend(extra_args.iter().map(|arg| arg.to_string()));
        let parsed_args = with_var(
            "SCCACHE_CACHE_MULTIARCH",
            Some("1"),
            || match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            },
        );
        let creator = new_creator();
        let seen = Arc::new(Mutex::new(vec![]));
        for _ in 0..parsed_args.archs().len().max(1) {
            let seen = seen.clone();
            let answer = answer.clone();
            next_command_calls(&creator, move |args| {
                seen.lock().unwrap().push(args.to_vec());
                answer(args)
            });
        }
        let output = single_threaded_runtime().block_on(preprocess(
            &creator,
            Path::new("gcc"),
            &parsed_args,
            Path::new(""),
            &[],
            true,
            CCompilerKind::Gcc,
            true,
            vec!["-P".to_owned()],
            language_to_gcc_arg,
        ));
        let seen = seen.lock().unwrap().clone();
        (output, seen)
    }

    fn answer_arch(args: &[OsString]) -> Result<MockChild> {
        let arch = args
            .iter()
            .skip_while(|a| *a != "-arch")
            .nth(1)
            .map(|a| a.to_string_lossy().into_owned())
            .unwrap_or_default();
        Ok(MockChild::new(exit_status(0), format!("out {arch}\n"), ""))
    }

    #[test]
    fn test_preprocess_uses_only_client_env() {
        let parsed_args = match parse_arguments_(stringvec!["-c", "foo.c"], false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let env_vars = vec![(OsString::from("CPATH"), OsString::from("/inc"))];
        let creator = new_creator();
        let expected_env = env_vars.clone();
        creator.lock().unwrap().next_command_inspects(move |cmd| {
            assert!(cmd.env_cleared);
            assert_eq!(cmd.env, expected_env);
            assert_eq!(cmd.cwd.as_deref(), Some(Path::new("/build")));
            Ok(MockChild::new(exit_status(0), "", ""))
        });
        single_threaded_runtime()
            .block_on(preprocess(
                &creator,
                Path::new("gcc"),
                &parsed_args,
                Path::new("/build"),
                &env_vars,
                true,
                CCompilerKind::Gcc,
                true,
                vec![],
                language_to_gcc_arg,
            ))
            .unwrap();
    }

    #[test]
    fn test_preprocess_passes_per_arch() {
        let single = |arch_args: Vec<OsString>| {
            let mut args = ovec!["-x", "c", "-E", "-fdirectives-only"];
            args.extend(arch_args);
            args.push("foo.c".into());
            args
        };
        let multi = |arch: &str| {
            ovec![
                "-x",
                "c",
                "-E",
                "-P",
                "-fdirectives-only",
                "-arch",
                arch,
                "foo.c"
            ]
        };
        let cases: &[(&[&str], Vec<Vec<OsString>>)] = &[
            (&[], vec![single(vec![])]),
            (&["arm64"], vec![single(ovec!["-arch", "arm64"])]),
            (
                &["arm64", "arm64"],
                vec![single(ovec!["-arch", "arm64", "-arch", "arm64"])],
            ),
            (&["x86_64", "arm64"], vec![multi("x86_64"), multi("arm64")]),
            (
                &["x86_64", "arm64", "x86_64"],
                vec![multi("x86_64"), multi("arm64")],
            ),
            (
                &["x86_64", "arm64", "arm64e"],
                vec![multi("x86_64"), multi("arm64"), multi("arm64e")],
            ),
        ];
        for (archs, expected) in cases {
            let (output, passes) = preprocess_archs(archs, answer_arch);
            output.unwrap();
            assert_eq!(&passes, expected, "-arch {:?}", archs);
        }
    }

    #[test]
    fn test_preprocess_output_per_arch() {
        let (output, _) = preprocess_archs(&["arm64"], answer_arch);
        assert_eq!(output.unwrap().stdout, b"out arm64\n");

        let (output, _) = preprocess_archs(&["x86_64", "arm64"], |args: &[OsString]| {
            let (arch_output, warning) = if args.iter().any(|a| a == "arm64") {
                ("out arm64, without final newline", "arm64 warning\n")
            } else {
                ("out x86_64\n", "x86_64 warning\n")
            };
            Ok(MockChild::new(exit_status(0), arch_output, warning))
        });
        let output = output.unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "#pragma sccache arch x86_64 1\nout x86_64\n\
             #pragma sccache arch arm64 1\nout arm64, without final newline\n"
        );
        assert_eq!(output.stderr, b"x86_64 warning\narm64 warning\n");
    }

    #[test]
    fn test_preprocess_multiarch_output_independent_of_basedir() {
        let stripped = |basedir: &'static str| {
            let (output, _) = preprocess_archs(&["x86_64", "arm64"], move |_: &[OsString]| {
                let marker = format!("# 1 \"{basedir}src/foo.c\"\n");
                Ok(MockChild::new(exit_status(0), marker, ""))
            });
            let output = output.unwrap().stdout;
            crate::util::strip_basedirs(&output, &[basedir.as_bytes().to_vec()]).into_owned()
        };
        assert_eq!(stripped("/a/"), stripped("/b/longer/checkout/"));
    }

    #[test]
    fn test_preprocess_multiarch_writes_output_files_once() {
        let file_args = [
            "-MD",
            "-MF",
            "foo.d",
            "-MT",
            "foo.o",
            "--serialize-diagnostics",
            "foo.dia",
            "-Wp,-MMD,bar.d",
            "-Xpreprocessor",
            "-MF",
            "-Xpreprocessor",
            "baz.d",
        ];
        let (output, passes) =
            preprocess_archs_with(&["x86_64", "arm64", "arm64e"], &file_args, answer_arch);
        output.unwrap();
        let (last, others) = passes.split_last().unwrap();
        for pass in others {
            for arg in pass {
                assert!(
                    !file_args.iter().any(|file_arg| arg == file_arg),
                    "{arg:?} in {pass:?}"
                );
            }
        }
        for file_arg in ["-MD", "-MF", "foo.d", "-Wp,-MMD,bar.d", "baz.d"] {
            assert!(
                last.iter().any(|arg| arg == file_arg),
                "{file_arg} in {last:?}"
            );
        }
    }

    #[test]
    fn test_without_output_files() {
        assert_eq!(
            without_output_files(&ovec![
                "-DFOO",
                "--serialize-diagnostics",
                "foo.dia",
                "-Wp,-MD,foo.d",
                "-Wp,-DBAR",
                "-Xpreprocessor",
                "-MF",
                "-Xpreprocessor",
                "foo.d",
                "-Xpreprocessor",
                "-MP",
                "-Xpreprocessor",
                "-DBAZ",
                "-Wall"
            ]),
            ovec!["-DFOO", "-Wp,-DBAR", "-Xpreprocessor", "-DBAZ", "-Wall"]
        );
    }

    #[test]
    fn test_preprocess_failing_arch_pass() {
        let archs = ["x86_64", "arm64", "arm64e"];
        let (output, passes) = preprocess_archs(&archs, |args: &[OsString]| {
            if args.iter().any(|a| a == "arm64") {
                Ok(MockChild::new(exit_status(1), "partial", "arm64 error\n"))
            } else {
                let arch = if args.iter().any(|a| a == "arm64e") {
                    "arm64e"
                } else {
                    "x86_64"
                };
                Ok(MockChild::new(
                    exit_status(0),
                    format!("out {arch}\n"),
                    format!("{arch} warning\n"),
                ))
            }
        });
        assert_eq!(passes.len(), 3);
        let ProcessError(output) = output.unwrap_err().downcast::<ProcessError>().unwrap();
        assert_eq!(output.status, exit_status(1));
        assert_eq!(
            output.stderr,
            b"x86_64 warning\narm64 error\narm64e warning\n"
        );
    }

    #[test]
    fn test_parsed_archs() {
        let archs = |archs: &[&str]| {
            let mut args = archs
                .iter()
                .flat_map(|arch| ["-arch".to_owned(), arch.to_string()])
                .collect::<Vec<_>>();
            args.extend(stringvec!["-c", "foo.c"]);
            let parsed_args = match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            let archs = parsed_args
                .archs()
                .into_iter()
                .map(|arch| arch.to_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            (archs, parsed_args.is_multiarch())
        };
        with_var("SCCACHE_CACHE_MULTIARCH", Some("1"), || {
            assert_eq!(archs(&[]), (vec![], false));
            assert_eq!(archs(&["arm64"]), (stringvec!["arm64"], false));
            assert_eq!(archs(&["arm64", "arm64"]), (stringvec!["arm64"], false));
            assert_eq!(
                archs(&["x86_64", "arm64", "x86_64"]),
                (stringvec!["x86_64", "arm64"], true)
            );
            assert_eq!(
                archs(&["x86_64", "arm64", "arm64e"]),
                (stringvec!["x86_64", "arm64", "arm64e"], true)
            );
        });
    }

    #[test]
    fn test_preprocess_double_dash_input() {
        let args = stringvec!["-c", "-o", "foo.o", "--", "foo.c"];
        let parsed_args = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            &parsed_args.arch_args,
            Path::new("/build"),
            true,
            CCompilerKind::Clang,
            true,
            vec![],
            language_to_gcc_arg,
        );
        let expected_args = ovec!["-x", "c", "-E", "-frewrite-includes", "--", "foo.c"];
        assert_eq!(cmd.args, expected_args);
        assert_eq!(cmd.cwd.as_deref(), Some(Path::new("/build")));
    }

    #[test]
    fn test_preprocess_drops_offload_compress() {
        let args = stringvec![
            "-x",
            "hip",
            "--offload-arch=gfx1100",
            "--offload-compress",
            "-c",
            "foo.hip",
            "-o",
            "foo.o"
        ];
        let parsed_args = match parse_arguments_clang(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        // The flag still reaches the compiler and the hash.
        assert!(
            parsed_args
                .common_args
                .contains(&"--offload-compress".into())
        );
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            &parsed_args.arch_args,
            Path::new("/build"),
            false,
            CCompilerKind::Clang,
            false,
            vec![],
            language_to_gcc_arg,
        );
        assert!(cmd.args.contains(&"--offload-arch=gfx1100".into()));
        assert!(!cmd.args.contains(&"--offload-compress".into()));
    }

    #[test]
    fn pedantic_default() {
        let args = stringvec!["-pedantic", "-c", "foo.cc"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            &parsed_args.arch_args,
            Path::new(""),
            true,
            CCompilerKind::Gcc,
            true,
            vec![],
            language_to_gcc_arg,
        );
        // disable with extensions enabled
        assert!(!cmd.args.contains(&"-fdirectives-only".into()));
    }

    #[test]
    fn pedantic_std() {
        let args = stringvec!["-pedantic-errors", "-c", "-std=c++14", "foo.cc"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            &parsed_args.arch_args,
            Path::new(""),
            true,
            CCompilerKind::Gcc,
            true,
            vec![],
            language_to_gcc_arg,
        );
        // no reason to disable it with no extensions enabled
        assert!(cmd.args.contains(&"-fdirectives-only".into()));
    }

    #[test]
    fn pedantic_gnu() {
        let args = stringvec!["-pedantic-errors", "-c", "-std=gnu++14", "foo.cc"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            &parsed_args.arch_args,
            Path::new(""),
            true,
            CCompilerKind::Gcc,
            true,
            vec![],
            language_to_gcc_arg,
        );
        // disable with extensions enabled
        assert!(!cmd.args.contains(&"-fdirectives-only".into()));
    }

    #[test]
    fn test_parse_arguments_dep_target_needed() {
        let args = stringvec![
            "-c", "foo.c", "-fabc", "-MF", "foo.o.d", "-o", "foo.o", "-MD"
        ];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            ),
            (
                "d",
                ArtifactDescriptor {
                    path: "foo.o.d".into(),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec!["-MF", "foo.o.d", "-MD", "-MT", "foo.o"],
            dependency_args
        );
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_dep_target_and_file_needed() {
        let args = stringvec!["-c", "foo/bar.c", "-fabc", "-o", "foo/bar.o", "-MMD"];
        let ParsedArguments {
            input,
            language,
            outputs,
            dependency_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo/bar.c"), input.to_str());
        assert_eq!(Language::C, language);
        assert_map_contains!(
            outputs,
            (
                "obj",
                ArtifactDescriptor {
                    path: PathBuf::from("foo/bar.o"),
                    optional: false
                }
            )
        );
        assert_eq!(
            ovec!["-MMD", "-MT", "foo/bar.o", "-MF", "foo/bar.d"],
            dependency_args
        );
        assert_eq!(ovec!["-fabc"], common_args);
        assert!(!msvc_show_includes);
    }

    #[test]
    fn test_parse_arguments_empty_args() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments_(vec![], false)
        );
    }

    #[test]
    fn test_parse_arguments_not_compile() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments_(stringvec!["-o", "foo"], false)
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs_single() {
        assert_eq!(
            CompilerArguments::CannotCache("multiple input files", Some("[\"bar.c\"]".to_string())),
            parse_arguments_(stringvec!["-c", "foo.c", "-o", "foo.o", "bar.c"], false)
        );
    }

    #[test]
    fn test_parse_arguments_too_many_inputs_multiple() {
        assert_eq!(
            CompilerArguments::CannotCache(
                "multiple input files",
                Some("[\"bar.c\", \"baz.c\"]".to_string())
            ),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-o", "foo.o", "bar.c", "baz.c"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_link() {
        assert_eq!(
            CompilerArguments::NotCompilation,
            parse_arguments_(
                stringvec!["-shared", "foo.o", "-o", "foo.so", "bar.o"],
                false
            )
        );
    }

    fn parse_in(dir: &Path, args: &[&str]) -> CompilerArguments<ParsedArguments> {
        let args = args.iter().map(OsString::from).collect::<Vec<_>>();
        parse_arguments(&args, dir, &ARGS[..], false, CCompilerKind::Gcc)
    }

    #[cfg(unix)]
    #[test]
    fn test_parse_arguments_split_dwarf_object_dangling_link_to_dwo_not_cacheable() {
        let dir = tempfile::TempDir::new().unwrap();
        // The object is a link to the .dwo, which a clean tree has not written yet.
        std::os::unix::fs::symlink("x.dwo", dir.path().join("x.o")).unwrap();
        assert_eq!(
            CompilerArguments::CannotCache(
                "-gsplit-dwarf writes the object to the .dwo path",
                None
            ),
            parse_in(dir.path(), &["-c", "foo.cpp", "-o", "x.o", "-gsplit-dwarf"])
        );
    }

    #[test]
    fn test_parse_arguments_gcno_and_object_same_file_not_cacheable() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(matches!(
            parse_in(dir.path(), &["-c", "foo.c", "-o", "x.gcno", "--coverage"]),
            CompilerArguments::CannotCache("outputs name the same file", _)
        ));
    }

    #[test]
    fn test_parse_arguments_depfile_and_object_same_file_not_cacheable() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(matches!(
            parse_in(
                dir.path(),
                &["-c", "foo.c", "-o", "foo.o", "-MD", "-MF", "foo.o"]
            ),
            CompilerArguments::CannotCache("outputs name the same file", _)
        ));
        // Distinct outputs are still cached.
        assert!(matches!(
            parse_in(
                dir.path(),
                &["-c", "foo.c", "-o", "foo.o", "-MD", "-MF", "foo.d"]
            ),
            CompilerArguments::Ok(_)
        ));
    }

    #[test]
    fn test_parse_arguments_fplugin() {
        assert_eq!(
            CompilerArguments::CannotCache("-fplugin", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fplugin=plugin.so", "-o", "foo.o"],
                false
            )
        );
        assert_eq!(
            CompilerArguments::CannotCache("-fplugin", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fplugin=libcc1plugin", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_fcallgraph_info_with_markers() {
        assert_eq!(
            CompilerArguments::CannotCache("-fcallgraph-info", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fcallgraph-info=su,da", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_pgo() {
        assert_eq!(
            CompilerArguments::CannotCache("-fprofile-use", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fprofile-use", "-o", "foo.o"],
                false
            )
        );
        assert_eq!(
            CompilerArguments::CannotCache("-fprofile-use", None),
            parse_arguments_(
                stringvec!["-c", "foo.c", "-fprofile-use=file", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_cxx20_modules_unsupported() {
        // C++20 modules are not yet supported in GCC mode

        // -fmodules-ts - enables C++20 modules support in GCC
        assert_eq!(
            CompilerArguments::CannotCache("-fmodules-ts", None),
            parse_arguments_(
                stringvec!["-c", "foo.cpp", "-fmodules-ts", "-o", "foo.o"],
                false
            )
        );

        // -fmodules - older/clang-style modules flag
        assert_eq!(
            CompilerArguments::CannotCache("-fmodules", None),
            parse_arguments_(
                stringvec!["-c", "foo.cpp", "-fmodules", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_response_file() {
        assert_eq!(
            CompilerArguments::CannotCache("@", None),
            parse_arguments_(stringvec!["-c", "foo.c", "@foo", "-o", "foo.o"], false)
        );
        assert_eq!(
            CompilerArguments::CannotCache("@", None),
            parse_arguments_(stringvec!["-c", "foo.c", "-o", "@foo"], false)
        );
        assert_eq!(
            CompilerArguments::CannotCache("@", None),
            parse_arguments_clang(
                stringvec!["-c", "foo.c", "-Xclang", "-include@foo", "-o", "foo.o"],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_response_file_for_subtools() {
        for arg in [
            "-Wa,@asflags",
            "-Wa,--noexecstack,@asflags",
            "--for-assembler=@asflags",
            "-Wp,@ppflags",
            "-Wp,-DFOO,@ppflags",
        ] {
            assert_eq!(
                CompilerArguments::CannotCache("@", None),
                parse_arguments_(stringvec!["-c", "foo.c", arg, "-o", "foo.o"], false),
                "{arg}"
            );
            assert_eq!(
                CompilerArguments::CannotCache("@", None),
                parse_arguments_clang(stringvec!["-c", "foo.c", arg, "-o", "foo.o"], false),
                "{arg}"
            );
        }
        for arg in ["-Wa,--noexecstack", "-Wa,-alh=foo@bar.lst", "-Wp,-DFOO=@"] {
            assert!(
                matches!(
                    parse_arguments_(stringvec!["-c", "foo.c", arg, "-o", "foo.o"], false),
                    CompilerArguments::Ok(_)
                ),
                "{arg}"
            );
        }
    }

    #[test]
    fn test_parse_index_store_path() {
        assert_eq!(
            CompilerArguments::CannotCache("-index-store-path", None),
            parse_arguments_(
                stringvec![
                    "-c",
                    "foo.c",
                    "-index-store-path",
                    "index.store",
                    "-o",
                    "foo.o"
                ],
                false
            )
        );
    }

    #[test]
    fn test_parse_arguments_multiarch_cache_disabled() {
        with_var_unset("SCCACHE_CACHE_MULTIARCH", || {
            assert_eq!(
                CompilerArguments::CannotCache(
                    "multiple different -arch, and SCCACHE_CACHE_MULTIARCH not set",
                    None
                ),
                parse_arguments_(
                    stringvec![
                        "-fPIC", "-arch", "arm64", "-arch", "i386", "-o", "foo.o", "-c", "foo.cpp"
                    ],
                    false
                )
            );
        });
    }

    #[test]
    fn test_parse_arguments_multiple_arch() {
        match parse_arguments_(
            stringvec!["-arch", "arm64", "-o", "foo.o", "-c", "foo.cpp"],
            false,
        ) {
            CompilerArguments::Ok(_) => {}
            o => panic!("Got unexpected parse result: {:?}", o),
        }

        with_var("SCCACHE_CACHE_MULTIARCH", Some("1"), || {
            match parse_arguments_(
                stringvec![
                    "-arch", "arm64", "-arch", "arm64", "-o", "foo.o", "-c", "foo.cpp"
                ],
                false,
            ) {
                CompilerArguments::Ok(_) => {}
                o => panic!("Got unexpected parse result: {:?}", o),
            }

            let args = stringvec![
                "-fPIC", "-arch", "arm64", "-arch", "i386", "-o", "foo.o", "-c", "foo.cpp"
            ];
            let ParsedArguments {
                input,
                language,
                compilation_flag,
                outputs,
                preprocessor_args,
                msvc_show_includes,
                common_args,
                arch_args,
                ..
            } = match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            assert_eq!(Some("foo.cpp"), input.to_str());
            assert_eq!(Language::Cxx, language);
            assert_eq!(Some("-c"), compilation_flag.to_str());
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
            assert_eq!(ovec!["-fPIC"], common_args);
            assert_eq!(ovec!["-arch", "arm64", "-arch", "i386"], arch_args);
            assert!(!msvc_show_includes);
        });
    }

    #[test]
    fn at_signs() {
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        File::create(td.path().join("foo"))
            .unwrap()
            .write_all(
                b"\
            -c foo.c -o foo.o\
        ",
            )
            .unwrap();
        let arg = format!("@{}", td.path().join("foo").display());
        let ParsedArguments {
            input,
            language,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(vec![arg], false) {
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
    fn test_split_gnu_response_file_args() {
        // Plain whitespace separation, including newlines and tabs.
        assert_eq!(
            ovec!["-c", "foo.c", "-o", "foo.o"],
            split_gnu_response_file_args("-c foo.c\n\t-o  foo.o\n")
        );
        // Quotes group an argument and are stripped.
        assert_eq!(
            ovec!["-I", "/a path/with spaces", "-DFOO=bar baz"],
            split_gnu_response_file_args("-I \"/a path/with spaces\" '-DFOO=bar baz'")
        );
        // Quotes may abut unquoted text.
        assert_eq!(
            ovec!["-DA=a b c"],
            split_gnu_response_file_args("-DA=\"a b c\"")
        );
        // Backslash escapes the next character outside quotes.
        assert_eq!(
            ovec!["a b", "c\\d"],
            split_gnu_response_file_args("a\\ b c\\\\d")
        );
        // Backslash escapes inside double quotes but not single quotes.
        assert_eq!(
            ovec!["a\"b", "c\\d"],
            split_gnu_response_file_args("\"a\\\"b\" 'c\\d'")
        );
        // Empty quoted strings produce no argument.
        assert_eq!(
            ovec!["-c", "foo.c"],
            split_gnu_response_file_args("-c \"\" foo.c")
        );
        // Empty or whitespace-only input produces no arguments.
        assert!(split_gnu_response_file_args("").is_empty());
        assert!(split_gnu_response_file_args("   \n\t").is_empty());
        // A trailing backslash with nothing to escape is dropped.
        assert_eq!(ovec!["foo"], split_gnu_response_file_args("foo\\"));
        // A trailing backslash at the end of a double-quoted string is dropped.
        assert_eq!(ovec!["x"], split_gnu_response_file_args("\"x\\"));
        // An unterminated quote consumes the rest of the input as one argument.
        assert_eq!(ovec!["abc"], split_gnu_response_file_args("\"abc"));
        assert_eq!(ovec!["a b"], split_gnu_response_file_args("'a b"));
    }

    #[test]
    fn test_parse_arguments_response_file_with_quotes() {
        // A response file containing quoted arguments (common with Clang) must
        // be expanded and remain cacheable.
        let td = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        File::create(td.path().join("args"))
            .unwrap()
            .write_all(b"-c foo.c -o foo.o \"-DGREETING=hello world\"\n")
            .unwrap();
        let arg = format!("@{}", td.path().join("args").display());
        let ParsedArguments {
            input,
            language,
            outputs,
            common_args,
            ..
        } = match parse_arguments_(vec![arg], false) {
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
                    path: "foo.o".into(),
                    optional: false
                }
            )
        );
        assert_eq!(ovec!["-DGREETING=hello world"], common_args);
    }

    /// The arguments of every command run to expand the native CPU.
    fn native_cpu_commands(args: &[&str]) -> Vec<Vec<OsString>> {
        let mut all_args = stringvec!["-c", "foo.c", "-o", "foo.o"];
        all_args.extend(args.iter().map(|arg| arg.to_string()));
        with_var("SCCACHE_CACHE_MULTIARCH", Some("1"), || {
            let args = all_args.iter().map(OsString::from).collect::<Vec<_>>();
            match parse_arguments(
                &args,
                ".".as_ref(),
                (&ARGS[..], &clang::ARGS[..]),
                false,
                CCompilerKind::Clang,
            ) {
                CompilerArguments::Ok(args) => native_cpu_probes(&args),
                o => panic!("Got unexpected parse result: {:?}", o),
            }
        })
    }

    #[test]
    fn test_native_cpu_expansion_commands() {
        let command = |args: &[&str]| {
            let mut commands = native_cpu_commands(args);
            assert_eq!(1, commands.len(), "{args:?}");
            commands.remove(0)
        };
        let expected = |args: &[&str]| {
            [&["-###", "-E", "-x", "c"], args, &["-"]]
                .concat()
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>()
        };
        for args in [
            &["-march=native"][..],
            &["-mcpu=native"],
            &["-mtune=native"],
            &["-mcpu=native+crypto"],
            &["-march=native", "-mtune=native"],
            &["--target=aarch64-linux-gnu", "-mcpu=native"],
            &["-target", "aarch64-linux-gnu", "-mcpu=native"],
            &["-Xarch_arm64", "-mcpu=native"],
            &["-mtune=native", "-arch", "arm64"],
        ] {
            assert_eq!(expected(args), command(args));
        }
        // Nothing else can make the driver fail or read files.
        assert_eq!(
            expected(&["-march=native"]),
            command(&["-O2", "-mllvm", "-inline-threshold=5", "-march=native"])
        );
        for args in [
            &[][..],
            &["-march=x86-64-v3"],
            &["-mcpu=nativeish"],
            &["-DCPU=native"],
        ] {
            assert!(native_cpu_commands(args).is_empty(), "{args:?}");
        }
        assert_eq!(
            vec![
                expected(&["-mtune=native", "-arch", "arm64"]),
                expected(&["-mtune=native", "-arch", "x86_64"]),
            ],
            native_cpu_commands(&["-arch", "arm64", "-arch", "x86_64", "-mtune=native"])
        );
    }

    #[test]
    fn test_native_cpu_of_a_device_is_not_cached() {
        for prefix in [
            "-Xopenmp-target",
            "-Xopenmp-target=aarch64-linux-gnu",
            "-Xarch_device",
        ] {
            let args = stringvec!["-c", "foo.c", "-o", "foo.o", prefix, "-march=native"];
            assert_eq!(
                CompilerArguments::CannotCache(
                    "native CPU of a device",
                    Some(format!("{prefix} -march=native"))
                ),
                parse_arguments_clang(args, false)
            );
        }
    }

    #[test]
    fn test_native_cpu_expansion_ignores_paths() {
        let clang = |dir: &str, cpu: &str| {
            without_paths(
                format!(
                    "InstalledDir: {dir}/bin\n \"{dir}/bin/clang\" \"-cc1\" \"-target-cpu\" \"{cpu}\" \
                     \"-target-feature\" \"+avx2\" \"-fdebug-compilation-dir={dir}\" \
                     \"-resource-dir\" \"{dir}/lib/clang/22\"\n"
                )
                .as_bytes(),
            )
        };
        assert_eq!(clang("/a", "haswell"), clang("/b c", "haswell"));
        assert_neq!(clang("/a", "haswell"), clang("/a", "znver4"));
        let gcc = |dir: &str, cpu: &str, cache: u32| {
            without_paths(
                format!(
                    "COLLECT_GCC={dir}/gcc\n {dir}/cc1 -E -quiet -iprefix {dir}/ - \"-march={cpu}\" \
                     -mavx2 --param \"l1-cache-size={cache}\" -dumpbase -\n"
                )
                .as_bytes(),
            )
        };
        assert_eq!(gcc("/a", "haswell", 32), gcc("/b", "haswell", 32));
        assert_neq!(gcc("/a", "haswell", 32), gcc("/a", "znver4", 32));
        assert_neq!(gcc("/a", "haswell", 32), gcc("/a", "haswell", 48));

        // A line that can't be split is kept whole.
        let unbalanced = |cpu: &str| without_paths(format!("/it's/cc1 -march={cpu}").as_bytes());
        assert_neq!(unbalanced("haswell"), unbalanced("znver4"));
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
                    path: "foo.o".into(),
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
            CCompilerKind::Gcc,
            false,
            language_to_gcc_arg,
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
    fn test_compile_simple_verbose_short() {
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
                    path: "foo.o".into(),
                    optional: false,
                },
            )]
            .into_iter()
            .collect(),
            dependency_args: vec![],
            preprocessor_args: vec![],
            common_args: vec!["-v".into()],
            arch_args: vec![],
            unhashed_args: vec![],
            extra_dist_files: vec![],
            extra_hash_files: vec![],
            uses_external_assembler: false,
            msvc_show_includes: false,
            msvc_explicit_language: false,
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
            CCompilerKind::Gcc,
            false,
            language_to_gcc_arg,
        )
        .unwrap();
        // -v should never generate a dist_command
        assert!(dist_command.is_none());
        let _ = command.execute(&service, &creator).wait();
        assert_eq!(Cacheable::Yes, cacheable);
        // Ensure that we ran all processes.
        assert_eq!(0, creator.lock().unwrap().children.len());
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_compile_multiarch_is_not_distributed() {
        let f = TestFixture::new();
        let dist_command = |args: Vec<String>| {
            let parsed_args = match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            let mut path_transformer = dist::PathTransformer::new();
            generate_compile_commands(
                &mut path_transformer,
                &f.bins[0],
                &parsed_args,
                f.tempdir.path(),
                &[],
                CCompilerKind::Gcc,
                false,
                language_to_gcc_arg,
            )
            .unwrap()
            .1
        };
        with_var("SCCACHE_CACHE_MULTIARCH", Some("1"), || {
            assert!(
                dist_command(stringvec!["-arch", "arm64", "-c", "foo.c", "-o", "foo.o"]).is_some()
            );
            assert!(
                dist_command(stringvec![
                    "-arch", "x86_64", "-arch", "x86_64", "-c", "foo.c", "-o", "foo.o"
                ])
                .is_some()
            );
            assert!(
                dist_command(stringvec![
                    "-arch", "x86_64", "-arch", "arm64", "-c", "foo.c", "-o", "foo.o"
                ])
                .is_none()
            );
        });
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_compile_native_cpu_is_not_distributed() {
        let f = TestFixture::new();
        for (cpu, distributed) in [
            ("-march=native", false),
            ("-mcpu=native+crypto", false),
            ("-mtune=native", false),
            ("-march=x86-64-v3", true),
        ] {
            let args = stringvec!["-c", "foo.c", "-o", "foo.o", cpu];
            let parsed_args = match parse_arguments_(args, false) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            let (_, dist_command, _) = generate_compile_commands(
                &mut dist::PathTransformer::new(),
                &f.bins[0],
                &parsed_args,
                f.tempdir.path(),
                &[],
                CCompilerKind::Gcc,
                false,
                language_to_gcc_arg,
            )
            .unwrap();
            assert_eq!(distributed, dist_command.is_some(), "{cpu}");
        }
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_compile_llvm_ir_is_not_distributed() {
        let f = TestFixture::new();
        let dist_command = |args: &[&str]| {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            let parsed_args = match parse_arguments(
                &args,
                ".".as_ref(),
                (&ARGS[..], &clang::ARGS[..]),
                false,
                CCompilerKind::Clang,
            ) {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            let mut path_transformer = dist::PathTransformer::new();
            generate_compile_commands(
                &mut path_transformer,
                &f.bins[0],
                &parsed_args,
                f.tempdir.path(),
                &[],
                CCompilerKind::Clang,
                false,
                language_to_gcc_arg,
            )
            .unwrap()
            .1
        };
        assert!(dist_command(&["-c", "foo.c", "-o", "foo.o"]).is_some());
        assert!(dist_command(&["-c", "a.o", "-fthinlto-index=a.bc", "-o", "a.native.o"]).is_none());
        assert!(dist_command(&["-c", "-x", "ir", "a.bc", "-o", "a.o"]).is_none());
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_compile_rewrite_includes_only_dist_assembler() {
        let f = TestFixture::new();
        let dist_args = |kind: CCompilerKind, input: &str| {
            let parsed_args = match parse_arguments_(stringvec!["-c", input, "-o", "foo.o"], false)
            {
                CompilerArguments::Ok(args) => args,
                o => panic!("Got unexpected parse result: {:?}", o),
            };
            let language_to_arg = match kind {
                CCompilerKind::Clang => crate::compiler::clang::language_to_clang_arg,
                _ => language_to_gcc_arg,
            };
            let mut path_transformer = dist::PathTransformer::new();
            generate_compile_commands(
                &mut path_transformer,
                &f.bins[0],
                &parsed_args,
                f.tempdir.path(),
                &[],
                kind,
                true,
                language_to_arg,
            )
            .unwrap()
            .1
            .unwrap()
            .arguments
        };

        // gcc assembly is fully preprocessed on the client, so the server
        // only assembles it.
        let args = dist_args(CCompilerKind::Gcc, "foo.S");
        assert_eq!(&args[..2], &["-x", "assembler"]);
        assert!(!args.contains(&"-fdirectives-only".to_string()));

        // C still has its macros left for the server to expand.
        let args = dist_args(CCompilerKind::Gcc, "foo.c");
        assert_eq!(&args[..2], &["-x", "c"]);
        assert!(args.contains(&"-fdirectives-only".to_string()));

        // clang's -frewrite-includes leaves the macros in assembly too;
        // sending it as plain assembler would silently miscompile it.
        let args = dist_args(CCompilerKind::Clang, "foo.S");
        assert_eq!(&args[..2], &["-x", "assembler-with-cpp"]);

        // -fpreprocessed is gcc only, clang must not get it for C either.
        let args = dist_args(CCompilerKind::Clang, "foo.c");
        assert_eq!(&args[..2], &["-x", "c"]);
        assert!(!args.contains(&"-fpreprocessed".to_string()));
    }

    #[test]
    fn test_compile_simple_verbose_long() {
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
                    path: "foo.o".into(),
                    optional: false,
                },
            )]
            .into_iter()
            .collect(),
            dependency_args: vec![],
            preprocessor_args: vec![],
            common_args: vec!["--verbose".into()],
            arch_args: vec![],
            unhashed_args: vec![],
            extra_dist_files: vec![],
            extra_hash_files: vec![],
            uses_external_assembler: false,
            msvc_show_includes: false,
            msvc_explicit_language: false,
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
            CCompilerKind::Gcc,
            false,
            language_to_gcc_arg,
        )
        .unwrap();
        // --verbose should never generate a dist_command
        assert!(dist_command.is_none());
        let _ = command.execute(&service, &creator).wait();
        assert_eq!(Cacheable::Yes, cacheable);
        // Ensure that we ran all processes.
        assert_eq!(0, creator.lock().unwrap().children.len());
    }

    #[test]
    fn test_compile_double_dash_input() {
        let args = stringvec!["-c", "-o", "foo.o", "--", "foo.c"];
        let parsed_args = match parse_arguments_clang(args, false) {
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
            CCompilerKind::Clang,
            false,
            language_to_gcc_arg,
        )
        .unwrap();
        let expected_args = ovec![
            "-x",
            "c",
            "-c",
            "-o",
            "foo.o",
            "-fdiagnostics-color=always",
            "--",
            "foo.c"
        ];
        assert_eq!(command.get_arguments(), expected_args);
    }

    #[test]
    fn test_compile_plain_assembler_no_color() {
        fn compile_args(args: Vec<String>) -> Vec<OsString> {
            let parsed_args = match parse_arguments_clang(args, false) {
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
                CCompilerKind::Clang,
                false,
                language_to_gcc_arg,
            )
            .unwrap();
            command.get_arguments()
        }
        let color: OsString = "-fdiagnostics-color=always".into();

        let args = compile_args(stringvec!["-c", "foo.s", "-o", "foo.o", "-Werror"]);
        assert_eq!(
            args,
            ovec!["-x", "assembler", "-c", "-o", "foo.o", "-Werror", "foo.s"]
        );
        let args = compile_args(stringvec![
            "-x",
            "assembler",
            "-c",
            "foo.asm",
            "-o",
            "foo.o"
        ]);
        assert!(!args.contains(&color));

        // An explicit request is still passed through, as the user wrote it.
        let args = compile_args(stringvec![
            "-c",
            "foo.s",
            "-o",
            "foo.o",
            "-fdiagnostics-color=always"
        ]);
        assert!(args.contains(&color));

        // An explicit opt-out is honoured too.
        let args = compile_args(stringvec![
            "-c",
            "foo.s",
            "-o",
            "foo.o",
            "-fno-diagnostics-color"
        ]);
        assert!(!args.contains(&color));

        // Assembler that goes through the preprocessor keeps the flag.
        let args = compile_args(stringvec!["-c", "foo.S", "-o", "foo.o"]);
        assert!(args.contains(&color));
    }

    #[test]
    fn test_parse_arguments_plusplus() {
        let args = stringvec!["-c", "foo.c", "-o", "foo.o"];
        let ParsedArguments {
            input,
            language,
            compilation_flag,
            outputs,
            preprocessor_args,
            msvc_show_includes,
            common_args,
            ..
        } = match parse_arguments_(args, true) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(Some("foo.c"), input.to_str());
        assert_eq!(Language::Cxx, language);
        assert_eq!(Some("-c"), compilation_flag.to_str());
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
    fn test_pch_explicit() {
        let args = stringvec!["-c", "-x", "c++-header", "pch.h", "-o", "pch.pch"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            &parsed_args.arch_args,
            Path::new(""),
            true,
            CCompilerKind::Gcc,
            true,
            vec![],
            language_to_gcc_arg,
        );
        assert!(cmd.args.contains(&"-x".into()) && cmd.args.contains(&"c++-header".into()));
    }

    #[test]
    fn test_pch_implicit() {
        let args = stringvec!["-c", "pch.hpp", "-o", "pch.pch"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            &parsed_args.arch_args,
            Path::new(""),
            true,
            CCompilerKind::Gcc,
            true,
            vec![],
            language_to_gcc_arg,
        );
        assert!(cmd.args.contains(&"-x".into()) && cmd.args.contains(&"c++-header".into()));
    }

    #[test]
    fn test_pch_generic() {
        let args = stringvec!["-c", "pch.h", "-o", "pch.pch"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        let mut cmd = MockCommand::default();
        preprocess_cmd(
            &mut cmd,
            &parsed_args,
            &parsed_args.arch_args,
            Path::new(""),
            true,
            CCompilerKind::Gcc,
            true,
            vec![],
            language_to_gcc_arg,
        );
        assert!(!cmd.args.contains(&"-x".into()));
    }

    #[test]
    fn test_too_hard_for_preprocessor_cache_mode() {
        let args = stringvec!["-c", "foo.c", "-o", "foo.o"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert!(parsed_args.too_hard_for_preprocessor_cache_mode.is_none());

        let args = stringvec!["-c", "foo.c", "-o", "foo.o", "-Xpreprocessor", "-M"];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(
            parsed_args.too_hard_for_preprocessor_cache_mode,
            Some("-Xpreprocessor".into())
        );

        let args = stringvec!["-c", "foo.c", "-o", "foo.o", r#"-Wp,-DFOO="something""#];
        let parsed_args = match parse_arguments_(args, false) {
            CompilerArguments::Ok(args) => args,
            o => panic!("Got unexpected parse result: {:?}", o),
        };
        assert_eq!(
            parsed_args.too_hard_for_preprocessor_cache_mode,
            Some("-Wp".into())
        );
    }

    #[test]
    fn test_module_file_path() {
        assert_eq!(module_file_path(OsStr::new("m.pcm")), Path::new("m.pcm"));
        assert_eq!(
            module_file_path(OsStr::new("m=d/m.pcm")),
            Path::new("d/m.pcm")
        );
    }
}
