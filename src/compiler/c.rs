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
use crate::compiler::basedirs::{compile_basedirs, compile_uses_git_root, with_worktree_roots};
use crate::compiler::preprocessor_cache::{
    compilation_tree_root, preprocessor_cache_entry_hash_key, time_macro_adjusted_digest,
};
use crate::compiler::{
    Cacheable, ColorMode, Compilation, CompileCommand, Compiler, CompilerArguments, CompilerHasher,
    CompilerKind, HashResult, Language,
};
#[cfg(feature = "dist-client")]
use crate::compiler::{DistPackagers, NoopOutputsRewriter};
use crate::config::PreprocessorCacheModeConfig;
use crate::dist;
#[cfg(feature = "dist-client")]
use crate::dist::pkg;
use crate::mock_command::CommandCreatorSync;
use crate::util::{
    Digest, HashToDigest, MetadataCtimeExt, TimeMacroFinder, Timestamp, decode_path, encode_path,
    strip_basedirs, strip_basedirs_from_arg,
};
use crate::{compiler::DirectCacheType, errors::*};
use async_trait::async_trait;
use fs_err as fs;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::hash::Hash;
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, LazyLock};

use super::CacheControl;
use super::preprocessor_cache::PreprocessorCacheEntry;

/// A generic implementation of the `Compiler` trait for C/C++ compilers.
#[derive(Clone)]
pub struct CCompiler<I>
where
    I: CCompilerImpl,
{
    executable: PathBuf,
    executable_digest: String,
    compiler: I,
}

/// A generic implementation of the `CompilerHasher` trait for C/C++ compilers.
#[derive(Debug, Clone)]
pub struct CCompilerHasher<I>
where
    I: CCompilerImpl,
{
    parsed_args: ParsedArguments,
    executable: PathBuf,
    executable_digest: String,
    compiler: I,
}

/// Artifact produced by a C/C++ compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactDescriptor {
    /// Path to the artifact.
    pub path: PathBuf,
    /// Whether the artifact is an optional object file.
    pub optional: bool,
}

/// The results of parsing a compiler commandline.
#[allow(dead_code)]
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ParsedArguments {
    /// The input source file.
    pub input: PathBuf,
    /// Whether to prepend the input with `--`
    pub double_dash_input: bool,
    /// The type of language used in the input source file.
    pub language: Language,
    /// The flag required to compile for the given language
    pub compilation_flag: OsString,
    /// The file in which to generate dependencies.
    pub depfile: Option<PathBuf>,
    /// Output files and whether it's optional, keyed by a simple name, like "obj".
    pub outputs: HashMap<&'static str, ArtifactDescriptor>,
    /// Commandline arguments for dependency generation.
    pub dependency_args: Vec<OsString>,
    /// Commandline arguments for the preprocessor (not including common_args).
    pub preprocessor_args: Vec<OsString>,
    /// Commandline arguments for the preprocessor or the compiler.
    pub common_args: Vec<OsString>,
    /// Commandline arguments for the compiler that specify the architecture given
    pub arch_args: Vec<OsString>,
    /// Commandline arguments for the preprocessor or the compiler that don't affect the computed hash.
    pub unhashed_args: Vec<OsString>,
    /// Extra unhashed files that need to be sent along with dist compiles.
    pub extra_dist_files: Vec<PathBuf>,
    /// Extra files that need to have their contents hashed.
    pub extra_hash_files: Vec<PathBuf>,
    /// Whether the compiler runs a separate assembler to produce the object file.
    pub uses_external_assembler: bool,
    /// Whether or not the `-showIncludes` argument is passed on MSVC
    pub msvc_show_includes: bool,
    /// Whether the MSVC input was given with `/Tc` or `/Tp`
    pub msvc_explicit_language: bool,
    /// Whether the compilation is generating profiling or coverage data.
    pub profile_generate: bool,
    /// The color mode.
    pub color_mode: ColorMode,
    /// arguments are incompatible with rewrite_includes_only
    pub suppress_rewrite_includes_only: bool,
    /// Arguments are incompatible with preprocessor cache mode
    pub too_hard_for_preprocessor_cache_mode: Option<OsString>,
}

impl ParsedArguments {
    pub fn output_pretty(&self) -> Cow<'_, str> {
        self.outputs
            .get("obj")
            .and_then(|o| o.path.file_name())
            .map(|s| s.to_string_lossy())
            .unwrap_or(Cow::Borrowed("Unknown filename"))
    }

    /// The distinct architectures given with `-arch`, in command line order.
    pub fn archs(&self) -> Vec<&OsString> {
        use itertools::Itertools as _;
        self.arch_values().unique().collect()
    }

    pub fn is_multiarch(&self) -> bool {
        let mut archs = self.arch_values();
        archs
            .next()
            .is_some_and(|first| archs.any(|arch| arch != first))
    }

    fn arch_values(&self) -> impl Iterator<Item = &OsString> {
        self.arch_args
            .iter()
            .filter(|arg| *arg != super::gcc::ARCH_FLAG)
    }
}

/// A generic implementation of the `Compilation` trait for C/C++ compilers.
struct CCompilation<I: CCompilerImpl> {
    parsed_args: ParsedArguments,
    is_locally_preprocessed: bool,
    preprocessor_stderr: Vec<u8>,
    #[cfg(feature = "dist-client")]
    preprocessed_input: Vec<u8>,
    executable: PathBuf,
    compiler: I,
    cwd: PathBuf,
    env_vars: Vec<(OsString, OsString)>,
    tree_root: Option<PathBuf>,
}

/// Supported C compilers.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum CCompilerKind {
    /// GCC
    Gcc,
    /// clang
    Clang,
    /// Diab
    Diab,
    /// Microsoft Visual C++
    Msvc,
    /// NVIDIA CUDA compiler
    Nvcc,
    /// NVIDIA CUDA front-end
    CudaFE,
    /// NVIDIA CUDA optimizer and PTX generator
    Cicc,
    /// NVIDIA CUDA PTX assembler
    Ptxas,
    /// NVIDIA hpc c, c++ compiler
    Nvhpc,
    /// Tasking VX
    TaskingVX,
}

/// An interface to a specific C compiler.
#[async_trait]
pub trait CCompilerImpl: Clone + fmt::Debug + Send + Sync + 'static {
    /// Return the kind of compiler.
    fn kind(&self) -> CCompilerKind;
    /// Return true iff this is g++ or clang++.
    fn plusplus(&self) -> bool;
    /// Return the compiler version reported by the compiler executable.
    fn version(&self) -> Option<String>;
    /// Return the identity of the assembler the compiler would run, when it
    /// runs one at all.
    async fn assembler_digest<T>(
        &self,
        _creator: &T,
        _pool: &tokio::runtime::Handle,
    ) -> Option<String>
    where
        T: CommandCreatorSync,
    {
        None
    }
    /// Adjust the stdout replayed from a cache hit.
    fn cached_stdout(
        &self,
        _parsed_args: &ParsedArguments,
        stdout: Vec<u8>,
        _preprocessor_stderr: &[u8],
    ) -> Vec<u8> {
        stdout
    }
    /// Determine whether `arguments` are supported by this compiler.
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<ParsedArguments>;
    /// Run the C preprocessor with the specified set of arguments.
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
        T: CommandCreatorSync;
    /// Generate a command that can be used to invoke the C compiler to perform
    /// the compilation.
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
        T: CommandCreatorSync;
}

impl<I> CCompiler<I>
where
    I: CCompilerImpl,
{
    pub async fn new(
        compiler: I,
        executable: PathBuf,
        pool: &tokio::runtime::Handle,
    ) -> Result<CCompiler<I>> {
        let digest = Digest::file(executable.clone(), pool).await?;

        Ok(CCompiler {
            executable,
            executable_digest: {
                if let Some(version) = compiler.version() {
                    let mut m = Digest::new();
                    m.update(digest.as_bytes());
                    m.update(version.as_bytes());
                    m.finish()
                } else {
                    digest
                }
            },
            compiler,
        })
    }

    fn extract_rocm_arg(args: &ParsedArguments, flag: &str) -> Option<PathBuf> {
        args.common_args.iter().find_map(|arg| match arg.to_str() {
            Some(sarg) if sarg.starts_with(flag) => {
                Some(PathBuf::from(sarg[arg.len()..].to_string()))
            }
            _ => None,
        })
    }

    fn extract_rocm_env(env_vars: &[(OsString, OsString)], name: &str) -> Option<PathBuf> {
        env_vars.iter().find_map(|(k, v)| match v.to_str() {
            Some(path) if k == name => Some(PathBuf::from(path.to_string())),
            _ => None,
        })
    }

    // See https://clang.llvm.org/docs/HIPSupport.html for details regarding the
    // order in which the environment variables and command-line arguments control the
    // directory to search for bitcode libraries.
    fn search_hip_device_libs(
        args: &ParsedArguments,
        env_vars: &[(OsString, OsString)],
    ) -> Vec<PathBuf> {
        let rocm_path_arg: Option<PathBuf> = Self::extract_rocm_arg(args, "--rocm-path=");
        let hip_device_lib_path_arg: Option<PathBuf> =
            Self::extract_rocm_arg(args, "--hip-device-lib-path=");
        let rocm_path_env: Option<PathBuf> = Self::extract_rocm_env(env_vars, "ROCM_PATH");
        let hip_device_lib_path_env: Option<PathBuf> =
            Self::extract_rocm_env(env_vars, "HIP_DEVICE_LIB_PATH");

        let hip_device_lib_path: PathBuf = hip_device_lib_path_arg
            .or(hip_device_lib_path_env)
            .or(rocm_path_arg.map(|path| path.join("amdgcn").join("bitcode")))
            .or(rocm_path_env.map(|path| path.join("amdgcn").join("bitcode")))
            // This is the default location in official AMD packages and containers.
            .unwrap_or(PathBuf::from("/opt/rocm/amdgcn/bitcode"));

        hip_device_lib_path
            .read_dir()
            .ok()
            .map(|f| {
                let mut device_libs = f
                    .flatten()
                    .filter(|f| f.path().extension().is_some_and(|ext| ext == "bc"))
                    .map(|f| f.path())
                    .collect::<Vec<_>>();
                device_libs.sort_unstable();
                device_libs
            })
            .unwrap_or_default()
    }
}

impl<T: CommandCreatorSync, I: CCompilerImpl> Compiler<T> for CCompiler<I> {
    fn kind(&self) -> CompilerKind {
        CompilerKind::C(self.compiler.kind())
    }
    #[cfg(feature = "dist-client")]
    fn get_toolchain_packager(&self) -> Box<dyn pkg::ToolchainPackager> {
        Box::new(CToolchainPackager {
            executable: self.executable.clone(),
            kind: self.compiler.kind(),
        })
    }
    fn parse_arguments(
        &self,
        arguments: &[OsString],
        cwd: &Path,
        env_vars: &[(OsString, OsString)],
    ) -> CompilerArguments<Box<dyn CompilerHasher<T> + 'static>> {
        match self.compiler.parse_arguments(arguments, cwd, env_vars) {
            CompilerArguments::Ok(mut args) => {
                // Handle SCCACHE_EXTRAFILES
                for (k, v) in env_vars.iter() {
                    if k.as_os_str() == OsStr::new("SCCACHE_EXTRAFILES") {
                        args.extra_hash_files.extend(std::env::split_paths(&v));
                    }
                }

                // Handle cache invalidation for the ROCm device bitcode libraries. Every HIP
                // object links in some LLVM bitcode libraries (.bc files), so in some sense
                // every HIP object compilation has an direct dependency on those bitcode
                // libraries.
                //
                // The bitcode libraries are unlikely to change **except** when a ROCm version
                // changes, so for correctness we should take these bitcode libraries into
                // account by adding them to `extra_hash_files`.
                //
                // In reality, not every available bitcode library is needed, but that is
                // too much to handle on our side so we just hash every bitcode library we find.
                if args.language == Language::Hip {
                    args.extra_hash_files
                        .extend(Self::search_hip_device_libs(&args, env_vars));
                }

                CompilerArguments::Ok(Box::new(CCompilerHasher {
                    parsed_args: args,
                    executable: self.executable.clone(),
                    executable_digest: self.executable_digest.clone(),
                    compiler: self.compiler.clone(),
                }))
            }
            CompilerArguments::CannotCache(why, extra_info) => {
                CompilerArguments::CannotCache(why, extra_info)
            }
            CompilerArguments::NotCompilation => CompilerArguments::NotCompilation,
        }
    }

    fn box_clone(&self) -> Box<dyn Compiler<T>> {
        Box::new((*self).clone())
    }
}

#[async_trait]
impl<T, I> CompilerHasher<T> for CCompilerHasher<I>
where
    T: CommandCreatorSync,
    I: CCompilerImpl,
{
    async fn generate_hash_key(
        &mut self,
        creator: &T,
        cwd: PathBuf,
        env_vars: Vec<(OsString, OsString)>,
        may_dist: bool,
        pool: &tokio::runtime::Handle,
        rewrite_includes_only: bool,
        storage: Arc<dyn Storage>,
        cache_control: CacheControl,
    ) -> Result<HashResult<T>> {
        let start_of_compilation = std::time::SystemTime::now();

        // An argument may name a file whose contents the compiler reads directly,
        // making it an input the preprocessor never reports. A file we cannot hash
        // leaves us unable to tell what the compilation depends on, so it must not
        // be cached.
        let mut cacheable = Cacheable::Yes;
        let mut extra_hashes = Vec::with_capacity(self.parsed_args.extra_hash_files.len());
        for path in &self.parsed_args.extra_hash_files {
            match Digest::file(path, pool).await {
                Ok(hash) => extra_hashes.push(hash),
                Err(e) => {
                    debug!(
                        "[{}]: Not cacheable: cannot hash {:?}: {}",
                        self.parsed_args.output_pretty(),
                        path,
                        e
                    );
                    cacheable = Cacheable::No;
                    break;
                }
            }
        }

        // The assembler that turns the compiler's output into the object file is
        // as much a part of the result as the compiler itself.
        let assembler_digest = if self.parsed_args.uses_external_assembler {
            self.compiler.assembler_digest(creator, pool).await
        } else {
            None
        };
        // Create an argument vector containing both preprocessor and arch args, to
        // use in creating a hash key
        let mut preprocessor_and_arch_args = self.parsed_args.preprocessor_args.clone();
        preprocessor_and_arch_args.extend(self.parsed_args.arch_args.clone());
        // common_args is used in preprocessing too
        preprocessor_and_arch_args.extend(self.parsed_args.common_args.clone());

        let absolute_input_path: Cow<'_, _> = if self.parsed_args.input.is_absolute() {
            Cow::Borrowed(&self.parsed_args.input)
        } else {
            Cow::Owned(cwd.join(&self.parsed_args.input))
        };

        // Try to look for a cached preprocessing step for this compilation
        // request.
        let preprocessor_cache_mode_config = storage.preprocessor_cache_mode_config();
        let too_hard_for_preprocessor_cache_mode = self
            .parsed_args
            .too_hard_for_preprocessor_cache_mode
            .is_some();
        if let Some(arg) = &self.parsed_args.too_hard_for_preprocessor_cache_mode {
            debug!(
                "generate_hash_key: Cannot use preprocessor cache because of {:?}",
                arg
            );
        }

        let needs_preprocessing = self.parsed_args.language.needs_c_preprocessing();

        let use_preprocessor_cache_mode = if needs_preprocessing {
            // Preprocessor cache mode maps include files to a hash key computed
            // elsewhere, so it must not record one for a compilation whose key we
            // already know is untrustworthy.
            let can_use_preprocessor_cache_mode = preprocessor_cache_mode_config
                .use_preprocessor_cache_mode
                && !too_hard_for_preprocessor_cache_mode
                && cacheable == Cacheable::Yes;

            let mut use_preprocessor_cache_mode = can_use_preprocessor_cache_mode;

            // Allow overrides from the env
            for (key, val) in env_vars.iter() {
                if key == "SCCACHE_DIRECT" {
                    if let Some(val) = val.to_str() {
                        use_preprocessor_cache_mode = match val.to_lowercase().as_str() {
                            "false" | "off" | "0" => false,
                            _ => can_use_preprocessor_cache_mode,
                        };
                    }
                    break;
                }
            }

            if can_use_preprocessor_cache_mode && !use_preprocessor_cache_mode {
                debug!(
                    "generate_hash_key: Disabling preprocessor cache because SCCACHE_DIRECT=false"
                );
            }

            use_preprocessor_cache_mode
        } else {
            debug!(
                "generate_hash_key: Disabling preprocessor cache because {} language doesn't need C preprocessing",
                self.parsed_args.language.as_str()
            );
            false
        };

        // Preprocessor cache mode leaves the git roots out, so each worktree gets its own entries:
        // an entry only checks the headers the compile that wrote it opened, and would miss one
        // that only this worktree has. The object an entry names is still shared.
        let direct_basedirs = compile_basedirs(&env_vars, storage.basedirs());
        let uses_git_root = compile_uses_git_root(&env_vars);
        let basedirs = if uses_git_root {
            let source_dir = absolute_input_path.parent().unwrap_or(&cwd);
            with_worktree_roots(&direct_basedirs, &[source_dir])
        } else {
            Cow::Borrowed(&*direct_basedirs)
        };

        let mut preprocessor_key = if use_preprocessor_cache_mode {
            preprocessor_cache_entry_hash_key(
                &self.executable_digest,
                self.parsed_args.language,
                &preprocessor_and_arch_args,
                &extra_hashes,
                assembler_digest.as_deref(),
                &env_vars,
                &absolute_input_path,
                self.compiler.plusplus(),
                self.parsed_args.is_multiarch(),
                preprocessor_cache_mode_config,
                &direct_basedirs,
                uses_git_root,
            )?
        } else {
            None
        };

        let direct_attempted = preprocessor_key.is_some() && cache_control == CacheControl::Default;

        // The checkout this compilation belongs to. Basedirs make every checkout
        // listed share one cache entry, so the include files a preprocessor
        // cache entry records have to be checked against this tree's copies and
        // not against the ones that happened to write the entry, and the
        // dependency file has to name this tree's files.
        let tree_root = compilation_tree_root(&absolute_input_path, &cwd, &basedirs)?;
        let entry_root = if uses_git_root {
            compilation_tree_root(&absolute_input_path, &cwd, &direct_basedirs)?
        } else {
            tree_root.clone()
        };

        let (preprocessor_output, preprocessor_stderr, include_files) = if needs_preprocessing {
            if let Some(preprocessor_key) = &preprocessor_key
                && cache_control == CacheControl::Default
                && let Some(mut seekable) = storage
                    .get_preprocessor_cache_entry(preprocessor_key)
                    .await?
                && let Some(preprocessor_cache_entry) =
                    read_preprocessor_cache_entry(&mut seekable, preprocessor_key)
            {
                let hit = preprocessor_cache_entry
                    .lookup_result_digest(preprocessor_cache_mode_config, entry_root.as_deref());

                if let Some(key) = hit {
                    debug!("Preprocessor cache hit: {preprocessor_key}");
                    // A compiler binary may be a symlink to another and
                    // so has the same digest, but that means
                    // the toolchain will not contain the correct path
                    // to invoke the compiler! Add the compiler
                    // executable path to try and prevent this
                    let weak_toolchain_key = format!(
                        "{}-{}",
                        self.executable.to_string_lossy(),
                        self.executable_digest
                    );
                    return Ok(HashResult {
                        key,
                        // Preprocessor cache mode is explicitly disabled for any
                        // translation unit containing an `.incbin`.
                        cacheable: Cacheable::Yes,
                        compilation: Box::new(CCompilation {
                            parsed_args: self.parsed_args.clone(),
                            is_locally_preprocessed: false,
                            preprocessor_stderr: Vec::new(),
                            #[cfg(feature = "dist-client")]
                            preprocessed_input: PREPROCESSING_SKIPPED_COMPILE_POISON.to_vec(),
                            executable: self.executable.clone(),
                            compiler: self.compiler.to_owned(),
                            cwd: cwd.clone(),
                            env_vars: env_vars.clone(),
                            tree_root: tree_root.clone(),
                        }),
                        weak_toolchain_key,
                        direct_cache_type: DirectCacheType::Hit,
                    });
                } else {
                    debug!("Preprocessor cache miss: {preprocessor_key}");
                }
            }

            let result = self
                .compiler
                .preprocess(
                    creator,
                    &self.executable,
                    &self.parsed_args,
                    &cwd,
                    &env_vars,
                    may_dist,
                    rewrite_includes_only,
                    use_preprocessor_cache_mode,
                )
                .await;
            let out_pretty = self.parsed_args.output_pretty().into_owned();
            let result = result.map_err(|e| {
                debug!("[{}]: preprocessor failed: {:?}", out_pretty, e);
                e
            });

            let outputs = self.parsed_args.outputs.clone();
            let args_cwd = cwd.clone();

            let mut preprocessor_result = result.or_else(move |err| {
                // Errors remove all traces of potential output.
                debug!("removing files {:?}", outputs);

                let v: std::result::Result<(), std::io::Error> =
                    outputs.values().try_for_each(|output| {
                        let mut path = args_cwd.clone();
                        path.push(&output.path);
                        match fs::metadata(&path) {
                            // File exists, remove it.
                            Ok(_) => fs::remove_file(&path),
                            _ => Ok(()),
                        }
                    });
                if v.is_err() {
                    warn!("Could not remove files after preprocessing failed!");
                }

                match err.downcast::<ProcessError>() {
                    Ok(ProcessError(output)) => {
                        debug!(
                            "[{}]: preprocessor returned error status {:?}",
                            out_pretty,
                            output.status.code()
                        );
                        // Drop the stdout since it's the preprocessor output,
                        // just hand back stderr and the exit status.
                        bail!(ProcessError(process::Output {
                            stdout: vec![],
                            ..output
                        }))
                    }
                    Err(err) => Err(err),
                }
            })?;

            // Remember include files needed in this preprocessing step
            let mut include_files = HashMap::new();
            if preprocessor_key.is_some() {
                // TODO how to propagate stats and which stats?
                if !process_preprocessed_file(
                    &absolute_input_path,
                    &cwd,
                    &mut preprocessor_result.stdout,
                    &mut include_files,
                    preprocessor_cache_mode_config,
                    start_of_compilation,
                    StandardFsAbstraction,
                )? {
                    debug!("Disabling preprocessor cache mode");
                    preprocessor_key = None;
                }
            }

            trace!(
                "[{}]: Preprocessor output is {} bytes",
                self.parsed_args.output_pretty(),
                preprocessor_result.stdout.len()
            );

            (
                preprocessor_result.stdout,
                preprocessor_result.stderr,
                include_files,
            )
        } else {
            // No preprocessing is supported - input is already preprocessed
            (
                std::fs::read(absolute_input_path.as_path())?,
                Vec::new(),
                HashMap::new(),
            )
        };

        // Files named by `.incbin` and `.include` are read by the assembler, so
        // they are not part of the preprocessor output and have to be hashed
        // separately. `.include` names assembly source, which can name further
        // files in turn, so the queue grows as those are read.
        let mut pending: VecDeque<_> = find_asm_dependencies(&preprocessor_output).into();
        let mut included = HashSet::new();
        while let Some(dependency) = pending.pop_front() {
            let (tag, name, assembled_in_place) = match &dependency {
                AsmDependency::Embedded(name) => ("incbin", name, false),
                AsmDependency::Source(name) => ("include", name, true),
                AsmDependency::Unparsable => {
                    debug!(
                        "[{}]: Not cacheable: an assembler directive names a file we cannot identify",
                        self.parsed_args.output_pretty()
                    );
                    cacheable = Cacheable::No;
                    break;
                }
            };

            // gas resolves a relative operand against the working directory before
            // consulting its own include path, so that is the only location we can
            // resolve without replicating the assembler's search. An operand we
            // cannot parse or a file we cannot hash makes the translation unit
            // explicitly non-cacheable.
            let path = decode_path(name).ok().map(|name| {
                if name.is_absolute() {
                    name
                } else {
                    cwd.join(name)
                }
            });

            let hash = match &path {
                // Included assembly is read rather than streamed, because the
                // directives inside it have to be followed as well.
                Some(path) if assembled_in_place => {
                    if !included.insert(path.clone()) {
                        // Already hashed and scanned: a repeated or cyclic include.
                        continue;
                    }
                    match fs::read(path) {
                        Ok(bytes) => {
                            pending.extend(find_asm_dependencies(&bytes));
                            Digest::reader_sync(&bytes[..]).ok()
                        }
                        Err(_) => None,
                    }
                }
                Some(path) => Digest::file(path, pool).await.ok(),
                None => None,
            };

            match hash {
                // Tagged so these digests cannot collide with each other or with an
                // entry contributed by `extra_hash_files`.
                Some(hash) => extra_hashes.push(format!("{tag}:{hash}")),
                None => {
                    debug!(
                        "[{}]: Not cacheable: cannot hash {:?} named by a .{tag} directive",
                        self.parsed_args.output_pretty(),
                        path.as_deref()
                            .unwrap_or(Path::new("<undecodable operand>"))
                    );
                    cacheable = Cacheable::No;
                    break;
                }
            }
        }

        // Create an argument vector containing both common and arch args, to
        // use in creating a hash key
        let mut common_and_arch_args = self.parsed_args.common_args.clone();
        common_and_arch_args.extend(self.parsed_args.arch_args.clone());

        let key = HashKeyParams::new(
            &self.executable_digest,
            self.parsed_args.language,
            &common_and_arch_args,
            &preprocessor_output,
        )
        .with_extra_hashes(&extra_hashes)
        .with_env_vars(&env_vars)
        .with_plusplus(self.compiler.plusplus())
        .with_basedirs(&basedirs)
        .with_assembler_digest(assembler_digest.as_deref())
        .with_input_file_name(hashed_input_file_name(
            self.parsed_args.language,
            &self.parsed_args.input,
        ))
        .compute();

        // Cache the preprocessing step
        if let Some(preprocessor_key) = preprocessor_key
            && !include_files.is_empty()
        {
            let mut preprocessor_cache_entry = PreprocessorCacheEntry::new();
            let mut files: Vec<_> = include_files
                .into_iter()
                .map(|(path, digest)| (digest, path))
                .collect();
            files.sort_unstable_by(|a, b| a.1.cmp(&b.1));
            preprocessor_cache_entry.add_result(
                start_of_compilation,
                &key,
                files,
                &direct_basedirs,
                entry_root.as_deref(),
            );

            if let Err(e) = storage
                .put_preprocessor_cache_entry(&preprocessor_key, preprocessor_cache_entry)
                .await
            {
                debug!("Failed to update preprocessor cache: {}", e);
            }
        }

        // A compiler binary may be a symlink to another and so has the same digest, but that means
        // the toolchain will not contain the correct path to invoke the compiler! Add the compiler
        // executable path to try and prevent this
        let weak_toolchain_key = format!(
            "{}-{}",
            self.executable.to_string_lossy(),
            self.executable_digest
        );
        Ok(HashResult {
            key,
            cacheable,
            compilation: Box::new(CCompilation {
                parsed_args: self.parsed_args.clone(),
                is_locally_preprocessed: true,
                preprocessor_stderr,
                #[cfg(feature = "dist-client")]
                preprocessed_input: preprocessor_output,
                executable: self.executable.clone(),
                compiler: self.compiler.clone(),
                cwd,
                env_vars,
                tree_root,
            }),
            weak_toolchain_key,
            direct_cache_type: if direct_attempted {
                DirectCacheType::Miss
            } else {
                DirectCacheType::NotAttempted
            },
        })
    }

    fn color_mode(&self) -> ColorMode {
        self.parsed_args.color_mode
    }

    fn output_pretty(&self) -> Cow<'_, str> {
        self.parsed_args.output_pretty()
    }

    fn box_clone(&self) -> Box<dyn CompilerHasher<T>> {
        Box::new((*self).clone())
    }

    fn language(&self) -> Language {
        self.parsed_args.language
    }
}

const PRAGMA_GCC_PCH_PREPROCESS: &[u8] = b"pragma GCC pch_preprocess";
const HASH_31_COMMAND_LINE_NEWLINE: &[u8] = b"# 31 \"<command-line>\"\n";
const HASH_32_COMMAND_LINE_2_NEWLINE: &[u8] = b"# 32 \"<command-line>\" 2\n";
const INCBIN_DIRECTIVE: &[u8] = b".incbin";
const COMPRESSED_CLANG_OFFLOAD_BUNDLE_MAGIC: &[u8] = b"CCOB";
const INCLUDE_DIRECTIVE: &[u8] = b".include";

/// Upper bound on the length of a directive operand we are willing to parse.
/// A file name longer than this is treated as unparsable rather than scanned to
/// the end of the translation unit.
const OPERAND_MAX_LEN: usize = 4096;

/// A file an assembler directive pulls in, which the preprocessor never reports.
#[derive(Debug, PartialEq, Eq)]
enum AsmDependency {
    /// `.incbin "file"`: the file's bytes are embedded verbatim.
    Embedded(Vec<u8>),
    /// `.include "file"`: the file is assembly source assembled in place, so it
    /// can pull in further files itself.
    Source(Vec<u8>),
    /// A directive whose operand is not a plain quoted file name, leaving the
    /// file it names unknown.
    Unparsable,
}

/// The operand of an assembler directive that names a file.
#[derive(Debug, PartialEq, Eq)]
enum FileOperand {
    /// The file name, exactly as written in the source.
    Name(Vec<u8>),
    /// The operand could not be parsed as a plain quoted file name.
    Unparsable,
}

/// Whether the quotes around a directive operand are backslash-escaped.
#[derive(Copy, Clone)]
enum OperandQuoting {
    /// `"file"`, as written directly in assembly.
    Plain,
    /// `\"file\"`, as written inside a C string literal in inline assembly.
    Escaped,
}

/// Skips whitespace between an assembler directive and its operand.
///
/// Inside a C string literal the whitespace may be spelled as a two-character
/// escape sequence rather than appearing literally, so both forms are accepted.
fn skip_asm_whitespace(bytes: &[u8]) -> (&[u8], bool) {
    let mut rest = bytes;
    let mut skipped = false;
    loop {
        rest = match rest {
            [b' ' | b'\t', tail @ ..] => tail,
            [b'\\', b't' | b'n' | b'r' | b'f' | b'v' | b' ', tail @ ..] => tail,
            _ => return (rest, skipped),
        };
        skipped = true;
    }
}

/// Parses the file operand of a directive from the bytes that immediately follow
/// the directive name, also returning how many of those bytes it spans.
///
/// Returns `None` if the name did not end where the caller thought it did, as in
/// `.incbinary`.
fn parse_file_operand(after_directive: &[u8]) -> Option<(FileOperand, usize)> {
    // A directive name continuing past the one we matched is a different directive.
    if after_directive
        .first()
        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$'))
    {
        return None;
    }

    let (rest, skipped_whitespace) = skip_asm_whitespace(after_directive);
    let (quoting, body) = if let Some(body) = rest.strip_prefix(b"\\\"") {
        (OperandQuoting::Escaped, body)
    } else if let Some(body) = rest.strip_prefix(b"\"") {
        (OperandQuoting::Plain, body)
    } else if skipped_whitespace {
        // gas requires a quoted file name. Not finding one means the operand was
        // produced some other way, so we cannot tell what this depends on.
        return Some((FileOperand::Unparsable, 0));
    } else {
        return None;
    };

    let terminator: &[u8] = match quoting {
        OperandQuoting::Plain => b"\"",
        OperandQuoting::Escaped => b"\\\"",
    };
    let window = &body[..body.len().min(OPERAND_MAX_LEN)];
    let mut end = None;
    let mut i = 0;
    while i < window.len() {
        if window[i..].starts_with(terminator) {
            end = Some(i);
            break;
        }
        // A quote, backslash or newline before the terminator means the operand
        // is escaped, concatenated or otherwise not a plain file name.
        if matches!(window[i], b'"' | b'\\' | b'\n') {
            break;
        }
        i += 1;
    }

    Some(match end {
        Some(0) | None => (FileOperand::Unparsable, 0),
        Some(end) => {
            let spanned = after_directive.len() - body.len() + end + terminator.len();
            (FileOperand::Name(window[..end].to_vec()), spanned)
        }
    })
}

/// Matches an assembler directive naming a file at the start of `slice`, also
/// returning how many bytes of `slice` it spans.
///
/// Returns `None` if no such directive starts there.
fn asm_dependency_at(slice: &[u8]) -> Option<(AsmDependency, usize)> {
    let (wrap, directive_len, after_directive): (fn(Vec<u8>) -> AsmDependency, _, _) =
        if let Some(rest) = slice.strip_prefix(INCBIN_DIRECTIVE) {
            (AsmDependency::Embedded, INCBIN_DIRECTIVE.len(), rest)
        } else if let Some(rest) = slice.strip_prefix(INCLUDE_DIRECTIVE) {
            (AsmDependency::Source, INCLUDE_DIRECTIVE.len(), rest)
        } else {
            return None;
        };

    Some(match parse_file_operand(after_directive)? {
        (FileOperand::Name(name), spanned) => (wrap(name), directive_len + spanned),
        // The operand's extent is unknown, so resume right after the directive
        // name; a spurious extra match is harmless once we are not caching.
        (FileOperand::Unparsable, _) => (AsmDependency::Unparsable, directive_len),
    })
}

/// Whether an assembler statement can begin at `pos` in `bytes`.
///
/// Missing a directive serves a stale object, which is not acceptable, so this is
/// necessarily strict about ruling a position out. An identifier character in front
/// of the directive makes this a C member access, and no gas statement can end in
/// one. Every other position is treated as a statement start, which covers the
/// line starts, whitespace, `;` separators and label colons used by gas.
fn starts_asm_statement(bytes: &[u8], pos: usize) -> bool {
    let before = &bytes[..pos];
    let identifier_start = before
        .iter()
        .rposition(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$')))
        .map_or(0, |end| end + 1);
    if identifier_start == before.len() {
        return true;
    }
    // Inline assembly writes the line break in front of a directive as a C escape
    // sequence, whose own characters are identifier characters: "\n.incbin",
    // "\012.incbin", "\x0a.incbin".
    identifier_start > 0 && before[identifier_start - 1] == b'\\'
}

/// Finds every file an assembler directive pulls into `bytes`, in the order the
/// directives appear.
///
/// `.incbin` and `.include` are handled by the assembler, not the preprocessor,
/// so the files they name never appear in preprocessor output. Hashing that
/// output alone therefore misses the dependency entirely: the named file can
/// change while the cache key stays the same, and a stale object gets served,
/// which we do not want.
///
/// `.include` names assembly source, so its contents have to be scanned in turn.
/// That is the caller's job, since it is the one reading the files.
fn find_asm_dependencies(bytes: &[u8]) -> Vec<AsmDependency> {
    let mut dependencies = Vec::new();
    let mut lexed = 0;
    let mut in_string = false;
    let mut comment_end = 0;
    let mut offset = 0;
    while let Some(pos) = memchr::memchr(b'.', &bytes[offset..]) {
        let start = offset + pos;
        match asm_dependency_at(&bytes[start..]) {
            // Resume past the operand, so a file name that itself contains
            // ".incbin" or ".include" is not mistaken for another directive.
            Some((dependency, spanned)) if starts_asm_statement(bytes, start) => {
                if dependency == AsmDependency::Unparsable {
                    // -frewrite-includes and -fdirectives-only keep comments, and
                    // these can look like valid include directives. This lexer knows
                    // nothing of character literals or raw strings, so a directive that
                    // names a file is always kept wherever it appears.
                    while lexed < start {
                        match bytes[lexed] {
                            b'\\' if in_string => {
                                lexed += 2;
                                continue;
                            }
                            // A line break ends a string too, so a stray quote
                            // cannot hide comment markers on later lines.
                            b'"' | b'\n' if in_string => in_string = false,
                            b'"' => in_string = true,
                            b'/' if !in_string && bytes.get(lexed + 1) == Some(&b'*') => {
                                lexed = memchr::memmem::find(&bytes[lexed + 2..], b"*/")
                                    .map_or(bytes.len(), |end| lexed + 2 + end + 2);
                                comment_end = lexed;
                                continue;
                            }
                            b'/' if !in_string && bytes.get(lexed + 1) == Some(&b'/') => {
                                lexed = memchr::memchr(b'\n', &bytes[lexed..])
                                    .map_or(bytes.len(), |end| lexed + end);
                                comment_end = lexed;
                                continue;
                            }
                            _ => {}
                        }
                        lexed += 1;
                    }
                    if start < comment_end {
                        offset = start + spanned;
                        continue;
                    }
                }
                dependencies.push(dependency);
                offset = start + spanned;
            }
            _ => offset = start + 1,
        }
    }
    dependencies
}

/// An entry that cannot be read, such as one truncated by a crash, is a miss
/// rather than a failed compilation: the miss path overwrites it.
fn read_preprocessor_cache_entry(
    mut entry: impl io::Read,
    key: &str,
) -> Option<PreprocessorCacheEntry> {
    let mut buf = vec![];
    let result = entry
        .read_to_end(&mut buf)
        .map_err(Into::into)
        .and_then(|_| PreprocessorCacheEntry::read(&buf));
    match result {
        Ok(entry) => Some(entry),
        Err(e) => {
            debug!("Ignoring unreadable preprocessor cache entry {key}: {e}");
            None
        }
    }
}

/// Remember the include files in the preprocessor output if it can be cached.
/// Returns `false` if preprocessor cache mode should be disabled.
fn process_preprocessed_file(
    input_file: &Path,
    cwd: &Path,
    bytes: &mut [u8],
    included_files: &mut HashMap<PathBuf, String>,
    config: PreprocessorCacheModeConfig,
    time_of_compilation: std::time::SystemTime,
    fs_impl: impl PreprocessorFSAbstraction,
) -> Result<bool> {
    if bytes.starts_with(COMPRESSED_CLANG_OFFLOAD_BUNDLE_MAGIC) {
        debug!("Found compressed Clang offload bundle in preprocessor output");
        return Ok(false);
    }

    let mut start = 0;
    let mut hash_start = 0;
    let total_len = bytes.len();
    let mut digest = Digest::new();
    let mut normalized_include_paths: HashMap<Vec<u8>, Option<Vec<u8>>> = HashMap::new();
    // There must be at least 7 characters (# 1 "x") left to potentially find an
    // include file path.
    while start < total_len.saturating_sub(7) {
        let mut slice = &bytes[start..];
        // Check if we look at a line containing the file name of an included file.
        // At least the following formats exist (where N is a positive integer):
        //
        // GCC:
        //
        //   # N "file"
        //   # N "file" N
        //   #pragma GCC pch_preprocess "file"
        //
        // HP's compiler:
        //
        //   #line N "file"
        //
        // AIX's compiler:
        //
        //   #line N "file"
        //   #line N
        //
        // Note that there may be other lines starting with '#' left after
        // preprocessing as well, for instance "#    pragma".
        if slice[0] == b'#'
        // GCC:
        && ((slice[1] == b' ' && slice[2] >= b'0' && slice[2] <= b'9')
            // GCC precompiled header:
            || slice[1..].starts_with(PRAGMA_GCC_PCH_PREPROCESS)
            // HP/AIX:
            || slice[1..].starts_with(b"line "))
        && (start == 0 || bytes[start - 1] == b'\n')
        {
            match process_preprocessor_line(
                input_file,
                cwd,
                included_files,
                config,
                time_of_compilation,
                bytes,
                start,
                hash_start,
                &mut digest,
                total_len,
                &mut normalized_include_paths,
                &fs_impl,
            )? {
                ControlFlow::Continue((s, h)) => {
                    start = s;
                    hash_start = h;
                }
                ControlFlow::Break((s, h, continue_preprocessor_cache_mode)) => {
                    if !continue_preprocessor_cache_mode {
                        return Ok(false);
                    }
                    start = s;
                    hash_start = h;
                    continue;
                }
            }
        // The directive match runs first.
        } else if asm_dependency_at(slice).is_some() && starts_asm_statement(bytes, start) {
            // An assembler .inc bin or .include statement, which could be part of
            // inline assembly, refers to an external file. Preprocessor cache mode
            // keys on the include files alone and never sees the preprocessed
            // output, so it cannot account for that file; `generate_hash_key`
            // handles it for the normal path instead.
            debug!("Found potential unsupported assembler file directive in source code");
            return Ok(false);
        } else if slice.starts_with(b"___________") && (start == 0 || bytes[start - 1] == b'\n') {
            // Unfortunately the distcc-pump wrapper outputs standard output lines:
            // __________Using distcc-pump from /usr/bin
            // __________Using # distcc servers in pump mode
            // __________Shutting down distcc-pump include server
            digest.update(&bytes[hash_start..start]);
            while start < total_len && slice[0] != b'\n' {
                start += 1;
                if start < total_len {
                    slice = &bytes[start..];
                }
            }
            slice = &bytes[start..];
            if slice[0] == b'\n' {
                start += 1;
            }
            hash_start = start;
            continue;
        } else {
            start += 1;
        }
    }
    digest.update(&bytes[hash_start..]);

    Ok(true)
}

/// What to do after handling a preprocessor number line.
/// The `Break` variant is `(start, hash_start, continue_preprocessor_cache_mode)`.
/// The `Continue` variant is `(start, hash_start)`.
type PreprocessedLineAction = ControlFlow<(usize, usize, bool), (usize, usize)>;

#[allow(clippy::too_many_arguments)]
fn process_preprocessor_line(
    input_file: &Path,
    cwd: &Path,
    included_files: &mut HashMap<PathBuf, String>,
    config: PreprocessorCacheModeConfig,
    time_of_compilation: std::time::SystemTime,
    bytes: &mut [u8],
    mut start: usize,
    mut hash_start: usize,
    digest: &mut Digest,
    total_len: usize,
    normalized_include_paths: &mut HashMap<Vec<u8>, Option<Vec<u8>>>,
    fs_impl: &impl PreprocessorFSAbstraction,
) -> Result<PreprocessedLineAction> {
    let mut slice = &bytes[start..];
    // Workarounds for preprocessor linemarker bugs in GCC version 6.
    if slice.get(2) == Some(&b'3') {
        if slice.starts_with(HASH_31_COMMAND_LINE_NEWLINE) {
            // Bogus extra line with #31, after the regular #1:
            // Ignore the whole line, and continue parsing.
            digest.update(&bytes[hash_start..start]);
            while start < hash_start && slice[0] != b'\n' {
                start += 1;
            }
            start += 1;
            hash_start = start;
            return Ok(ControlFlow::Break((start, hash_start, true)));
        } else if slice.starts_with(HASH_32_COMMAND_LINE_2_NEWLINE) {
            // Bogus wrong line with #32, instead of regular #1:
            // Replace the line number with the usual one.
            digest.update(&bytes[hash_start..start]);
            start += 1;
            bytes[start..=start + 2].copy_from_slice(b"# 1");
            hash_start = start;
            slice = &bytes[start..];
        }
    }
    while start < total_len && slice[0] != b'"' && slice[0] != b'\n' {
        start += 1;
        if start < total_len {
            slice = &bytes[start..];
        }
    }
    slice = &bytes[start..];
    if start < total_len && slice[0] == b'\n' {
        // a newline before the quotation mark -> no match
        return Ok(ControlFlow::Break((start, hash_start, true)));
    }
    start += 1;
    if start >= total_len {
        bail!("Failed to parse included file path");
    }
    // `start` points to the beginning of an include file path
    digest.update(&bytes[hash_start..start]);
    hash_start = start;
    slice = &bytes[start..];
    while start < total_len && slice[0] != b'"' {
        start += 1;
        if start < total_len {
            slice = &bytes[start..];
        }
    }
    if start == hash_start {
        // Skip empty file name.
        return Ok(ControlFlow::Break((start, hash_start, true)));
    }
    // Look for preprocessor flags, after the "filename".
    let mut system = false;
    let mut pointer = start + 1;
    while pointer < total_len && bytes[pointer] != b'\n' {
        if bytes[pointer] == b'3' {
            // System header.
            system = true;
        }
        pointer += 1;
    }

    // `hash_start` and `start` span the include file path.
    let include_path = &bytes[hash_start..start];
    // We need to normalize the path now since it's part of the
    // hash and since we need to deduplicate the include files.
    // We cache the results since they are often quite a bit repeated.
    let include_path: &[u8] = if let Some(opt) = normalized_include_paths.get(include_path) {
        match opt {
            Some(normalized) => normalized,
            None => include_path,
        }
    } else {
        let path_buf = decode_path(include_path)?;
        let normalized = normalize_path(&path_buf);
        if normalized == path_buf {
            // `None` is a marker that the normalization is the same
            normalized_include_paths.insert(include_path.to_owned(), None);
            include_path
        } else {
            let mut encoded = Vec::with_capacity(include_path.len());
            encode_path(&mut encoded, &normalized)?;
            normalized_include_paths.insert(include_path.to_owned(), Some(encoded));
            // No entry API on hashmaps, so we need to query again
            normalized_include_paths
                .get(include_path)
                .and_then(Option::as_ref)
                .expect("inserted as Some just above")
        }
    };

    if !remember_include_file(
        include_path,
        input_file,
        cwd,
        included_files,
        digest,
        system,
        config,
        time_of_compilation,
        fs_impl,
    )? {
        return Ok(ControlFlow::Break((start, hash_start, false)));
    }
    // Everything of interest between hash_start and start has been hashed now.
    hash_start = start;
    Ok(ControlFlow::Continue((start, hash_start)))
}

/// Copied from cargo.
///
/// Normalize a path, removing things like `.` and `..`.
///
/// CAUTION: This does not resolve symlinks (unlike
/// [`std::fs::canonicalize`]).
pub fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut components = path.components().peekable();
    let mut ret = if let Some(c @ Component::Prefix(..)) = components.peek().copied() {
        components.next();
        PathBuf::from(c.as_os_str())
    } else {
        PathBuf::new()
    };

    for component in components {
        match component {
            Component::Prefix(..) => unreachable!(),
            Component::RootDir => {
                ret.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                ret.pop();
            }
            Component::Normal(c) => {
                ret.push(c);
            }
        }
    }
    ret
}

/// Limited abstraction of `std::fs::Metadata`, allowing us to create fake
/// values during testing.
#[derive(Debug, Eq, PartialEq, Clone)]
struct PreprocessorFileMetadata {
    is_dir: bool,
    is_file: bool,
    modified: Option<Timestamp>,
    ctime_or_creation: Option<Timestamp>,
}

impl From<std::fs::Metadata> for PreprocessorFileMetadata {
    fn from(meta: std::fs::Metadata) -> Self {
        Self {
            is_dir: meta.is_dir(),
            is_file: meta.is_file(),
            modified: meta.modified().ok().map(Into::into),
            ctime_or_creation: meta.ctime_or_creation().ok(),
        }
    }
}

/// An abstraction to filesystem access for use during the preprocessor
/// caching phase, to make testing easier.
///
/// This may help non-local preprocessor caching in the future, if it ends up
/// being viable.
trait PreprocessorFSAbstraction {
    fn metadata(&self, path: impl AsRef<Path>) -> io::Result<PreprocessorFileMetadata> {
        std::fs::metadata(path).map(Into::into)
    }

    fn open(&self, path: impl AsRef<Path>) -> io::Result<Box<dyn std::io::Read>> {
        Ok(Box::new(std::fs::File::open(path)?))
    }
}

/// Provides filesystem access with the expected standard library functions.
struct StandardFsAbstraction;

impl PreprocessorFSAbstraction for StandardFsAbstraction {}

// Returns false if the include file was "too new" (meaning modified during or
// after the start of the compilation) and therefore should disable
// the preprocessor cache mode, otherwise true.
#[allow(clippy::too_many_arguments)]
fn remember_include_file(
    mut path: &[u8],
    input_file: &Path,
    cwd: &Path,
    included_files: &mut HashMap<PathBuf, String>,
    digest: &mut Digest,
    system: bool,
    config: PreprocessorCacheModeConfig,
    time_of_compilation: std::time::SystemTime,
    fs_impl: &impl PreprocessorFSAbstraction,
) -> Result<bool> {
    // TODO if precompiled header.
    if path.len() >= 2 && path[0] == b'<' && path[path.len() - 1] == b'>' {
        // Typically <built-in> or <command-line>.
        digest.update(path);
        return Ok(true);
    }

    if system && config.skip_system_headers {
        // Don't remember this system header, only hash its path.
        digest.update(path);
        return Ok(true);
    }

    let original_path = path;
    // Canonicalize path for comparison; Clang uses ./header.h.
    #[cfg(windows)]
    {
        if path.starts_with(br".\") || path.starts_with(b"./") {
            path = &path[2..];
        }
    }
    #[cfg(not(windows))]
    {
        if path.starts_with(b"./") {
            path = &path[2..];
        }
    }
    let mut path = decode_path(path).context("failed to decode path")?;
    if path.is_relative() {
        path = cwd.join(path);
    }
    if path != cwd || config.hash_working_directory {
        digest.update(original_path);
    }

    if included_files.contains_key(&path) {
        // Already known include file
        return Ok(true);
    }

    if path == input_file {
        // Don't remember the input file.
        return Ok(true);
    }
    let meta = match fs_impl.metadata(&path) {
        Ok(meta) => meta,
        Err(e) => {
            debug!("Failed to stat include file {}: {}", path.display(), e);
            return Ok(false);
        }
    };
    if meta.is_dir {
        // Ignore directory, typically $PWD.
        return Ok(true);
    }
    if !meta.is_file {
        // Device, pipe, socket or other strange creature.
        debug!("Non-regular include file {}", path.display());
        return Ok(false);
    }

    // TODO add an option to ignore some header files?
    if include_is_too_new(&path, &meta, time_of_compilation) {
        return Ok(false);
    }

    // Let's hash the include file content.
    let file = match fs_impl.open(&path) {
        Ok(file) => file,
        Err(e) => {
            debug!("Failed to open header file {}: {}", path.display(), e);
            return Ok(false);
        }
    };

    let (file_digest, finder) = if config.ignore_time_macros {
        match Digest::reader_sync(file) {
            Ok(file_digest) => (file_digest, TimeMacroFinder::new()),
            Err(e) => {
                debug!("Failed to read header file {}: {}", path.display(), e);
                return Ok(false);
            }
        }
    } else {
        match Digest::reader_sync_time_macros(file) {
            Ok((file_digest, finder)) => (file_digest, finder),
            Err(e) => {
                debug!("Failed to read header file {}: {}", path.display(), e);
                return Ok(false);
            }
        }
    };

    if finder.found_time() {
        debug!("Found __TIME__ in header file {}", path.display());
        return Ok(false);
    }

    let Some(file_digest) = time_macro_adjusted_digest(file_digest, &finder, &path, meta.modified)
    else {
        return Ok(false);
    };

    included_files.insert(path, file_digest);

    Ok(true)
}

/// Opt out of preprocessor cache mode because of a race condition.
///
/// The race condition consists of these events:
///
/// - the preprocessor is run
/// - an include file is modified by someone
/// - the new include file is hashed by sccache
/// - the real compiler is run on the preprocessor's output, which contains
///   data from the old header file
/// - the wrong object file is stored in the cache.
fn include_is_too_new(
    path: &Path,
    meta: &PreprocessorFileMetadata,
    time_of_compilation: std::time::SystemTime,
) -> bool {
    // The comparison using >= is intentional, due to a possible race between
    // starting compilation and writing the include file.
    if let Some(mtime) = meta.modified
        && mtime >= time_of_compilation.into()
    {
        debug!("Include file {} is too new", path.display());
        return true;
    }

    // The same >= logic as above applies to the change time of the file.
    if let Some(ctime) = meta.ctime_or_creation
        && ctime >= time_of_compilation.into()
    {
        debug!("Include file {} is too new", path.display());
        return true;
    }

    false
}

// Used as "preprocessed code" when no preprocessing was done so that compilation fails. That should never
// happen though because, where necessary, the situation is detected and preprocessing is *then* done to
// salvage the situation. Previously, an empty u8 vector was used, which is unfortunately a valid C and C++
// compilation unit and caused errors that only surfaced when linking: the symbols expected from the
// compilation unit were of course not produced.
#[cfg(feature = "dist-client")]
const PREPROCESSING_SKIPPED_COMPILE_POISON: &[u8] = b"([{SCCACHE -*-* INVALID_C_CPP_CODE([{\"";

impl<T: CommandCreatorSync, I: CCompilerImpl> Compilation<T> for CCompilation<I> {
    fn generate_compile_commands(
        &self,
        path_transformer: &mut dist::PathTransformer,
        rewrite_includes_only: bool,
    ) -> Result<(
        Box<dyn CompileCommand<T>>,
        Option<dist::CompileCommand>,
        Cacheable,
    )> {
        self.compiler.generate_compile_commands(
            path_transformer,
            &self.executable,
            &self.parsed_args,
            &self.cwd,
            &self.env_vars,
            rewrite_includes_only,
        )
    }

    #[cfg(feature = "dist-client")]
    fn into_dist_packagers(
        self: Box<Self>,
        path_transformer: dist::PathTransformer,
    ) -> Result<DistPackagers> {
        let CCompilation {
            parsed_args,
            cwd,
            preprocessed_input,
            executable,
            compiler,
            ..
        } = *self;
        trace!("Dist inputs: {:?}", parsed_args.input);

        let input_path = cwd.join(&parsed_args.input);
        let inputs_packager = Box::new(CInputsPackager {
            input_path,
            preprocessed_input,
            path_transformer,
            extra_dist_files: parsed_args.extra_dist_files,
            extra_hash_files: parsed_args.extra_hash_files,
        });
        let toolchain_packager = Box::new(CToolchainPackager {
            executable,
            kind: compiler.kind(),
        });
        let outputs_rewriter = Box::new(NoopOutputsRewriter);
        Ok((inputs_packager, toolchain_packager, outputs_rewriter))
    }

    fn is_locally_preprocessed(&self) -> bool {
        self.is_locally_preprocessed
    }

    fn depfile_root(&self) -> Option<&Path> {
        self.tree_root.as_deref()
    }

    fn cached_stdout(&self, stdout: Vec<u8>) -> Vec<u8> {
        if !self.is_locally_preprocessed {
            return stdout;
        }
        self.compiler
            .cached_stdout(&self.parsed_args, stdout, &self.preprocessor_stderr)
    }

    fn outputs<'a>(&'a self) -> Box<dyn Iterator<Item = FileObjectSource> + 'a> {
        Box::new(
            self.parsed_args
                .outputs
                .iter()
                .map(|(k, output)| FileObjectSource {
                    key: k.to_string(),
                    path: output.path.clone(),
                    optional: output.optional,
                }),
        )
    }
}

#[cfg(feature = "dist-client")]
struct CInputsPackager {
    input_path: PathBuf,
    path_transformer: dist::PathTransformer,
    preprocessed_input: Vec<u8>,
    extra_dist_files: Vec<PathBuf>,
    extra_hash_files: Vec<PathBuf>,
}

#[cfg(feature = "dist-client")]
impl pkg::InputsPackager for CInputsPackager {
    fn write_inputs(self: Box<Self>, wtr: &mut dyn io::Write) -> Result<dist::PathTransformer> {
        let CInputsPackager {
            input_path,
            mut path_transformer,
            preprocessed_input,
            extra_dist_files,
            extra_hash_files,
        } = *self;

        let mut builder = tar::Builder::new(wtr);

        {
            let input_path = pkg::simplify_path(&input_path)?;
            let dist_input_path = path_transformer.as_dist(&input_path).with_context(|| {
                format!("unable to transform input path {}", input_path.display())
            })?;

            let mut file_header = pkg::make_tar_header(&input_path, &dist_input_path)?;
            file_header.set_size(preprocessed_input.len() as u64); // The metadata is from non-preprocessed
            file_header.set_cksum();
            builder.append(&file_header, preprocessed_input.as_slice())?;
        }

        for input_path in extra_hash_files.iter().chain(extra_dist_files.iter()) {
            let input_path = pkg::simplify_path(input_path)?;

            if !super::CAN_DIST_DYLIBS
                && input_path
                    .extension()
                    .is_some_and(|ext| ext == std::env::consts::DLL_EXTENSION)
            {
                bail!(
                    "Cannot distribute dylib input {} on this platform",
                    input_path.display()
                )
            }

            let dist_input_path = path_transformer.as_dist(&input_path).with_context(|| {
                format!("unable to transform input path {}", input_path.display())
            })?;

            let mut file = io::BufReader::new(fs::File::open(&input_path)?);
            let mut output = vec![];
            io::copy(&mut file, &mut output)?;

            let mut file_header = pkg::make_tar_header(&input_path, &dist_input_path)?;
            file_header.set_size(output.len() as u64);
            file_header.set_cksum();
            builder.append(&file_header, &*output)?;
        }

        // Finish archive
        let _ = builder.into_inner();
        Ok(path_transformer)
    }
}

#[cfg(feature = "dist-client")]
#[allow(unused)]
struct CToolchainPackager {
    executable: PathBuf,
    kind: CCompilerKind,
}

#[cfg(feature = "dist-client")]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl pkg::ToolchainPackager for CToolchainPackager {
    fn write_pkg(self: Box<Self>, f: fs::File) -> Result<()> {
        use std::os::unix::ffi::OsStringExt;

        info!("Generating toolchain {}", self.executable.display());
        let mut package_builder = pkg::ToolchainPackageBuilder::new();
        package_builder.add_common()?;
        package_builder.add_executable_and_deps(self.executable.clone())?;

        // Helper to use -print-file-name and -print-prog-name to look up
        // files by path.
        let named_file = |kind: &str, name: &str| -> Option<PathBuf> {
            let mut output = process::Command::new(&self.executable)
                .arg(format!("-print-{}-name={}", kind, name))
                .output()
                .ok()?;
            debug!(
                "find named {} {} output:\n{}\n===\n{}",
                kind,
                name,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            if !output.status.success() {
                debug!("exit failure");
                return None;
            }

            // Remove the trailing newline (if present)
            if output.stdout.last() == Some(&b'\n') {
                output.stdout.pop();
            }

            // Create our PathBuf from the raw bytes.  Assume that relative
            // paths can be found via PATH.
            let path: PathBuf = OsString::from_vec(output.stdout).into();
            if path.is_absolute() {
                Some(path)
            } else {
                which::which(path).ok()
            }
        };

        // Helper to add a named file/program by to the package.
        // We ignore the case where the file doesn't exist, as we don't need it.
        let add_named_prog =
            |builder: &mut pkg::ToolchainPackageBuilder, name: &str| -> Result<()> {
                if let Some(path) = named_file("prog", name) {
                    builder.add_executable_and_deps(path)?;
                }
                Ok(())
            };
        let add_named_file =
            |builder: &mut pkg::ToolchainPackageBuilder, name: &str| -> Result<()> {
                if let Some(path) = named_file("file", name) {
                    builder.add_file(path)?;
                }
                Ok(())
            };

        // Add basic |as| and |objcopy| programs.
        add_named_prog(&mut package_builder, "as")?;
        add_named_prog(&mut package_builder, "objcopy")?;

        // Linker configuration.
        if Path::new("/etc/ld.so.conf").is_file() {
            package_builder.add_file("/etc/ld.so.conf".into())?;
        }
        let ld_conf_dir = Path::new("/etc/ld.so.conf.d");
        if ld_conf_dir.is_dir() {
            package_builder.add_dir_contents(ld_conf_dir)?;
        }

        // Compiler-specific handling
        match self.kind {
            CCompilerKind::Clang => {
                // Clang uses internal header files, so add them.
                if let Some(limits_h) = named_file("file", "include/limits.h") {
                    info!("limits_h = {}", limits_h.display());
                    package_builder
                        .add_dir_contents(limits_h.parent().expect("a file path has a parent"))?;
                }
            }

            CCompilerKind::Gcc => {
                // Various external programs / files which may be needed by gcc
                add_named_prog(&mut package_builder, "cc1")?;
                add_named_prog(&mut package_builder, "cc1plus")?;
                add_named_file(&mut package_builder, "specs")?;
                add_named_file(&mut package_builder, "liblto_plugin.so")?;
            }

            CCompilerKind::Cicc
            | CCompilerKind::CudaFE
            | CCompilerKind::Ptxas
            | CCompilerKind::Nvcc => {}

            CCompilerKind::Nvhpc => {
                // Various programs called by the nvc nvc++ front end.
                add_named_file(&mut package_builder, "cpp1")?;
                add_named_file(&mut package_builder, "cpp2")?;
                add_named_file(&mut package_builder, "opt")?;
                add_named_prog(&mut package_builder, "llc")?;
                add_named_prog(&mut package_builder, "acclnk")?;
            }

            _ => unreachable!(),
        }

        // Bundle into a compressed tarfile.
        package_builder.into_compressed_tar(f)
    }
}

/// The file name of `input` to put in the hash key, if any.
///
/// The inputs of nvcc's device-code steps are its own temporaries, named after
/// the source, and identical device code from different sources is meant to be
/// shared.
fn hashed_input_file_name(language: Language, input: &Path) -> Option<&OsStr> {
    match language {
        Language::CudaFE | Language::Ptx | Language::Cubin => None,
        _ => input.file_name(),
    }
}

/// The cache is versioned by the inputs to `HashKeyParams::compute`.
pub const CACHE_VERSION: &[u8] = b"15";

/// Environment variables that are factored into the cache key.
static CACHED_ENV_VARS: LazyLock<HashSet<&'static OsStr>> = LazyLock::new(|| {
    [
        // SCCACHE_C_CUSTOM_CACHE_BUSTER has no particular meaning behind it,
        // serving as a way for the user to factor custom data into the hash.
        // One can set it to different values for different invocations
        // to prevent cache reuse between them.
        "SCCACHE_C_CUSTOM_CACHE_BUSTER",
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "OBJC_INCLUDE_PATH",
        "OBJCPLUS_INCLUDE_PATH",
        "MACOSX_DEPLOYMENT_TARGET",
        "IPHONEOS_DEPLOYMENT_TARGET",
        "TVOS_DEPLOYMENT_TARGET",
        "WATCHOS_DEPLOYMENT_TARGET",
        "SDKROOT",
        "CCC_OVERRIDE_OPTIONS",
        crate::dtlto::INPUTS_DIGEST_VAR,
        // Selects which cc1/as the driver runs, so it changes the generated code
        // without changing the driver binary we hash.
        "COMPILER_PATH",
        // Turns on -fcompare-debug, which changes what the compiler does.
        "GCC_COMPARE_DEBUG",
    ]
    .iter()
    .map(OsStr::new)
    .collect()
});

/// Feed the compiler arguments into `m`, with the base directories stripped.
///
/// The arguments are hashed verbatim, so any that spell out an absolute path -
/// `-ffile-prefix-map=/home/user/project=.` above all - would tie the cache
/// entry to one checkout of the tree. See [`strip_basedirs_from_arg`].
pub fn hash_arguments(m: &mut Digest, arguments: &[OsString], basedirs: &[Vec<u8>]) {
    for arg in arguments {
        // Same shape as OsString's own Hash impl: the bytes, then a separator
        // that cannot occur in them.
        m.update(&strip_basedirs_from_arg(arg.as_encoded_bytes(), basedirs));
        m.update(&[0xff]);
    }
}

/// Parameters for computing a hash key for C/C++ compilation caching.
///
/// Construct with required fields via [`HashKeyParams::new`], then add optional
/// fields with builder methods.
///
/// # Example
/// ```ignore
/// let hash = HashKeyParams::new(
///     "abc123",          // compiler_digest
///     Language::C,        // language
///     &args,             // arguments
///     output             // preprocessor_output
/// )
/// .with_extra_hashes(&extra)
/// .with_plusplus(true)
/// .compute();
/// ```
#[derive(Debug, Clone)]
pub struct HashKeyParams<'a> {
    compiler_digest: &'a str,
    language: Language,
    arguments: &'a [OsString],
    extra_hashes: &'a [String],
    env_vars: &'a [(OsString, OsString)],
    preprocessor_output: &'a [u8],
    plusplus: bool,
    basedirs: &'a [Vec<u8>],
    assembler_digest: Option<&'a str>,
    input_file_name: Option<&'a OsStr>,
}

impl<'a> HashKeyParams<'a> {
    /// Creates a new hash key parameter set with required fields.
    ///
    /// Optional fields have default values and can be set via `with_*` methods.
    ///
    /// # Arguments
    /// * `compiler_digest` - Hash of the compiler executable
    /// * `language` - Source language being compiled
    /// * `arguments` - Compiler arguments
    /// * `preprocessor_output` - Preprocessed source to hash
    pub fn new(
        compiler_digest: &'a str,
        language: Language,
        arguments: &'a [OsString],
        preprocessor_output: &'a [u8],
    ) -> Self {
        Self {
            compiler_digest,
            language,
            arguments,
            preprocessor_output,
            extra_hashes: &[],
            env_vars: &[],
            plusplus: false,
            basedirs: &[],
            assembler_digest: None,
            input_file_name: None,
        }
    }

    /// Sets additional hash data to include in the cache key.
    pub fn with_extra_hashes(mut self, extra_hashes: &'a [String]) -> Self {
        self.extra_hashes = extra_hashes;
        self
    }

    /// Sets the environment variables to consider for caching.
    pub fn with_env_vars(mut self, env_vars: &'a [(OsString, OsString)]) -> Self {
        self.env_vars = env_vars;
        self
    }

    /// Sets whether this is a C++ compiler (affects clang/clang++ distinction).
    pub fn with_plusplus(mut self, plusplus: bool) -> Self {
        self.plusplus = plusplus;
        self
    }

    /// Sets the base directories for path normalization.
    pub fn with_basedirs(mut self, basedirs: &'a [Vec<u8>]) -> Self {
        self.basedirs = basedirs;
        self
    }

    /// Sets the identity of the assembler the compiler will run, if any.
    pub fn with_assembler_digest(mut self, assembler_digest: Option<&'a str>) -> Self {
        self.assembler_digest = assembler_digest;
        self
    }

    /// Sets the file name, without its directory, of the source being compiled.
    pub fn with_input_file_name(mut self, input_file_name: Option<&'a OsStr>) -> Self {
        self.input_file_name = input_file_name;
        self
    }

    /// Computes the hash key based on the configured parameters.
    ///
    /// If `basedirs` are provided, paths in the preprocessor output will be normalized by
    /// stripping the longest matching basedir prefix. This enables cache hits across different
    /// absolute paths (similar to ccache's CCACHE_BASEDIR).
    ///
    /// # Note
    /// If you change any of the inputs to the hash, you should change `CACHE_VERSION`.
    pub fn compute(&self) -> String {
        let mut m = Digest::new();
        m.update(self.compiler_digest.as_bytes());
        // clang and clang++ have different behavior despite being byte-for-byte identical binaries, so
        // we have to incorporate that into the hash as well.
        m.update(&[self.plusplus as u8]);
        m.update(CACHE_VERSION);
        m.update(self.language.as_str().as_bytes());
        hash_arguments(&mut m, self.arguments, self.basedirs);
        for hash in self.extra_hashes {
            m.update(hash.as_bytes());
        }
        if let Some(assembler_digest) = self.assembler_digest {
            m.update(assembler_digest.as_bytes());
        }
        // The compiler writes the source's file name into the object (the
        // STT_FILE symbol on ELF), and -P leaves it out of the preprocessed
        // output, so two sources that preprocess the same would share an
        // object naming only one of them. The directory is left out: the
        // symbol does not record it, and keeping it would cost cache hits
        // across checkouts.
        if let Some(input_file_name) = self.input_file_name {
            input_file_name.hash(&mut HashToDigest { digest: &mut m });
        }

        for (var, val) in self.env_vars.iter() {
            if CACHED_ENV_VARS.contains(var.as_os_str()) {
                var.hash(&mut HashToDigest { digest: &mut m });
                m.update(&b"="[..]);
                val.hash(&mut HashToDigest { digest: &mut m });
            }
        }

        // Strip basedirs from preprocessor output if configured
        let preprocessor_output_to_hash = strip_basedirs(self.preprocessor_output, self.basedirs);

        m.update(&preprocessor_output_to_hash);
        m.finish()
    }
}

#[cfg(test)]
mod test {
    use std::{collections::VecDeque, sync::Mutex};

    use super::*;

    #[test]
    fn test_same_content() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();
        let h2 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_plusplus_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();
        let h2 = HashKeyParams::new("abcd", Language::C, &args, b"hello world")
            .with_plusplus(true)
            .compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_assembler_digest_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();
        let h2 = HashKeyParams::new("abcd", Language::C, &args, b"hello world")
            .with_assembler_digest(Some("abcd"))
            .compute();
        let h3 = HashKeyParams::new("abcd", Language::C, &args, b"hello world")
            .with_assembler_digest(Some("efgh"))
            .compute();
        assert_neq!(h1, h2);
        assert_neq!(h2, h3);
        // Not knowing the assembler must keep the key the compiler alone would give,
        // so that caches predating assembler tracking stay usable.
        let h4 = HashKeyParams::new("abcd", Language::C, &args, b"hello world")
            .with_assembler_digest(None)
            .compute();
        assert_eq!(h1, h4);
    }

    #[test]
    fn test_input_file_name_differs() {
        let args = ovec!["a", "b", "c"];
        let hash_for = |input: &str| {
            HashKeyParams::new("abcd", Language::C, &args, b"")
                .with_input_file_name(Path::new(input).file_name())
                .compute()
        };
        assert_neq!(hash_for("alpha.c"), hash_for("beta.c"));
        assert_eq!(hash_for("alpha.c"), hash_for("src/alpha.c"));
        assert_eq!(hash_for("/a/alpha.c"), hash_for("/b/alpha.c"));
    }

    #[test]
    fn test_device_code_input_file_name_ignored() {
        let args = ovec!["a", "b", "c"];
        let hash_for = |language: Language, input: &str| {
            HashKeyParams::new("abcd", language, &args, b"device code")
                .with_input_file_name(hashed_input_file_name(language, Path::new(input)))
                .compute()
        };
        // nvcc names the inputs of its device-code steps after the source, so
        // two sources with the same device code must still share these entries.
        assert_eq!(
            hash_for(Language::CudaFE, "alpha.cpp1.ii"),
            hash_for(Language::CudaFE, "beta.cpp1.ii")
        );
        assert_eq!(
            hash_for(Language::Ptx, "alpha.cpp1.ii"),
            hash_for(Language::Ptx, "beta.cpp1.ii")
        );
        assert_eq!(
            hash_for(Language::Cubin, "alpha.ptx"),
            hash_for(Language::Cubin, "beta.ptx")
        );
        // Everything else keeps the file name in the key.
        assert_neq!(
            hash_for(Language::C, "alpha.c"),
            hash_for(Language::C, "beta.c")
        );
        assert_neq!(
            hash_for(Language::Cuda, "alpha.cu"),
            hash_for(Language::Cuda, "beta.cu")
        );
    }

    #[test]
    fn test_header_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();
        let h2 = HashKeyParams::new("abcd", Language::CHeader, &args, b"hello world").compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_plusplus_header_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new("abcd", Language::Cxx, &args, b"hello world")
            .with_plusplus(true)
            .compute();
        let h2 = HashKeyParams::new("abcd", Language::CxxHeader, &args, b"hello world")
            .with_plusplus(true)
            .compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_hash_key_executable_contents_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();
        let h2 = HashKeyParams::new("wxyz", Language::C, &args, b"hello world").compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_hash_key_args_differs() {
        let abc = ovec!["a", "b", "c"];
        let xyz = ovec!["x", "y", "z"];
        let ab = ovec!["a", "b"];
        let a = ovec!["a"];

        let h_abc = HashKeyParams::new("abcd", Language::C, &abc, b"hello world").compute();
        let h_xyz = HashKeyParams::new("abcd", Language::C, &xyz, b"hello world").compute();
        let h_ab = HashKeyParams::new("abcd", Language::C, &ab, b"hello world").compute();
        let h_a = HashKeyParams::new("abcd", Language::C, &a, b"hello world").compute();

        assert_neq!(h_abc, h_xyz);
        assert_neq!(h_abc, h_ab);
        assert_neq!(h_abc, h_a);
    }

    #[test]
    fn test_hash_key_preprocessed_content_differs() {
        let args = ovec!["a", "b", "c"];
        let h1 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();
        let h2 = HashKeyParams::new("abcd", Language::C, &args, b"goodbye").compute();
        assert_neq!(h1, h2);
    }

    #[test]
    fn test_hash_key_env_var_differs() {
        let args = ovec!["a", "b", "c"];
        for var in CACHED_ENV_VARS.iter() {
            let h1 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();

            let vars1 = vec![(OsString::from(var), OsString::from("something"))];
            let h2 = HashKeyParams::new("abcd", Language::C, &args, b"hello world")
                .with_env_vars(&vars1)
                .compute();

            let vars2 = vec![(OsString::from(var), OsString::from("something else"))];
            let h3 = HashKeyParams::new("abcd", Language::C, &args, b"hello world")
                .with_env_vars(&vars2)
                .compute();

            assert_neq!(h1, h2);
            assert_neq!(h2, h3);
        }
    }

    #[test]
    fn test_extra_hash_data() {
        let args = ovec!["a", "b", "c"];
        let extra_data = stringvec!["hello", "world"];

        let h1 = HashKeyParams::new("abcd", Language::C, &args, b"hello world")
            .with_extra_hashes(&extra_data)
            .compute();
        let h2 = HashKeyParams::new("abcd", Language::C, &args, b"hello world").compute();

        assert_neq!(h1, h2);
    }

    #[test]
    fn test_hash_key_basedirs() {
        let args = ovec!["a", "b", "c"];
        let preprocessed1 = b"# 1 \"/home/user1/project/src/main.c\"\nint main() { return 0; }";
        let preprocessed2 = b"# 1 \"/home/user2/project/src/main.c\"\nint main() { return 0; }";
        let basedirs = [
            b"/home/user1/project".to_vec(),
            b"/home/user2/project".to_vec(),
        ];

        // Helper to compute with basedirs
        let hash_with_basedirs = |output: &[u8], dirs: &[Vec<u8>]| {
            HashKeyParams::new("abcd", Language::C, &args, output)
                .with_basedirs(dirs)
                .compute()
        };

        // Test 1: Same hash with different absolute paths when basedir is used
        let h1 = hash_with_basedirs(preprocessed1, &basedirs);
        let h2 = hash_with_basedirs(preprocessed2, &basedirs);
        assert_eq!(h1, h2);

        // Test 2: Same hash with single basedir that matches each
        assert_eq!(
            hash_with_basedirs(preprocessed1, &basedirs[..1]),
            hash_with_basedirs(preprocessed2, &basedirs[1..])
        );

        // Test 3: Different hashes without basedir
        assert_neq!(
            HashKeyParams::new("abcd", Language::C, &args, preprocessed1).compute(),
            HashKeyParams::new("abcd", Language::C, &args, preprocessed2).compute()
        );

        // Test 4: Works for C++ files too
        let preprocessed_cpp1 =
            b"# 1 \"/home/user1/project/src/main.cpp\"\nint main() { return 0; }";
        let preprocessed_cpp2 =
            b"# 1 \"/home/user2/project/src/main.cpp\"\nint main() { return 0; }";
        let h_cpp1 = HashKeyParams::new("abcd", Language::Cxx, &args, preprocessed_cpp1)
            .with_plusplus(true)
            .with_basedirs(&basedirs)
            .compute();
        let h_cpp2 = HashKeyParams::new("abcd", Language::Cxx, &args, preprocessed_cpp2)
            .with_plusplus(true)
            .with_basedirs(&basedirs)
            .compute();
        assert_eq!(h_cpp1, h_cpp2);

        // Test 5: Doesn't work with trailing slash in basedir, they must be normalized in config
        let basedir_slash = b"/home/user1/project/".to_vec();
        let h_slash = hash_with_basedirs(preprocessed1, std::slice::from_ref(&basedir_slash));
        assert_neq!(h1, h_slash);

        // Test 6: Multiple basedirs - longest match wins
        let multi_basedirs = vec![
            b"/home/user1".to_vec(),
            b"/home/user1/project".to_vec(), // This should match (longest)
        ];
        assert_eq!(h1, hash_with_basedirs(preprocessed1, &multi_basedirs));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_hash_key_basedirs_windows_escaped_backslashes() {
        // On Windows, paths in preprocessor output are C string literals with
        // escaped backslashes (e.g. MSVC: #line 1 "D:\\dir\\file.c", clang:
        // # 1 "D:\\dir\\file.c"). The same source compiled from two different
        // directories must produce the same hash when both are basedirs.
        let args = ovec!["a", "b", "c"];
        let preprocessed1 =
            b"#line 1 \"D:\\\\dev\\\\user1\\\\project\\\\src\\\\main.c\"\nint main() { return 0; }";
        let preprocessed2 =
            b"#line 1 \"E:\\\\work\\\\user2\\\\checkout\\\\src\\\\main.c\"\nint main() { return 0; }";
        // As normalized by Config: lowercase, forward slashes, trailing slash
        let basedirs = [
            b"d:/dev/user1/project/".to_vec(),
            b"e:/work/user2/checkout/".to_vec(),
        ];

        let hash_with_basedirs = |output: &[u8], dirs: &[Vec<u8>]| {
            HashKeyParams::new("abcd", Language::C, &args, output)
                .with_basedirs(dirs)
                .compute()
        };

        // Same hash with different absolute (escaped backslash) paths
        let h1 = hash_with_basedirs(preprocessed1, &basedirs);
        let h2 = hash_with_basedirs(preprocessed2, &basedirs);
        assert_eq!(h1, h2);

        // Different hashes without basedirs
        assert_neq!(
            HashKeyParams::new("abcd", Language::C, &args, preprocessed1).compute(),
            HashKeyParams::new("abcd", Language::C, &args, preprocessed2).compute()
        );
    }

    #[test]
    fn test_language_from_file_name() {
        fn t(extension: &str, expected: Language) {
            let path_str = format!("input.{}", extension);
            let path = Path::new(&path_str);
            let actual = Language::from_file_name(path);
            assert_eq!(actual, Some(expected));
        }

        t("s", Language::Assembler);
        t("S", Language::AssemblerToPreprocess);
        t("sx", Language::AssemblerToPreprocess);

        t("c", Language::C);

        t("i", Language::CPreprocessed);

        t("C", Language::Cxx);
        t("cc", Language::Cxx);
        t("cp", Language::Cxx);
        t("cpp", Language::Cxx);
        t("CPP", Language::Cxx);
        t("cxx", Language::Cxx);
        t("c++", Language::Cxx);

        t("ii", Language::CxxPreprocessed);

        t("h", Language::GenericHeader);

        t("hh", Language::CxxHeader);
        t("H", Language::CxxHeader);
        t("hp", Language::CxxHeader);
        t("hxx", Language::CxxHeader);
        t("hpp", Language::CxxHeader);
        t("HPP", Language::CxxHeader);
        t("h++", Language::CxxHeader);
        t("tcc", Language::CxxHeader);

        t("m", Language::ObjectiveC);

        t("mi", Language::ObjectiveCPreprocessed);

        t("M", Language::ObjectiveCxx);
        t("mm", Language::ObjectiveCxx);

        t("mii", Language::ObjectiveCxxPreprocessed);

        t("cu", Language::Cuda);
        t("hip", Language::Hip);
    }

    #[test]
    fn test_language_from_file_name_none() {
        fn t(extension: &str) {
            let path_str = format!("input.{}", extension);
            let path = Path::new(&path_str);
            let actual = Language::from_file_name(path);
            let expected = None;
            assert_eq!(actual, expected);
        }

        // gcc parses file-extensions as case-sensitive
        t("Cp");
        t("Cpp");
        t("Hp");
        t("Hpp");
        t("Mm");
        t("Cu");
    }

    /// Convenience for asserting on a source fragment holding a single directive.
    fn asm_dependency(source: &str) -> Option<AsmDependency> {
        let mut dependencies = find_asm_dependencies(source.as_bytes());
        assert!(dependencies.len() <= 1, "expected at most one dependency");
        dependencies.pop()
    }

    fn embedded_file(source: &str) -> Option<String> {
        match asm_dependency(source) {
            Some(AsmDependency::Embedded(name)) => Some(String::from_utf8(name).unwrap()),
            _ => None,
        }
    }

    #[test]
    fn test_asm_dependency_plain_assembly() {
        // As written directly in a .S file.
        assert_eq!(
            embedded_file("\t.incbin \"certs/signing_key.x509\"\n"),
            Some("certs/signing_key.x509".to_string())
        );
        // Tab between the directive and its operand, as in the kernel's rmpiggy.S.
        assert_eq!(
            embedded_file("\t.incbin\t\"realmode.bin\"\n"),
            Some("realmode.bin".to_string())
        );
        // gas does not require any separator before a quoted operand.
        assert_eq!(
            embedded_file(".incbin\"blob.bin\""),
            Some("blob.bin".to_string())
        );
        // A skip/count suffix does not change which file is embedded.
        assert_eq!(
            embedded_file(".incbin \"blob.bin\",16,32\n"),
            Some("blob.bin".to_string())
        );
    }

    #[test]
    fn test_asm_dependency_include_is_source() {
        // `.include` pulls in assembly source rather than embedding bytes, so it is
        // distinguished: its contents have to be scanned for further directives.
        assert_eq!(
            asm_dependency("\t.include \"macros.s\"\n"),
            Some(AsmDependency::Source(b"macros.s".to_vec()))
        );
        assert_eq!(
            asm_dependency("\"\t.include \\\"macros.s\\\"\\n\""),
            Some(AsmDependency::Source(b"macros.s".to_vec()))
        );
        // A longer directive that merely starts with ".include".
        assert_eq!(asm_dependency(".included \"macros.s\""), None);
        // Embedding and including the same file must not hash the same way.
        assert_ne!(
            asm_dependency(".incbin \"x\"\n"),
            asm_dependency(".include \"x\"\n")
        );
    }

    #[test]
    fn test_asm_dependency_in_c_string_literal() {
        // Inline assembly, where the operand's quotes are backslash-escaped. This
        // is how the Linux kernel's kernel/configs.c embeds config_data.gz.
        assert_eq!(
            embedded_file("\"\t.incbin \\\"kernel/config_data.gz\\\"\t\\n\""),
            Some("kernel/config_data.gz".to_string())
        );
        // Whitespace spelled as an escape sequence rather than appearing literally.
        assert_eq!(
            embedded_file("\"\\t.incbin\\t\\\"blob.bin\\\"\\n\""),
            Some("blob.bin".to_string())
        );
    }

    #[test]
    fn test_asm_dependency_not_a_directive() {
        // A longer directive that merely starts with ".incbin".
        assert_eq!(asm_dependency(".incbinary \"blob.bin\""), None);
        assert_eq!(asm_dependency(".incbin_data \"blob.bin\""), None);
        // The bare word with no operand at all is not something we can attribute a
        // file to, but neither is it a directive we recognize.
        assert_eq!(asm_dependency(".incbin"), None);
    }

    #[test]
    fn test_asm_dependency_unparsable_operands() {
        let unparsable = |source| {
            assert_eq!(
                asm_dependency(source),
                Some(AsmDependency::Unparsable),
                "{source:?}"
            );
        };
        // Not a quoted string: assembled from something we cannot evaluate.
        unparsable(".incbin BLOB_PATH\n");
        unparsable(".include MACRO_PATH\n");
        // Operand split across two C string literals, which the compiler
        // concatenates but we cannot.
        unparsable("\".incbin \\\"bl\" \"ob.bin\\\"\\n\"");
        // Never terminated.
        unparsable(".incbin \"blob.bin\n");
        // Empty file name.
        unparsable(".incbin \"\"\n");
        // An escape inside the file name.
        unparsable(".incbin \"bl\\ob.bin\"\n");
        // Longer than we are willing to scan.
        let long = "x".repeat(OPERAND_MAX_LEN + 1);
        unparsable(&format!(".incbin \"{long}\"\n"));
    }

    #[test]
    fn test_asm_dependency_multiple_directives() {
        // certs/system_certificates.S embeds two files in one translation unit,
        // and both have to be accounted for.
        let source = "__module_cert_start:\n\t.incbin \"certs/signing_key.x509\"\n\
                      __module_cert_end:\n\t.incbin \"certs/x509_certificate_list\"\n\
                      \t.include \"trailer.s\"\n";
        assert_eq!(
            find_asm_dependencies(source.as_bytes()),
            vec![
                AsmDependency::Embedded(b"certs/signing_key.x509".to_vec()),
                AsmDependency::Embedded(b"certs/x509_certificate_list".to_vec()),
                AsmDependency::Source(b"trailer.s".to_vec()),
            ]
        );
    }

    #[test]
    fn test_asm_dependency_directive_name_inside_operand() {
        // The scan resumes past the operand, so a file whose own name contains a
        // directive name does not look like a second directive.
        assert_eq!(
            find_asm_dependencies(b"\t.incbin \"payload.incbin\"\n"),
            vec![AsmDependency::Embedded(b"payload.incbin".to_vec())]
        );
        assert_eq!(
            find_asm_dependencies(b"\t.include \"a.include\"\n\t.incbin \"b.bin\"\n"),
            vec![
                AsmDependency::Source(b"a.include".to_vec()),
                AsmDependency::Embedded(b"b.bin".to_vec()),
            ]
        );
    }

    #[test]
    fn test_asm_dependency_needs_a_statement_boundary() {
        // A member access only spells a directive name.
        assert!(find_asm_dependencies(b"opts.include = 1;\n").is_empty());
        assert!(find_asm_dependencies(b"x = y.incbin + 1;\n").is_empty());
        assert!(find_asm_dependencies(b"cfg->opts.incbin(path);\n").is_empty());
        assert_eq!(
            find_asm_dependencies(b"nop;.incbin \"blob.bin\"\n"),
            vec![AsmDependency::Embedded(b"blob.bin".to_vec())]
        );
        assert_eq!(
            find_asm_dependencies(b"payload:.incbin \"blob.bin\"\n"),
            vec![AsmDependency::Embedded(b"blob.bin".to_vec())]
        );
        // A directive at the very start of a C string literal, which is how inline
        // assembly is usually written.
        assert_eq!(
            find_asm_dependencies(b"__asm__(\".incbin \\\"blob.bin\\\"\");\n"),
            vec![AsmDependency::Embedded(b"blob.bin".to_vec())]
        );
    }

    #[test]
    fn test_asm_dependency_after_an_escaped_line_break() {
        // The line break in front of a directive in inline assembly is a C escape
        // sequence, whose characters are identifier characters. Every spelling of
        // it still has to reach the directive.
        for line_break in ["\\n", "\\012", "\\x0a"] {
            assert_eq!(
                embedded_file(&format!("\"nop{line_break}.incbin \\\"blob.bin\\\"\"")),
                Some("blob.bin".to_string()),
                "{line_break}"
            );
        }
    }

    #[test]
    fn test_asm_dependency_in_string_literal_stays_parsimonious() {
        // A string literal starting with a directive name is indistinguishable from
        // inline assembly at this point, so it must be reported rather than skipped.
        assert_eq!(
            asm_dependency("printf(\".include %s\\n\", path);\n"),
            Some(AsmDependency::Unparsable)
        );
    }

    #[test]
    fn test_asm_dependency_without_file_name_in_comment_is_ignored() {
        // -frewrite-includes keeps comments, and the kernel's nospec-branch.h has
        // one that spells an .include with a <...> operand. A comment reaches the
        // assembler as nothing, so it must not stop caching.
        assert!(
            find_asm_dependencies(
                b"/*\n * from C via asm(\".include <asm/nospec-branch.h>\") but no\n */\nint x;\n"
            )
            .is_empty()
        );
        assert!(find_asm_dependencies(b"int x; // .incbin BLOB_PATH\n").is_empty());
        assert!(find_asm_dependencies(b"/* .incbin A then .include B */\nint x;\n").is_empty());
        assert_eq!(
            find_asm_dependencies(b"/* .include <x> */\n\t.incbin \"blob.bin\"\n"),
            vec![AsmDependency::Embedded(b"blob.bin".to_vec())]
        );
        assert_eq!(
            find_asm_dependencies(b"\t.incbin \"blob.bin\"\n/* never closed .include <x>\n"),
            vec![AsmDependency::Embedded(b"blob.bin".to_vec())]
        );
    }

    #[test]
    fn test_asm_dependency_without_file_name_outside_comment_is_kept() {
        assert_eq!(
            find_asm_dependencies(b"/* note */\n\t.incbin BLOB_PATH\n// note\n\t.include X\n"),
            vec![AsmDependency::Unparsable, AsmDependency::Unparsable]
        );
        // Inline assembly can contain "/*" or "//" in a string, which starts no
        // comment, also after an escaped quote.
        for source in [
            &b"__asm__(\"/* x \\n.incbin BLOB_PATH\");\n"[..],
            b"__asm__(\"// x \\n.incbin BLOB_PATH\");\n",
            b"__asm__(\"\\\" /* \\n.incbin BLOB_PATH\");\n",
            // The escape skip steps over the directive's first byte, which does
            // not put it in a comment.
            b"__asm__(\"\\.incbin BLOB_PATH\");\n",
        ] {
            assert_eq!(
                find_asm_dependencies(source),
                vec![AsmDependency::Unparsable],
                "{:?}",
                String::from_utf8_lossy(source)
            );
        }
    }

    #[test]
    fn test_asm_dependency_with_file_name_is_kept_where_a_comment_seems_to_be() {
        // What looks like a comment is not always one, because a character literal or a
        // raw string defeats the string tracking, and missing the directive after
        // it would serve a stale object.
        for source in [
            &b"if (c == '\"') puts(\"/*\");\n__asm__(\".incbin \\\"blob.bin\\\"\");\n"[..],
            b"if (c == '\"') puts(\"//\"); __asm__(\".incbin \\\"blob.bin\\\"\");\n",
            b"const char *help = R\"(usage:\n  rm build/*.o\n)\";\n__asm__(\".incbin \\\"blob.bin\\\"\");\n",
            b"\tcmpb $'\", %al; .ascii \"/*\"\n\t.incbin \"blob.bin\"\n",
            b"/* .incbin \"blob.bin\" */ int x;\n",
        ] {
            assert_eq!(
                find_asm_dependencies(source),
                vec![AsmDependency::Embedded(b"blob.bin".to_vec())],
                "{:?}",
                String::from_utf8_lossy(source)
            );
        }
    }

    #[test]
    fn test_asm_dependency_absent() {
        assert!(find_asm_dependencies(b"int main(void) { return 0; }\n").is_empty());
        assert!(find_asm_dependencies(b"").is_empty());
    }

    #[test]
    fn test_process_preprocessed_file_asm_directive_disables_preprocessor_cache() {
        // Preprocessor cache mode keys on include files only and never sees the
        // preprocessed output, so it cannot account for a file named by an
        // assembler directive and has to be turned off for every form the scanner
        // recognizes.
        for source in [
            "\t.incbin \"blob.bin\"\n",
            "\t.incbin\t\"blob.bin\"\n",
            "\"\t.incbin \\\"blob.bin\\\"\t\\n\"\n",
            ".incbin BLOB_PATH\n",
            "\t.include \"macros.s\"\n",
            "\t.include\t\"macros.s\"\n",
            "\"\t.include \\\"macros.s\\\"\t\\n\"\n",
            ".include MACRO_PATH\n",
        ] {
            // Pad past the 7-byte minimum the scan loop requires.
            let mut bytes = format!("# 1 \"test.c\"\n{source}          ").into_bytes();
            let success = process_preprocessed_file(
                Path::new("test.c"),
                Path::new(""),
                &mut bytes,
                &mut HashMap::new(),
                PreprocessorCacheModeConfig {
                    use_preprocessor_cache_mode: true,
                    skip_system_headers: true,
                    ..Default::default()
                },
                std::time::SystemTime::now(),
                StandardFsAbstraction,
            )
            .unwrap();
            assert!(
                !success,
                "{source:?} should disable preprocessor cache mode"
            );
        }
    }

    #[test]
    fn test_remembered_time_macro_header_matches_on_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let header = dir.path().join("date.h");
        std::fs::write(&header, b"static const char *d = __DATE__ __TIMESTAMP__;\n").unwrap();
        let config = PreprocessorCacheModeConfig::activated();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let mut included_files = HashMap::new();
        assert!(
            remember_include_file(
                header.to_str().unwrap().as_bytes(),
                Path::new("input.c"),
                dir.path(),
                &mut included_files,
                &mut Digest::new(),
                false,
                config,
                later,
                &StandardFsAbstraction,
            )
            .unwrap()
        );
        let mut entry = PreprocessorCacheEntry::new();
        let files = included_files
            .into_iter()
            .map(|(path, digest)| (digest, path));
        entry.add_result(later, "result", files, &[], None);
        assert_eq!(
            entry.lookup_result_digest(config, None).as_deref(),
            Some("result")
        );
    }

    #[test]
    fn test_timestamp_header_whose_mtime_cannot_be_read_is_not_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let header = dir.path().join("timestamp.h");
        std::fs::write(&header, b"static const char *t = __TIMESTAMP__;\n").unwrap();
        let meta = PreprocessorFileMetadata {
            is_dir: false,
            is_file: true,
            modified: None,
            ctime_or_creation: None,
        };
        let fs_impl = TestFs {
            metadata_results: Mutex::new([(header.clone(), meta)].into_iter().collect()),
            open_results: Mutex::new(
                [(
                    header.clone(),
                    Box::new(&b"static const char *t = __TIMESTAMP__;\n"[..])
                        as Box<dyn std::io::Read>,
                )]
                .into_iter()
                .collect(),
            ),
        };
        let mut included_files = HashMap::new();
        assert!(
            !remember_include_file(
                header.to_str().unwrap().as_bytes(),
                Path::new("input.c"),
                dir.path(),
                &mut included_files,
                &mut Digest::new(),
                false,
                PreprocessorCacheModeConfig::activated(),
                std::time::SystemTime::now(),
                &fs_impl,
            )
            .unwrap()
        );
        assert!(included_files.is_empty());
    }

    #[test]
    fn test_process_preprocessed_file() {
        env_logger::builder()
            .is_test(true)
            .filter_level(log::LevelFilter::Debug)
            .try_init()
            .ok();
        let input_file = Path::new("tests/test.c");
        let path = Path::new(file!())
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        // This should be portable since the only headers present in this
        // output are system headers, which aren't interacted with
        // on the filesystem if configured.
        let path = path.join("tests/test.c.gcc-13.2.0-preproc");
        let mut bytes = std::fs::read(path).unwrap();
        let original_bytes = bytes.clone();
        let mut include_files = HashMap::new();

        let config = PreprocessorCacheModeConfig {
            use_preprocessor_cache_mode: true,
            skip_system_headers: true,
            ..Default::default()
        };
        let success = process_preprocessed_file(
            input_file,
            Path::new(""),
            &mut bytes,
            &mut include_files,
            config,
            std::time::SystemTime::now(),
            StandardFsAbstraction,
        )
        .unwrap();
        assert_eq!(&bytes, &original_bytes);
        assert!(success);
        assert_eq!(include_files.len(), 0);
    }

    #[test]
    fn test_process_preprocessed_file_disables_cache_for_compressed_offload_bundle() {
        let input_file = Path::new("tests/test.hip");
        let mut bytes = b"CCOB\0\0\0\0\n# 1karg compressed payload".to_vec();
        let original_bytes = bytes.clone();
        let mut include_files = HashMap::new();

        let config = PreprocessorCacheModeConfig {
            use_preprocessor_cache_mode: true,
            ..Default::default()
        };
        let success = process_preprocessed_file(
            input_file,
            Path::new(""),
            &mut bytes,
            &mut include_files,
            config,
            std::time::SystemTime::now(),
            PanicFs,
        )
        .unwrap();

        assert_eq!(bytes, original_bytes);
        assert!(!success);
        assert!(include_files.is_empty());
    }

    #[test]
    fn test_process_preprocessed_file_line_directive() {
        let header = PathBuf::from("tests/test.h");
        let fs_impl = TestFs {
            metadata_results: Mutex::new(
                [(
                    header.clone(),
                    PreprocessorFileMetadata {
                        is_dir: false,
                        is_file: true,
                        modified: Some(Timestamp::new(12341234, 0)),
                        ctime_or_creation: None,
                    },
                )]
                .into_iter()
                .collect(),
            ),
            open_results: Mutex::new(
                [(
                    header.clone(),
                    Box::new(&b"contents"[..]) as Box<dyn std::io::Read>,
                )]
                .into_iter()
                .collect(),
            ),
        };
        let mut bytes = br#"#line 1 "tests/test.h"
int value;
"#
        .to_vec();
        let mut include_files = HashMap::new();

        let success = process_preprocessed_file(
            Path::new("tests/test.c"),
            Path::new(""),
            &mut bytes,
            &mut include_files,
            PreprocessorCacheModeConfig::activated(),
            std::time::SystemTime::now(),
            fs_impl,
        )
        .unwrap();

        assert!(success);
        assert_eq!(
            include_files.get(&header).map(String::as_str),
            Some("a93900c371d997927c5bc568ea538bed59ae5c960021dcfe7b0b369da5267528")
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_process_preprocessed_file_msvc_line_markers() {
        // As cl.exe -E writes a header included with quotes, and clang-cl -E one in the
        // working directory.
        let absolute = PathBuf::from(r"D:\t\src\foo.h");
        let relative = PathBuf::from("bar.h");
        let meta = PreprocessorFileMetadata {
            is_dir: false,
            is_file: true,
            modified: Some(Timestamp::new(12341234, 0)),
            ctime_or_creation: None,
        };
        let fs_impl = TestFs {
            metadata_results: Mutex::new(
                [(absolute.clone(), meta.clone()), (relative.clone(), meta)]
                    .into_iter()
                    .collect(),
            ),
            open_results: Mutex::new(
                [
                    (
                        absolute.clone(),
                        Box::new(&b"int foo;"[..]) as Box<dyn std::io::Read>,
                    ),
                    (
                        relative.clone(),
                        Box::new(&b"int bar;"[..]) as Box<dyn std::io::Read>,
                    ),
                ]
                .into_iter()
                .collect(),
            ),
        };
        let mut bytes = br#"#line 1 "src\\main.c"
#line 1 "D:\\t\\src\\foo.h"
int foo;
# 1 ".\\bar.h"
int bar;
"#
        .to_vec();
        let mut include_files = HashMap::new();

        let success = process_preprocessed_file(
            Path::new(r"src\main.c"),
            Path::new(""),
            &mut bytes,
            &mut include_files,
            PreprocessorCacheModeConfig::activated(),
            std::time::SystemTime::now(),
            fs_impl,
        )
        .unwrap();

        assert!(success);
        assert_eq!(include_files.len(), 2);
        assert!(include_files.contains_key(&absolute));
        assert!(include_files.contains_key(&relative));
    }

    /// A filesystem interface that only panics to test that we don't access it.
    struct PanicFs;

    impl PreprocessorFSAbstraction for PanicFs {
        fn metadata(&self, path: impl AsRef<Path>) -> io::Result<PreprocessorFileMetadata> {
            panic!("called metadata at {}", path.as_ref().display());
        }

        fn open(&self, path: impl AsRef<Path>) -> io::Result<Box<dyn std::io::Read>> {
            panic!("called open at {}", path.as_ref().display());
        }
    }

    /// A filesystem interface that gives back expected values.
    struct TestFs {
        metadata_results: Mutex<VecDeque<(PathBuf, PreprocessorFileMetadata)>>,
        open_results: Mutex<VecDeque<(PathBuf, Box<dyn std::io::Read>)>>,
    }

    impl PreprocessorFSAbstraction for TestFs {
        fn metadata(&self, path: impl AsRef<Path>) -> io::Result<PreprocessorFileMetadata> {
            let (expected_path, meta) = self
                .metadata_results
                .lock()
                .unwrap()
                .pop_front()
                .expect("not enough 'metadata' results");
            assert_eq!(expected_path, path.as_ref(), "{}", path.as_ref().display());
            Ok(meta)
        }

        fn open(&self, path: impl AsRef<Path>) -> io::Result<Box<dyn std::io::Read>> {
            let (expected_path, impls_read) = self
                .open_results
                .lock()
                .unwrap()
                .pop_front()
                .expect("not enough 'open' results");
            assert_eq!(expected_path, path.as_ref(), "{}", path.as_ref().display());
            Ok(impls_read)
        }
    }

    // Short-circuit the parameters we don't need to change during tests
    fn do_single_preprocessor_line_call(
        line: &[u8],
        include_files: &mut HashMap<PathBuf, String>,
        fs_impl: &impl PreprocessorFSAbstraction,
        skip_system_headers: bool,
    ) -> PreprocessedLineAction {
        let input_file = Path::new("tests/test.c");

        let config = PreprocessorCacheModeConfig {
            use_preprocessor_cache_mode: true,
            skip_system_headers,
            ..Default::default()
        };

        let mut bytes = line.to_vec();
        let total_len = bytes.len();
        process_preprocessor_line(
            input_file,
            Path::new(""),
            include_files,
            config,
            std::time::SystemTime::now(),
            &mut bytes,
            0,
            0,
            &mut Digest::new(),
            total_len,
            &mut HashMap::new(),
            fs_impl,
        )
        .unwrap()
    }

    /// Test cases where we don't access the filesystem
    #[test]
    fn test_process_preprocessor_line_simple() {
        env_logger::builder()
            .is_test(true)
            .filter_level(log::LevelFilter::Debug)
            .try_init()
            .ok();

        let mut include_files = HashMap::new();
        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 0 "tests/test.c""#,
                &mut include_files,
                &PanicFs,
                true,
            ),
            ControlFlow::Continue((20, 20)),
        );
        assert_eq!(include_files.len(), 0);

        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 0 "<built-in>""#,
                &mut include_files,
                &PanicFs,
                true,
            ),
            ControlFlow::Continue((18, 18)),
        );
        assert_eq!(include_files.len(), 0);

        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 0 "<command-line>""#,
                &mut include_files,
                &PanicFs,
                true,
            ),
            ControlFlow::Continue((22, 22)),
        );
        assert_eq!(include_files.len(), 0);

        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 0 "<command-line>" 2"#,
                &mut include_files,
                &PanicFs,
                true,
            ),
            ControlFlow::Continue((22, 22)),
        );
        assert_eq!(include_files.len(), 0);

        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 1 "tests/test.c""#,
                &mut include_files,
                &PanicFs,
                true,
            ),
            ControlFlow::Continue((20, 20)),
        );
        assert_eq!(include_files.len(), 0);

        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 1 "/usr/include/stdc-predef.h" 1 3 4"#,
                &mut include_files,
                &PanicFs,
                true,
            ),
            ControlFlow::Continue((34, 34)),
        );
        assert_eq!(include_files.len(), 0);
    }

    /// Test cases where we test our tests...
    #[test]
    fn test_test_helpers() {
        env_logger::builder()
            .is_test(true)
            .filter_level(log::LevelFilter::Debug)
            .try_init()
            .ok();

        // Test PanicFs
        let res = std::panic::catch_unwind(|| {
            let mut include_files = HashMap::new();
            assert_eq!(
                do_single_preprocessor_line_call(
                    br#"// # 1 "/usr/include/stdc-predef.h" 1 3 4"#,
                    &mut include_files,
                    &PanicFs,
                    false,
                ),
                ControlFlow::Continue((34, 34)),
            );
        });
        assert_eq!(
            res.unwrap_err().downcast_ref::<String>().unwrap(),
            "called metadata at /usr/include/stdc-predef.h"
        );

        // Test TestFs's safeguard
        let res = std::panic::catch_unwind(|| {
            let mut include_files = HashMap::new();
            let fs_impl = TestFs {
                metadata_results: Mutex::new(VecDeque::new()),
                open_results: Mutex::new(VecDeque::new()),
            };
            assert_eq!(
                do_single_preprocessor_line_call(
                    br#"// # 33 "/usr/include/x86_64-linux-gnu/bits/libc-header-start.h" 3 4"#,
                    &mut include_files,
                    &fs_impl,
                    false,
                ),
                ControlFlow::Continue((34, 34)),
            );
        });
        assert_eq!(
            res.unwrap_err().downcast_ref::<String>().unwrap(),
            "not enough 'metadata' results"
        );
    }

    /// Test cases where we test filesystem access
    #[test]
    fn test_process_preprocessor_line_fs_access() {
        env_logger::builder()
            .is_test(true)
            .filter_level(log::LevelFilter::Debug)
            .try_init()
            .ok();

        // Test "too new" include file
        let mut include_files = HashMap::new();
        let fs_impl = TestFs {
            metadata_results: Mutex::new(
                [(
                    PathBuf::from("/usr/include/x86_64-linux-gnu/bits/libc-header-start.h"),
                    PreprocessorFileMetadata {
                        is_dir: false,
                        is_file: true,
                        modified: Some(Timestamp::new(i64::MAX - 1, 0)),
                        ctime_or_creation: None,
                    },
                )]
                .into_iter()
                .collect(),
            ),
            open_results: Mutex::new(VecDeque::new()),
        };
        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 33 "/usr/include/x86_64-linux-gnu/bits/libc-header-start.h" 3 4"#,
                &mut include_files,
                &fs_impl,
                false,
            ),
            // preprocessor cache mode is disabled
            ControlFlow::Break((63, 9, false)),
        );

        // Test invalid include file is actually a dir
        let mut include_files = HashMap::new();
        let fs_impl = TestFs {
            metadata_results: Mutex::new(
                [(
                    PathBuf::from("/usr/include/x86_64-linux-gnu/bits/libc-header-start.h"),
                    PreprocessorFileMetadata {
                        is_dir: true,
                        is_file: false,
                        modified: Some(Timestamp::new(12341234, 0)),
                        ctime_or_creation: None,
                    },
                )]
                .into_iter()
                .collect(),
            ),
            open_results: Mutex::new(VecDeque::new()),
        };
        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 33 "/usr/include/x86_64-linux-gnu/bits/libc-header-start.h" 3 4"#,
                &mut include_files,
                &fs_impl,
                false,
            ),
            // preprocessor cache mode is *not* disabled,
            ControlFlow::Continue((63, 63)),
        );
        assert_eq!(include_files.len(), 0);

        // Test correct include file
        let mut include_files = HashMap::new();
        let fs_impl = TestFs {
            metadata_results: Mutex::new(
                [(
                    PathBuf::from("/usr/include/x86_64-linux-gnu/bits/libc-header-start.h"),
                    PreprocessorFileMetadata {
                        is_dir: false,
                        is_file: true,
                        modified: Some(Timestamp::new(12341234, 0)),
                        ctime_or_creation: None,
                    },
                )]
                .into_iter()
                .collect(),
            ),
            open_results: Mutex::new(
                [(
                    PathBuf::from("/usr/include/x86_64-linux-gnu/bits/libc-header-start.h"),
                    Box::new(&b"contents"[..]) as Box<dyn std::io::Read>,
                )]
                .into_iter()
                .collect(),
            ),
        };
        assert_eq!(
            do_single_preprocessor_line_call(
                br#"// # 33 "/usr/include/x86_64-linux-gnu/bits/libc-header-start.h" 3 4"#,
                &mut include_files,
                &fs_impl,
                false,
            ),
            ControlFlow::Continue((63, 63)),
        );
        assert_eq!(include_files.len(), 1);
        assert_eq!(
            include_files
                .get(Path::new(
                    "/usr/include/x86_64-linux-gnu/bits/libc-header-start.h",
                ))
                .unwrap(),
            // hash of `b"contents"`
            "a93900c371d997927c5bc568ea538bed59ae5c960021dcfe7b0b369da5267528",
        );
    }
}
