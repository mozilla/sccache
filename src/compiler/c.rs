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
    comparable_dir, compilation_tree_root, normalize_include_path,
    preprocessor_cache_entry_hash_key, time_macro_adjusted_digest,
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
    hash_all, strip_basedirs, strip_basedirs_from_arg,
};
use crate::{compiler::DirectCacheType, errors::*};
use async_trait::async_trait;
use fs_err as fs;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::hash::Hash;
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, LazyLock};

use super::CacheControl;
use super::depend_mode::{Checkout, DependMode};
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
    /// The precompiled header that an MSVC compilation uses or, if it is one of the
    /// outputs, creates. Only depend mode can cache either: what the preprocessor
    /// prints shows neither the macros in it nor that it is used.
    pub msvc_pch: Option<PathBuf>,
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
    /// Digests of the `extra_hash_files`.
    async fn extra_hashes(
        &self,
        parsed_args: &ParsedArguments,
        pool: &tokio::runtime::Handle,
    ) -> Result<Vec<String>> {
        hash_all(&parsed_args.extra_hash_files, pool).await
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
    /// Where the compiler looks for headers, if the arguments alone do not show it.
    fn include_paths(
        &self,
        _parsed_args: &ParsedArguments,
        _env_vars: &[(OsString, OsString)],
    ) -> Vec<PathBuf> {
        vec![]
    }
    /// If depend mode is on for this compile, the argument that makes it report what
    /// it includes, and the file it writes that to.
    fn depend_mode_arg(
        &self,
        _parsed_args: &ParsedArguments,
        _env_vars: &[(OsString, OsString)],
        _cwd: &Path,
    ) -> Option<(OsString, PathBuf)> {
        None
    }
    /// The files named in the `report` of a compile. An error if it depends on more.
    fn included_files(
        &self,
        _report: &Path,
        _parsed_args: &ParsedArguments,
        _config: PreprocessorCacheModeConfig,
    ) -> Result<Vec<PathBuf>> {
        bail!("depend mode is not supported")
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
        let out_pretty: &str = &self.parsed_args.output_pretty();

        let extra_hashes = self.compiler.extra_hashes(&self.parsed_args, pool).await?;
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
            debug!("[{out_pretty}]: Cannot use preprocessor cache because of {arg:?}");
        }

        let needs_preprocessing = self.parsed_args.language.needs_c_preprocessing();

        let use_preprocessor_cache_mode = if needs_preprocessing {
            if !preprocessor_cache_mode_config.use_preprocessor_cache_mode {
                debug!("[{out_pretty}]: Preprocessor cache mode is off in the configuration");
            }
            let can_use_preprocessor_cache_mode = preprocessor_cache_mode_config
                .use_preprocessor_cache_mode
                && !too_hard_for_preprocessor_cache_mode;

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
                debug!("[{out_pretty}]: Disabling preprocessor cache because SCCACHE_DIRECT=false");
            }

            use_preprocessor_cache_mode
        } else {
            debug!(
                "[{}]: Disabling preprocessor cache because {} language doesn't need C preprocessing",
                out_pretty,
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

        let include_paths = self.compiler.include_paths(&self.parsed_args, &env_vars);
        let direct_key = |basedirs: &[Vec<u8>], hashed_cwd, root: Option<&Path>, contents_root| {
            let mut extra_hashes = extra_hashes.clone();
            if !include_paths.is_empty() {
                extra_hashes.push(include_paths_digest(&include_paths, &cwd, root));
            }
            extra_hashes.push(invocation_digest(&self.parsed_args.input, hashed_cwd, root));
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
                basedirs,
                uses_git_root,
                contents_root,
            )
        };

        // A compiler binary may be a symlink to another and so has the same digest, but that means
        // the toolchain will not contain the correct path to invoke the compiler! Add the compiler
        // executable path to try and prevent this
        let weak_toolchain_key = format!(
            "{}-{}",
            self.executable.to_string_lossy(),
            self.executable_digest
        );

        let depend_mode_arg = if needs_preprocessing
            // The build server is sent preprocessed source.
            && (!may_dist || self.parsed_args.msvc_pch.is_some())
        {
            self.compiler
                .depend_mode_arg(&self.parsed_args, &env_vars, &cwd)
        } else {
            None
        };
        // `#pragma once` in a .pch is about the headers of the checkout that made it.
        let checkout_root =
            if depend_mode_arg.is_none() || self.parsed_args.outputs.contains_key("pch") {
                None
            } else {
                entry_root.clone()
            };
        let checkout_basedir = checkout_root.as_deref().map(comparable_dir).transpose()?;
        let checkout = checkout_root
            .clone()
            .map(|root| Checkout::new(root, &include_paths, &cwd));

        if let Some((arg, report)) = depend_mode_arg
            && let Some(key) = direct_key(
                checkout_basedir.as_slice(),
                Some(&*cwd),
                checkout_root.as_deref(),
                checkout_root.as_deref(),
            )?
            // Not cached then.
            .or_else(|| self.parsed_args.msvc_pch.is_some().then(String::new))
        {
            let mut depend_mode = DependMode {
                storage,
                config: preprocessor_cache_mode_config,
                start_of_compilation,
                cwd: cwd.clone(),
                inputs: [
                    &[absolute_input_path.clone().into_owned()],
                    &*self.parsed_args.extra_hash_files,
                ]
                .concat(),
                checkout,
                report: tempfile::TempPath::try_from_path(cwd.join(report))?,
                key,
                known: None,
            };
            let key = if cache_control == CacheControl::ForceNoCache {
                None
            } else {
                // A recache needs it too, to store its result where lookups now end.
                depend_mode.find_key(pool).await.unwrap_or_else(|e| {
                    debug!("[{out_pretty}]: Failed to look up the included files: {e:#}");
                    None
                })
            };
            let mut parsed_args = self.parsed_args.clone();
            parsed_args.unhashed_args.push(arg);
            let (compiler, args) = (self.compiler.clone(), self.parsed_args.clone());
            return Ok(HashResult {
                direct_cache_type: match (cache_control, &key) {
                    (CacheControl::Default, Some(_)) => DirectCacheType::Hit,
                    (CacheControl::Default, None) => DirectCacheType::Miss,
                    _ => DirectCacheType::NotAttempted,
                },
                key: key.unwrap_or_default(),
                deferred_key: Some(Box::pin(depend_mode.resolve(
                    move |report| {
                        compiler.included_files(report, &args, preprocessor_cache_mode_config)
                    },
                    pool.clone(),
                ))),
                compilation: Box::new(CCompilation {
                    parsed_args,
                    is_locally_preprocessed: false,
                    preprocessor_stderr: Vec::new(),
                    #[cfg(feature = "dist-client")]
                    preprocessed_input: PREPROCESSING_SKIPPED_COMPILE_POISON.to_vec(),
                    executable: self.executable.clone(),
                    compiler: self.compiler.clone(),
                    cwd,
                    env_vars,
                    tree_root: checkout_root,
                }),
                weak_toolchain_key,
            });
        }

        let mut preprocessor_key = if use_preprocessor_cache_mode {
            let hashed_cwd = preprocessor_cache_mode_config
                .hash_working_directory
                .then_some(&*cwd);
            direct_key(&direct_basedirs, hashed_cwd, entry_root.as_deref(), None)?
        } else {
            None
        };
        if use_preprocessor_cache_mode && preprocessor_key.is_none() {
            debug!(
                "[{out_pretty}]: Disabling preprocessor cache because of a time macro in the input file"
            );
        }

        let direct_attempted = preprocessor_key.is_some() && cache_control == CacheControl::Default;

        let (preprocessor_output, preprocessor_stderr, include_files) = if needs_preprocessing {
            if let Some(preprocessor_key) = &preprocessor_key
                && cache_control == CacheControl::Default
                && let Some(mut seekable) = storage
                    .get_preprocessor_cache_entry(preprocessor_key)
                    .await?
                && let Some(preprocessor_cache_entry) =
                    read_preprocessor_cache_entry(&mut seekable, preprocessor_key, out_pretty)
            {
                let hit = preprocessor_cache_entry
                    .lookup_result_digest(preprocessor_cache_mode_config, entry_root.as_deref());

                if let Some(key) = hit {
                    debug!("[{out_pretty}]: Preprocessor cache hit: {preprocessor_key}");
                    return Ok(HashResult {
                        key,
                        deferred_key: None,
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
                    debug!(
                        "[{out_pretty}]: Preprocessor cache miss: {preprocessor_key}, no result matches the include files"
                    );
                }
            } else if direct_attempted && let Some(preprocessor_key) = &preprocessor_key {
                debug!(
                    "[{out_pretty}]: Preprocessor cache miss: {preprocessor_key}, no usable entry"
                );
            } else if preprocessor_key.is_some() {
                debug!(
                    "[{out_pretty}]: Skipping the preprocessor cache lookup because of {cache_control:?}"
                );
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
                    entry_root.as_deref(),
                    StandardFsAbstraction,
                )? {
                    debug!("[{out_pretty}]: Disabling preprocessor cache mode");
                    preprocessor_key = None;
                }
            }

            trace!(
                "[{}]: Preprocessor output is {} bytes",
                out_pretty,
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
                debug!("[{out_pretty}]: Failed to update preprocessor cache: {e}");
            }
        }

        Ok(HashResult {
            key,
            deferred_key: None,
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
        // As for gcc in the statistics.
        match self.parsed_args.language {
            Language::C if self.parsed_args.outputs.contains_key("pch") => Language::CHeader,
            Language::Cxx if self.parsed_args.outputs.contains_key("pch") => Language::CxxHeader,
            language => language,
        }
    }
}

/// A preprocessor cache entry only checks the headers that a compile opened. Those can
/// be unchanged while the compiler now finds others, because one of `paths` is another
/// directory or exists by now. Only `basedir`, the one of the compile, is left out, as
/// an entry does not look for headers in the others.
fn include_paths_digest(paths: &[PathBuf], cwd: &Path, basedir: Option<&Path>) -> String {
    let mut m = Digest::new();
    for path in paths {
        let path = cwd.join(path);
        let normalized = normalize_path(&path);
        let name = basedir
            .and_then(|basedir| strip_dir(&normalized, basedir))
            .unwrap_or(&normalized);
        m.delimiter(b"include_path");
        m.update(name.as_os_str().as_encoded_bytes());
        m.update(&[path.exists() as u8]);
    }
    m.finish()
}

/// `__FILE__`, the debug information and relative include directories depend on how `input`
/// is written and on `cwd`. Only `tree_root` is left out of them: a working directory in
/// another basedir, like a build directory, has other headers.
fn invocation_digest(input: &Path, cwd: Option<&Path>, tree_root: Option<&Path>) -> String {
    let mut m = Digest::new();
    for path in std::iter::once(input).chain(cwd) {
        let path = tree_root
            .and_then(|root| path.strip_prefix(root).ok())
            .unwrap_or(path);
        m.delimiter(b"path");
        m.update(path.as_os_str().as_encoded_bytes());
    }
    m.finish()
}

/// `path` relative to `dir`, if it is in there.
pub(super) fn strip_dir<'a>(path: &'a Path, dir: &Path) -> Option<&'a Path> {
    let mut components = path.components();
    for expected in dir.components() {
        let (component, expected) = (components.next()?.as_os_str(), expected.as_os_str());
        let is_same = if cfg!(windows) {
            component.eq_ignore_ascii_case(expected)
        } else {
            component == expected
        };
        if !is_same {
            return None;
        }
    }
    Some(components.as_path())
}

const PRAGMA_GCC_PCH_PREPROCESS: &[u8] = b"pragma GCC pch_preprocess";
const HASH_31_COMMAND_LINE_NEWLINE: &[u8] = b"# 31 \"<command-line>\"\n";
const HASH_32_COMMAND_LINE_2_NEWLINE: &[u8] = b"# 32 \"<command-line>\" 2\n";
const INCBIN_DIRECTIVE: &[u8] = b".incbin";
const COMPRESSED_CLANG_OFFLOAD_BUNDLE_MAGIC: &[u8] = b"CCOB";

/// An entry that cannot be read, such as one truncated by a crash, is a miss
/// rather than a failed compilation: the miss path overwrites it.
fn read_preprocessor_cache_entry(
    mut entry: impl io::Read,
    key: &str,
    out_pretty: &str,
) -> Option<PreprocessorCacheEntry> {
    let mut buf = vec![];
    let result = entry
        .read_to_end(&mut buf)
        .map_err(Into::into)
        .and_then(|_| PreprocessorCacheEntry::read(&buf));
    match result {
        Ok(entry) => Some(entry),
        Err(e) => {
            debug!("[{out_pretty}]: Ignoring unreadable preprocessor cache entry {key}: {e}");
            None
        }
    }
}

/// Remember the include files in the preprocessor output if it can be cached.
/// Returns `false` if preprocessor cache mode should be disabled.
#[allow(clippy::too_many_arguments)]
fn process_preprocessed_file(
    input_file: &Path,
    cwd: &Path,
    bytes: &mut [u8],
    included_files: &mut HashMap<PathBuf, String>,
    config: PreprocessorCacheModeConfig,
    time_of_compilation: std::time::SystemTime,
    tree_root: Option<&Path>,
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
                tree_root,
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
        } else if slice
            .strip_prefix(INCBIN_DIRECTIVE)
            .filter(|slice| {
                slice.starts_with(b"\"") || slice.starts_with(b" \"") || slice.starts_with(b" \\\"")
            })
            .is_some()
        {
            // An assembler .inc bin (without the space) statement, which could be
            // part of inline assembly, refers to an external file. If the file
            // changes, the hash should change as well, but finding out what file to
            // hash is too hard for sccache, so just bail out.
            debug!("Found potential unsupported .inc bin directive in source code");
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
    tree_root: Option<&Path>,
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
    // The compilers escape quotes, backslashes and newlines in the name, so an
    // unescaped newline means this was not a line marker.
    while start < total_len && bytes[start] != b'"' && bytes[start] != b'\n' {
        if bytes[start] == b'\\' && bytes.get(start + 1).is_some_and(|&b| b != b'\n') {
            start += 1;
        }
        start += 1;
    }
    if start >= total_len || bytes[start] == b'\n' {
        return Ok(ControlFlow::Break((start, hash_start, true)));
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
        let unescaped = unescape_line_marker_path(include_path);
        let path_buf = match fs_impl.decode_path(&unescaped) {
            Ok(path) => path,
            Err(e) => {
                debug!("Failed to decode include path: {e}");
                return Ok(ControlFlow::Break((start, hash_start, false)));
            }
        };
        let normalized = normalize_include_path(&path_buf, tree_root)?;
        if normalized == path_buf && matches!(unescaped, Cow::Borrowed(_)) {
            // `None` is a marker that unescaping and normalization changed nothing
            normalized_include_paths.insert(include_path.to_owned(), None);
            include_path
        } else {
            let mut encoded = Vec::with_capacity(unescaped.len());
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

/// Undo the escaping that GCC and Clang apply to the file name in a line
/// marker: `\\`, `\"`, `\n`, `\t` and three-digit octal bytes (Clang writes
/// non-ASCII bytes that way). Anything else is left as it is.
fn unescape_line_marker_path(path: &[u8]) -> Cow<'_, [u8]> {
    if !path.contains(&b'\\') {
        return Cow::Borrowed(path);
    }
    let mut out = Vec::with_capacity(path.len());
    let mut rest = path;
    while let Some(&first) = rest.first() {
        let (byte, used) = match rest {
            [b'\\', c @ (b'\\' | b'"'), ..] => (*c, 2),
            [b'\\', b'n', ..] => (b'\n', 2),
            [b'\\', b't', ..] => (b'\t', 2),
            [
                b'\\',
                d0 @ b'0'..=b'3',
                d1 @ b'0'..=b'7',
                d2 @ b'0'..=b'7',
                ..,
            ] => (((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0'), 4),
            _ => (first, 1),
        };
        out.push(byte);
        rest = &rest[used..];
    }
    Cow::Owned(out)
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
pub(super) struct PreprocessorFileMetadata {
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

    fn decode_path(&self, bytes: &[u8]) -> io::Result<PathBuf> {
        decode_path(bytes)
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
pub(super) fn include_is_too_new(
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
pub const CACHE_VERSION: &[u8] = b"16";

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

    #[test]
    fn test_invocation_digest() {
        let [a, b] = ["a", "b"].map(|name| std::env::temp_dir().join(name));
        let build = a.join("build");
        let digest =
            |input: &Path, cwd: &Path, root: &Path| invocation_digest(input, Some(cwd), Some(root));
        // The same command in two checkouts.
        assert_eq!(
            digest(&a.join("x.c"), &a, &a),
            digest(&b.join("x.c"), &b, &b)
        );
        let in_a = digest(&a.join("x.c"), &build, &a);
        assert_eq!(in_a, digest(&b.join("x.c"), &b.join("build"), &b));

        assert_ne!(in_a, digest(&a.join("x.c"), &a, &a));
        assert_ne!(
            digest(&a.join("x.c"), &b, &a),
            digest(&a.join("x.c"), &a, &a)
        );
        assert_ne!(in_a, digest(Path::new("../x.c"), &build, &a));
        let without_cwd = invocation_digest(Path::new("x.c"), None, None);
        assert_ne!(without_cwd, invocation_digest(&a.join("x.c"), None, None));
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
        let result_key = Digest::reader_sync(&b"result"[..]).unwrap();
        entry.add_result(later, &result_key, files, &[], None);
        assert_eq!(
            entry.lookup_result_digest(config, None).as_deref(),
            Some(result_key.as_str())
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
    fn test_include_paths_digest() {
        let dir = tempfile::tempdir().unwrap();
        // Not all code pages have the letter.
        let trees = ["a/\u{17c}", "b/\u{17c}"].map(|tree| dir.path().join(tree));
        let digest = |path: &str, tree: &Path| {
            include_paths_digest(&[tree.join(path)], Path::new(""), Some(tree))
        };
        let [a, b] = &trees;
        for path in ["inc", ".", "src/../inc"] {
            assert_eq!(digest(path, a), digest(path, b), "{path}");
        }
        let from_cwd = include_paths_digest(&["inc".into()], a, Some(a));
        assert_eq!(from_cwd, digest("inc", a));
        assert_ne!(from_cwd, include_paths_digest(&["inc".into()], b, None));
        assert_ne!(digest("inc", a), digest("other", a));
        // Next to the checkouts, which can have different headers there.
        assert_ne!(digest("../inc", a), digest("../inc", b));

        let missing = digest("inc", a);
        std::fs::create_dir_all(a.join("inc")).unwrap();
        assert_ne!(digest("inc", a), missing);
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
            None,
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
            None,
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
            None,
            fs_impl,
        )
        .unwrap();

        assert!(success);
        assert_eq!(
            include_files.get(&header).map(String::as_str),
            Some("a93900c371d997927c5bc568ea538bed59ae5c960021dcfe7b0b369da5267528")
        );
    }

    /// A filesystem where each of `paths` is a regular file with some contents.
    fn fs_with_files(paths: &[PathBuf]) -> TestFs {
        let meta = PreprocessorFileMetadata {
            is_dir: false,
            is_file: true,
            modified: Some(Timestamp::new(12341234, 0)),
            ctime_or_creation: None,
        };
        TestFs {
            metadata_results: Mutex::new(paths.iter().map(|p| (p.clone(), meta.clone())).collect()),
            open_results: Mutex::new(
                paths
                    .iter()
                    .map(|p| {
                        (
                            p.clone(),
                            Box::new(&b"contents"[..]) as Box<dyn std::io::Read>,
                        )
                    })
                    .collect(),
            ),
        }
    }

    fn process_with_fs(
        input: &[u8],
        include_files: &mut HashMap<PathBuf, String>,
        fs_impl: impl PreprocessorFSAbstraction,
    ) -> bool {
        let mut bytes = input.to_vec();
        process_preprocessed_file(
            Path::new("tests/test.c"),
            Path::new(""),
            &mut bytes,
            include_files,
            PreprocessorCacheModeConfig::activated(),
            std::time::SystemTime::now(),
            None,
            fs_impl,
        )
        .unwrap()
    }

    #[test]
    fn test_unescape_line_marker_path() {
        let check = |input: &[u8], expected: &[u8]| {
            assert_eq!(
                unescape_line_marker_path(input).as_ref(),
                expected,
                "{}",
                String::from_utf8_lossy(input)
            );
        };
        check(b"plain/path.h", b"plain/path.h");
        check(br"pol\303\255tica.h", "pol\u{ed}tica.h".as_bytes());
        check(br"\377\376", &[0xff, 0xfe]);
        check(br"a\\b", br"a\b");
        check(br#"a\"b"#, br#"a"b"#);
        check(br"a\nb", b"a\nb");
        check(br"a\tb", b"a\tb");
        // Not valid escapes: kept as they are.
        check(br"a\qb", br"a\qb");
        check(br"a\400", br"a\400");
        check(br"a\38b", br"a\38b");
        check(br"a\30", br"a\30");
        check(br"a\", br"a\");
        // An escaped backslash must not start another escape.
        check(br"a\\303", br"a\303");
        assert!(matches!(
            unescape_line_marker_path(b"plain/path.h"),
            Cow::Borrowed(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_process_preprocessor_line_octal_escapes() {
        let header = PathBuf::from("pol\u{ed}tica.h");
        let fs_impl = fs_with_files(std::slice::from_ref(&header));
        let mut include_files = HashMap::new();
        assert!(matches!(
            do_single_preprocessor_line_call(
                br#"# 1 "./pol\303\255tica.h""#,
                &mut include_files,
                &fs_impl,
                false,
            ),
            ControlFlow::Continue(_)
        ));
        assert!(include_files.contains_key(&header), "{include_files:?}");
    }

    #[cfg(unix)]
    #[test]
    fn test_process_preprocessor_line_escaped_backslash_and_quote() {
        for (line, name) in [
            (&br#"# 1 "a\\b.h""#[..], r"a\b.h"),
            (&br#"# 1 "a\"b.h" 1"#[..], r#"a"b.h"#),
            (&br#"# 1 "dir\"/\\x.h""#[..], r#"dir"/\x.h"#),
            (&br#"# 1 "a\tb.h""#[..], "a\tb.h"),
        ] {
            let header = PathBuf::from(name);
            let fs_impl = fs_with_files(std::slice::from_ref(&header));
            let mut include_files = HashMap::new();
            assert!(matches!(
                do_single_preprocessor_line_call(line, &mut include_files, &fs_impl, false),
                ControlFlow::Continue(_)
            ));
            assert!(
                include_files.contains_key(&header),
                "{name}: {include_files:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_process_preprocessor_line_invalid_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let header = PathBuf::from(OsStr::from_bytes(b"\xff\xfe.h"));
        let fs_impl = fs_with_files(std::slice::from_ref(&header));
        let mut include_files = HashMap::new();
        assert!(process_with_fs(
            b"# 1 \"\\377\\376.h\"\nint a;\n# 1 \"\xff\xfe.h\"\n",
            &mut include_files,
            fs_impl,
        ));
        assert!(include_files.contains_key(&header), "{include_files:?}");
    }

    #[cfg(unix)]
    #[test]
    fn test_process_preprocessed_file_repeated_escaped_header() {
        // The second marker takes the cached path. If that were still the
        // escaped one, it would look the header up under that name.
        let header = PathBuf::from("pol\u{ed}tica.h");
        let fs_impl = fs_with_files(std::slice::from_ref(&header));
        let mut include_files = HashMap::new();
        assert!(process_with_fs(
            b"# 1 \"pol\\303\\255tica.h\"\nint a;\n# 2 \"pol\\303\\255tica.h\"\nint b;\n",
            &mut include_files,
            fs_impl,
        ));
        assert_eq!(include_files.len(), 1);
        assert!(include_files.contains_key(&header), "{include_files:?}");
    }

    #[test]
    fn test_process_preprocessed_file_unterminated_name_is_not_a_marker() {
        // The last line of a C++ raw string: it has a quote but no name.
        let header = PathBuf::from("tests/test.h");
        let fs_impl = fs_with_files(std::slice::from_ref(&header));
        let mut include_files = HashMap::new();
        assert!(process_with_fs(
            b"# 1 \"tests/test.c\"\nconst char *s = R\"(\n# 1 )\";\n# 1 \"tests/test.h\" 1\nint x;\n",
            &mut include_files,
            fs_impl,
        ));
        assert_eq!(include_files.len(), 1);
        assert!(include_files.contains_key(&header), "{include_files:?}");
    }

    #[test]
    fn test_process_preprocessed_file_unterminated_name_at_end() {
        for input in [
            &b"int x;\n# 1 \"tests/never-closed.h"[..],
            b"int x;\n# 1 \"tests/never-closed.h\\",
            b"int x;\n# 1 \"tests/never-closed.h\\\n",
            b"int x;\n# 1 \"tests/never-closed.h\n",
        ] {
            let mut include_files = HashMap::new();
            assert!(
                process_with_fs(input, &mut include_files, PanicFs),
                "{}",
                String::from_utf8_lossy(input)
            );
            assert!(include_files.is_empty());
        }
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
            None,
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
            None,
            fs_impl,
        )
        .unwrap()
    }

    #[test]
    fn test_undecodable_line_marker_disables_preprocessor_cache() {
        // On Windows a name may not be valid in the OEM code page.
        struct UndecodableFs;
        impl PreprocessorFSAbstraction for UndecodableFs {
            fn decode_path(&self, _bytes: &[u8]) -> io::Result<PathBuf> {
                Err(io::ErrorKind::InvalidData.into())
            }
        }
        let mut include_files = HashMap::new();
        assert!(!process_with_fs(
            b"# 1 \"header.h\" 1\nint x;\n",
            &mut include_files,
            UndecodableFs,
        ));
        assert!(include_files.is_empty());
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
