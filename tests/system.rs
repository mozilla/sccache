// System tests for compiling C code.
//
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

#![deny(rust_2018_idioms)]
#![allow(dead_code, unused_imports)]

#[macro_use]
extern crate log;
use crate::harness::{
    get_stats, prune_command, sccache_client_cfg, sccache_command, start_local_daemon,
    stop_local_daemon, write_json_cfg, write_source, zero_stats,
};
use assert_cmd::prelude::*;
use fs::File;
use fs_err as fs;
use log::Level::Trace;
use predicates::prelude::*;
use regex::Regex;
use sccache::lru_disk_cache::CACHEDIR_TAG_FILE_NAME;
use std::collections::HashMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::{self, format};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs as unix_fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::str;
use std::time::{Duration, SystemTime};
use test_case::test_case;
use which::{which, which_in, which_in_all};

mod harness;

#[derive(Clone)]
struct Compiler {
    pub name: &'static str,
    pub exe: OsString,
    pub env_vars: Vec<(OsString, OsString)>,
}

// Test GCC + clang on non-OS X platforms.
#[cfg(all(unix, not(target_os = "macos")))]
const COMPILERS: &[&str] = &["gcc", "clang", "clang++", "nvc", "nvc++"];

// OS X ships a `gcc` that's just a clang wrapper, so only test clang there.
#[cfg(target_os = "macos")]
const COMPILERS: &[&str] = &["clang", "clang++"];

const CUDA_COMPILERS: &[&str] = &["nvcc", "clang++"];

fn adv_key_kind(lang: &str, compiler: &str) -> String {
    let language = lang.to_owned();
    match compiler {
        "clang" | "clang++" => language + " [clang]",
        "gcc" | "g++" => language + " [gcc]",
        "cl.exe" => language + " [msvc]",
        "nvc" | "nvc++" => language + " [nvhpc]",
        "nvcc" => match lang {
            "cudafe++" => "cuda [cudafe++]".to_owned(),
            "ptx" => language + " [cicc]",
            "cubin" => language + " [ptxas]",
            _ => language + " [nvcc]",
        },
        _ => {
            trace!("Unknown compiler type: {}", compiler);
            language + "unknown"
        }
    }
}

//TODO: could test gcc when targeting mingw.

macro_rules! vec_from {
    ( $t:ty, $( $x:expr ),* ) => {
        vec![$( Into::<$t>::into(&$x), )*]
    };
}

// TODO: This will fail if gcc/clang is actually a ccache wrapper, as it is the
// default case on Fedora, e.g.
fn compile_cmdline<T: AsRef<OsStr>>(
    compiler: &str,
    exe: T,
    input: &str,
    output: &str,
    mut extra_args: Vec<OsString>,
) -> Vec<OsString> {
    let mut arg = match compiler {
        "gcc" | "clang" | "clang++" | "nvc" | "nvc++" | "nvcc" => {
            vec_from!(OsString, exe.as_ref(), "-c", input, "-o", output)
        }
        "cl.exe" => vec_from!(OsString, exe, "-c", input, format!("-Fo{}", output)),
        _ => panic!("Unsupported compiler: {}", compiler),
    };
    if !extra_args.is_empty() {
        arg.append(&mut extra_args);
    }
    arg
}

// TODO: This will fail if gcc/clang is actually a ccache wrapper, as it is the
// default case on Fedora, e.g.
fn compile_cuda_cmdline<T: AsRef<OsStr>>(
    compiler: &str,
    exe: T,
    compile_flag: &str,
    input: &str,
    output: &str,
    mut extra_args: Vec<OsString>,
) -> Vec<OsString> {
    let mut arg = match compiler {
        "nvcc" => vec_from!(OsString, exe.as_ref(), compile_flag, input, "-o", output),
        "clang++" => {
            vec_from!(
                OsString,
                exe,
                compile_flag,
                input,
                "--cuda-gpu-arch=sm_70",
                format!(
                    "--cuda-path={}",
                    env::var_os("CUDA_PATH")
                        .or(env::var_os("CUDA_HOME"))
                        .unwrap_or("/usr/local/cuda".into())
                        .to_string_lossy()
                ),
                "--no-cuda-version-check",
                // work around for clang-cuda on windows-2019 (https://github.com/microsoft/STL/issues/2359)
                "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                "-o",
                output
            )
        }
        _ => panic!("Unsupported compiler: {}", compiler),
    };
    if !extra_args.is_empty() {
        arg.append(&mut extra_args);
    }
    arg
}

// TODO: This will fail if gcc/clang is actually a ccache wrapper, as it is the
// default case on Fedora, e.g.
//
// archs is a list of GPU architectures to compile for.
fn compile_hip_cmdline<T: AsRef<OsStr>>(
    compiler: &str,
    exe: T,
    input: &str,
    output: &str,
    archs: &Vec<String>,
    mut extra_args: Vec<OsString>,
) -> Vec<OsString> {
    let mut arg = match compiler {
        "clang" => {
            vec_from!(OsString, exe, "-x", "hip", "-c", input, "-o", output)
        }
        _ => panic!("Unsupported compiler: \"{}\"", compiler),
    };
    for arch in archs {
        arg.push(format!("--offload-arch={}", arch).into());
    }
    if !extra_args.is_empty() {
        arg.append(&mut extra_args);
    }
    arg
}

const INPUT: &str = "test.c";
const INPUT_CLANG_MULTICALL: &str = "test_clang_multicall.c";
const INPUT_WITH_WHITESPACE: &str = "test_whitespace.c";
const INPUT_WITH_WHITESPACE_ALT: &str = "test_whitespace_alt.c";
const INPUT_ERR: &str = "test_err.c";
const INPUT_MACRO_EXPANSION: &str = "test_macro_expansion.c";
const INPUT_WITH_DEFINE: &str = "test_with_define.c";
const INPUT_FOR_CUDA_A: &str = "test_a.cu";
const INPUT_FOR_CUDA_B: &str = "test_b.cu";
const INPUT_FOR_CUDA_C: &str = "test_c.cu";
const INPUT_FOR_HIP_A: &str = "test_a.hip";
const INPUT_FOR_HIP_B: &str = "test_b.hip";
const INPUT_FOR_HIP_C: &str = "test_c.hip";
const INPUT_FOR_DIRECT_MODE_STATS: &str = "test_preprocessor_cache.c";
const OUTPUT: &str = "test.o";
#[cfg(unix)]
const NULL_PATH: &str = "/dev/null";
#[cfg(windows)]
const NULL_PATH: &str = "NUL";
#[cfg(unix)]
const DEV_STDOUT: &str = "/dev/stdout";

// Copy the source files into the tempdir so we can compile with relative paths, since the commandline winds up in the hash key.
fn copy_to_tempdir(inputs: &[&str], tempdir: &Path) {
    for f in inputs {
        let original_source_file = Path::new(file!()).parent().unwrap().join(f);
        let source_file = tempdir.join(f);
        trace!("fs::copy({:?}, {:?})", original_source_file, source_file);
        fs::copy(&original_source_file, &source_file).unwrap();
        // Preprocessor cache will not cache files that are too recent.
        // Certain OS/FS combinations have a slow resolution (up to 2s for NFS),
        // leading to flaky tests.
        // We set the times for the new file to 10 seconds ago, to be safe.
        let new_time =
            filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(10));
        filetime::set_file_times(source_file, new_time, new_time).unwrap();
    }
}

fn test_basic_compile(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_basic_compile: {}", name);
    // Compile a source file.
    copy_to_tempdir(&[INPUT, INPUT_ERR], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
        let adv_key = adv_key_kind("c", compiler.name);
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_key).unwrap());
    });
    trace!("compile");
    fs::remove_file(&out_file).unwrap();
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
        let adv_key = adv_key_kind("c", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_key).unwrap());
    });
}

fn test_basic_compile_into_null(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_basic_compile_into_dev_null: {}", name);
    zero_stats();
    // Compile a source file.
    copy_to_tempdir(&[INPUT, INPUT_ERR], tempdir);

    trace!("compile");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, NULL_PATH, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.cache_misses.all());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_key = adv_key_kind("c", compiler.name);
        assert!(info.stats.cache_misses.get_adv(&adv_key).is_none());
    });
    trace!("compile");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, NULL_PATH, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.cache_misses.all());
        assert_eq!(&2, info.stats.cache_hits.get("C/C++").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_key = adv_key_kind("c", compiler.name);
        assert_eq!(&2, info.stats.cache_hits.get_adv(&adv_key).unwrap());
        assert!(info.stats.cache_misses.get_adv(&adv_key).is_none());
    });
}

#[cfg(unix)]
fn test_basic_compile_into_dev_stdout(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_basic_compile_into_dev_stdout: {}", name);
    zero_stats();
    // Compile a source file.
    copy_to_tempdir(&[INPUT, INPUT_ERR], tempdir);

    trace!("compile");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, DEV_STDOUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.cache_misses.all());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_key = adv_key_kind("c", compiler.name);
        assert!(info.stats.cache_misses.get_adv(&adv_key).is_none());
    });
    trace!("compile");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, DEV_STDOUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.cache_misses.all());
        assert_eq!(&2, info.stats.cache_hits.get("C/C++").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_key = adv_key_kind("c", compiler.name);
        assert_eq!(&2, info.stats.cache_hits.get_adv(&adv_key).unwrap());
        assert!(info.stats.cache_misses.get_adv(&adv_key).is_none());
    });
}

#[cfg(not(unix))]
fn test_basic_compile_into_dev_stdout(_: Compiler, _: &Path) {
    info!("Not unix, skipping tests with /dev/stdout");
}

fn test_noncacheable_stats(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_noncacheable_stats: {}", name);
    copy_to_tempdir(&[INPUT], tempdir);

    trace!("compile");
    sccache_command()
        .arg(&exe)
        .arg("-E")
        .arg(INPUT)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(0, info.stats.requests_executed);
        assert_eq!(1, info.stats.not_cached.len());
        assert_eq!(Some(&1), info.stats.not_cached.get("-E"));
    });
}

fn test_msvc_deps(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    // Check that -deps works.
    trace!("compile with /sourceDependencies");
    let mut args = compile_cmdline(name, exe, INPUT, OUTPUT, Vec::new());
    args.push("/sourceDependenciestest.o.json".into());
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    // Check the contents
    let f = File::open(tempdir.join("test.o.json")).expect("Failed to open dep file");
    // MSVC deps files are JSON, which we can validate properties of, but will be
    // subtly different on different systems (Windows SDK version, for example)
    let deps: serde_json::Value = serde_json::from_reader(f).expect("Failed to read dep file");
    let source = deps["Data"]["Source"].as_str().expect("No source found");
    let source = Path::new(source).file_name().expect("No source file name");
    assert_eq!(source, INPUT);

    let includes = deps["Data"]["Includes"]
        .as_array()
        .expect("No includes found");
    assert_ne!(includes.len(), 0);
}

fn test_msvc_responsefile(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name: _,
        exe,
        env_vars,
    } = compiler;

    let out_file = tempdir.join(OUTPUT);
    let cmd_file_name = "test_msvc.rsp";
    {
        let mut file = File::create(tempdir.join(cmd_file_name)).unwrap();
        let content = format!("-c {INPUT} -Fo{OUTPUT}");
        file.write_all(content.as_bytes()).unwrap();
    }

    let args = vec_from!(OsString, exe, &format!("@{cmd_file_name}"));
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();

    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    fs::remove_file(&out_file).unwrap();
}

fn test_msvc_show_includes_cache_hit(
    compiler: Compiler,
    tempdir: &Path,
    preprocessor_cache_mode: bool,
) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    zero_stats();

    let dirs = [
        tempdir.join("show_includes_a"),
        tempdir.join("show_includes_b"),
    ];
    for dir in &dirs {
        fs::create_dir_all(dir.join("inc")).unwrap();
        write_source(dir, "inc/header.h", "#pragma once\nint f(void);\n");
        write_source(
            dir,
            "src.c",
            "#include \"header.h\"\nint g(void) { return f(); }\n",
        );
    }

    let header = |dir: &Path| {
        dir.join("inc")
            .join("header.h")
            .display()
            .to_string()
            .to_lowercase()
    };

    for (i, dir) in dirs.iter().enumerate() {
        let inc_dir = dir.join("inc");
        let args = compile_cmdline(
            name,
            &exe,
            "src.c",
            "src.obj",
            vec_from!(
                OsString,
                "/showIncludes",
                format!("/I{}", inc_dir.display())
            ),
        );
        let output = sccache_command()
            .args(&args)
            .current_dir(dir)
            .envs(env_vars.clone())
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
        assert!(stdout.contains(&header(dir)), "{stdout}");
        if i == 1 {
            assert!(!stdout.contains(&header(&dirs[0])), "{stdout}");
        }
    }

    get_stats(move |info| {
        // The preprocessor cache has cl.exe keep the line markers, and the
        // header's one names its directory.
        let hits = if preprocessor_cache_mode { 0 } else { 1 };
        assert_eq!(hits, info.stats.cache_hits.all());
        assert_eq!(2 - hits, info.stats.cache_misses.all());
    });
}

fn test_gcc_mp_werror(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    trace!("test -MP with -Werror");
    let mut args = compile_cmdline(name, exe, INPUT_ERR, OUTPUT, Vec::new());
    args.extend(vec_from!(
        OsString, "-MD", "-MP", "-MF", "foo.pp", "-Werror"
    ));
    // This should fail, but the error should be from the #error!
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .failure()
        .stderr(
            predicates::str::contains("to generate dependencies you must specify either -M or -MM")
                .from_utf8()
                .not(),
        );
}

fn test_gcc_fprofile_generate_source_changes(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    trace!("test -fprofile-generate with different source inputs");
    zero_stats();
    const SRC: &str = "source.c";
    write_source(
        tempdir,
        SRC,
        "/*line 1*/
#ifndef UNDEFINED
/*unused line 1*/
#endif

int main(int argc, char** argv) {
  return 0;
}
",
    );
    let mut args = compile_cmdline(name, exe, SRC, OUTPUT, Vec::new());
    args.extend(vec_from!(OsString, "-fprofile-generate"));
    trace!("compile source.c (1)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Compile the same source again to ensure we can get a cache hit.
    trace!("compile source.c (2)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Now write out a slightly different source file that will preprocess to the same thing,
    // modulo line numbers. This should not be a cache hit because line numbers are important
    // with -fprofile-generate.
    write_source(
        tempdir,
        SRC,
        "/*line 1*/
#ifndef UNDEFINED
/*unused line 1*/
/*unused line 2*/
#endif

int main(int argc, char** argv) {
  return 0;
}
",
    );
    trace!("compile source.c (3)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("C/C++").unwrap());
    });
}

/// The assembler reads the file named by `.incbin` directly, so its contents never
/// appear in preprocessor output and hashing that output alone does not see them.
/// Changing the embedded file has to change the cache key, or a stale object gets
/// served for the new contents.
fn test_incbin_embedded_file_changes(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_incbin_embedded_file_changes: {}", name);
    zero_stats();

    const SRC: &str = "incbin.c";
    const BLOB: &str = "blob.bin";
    write_source(
        tempdir,
        SRC,
        "__asm__(\".incbin \\\"blob.bin\\\"\\n\");
int main(int argc, char** argv) {
  return 0;
}
",
    );
    write_source(tempdir, BLOB, "embedded contents, take one");

    let args = compile_cmdline(name, exe, SRC, OUTPUT, Vec::new());
    let compile = |env_vars: Vec<(OsString, OsString)>| {
        sccache_command()
            .args(&args)
            .current_dir(tempdir)
            .envs(env_vars)
            .assert()
            .success();
    };

    trace!("compile with the original blob");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    // Nothing changed, so an embedded file must not cost us the cache entirely.
    trace!("compile again unchanged");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    // The source preprocesses identically, so only the blob's contents distinguish
    // this compilation from the previous one.
    trace!("compile with a changed blob");
    write_source(tempdir, BLOB, "embedded contents, take two");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    // Keyed on the blob's contents rather than merely noticing that it changed.
    trace!("compile with the original blob restored");
    write_source(tempdir, BLOB, "embedded contents, take one");
    compile(env_vars);
    get_stats(|info| {
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });
}

/// The randstruct seed file decides struct field ordering. Nothing about it reaches
/// the preprocessor, so two builds differing only in the seed preprocess to the same
/// bytes, and so without hashing its contents they share an object and one of them gets a
/// struct layout the compiler never chose for it, which Is Bad.
fn test_randomize_layout_seed_file_changes(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_randomize_layout_seed_file_changes: {}", name);

    const SRC: &str = "randlayout.c";
    const SEED: &str = "randstruct.seed";
    write_source(
        tempdir,
        SRC,
        "struct __attribute__((randomize_layout)) S { int a; long b; char c; void *d; };
int off(void) { return __builtin_offsetof(struct S, d); }
int main(int argc, char** argv) {
  return 0;
}
",
    );
    write_source(tempdir, SEED, "seed one aaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");

    // Older compilers do not support randstruct at all. Probe the compiler
    // directly, so the probe does not populate the cache we are about to measure.
    let probe = Command::new(&exe)
        .args(["-fsyntax-only", SRC])
        .arg(format!("-frandomize-layout-seed-file={}", SEED))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .output()
        .expect("Failed to probe for randstruct support");
    if !probe.status.success() {
        println!("  compiler does not support randstruct, skipping");
        return;
    }
    zero_stats();

    let mut args = compile_cmdline(name, exe, SRC, OUTPUT, Vec::new());
    args.push(format!("-frandomize-layout-seed-file={}", SEED).into());

    let compile = |env_vars: Vec<(OsString, OsString)>| {
        sccache_command()
            .args(&args)
            .current_dir(tempdir)
            .envs(env_vars)
            .assert()
            .success();
    };

    trace!("compile with the first seed");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    trace!("compile again unchanged");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    // The source is untouched, so only the seed distinguishes this compilation.
    trace!("compile with a changed seed");
    write_source(tempdir, SEED, "seed two bbbbbbbbbbbbbbbbbbbbbbbbbbbb\n");
    compile(env_vars);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });
}

/// `.include` pulls in assembly source, which is likewise absent from preprocessor
/// output, and which can name further files of its own. Every file reachable that
/// way has to reach the cache key, however deep.
fn test_include_transitive_dependency_changes(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_include_transitive_dependency_changes: {}", name);
    zero_stats();

    const SRC: &str = "include.c";
    const OUTER: &str = "outer.s";
    const INNER: &str = "inner.s";
    const BLOB: &str = "nested_blob.bin";
    write_source(
        tempdir,
        SRC,
        "__asm__(\".include \\\"outer.s\\\"\\n\");
int main(int argc, char** argv) {
  return 0;
}
",
    );
    // The source names outer.s, which names inner.s, which embeds the blob. None of
    // the three appears anywhere in the preprocessed output.
    write_source(tempdir, OUTER, "\t.include \"inner.s\"\n");
    write_source(tempdir, INNER, "\t.incbin \"nested_blob.bin\"\n");
    write_source(tempdir, BLOB, "nested contents, take one");

    let args = compile_cmdline(name, exe, SRC, OUTPUT, Vec::new());
    let compile = |env_vars: Vec<(OsString, OsString)>| {
        sccache_command()
            .args(&args)
            .current_dir(tempdir)
            .envs(env_vars)
            .assert()
            .success();
    };

    trace!("compile the include chain");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    trace!("compile again unchanged");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    // Two levels down from the translation unit, reachable only by following
    // `.include` into `.incbin`.
    trace!("compile with the transitively embedded blob changed");
    write_source(tempdir, BLOB, "nested contents, take two");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    // One level down: the included source itself, rather than what it embeds.
    trace!("compile with the intermediate included source changed");
    write_source(tempdir, INNER, "\t.incbin \"nested_blob.bin\"\n\tnop\n");
    compile(env_vars.clone());
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(3, info.stats.cache_misses.all());
    });

    // Restoring the whole chain returns us to a key seen before.
    trace!("compile with the chain restored");
    write_source(tempdir, INNER, "\t.incbin \"nested_blob.bin\"\n");
    write_source(tempdir, BLOB, "nested contents, take one");
    compile(env_vars);
    get_stats(|info| {
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(3, info.stats.cache_misses.all());
    });
}

/// An `.incbin` operand we cannot resolve to a file leaves us unable to tell what
/// the translation unit depends on, so it must not be cached at all. Caching it
/// under a key that ignores the embedded file is what produces stale objects.
fn test_incbin_unresolvable_operand_not_cacheable(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_incbin_unresolvable_operand_not_cacheable: {}", name);
    zero_stats();

    const SRC: &str = "incbin_split.c";
    const BLOB: &str = "blob.bin";
    // The compiler concatenates the adjacent string literals and assembles
    // `.incbin "blob.bin"`; we only see an operand split across two literals.
    write_source(
        tempdir,
        SRC,
        "__asm__(\".incbin \\\"bl\" \"ob.bin\\\"\\n\");
int main(int argc, char** argv) {
  return 0;
}
",
    );
    write_source(tempdir, BLOB, "embedded contents");

    let args = compile_cmdline(name, exe, SRC, OUTPUT, Vec::new());
    for _ in 0..2 {
        sccache_command()
            .args(&args)
            .current_dir(tempdir)
            .envs(env_vars.clone())
            .assert()
            .success();
    }
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.cache_misses.all());
        assert_eq!(2, info.stats.non_cacheable_compilations);
    });
}

/* test case like this:
    echo "int test(){}" > test.cc
    mkdir o1 o2
    sccache g++ -c -g -gsplit-dwarf test.cc -o test1.o
    sccache g++ -c -g -gsplit-dwarf test.cc -o test1.o   --- > cache hit
    sccache g++ -c -g -gsplit-dwarf test.cc -o test2.o   --- > cache miss
    strings test2.o |grep test2.dwo
*/
fn test_split_dwarf_object_generate_output_dir_changes(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    trace!("test -g -gsplit-dwarf with different output");
    zero_stats();
    const SRC: &str = "source.c";
    write_source(tempdir, SRC, "int test(){}");
    let mut args = compile_cmdline(name, exe.clone(), SRC, "test1.o", Vec::new());
    args.extend(vec_from!(OsString, "-g"));
    args.extend(vec_from!(OsString, "-gsplit-dwarf"));
    trace!("compile source.c (1)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Compile the same source again to ensure we can get a cache hit.
    trace!("compile source.c (2)");
    sccache_command()
        .args(&args)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Compile the same source again with different output
    // to ensure we can force generate new object file.
    let mut args2 = compile_cmdline(name, exe, SRC, "test2.o", Vec::new());
    args2.extend(vec_from!(OsString, "-g"));
    args2.extend(vec_from!(OsString, "-gsplit-dwarf"));
    trace!("compile source.c (2)");
    sccache_command()
        .args(&args2)
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("C/C++").unwrap());
    });
}

fn test_gcc_clang_no_warnings_from_macro_expansion(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_gcc_clang_no_warnings_from_macro_expansion: {}", name);
    // Compile a source file.
    copy_to_tempdir(&[INPUT_MACRO_EXPANSION], tempdir);

    trace!("compile");
    sccache_command()
        .args(
            [
                &compile_cmdline(name, exe, INPUT_MACRO_EXPANSION, OUTPUT, Vec::new())[..],
                &vec_from!(OsString, "-Wunreachable-code")[..],
            ]
            .concat(),
        )
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success()
        .stderr(predicates::str::contains("warning:").from_utf8().not());
}

fn test_compile_with_define(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_compile_with_define: {}", name);
    // Compile a source file.
    copy_to_tempdir(&[INPUT_WITH_DEFINE], tempdir);

    trace!("compile");
    sccache_command()
        .args(
            [
                &compile_cmdline(name, exe, INPUT_WITH_DEFINE, OUTPUT, Vec::new())[..],
                &vec_from!(OsString, "-DSCCACHE_TEST_DEFINE")[..],
            ]
            .concat(),
        )
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success()
        .stderr(predicates::str::contains("warning:").from_utf8().not());
}

fn test_gcc_clang_depfile(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_gcc_clang_depfile: {}", name);
    copy_to_tempdir(&[INPUT], tempdir);
    fs::copy(tempdir.join(INPUT), tempdir.join("same-content.c")).unwrap();

    trace!("compile");
    sccache_command()
        .args(compile_cmdline(
            name,
            exe.clone(),
            INPUT,
            OUTPUT,
            Vec::new(),
        ))
        .args(vec_from!(OsString, "-MD", "-MF", "first.d"))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    sccache_command()
        .args(compile_cmdline(
            name,
            exe,
            "same-content.c",
            "same-content.o",
            Vec::new(),
        ))
        .args(vec_from!(OsString, "-MD", "-MF", "second.d"))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    let mut first = String::new();
    let mut second = String::new();
    File::open(tempdir.join("first.d"))
        .unwrap()
        .read_to_string(&mut first)
        .unwrap();
    File::open(tempdir.join("second.d"))
        .unwrap()
        .read_to_string(&mut second)
        .unwrap();
    assert_ne!(first, second);
}

fn run_sccache_command_tests(compiler: Compiler, tempdir: &Path, preprocessor_cache_mode: bool) {
    if compiler.name != "clang++" {
        test_basic_compile(compiler.clone(), tempdir);
        test_basic_compile_into_null(compiler.clone(), tempdir);
        test_basic_compile_into_dev_stdout(compiler.clone(), tempdir);
        // TODO: Direct mode never produces a hit for MSVC: cl.exe is preprocessed
        // with `-EP`, which emits no `#line` markers, so no include files are
        // recorded and no preprocessor cache entry is ever written.
        if preprocessor_cache_mode && compiler.name != "cl.exe" {
            test_direct_mode_stats(compiler.clone(), tempdir);
        }
    }
    test_compile_with_define(compiler.clone(), tempdir);
    if compiler.name == "cl.exe" {
        test_msvc_deps(compiler.clone(), tempdir);
        test_msvc_responsefile(compiler.clone(), tempdir);
        test_msvc_show_includes_cache_hit(compiler.clone(), tempdir, preprocessor_cache_mode);
    }
    if compiler.name == "gcc" {
        test_gcc_mp_werror(compiler.clone(), tempdir);
        test_gcc_fprofile_generate_source_changes(compiler.clone(), tempdir);
    }
    if compiler.name == "clang" || compiler.name == "gcc" {
        test_gcc_clang_no_warnings_from_macro_expansion(compiler.clone(), tempdir);
        test_split_dwarf_object_generate_output_dir_changes(compiler.clone(), tempdir);
        test_gcc_clang_depfile(compiler.clone(), tempdir);
        test_incbin_embedded_file_changes(compiler.clone(), tempdir);
        test_include_transitive_dependency_changes(compiler.clone(), tempdir);
        test_incbin_unresolvable_operand_not_cacheable(compiler.clone(), tempdir);
    }
    if compiler.name == "clang" {
        test_randomize_layout_seed_file_changes(compiler.clone(), tempdir);
    }
    if compiler.name == "clang++" {
        test_clang_multicall(compiler.clone(), tempdir);
    }

    // If we are testing with clang-14 or later, we expect the -fminimize-whitespace flag to be used.
    if compiler.name == "clang" || compiler.name == "clang++" {
        let version_cmd = Command::new(compiler.exe.clone())
            .arg("--version")
            .output()
            .expect("Failure when getting compiler version");
        assert!(version_cmd.status.success());

        let version_output = match str::from_utf8(&version_cmd.stdout) {
            Ok(v) => v,
            Err(e) => panic!("Invalid UTF-8 sequence: {}", e),
        };

        // Regex to match "Apple LLVM clang version" or "Apple clang version"
        let re = Regex::new(r"(?P<apple>Apple)?.*clang version (?P<major>\d+)").unwrap();
        let (major, is_appleclang) = match re.captures(version_output) {
            Some(c) => (
                c.name("major").unwrap().as_str().parse::<usize>().unwrap(),
                c.name("apple").is_some(),
            ),
            None => panic!(
                "Version info not found in --version output: {}",
                version_output
            ),
        };
        // Clang 16 started loading `<driver>.cfg` from the config directories.
        if !is_appleclang && major >= 16 {
            test_clang_config_dir_not_cached(compiler.clone(), tempdir);
        }
        test_clang_cache_whitespace_normalization(
            compiler,
            tempdir,
            !is_appleclang && major >= 14,
            preprocessor_cache_mode,
        );
    } else {
        test_clang_cache_whitespace_normalization(
            compiler,
            tempdir,
            false,
            preprocessor_cache_mode,
        );
    }
}

fn test_nvcc_cuda_compiles(compiler: &Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_nvcc_cuda_compiles: {}", name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_A, INPUT_FOR_CUDA_B], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            // relative path for input
            INPUT_FOR_CUDA_A,
            // relative path for output
            out_file.file_name().unwrap().to_string_lossy().as_ref(),
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    fs::remove_file(&out_file).unwrap();
    trace!("compile A request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(5, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(4, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &1,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&1, info.stats.cache_misses.get("PTX").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        let adv_cudafe_key = adv_key_kind("cudafe++", compiler.name);
        let adv_ptx_key = adv_key_kind("ptx", compiler.name);
        let adv_cubin_key = adv_key_kind("cubin", compiler.name);
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(
            &1,
            info.stats.cache_misses.get_adv(&adv_cudafe_key).unwrap()
        );
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cubin_key).unwrap());
    });

    trace!("compile A");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            // relative path for input
            INPUT_FOR_CUDA_A,
            // absolute path for output
            out_file.to_string_lossy().as_ref(),
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    fs::remove_file(&out_file).unwrap();
    trace!("compile A request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(10, info.stats.requests_executed);
        assert_eq!(4, info.stats.cache_hits.all());
        assert_eq!(4, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("PTX").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUBIN").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &1,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&1, info.stats.cache_misses.get("PTX").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        let adv_cudafe_key = adv_key_kind("cudafe++", compiler.name);
        let adv_ptx_key = adv_key_kind("ptx", compiler.name);
        let adv_cubin_key = adv_key_kind("cubin", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cudafe_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cubin_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(
            &1,
            info.stats.cache_misses.get_adv(&adv_cudafe_key).unwrap()
        );
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cubin_key).unwrap());
    });

    // By compiling another input source we verify that the pre-processor
    // phase is correctly running and outputting text
    trace!("compile B");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            // absolute path for input
            &tempdir.join(INPUT_FOR_CUDA_B).to_string_lossy(),
            // absolute path for output
            out_file.to_string_lossy().as_ref(),
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    fs::remove_file(&out_file).unwrap();
    trace!("compile B request stats");
    get_stats(|info| {
        assert_eq!(3, info.stats.compile_requests);
        assert_eq!(15, info.stats.requests_executed);
        assert_eq!(5, info.stats.cache_hits.all());
        assert_eq!(7, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("PTX").unwrap());
        assert_eq!(&2, info.stats.cache_hits.get("CUBIN").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &2,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&2, info.stats.cache_misses.get("PTX").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        let adv_cudafe_key = adv_key_kind("cudafe++", compiler.name);
        let adv_ptx_key = adv_key_kind("ptx", compiler.name);
        let adv_cubin_key = adv_key_kind("cubin", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cudafe_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&2, info.stats.cache_hits.get_adv(&adv_cubin_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(
            &2,
            info.stats.cache_misses.get_adv(&adv_cudafe_key).unwrap()
        );
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cubin_key).unwrap());
    });

    trace!("compile ptx");
    let out_file = tempdir.join("test.ptx");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-ptx",
            INPUT_FOR_CUDA_A,
            // relative path for output
            out_file.file_name().unwrap().to_string_lossy().as_ref(),
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    fs::remove_file(&out_file).unwrap();
    trace!("compile ptx request stats");
    get_stats(|info| {
        assert_eq!(4, info.stats.compile_requests);
        assert_eq!(17, info.stats.requests_executed);
        assert_eq!(5, info.stats.cache_hits.all());
        assert_eq!(8, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("PTX").unwrap());
        assert_eq!(&2, info.stats.cache_hits.get("CUBIN").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &2,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&3, info.stats.cache_misses.get("PTX").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        let adv_cudafe_key = adv_key_kind("cudafe++", compiler.name);
        let adv_ptx_key = adv_key_kind("ptx", compiler.name);
        let adv_cubin_key = adv_key_kind("cubin", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cudafe_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&2, info.stats.cache_hits.get_adv(&adv_cubin_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(
            &2,
            info.stats.cache_misses.get_adv(&adv_cudafe_key).unwrap()
        );
        assert_eq!(&3, info.stats.cache_misses.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cubin_key).unwrap());
    });

    trace!("compile cubin");
    let out_file = tempdir.join("test.cubin");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-cubin",
            INPUT_FOR_CUDA_A,
            // absolute path for output
            out_file.to_string_lossy().as_ref(),
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    fs::remove_file(&out_file).unwrap();
    trace!("compile cubin request stats");
    get_stats(|info| {
        assert_eq!(5, info.stats.compile_requests);
        assert_eq!(20, info.stats.requests_executed);
        assert_eq!(6, info.stats.cache_hits.all());
        assert_eq!(9, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("PTX").unwrap());
        assert_eq!(&3, info.stats.cache_hits.get("CUBIN").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &2,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&4, info.stats.cache_misses.get("PTX").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        let adv_cudafe_key = adv_key_kind("cudafe++", compiler.name);
        let adv_ptx_key = adv_key_kind("ptx", compiler.name);
        let adv_cubin_key = adv_key_kind("cubin", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cudafe_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&3, info.stats.cache_hits.get_adv(&adv_cubin_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(
            &2,
            info.stats.cache_misses.get_adv(&adv_cudafe_key).unwrap()
        );
        assert_eq!(&4, info.stats.cache_misses.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cubin_key).unwrap());
    });

    // Test to ensure #2299 doesn't regress (https://github.com/mozilla/sccache/issues/2299)
    let test_2299_src_name = "test_2299.cu";
    let test_2299_out_file = tempdir.join("test_2299.cu.o");
    // Two versions of the source with different contents inside the #ifndef __CUDA_ARCH__
    let test_2299_cu_src_1 = "
#ifndef __CUDA_ARCH__
static const auto x = 5;
#endif
int main(int argc, char** argv) {
  return 0;
}
";
    let test_2299_cu_src_2 = "
#ifndef __CUDA_ARCH__
static const auto x = \"5\";
#endif
int main(int argc, char** argv) {
  return 0;
}
";
    write_source(tempdir, test_2299_src_name, test_2299_cu_src_1);
    trace!("compile test_2299.cu (1)");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            // relative path for input
            test_2299_src_name,
            // relative path for output
            test_2299_out_file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(
        fs::metadata(&test_2299_out_file)
            .map(|m| m.len() > 0)
            .unwrap()
    );
    fs::remove_file(&test_2299_out_file).unwrap();
    trace!("compile test_2299.cu request stats (1)");
    get_stats(|info| {
        assert_eq!(6, info.stats.compile_requests);
        assert_eq!(25, info.stats.requests_executed);
        assert_eq!(6, info.stats.cache_hits.all());
        assert_eq!(13, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("PTX").unwrap());
        assert_eq!(&3, info.stats.cache_hits.get("CUBIN").unwrap());
        assert_eq!(&3, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &3,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&5, info.stats.cache_misses.get("PTX").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        let adv_cudafe_key = adv_key_kind("cudafe++", compiler.name);
        let adv_ptx_key = adv_key_kind("ptx", compiler.name);
        let adv_cubin_key = adv_key_kind("cubin", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cudafe_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&3, info.stats.cache_hits.get_adv(&adv_cubin_key).unwrap());
        assert_eq!(&3, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(
            &3,
            info.stats.cache_misses.get_adv(&adv_cudafe_key).unwrap()
        );
        assert_eq!(&5, info.stats.cache_misses.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_cubin_key).unwrap());
    });

    write_source(tempdir, test_2299_src_name, test_2299_cu_src_2);
    trace!("compile test_2299.cu (2)");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            // relative path for input
            test_2299_src_name,
            // relative path for output
            test_2299_out_file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(
        fs::metadata(&test_2299_out_file)
            .map(|m| m.len() > 0)
            .unwrap()
    );
    fs::remove_file(&test_2299_out_file).unwrap();
    trace!("compile test_2299.cu request stats (2)");
    get_stats(|info| {
        assert_eq!(7, info.stats.compile_requests);
        assert_eq!(30, info.stats.requests_executed);
        assert_eq!(8, info.stats.cache_hits.all());
        assert_eq!(15, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&2, info.stats.cache_hits.get("PTX").unwrap());
        assert_eq!(&4, info.stats.cache_hits.get("CUBIN").unwrap());
        assert_eq!(&4, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &4,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&5, info.stats.cache_misses.get("PTX").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        let adv_cudafe_key = adv_key_kind("cudafe++", compiler.name);
        let adv_ptx_key = adv_key_kind("ptx", compiler.name);
        let adv_cubin_key = adv_key_kind("cubin", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cudafe_key).unwrap());
        assert_eq!(&2, info.stats.cache_hits.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&4, info.stats.cache_hits.get_adv(&adv_cubin_key).unwrap());
        assert_eq!(&4, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(
            &4,
            info.stats.cache_misses.get_adv(&adv_cudafe_key).unwrap()
        );
        assert_eq!(&5, info.stats.cache_misses.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_cubin_key).unwrap());
    });

    // Recompile the original version again to ensure only cache hits
    write_source(tempdir, test_2299_src_name, test_2299_cu_src_1);
    trace!("compile test_2299.cu (3)");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            // relative path for input
            test_2299_src_name,
            // relative path for output
            test_2299_out_file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(
        fs::metadata(&test_2299_out_file)
            .map(|m| m.len() > 0)
            .unwrap()
    );
    fs::remove_file(&test_2299_out_file).unwrap();
    trace!("compile test_2299.cu request stats (3)");
    get_stats(|info| {
        assert_eq!(8, info.stats.compile_requests);
        assert_eq!(35, info.stats.requests_executed);
        assert_eq!(12, info.stats.cache_hits.all());
        assert_eq!(15, info.stats.cache_misses.all());
        assert_eq!(&2, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&2, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&3, info.stats.cache_hits.get("PTX").unwrap());
        assert_eq!(&5, info.stats.cache_hits.get("CUBIN").unwrap());
        assert_eq!(&4, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &4,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&5, info.stats.cache_misses.get("PTX").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        let adv_cudafe_key = adv_key_kind("cudafe++", compiler.name);
        let adv_ptx_key = adv_key_kind("ptx", compiler.name);
        let adv_cubin_key = adv_key_kind("cubin", compiler.name);
        assert_eq!(&2, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&2, info.stats.cache_hits.get_adv(&adv_cudafe_key).unwrap());
        assert_eq!(&3, info.stats.cache_hits.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&5, info.stats.cache_hits.get_adv(&adv_cubin_key).unwrap());
        assert_eq!(&4, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(
            &4,
            info.stats.cache_misses.get_adv(&adv_cudafe_key).unwrap()
        );
        assert_eq!(&5, info.stats.cache_misses.get_adv(&adv_ptx_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_cubin_key).unwrap());
    });
}

fn test_nvcc_proper_lang_stat_tracking(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    zero_stats();

    println!("test_nvcc_proper_lang_stat_tracking: {}", name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_C, INPUT], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile CUDA A");
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_FOR_CUDA_C,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile CUDA A");
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_FOR_CUDA_C,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile C++ A");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile C++ A");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();

    trace!("request stats");
    get_stats(|info| {
        assert_eq!(4, info.stats.compile_requests);
        assert_eq!(14, info.stats.requests_executed);
        assert_eq!(6, info.stats.cache_hits.all());
        assert_eq!(4, info.stats.cache_misses.all());
        assert!(info.stats.cache_hits.get("C/C++").is_none());
        assert_eq!(&2, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA (Device code)").unwrap());
        assert_eq!(&2, info.stats.cache_hits.get("CUBIN").unwrap());
        assert!(info.stats.cache_misses.get("C/C++").is_none());
        assert_eq!(&2, info.stats.cache_misses.get("CUDA").unwrap());
        assert_eq!(
            &1,
            info.stats.cache_misses.get("CUDA (Device code)").unwrap()
        );
        assert_eq!(&1, info.stats.cache_misses.get("PTX").unwrap());
    });
}

fn run_sccache_nvcc_cuda_command_tests(compiler: Compiler, tempdir: &Path) {
    test_nvcc_cuda_compiles(&compiler, tempdir);
    test_nvcc_proper_lang_stat_tracking(compiler, tempdir);
}

fn test_clang_cuda_compiles(compiler: &Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_clang_cuda_compiles: {}", name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_A, INPUT_FOR_CUDA_B], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            INPUT_FOR_CUDA_A,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("CUDA").unwrap());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
    });
    trace!("compile A");
    fs::remove_file(&out_file).unwrap();
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            INPUT_FOR_CUDA_A,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUDA").unwrap());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
    });
    // By compiling another input source we verify that the pre-processor
    // phase is correctly running and outputting text
    trace!("compile B");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            exe,
            "-c",
            INPUT_FOR_CUDA_B,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(3, info.stats.compile_requests);
        assert_eq!(3, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("CUDA").unwrap());
        let adv_cuda_key = adv_key_kind("cuda", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_cuda_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_cuda_key).unwrap());
    });
}

fn test_clang_proper_lang_stat_tracking(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    zero_stats();

    println!("test_clang_proper_lang_stat_tracking: {}", name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_C, INPUT], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile CUDA A");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            &exe,
            "-c",
            INPUT_FOR_CUDA_C,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile CUDA A");
    sccache_command()
        .args(compile_cuda_cmdline(
            name,
            &exe,
            "-c",
            INPUT_FOR_CUDA_C,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile C++ A");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();
    trace!("compile C++ A");
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, Vec::new()))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    fs::remove_file(&out_file).unwrap();

    trace!("request stats");
    get_stats(|info| {
        assert_eq!(4, info.stats.compile_requests);
        assert_eq!(4, info.stats.requests_executed);
        assert_eq!(2, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_hits.get("CUDA").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("CUDA").unwrap());
    });
}

fn run_sccache_clang_cuda_command_tests(compiler: Compiler, tempdir: &Path) {
    test_clang_cuda_compiles(&compiler, tempdir);
    test_clang_proper_lang_stat_tracking(compiler, tempdir);
}

fn test_hip_compiles(compiler: &Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_hip_compiles: {}", name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_HIP_A, INPUT_FOR_HIP_B], tempdir);

    let target_arch = vec!["gfx900".to_string()];

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A");
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_A,
            OUTPUT,
            &target_arch,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });
    trace!("compile A");
    fs::remove_file(&out_file).unwrap();
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_A,
            OUTPUT,
            &target_arch,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("HIP").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_hip_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });
    // By compiling another input source we verify that the pre-processor
    // phase is correctly running and outputting text
    trace!("compile B");
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_B,
            OUTPUT,
            &target_arch,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(3, info.stats.compile_requests);
        assert_eq!(3, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("HIP").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_hip_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });
}

fn test_hip_compiles_multi_targets(compiler: &Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_hip_compiles_multi_targets: {}", name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_HIP_A, INPUT_FOR_HIP_B], tempdir);

    let target_arches: Vec<String> = vec!["gfx900".to_string(), "gfx1030".to_string()];

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A with gfx900 and gfx1030");
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_A,
            OUTPUT,
            &target_arches,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });

    trace!("compile A with with gfx900 and gfx1030 again");
    fs::remove_file(&out_file).unwrap();
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_A,
            OUTPUT,
            &target_arches,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(2, info.stats.compile_requests);
        assert_eq!(2, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("HIP").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_hip_key).unwrap());
        assert_eq!(&1, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });

    // By compiling another input source we verify that the pre-processor
    // phase is correctly running and outputting text
    trace!("compile B with gfx900 and gfx1030");
    sccache_command()
        .args(compile_hip_cmdline(
            name,
            exe,
            INPUT_FOR_HIP_B,
            OUTPUT,
            &target_arches,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    trace!("request stats");
    get_stats(|info| {
        assert_eq!(3, info.stats.compile_requests);
        assert_eq!(3, info.stats.requests_executed);
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("HIP").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("HIP").unwrap());
        let adv_hip_key = adv_key_kind("hip", compiler.name);
        assert_eq!(&1, info.stats.cache_hits.get_adv(&adv_hip_key).unwrap());
        assert_eq!(&2, info.stats.cache_misses.get_adv(&adv_hip_key).unwrap());
    });
}

fn run_sccache_hip_command_tests(compiler: Compiler, tempdir: &Path) {
    zero_stats();
    test_hip_compiles(&compiler, tempdir);
    zero_stats();
    test_hip_compiles_multi_targets(&compiler, tempdir);
    // test_proper_lang_stat_tracking(compiler, tempdir);
}

fn test_clang_multicall(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_clang_multicall: {}", name);
    // Compile a source file.
    copy_to_tempdir(&[INPUT_CLANG_MULTICALL], tempdir);

    println!("compile clang_multicall");
    sccache_command()
        .args(compile_cmdline(
            name,
            exe,
            INPUT_CLANG_MULTICALL,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
}

fn test_clang_config_dir_not_cached(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_clang_config_dir_not_cached: {}", name);
    copy_to_tempdir(&[INPUT], tempdir);
    let cfg_dir = tempdir.join("clang-cfg");
    fs::create_dir_all(&cfg_dir).unwrap();
    // clang loads `<driver>.cfg` from the directory; sccache can't see its
    // contents, so the compile must not be cached.
    fs::write(
        cfg_dir.join(format!("{name}.cfg")),
        "-fno-asynchronous-unwind-tables\n",
    )
    .unwrap();
    let mut user_dir = OsString::from("--config-user-dir=");
    user_dir.push(&cfg_dir);

    zero_stats();
    sccache_command()
        .args(compile_cmdline(name, &exe, INPUT, OUTPUT, vec![user_dir]))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(0, info.stats.cache_misses.all());
        assert_eq!(Some(&1), info.stats.not_cached.get("--config-user-dir"));
    });
}

fn test_clang_cache_whitespace_normalization(
    compiler: Compiler,
    tempdir: &Path,
    hit: bool,
    preprocessor_cache_mode: bool,
) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;
    println!("test_clang_cache_whitespace_normalization: {}", name);
    debug!("expecting hit: {}", hit);
    // Compile a source file.
    copy_to_tempdir(&[INPUT_WITH_WHITESPACE, INPUT_WITH_WHITESPACE_ALT], tempdir);
    zero_stats();

    debug!("compile whitespace");
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_WITH_WHITESPACE,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars.clone())
        .assert()
        .success();
    debug!("request stats");
    get_stats(|info| {
        assert_eq!(1, info.stats.compile_requests);
        assert_eq!(1, info.stats.requests_executed);
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    // Reformat the same file: the file name is part of the hash.
    debug!("compile whitespace_alt");
    fs::copy(
        tempdir.join(INPUT_WITH_WHITESPACE_ALT),
        tempdir.join(INPUT_WITH_WHITESPACE),
    )
    .unwrap();
    sccache_command()
        .args(compile_cmdline(
            name,
            &exe,
            INPUT_WITH_WHITESPACE,
            OUTPUT,
            Vec::new(),
        ))
        .current_dir(tempdir)
        .envs(env_vars)
        .assert()
        .success();
    debug!("request stats (expecting cache hit)");
    if hit {
        get_stats(move |info| {
            assert_eq!(2, info.stats.compile_requests);
            assert_eq!(2, info.stats.requests_executed);
            if preprocessor_cache_mode {
                // Preprocessor cache mode hashes the input file, so whitespace
                // normalization does not work.
                assert_eq!(0, info.stats.cache_hits.all());
                assert_eq!(2, info.stats.cache_misses.all());
            } else {
                assert_eq!(1, info.stats.cache_hits.all());
                assert_eq!(1, info.stats.cache_misses.all());
            }
        });
    } else {
        get_stats(|info| {
            assert_eq!(2, info.stats.compile_requests);
            assert_eq!(2, info.stats.requests_executed);
            assert_eq!(0, info.stats.cache_hits.all());
            assert_eq!(2, info.stats.cache_misses.all());
        });
    }
}

/// Find `name` in PATH, skipping wrappers like ccache's symlinks: run as the
/// compiler, they run the next one in PATH, which can be an sccache symlink a
/// test put there, and the two run each other forever.
fn find_compiler_in_path(name: &str, cwd: &Path) -> Option<PathBuf> {
    which_in_all(name, env::var_os("PATH"), cwd)
        .ok()?
        .find(|path| {
            let real = path.canonicalize().unwrap_or_else(|_| path.clone());
            !matches!(
                real.file_stem().and_then(OsStr::to_str),
                Some("ccache" | "sccache")
            )
        })
}

#[cfg(unix)]
fn find_compilers() -> Vec<Compiler> {
    let cwd = env::current_dir().unwrap();
    COMPILERS
        .iter()
        .filter_map(|c| {
            find_compiler_in_path(c, &cwd).map(|full_path| Compiler {
                name: c,
                exe: full_path.into(),
                env_vars: vec![],
            })
        })
        .collect::<Vec<_>>()
}

#[cfg(target_env = "msvc")]
fn find_compilers() -> Vec<Compiler> {
    let tool = cc::Build::new()
        .opt_level(1)
        .host("x86_64-pc-windows-msvc")
        .target("x86_64-pc-windows-msvc")
        .debug(false)
        .get_compiler();
    vec![Compiler {
        name: "cl.exe",
        exe: tool.path().as_os_str().to_os_string(),
        env_vars: tool
            .get_envs()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    }]
}

fn find_cuda_compilers() -> Vec<Compiler> {
    let cwd = env::current_dir().unwrap();

    let candidates = match env::var_os("NOTEST_CUDA_COMPILERS") {
        Some(nc) => {
            let ncs = nc.into_string().unwrap();
            let not_candidates = ncs.split(':').collect::<Vec<_>>();
            CUDA_COMPILERS
                .iter()
                .filter(|&c| !not_candidates.contains(c))
                .collect::<Vec<_>>()
        }
        None => CUDA_COMPILERS.iter().collect::<Vec<_>>(),
    };

    // CUDA compilers like clang don't come with all of the components for compilation.
    // To consider a machine to have any cuda compilers we rely on the existence of `nvcc`

    match which("nvcc") {
        Ok(_) => candidates
            .iter()
            .filter_map(|c| {
                find_compiler_in_path(c, &cwd).map(|full_path| Compiler {
                    name: c,
                    exe: full_path.into(),
                    env_vars: vec![],
                })
            })
            .collect::<Vec<_>>(),
        Err(_) => {
            eprintln!(
                "unable to find `nvcc` in PATH={:?}",
                env::var_os("PATH").unwrap_or_default()
            );
            vec![]
        }
    }
}

// We detect the HIP Clang compiler through 2 methods:
// 1. If the env var HIP_CLANG_PATH is set, try $HIP_CLANG_PATH/clang. This is the same behavior as
//    hipcc, but is rarely know, so we have another option.
// 2. If the env var ROCM_PATH is set, try $ROCM_PATH/llvm/bin/clang. This is the location in
//    AMD's official debian packages.
// 3. Otherwise, just bail.
fn find_hip_compiler() -> Option<Compiler> {
    let env_vars: Vec<(OsString, OsString)> = env::vars_os()
        .filter(|(var, _)| !var.to_string_lossy().starts_with("SCCACHE_"))
        .collect();

    if let Ok(hip_clang_path) = env::var("HIP_CLANG_PATH") {
        let clang_path = Path::new(&hip_clang_path).join("clang");

        if let Ok(true) = clang_path.try_exists() {
            return Some(Compiler {
                name: "clang",
                exe: clang_path.into_os_string(),
                env_vars,
            });
        }
    }
    if let Ok(rocm_path) = env::var("ROCM_PATH") {
        let clang_path = Path::new(&rocm_path).join("llvm").join("bin").join("clang");

        if let Ok(true) = clang_path.try_exists() {
            return Some(Compiler {
                name: "hip",
                exe: clang_path.into_os_string(),
                env_vars,
            });
        }
    }
    None
}

// TODO: This runs multiple test cases, for multiple compilers. It should be
// split up to run them individually. In the current form, it is hard to see
// which sub test cases are executed, and if one fails, the remaining tests
// are not run.
#[test_case(true ; "with preprocessor cache")]
#[test_case(false ; "without preprocessor cache")]
#[cfg(any(unix, target_env = "msvc"))]
fn test_sccache_command(preprocessor_cache_mode: bool) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    let compilers = find_compilers();
    if compilers.is_empty() {
        warn!("No compilers found, skipping test");
    } else {
        // Ensure there's no existing sccache server running.
        stop_local_daemon();
        // Create the configurations
        let sccache_cfg = sccache_client_cfg(tempdir.path(), preprocessor_cache_mode);
        write_json_cfg(tempdir.path(), "sccache-cfg.json", &sccache_cfg);
        let sccache_cached_cfg_path = tempdir.path().join("sccache-cached-cfg");
        // Start a server.
        trace!("start server");
        start_local_daemon(
            &tempdir.path().join("sccache-cfg.json"),
            &sccache_cached_cfg_path,
        );
        for compiler in compilers {
            run_sccache_command_tests(compiler, tempdir.path(), preprocessor_cache_mode);
            zero_stats();
        }
        // The preprocessor dir is created as soon as the disk cache is used,
        // but entries are only written by compilers that support preprocessor
        // cache mode (not MSVC), so check for an actual entry file.
        let entries_dir = tempdir.path().join("client-cache").join("preprocessor");
        let has_entries = walkdir::WalkDir::new(&entries_dir)
            .into_iter()
            .filter_map(Result::ok)
            .any(|e| e.file_type().is_file() && e.file_name() != CACHEDIR_TAG_FILE_NAME);
        if has_entries {
            sccache_command()
                .arg("--debug-preprocessor-cache")
                .env("SCCACHE_CONF", tempdir.path().join("sccache-cfg.json"))
                .assert()
                .success()
                .stdout(predicate::str::contains(format!(
                    "Showing preprocessor entry file {}",
                    entries_dir.display()
                )));
        }
        stop_local_daemon();
    }
}

/// The assembler is what turns the compiler's output into the object file, so a
/// different assembler reporting the same version still has to be a cache miss.
/// Preprocessor cache mode is the interesting half of this: a hit there hands
/// back the object cache key stored with the entry, so the assembler has to be
/// part of that key too.
#[test_case(true ; "with preprocessor cache")]
#[test_case(false ; "without preprocessor cache")]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_assembler_affects_cache(preprocessor_cache_mode: bool) {
    use fs_err::os::unix::fs::OpenOptionsExt;

    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    // GCC always assembles by spawning `as`, so it needs no flag to opt into
    // this, unlike clang.
    let compiler = match find_compilers().into_iter().find(|c| c.name == "gcc") {
        Some(compiler) => compiler,
        None => {
            warn!("No gcc found, skipping test");
            return;
        }
    };
    let assembler = Command::new(&compiler.exe)
        .arg("-print-prog-name=as")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .and_then(|name| which_in(name, env::var_os("PATH"), env::current_dir().unwrap()).ok());
    let assembler = match assembler {
        Some(assembler) => assembler,
        None => {
            warn!("No assembler found, skipping test");
            return;
        }
    };

    // Something that assembles identically and reports the same version, but
    // isn't the same file, the way a distro rebuild wouldn't be.
    let bindir = tempdir.path().join("bin");
    fs::create_dir_all(&bindir).unwrap();
    let mut wrapper = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o777)
        .open(bindir.join("as"))
        .unwrap();
    writeln!(wrapper, "#!/bin/sh\nexec {} \"$@\"", assembler.display()).unwrap();
    drop(wrapper);

    let path = env::var_os("PATH").unwrap();
    let mut wrapper_first = OsString::from(&bindir);
    wrapper_first.push(":");
    wrapper_first.push(&path);

    copy_to_tempdir(&[INPUT], tempdir.path());
    let sccache_cfg = sccache_client_cfg(tempdir.path(), preprocessor_cache_mode);
    write_json_cfg(tempdir.path(), "sccache-cfg.json", &sccache_cfg);
    let cached_cfg = tempdir.path().join("sccache-cached-cfg");

    // The compiler is only looked at once per server, so anything that wants a
    // fresh look at the assembler needs a fresh server.
    let compile = |path: &OsString, expected_hits: u64| {
        stop_local_daemon();
        start_local_daemon(&tempdir.path().join("sccache-cfg.json"), &cached_cfg);
        zero_stats();
        fs::remove_file(tempdir.path().join(OUTPUT)).ok();
        sccache_command()
            .args(compile_cmdline(
                compiler.name,
                &compiler.exe,
                INPUT,
                OUTPUT,
                Vec::new(),
            ))
            .current_dir(tempdir.path())
            .env("PATH", path)
            .assert()
            .success();
        get_stats(move |info| {
            assert_eq!(expected_hits, info.stats.cache_hits.all());
            assert_eq!(1 - expected_hits, info.stats.cache_misses.all());
        });
    };

    compile(&path, 0);
    compile(&wrapper_first, 0);
    // Back to the assembler the cache was populated with.
    compile(&path, 1);
    stop_local_daemon();
}

#[test_case(true ; "with preprocessor cache")]
#[test_case(false ; "without preprocessor cache")]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_clang_assembler_probed_on_demand(preprocessor_cache_mode: bool) {
    use fs_err::os::unix::fs::OpenOptionsExt;

    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let compiler = match find_compilers().into_iter().find(|c| c.name == "clang") {
        Some(compiler) => compiler,
        None => {
            warn!("No clang found, skipping test");
            return;
        }
    };
    let assembler = match which("as") {
        Ok(assembler) => assembler,
        Err(_) => {
            warn!("No assembler found, skipping test");
            return;
        }
    };

    // An assembler that notes every time it is asked for its version, which
    // only the probe does.
    let bindir = tempdir.path().join("bin");
    let probes = tempdir.path().join("probes");
    fs::create_dir_all(&bindir).unwrap();
    let mut wrapper = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o777)
        .open(bindir.join("as"))
        .unwrap();
    writeln!(
        wrapper,
        "#!/bin/sh\nfor arg in \"$@\"; do [ \"$arg\" = --version ] && echo >> '{}'; done\nexec {} \"$@\"",
        probes.display(),
        assembler.display()
    )
    .unwrap();
    drop(wrapper);
    let probe_count = || {
        fs::read_to_string(&probes)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };

    copy_to_tempdir(&[INPUT], tempdir.path());
    let sccache_cfg = sccache_client_cfg(tempdir.path(), preprocessor_cache_mode);
    write_json_cfg(tempdir.path(), "sccache-cfg.json", &sccache_cfg);
    let cached_cfg = tempdir.path().join("sccache-cached-cfg");

    // Clang looks next to itself before PATH, but COMPILER_PATH comes first.
    let compile = |wrapped: bool, extra_args: Vec<OsString>, expected_hits: u64| {
        zero_stats();
        fs::remove_file(tempdir.path().join(OUTPUT)).ok();
        let mut cmd = sccache_command();
        if wrapped {
            cmd.env("COMPILER_PATH", &bindir);
        }
        cmd.args(compile_cmdline(
            compiler.name,
            &compiler.exe,
            INPUT,
            OUTPUT,
            extra_args,
        ))
        .current_dir(tempdir.path())
        .assert()
        .success();
        get_stats(move |info| {
            assert_eq!(expected_hits, info.stats.cache_hits.all());
            assert_eq!(1 - expected_hits, info.stats.cache_misses.all());
        });
    };
    let external = || vec![OsString::from("-fno-integrated-as")];

    stop_local_daemon();
    start_local_daemon(&tempdir.path().join("sccache-cfg.json"), &cached_cfg);
    // The integrated assembler is the default, and it needs no probing.
    compile(true, Vec::new(), 0);
    assert_eq!(0, probe_count());
    compile(true, external(), 0);
    assert_eq!(1, probe_count());
    // The server keeps what it found for the next compilations.
    compile(true, external(), 1);
    assert_eq!(1, probe_count());

    // A different assembler still makes a different key.
    stop_local_daemon();
    start_local_daemon(&tempdir.path().join("sccache-cfg.json"), &cached_cfg);
    compile(false, external(), 0);
    stop_local_daemon();
}

/// clang and an ld.lld of the same LLVM release that can hand ThinLTO backend
/// jobs to a distributor. The clang is
/// `$DTLTO_CLANG_PATH/clang` if that is set, so the `clang` on PATH, which the
/// other tests use, can stay as it is; otherwise the `clang` on PATH.
fn find_dtlto_toolchain() -> Option<(PathBuf, PathBuf)> {
    match env::var_os("DTLTO_CLANG_PATH") {
        Some(dir) => {
            let clang = Path::new(&dir).join("clang");
            let toolchain = probe_dtlto_toolchain(clang.clone());
            assert!(
                toolchain.is_some(),
                "DTLTO_CLANG_PATH is set, but {} has no matching DTLTO-capable ld.lld",
                clang.display()
            );
            toolchain
        }
        None => probe_dtlto_toolchain(which("clang").ok()?),
    }
}

fn probe_dtlto_toolchain(clang: PathBuf) -> Option<(PathBuf, PathBuf)> {
    let stdout = |exe: &Path, arg: &str| -> Option<String> {
        let output = Command::new(exe).arg(arg).output().ok()?;
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    let version_after = |text: &str, marker: &str| -> Option<String> {
        let (_, rest) = text.split_once(marker)?;
        Some(rest.split_whitespace().next()?.to_owned())
    };
    let lld = PathBuf::from(stdout(&clang, "-print-prog-name=ld.lld")?.trim());
    if !stdout(&lld, "--help")?.contains("--thinlto-distributor=") {
        return None;
    }
    let clang_version = stdout(&clang, "--version")?;
    // Apple clang numbers its releases differently from LLVM.
    if clang_version.starts_with("Apple")
        || version_after(&clang_version, "clang version ")
            != version_after(&stdout(&lld, "--version")?, "LLD ")
    {
        return None;
    }
    Some((clang, lld))
}

/// lld's DTLTO hands the ThinLTO backend jobs to `sccache --dtlto`. The job
/// for `b` imports from `a`, so changing only `a` has to miss `b` too, even
/// though `b.o` is the same; and the per-link names lld gives the index files
/// must not get in the way of hits.
#[test]
#[cfg(unix)]
fn test_thinlto_backend_compiles() {
    let _ = env_logger::try_init();
    let Some((clang, lld)) = find_dtlto_toolchain() else {
        warn!("No clang with a DTLTO-capable ld.lld found, skipping test");
        return;
    };
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    let dir = tempdir.path();
    write_source(dir, "a.c", "int helper(int x) { return x * BODY; }\n");
    write_source(
        dir,
        "b.c",
        "int helper(int);\nint entry(int x) { return helper(x); }\n",
    );
    // DTLTO is ELF and COFF only; -nostdlib -shared needs no target sysroot.
    let target = format!("--target={}-unknown-linux-gnu", env::consts::ARCH);

    let sccache_cfg = sccache_client_cfg(dir, false);
    write_json_cfg(dir, "sccache-cfg.json", &sccache_cfg);
    stop_local_daemon();
    start_local_daemon(
        &dir.join("sccache-cfg.json"),
        &dir.join("sccache-cached-cfg"),
    );

    // Returns the linked library; the first link of each body misses
    // everything, so it is what clang itself builds.
    let link = |body: u32, hits: u64, misses: u64| -> Vec<u8> {
        for (src, obj) in [("a.c", "a.o"), ("b.c", "b.o")] {
            prune_command(Command::new(&clang))
                .args([&target, "-O2", "-flto=thin", "-c", src, "-o", obj])
                .arg(format!("-DBODY={body}"))
                .current_dir(dir)
                .assert()
                .success();
        }
        zero_stats();
        prune_command(Command::new(&clang))
            .args([&target, "-O2", "-flto=thin", "-nostdlib", "-shared"])
            .arg(format!("--ld-path={}", lld.display()))
            .args(["b.o", "a.o", "-o", "lib.so"])
            .arg(format!(
                "-fthinlto-distributor={}",
                env!("CARGO_BIN_EXE_sccache")
            ))
            .arg("-Xthinlto-distributor=--dtlto")
            .current_dir(dir)
            .assert()
            .success();
        get_stats(move |info| {
            assert_eq!(hits, *info.stats.cache_hits.get("LLVM IR").unwrap_or(&0));
            assert_eq!(
                misses,
                *info.stats.cache_misses.get("LLVM IR").unwrap_or(&0)
            );
            assert_eq!(0, info.stats.cache_errors.all());
        });
        fs::read(dir.join("lib.so")).unwrap()
    };

    let built_3 = link(3, 0, 2);
    assert_eq!(built_3, link(3, 2, 0));
    let built_5 = link(5, 0, 2);
    assert_ne!(built_3, built_5);
    assert_eq!(built_3, link(3, 2, 0));
    stop_local_daemon();
}

#[cfg(target_os = "macos")]
fn start_multiarch_server(tempdir: &Path, preprocessor_cache_mode: bool) -> Option<Compiler> {
    let compiler = match find_compilers().into_iter().find(|c| c.name == "clang") {
        Some(compiler) => compiler,
        None => {
            warn!("No clang found, skipping test");
            return None;
        }
    };

    stop_local_daemon();
    let sccache_cfg = sccache_client_cfg(tempdir, preprocessor_cache_mode);
    write_json_cfg(tempdir, "sccache-cfg.json", &sccache_cfg);
    // `sccache_command` strips SCCACHE_* variables, so opt the server into
    // multi-arch caching explicitly.
    assert!(
        sccache_command()
            .arg("--start-server")
            .env("SCCACHE_CONF", tempdir.join("sccache-cfg.json"))
            .env("SCCACHE_CACHED_CONF", tempdir.join("sccache-cached-cfg"))
            .env("SCCACHE_CACHE_MULTIARCH", "1")
            .status()
            .unwrap()
            .success()
    );
    Some(compiler)
}

/// Writes a source file dated in the past, so that the preprocessor cache
/// doesn't consider it too recent to be trusted.
#[cfg(target_os = "macos")]
fn write_past_source(tempdir: &Path, filename: &str, contents: &str) {
    write_source(tempdir, filename, contents);
    let past = filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(10));
    filetime::set_file_times(tempdir.join(filename), past, past).unwrap();
}

#[cfg(target_os = "macos")]
fn compile_multiarch(
    tempdir: &Path,
    compiler: &Compiler,
    args: &[OsString],
    expected_hits: u64,
    expected_misses: u64,
) {
    fs::remove_file(tempdir.join(OUTPUT)).ok();
    sccache_command()
        .args(args)
        .current_dir(tempdir)
        .envs(compiler.env_vars.clone())
        .assert()
        .success();
    get_stats(move |info| {
        assert_eq!(expected_hits, info.stats.cache_hits.all());
        assert_eq!(expected_misses, info.stats.cache_misses.all());
    });
}

#[cfg(target_os = "macos")]
fn slice_symbols(object: &Path, arch: &str) -> String {
    let output = Command::new("nm")
        .args(["-arch", arch])
        .arg(object)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

#[cfg(target_os = "macos")]
const MULTIARCH_INCLUDING_SRC: &str = "#ifdef __SSE2__\n#include \"sse2_impl.h\"\n#endif\n\
                                       #ifdef __ARM_NEON\n#include \"neon_impl.h\"\n#endif\n\
                                       int common(void) { return 0; }\n";

/// Code guarded by a macro only one target defines (`__SSE2__`, `__ARM_NEON`)
/// must reach the key, or editing it hands back a stale slice. In a header,
/// every pass's include files must be tracked by the preprocessor cache too.
#[test_case(true, false ; "with preprocessor cache, code in the source")]
#[test_case(false, false ; "without preprocessor cache, code in the source")]
#[test_case(true, true ; "with preprocessor cache, code in headers")]
#[test_case(false, true ; "without preprocessor cache, code in headers")]
#[cfg(target_os = "macos")]
fn test_multiarch_slice_specific_code_affects_cache(
    preprocessor_cache_mode: bool,
    in_headers: bool,
) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    let Some(compiler) = start_multiarch_server(tempdir.path(), preprocessor_cache_mode) else {
        return;
    };

    const SRC: &str = "multiarch.c";
    let write_slices = |sse2_symbol: &str, neon_symbol: &str| {
        let sse2 = format!("int {sse2_symbol}(void) {{ return 1; }}\n");
        let neon = format!("int {neon_symbol}(void) {{ return 2; }}\n");
        if in_headers {
            write_past_source(tempdir.path(), SRC, MULTIARCH_INCLUDING_SRC);
            write_past_source(tempdir.path(), "sse2_impl.h", &sse2);
            write_past_source(tempdir.path(), "neon_impl.h", &neon);
        } else {
            let source = format!(
                "#ifdef __SSE2__\n{sse2}#endif\n#ifdef __ARM_NEON\n{neon}#endif\n\
                 int common(void) {{ return 0; }}\n"
            );
            write_past_source(tempdir.path(), SRC, &source);
        }
    };
    let args = compile_cmdline(
        compiler.name,
        &compiler.exe,
        SRC,
        OUTPUT,
        vec_from!(OsString, "-arch", "x86_64", "-arch", "arm64"),
    );
    let compile = |sse2_symbol: &str, neon_symbol: &str, expected_hits, expected_misses| {
        write_slices(sse2_symbol, neon_symbol);
        compile_multiarch(
            tempdir.path(),
            &compiler,
            &args,
            expected_hits,
            expected_misses,
        );
    };
    let object = tempdir.path().join(OUTPUT);

    zero_stats();
    compile("sse2_v1", "neon_v1", 0, 1);
    compile("sse2_v1", "neon_v1", 1, 1);
    compile("sse2_v2", "neon_v1", 1, 2);
    assert!(slice_symbols(&object, "x86_64").contains("_sse2_v2"));
    assert!(slice_symbols(&object, "arm64").contains("_neon_v1"));
    compile("sse2_v2", "neon_v2", 1, 3);
    assert!(slice_symbols(&object, "x86_64").contains("_sse2_v2"));
    assert!(slice_symbols(&object, "arm64").contains("_neon_v2"));
    stop_local_daemon();
}

/// clang's per-arch jobs all write the same depfile, so it lists the last
/// `-arch`'s includes only; sccache must match it on a miss and on a hit.
#[test_case(true ; "with preprocessor cache")]
#[test_case(false ; "without preprocessor cache")]
#[cfg(target_os = "macos")]
fn test_multiarch_depfile_matches_compiler(preprocessor_cache_mode: bool) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    let Some(compiler) = start_multiarch_server(tempdir.path(), preprocessor_cache_mode) else {
        return;
    };

    const SRC: &str = "multiarch.c";
    const DEPFILE: &str = "multiarch.d";
    write_past_source(tempdir.path(), SRC, MULTIARCH_INCLUDING_SRC);
    write_past_source(tempdir.path(), "sse2_impl.h", "int sse2(void);\n");
    write_past_source(tempdir.path(), "neon_impl.h", "int neon(void);\n");
    let depfile = tempdir.path().join(DEPFILE);

    zero_stats();
    let mut expected_misses = 0;
    for archs in [["x86_64", "arm64"], ["arm64", "x86_64"]] {
        let args = compile_cmdline(
            compiler.name,
            &compiler.exe,
            SRC,
            OUTPUT,
            vec_from!(
                OsString, "-arch", archs[0], "-arch", archs[1], "-MD", "-MF", DEPFILE
            ),
        );
        let status = Command::new(&args[0])
            .args(&args[1..])
            .current_dir(tempdir.path())
            .envs(compiler.env_vars.clone())
            .status()
            .unwrap();
        assert!(status.success());
        let expected = fs::read_to_string(&depfile).unwrap();
        let (last, other) = match archs[1] {
            "arm64" => ("neon_impl.h", "sse2_impl.h"),
            _ => ("sse2_impl.h", "neon_impl.h"),
        };
        assert!(expected.contains(last) && !expected.contains(other));

        expected_misses += 1;
        for expected_hits in [expected_misses - 1, expected_misses] {
            fs::remove_file(&depfile).unwrap();
            compile_multiarch(
                tempdir.path(),
                &compiler,
                &args,
                expected_hits,
                expected_misses,
            );
            assert_eq!(fs::read_to_string(&depfile).unwrap(), expected);
        }
    }
    stop_local_daemon();
}

#[cfg(unix)]
fn find_gcc_or_clang() -> Option<Compiler> {
    let compiler = find_compilers()
        .into_iter()
        .find(|c| c.name == "gcc" || c.name == "clang");
    if compiler.is_none() {
        warn!("No gcc or clang found, skipping test");
    }
    compiler
}

#[cfg(unix)]
fn restart_local_daemon_with(dir: &Path, cfg: &sccache::config::FileConfig) {
    write_json_cfg(dir, "sccache-cfg.json", cfg);
    stop_local_daemon();
    start_local_daemon(
        &dir.join("sccache-cfg.json"),
        &dir.join("sccache-cached-cfg"),
    );
}

/// A preprocessor cache entry sccache cannot read, whether truncated or in a
/// format it does not know, must not fail the compilation.
#[test]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_unreadable_preprocessor_cache_entry_is_a_miss() {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    copy_to_tempdir(&[INPUT], tempdir.path());
    // Preprocessor cache mode does not store an entry for a file modified
    // during the compilation.
    let backdated =
        filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(10));
    filetime::set_file_times(tempdir.path().join(INPUT), backdated, backdated).unwrap();

    let sccache_cfg = sccache_client_cfg(tempdir.path(), true);
    restart_local_daemon_with(tempdir.path(), &sccache_cfg);

    let compile = |expected_hits: u64| {
        zero_stats();
        fs::remove_file(tempdir.path().join(OUTPUT)).ok();
        sccache_command()
            .args(compile_cmdline(
                compiler.name,
                &compiler.exe,
                INPUT,
                OUTPUT,
                Vec::new(),
            ))
            .current_dir(tempdir.path())
            .envs(compiler.env_vars.clone())
            .assert()
            .success();
        get_stats(move |info| {
            assert_eq!(expected_hits, info.stats.cache_hits.all());
            assert_eq!(1 - expected_hits, info.stats.cache_misses.all());
        });
    };

    compile(0);

    let entries: Vec<_> =
        walkdir::WalkDir::new(sccache_cfg.cache.disk.unwrap().dir.join("preprocessor"))
            .into_iter()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_type().is_file())
            .collect();
    assert!(
        !entries.is_empty(),
        "no preprocessor cache entry was stored"
    );
    for entry in entries {
        fs::write(entry.path(), [0xff]).unwrap();
    }

    // The object is still cached; only the preprocessor cache is unusable.
    compile(1);
    stop_local_daemon();
}

/// Basedirs make every checkout listed share one preprocessor cache entry, so
/// the include files the entry records have to be checked in the tree being
/// compiled. Two checkouts whose headers disagree cannot have the same object.
/// See issue #2863.
#[test]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_basedirs_preprocessor_cache_checks_own_tree() {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    // The two trees differ only in a header: offsetof(struct S, b) is 4 in the
    // first and 8 in the second, which the object file spells out.
    let trees: Vec<PathBuf> = ["treea", "treeb"]
        .iter()
        .map(|name| tempdir.path().join(name))
        .collect();
    let backdated =
        filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(10));
    for (tree, fields) in trees
        .iter()
        .zip(["int a; int b;", "int a; int pad; int b;"])
    {
        fs::create_dir_all(tree.join("inc")).unwrap();
        let header = tree.join("inc").join("cfg.h");
        fs::write(&header, format!("struct S {{ {fields} }};\n")).unwrap();
        let source = tree.join("main.c");
        fs::write(
            &source,
            "#include \"cfg.h\"\n\
             int offset_of_b(void) { return (int)__builtin_offsetof(struct S, b); }\n",
        )
        .unwrap();
        // Preprocessor cache mode refuses to record files modified during the
        // compilation, and would not store an entry at all otherwise.
        for file in [&header, &source] {
            filetime::set_file_times(file, backdated, backdated).unwrap();
        }
    }

    let mut sccache_cfg = sccache_client_cfg(tempdir.path(), true);
    sccache_cfg.basedirs = trees
        .iter()
        .map(|tree| tree.to_str().unwrap().to_string())
        .collect();
    restart_local_daemon_with(tempdir.path(), &sccache_cfg);
    zero_stats();

    let compile = |tree: &Path| {
        sccache_command()
            .args(compile_cmdline(
                compiler.name,
                &compiler.exe,
                "main.c",
                "main.o",
                vec![OsString::from(format!("-I{}", tree.join("inc").display()))],
            ))
            .current_dir(tree)
            .envs(compiler.env_vars.clone())
            .assert()
            .success();
        fs::read(tree.join("main.o")).unwrap()
    };

    let object_a = compile(&trees[0]);
    let object_b = compile(&trees[1]);
    assert!(
        object_a != object_b,
        "treeb was handed treea's object file despite a different cfg.h"
    );
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    // And the cache still works: treea's object is in it.
    fs::remove_file(trees[0].join("main.o")).unwrap();
    assert!(
        object_a == compile(&trees[0]),
        "treea's object came back changed"
    );
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    stop_local_daemon();
}

const DEPFILE_SOURCE: &str =
    "#include \"cfg.h\"\nint size_of_s(void) { return sizeof(struct S); }\n";
const DEPFILE_HEADER: &str = "struct S { int a; };\n";

// Preprocessor cache mode refuses to record files modified during the
// compilation, and would not store an entry at all otherwise.
#[cfg(unix)]
fn write_backdated(path: &Path, contents: &str) {
    let backdated =
        filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(10));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
    filetime::set_file_times(path, backdated, backdated).unwrap();
}

/// Compiles `dir/main.c` with `-MD` and returns the dependency file.
#[cfg(all(unix, not(target_os = "macos")))]
fn compile_with_depfile(compiler: &Compiler, dir: &Path, include: &Path) -> String {
    sccache_command()
        .args(compile_cmdline(
            compiler.name,
            &compiler.exe,
            "main.c",
            "main.o",
            vec![
                OsString::from(format!("-I{}", include.display())),
                "-MD".into(),
                "-MF".into(),
                "main.d".into(),
            ],
        ))
        .current_dir(dir)
        .envs(compiler.env_vars.clone())
        .assert()
        .success();
    fs::read_to_string(dir.join("main.d")).unwrap()
}

/// A dependency file restored from an entry another checkout stored names this
/// checkout's files, not the other one's. A checkout whose root make would have
/// to escape compiles instead and gets the compiler's dependency file.
#[test_case("treeb", "treeb", 1 ; "plain root")]
#[test_case("tree b", "tree\\ b", 0 ; "root needing escaping")]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_basedirs_depfile_names_own_tree(name_b: &str, escaped_b: &str, hits: u64) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    let trees: Vec<PathBuf> = ["treea", name_b]
        .iter()
        .map(|name| tempdir.path().join(name))
        .collect();
    for tree in &trees {
        write_backdated(&tree.join("inc").join("cfg.h"), DEPFILE_HEADER);
        write_backdated(&tree.join("main.c"), DEPFILE_SOURCE);
    }

    let mut sccache_cfg = sccache_client_cfg(tempdir.path(), true);
    sccache_cfg.basedirs = trees
        .iter()
        .map(|tree| tree.to_str().unwrap().to_string())
        .collect();
    restart_local_daemon_with(tempdir.path(), &sccache_cfg);
    zero_stats();

    let compile = |tree: &Path| compile_with_depfile(&compiler, tree, &tree.join("inc"));

    let depfile_a = compile(&trees[0]);
    let header_a = trees[0].join("inc").join("cfg.h");
    assert!(
        depfile_a.contains(header_a.to_str().unwrap()),
        "{depfile_a}"
    );

    // With a plain root, a preprocessor cache hit, which restores the
    // dependency file from the cache.
    let depfile_b = compile(&trees[1]);
    get_stats(move |info| {
        assert_eq!(hits, info.stats.cache_hits.all());
        assert_eq!(2 - hits, info.stats.cache_misses.all());
    });
    assert_eq!(depfile_b, depfile_a.replace("treea", escaped_b));

    stop_local_daemon();
}

/// A compilation outside every basedir has no tree root to put back into a
/// dependency file stored from a tree, so a hit on such an entry is compiled
/// instead.
#[test]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_basedirs_depfile_outside_basedirs() {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    let tree = tempdir.path().join("tree");
    let outside = tempdir.path().join("outside");
    let include = tree.join("inc");
    let header = include.join("cfg.h");
    write_backdated(&header, DEPFILE_HEADER);
    write_backdated(&tree.join("main.c"), DEPFILE_SOURCE);
    write_backdated(&outside.join("main.c"), DEPFILE_SOURCE);

    let mut sccache_cfg = sccache_client_cfg(tempdir.path(), true);
    sccache_cfg.basedirs = vec![tree.to_str().unwrap().to_string()];
    restart_local_daemon_with(tempdir.path(), &sccache_cfg);
    zero_stats();

    // Both include the tree's header, so they share an object.
    let compile = |dir: &Path| compile_with_depfile(&compiler, dir, &include);

    compile(&tree);
    // Preprocessed locally: a hit, with the dependency file from the compiler.
    compile(&outside);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });
    // A preprocessor cache hit, whose dependency file cannot be restored here.
    fs::remove_file(outside.join("main.d")).unwrap();
    let depfile = compile(&outside);
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });
    assert!(depfile.contains(header.to_str().unwrap()), "{depfile:?}");
    assert!(!depfile.contains('\0'), "{depfile:?}");

    stop_local_daemon();
}

/// A header read from a basedir other than the source's, here an out-of-source
/// build tree, must be checked where the compiler found it, even when the
/// source's basedir holds a file of the same name at the same relative path.
#[test]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_basedirs_preprocessor_cache_checks_header_in_other_basedir() {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    let src = tempdir.path().join("src");
    let build = tempdir.path().join("build");
    let header = build.join("gen").join("config.h");
    let decoy = src.join("gen").join("config.h");
    let source = src.join("main.c");
    for dir in [&src, &build] {
        fs::create_dir_all(dir.join("gen")).unwrap();
    }
    let backdated =
        filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(10));
    // Preprocessor cache mode refuses to record files modified during the
    // compilation, and would not store an entry at all otherwise.
    let write_backdated = |path: &Path, contents: &str| {
        fs::write(path, contents).unwrap();
        filetime::set_file_times(path, backdated, backdated).unwrap();
    };
    write_backdated(
        &source,
        "#include <gen/config.h>\nint value(void) { return CONFIG_VALUE; }\n",
    );
    write_backdated(&header, "#define CONFIG_VALUE 111\n");
    // Never opened: angle brackets skip the source's own directory.
    write_backdated(&decoy, "#define CONFIG_VALUE 111\n");

    let mut sccache_cfg = sccache_client_cfg(tempdir.path(), true);
    sccache_cfg.basedirs = [&src, &build]
        .iter()
        .map(|dir| dir.to_str().unwrap().to_string())
        .collect();
    restart_local_daemon_with(tempdir.path(), &sccache_cfg);
    zero_stats();

    let object = src.join("main.o");
    let compile = || {
        sccache_command()
            .args(compile_cmdline(
                compiler.name,
                &compiler.exe,
                source.to_str().unwrap(),
                object.to_str().unwrap(),
                vec![OsString::from(format!("-I{}", build.display()))],
            ))
            .current_dir(&src)
            .envs(compiler.env_vars.clone())
            .assert()
            .success();
        fs::read(&object).unwrap()
    };

    let first = compile();
    write_backdated(&header, "#define CONFIG_VALUE 222\n");
    let second = compile();
    assert!(
        first != second,
        "the object for the old build/gen/config.h was returned after it changed"
    );
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    fs::remove_file(&object).unwrap();
    assert!(second == compile(), "the object came back changed");
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    stop_local_daemon();
}

/// `SCCACHE_BASEDIRS` set for each compile rather than for the server: each
/// checkout names only its own root and the second one still hits.
#[test_case(true ; "with preprocessor cache")]
#[test_case(false ; "without preprocessor cache")]
#[cfg(unix)]
fn test_basedirs_from_compile_env(preprocessor_cache_mode: bool) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    // The compiler sees the real path, not the macOS /var symlink.
    let root = fs::canonicalize(tempdir.path()).unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    let trees: Vec<PathBuf> = ["treea", "treeb", "treec"]
        .iter()
        .map(|name| root.join(name))
        .collect();
    let backdated =
        filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(10));
    for tree in &trees {
        fs::create_dir_all(tree.join("inc")).unwrap();
        let header = tree.join("inc").join("cfg.h");
        fs::write(&header, "#define VALUE 42\n").unwrap();
        let source = tree.join("main.c");
        fs::write(
            &source,
            "#include \"cfg.h\"\nint value(void) { return VALUE; }\n",
        )
        .unwrap();
        // Preprocessor cache mode refuses to record files modified during the
        // compilation, and would not store an entry at all otherwise.
        for file in [&header, &source] {
            filetime::set_file_times(file, backdated, backdated).unwrap();
        }
    }

    let sccache_cfg = sccache_client_cfg(&root, preprocessor_cache_mode);
    restart_local_daemon_with(&root, &sccache_cfg);
    zero_stats();

    let compile = |tree: &Path, basedirs: Option<&Path>, hits: u64, misses: u64| {
        let mut cmd = sccache_command();
        cmd.args(compile_cmdline(
            compiler.name,
            &compiler.exe,
            tree.join("main.c").to_str().unwrap(),
            "main.o",
            vec![
                OsString::from(format!("-I{}", tree.join("inc").display())),
                // Without the preprocessor cache only arguments like this one
                // carry the tree into the key.
                OsString::from(format!(
                    "-fdebug-prefix-map={}=.",
                    tree.join("inc").display()
                )),
            ],
        ))
        .current_dir(tree)
        .envs(compiler.env_vars.clone());
        if let Some(basedirs) = basedirs {
            cmd.env("SCCACHE_BASEDIRS", basedirs);
        }
        cmd.assert().success();
        get_stats(move |info| {
            assert_eq!(hits, info.stats.cache_hits.all());
            assert_eq!(misses, info.stats.cache_misses.all());
        });
    };

    compile(&trees[0], Some(&trees[0]), 0, 1);
    compile(&trees[1], Some(&trees[1]), 1, 1);
    // Without it, the absolute paths keep the third tree apart.
    compile(&trees[2], None, 1, 2);

    stop_local_daemon();
}

/// With `SCCACHE_BASEDIRS_GIT_ROOT` a source file that expands `__FILE__` is shared between
/// checkouts, also when built outside of them, and its dependency file names the files of the
/// checkout it is restored in. Preprocessor cache mode keeps entries per checkout, so it doesn't
/// miss a header that only one of them has, and apart from those made with the option off.
#[test]
#[cfg(unix)]
fn test_basedirs_git_root() {
    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };
    let tempdir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tempdir.path()).unwrap();
    restart_local_daemon_with(&root, &sccache_client_cfg(&root, true));
    for checkout in ["a", "b", "c"] {
        let dir = root.join(checkout);
        fs::create_dir_all(dir.join(".git")).unwrap();
        write_backdated(
            &dir.join("main.c"),
            "#include \"h.h\"\nconst char *file = __FILE__;\n",
        );
        write_backdated(&dir.join("inc/h.h"), "int x;\n");
    }
    // Found before inc/h.h, as the source's own directory is searched first.
    write_backdated(&root.join("c/h.h"), "int y;\n");

    let compile_with = |checkout: &str, git_root: &str| {
        let dir = root.join(checkout);
        sccache_command()
            .args(compile_cmdline(
                compiler.name,
                &compiler.exe,
                dir.join("main.c").to_str().unwrap(),
                "main.o",
                vec![
                    OsString::from(format!("-I{}", dir.join("inc").display())),
                    "-MD".into(),
                    "-MF".into(),
                    dir.join("main.d").into(),
                ],
            ))
            .current_dir(&root)
            .env("SCCACHE_CONF", root.join("sccache-cfg.json"))
            .env("SCCACHE_BASEDIRS_GIT_ROOT", git_root)
            .assert()
            .success();
    };
    let compile = |checkout: &str| compile_with(checkout, "true");
    let stats = |hits, misses, direct_hits, direct_misses| {
        get_stats(move |info| {
            assert_eq!(hits, info.stats.cache_hits.all());
            assert_eq!(misses, info.stats.cache_misses.all());
            assert_eq!(direct_hits, info.stats.direct_cache_hits.all());
            assert_eq!(direct_misses, info.stats.direct_cache_misses.all());
        });
    };
    zero_stats();
    compile("a");
    compile("b");
    stats(1, 1, 0, 2);
    compile("c");
    stats(1, 2, 0, 3);
    compile("a");
    stats(2, 2, 1, 3);
    // A preprocessor cache hit restores the dependency file a stored with its object, naming b's
    // files.
    compile("b");
    stats(3, 2, 2, 3);
    let depfile = fs::read_to_string(root.join("b/main.d")).unwrap();
    assert!(
        depfile.contains(root.join("b/inc/h.h").to_str().unwrap())
            && !depfile.contains(root.join("a").to_str().unwrap()),
        "{depfile}"
    );
    // Turned off, b's entry no longer hands back the object a built.
    compile_with("b", "false");
    stats(3, 3, 2, 4);

    stop_local_daemon();
}

#[test]
fn test_stats_no_server() {
    // Ensure there's no existing sccache server running.
    stop_local_daemon();
    get_stats(|_| {});
    // The text output says the zeros come from no server, not a live one.
    sccache_command()
        .arg("--show-stats")
        .assert()
        .success()
        .stderr(predicate::str::contains("no server responded"))
        .stdout(predicate::str::contains("no server responded").not());
    assert!(
        !stop_local_daemon(),
        "Server shouldn't be running after --show-stats"
    );
}

#[test]
fn test_stats_text_live_server_with_no_requests() {
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    stop_local_daemon();
    let sccache_cfg = sccache_client_cfg(tempdir.path(), false);
    write_json_cfg(tempdir.path(), "sccache-cfg.json", &sccache_cfg);
    start_local_daemon(
        &tempdir.path().join("sccache-cfg.json"),
        &tempdir.path().join("sccache-cached-cfg"),
    );
    // A running server with zero requests is reported without the note.
    sccache_command()
        .arg("--show-stats")
        .assert()
        .success()
        .stdout(predicate::str::is_match(r"Compile requests\s+0\n").unwrap())
        .stderr(predicate::str::contains("no server responded").not());
    stop_local_daemon();
}

#[test_case(true ; "with preprocessor cache")]
#[test_case(false ; "without preprocessor cache")]
#[cfg(any(unix, target_env = "msvc"))]
fn test_cuda_sccache_command(preprocessor_cache_mode: bool) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    let compilers = find_cuda_compilers();
    println!(
        "CUDA compilers: {:?}",
        compilers
            .iter()
            .map(|c| c.exe.to_string_lossy())
            .collect::<Vec<_>>()
    );
    if compilers.is_empty() {
        warn!("No compilers found, skipping test");
    } else {
        // Ensure there's no existing sccache server running.
        stop_local_daemon();
        // Create the configurations
        let sccache_cfg = sccache_client_cfg(tempdir.path(), preprocessor_cache_mode);
        write_json_cfg(tempdir.path(), "sccache-cfg.json", &sccache_cfg);
        let sccache_cached_cfg_path = tempdir.path().join("sccache-cached-cfg");
        // Start a server.
        trace!("start server");
        start_local_daemon(
            &tempdir.path().join("sccache-cfg.json"),
            &sccache_cached_cfg_path,
        );
        for compiler in compilers {
            match compiler.name {
                "nvcc" => run_sccache_nvcc_cuda_command_tests(compiler, tempdir.path()),
                "clang++" => run_sccache_clang_cuda_command_tests(compiler, tempdir.path()),
                _ => {}
            }
            zero_stats();
        }
        stop_local_daemon();
    }
}

#[test_case(true ; "with preprocessor cache")]
#[test_case(false ; "without preprocessor cache")]
#[cfg(any(unix, target_env = "msvc"))]
fn test_hip_sccache_command(preprocessor_cache_mode: bool) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    if let Some(compiler) = find_hip_compiler() {
        stop_local_daemon();
        // Create the configurations
        let sccache_cfg = sccache_client_cfg(tempdir.path(), preprocessor_cache_mode);
        write_json_cfg(tempdir.path(), "sccache-cfg.json", &sccache_cfg);
        let sccache_cached_cfg_path = tempdir.path().join("sccache-cached-cfg");
        // Start a server.
        trace!("start server");
        start_local_daemon(
            &tempdir.path().join("sccache-cfg.json"),
            &sccache_cached_cfg_path,
        );
        run_sccache_hip_command_tests(compiler, tempdir.path());
        zero_stats();
        stop_local_daemon();
    }
}

// Test that invoking (e.g.) a symlink called "gcc" to "sccache" results in sccache invoking gcc
#[test]
#[cfg(unix)]
fn test_symlinked_exe() {
    let compilers = find_compilers();
    if compilers.is_empty() {
        warn!("No compilers found, skipping test");
        return;
    }

    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let get_version = |compiler: &mut Command| {
        compiler
            .arg("--version")
            .current_dir(&tempdir)
            .output()
            .unwrap()
            .stdout
    };

    let mut sc_cmd = sccache_command();
    let sccache_path = sc_cmd.get_program().to_os_string();
    let sc_ver_stdout = get_version(&mut sc_cmd);

    for compiler in compilers {
        trace!(
            "Testing sccache symlink to {} ({:?})",
            compiler.name, compiler.exe
        );
        let compiler_ver_stdout =
            get_version(Command::new(&compiler.exe).envs(compiler.env_vars.clone()));
        assert_ne!(compiler_ver_stdout, sc_ver_stdout);

        let exe_filename = Path::new(&compiler.exe).file_name().unwrap();
        let sccache_compiler_alias = tempdir.path().join(exe_filename);
        unix_fs::symlink(&sccache_path, &sccache_compiler_alias).unwrap();

        let compiler_alias_ver_stdout = get_version(
            harness::prune_command(Command::new(&sccache_compiler_alias))
                .envs(compiler.env_vars.clone()),
        );
        assert_eq!(compiler_ver_stdout, compiler_alias_ver_stdout);

        fs::remove_file(&sccache_compiler_alias).unwrap();

        // The alias directory is on PATH as a relative entry, so sccache has to
        // skip it to find the real compiler instead of itself.
        let wrapper_dir = tempdir.path().join("wrappers");
        fs::create_dir_all(&wrapper_dir).unwrap();
        let sccache_compiler_alias = wrapper_dir.join(exe_filename);
        unix_fs::symlink(&sccache_path, &sccache_compiler_alias).unwrap();
        let compiler_dir = Path::new(&compiler.exe).parent().unwrap();
        let path = env::join_paths(
            [Path::new("wrappers"), compiler_dir]
                .into_iter()
                .map(Path::to_path_buf)
                .chain(env::split_paths(&env::var_os("PATH").unwrap_or_default())),
        )
        .unwrap();
        let compiler_alias_ver_stdout = get_version(
            harness::prune_command(Command::new(&sccache_compiler_alias))
                .envs(compiler.env_vars)
                .env("PATH", path),
        );
        assert_eq!(compiler_ver_stdout, compiler_alias_ver_stdout);

        fs::remove_file(&sccache_compiler_alias).unwrap();
    }
}

fn test_direct_mode_stats(compiler: Compiler, tempdir: &Path) {
    let Compiler {
        name,
        exe,
        env_vars,
    } = compiler;

    copy_to_tempdir(&[INPUT_FOR_DIRECT_MODE_STATS], tempdir);
    zero_stats();

    let out_file = tempdir.join(OUTPUT);
    let cache_dir = tempdir.join("client-cache");
    let object_entries = || -> Vec<PathBuf> {
        walkdir::WalkDir::new(&cache_dir)
            .into_iter()
            .filter_entry(|e| e.file_name() != "preprocessor")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file() && e.file_name() != CACHEDIR_TAG_FILE_NAME)
            .map(|e| e.into_path())
            .collect()
    };
    let compile = || {
        sccache_command()
            .args(compile_cmdline(
                name,
                &exe,
                INPUT_FOR_DIRECT_MODE_STATS,
                OUTPUT,
                Vec::new(),
            ))
            .current_dir(tempdir)
            .envs(env_vars.clone())
            .assert()
            .success();
    };

    let entries_before = object_entries();

    // first build
    compile();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.direct_cache_misses.get("C/C++").unwrap());
        assert_eq!(0, info.stats.direct_cache_hits.all());
    });

    let new_entries: Vec<_> = object_entries()
        .into_iter()
        .filter(|p| !entries_before.contains(p))
        .collect();
    assert_eq!(1, new_entries.len());

    fs::remove_file(&out_file).unwrap();

    // rebuild
    compile();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(&1, info.stats.direct_cache_hits.get("C/C++").unwrap());
        assert_eq!(1, info.stats.direct_cache_misses.all());
    });

    // The preprocessor cache entry still points at the object, but the object
    // is gone, so this has to be counted as a direct miss.
    fs::remove_file(&new_entries[0]).unwrap();
    fs::remove_file(&out_file).unwrap();
    compile();
    get_stats(|info| {
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.direct_cache_hits.all());
        assert_eq!(&2, info.stats.direct_cache_misses.get("C/C++").unwrap());
    });
}
