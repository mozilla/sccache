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
use std::io::{self, Write};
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

impl Compiler {
    // TODO: This will fail if gcc/clang is actually a ccache wrapper, as it is
    // the default case on Fedora, e.g.
    fn sccache(&self, dir: &Path) -> Command {
        let mut cmd = sccache_command();
        cmd.arg(&self.exe)
            .current_dir(dir)
            .envs(self.env_vars.iter().map(|(k, v)| (k, v)));
        cmd
    }

    fn compile(&self, dir: &Path, input: &str, output: &str) -> Command {
        let mut cmd = self.sccache(dir);
        cmd.args(compile_args(self.name, input, output));
        cmd
    }

    fn compile_cuda(&self, dir: &Path, compile_flag: &str, input: &str, output: &str) -> Command {
        let mut cmd = self.sccache(dir);
        cmd.args(compile_cuda_args(self.name, compile_flag, input, output));
        cmd
    }

    fn compile_hip(&self, dir: &Path, input: &str, output: &str, archs: &[&str]) -> Command {
        let mut cmd = self.sccache(dir);
        cmd.args(compile_hip_args(self.name, input, output, archs));
        cmd
    }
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

fn compile_args(compiler: &str, input: &str, output: &str) -> Vec<OsString> {
    match compiler {
        "gcc" | "clang" | "clang++" | "nvc" | "nvc++" | "nvcc" => {
            vec_from!(OsString, "-c", input, "-o", output)
        }
        "cl.exe" => vec_from!(OsString, "-c", input, format!("-Fo{}", output)),
        _ => panic!("Unsupported compiler: {}", compiler),
    }
}

fn compile_cuda_args(
    compiler: &str,
    compile_flag: &str,
    input: &str,
    output: &str,
) -> Vec<OsString> {
    match compiler {
        "nvcc" => vec_from!(OsString, compile_flag, input, "-o", output),
        "clang++" => {
            vec_from!(
                OsString,
                compile_flag,
                input,
                "--cuda-gpu-arch=sm_75",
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
    }
}

// archs is a list of GPU architectures to compile for.
fn compile_hip_args(compiler: &str, input: &str, output: &str, archs: &[&str]) -> Vec<OsString> {
    let mut arg = match compiler {
        "clang" => vec_from!(OsString, "-x", "hip", "-c", input, "-o", output),
        _ => panic!("Unsupported compiler: \"{}\"", compiler),
    };
    for arch in archs {
        arg.push(format!("--offload-arch={arch}").into());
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
    println!("test_basic_compile: {}", compiler.name);
    // Compile a source file.
    copy_to_tempdir(&[INPUT, INPUT_ERR], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile");
    compiler.compile(tempdir, INPUT, OUTPUT).assert().success();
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
    compiler.compile(tempdir, INPUT, OUTPUT).assert().success();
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
    println!("test_basic_compile_into_dev_null: {}", compiler.name);
    zero_stats();
    // Compile a source file.
    copy_to_tempdir(&[INPUT, INPUT_ERR], tempdir);

    trace!("compile");
    compiler
        .compile(tempdir, INPUT, NULL_PATH)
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
    compiler
        .compile(tempdir, INPUT, NULL_PATH)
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
    println!("test_basic_compile_into_dev_stdout: {}", compiler.name);
    zero_stats();
    // Compile a source file.
    copy_to_tempdir(&[INPUT, INPUT_ERR], tempdir);

    trace!("compile");
    compiler
        .compile(tempdir, INPUT, DEV_STDOUT)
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
    compiler
        .compile(tempdir, INPUT, DEV_STDOUT)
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
    println!("test_noncacheable_stats: {}", compiler.name);
    copy_to_tempdir(&[INPUT], tempdir);

    trace!("compile");
    compiler
        .sccache(tempdir)
        .args(["-E", INPUT])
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

/// With `/pathmap` or `/d1trimfile` and basedirs, checkouts share an object that does not
/// name the source file of either one. The preprocessor output does not depend on the
/// flags here, so only the key can tell them apart.
fn test_msvc_path_mapping(compiler: Compiler, tempdir: &Path) {
    // cl.exe maps long paths, and `TEMP` can have a short one like `RUNNER~1`.
    let tempdir = tempdir.canonicalize().unwrap();
    let tempdir = tempdir.to_str().unwrap().trim_start_matches(r"\\?\");
    let compile = |checkout: &str, flag: &str, name: &str| {
        let dir = Path::new(tempdir).join(checkout);
        fs::create_dir_all(&dir).unwrap();
        write_source(&dir, "mapped.c", "int mapped(void) { return 1; }\n");
        let source = dir.join("mapped.c");
        let flag = flag
            .replace("DIR", dir.to_str().unwrap())
            .replace("PARENT", tempdir);
        compiler
            .compile(&dir, source.to_str().unwrap(), OUTPUT)
            .args(["/Z7", "/experimental:deterministic"])
            .arg(&flag)
            .env("SCCACHE_BASEDIRS", &dir)
            .assert()
            .success();
        let object = fs::read(dir.join(OUTPUT)).unwrap();
        let object = String::from_utf8_lossy(&object).to_lowercase();
        assert!(object.contains(&format!("\0{name}\0").to_lowercase()));
        // `/d1trimfile` keeps the path of the object file.
        let gone = if flag.starts_with("/pathmap") {
            dir
        } else {
            source
        };
        assert!(!object.contains(&gone.display().to_string().to_lowercase()));
    };
    let assert_stats = |hits, misses| {
        get_stats(move |info| {
            assert_eq!(hits, info.stats.cache_hits.all());
            assert_eq!(misses, info.stats.cache_misses.all());
        });
    };

    for [(flag, name), (other_flag, other_name)] in [
        [
            (r"/pathmap:DIR=X:\src", r"X:\src\mapped.c"),
            (r"/pathmap:DIR=X:\other", r"X:\other\mapped.c"),
        ],
        [
            (r"/d1trimfile:DIR\", "mapped.c"),
            (r"/d1trimfile:PARENT\", r"mapped_b\mapped.c"),
        ],
    ] {
        zero_stats();
        compile("mapped_a", flag, name);
        compile("mapped_b", flag, name);
        assert_stats(1, 1);
        compile("mapped_b", other_flag, other_name);
        assert_stats(1, 2);
    }
}

fn test_msvc_deps(compiler: Compiler, tempdir: &Path) {
    // Check that -deps works.
    trace!("compile with /sourceDependencies");
    compiler
        .compile(tempdir, INPUT, OUTPUT)
        .arg("/sourceDependenciestest.o.json")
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
    let out_file = tempdir.join(OUTPUT);
    let cmd_file_name = "test_msvc.rsp";
    {
        let mut file = File::create(tempdir.join(cmd_file_name)).unwrap();
        let content = format!("-c {INPUT} -Fo{OUTPUT}");
        file.write_all(content.as_bytes()).unwrap();
    }

    compiler
        .sccache(tempdir)
        .arg(format!("@{cmd_file_name}"))
        .assert()
        .success();

    assert!(fs::metadata(&out_file).map(|m| m.len() > 0).unwrap());
    fs::remove_file(&out_file).unwrap();
}

/// The options in a response file can be too long for a command line.
fn test_msvc_long_responsefile(compiler: Compiler, tempdir: &Path) {
    zero_stats();
    write_source(tempdir, "long.c", "int long_response_file;\n");
    let mut content = format!("-c long.c -Fo{OUTPUT}");
    for i in 0..2000 {
        content.push_str(&format!(" -I missing\\include\\directory\\{i}"));
    }
    fs::write(tempdir.join("long.rsp"), content).unwrap();

    let out_file = tempdir.join(OUTPUT);
    for _ in 0..2 {
        compiler
            .sccache(tempdir)
            .arg("@long.rsp")
            .assert()
            .success();
        assert!(fs::metadata(&out_file).unwrap().len() > 0);
        fs::remove_file(&out_file).unwrap();
    }
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
    });
}

fn test_msvc_show_includes_cache_hit(
    compiler: Compiler,
    tempdir: &Path,
    preprocessor_cache_mode: bool,
) {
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
        let output = compiler
            .compile(dir, "src.c", "src.obj")
            .arg("/showIncludes")
            .arg(format!("/I{}", dir.join("inc").display()))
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
    trace!("test -MP with -Werror");
    // This should fail, but the error should be from the #error!
    compiler
        .compile(tempdir, INPUT_ERR, OUTPUT)
        .args(["-MD", "-MP", "-MF", "foo.pp", "-Werror"])
        .assert()
        .failure()
        .stderr(
            predicates::str::contains("to generate dependencies you must specify either -M or -MM")
                .from_utf8()
                .not(),
        );
}

fn test_gcc_fprofile_generate_source_changes(compiler: Compiler, tempdir: &Path) {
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
    let compile = || {
        compiler
            .compile(tempdir, SRC, OUTPUT)
            .arg("-fprofile-generate")
            .assert()
            .success();
    };
    trace!("compile source.c (1)");
    compile();
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Compile the same source again to ensure we can get a cache hit.
    trace!("compile source.c (2)");
    compile();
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
    compile();
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("C/C++").unwrap());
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
    trace!("test -g -gsplit-dwarf with different output");
    zero_stats();
    const SRC: &str = "source.c";
    write_source(tempdir, SRC, "int test(){}");
    let compile = |output: &str| {
        compiler
            .compile(tempdir, SRC, output)
            .args(["-g", "-gsplit-dwarf"])
            .assert()
            .success();
    };
    trace!("compile source.c (1)");
    compile("test1.o");
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Compile the same source again to ensure we can get a cache hit.
    trace!("compile source.c (2)");
    compile("test1.o");
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&1, info.stats.cache_misses.get("C/C++").unwrap());
    });
    // Compile the same source again with different output
    // to ensure we can force generate new object file.
    trace!("compile source.c (3)");
    compile("test2.o");
    get_stats(|info| {
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
        assert_eq!(&1, info.stats.cache_hits.get("C/C++").unwrap());
        assert_eq!(&2, info.stats.cache_misses.get("C/C++").unwrap());
    });
}

fn test_gcc_clang_no_warnings_from_macro_expansion(compiler: Compiler, tempdir: &Path) {
    println!(
        "test_gcc_clang_no_warnings_from_macro_expansion: {}",
        compiler.name
    );
    // Compile a source file.
    copy_to_tempdir(&[INPUT_MACRO_EXPANSION], tempdir);

    trace!("compile");
    compiler
        .compile(tempdir, INPUT_MACRO_EXPANSION, OUTPUT)
        .arg("-Wunreachable-code")
        .assert()
        .success()
        .stderr(predicates::str::contains("warning:").from_utf8().not());
}

fn test_compile_with_define(compiler: Compiler, tempdir: &Path) {
    println!("test_compile_with_define: {}", compiler.name);
    // Compile a source file.
    copy_to_tempdir(&[INPUT_WITH_DEFINE], tempdir);

    trace!("compile");
    compiler
        .compile(tempdir, INPUT_WITH_DEFINE, OUTPUT)
        .arg("-DSCCACHE_TEST_DEFINE")
        .assert()
        .success()
        .stderr(predicates::str::contains("warning:").from_utf8().not());
}

fn test_gcc_clang_depfile(compiler: Compiler, tempdir: &Path) {
    println!("test_gcc_clang_depfile: {}", compiler.name);
    copy_to_tempdir(&[INPUT], tempdir);
    fs::copy(tempdir.join(INPUT), tempdir.join("same-content.c")).unwrap();

    trace!("compile");
    compiler
        .compile(tempdir, INPUT, OUTPUT)
        .args(["-MD", "-MF", "first.d"])
        .assert()
        .success();
    compiler
        .compile(tempdir, "same-content.c", "same-content.o")
        .args(["-MD", "-MF", "second.d"])
        .assert()
        .success();
    let first = fs::read_to_string(tempdir.join("first.d")).unwrap();
    let second = fs::read_to_string(tempdir.join("second.d")).unwrap();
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
        test_msvc_path_mapping(compiler.clone(), tempdir);
        test_msvc_deps(compiler.clone(), tempdir);
        test_msvc_responsefile(compiler.clone(), tempdir);
        test_msvc_long_responsefile(compiler.clone(), tempdir);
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
    println!("test_nvcc_cuda_compiles: {}", compiler.name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_A, INPUT_FOR_CUDA_B], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A");
    compiler
        .compile_cuda(
            tempdir,
            "-c",
            // relative path for input
            INPUT_FOR_CUDA_A,
            // relative path for output
            out_file.file_name().unwrap().to_string_lossy().as_ref(),
        )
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
    compiler
        .compile_cuda(
            tempdir,
            "-c",
            // relative path for input
            INPUT_FOR_CUDA_A,
            // absolute path for output
            out_file.to_string_lossy().as_ref(),
        )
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
    compiler
        .compile_cuda(
            tempdir,
            "-c",
            // absolute path for input
            &tempdir.join(INPUT_FOR_CUDA_B).to_string_lossy(),
            // absolute path for output
            out_file.to_string_lossy().as_ref(),
        )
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
    compiler
        .compile_cuda(
            tempdir,
            "-ptx",
            INPUT_FOR_CUDA_A,
            // relative path for output
            out_file.file_name().unwrap().to_string_lossy().as_ref(),
        )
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
    compiler
        .compile_cuda(
            tempdir,
            "-cubin",
            INPUT_FOR_CUDA_A,
            // absolute path for output
            out_file.to_string_lossy().as_ref(),
        )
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
    compiler
        .compile_cuda(
            tempdir,
            "-c",
            // relative path for input
            test_2299_src_name,
            // relative path for output
            test_2299_out_file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
        )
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
    compiler
        .compile_cuda(
            tempdir,
            "-c",
            // relative path for input
            test_2299_src_name,
            // relative path for output
            test_2299_out_file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
        )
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
    compiler
        .compile_cuda(
            tempdir,
            "-c",
            // relative path for input
            test_2299_src_name,
            // relative path for output
            test_2299_out_file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .as_ref(),
        )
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
    zero_stats();

    println!("test_nvcc_proper_lang_stat_tracking: {}", compiler.name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_C, INPUT], tempdir);

    let out_file = tempdir.join(OUTPUT);
    for _ in 0..2 {
        trace!("compile CUDA A");
        compiler
            .compile(tempdir, INPUT_FOR_CUDA_C, OUTPUT)
            .assert()
            .success();
        fs::remove_file(&out_file).unwrap();
    }
    for _ in 0..2 {
        trace!("compile C++ A");
        compiler.compile(tempdir, INPUT, OUTPUT).assert().success();
        fs::remove_file(&out_file).unwrap();
    }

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
    println!("test_clang_cuda_compiles: {}", compiler.name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_A, INPUT_FOR_CUDA_B], tempdir);

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A");
    compiler
        .compile_cuda(tempdir, "-c", INPUT_FOR_CUDA_A, OUTPUT)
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
    compiler
        .compile_cuda(tempdir, "-c", INPUT_FOR_CUDA_A, OUTPUT)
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
    compiler
        .compile_cuda(tempdir, "-c", INPUT_FOR_CUDA_B, OUTPUT)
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
    zero_stats();

    println!("test_clang_proper_lang_stat_tracking: {}", compiler.name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_CUDA_C, INPUT], tempdir);

    let out_file = tempdir.join(OUTPUT);
    for _ in 0..2 {
        trace!("compile CUDA A");
        compiler
            .compile_cuda(tempdir, "-c", INPUT_FOR_CUDA_C, OUTPUT)
            .assert()
            .success();
        fs::remove_file(&out_file).unwrap();
    }
    for _ in 0..2 {
        trace!("compile C++ A");
        compiler.compile(tempdir, INPUT, OUTPUT).assert().success();
        fs::remove_file(&out_file).unwrap();
    }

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
    println!("test_hip_compiles: {}", compiler.name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_HIP_A, INPUT_FOR_HIP_B], tempdir);

    let target_arch = ["gfx900"];

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A");
    compiler
        .compile_hip(tempdir, INPUT_FOR_HIP_A, OUTPUT, &target_arch)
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
    compiler
        .compile_hip(tempdir, INPUT_FOR_HIP_A, OUTPUT, &target_arch)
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
    compiler
        .compile_hip(tempdir, INPUT_FOR_HIP_B, OUTPUT, &target_arch)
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
    println!("test_hip_compiles_multi_targets: {}", compiler.name);
    // Compile multiple source files.
    copy_to_tempdir(&[INPUT_FOR_HIP_A, INPUT_FOR_HIP_B], tempdir);

    let target_arches = ["gfx900", "gfx1030"];

    let out_file = tempdir.join(OUTPUT);
    trace!("compile A with gfx900 and gfx1030");
    compiler
        .compile_hip(tempdir, INPUT_FOR_HIP_A, OUTPUT, &target_arches)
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
    compiler
        .compile_hip(tempdir, INPUT_FOR_HIP_A, OUTPUT, &target_arches)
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
    compiler
        .compile_hip(tempdir, INPUT_FOR_HIP_B, OUTPUT, &target_arches)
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
    println!("test_clang_multicall: {}", compiler.name);
    // Compile a source file.
    copy_to_tempdir(&[INPUT_CLANG_MULTICALL], tempdir);

    println!("compile clang_multicall");
    compiler
        .compile(tempdir, INPUT_CLANG_MULTICALL, OUTPUT)
        .assert()
        .success();
}

fn test_clang_config_dir_not_cached(compiler: Compiler, tempdir: &Path) {
    println!("test_clang_config_dir_not_cached: {}", compiler.name);
    copy_to_tempdir(&[INPUT], tempdir);
    let cfg_dir = tempdir.join("clang-cfg");
    fs::create_dir_all(&cfg_dir).unwrap();
    // clang loads `<driver>.cfg` from the directory; sccache can't see its
    // contents, so the compile must not be cached.
    fs::write(
        cfg_dir.join(format!("{}.cfg", compiler.name)),
        "-fno-asynchronous-unwind-tables\n",
    )
    .unwrap();
    let mut user_dir = OsString::from("--config-user-dir=");
    user_dir.push(&cfg_dir);

    zero_stats();
    compiler
        .compile(tempdir, INPUT, OUTPUT)
        .arg(user_dir)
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
    println!(
        "test_clang_cache_whitespace_normalization: {}",
        compiler.name
    );
    debug!("expecting hit: {}", hit);
    // Compile a source file.
    copy_to_tempdir(&[INPUT_WITH_WHITESPACE, INPUT_WITH_WHITESPACE_ALT], tempdir);
    zero_stats();

    let compile = || {
        compiler
            .compile(tempdir, INPUT_WITH_WHITESPACE, OUTPUT)
            .assert()
            .success();
    };
    debug!("compile whitespace");
    compile();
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
    compile();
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
        compiler
            .compile(tempdir.path(), INPUT, OUTPUT)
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
    let compile = |wrapped: bool, extra_args: &[&str], expected_hits: u64| {
        zero_stats();
        fs::remove_file(tempdir.path().join(OUTPUT)).ok();
        let mut cmd = compiler.compile(tempdir.path(), INPUT, OUTPUT);
        if wrapped {
            cmd.env("COMPILER_PATH", &bindir);
        }
        cmd.args(extra_args).assert().success();
        get_stats(move |info| {
            assert_eq!(expected_hits, info.stats.cache_hits.all());
            assert_eq!(1 - expected_hits, info.stats.cache_misses.all());
        });
    };
    let external = &["-fno-integrated-as"];

    stop_local_daemon();
    start_local_daemon(&tempdir.path().join("sccache-cfg.json"), &cached_cfg);
    // The integrated assembler is the default, and it needs no probing.
    compile(true, &[], 0);
    assert_eq!(0, probe_count());
    compile(true, external, 0);
    assert_eq!(1, probe_count());
    // The server keeps what it found for the next compilations.
    compile(true, external, 1);
    assert_eq!(1, probe_count());

    // A different assembler still makes a different key.
    stop_local_daemon();
    start_local_daemon(&tempdir.path().join("sccache-cfg.json"), &cached_cfg);
    compile(false, external, 0);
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
    src: &str,
    extra_args: &[&str],
    expected_hits: u64,
    expected_misses: u64,
) {
    fs::remove_file(tempdir.join(OUTPUT)).ok();
    compiler
        .compile(tempdir, src, OUTPUT)
        .args(extra_args)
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
    let compile = |sse2_symbol: &str, neon_symbol: &str, expected_hits, expected_misses| {
        write_slices(sse2_symbol, neon_symbol);
        compile_multiarch(
            tempdir.path(),
            &compiler,
            SRC,
            &["-arch", "x86_64", "-arch", "arm64"],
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
        let args = ["-arch", archs[0], "-arch", archs[1], "-MD", "-MF", DEPFILE];
        let status = Command::new(&compiler.exe)
            .args(compile_args(compiler.name, SRC, OUTPUT))
            .args(args)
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
                SRC,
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

#[cfg(any(unix, target_env = "msvc"))]
fn restart_local_daemon_with(dir: &Path, cfg: &sccache::config::FileConfig) {
    write_json_cfg(dir, "sccache-cfg.json", cfg);
    stop_local_daemon();
    start_local_daemon(
        &dir.join("sccache-cfg.json"),
        &dir.join("sccache-cached-cfg"),
    );
}

// Windows reads the name in the OEM code page, so it does not find the header.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), test_case("gcc"))]
#[test_case("clang")]
fn test_preprocessor_cache_tracks_accented_header(compiler_name: &str) {
    let _ = env_logger::try_init();
    let Some(compiler) = find_compilers()
        .into_iter()
        .find(|c| c.name == compiler_name)
    else {
        warn!("No {compiler_name} found, skipping test");
        return;
    };
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();
    let dir = tempdir.path();
    let header = dir.join("política.h");
    let write_header = |contents, seconds_ago| {
        fs::write(&header, contents).unwrap();
        let past = filetime::FileTime::from_system_time(
            SystemTime::now() - Duration::from_secs(seconds_ago),
        );
        filetime::set_file_times(&header, past, past).unwrap();
    };
    write_header("#define VALUE 1\n", 10);
    fs::write(dir.join("plain.h"), "#define OFFSET 1\n").unwrap();
    // A parser that looks up Clang's escaped name sees a directory and
    // ignores it. The plain header still lets it store a cache entry.
    fs::create_dir(dir.join(r"pol\303\255tica.h")).unwrap();
    fs::write(
        dir.join(INPUT),
        "#include \"política.h\"\n#include \"plain.h\"\nint value(void) { return VALUE + OFFSET; }\n",
    )
    .unwrap();

    restart_local_daemon_with(dir, &sccache_client_cfg(dir, true));

    let output = dir.join(OUTPUT);
    let compile = || {
        fs::remove_file(&output).ok();
        sccache_command()
            .arg(&compiler.exe)
            .args(["-c", INPUT, "-o", OUTPUT])
            .current_dir(dir)
            .assert()
            .success();
        fs::read(&output).unwrap()
    };
    let original = compile();
    assert_eq!(original, compile());
    get_stats(|info| {
        assert_eq!(1, info.stats.direct_cache_hits.all());
        assert_eq!(1, info.stats.cache_misses.all());
    });

    write_header("#define VALUE 20\n", 5);
    let updated = compile();
    assert!(
        original != updated,
        "editing the accented header returned a stale object"
    );
    get_stats(|info| {
        assert_eq!(1, info.stats.direct_cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    assert_eq!(updated, compile());
    get_stats(|info| assert_eq!(2, info.stats.direct_cache_hits.all()));
    stop_local_daemon();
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
        compiler
            .compile(tempdir.path(), INPUT, OUTPUT)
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

/// The same source file has other headers with a relative `-I` in another working
/// directory, and another `__FILE__` when its path is written in another way.
#[test]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_preprocessor_cache_working_directory_and_input_path() {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    let dir = tempdir.path().join("src");
    let source = dir.join("main.c");
    write_backdated(
        &source,
        "#include <cfg.h>\nconst char *f = __FILE__;\nint value = VALUE;\n",
    );
    write_backdated(&dir.join("inc/cfg.h"), "#define VALUE 111\n");
    write_backdated(&dir.join("sub/inc/cfg.h"), "#define VALUE 222\n");

    let cfg = sccache_client_cfg(tempdir.path(), true);
    restart_local_daemon_with(tempdir.path(), &cfg);
    zero_stats();

    let compile = |cwd: &Path, input: &str| {
        compiler
            .compile(cwd, input, "main.o")
            .arg("-Iinc")
            .assert()
            .success();
        fs::read(cwd.join("main.o")).unwrap()
    };
    let absolute = source.to_str().unwrap();
    let object = compile(&dir, absolute);
    assert!(object != compile(&dir.join("sub"), absolute));
    assert!(object != compile(&dir, "main.c"));
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(3, info.stats.cache_misses.all());
    });

    assert!(object == compile(&dir, absolute));
    get_stats(|info| {
        assert_eq!(1, info.stats.direct_cache_hits.all());
    });

    stop_local_daemon();
}

/// Without the working directory in the key, a file is a direct hit from any directory.
#[test_case(true, 0 ; "hashed")]
#[test_case(false, 1 ; "not hashed")]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_hash_working_directory(hash_working_directory: bool, direct_hits: u64) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    let source = tempdir.path().join("src/main.c");
    // There is no direct mode without a header.
    write_backdated(&source, "#include \"value.h\"\n");
    write_backdated(&source.with_file_name("value.h"), "int value = 1;\n");

    let mut cfg = sccache_client_cfg(tempdir.path(), true);
    let disk = cfg.cache.disk.as_mut().unwrap();
    disk.preprocessor_cache_mode.hash_working_directory = hash_working_directory;
    restart_local_daemon_with(tempdir.path(), &cfg);
    zero_stats();

    for name in ["build_a", "build_b"] {
        let cwd = tempdir.path().join(name);
        fs::create_dir(&cwd).unwrap();
        compiler
            .compile(&cwd, source.to_str().unwrap(), "main.o")
            .assert()
            .success();
    }
    // It is a hit in either case: the preprocessor output is the same.
    get_stats(move |info| {
        assert_eq!(1, info.stats.cache_misses.all());
        assert_eq!(1, info.stats.cache_hits.all());
        assert_eq!(direct_hits, info.stats.direct_cache_hits.all());
    });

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
        compiler
            .compile(tree, "main.c", "main.o")
            .arg(format!("-I{}", tree.join("inc").display()))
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

/// The same goes for a header next to the checkouts, which each of them can have
/// its own of.
#[test_case(false, ".." ; "absolute source")]
#[test_case(true, ".." ; "relative source")]
#[test_case(true, "link/.." ; "through a symlink")]
#[cfg(all(unix, not(target_os = "macos")))]
fn test_basedirs_preprocessor_cache_checks_header_next_to_the_tree(relative: bool, parent: &str) {
    let _ = env_logger::try_init();
    let tempdir = tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir()
        .unwrap();

    let Some(compiler) = find_gcc_or_clang() else {
        return;
    };

    let trees = ["a/tree", "b/tree"].map(|name| tempdir.path().join(name));
    let source =
        format!("#include \"{parent}/next/next.h\"\nint value(void) {{ return VALUE; }}\n");
    let write_header = |tree: &Path, value: u32| {
        let header = tree.parent().unwrap().join("next/next.h");
        write_backdated(&header, &format!("#define VALUE {value}\n"));
    };
    for (tree, value) in trees.iter().zip([111, 222]) {
        write_backdated(&tree.join("main.c"), &source);
        std::os::unix::fs::symlink("../next", tree.join("link")).unwrap();
        // Must not be taken for the header.
        write_backdated(&tree.join("next/next.h"), "#define VALUE 0\n");
        write_header(tree, value);
    }

    let mut sccache_cfg = sccache_client_cfg(tempdir.path(), true);
    sccache_cfg.basedirs = trees
        .iter()
        .map(|tree| tree.to_str().unwrap().to_string())
        .collect();
    restart_local_daemon_with(tempdir.path(), &sccache_cfg);
    zero_stats();

    let compile = |tree: &Path| {
        let source = if relative {
            PathBuf::from("main.c")
        } else {
            tree.join("main.c")
        };
        compiler
            .compile(tree, source.to_str().unwrap(), "main.o")
            .assert()
            .success();
        fs::read(tree.join("main.o")).unwrap()
    };

    let object_a = compile(&trees[0]);
    let object_b = compile(&trees[1]);
    assert!(
        object_a != object_b,
        "b was handed the object file of a despite a different next.h"
    );
    get_stats(|info| {
        assert_eq!(0, info.stats.cache_hits.all());
        assert_eq!(2, info.stats.cache_misses.all());
    });

    // With the same header the entry is shared.
    write_header(&trees[0], 222);
    assert!(object_b == compile(&trees[0]));
    get_stats(|info| {
        assert_eq!(1, info.stats.direct_cache_hits.all());
    });

    stop_local_daemon();
}

const DEPFILE_SOURCE: &str =
    "#include \"cfg.h\"\nint size_of_s(void) { return sizeof(struct S); }\n";
const DEPFILE_HEADER: &str = "struct S { int a; };\n";

// Preprocessor cache mode refuses to record files modified during the
// compilation, and would not store an entry at all otherwise.
#[cfg(any(unix, target_env = "msvc"))]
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
    compiler
        .compile(dir, "main.c", "main.o")
        .arg(format!("-I{}", include.display()))
        .args(["-MD", "-MF", "main.d"])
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
        compiler
            .compile(&src, source.to_str().unwrap(), object.to_str().unwrap())
            .arg(format!("-I{}", build.display()))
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
        let include = tree.join("inc");
        let mut cmd = compiler.compile(tree, tree.join("main.c").to_str().unwrap(), "main.o");
        cmd.arg(format!("-I{}", include.display()))
            // Without the preprocessor cache only arguments like this one
            // carry the tree into the key.
            .arg(format!("-fdebug-prefix-map={}=.", include.display()));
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
    // a is reached through a symlink here to test the symlink stripping functionality
    fs::create_dir(root.join("a-real")).unwrap();
    std::os::unix::fs::symlink(root.join("a-real"), root.join("a")).unwrap();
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
        compiler
            .compile(&root, dir.join("main.c").to_str().unwrap(), "main.o")
            .arg(format!("-I{}", dir.join("inc").display()))
            .args(["-MD", "-MF"])
            .arg(dir.join("main.d"))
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

/// cl.exe reports long paths, and `TEMP` can have a short one like `RUNNER~1`,
/// which would not match as a basedir.
#[cfg(target_env = "msvc")]
fn msvc_tempdir() -> tempfile::TempDir {
    let parent = std::env::temp_dir().canonicalize().unwrap();
    let parent = parent.to_str().unwrap().trim_start_matches(r"\\?\");
    tempfile::Builder::new()
        .prefix("sccache_system_test")
        .tempdir_in(parent)
        .unwrap()
}

/// Starts a server whose basedirs are `trees`.
#[cfg(target_env = "msvc")]
fn start_msvc_daemon(dir: &Path, trees: &[PathBuf]) -> Compiler {
    let mut cfg = sccache_client_cfg(dir, true);
    cfg.basedirs = trees
        .iter()
        .map(|tree| tree.to_str().unwrap().to_owned())
        .collect();
    restart_local_daemon_with(dir, &cfg);
    zero_stats();
    find_compilers().remove(0)
}

#[cfg(target_env = "msvc")]
fn assert_hits_and_misses(hits: u64, misses: u64) {
    get_stats(move |info| {
        assert_eq!(hits, info.stats.cache_hits.all());
        assert_eq!(misses, info.stats.cache_misses.all());
    });
}

/// The arguments and the headers seen before stay the same.
#[test_case("INCLUDE", &[] ; "include")]
#[test_case("SDK", &["-external:env:SDK", "-external:W0"] ; "external env")]
#[cfg(target_env = "msvc")]
fn test_msvc_include_variable_names_another_directory(var: &str, args: &[&str]) {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let dir = tempdir.path().join("src");
    let compiler = start_msvc_daemon(tempdir.path(), &[]);
    write_backdated(
        &dir.join("a.c"),
        "#include <v.h>\nint f(void) { return V; }\n",
    );
    write_backdated(&dir.join("one").join("v.h"), "#define V 1\n");
    write_backdated(&dir.join("two").join("v.h"), "#define V 2\n");

    let compile = |include: &str| {
        let _ = fs::remove_file(dir.join("a.o"));
        let mut cmd = compiler.compile(&dir, "a.c", "a.o");
        cmd.args(args).env(var, dir.join(include));
        assert!(cmd.status().unwrap().success());
        fs::read(dir.join("a.o")).unwrap()
    };
    // A hit restores the object with its time stamp, a compile makes a new one.
    let one = compile("one");
    let two = compile("two");
    assert!(one == compile("one"));
    assert!(two == compile("two"));
    assert!(one != two);
    assert_hits_and_misses(2, 2);

    stop_local_daemon();
}

/// The same relative directory of another working directory has other headers, and
/// so can one that did not exist.
#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_relative_include_directories() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let dir = tempdir.path().join("src");
    let compiler = start_msvc_daemon(tempdir.path(), &[]);
    let source = dir.join("a.c");
    write_backdated(&source, "#include <a.h>\nint f(void) { return A; }\n");
    let compile = |cwd: &str| {
        let mut cmd = compiler.compile(&dir.join(cwd), source.to_str().unwrap(), "a.o");
        assert!(cmd.args(["-Inew", "-Iold"]).status().unwrap().success());
    };

    write_backdated(&dir.join("one/old/a.h"), "#define A 1\n");
    write_backdated(&dir.join("two/old/a.h"), "#define A 2\n");
    compile("one");
    assert_hits_and_misses(0, 1);
    compile("two");
    assert_hits_and_misses(0, 2);
    write_backdated(&dir.join("two/new/a.h"), "#define A 3\n");
    compile("two");
    assert_hits_and_misses(0, 3);
    compile("two");
    assert_hits_and_misses(1, 3);

    stop_local_daemon();
}

/// Which directories they are does not depend on where the basedir is.
#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_include_directories_in_two_basedirs() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let trees = ["a", "b"].map(|name| tempdir.path().join(name));
    let compiler = start_msvc_daemon(tempdir.path(), &trees);
    for tree in &trees {
        write_backdated(&tree.join("inc").join("v.h"), "#define V 1\n");
        write_backdated(&tree.join("a.c"), "#include <v.h>\nint v = V;\n");
    }

    for (tree, hits) in trees.iter().zip([0, 2]) {
        let inc = tree.join("inc");
        let compile = |arg: Option<String>, include: &Path| {
            let mut cmd = compiler.compile(tree, "a.c", "a.o");
            cmd.args(arg).env("INCLUDE", include);
            assert!(cmd.status().unwrap().success());
        };
        compile(Some(format!("-I{}", inc.display())), Path::new(""));
        compile(None, &inc);
        get_stats(move |info| assert_eq!(hits, info.stats.direct_cache_hits.all()));
    }

    stop_local_daemon();
}

/// The directory next to one basedir is not the one next to another.
#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_include_directories_next_to_the_basedirs() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let trees = ["a", "b"].map(|name| tempdir.path().join(name).join("tree"));
    let compiler = start_msvc_daemon(tempdir.path(), &trees);
    for (tree, value) in trees.iter().zip(["of a", "of b"]) {
        let header = tree.parent().unwrap().join("next").join("n.h");
        write_backdated(&header, &format!("#define N \"{value}\"\n"));
        let source = "#include <n.h>\nconst char *f(void) { return N; }\n";
        write_backdated(&tree.join("a.c"), source);
    }

    for (tree, value) in trees.iter().zip(["of a", "of b"]) {
        for dir in ["..\\next", &format!("{}\\..\\next", tree.display())] {
            let _ = fs::remove_file(tree.join("a.o"));
            let mut cmd = compiler.compile(tree, "a.c", "a.o");
            assert!(cmd.arg(format!("-I{dir}")).status().unwrap().success());
            let object = fs::read(tree.join("a.o")).unwrap();
            let object = String::from_utf8_lossy(&object);
            assert!(object.contains(value), "{dir}");
        }
    }
    // The headers of one basedir are not those of another either.
    for (tree, value) in trees.iter().zip([1, 2]) {
        write_backdated(
            &tree.join("inc/v.h"),
            &format!("#define V \"tree {value}\"\n"),
        );
    }
    write_backdated(
        &trees[0].join("v.c"),
        "#include <v.h>\nconst char *v = V;\n",
    );
    for (tree, value) in trees.iter().zip([1, 2]) {
        let mut cmd = compiler.compile(&trees[0], "v.c", "v.o");
        cmd.env("INCLUDE", tree.join("inc"));
        assert!(cmd.status().unwrap().success());
        let object = fs::read(trees[0].join("v.o")).unwrap();
        assert!(String::from_utf8_lossy(&object).contains(&format!("tree {value}")));
    }

    stop_local_daemon();
}

#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_analysis_report_is_restored() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let dir = tempdir.path();
    let compiler = start_msvc_daemon(dir, &[]);
    write_backdated(&dir.join("a.c"), "int f(void) { return 1; }\n");
    let report = dir.join("a.nativecodeanalysis.xml");
    let compile = || {
        let mut cmd = compiler.compile(dir, "a.c", "a.obj");
        cmd.arg("/analyze").assert().success();
        fs::read(&report).unwrap()
    };

    let first = compile();
    fs::remove_file(&report).unwrap();
    assert_eq!(first, compile());
    assert_hits_and_misses(1, 1);

    stop_local_daemon();
}

/// A build system tracks the headers named there.
#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_show_includes_of_another_basedir() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let trees = ["tree a", "tree b"].map(|name| tempdir.path().join(name));
    let compiler = start_msvc_daemon(tempdir.path(), &trees);
    let compile = |tree: &Path| {
        let mut cmd = compiler.compile(tree, "a.c", "a.o");
        let output = cmd.args(["/showIncludes", "/W4"]).output().unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    for tree in &trees {
        write_backdated(&tree.join("a.h"), "static int unused(void) { return 1; }\n");
        write_backdated(&tree.join("a.c"), "#include \"a.h\"\n");
    }

    let first = compile(&trees[0]);
    assert!(
        first.contains(trees[0].join("a.h").to_str().unwrap()),
        "{first}"
    );
    let second = compile(&trees[1]);
    assert_eq!(first.replace("tree a", "tree b"), second);
    assert_eq!(first, compile(&trees[0]));
    assert_hits_and_misses(2, 1);
    get_stats(|info| assert_eq!(2, info.stats.direct_cache_hits.all()));

    stop_local_daemon();
}

#[test_case(false ; "with the server")]
#[test_case(true ; "in client side mode")]
#[cfg(target_env = "msvc")]
fn test_msvc_depend_mode(client_side: bool) {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let dir = tempdir.path().join("src");
    let compiler = start_msvc_daemon(tempdir.path(), &[]);
    write_backdated(
        &dir.join("a.c"),
        "#include <cfg.h>\nint f(void) { return V; }\n",
    );
    // Not a letter of any OEM code page, and none may take another for it.
    let include = dir.join("\u{101}");
    write_backdated(&dir.join("a").join("cfg.h"), "#define V 0\n");
    let compile = |value: u32, env: &[(&str, &str)]| {
        // Only the macro differs, which cl -E does not print for an unused one.
        write_backdated(&include.join("cfg.h"), &format!("#define V {value}\n"));
        let _ = fs::remove_file(dir.join("a.o"));
        let mut cmd = compiler.compile(&dir, "a.c", "a.o");
        cmd.env("SCCACHE_DEPEND", "1").envs(env.iter().copied());
        if client_side {
            cmd.env("SCCACHE_CLIENT_SIDE", "1");
        }
        let output = cmd.args(["-I\u{101}", "/showIncludes"]).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        (output.stdout, fs::read(dir.join("a.o")).unwrap())
    };

    let one = compile(1, &[]);
    assert!(String::from_utf8_lossy(&one.0).contains("cfg.h"));
    let two = compile(2, &[]);
    assert!(one.1 != two.1);
    assert_hits_and_misses(0, 2);
    assert!(one == compile(1, &[]));
    assert!(two == compile(2, &[]));
    assert_hits_and_misses(2, 2);
    if !client_side {
        get_stats(|info| assert_eq!(2, info.stats.direct_cache_hits.all()));
    }

    let recached = compile(2, &[("SCCACHE_RECACHE", "1")]);
    assert!(recached == compile(2, &[]));
    assert_hits_and_misses(3, 3);

    stop_local_daemon();
}

#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_depend_mode_in_two_trees() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let trees = ["tree a", "tree b"].map(|name| tempdir.path().join(name));
    let compiler = start_msvc_daemon(tempdir.path(), &trees);
    for tree in &trees {
        write_backdated(&tree.join("a.h"), "#include <b.h>\n");
        write_backdated(&tree.join("include").join("b.h"), "#define B 1\n");
        // Like the sources that CMake generates.
        let header = tree.join("a.h").to_str().unwrap().replace('\\', "/");
        let source = format!("#include \"{header}\"\nint f(void) {{ return B; }}\n");
        write_backdated(&tree.join("a.c"), &source);
    }
    let compile = |tree: &Path| {
        let _ = fs::remove_file(tree.join("a.o"));
        let mut cmd = compiler.compile(tree, "a.c", "a.o");
        cmd.env("SCCACHE_DEPEND", "1").arg("/showIncludes");
        cmd.arg(format!("-I{}", tree.join("include").display()));
        let output = cmd.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout).replace('/', "\\");
        (stdout, fs::read(tree.join("a.o")).unwrap())
    };

    let (first, first_object) = compile(&trees[0]);
    let (second, second_object) = compile(&trees[1]);
    assert_hits_and_misses(1, 1);
    assert!(first_object == second_object);
    assert!(first.contains("tree a"), "{first}");
    assert_eq!(first.replace("tree a", "tree b"), second);

    write_backdated(&trees[1].join("include").join("b.h"), "#define B 2\n");
    assert!(compile(&trees[1]).1 != first_object);
    assert_hits_and_misses(1, 2);
    assert!(compile(&trees[0]).1 == first_object);
    assert_hits_and_misses(2, 2);

    stop_local_daemon();
}

/// Where such headers are depends on the tree, but their names do not show it.
#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_depend_mode_with_headers_next_to_the_trees() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let trees = ["a", "b"].map(|name| tempdir.path().join(name).join("tree"));
    let compiler = start_msvc_daemon(tempdir.path(), &trees);
    let common = tempdir.path().join("common");
    write_backdated(&common.join("c.h"), "#define N \"common\"\n");
    for (tree, value) in trees.iter().zip(["of a", "of b"]) {
        write_backdated(
            &tree.parent().unwrap().join("next").join("n.h"),
            &format!("#define N \"{value}\"\n"),
        );
        for (name, header) in [
            ("n.c", "<n.h>"),
            ("r.c", "\"../next/n.h\""),
            ("c.c", "<c.h>"),
        ] {
            let source = format!("#include {header}\nconst char *f(void) {{ return N; }}\n");
            write_backdated(&tree.join(name), &source);
        }
    }
    let compile = |tree: &Path, source: &str, dir: &str| {
        let mut cmd = compiler.compile(tree, source, "out.o");
        cmd.env("SCCACHE_DEPEND", "1").arg(format!("-I{dir}"));
        assert!(cmd.status().unwrap().success());
        fs::read(tree.join("out.o")).unwrap()
    };

    for (tree, value) in trees.iter().zip(["of a", "of b"]) {
        for (source, dir) in [
            ("n.c", "..\\next"),
            ("n.c", &format!("{}\\..\\next", tree.display())),
            ("r.c", "."),
        ] {
            let object = compile(tree, source, dir);
            let object = String::from_utf8_lossy(&object);
            assert!(object.contains(value), "{source} {dir}");
        }
    }
    // Only from the same tree, for the other spelling of the directory.
    assert_hits_and_misses(2, 4);

    // The same directory for both trees.
    for tree in &trees {
        compile(tree, "c.c", common.to_str().unwrap());
    }
    assert_hits_and_misses(3, 5);

    stop_local_daemon();
}

/// The report of the headers is for sccache alone, whether the compile succeeds or not.
#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_depend_mode_does_not_show() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let dir = tempdir.path().join("src");
    let compiler = start_msvc_daemon(tempdir.path(), &[]);
    write_backdated(&dir.join("good.c"), "#include <stdio.h>\nint i;\n");
    write_backdated(&dir.join("bad.c"), "#include <stdio.h>\nint i = ;\n");

    let files = || {
        let entries = fs::read_dir(&dir).unwrap();
        let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        names
    };
    for (source, succeeds) in [("good.c", true), ("bad.c", false)] {
        let run = |mut cmd: Command| {
            let _ = fs::remove_file(dir.join("a.o"));
            let output = cmd
                .args(["/nologo", "/c", "/Foa.o", "/showIncludes", source])
                .current_dir(&dir)
                .envs(compiler.env_vars.clone())
                .output()
                .unwrap();
            assert_eq!(output.status.success(), succeeds, "{output:?}");
            // The client writes \n for \r\n.
            let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
            (stdout, files())
        };
        let mut cmd = sccache_command();
        cmd.arg(&compiler.exe).env("SCCACHE_DEPEND", "1");
        assert_eq!(run(cmd), run(Command::new(&compiler.exe)));
    }
    assert_hits_and_misses(0, 1);

    stop_local_daemon();
}

/// Makes a precompiled header out of `pch.h`, and compiles `use.cpp` with it.
#[cfg(target_env = "msvc")]
fn compile_with_pch(compiler: &Compiler, dir: &Path) -> [Vec<u8>; 2] {
    for (flag, name) in [("/Ycpch.h", "pch"), ("/Yupch.h", "use")] {
        let output = compiler
            .compile(dir, &format!("{name}.cpp"), &format!("{name}.obj"))
            .args([flag, "/Fppch.pch", "/Z7", "/W4", "/WX"])
            .env("SCCACHE_DEPEND", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    ["pch.pch", "use.obj"].map(|name| {
        let contents = fs::read(dir.join(name)).unwrap();
        fs::remove_file(dir.join(name)).unwrap();
        contents
    })
}

#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_pch() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let dir = tempdir.path().join("src");
    let compiler = start_msvc_daemon(tempdir.path(), &[]);
    write_backdated(&dir.join("pch.cpp"), "#include \"pch.h\"\n");
    write_backdated(&dir.join("own.h"), "int f();\n");
    write_backdated(
        &dir.join("use.cpp"),
        "#include \"pch.h\"\n#include \"own.h\"\nint f() { return V; }\n",
    );
    let compile = |value: u32| {
        // The preprocessor does not print the macro.
        let header = format!("#include <stdio.h>\n#define V {value}\n");
        write_backdated(&dir.join("pch.h"), &header);
        compile_with_pch(&compiler, &dir)
    };

    let one = compile(1);
    let two = compile(2);
    assert!(one[0] != two[0] && one[1] != two[1]);
    assert_hits_and_misses(0, 4);
    assert!(one == compile(1));
    assert!(two == compile(2));
    assert_hits_and_misses(4, 4);
    get_stats(|info| {
        assert_eq!(Some(&2), info.stats.cache_hits.get_adv("c++Header [msvc]"));
        assert_eq!(Some(&2), info.stats.cache_hits.get_adv("c++ [msvc]"));
    });

    write_backdated(&dir.join("own.h"), "int f(); // edited\n");
    compile(2);
    assert_hits_and_misses(5, 5);

    stop_local_daemon();
}

/// `use.cpp` would not compile with the `.pch` of the other tree, where `#pragma once`
/// is about another `a.h`.
#[test]
#[cfg(target_env = "msvc")]
fn test_msvc_pch_in_two_trees() {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let trees = ["a", "b"].map(|name| tempdir.path().join(name));
    let compiler = start_msvc_daemon(tempdir.path(), &trees);
    for tree in &trees {
        write_backdated(&tree.join("a.h"), "#pragma once\nstruct A { int i; };\n");
        write_backdated(&tree.join("pch.h"), "#include \"a.h\"\n");
        write_backdated(&tree.join("pch.cpp"), "#include \"pch.h\"\n");
        let source = "#include \"pch.h\"\n#include \"a.h\"\nA a;\n";
        write_backdated(&tree.join("use.cpp"), source);
    }

    for hits in [0, 4] {
        for tree in &trees {
            compile_with_pch(&compiler, tree);
        }
        assert_hits_and_misses(hits, 4);
    }

    stop_local_daemon();
}

/// What uses the time of the compile is not cached, wherever the macro is.
#[test_case("\"\"", "NOW", 2 ; "no time macro")]
#[test_case("__TIME__", "NOW", 0 ; "in the precompiled header")]
#[test_case("\"\"", "__TIME__", 1 ; "in the source file")]
#[cfg(target_env = "msvc")]
fn test_msvc_pch_with_a_time_macro(in_header: &str, in_source: &str, hits: u64) {
    let _ = env_logger::try_init();
    let tempdir = msvc_tempdir();
    let dir = tempdir.path().join("src");
    let compiler = start_msvc_daemon(tempdir.path(), &[]);
    let header = format!("#include <stdio.h>\n#define NOW {in_header}\n");
    write_backdated(&dir.join("pch.h"), &header);
    write_backdated(&dir.join("pch.cpp"), "#include \"pch.h\"\n");
    let source = format!("#include \"pch.h\"\nextern const char *const now = {in_source};\n");
    write_backdated(&dir.join("use.cpp"), &source);

    compile_with_pch(&compiler, &dir);
    compile_with_pch(&compiler, &dir);
    get_stats(move |info| {
        assert_eq!(hits, info.stats.cache_hits.all());
        assert_eq!(2 * (2 - hits), info.stats.non_cacheable_compilations);
    });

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
        compiler
            .compile(tempdir, INPUT_FOR_DIRECT_MODE_STATS, OUTPUT)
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
