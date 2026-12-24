// Tests for logging functionality.
//
// Copyright 2025 Mozilla Foundation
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

use regex::Regex;
use std::process::Command;
use tempfile::TempDir;
use test_case::test_case;

// Every test crate builds its own copy of the harness, and this one only uses `sccache_command`,
// so the rest of it would be reported as unused.
#[allow(dead_code, unused_imports)]
mod harness;

use harness::sccache_command;

fn log_record_regex(millis: bool) -> Regex {
    let fraction = if millis { r"\.\d{3}" } else { "" };
    Regex::new(&format!(
        r"(?m)^\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}}{fraction}Z\s+DEBUG\s"
    ))
    .unwrap()
}

fn show_stats(spec: &str, millis: Option<&str>) -> String {
    let tempdir = TempDir::new().unwrap();
    let mut cmd = sccache_command();
    cmd.arg("--show-stats")
        .env("SCCACHE_LOG", spec)
        .env("SCCACHE_DIR", tempdir.path())
        .env_remove("SCCACHE_LOG_MILLIS");
    if let Some(value) = millis {
        cmd.env("SCCACHE_LOG_MILLIS", value);
    }
    let output = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    stderr.into_owned()
}

#[test_case(None ; "seconds")]
#[test_case(Some("1") ; "milliseconds")]
#[test_case(Some("") ; "empty value")]
#[test_case(Some("anything") ; "arbitrary value")]
fn test_log_timestamp_precision(millis: Option<&str>) {
    let stderr = show_stats("debug", millis);
    assert!(
        log_record_regex(millis.is_some()).is_match(&stderr),
        "{stderr}"
    );
    assert!(
        !log_record_regex(millis.is_none()).is_match(&stderr),
        "{stderr}"
    );
}

#[test]
fn test_log_message_filter() {
    let record = log_record_regex(false);
    assert!(record.is_match(&show_stats("debug/^[A-Za-z]", None)));
    assert!(!record.is_match(&show_stats("debug/^$", None)));
}

// `sccache rustc --version` is a compiler-wrapper invocation that needs no source file.
fn wrapper_command(tempdir: &TempDir) -> Command {
    let mut cmd = sccache_command();
    cmd.args(["rustc", "--version"])
        .env("SCCACHE_LOG", "debug")
        .env("SCCACHE_DIR", tempdir.path())
        .env_remove("SCCACHE_LOG_MILLIS")
        .env_remove("SCCACHE_ERROR_LOG");
    cmd
}

// Start the server beforehand: a server the wrapper spawns inherits the wrapper's stderr
// until it redirects itself, which would put its own first records there.
fn start_server(tempdir: &TempDir) {
    let output = sccache_command()
        .arg("--start-server")
        .env("SCCACHE_DIR", tempdir.path())
        .env("SCCACHE_LOG", "debug")
        .env("SCCACHE_ERROR_LOG", tempdir.path().join("server.log"))
        .output()
        .unwrap();
    assert!(output.status.success(), "server did not start");
}

#[test_case(false ; "seconds")]
#[test_case(true ; "milliseconds")]
fn test_compile_wrapper_logs_to_error_log_instead_of_stderr(millis: bool) {
    let tempdir = TempDir::new().unwrap();
    let log_path = tempdir.path().join("client.log");
    start_server(&tempdir);

    let mut cmd = wrapper_command(&tempdir);
    if millis {
        cmd.env("SCCACHE_LOG_MILLIS", "1");
    }
    let output = cmd.env("SCCACHE_ERROR_LOG", &log_path).output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "wrapper failed:\n{}", stderr);
    assert!(String::from_utf8_lossy(&output.stdout).contains("rustc"));
    assert!(
        !log_record_regex(millis).is_match(&stderr),
        "log records reached the wrapped compiler's stderr:\n{}",
        stderr
    );
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(log_record_regex(millis).is_match(&log), "{log}");
    assert!(!log.contains('\x1b'), "{log}");
}

#[test]
fn test_compile_wrapper_keeps_logging_to_stderr_without_error_log() {
    // A captured stderr, as under CI or make, must still get the logs the user asked for.
    let tempdir = TempDir::new().unwrap();
    start_server(&tempdir);

    let output = wrapper_command(&tempdir).output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "wrapper failed:\n{}", stderr);
    assert!(
        log_record_regex(false).is_match(&stderr),
        "SCCACHE_LOG=debug printed no records to stderr:\n{}",
        stderr
    );
}

#[test]
fn test_compile_wrapper_fails_when_error_log_cannot_be_opened() {
    let tempdir = TempDir::new().unwrap();
    let log_path = tempdir.path().join("no").join("such").join("dir.log");
    start_server(&tempdir);

    let output = wrapper_command(&tempdir)
        .env("SCCACHE_ERROR_LOG", &log_path)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "wrapper ran:\n{}", stderr);
    assert!(
        stderr.contains(&format!(
            "Cannot open/write log file '{}'",
            log_path.display()
        )),
        "unexpected error:\n{}",
        stderr
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("rustc"));
}

// Compiles `test.c` in `tempdir` with the system `cc` through the server `start_server` started,
// and returns what the server logged about it, or `None` without a `cc`.
#[cfg(unix)]
fn compile_test_c(tempdir: &TempDir, envs: &[(&str, &str)]) -> Option<String> {
    let Ok(cc) = which::which("cc") else {
        eprintln!("No cc found, skipping test");
        return None;
    };
    let log_path = tempdir.path().join("server.log");
    let logged_before = std::fs::metadata(&log_path).unwrap().len() as usize;
    let output = sccache_command()
        .arg(cc)
        .args(["-c", "test.c", "-o", "test.o"])
        .current_dir(tempdir.path())
        .env("SCCACHE_DIR", tempdir.path())
        .envs(envs.iter().copied())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "compile failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = std::fs::read_to_string(&log_path).unwrap();
    Some(log[logged_before..].to_owned())
}

#[test]
#[cfg(unix)]
fn test_preprocessor_cache_lookup_is_logged() {
    let tempdir = TempDir::new().unwrap();
    start_server(&tempdir);
    let header = tempdir.path().join("test.h");
    std::fs::write(&header, "int x;\n").unwrap();
    // The preprocessor cache doesn't record a header modified during the compile, and some file
    // systems have coarse timestamps.
    let past = filetime::FileTime::from_system_time(
        std::time::SystemTime::now() - std::time::Duration::from_secs(10),
    );
    filetime::set_file_times(&header, past, past).unwrap();
    std::fs::write(tempdir.path().join("test.c"), "#include \"test.h\"\n").unwrap();
    let Some(log) = compile_test_c(&tempdir, &[]) else {
        return;
    };
    let expect = |log: &str, line: &str| {
        assert!(log.contains(line), "no {line:?} in the server log:\n{log}");
    };

    let miss = Regex::new(r"\[test\.o\]: Preprocessor cache miss: \S+, no usable entry").unwrap();
    assert!(miss.is_match(&log), "no {miss} in the server log:\n{log}");
    expect(
        &log,
        "[test.o]: compile result: cache miss (Normal, preprocessor cache miss)",
    );

    let log = compile_test_c(&tempdir, &[]).unwrap();
    expect(&log, "[test.o]: Preprocessor cache hit: ");
    expect(
        &log,
        "[test.o]: compile result: cache hit (preprocessor cache hit)",
    );

    let log = compile_test_c(&tempdir, &[("SCCACHE_RECACHE", "1")]).unwrap();
    expect(
        &log,
        "[test.o]: Skipping the preprocessor cache lookup because of ForceRecache",
    );
    expect(
        &log,
        "[test.o]: compile result: cache miss (ForcedRecache, preprocessor cache not used)",
    );

    std::fs::write(&header, "int x = 1;\n").unwrap();
    let log = compile_test_c(&tempdir, &[]).unwrap();
    let miss = Regex::new(
        r"\[test\.o\]: Preprocessor cache miss: \S+, no result matches the include files",
    )
    .unwrap();
    assert!(miss.is_match(&log), "no {miss} in the server log:\n{log}");

    std::fs::write(tempdir.path().join("test.c"), "const char *t = __TIME__;\n").unwrap();
    let log = compile_test_c(&tempdir, &[]).unwrap();
    expect(
        &log,
        "[test.o]: Disabling preprocessor cache because of a time macro in the input file",
    );
}
