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
use std::env;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;
use test_case::test_case;

#[path = "helpers/server_addr.rs"]
mod server_addr;

// Get the path to the sccache binary
fn sccache_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sccache"))
}

fn log_record_regex(millis: bool) -> Regex {
    let fraction = if millis { r"\.\d{3}" } else { "" };
    Regex::new(&format!(
        r"(?m)^\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}}{fraction}Z\s+DEBUG\s"
    ))
    .unwrap()
}

fn show_stats(spec: &str, millis: Option<&str>) -> String {
    let tempdir = TempDir::new().unwrap();
    let mut cmd = Command::new(sccache_bin());
    server_addr::with_server_env(&mut cmd)
        .arg("--show-stats")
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
    let mut cmd = Command::new(sccache_bin());
    server_addr::with_server_env(&mut cmd)
        .args(["rustc", "--version"])
        .env("SCCACHE_LOG", "debug")
        .env("SCCACHE_DIR", tempdir.path())
        .env_remove("SCCACHE_LOG_MILLIS")
        .env_remove("SCCACHE_ERROR_LOG");
    cmd
}

// Start the server beforehand: a server the wrapper spawns inherits the wrapper's stderr
// until it redirects itself, which would put its own first records there.
fn start_server(tempdir: &TempDir) {
    let mut cmd = Command::new(sccache_bin());
    let output = server_addr::with_server_env(&mut cmd)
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
