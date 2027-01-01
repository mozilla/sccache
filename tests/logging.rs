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
use std::process::{Command, Stdio};
use tempfile::TempDir;

// Every test crate builds its own copy of the harness, and this one only uses `sccache_command`,
// so the rest of it would be reported as unused.
#[allow(dead_code, unused_imports)]
mod harness;

use harness::sccache_command;

// Matches the start of a log line: `[<timestamp> <LEVEL> <pid> <target>] `
fn log_line_regex() -> Regex {
    Regex::new(r"^\[\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+\w+\s+(\d+)\s+\S+\] ").unwrap()
}

#[test]
fn test_log_timestamp_format_without_millis() {
    // Test that without SCCACHE_LOG_MILLIS, timestamps have second precision
    let tempdir = TempDir::new().unwrap();

    let mut cmd = sccache_command();
    cmd.arg("--show-stats")
        .env("SCCACHE_LOG", "debug")
        .env("SCCACHE_DIR", tempdir.path())
        .env_remove("SCCACHE_LOG_MILLIS");

    let output = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Pattern for timestamp without milliseconds: [2025-10-09T14:42:35Z DEBUG ...]
    let timestamp_regex = Regex::new(r"\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\s+\w+\s+").unwrap();

    // Check that we have at least one log line with the expected format
    assert!(
        timestamp_regex.is_match(&stderr),
        "Expected timestamp format without milliseconds not found in stderr:\n{}",
        stderr
    );

    // Ensure NO milliseconds are present (no decimal point after seconds)
    let millis_regex = Regex::new(r"\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z").unwrap();
    assert!(
        !millis_regex.is_match(&stderr),
        "Unexpected milliseconds found in timestamp when SCCACHE_LOG_MILLIS not set:\n{}",
        stderr
    );
}

#[test]
fn test_log_timestamp_format_with_millis() {
    // Test that with SCCACHE_LOG_MILLIS, timestamps have millisecond precision
    let tempdir = TempDir::new().unwrap();

    let mut cmd = sccache_command();
    cmd.arg("--show-stats")
        .env("SCCACHE_LOG", "debug")
        .env("SCCACHE_LOG_MILLIS", "1")
        .env("SCCACHE_DIR", tempdir.path());

    let output = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Pattern for timestamp with milliseconds: [2025-10-09T14:44:56.628Z DEBUG ...]
    let millis_regex =
        Regex::new(r"\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\s+\w+\s+").unwrap();

    // Check that we have at least one log line with millisecond precision
    assert!(
        millis_regex.is_match(&stderr),
        "Expected timestamp format with milliseconds not found in stderr:\n{}",
        stderr
    );
}

#[test]
fn test_log_lines_carry_the_emitting_pid() {
    // Several sccache processes log to the same destination concurrently, so
    // every line has to say which process emitted it.
    let tempdir = TempDir::new().unwrap();

    let child = sccache_command()
        .arg("--show-stats")
        .env("SCCACHE_LOG", "debug")
        .env("SCCACHE_DIR", tempdir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    let regex = log_line_regex();
    let mut log_lines = 0;
    for line in stderr.lines() {
        // Non-log output (panics, backtraces) is not our concern here.
        let Some(captures) = regex.captures(line) else {
            continue;
        };
        log_lines += 1;
        assert_eq!(
            captures.get(1).unwrap().as_str(),
            pid.to_string(),
            "log line attributed to the wrong pid (expected {}):\n{}",
            pid,
            line
        );
    }
    assert!(log_lines > 0, "no log lines found in stderr:\n{}", stderr);
}

#[test]
fn test_error_log_receives_the_log_output() {
    // SCCACHE_ERROR_LOG is honoured by every process, not just the daemon:
    // in client-side mode the CLI is where the compile pipeline logs from.
    let tempdir = TempDir::new().unwrap();
    let log_path = tempdir.path().join("sccache.log");

    let child = sccache_command()
        .arg("--show-stats")
        .env("SCCACHE_LOG", "debug")
        .env("SCCACHE_ERROR_LOG", &log_path)
        .env("SCCACHE_DIR", tempdir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let output = child.wait_with_output().unwrap();

    let logged = std::fs::read_to_string(&log_path).unwrap();
    let regex = log_line_regex();
    let matching = logged
        .lines()
        .filter(|line| {
            regex
                .captures(line)
                .is_some_and(|c| c.get(1).unwrap().as_str() == pid.to_string())
        })
        .count();
    assert!(
        matching > 0,
        "no log lines from pid {} in {}:\n{}",
        pid,
        log_path.display(),
        logged
    );

    // And stderr is left alone for the build's own output.
    let stderr = String::from_utf8_lossy(&output.stderr);
    let leaked: Vec<_> = stderr.lines().filter(|l| regex.is_match(l)).collect();
    assert!(
        leaked.is_empty(),
        "log lines went to stderr as well as the error log:\n{:?}",
        leaked
    );
}

#[test]
fn test_error_log_pid_placeholder_gives_a_per_process_file() {
    let tempdir = TempDir::new().unwrap();

    let child = sccache_command()
        .arg("--show-stats")
        .env("SCCACHE_LOG", "debug")
        .env("SCCACHE_ERROR_LOG", tempdir.path().join("sccache.%p.log"))
        .env("SCCACHE_DIR", tempdir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    child.wait_with_output().unwrap();

    let log_path = tempdir.path().join(format!("sccache.{}.log", pid));
    let logged = std::fs::read_to_string(&log_path)
        .unwrap_or_else(|e| panic!("{}: {}", log_path.display(), e));
    assert!(
        logged.lines().any(|line| log_line_regex().is_match(line)),
        "no log lines in {}:\n{}",
        log_path.display(),
        logged
    );
}

// Client-side mode runs the compile pipeline in each CLI process, so several
// processes log at once. Check that logging and client-side mode now coexist,
// and that the result is usable: no torn lines, every line attributable, and
// the compiler's own diagnostics still on the build's stderr.
#[test]
#[cfg(unix)]
fn test_concurrent_client_side_compiles_log_readably() {
    const PROCESSES: usize = 4;

    let Some(cc) = ["cc", "gcc", "clang"]
        .iter()
        .find_map(|c| which::which(c).ok())
    else {
        eprintln!("No C compiler found, skipping test");
        return;
    };

    let tempdir = TempDir::new().unwrap();
    let log_path = tempdir.path().join("sccache.log");
    let sccache_env = |cmd: &mut Command| {
        cmd.env("SCCACHE_LOG", "trace")
            .env("SCCACHE_ERROR_LOG", &log_path)
            .env("SCCACHE_CLIENT_SIDE", "1")
            .env("SCCACHE_DIR", tempdir.path())
            .env_remove("SCCACHE_LOG_MILLIS");
    };

    // Start the daemon up front so the clients don't race to bootstrap it.
    let mut start = sccache_command();
    sccache_env(start.arg("--start-server"));
    let started = start.output().unwrap();
    assert!(
        started.status.success(),
        "failed to start server: {}",
        String::from_utf8_lossy(&started.stderr)
    );

    // Each process compiles a distinct source, so they all miss the cache and
    // run the whole pipeline. `#warning` gives us a diagnostic that the
    // compiler writes to its stderr and sccache has to pass through.
    let mut children = Vec::new();
    for i in 0..PROCESSES {
        let source = tempdir.path().join(format!("test{}.c", i));
        std::fs::write(
            &source,
            format!("#warning \"diagnostic {i}\"\nint f{i}(void) {{ return {i}; }}\n"),
        )
        .unwrap();

        let mut cmd = sccache_command();
        sccache_env(&mut cmd);
        let child = cmd
            .arg(&cc)
            .arg("-c")
            .arg(&source)
            .arg("-o")
            .arg(tempdir.path().join(format!("test{}.o", i)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        children.push((i, child.id(), child));
    }

    let regex = log_line_regex();
    let mut client_pids = Vec::new();
    for (i, pid, child) in children {
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "compile {} failed:\n{}", i, stderr);
        // The compiler's diagnostics reach the build even though sccache's own
        // log output was redirected to a file.
        assert!(
            stderr.contains(&format!("diagnostic {}", i)),
            "compiler diagnostic missing from stderr of compile {}:\n{}",
            i,
            stderr
        );
        assert!(
            !stderr.lines().any(|line| regex.is_match(line)),
            "sccache log output leaked into stderr of compile {}:\n{}",
            i,
            stderr
        );
        client_pids.push(pid);
    }

    let mut stop = sccache_command();
    sccache_env(stop.arg("--stop-server"));
    let stopped = stop.output().unwrap();
    assert!(
        stopped.status.success(),
        "failed to stop server: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );

    let logged = std::fs::read_to_string(&log_path).unwrap();

    // Nothing tore: a line interrupted by a concurrent writer would leave a
    // fragment that does not start with a well-formed prefix.
    for line in logged.lines().filter(|line| !line.is_empty()) {
        assert!(
            regex.is_match(line),
            "malformed log line, likely torn by a concurrent writer:\n{}",
            line
        );
    }

    // Every client is present in the log, and identifiable.
    for pid in &client_pids {
        assert!(
            logged
                .lines()
                .any(|line| regex
                    .captures(line)
                    .is_some_and(|c| c.get(1).unwrap().as_str() == pid.to_string())),
            "no log lines from client pid {}",
            pid
        );
    }

    // And client-side mode really was in effect: logging no longer disables it.
    assert!(
        logged.contains("do_compile_client_side"),
        "client-side mode was not used"
    );
}

#[test]
fn test_log_millis_flag_with_various_values() {
    // Test that SCCACHE_LOG_MILLIS accepts any value (not just "1")
    let tempdir = TempDir::new().unwrap();

    // Pattern for timestamp with milliseconds
    let millis_regex = Regex::new(r"\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z").unwrap();

    for value in &["1", "true", "yes", "anything"] {
        let mut cmd = sccache_command();
        cmd.arg("--show-stats")
            .env("SCCACHE_LOG", "debug")
            .env("SCCACHE_LOG_MILLIS", value)
            .env("SCCACHE_DIR", tempdir.path());

        let output = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            millis_regex.is_match(&stderr),
            "Expected timestamp with milliseconds for SCCACHE_LOG_MILLIS={}, but not found in:\n{}",
            value,
            stderr
        );
    }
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

fn log_record_regex() -> Regex {
    Regex::new(r"\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\s+DEBUG\s").unwrap()
}

#[test]
fn test_compile_wrapper_logs_to_error_log_instead_of_stderr() {
    let tempdir = TempDir::new().unwrap();
    let log_path = tempdir.path().join("client.log");
    start_server(&tempdir);

    let output = wrapper_command(&tempdir)
        .env("SCCACHE_ERROR_LOG", &log_path)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "wrapper failed:\n{}", stderr);
    assert!(String::from_utf8_lossy(&output.stdout).contains("rustc"));
    assert!(
        !log_record_regex().is_match(&stderr),
        "log records reached the wrapped compiler's stderr:\n{}",
        stderr
    );
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(
        log_record_regex().is_match(&log),
        "no client log records in {}:\n{}",
        log_path.display(),
        log
    );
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
        log_record_regex().is_match(&stderr),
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
