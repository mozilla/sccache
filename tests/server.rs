#[cfg(not(target_os = "macos"))]
use std::{net::TcpListener, process::Command};

#[cfg(not(target_os = "macos"))]
use serial_test::serial;

#[test]
#[serial]
// test fails intermittently on macos:
// https://github.com/mozilla/sccache/issues/234
#[cfg(not(target_os = "macos"))]
fn test_server_port_in_use() {
    // Bind an arbitrary free port.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sccache = env!("CARGO_BIN_EXE_sccache");
    let output = Command::new(sccache)
        .arg("--start-server")
        .env(
            "SCCACHE_SERVER_PORT",
            listener.local_addr().unwrap().port().to_string(),
        )
        .env_remove("SCCACHE_SERVER_UDS")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let s = String::from_utf8_lossy(&output.stderr);
    const MSG: &str = "Server startup failed:";
    assert!(
        s.contains(MSG),
        "Output did not contain '{}':\n========\n{}\n========",
        MSG,
        s
    );
}

/// A compile that finds no server starts one. Its TMPDIR can be longer than
/// a socket path may be (about 104 bytes on macOS, 108 on Linux); the compile
/// must still start the server and run.
#[test]
#[cfg(unix)]
fn test_compile_starts_server_under_a_long_tmpdir() {
    use std::process::Command;

    let base = tempfile::tempdir().unwrap();
    let tmpdir = base.path().join("t".repeat(120));
    std::fs::create_dir(&tmpdir).unwrap();
    let conf = base.path().join("config");
    std::fs::write(&conf, "").unwrap();
    // Short, under /tmp: this socket must not hit the limit itself.
    let sock_dir = tempfile::Builder::new()
        .prefix("srv")
        .tempdir_in("/tmp")
        .unwrap();
    let sccache = env!("CARGO_BIN_EXE_sccache");
    let run = |args: &[&str]| {
        Command::new(sccache)
            .args(args)
            .env("TMPDIR", &tmpdir)
            .env("SCCACHE_SERVER_UDS", sock_dir.path().join("sock"))
            .env("SCCACHE_CONF", &conf)
            .env("SCCACHE_DIR", base.path().join("cache"))
            .output()
            .unwrap()
    };
    // The command from the report (mozilla/sccache#2541).
    let compile = run(&["rustc", "-vV"]);
    run(&["--stop-server"]);
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
}

/// A server that exits before reporting must fail the start at once, not
/// after the startup timeout: only the server may hold its end of the
/// startup socket, or the client never sees end-of-file.
#[test]
#[cfg(unix)]
fn test_server_exiting_before_report_fails_start_at_once() {
    use std::process::Command;

    let sock_dir = tempfile::Builder::new()
        .prefix("srv")
        .tempdir_in("/tmp")
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sccache"))
        .arg("--start-server")
        .env("SCCACHE_SERVER_UDS", sock_dir.path().join("sock"))
        // Unwritable, so the server exits before it reports.
        .env("SCCACHE_ERROR_LOG", sock_dir.path().join("missing/log"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("exited before reporting"), "{stderr}");
}
