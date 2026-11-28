//! A sccache server address private to the current test thread, so tests that
//! start a server can run concurrently with each other and with any server
//! already listening on the default port. libtest runs every test on its own
//! thread, and nextest runs every test in its own process.

use std::ffi::OsString;
use std::process::{Command, Stdio};

struct ServerAddr {
    var: &'static str,
    value: OsString,
    #[cfg(unix)]
    _dir: tempfile::TempDir,
    #[cfg(not(unix))]
    reservation: std::path::PathBuf,
}

impl ServerAddr {
    #[cfg(unix)]
    fn new() -> Self {
        // Same length as the startup socket sccache itself creates, to stay
        // under the socket path limit.
        let dir = tempfile::Builder::new()
            .prefix("sccache")
            .tempdir()
            .unwrap();
        let value = dir.path().join("sock").into_os_string();
        ServerAddr {
            var: "SCCACHE_SERVER_UDS",
            value,
            _dir: dir,
        }
    }

    // The port is released before the server binds it, so reserve it with a
    // file to keep other test processes from picking it too.
    #[cfg(not(unix))]
    fn new() -> Self {
        let dir = std::env::temp_dir().join("sccache_test_ports");
        std::fs::create_dir_all(&dir).unwrap();
        for _ in 0..100 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let reservation = dir.join(port.to_string());
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&reservation)
            {
                Ok(_) => {
                    return ServerAddr {
                        var: "SCCACHE_SERVER_PORT",
                        value: port.to_string().into(),
                        reservation,
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("failed to reserve {}: {e}", reservation.display()),
            }
        }
        panic!(
            "no free port without a reservation in {}; remove stale files there",
            dir.display()
        );
    }
}

impl Drop for ServerAddr {
    // Nothing else can reach a server left running on this address.
    fn drop(&mut self) {
        let _ = Command::new(env!("CARGO_BIN_EXE_sccache"))
            .arg("--stop-server")
            .env_remove("SCCACHE_SERVER_UDS")
            .env_remove("SCCACHE_SERVER_PORT")
            .env(self.var, &self.value)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        #[cfg(not(unix))]
        let _ = std::fs::remove_file(&self.reservation);
    }
}

thread_local! {
    static SERVER_ADDR: ServerAddr = ServerAddr::new();
}

/// The environment variable and value that point sccache at this thread's server.
pub fn server_env() -> (&'static str, OsString) {
    SERVER_ADDR.with(|addr| (addr.var, addr.value.clone()))
}

pub fn with_server_env(cmd: &mut Command) -> &mut Command {
    let (var, value) = server_env();
    cmd.env_remove("SCCACHE_SERVER_UDS")
        .env_remove("SCCACHE_SERVER_PORT")
        .env(var, value)
}
