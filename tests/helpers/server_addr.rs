//! A sccache server address private to the current test thread, so tests that
//! start a server can run concurrently with each other and with any server
//! already listening on the default port. libtest runs every test on its own
//! thread, and nextest runs every test in its own process.

use std::ffi::OsString;
use std::process::{Command, Stdio};

#[cfg(not(unix))]
#[path = "port_reservation.rs"]
mod port_reservation;

struct ServerAddr {
    var: &'static str,
    value: OsString,
    #[cfg(unix)]
    _dir: tempfile::TempDir,
    #[cfg(not(unix))]
    _port: port_reservation::PortReservation,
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

    #[cfg(not(unix))]
    fn new() -> Self {
        let port = port_reservation::PortReservation::new();
        ServerAddr {
            var: "SCCACHE_SERVER_PORT",
            value: port.port.to_string().into(),
            _port: port,
        }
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
