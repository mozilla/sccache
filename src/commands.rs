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

use crate::cache::{CacheMode, CacheStorage as _, IpcStorage, storage_from_config};
use crate::client::{ServerConnection, connect_to_server, connect_with_retry};
use crate::cmdline::{Command, StatsFormat};
use crate::compiler::{ColorMode, is_rmeta_artifact_notification};
use crate::config::Config;
use crate::jobserver::Client;
use crate::lru_disk_cache::CACHEDIR_TAG_FILE_NAME;
use crate::mock_command::{CommandChild, CommandCreatorSync, ProcessCommandCreator, RunCommand};
use crate::protocol::{Compile, CompileFinished, CompileResponse, Request, Response};
use crate::server::{self, DistInfo, ServerInfo, ServerStartup, ServerStats};
use crate::util::{daemonize, new_client_runtime, run_input_output};
use byteorder::{BigEndian, ByteOrder};
use fs::{File, OpenOptions};
use fs_err as fs;
use log::Level::Trace;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal, Write};
#[cfg(not(windows))]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::runtime::Runtime;
use walkdir::WalkDir;
use which::which_in;

use crate::errors::*;

/// The default sccache server port.
pub const DEFAULT_PORT: u16 = 4226;

/// The number of milliseconds to wait for server startup.
const SERVER_STARTUP_TIMEOUT: Duration = Duration::from_millis(10000);

/// Get the address on which the server should listen, or an error if it is invalid.
fn get_addr() -> Result<crate::net::SocketAddr> {
    server_addr(
        env::var_os("SCCACHE_SERVER_UDS"),
        env::var("SCCACHE_SERVER_PORT").ok(),
    )
}

fn server_addr(uds: Option<OsString>, port: Option<String>) -> Result<crate::net::SocketAddr> {
    // A socket in a private directory is how users keep other local accounts out, so a value
    // we can't use must be an error, not a silent switch to the TCP port.
    #[cfg(unix)]
    if let Some(uds) = uds {
        return match uds.to_str() {
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            Some(addr) if addr.starts_with("\\x00") => {
                bail!("invalid SCCACHE_SERVER_UDS `{addr}`: abstract sockets need Linux")
            }
            Some(addr) => crate::net::SocketAddr::parse_uds(addr)
                .with_context(|| format!("invalid SCCACHE_SERVER_UDS `{addr}`")),
            None if uds.as_encoded_bytes().starts_with(b"\\x00") => {
                bail!("invalid SCCACHE_SERVER_UDS: an abstract socket name must be UTF-8")
            }
            None => Ok(crate::net::SocketAddr::Unix(PathBuf::from(uds))),
        };
    }
    #[cfg(not(unix))]
    let _ = uds;
    let port = port.and_then(|s| s.parse().ok()).unwrap_or(DEFAULT_PORT);
    Ok(crate::net::SocketAddr::with_port(port))
}

/// Check if ignoring all response errors
fn ignore_all_server_io_errors() -> bool {
    match env::var("SCCACHE_IGNORE_SERVER_IO_ERROR") {
        Ok(ignore_server_error) => ignore_server_error == "1",
        Err(_) => false,
    }
}

async fn read_server_startup_status<R: AsyncReadExt + Unpin>(
    mut server: R,
) -> Result<ServerStartup> {
    // This is an async equivalent of ServerConnection::read_one_response
    let mut bytes = [0u8; 4];
    server.read_exact(&mut bytes[..]).await?;

    let len = BigEndian::read_u32(&bytes);
    let mut data = vec![0; len as usize];
    server.read_exact(data.as_mut_slice()).await?;

    Ok(bincode::deserialize(&data)?)
}

/// Re-execute the current executable as a background server, and wait
/// for it to start up.
#[cfg(not(windows))]
fn run_server_process(startup_timeout: Option<Duration>) -> Result<ServerStartup> {
    trace!("run_server_process");
    let tempdir = tempfile::Builder::new().prefix("sccache").tempdir()?;
    let socket_path = tempdir.path().join("sock");
    let runtime = new_client_runtime()?;
    let exe_path = env::current_exe()?;
    let workdir = exe_path.parent().expect("executable path has no parent?!");

    // Spawn a blocking task to bind the Unix socket. Note that the socket
    // must be bound before spawning `_child` below to avoid a race between
    // the parent binding the socket and the child connecting to it.
    let listener = {
        let _guard = runtime.enter();
        tokio::net::UnixListener::bind(&socket_path)?
    };

    let _child = process::Command::new(&exe_path)
        .current_dir(workdir)
        .env("SCCACHE_START_SERVER", "1")
        .env("SCCACHE_STARTUP_NOTIFY", &socket_path)
        .env("RUST_BACKTRACE", "1")
        // The daemon is always a storage proxy; it never runs in client-side
        // mode itself.  Strip the variable so an inherited value cannot
        // accidentally influence daemon behaviour in the future.
        .env_remove("SCCACHE_CLIENT_SIDE")
        .spawn()?;

    let startup = async move {
        let (socket, _) = listener.accept().await?;

        read_server_startup_status(socket).await
    };

    let timeout = startup_timeout.unwrap_or(SERVER_STARTUP_TIMEOUT);
    runtime.block_on(async move {
        match tokio::time::timeout(timeout, startup).await {
            Ok(result) => result,
            Err(_elapsed) => Ok(ServerStartup::TimedOut),
        }
    })
}

#[cfg(not(windows))]
fn redirect_stderr(f: File) {
    use libc::dup2;
    // Ignore errors here. Closing `f` keeps rotated error logs from leaking.
    // SAFETY: `f` stays open for the call, so its descriptor is valid; dup2 only
    // replaces fd 2 with a copy of it.
    unsafe {
        dup2(f.as_raw_fd(), 2);
    }
}

#[cfg(windows)]
fn redirect_stderr(f: File) {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, SetStdHandle};
    // Ignore errors here. Closing the old handle keeps rotated error logs from leaking.
    // SAFETY: `into_raw_handle` hands us ownership of a valid handle, which is
    // kept open as the new stderr. The previous handle is closed only once it
    // has been replaced, and std looks up the stderr handle on every write.
    unsafe {
        let previous = GetStdHandle(STD_ERROR_HANDLE);
        if SetStdHandle(STD_ERROR_HANDLE, f.into_raw_handle() as _) != 0
            && previous != 0
            && previous != INVALID_HANDLE_VALUE
        {
            CloseHandle(previous);
        }
    }
}

/// How often the running server checks whether the error log has outgrown
/// `error_log_max_size`.
const ERROR_LOG_SIZE_CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// Create the log file and return it with its absolute path, or an error if
/// it cannot be created.
pub(crate) fn create_error_log() -> Result<(File, PathBuf)> {
    trace!("Create the log file");
    let name = match env::var("SCCACHE_ERROR_LOG") {
        Ok(filename) if !filename.is_empty() => filename,
        _ => {
            bail!("Cannot read variable 'SCCACHE_ERROR_LOG'");
        }
    };

    let f = match OpenOptions::new().create(true).append(true).open(&name) {
        Ok(f) => f,
        Err(_) => {
            bail!("Cannot open/write log file '{}'", name);
        }
    };
    let path = std::path::absolute(&name)
        .with_context(|| format!("Cannot resolve log file path '{}'", name))?;
    Ok((f, path))
}

/// If the error log at `path` is larger than `max_size` bytes, move it to
/// `<path>.1`, replacing any earlier one, and return a fresh log at `path`.
fn rotate_error_log_if_oversized(path: &Path, max_size: u64) -> io::Result<Option<File>> {
    if std::fs::metadata(path)?.len() <= max_size {
        return Ok(None);
    }
    std::fs::rename(path, path.with_added_extension("1"))?;
    let f = OpenOptions::new().create(true).append(true).open(path)?;
    Ok(Some(f))
}

/// Enforce `max_size` on the error log: once immediately, so a log left
/// behind by a previous server is rotated before this one writes to it, and
/// then periodically from a background thread for as long as the server runs.
/// The server is already daemonized when this runs, so failures only warn.
fn start_error_log_size_limiter(
    path: PathBuf,
    max_size: u64,
    interval: Duration,
    redirect: impl Fn(File) + Send + 'static,
) {
    let enforce = move || match rotate_error_log_if_oversized(&path, max_size) {
        Ok(Some(f)) => {
            redirect(f);
            warn!(
                "error log exceeded the configured maximum size ({max_size} bytes); \
                 previous contents moved to {}",
                path.with_added_extension("1").display()
            );
        }
        Ok(None) => {}
        Err(e) => warn!("failed to check/rotate error log: {e}"),
    };
    enforce();
    let spawned = std::thread::Builder::new()
        .name("error-log-size-limiter".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(interval);
                enforce();
            }
        });
    if let Err(e) = spawned {
        warn!("failed to spawn error log size limiter thread, the log will not be capped: {e}");
    }
}

/// If `SCCACHE_ERROR_LOG` is set, redirect stderr to it.
fn redirect_error_log(f: File) -> Result<()> {
    debug!("redirecting stderr into {:?}", f);
    redirect_stderr(f);
    Ok(())
}

/// Re-execute the current executable as a background server.
#[cfg(windows)]
fn run_server_process(startup_timeout: Option<Duration>) -> Result<ServerStartup> {
    use futures::StreamExt;
    use std::mem;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use tokio::net::windows::named_pipe;
    use uuid::Uuid;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        PROCESS_INFORMATION, STARTUPINFOW,
    };

    trace!("run_server_process");

    // Create a mini event loop and register our named pipe server
    let runtime = new_client_runtime()?;
    let pipe_name = &format!(r"\\.\pipe\{}", Uuid::new_v4().as_simple());

    // Spawn a server which should come back and connect to us
    let exe_path = env::current_exe()?;
    let mut exe = OsStr::new(&exe_path)
        .encode_wide()
        .chain(Some(0u16))
        .collect::<Vec<u16>>();
    let mut envp = {
        let mut v = vec![];
        let extra_vars = vec![
            (OsString::from("SCCACHE_START_SERVER"), OsString::from("1")),
            (
                OsString::from("SCCACHE_STARTUP_NOTIFY"),
                OsString::from(&pipe_name),
            ),
            (OsString::from("RUST_BACKTRACE"), OsString::from("1")),
        ];
        for (key, val) in env::vars_os()
            .filter(|(k, _)| k != "SCCACHE_CLIENT_SIDE")
            .chain(extra_vars)
        {
            v.extend(
                key.encode_wide()
                    .chain(Some('=' as u16))
                    .chain(val.encode_wide())
                    .chain(Some(0)),
            );
        }
        v.push(0);
        v
    };
    let workdir = exe_path
        .parent()
        .expect("executable path has no parent?!")
        .as_os_str()
        .encode_wide()
        .chain(Some(0u16))
        .collect::<Vec<u16>>();

    // TODO: Expose `bInheritHandles` argument of `CreateProcessW` through the
    //       standard library's `Command` type and then use that instead.
    let mut pi = PROCESS_INFORMATION {
        hProcess: 0,
        hThread: 0,
        dwProcessId: 0,
        dwThreadId: 0,
    };
    // SAFETY: STARTUPINFOW is a plain C struct of integers and nullable
    // pointers, for which all-zero is valid.
    let mut si: STARTUPINFOW = unsafe { mem::zeroed() };
    si.cb = mem::size_of::<STARTUPINFOW>() as _;
    // SAFETY: `exe` and `workdir` are NUL-terminated UTF-16 and `envp` a
    // double-NUL-terminated block, all alive for the call; `si` and `pi` are
    // valid for reads and writes.
    if unsafe {
        CreateProcessW(
            exe.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
            envp.as_mut_ptr().cast(),
            workdir.as_ptr(),
            &si,
            &mut pi,
        ) != 0
    } {
        // SAFETY: CreateProcessW succeeded, so both handles are open and ours.
        unsafe {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    } else {
        return Err(io::Error::last_os_error().into());
    }

    fn create_named_pipe(
        pipe_name: &str,
        is_first: bool,
    ) -> io::Result<named_pipe::NamedPipeServer> {
        named_pipe::ServerOptions::new()
            .first_pipe_instance(is_first)
            .reject_remote_clients(true)
            .access_inbound(true)
            .access_outbound(true)
            .in_buffer_size(65536)
            .out_buffer_size(65536)
            .create(pipe_name)
    }

    let startup = async move {
        let pipe = create_named_pipe(pipe_name, true)?;

        let incoming = futures::stream::try_unfold(pipe, |listener| async move {
            listener.connect().await?;
            let new_listener = create_named_pipe(pipe_name, false)?;
            Ok::<_, io::Error>(Some((listener, new_listener)))
        });

        futures::pin_mut!(incoming);
        let socket = incoming.next().await;
        let socket = socket.unwrap(); // incoming() never returns None

        read_server_startup_status(socket?).await
    };

    let timeout = startup_timeout.unwrap_or(SERVER_STARTUP_TIMEOUT);
    runtime.block_on(async move {
        match tokio::time::timeout(timeout, startup).await {
            Ok(result) => result,
            Err(_elapsed) => Ok(ServerStartup::TimedOut),
        }
    })
}

/// Attempt to connect to an sccache server listening on `addr`, or start one if no server is running.
fn connect_or_start_server(
    addr: &crate::net::SocketAddr,
    startup_timeout: Option<Duration>,
) -> Result<ServerConnection> {
    trace!("connect_or_start_server({addr})");
    match connect_to_server(addr) {
        Ok(server) => Ok(server),
        Err(ref e)
            if (e.kind() == io::ErrorKind::ConnectionRefused
                || e.kind() == io::ErrorKind::TimedOut)
                || (e.kind() == io::ErrorKind::NotFound && addr.is_unix_path()) =>
        {
            // If the connection was refused we probably need to start
            // the server.
            match run_server_process(startup_timeout)? {
                ServerStartup::Ok { addr: actual_addr } => {
                    if addr.to_string() != actual_addr {
                        // bail as the next connect_with_retry will fail
                        bail!("sccache: Listening on address {actual_addr} instead of {addr}");
                    }
                }
                ServerStartup::AddrInUse => {
                    debug!("AddrInUse: possible parallel server bootstraps, retrying..");
                }
                ServerStartup::TimedOut => bail!(
                    "Timed out waiting for server startup. Maybe the remote service is unreachable?\nRun with SCCACHE_LOG=debug SCCACHE_NO_DAEMON=1 to get more information"
                ),
                ServerStartup::Err { reason } => bail!(
                    "Server startup failed: {}\nRun with SCCACHE_LOG=debug SCCACHE_NO_DAEMON=1 to get more information",
                    reason
                ),
            }
            let server = connect_with_retry(addr)?;
            Ok(server)
        }
        Err(e) => Err(e.into()),
    }
}

/// Send a `ZeroStats` request to the server, and return the `ServerInfo` request if successful.
pub fn request_zero_stats(mut conn: ServerConnection) -> Result<()> {
    debug!("request_stats");
    let response = conn.request(Request::ZeroStats).context(
        "failed to send zero statistics command to server or failed to receive response",
    )?;
    if let Response::ZeroStats = response {
        Ok(())
    } else {
        bail!("Unexpected server response!")
    }
}

pub(crate) fn request_stats_with_cache_mode(
    mut conn: ServerConnection,
) -> Result<(ServerInfo, CacheMode)> {
    debug!("request_stats_with_cache_mode");
    let response = conn.request(Request::GetStats).context(
        "Failed to send data to or receive data from server. Mismatch of client/server versions?",
    )?;
    let stats = if let Response::Stats(stats) = response {
        *stats
    } else {
        bail!("Unexpected server response!")
    };

    let response = conn
        .request(Request::StorageHandshake)
        .context("failed to get effective cache mode from server")?;
    let cache_mode = match response {
        Response::StorageHandshake(info) => info.cache_mode,
        _ => bail!("Unexpected server response!"),
    };
    Ok((stats, cache_mode))
}

/// Send a `DistStatus` request to the server, and return `DistStatus` if successful.
pub fn request_dist_status(mut conn: ServerConnection) -> Result<DistInfo> {
    debug!("request_dist_status");
    let response = conn
        .request(Request::DistStatus)
        .context("Failed to send data to or receive data from server")?;
    if let Response::DistStatus(info) = response {
        Ok(info)
    } else {
        bail!("Unexpected server response!")
    }
}

/// Send a `Shutdown` request to the server, and return the `ServerInfo` contained within the response if successful.
pub fn request_shutdown(mut conn: ServerConnection) -> Result<ServerInfo> {
    debug!("request_shutdown");
    //TODO: better error mapping
    let response = conn
        .request(Request::Shutdown)
        .context("Failed to send data to or receive data from server")?;
    if let Response::ShuttingDown(stats) = response {
        Ok(*stats)
    } else {
        bail!("Unexpected server response!")
    }
}

/// Send a `Compile` request to the server, and return the server response if successful.
fn request_compile<W, X, Y>(
    conn: &mut ServerConnection,
    exe: W,
    args: &[X],
    cwd: Y,
    env_vars: Vec<(OsString, OsString)>,
) -> Result<CompileResponse>
where
    W: AsRef<Path>,
    X: AsRef<OsStr>,
    Y: AsRef<Path>,
{
    let req = Request::Compile(Compile {
        exe: exe.as_ref().to_owned().into(),
        cwd: cwd.as_ref().to_owned().into(),
        args: args.iter().map(|a| a.as_ref().to_owned()).collect(),
        env_vars,
    });
    trace!("request_compile: {:?}", req);
    //TODO: better error mapping?
    let response = conn
        .request(req)
        .context("Failed to send data to or receive data from server")?;
    if let Response::Compile(response) = response {
        Ok(response)
    } else {
        bail!("Unexpected response from server")
    }
}

/// Return the signal that caused a process to exit from `status`.
#[cfg(unix)]
#[allow(dead_code)]
fn status_signal(status: process::ExitStatus) -> Option<i32> {
    status.signal()
}

/// Not implemented for non-Unix.
#[cfg(not(unix))]
#[allow(dead_code)]
fn status_signal(_status: process::ExitStatus) -> Option<i32> {
    None
}

/// Return the index just past the BEL or ST (ESC \\) that ends a control
/// string starting at `i`, or `data.len()` if it is unterminated.
fn skip_string_terminator(data: &[u8], mut i: usize) -> usize {
    while i < data.len() {
        match data[i] {
            0x07 => return i + 1,
            0x1b if data.get(i + 1) == Some(&b'\\') => return i + 2,
            _ => i += 1,
        }
    }
    i
}

/// Strip ANSI escape sequences (CSI, OSC, DCS/PM/APC, nF and two-byte escapes)
/// from `data`, copying every other byte unchanged.
fn strip_ansi_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] != 0x1b {
            out.push(data[i]);
            i += 1;
            continue;
        }
        // ESC
        i += 1;
        if i >= data.len() {
            break;
        }
        match data[i] {
            b'[' => {
                // CSI: ESC [ ... final (0x40..=0x7E)
                // Stop at any other byte without consuming it, so an
                // unterminated CSI does not swallow following text.
                i += 1;
                while i < data.len() && (0x20..=0x3f).contains(&data[i]) {
                    i += 1;
                }
                if i < data.len() && (0x40..=0x7e).contains(&data[i]) {
                    i += 1;
                }
            }
            b']' | b'P' | b'^' | b'_' => {
                // OSC and DCS/PM/APC: terminated by BEL or ST (ESC \)
                i = skip_string_terminator(data, i + 1);
            }
            0x20..=0x2f => {
                // nF escapes: ESC, one or more intermediates (0x20..=0x2F), final
                while i < data.len() && (0x20..=0x2f).contains(&data[i]) {
                    i += 1;
                }
                // The final byte is in 0x30..=0x7E. Any other byte is not part
                // of the sequence and is kept, like in the CSI case.
                if i < data.len() && (0x30..=0x7e).contains(&data[i]) {
                    i += 1;
                }
            }
            0x30..=0x7e => {
                // Single-character escape (e.g. ESC c). Drop the final byte.
                i += 1;
            }
            _ => {
                // Not a valid escape final; keep the byte.
            }
        }
    }
    out
}

/// Handle `response`, the output from running a compile on the server.
/// Return the compiler exit status.
fn handle_compile_finished(
    response: CompileFinished,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32> {
    trace!("handle_compile_finished");
    fn write_output(
        stream: impl IsTerminal,
        writer: &mut dyn Write,
        data: &[u8],
        color_mode: ColorMode,
    ) -> Result<()> {
        // rustc uses the `termcolor` crate which explicitly checks for TERM=="dumb", so
        // match that behavior here.
        let dumb_term = env::var("TERM").map(|v| v == "dumb").unwrap_or(false);
        // If the compiler options explicitly requested color output, or if this output stream
        // is a terminal and the compiler options didn't explicitly request non-color output,
        // then write the compiler output directly.
        if color_mode == ColorMode::On
            || (!dumb_term && stream.is_terminal() && color_mode != ColorMode::Off)
        {
            writer.write_all(data)?;
        } else {
            // Remove escape codes (and thus colors) while writing.
            writer.write_all(&strip_ansi_bytes(data))?;
        }
        Ok(())
    }
    // It might be nice if the server sent stdout/stderr as the process
    // ran, but then it would have to also save them in the cache as
    // interleaved streams to really make it work.
    write_output(
        std::io::stdout(),
        stdout,
        &response.stdout,
        response.color_mode,
    )?;
    write_output(
        std::io::stderr(),
        stderr,
        &response.stderr,
        response.color_mode,
    )?;

    if let Some(ret) = response.retcode {
        trace!("compiler exited with status {}", ret);
        Ok(ret)
    } else if let Some(signal) = response.signal {
        println!("sccache: Compiler killed by signal {}", signal);
        Ok(-2)
    } else {
        println!("sccache: Missing compiler exit status!");
        Ok(-3)
    }
}

/// Handle `response`, the response from sending a `Compile` request to the server.
///
/// If the server returned `CompileStarted`, reads the follow-up `CompileFinished`
/// from `conn`, falling back to local execution if the server disconnects
/// unexpectedly.  Delegates to `handle_compile_result` for the final dispatch.
#[allow(clippy::too_many_arguments)]
fn handle_compile_response<T>(
    creator: T,
    runtime: &mut Runtime,
    conn: &mut ServerConnection,
    response: CompileResponse,
    exe: &Path,
    cmdline: Vec<OsString>,
    cwd: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32>
where
    T: CommandCreatorSync,
{
    let mut forwarded_notification = false;
    let result = match &response {
        CompileResponse::CompileStarted => {
            debug!("Server sent CompileStarted");
            loop {
                match conn.read_one_response() {
                    Ok(Response::ArtifactNotification(chunk)) => {
                        stderr.write_all(&chunk)?;
                        stderr.flush()?;
                        forwarded_notification = true;
                    }
                    Ok(Response::CompileFinished(result)) => break Some(result),
                    Ok(_) => bail!("unexpected response from server"),
                    Err(e) => {
                        match e.downcast_ref::<io::Error>() {
                            Some(io_e) if io_e.kind() == io::ErrorKind::UnexpectedEof => {
                                eprintln!(
                                    "sccache: warning: The server looks like it shut down \
                                     unexpectedly, compiling locally instead"
                                );
                            }
                            _ => {
                                //TODO: something better here?
                                if ignore_all_server_io_errors() {
                                    eprintln!(
                                        "sccache: warning: error reading compile response from server \
                                         compiling locally instead"
                                    );
                                } else {
                                    return Err(e)
                                        .context("error reading compile response from server");
                                }
                            }
                        }
                        break None;
                    }
                }
            }
        }
        _ => None,
    };

    handle_compile_result(
        creator,
        runtime,
        response,
        result,
        forwarded_notification,
        exe,
        cmdline,
        cwd,
        stdout,
        stderr,
    )
}

/// Dispatch the outcome of a compile, whether received from the daemon over IPC
/// or produced by a local `SccacheService` in client-side mode.
///
/// * `forwarded_notification`
///   is whether a [`Response::ArtifactNotification`] already reached `stderr`,
///   in which case its copy in compiler's stderr is dropped.
#[allow(clippy::too_many_arguments)]
fn handle_compile_result<T>(
    creator: T,
    runtime: &mut Runtime,
    response: CompileResponse,
    finished: Option<CompileFinished>,
    forwarded_notification: bool,
    exe: &Path,
    cmdline: Vec<OsString>,
    cwd: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32>
where
    T: CommandCreatorSync,
{
    match response {
        CompileResponse::CompileStarted => {
            if let Some(mut finished) = finished {
                if forwarded_notification {
                    finished.stderr = without_rmeta_artifact_notifications(&finished.stderr);
                }
                return handle_compile_finished(finished, stdout, stderr);
            }
            // Server disconnected before sending CompileFinished; fall back to local compilation.
        }
        CompileResponse::UnsupportedCompiler(s) => {
            debug!("Server sent UnsupportedCompiler: {:?}", s);
            bail!("Compiler not supported: {:?}", s);
        }
        CompileResponse::UnhandledCompile => {
            debug!("Server sent UnhandledCompile");
        }
    }

    run_compiler_locally(
        creator,
        runtime,
        forwarded_notification,
        exe,
        cmdline,
        cwd,
        stdout,
        stderr,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_compiler_locally<T>(
    mut creator: T,
    runtime: &mut Runtime,
    forwarded_notification: bool,
    exe: &Path,
    cmdline: Vec<OsString>,
    cwd: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32>
where
    T: CommandCreatorSync,
{
    let mut cmd = creator.new_command_sync(exe);
    cmd.args(&cmdline).current_dir(cwd);
    // `spawn` strips the jobserver from the environment, so without this
    // a compile we run ourselves (bins, tests, proc-macros, links) gets none
    // and rustc makes its own pool of one token per CPU. When it is opened by
    // path, our jobserver is the build's own (see `Client::from_env_fifo`).
    cmd.share_jobserver_if_fifo();
    if log_enabled!(Trace) {
        trace!("running command: {:?}", cmd);
    }

    let status = if !forwarded_notification {
        runtime.block_on(async move {
            let child = cmd.spawn().await?;
            child
                .wait()
                .await
                .with_context(|| "failed to wait for a child")
        })?
    } else {
        // The `.rmeta` notification was already forwarded so drop them from local rustc's copy.
        // Assumption: this rewrites artifacts which callers may be reading,
        // which is safe only while rustc output is deterministic (it is as of 1.98.1)
        let output = match runtime.block_on(run_input_output(cmd, None)) {
            Ok(output) => output,
            Err(e) => match e.downcast::<ProcessError>() {
                Ok(ProcessError(output)) => output,
                Err(e) => return Err(e).context("failed to wait for a child"),
            },
        };
        stdout.write_all(&output.stdout)?;
        stderr.write_all(&without_rmeta_artifact_notifications(&output.stderr))?;
        stderr.flush()?;
        output.status
    };

    Ok(status.code().unwrap_or_else(|| {
        if let Some(sig) = status_signal(status) {
            println!("sccache: Compile terminated by signal {}", sig);
        }
        // Arbitrary.
        2
    }))
}

/// Drop `.rmeta` artifact notification lines from `stderr`
/// when they have already been forwarded to the caller.
fn without_rmeta_artifact_notifications(stderr: &[u8]) -> Vec<u8> {
    stderr
        .split_inclusive(|&b| b == b'\n')
        .filter(|line| !is_rmeta_artifact_notification(line))
        .collect::<Vec<_>>()
        .concat()
}

/// Send a `Compile` request to the sccache server `conn`, and handle the response.
///
/// The first entry in `cmdline` will be looked up in `path` if it is not
/// an absolute path.
/// See `request_compile` and `handle_compile_response`.
#[allow(clippy::too_many_arguments)]
pub fn do_compile<T>(
    creator: T,
    runtime: &mut Runtime,
    mut conn: ServerConnection,
    exe: &Path,
    cmdline: Vec<OsString>,
    cwd: &Path,
    path: Option<OsString>,
    env_vars: Vec<(OsString, OsString)>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32>
where
    T: CommandCreatorSync,
{
    trace!("do_compile");
    let exe_path = which_in(exe, path, cwd)?;
    let res = request_compile(&mut conn, &exe_path, &cmdline, cwd, env_vars)?;
    handle_compile_response(
        creator, runtime, &mut conn, res, &exe_path, cmdline, cwd, stdout, stderr,
    )
}

/// Run a compile in client-side mode: the compile pipeline executes in this
/// process, and only cache I/O is forwarded to the daemon via `conn`.
///
/// Shares `handle_compile_result` with the daemon-IPC path so local-fallback
/// execution is not duplicated.
#[allow(clippy::too_many_arguments)]
pub fn do_compile_client_side<C>(
    jobserver: &Client,
    runtime: &mut Runtime,
    conn: ServerConnection,
    exe: &Path,
    cmdline: Vec<OsString>,
    cwd: &Path,
    path: Option<OsString>,
    env_vars: Vec<(OsString, OsString)>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32>
where
    C: CommandCreatorSync + Clone + Send + Sync + 'static,
{
    trace!("do_compile_client_side");
    let exe_path = which_in(exe, path, cwd)?;
    let storage = IpcStorage::connect(conn)?;
    let cache_mode = runtime.block_on(storage.check())?;
    let conn_arc = storage.conn();
    let (tx, _rx) = futures::channel::mpsc::channel(1);
    let (_, info) = server::WaitUntilZero::new();
    let service = server::SccacheService::<C>::new(
        server::DistClientContainer::new_disabled(),
        Arc::new(storage),
        cache_mode,
        jobserver,
        runtime.handle().clone(),
        tx,
        info,
    );
    let compile = Compile {
        exe: exe_path.as_os_str().to_owned(),
        cwd: cwd.as_os_str().to_owned(),
        args: cmdline.clone(),
        env_vars,
    };
    let (compile_resp, finished, forwarded_notification) =
        runtime.block_on(service.compile_direct(compile, &mut *stderr))?;
    let creator = C::new(jobserver);
    let exit_code = handle_compile_result(
        creator,
        runtime,
        compile_resp,
        finished,
        forwarded_notification,
        &exe_path,
        cmdline,
        cwd,
        stdout,
        stderr,
    )?;
    // Ship accumulated stats back to the daemon (best-effort; don't fail the build on error).
    let delta: ServerStats = runtime.block_on(service.take_stats());
    if let Ok(mut conn) = conn_arc.lock() {
        let _ = conn.request(Request::RecordStats(Box::new(delta)));
    }
    Ok(exit_code)
}

#[derive(serde::Serialize)]
struct StatsOutput<'a> {
    #[serde(flatten)]
    info: &'a ServerInfo,
    effective_cache_mode: Option<CacheMode>,
}

/// Printed to stderr with the text stats when no server answered, so the
/// counters can't be mistaken for those of a running server.
const NO_SERVER_STATS_NOTE: &str = "sccache: no server responded, so these counters are empty \
     and do not include any earlier compilations";

fn empty_server_info(config: &Config) -> Result<ServerInfo> {
    let runtime = new_client_runtime()?;
    let storage = storage_from_config(config, runtime.handle()).ok();
    runtime.block_on(ServerInfo::new(ServerStats::default(), storage.as_deref()))
}

/// Run `cmd` and return the process exit status.
pub fn run_command(cmd: Command) -> Result<i32> {
    // Config isn't required for all commands, but if it's broken then we should flag
    // it early and loudly.
    let config = &Config::load()?;
    let startup_timeout = config.server_startup_timeout;

    match cmd {
        Command::ShowStats(fmt, advanced) => {
            trace!("Command::ShowStats({:?})", fmt);
            let (stats, effective_cache_mode) = match connect_to_server(&get_addr()?) {
                Ok(srv) => {
                    let (info, cache_mode) = request_stats_with_cache_mode(srv)
                        .context("failed to get stats from server")?;
                    (info, Some(cache_mode))
                }
                // If there is no server, spawning a new server would start with zero stats
                // anyways, so we can just return (mostly) empty stats directly.
                Err(_) => (empty_server_info(config)?, None),
            };
            match fmt {
                StatsFormat::Text => {
                    if effective_cache_mode.is_none() {
                        eprintln!("{NO_SERVER_STATS_NOTE}");
                    }
                    stats.print(advanced, effective_cache_mode);
                }
                StatsFormat::Json => serde_json::to_writer(
                    &mut io::stdout(),
                    &StatsOutput {
                        info: &stats,
                        effective_cache_mode,
                    },
                )?,
            }
        }
        Command::Monitor { interval } => {
            trace!("Command::Monitor({:?})", interval);
            #[cfg(feature = "monitor")]
            {
                // Attach to whatever server is running; the monitor keeps
                // retrying if there is none yet, so don't start one here.
                crate::monitor::run(get_addr()?, interval)?;
            }
            #[cfg(not(feature = "monitor"))]
            {
                let _ = interval;
                bail!(
                    "The monitor UI was not compiled in, please rebuild with the `monitor` feature"
                );
            }
        }
        Command::DebugPreprocessorCacheEntries => {
            trace!("Command::DebugPreprocessorCacheEntries");
            let entries_dir = config.fallback_cache.dir.join("preprocessor");
            for entry in WalkDir::new(entries_dir).sort_by_file_name() {
                let preprocessor_cache_entry_file = entry?;
                let path = preprocessor_cache_entry_file.path();
                if !path.is_file()
                    || preprocessor_cache_entry_file.file_name() == CACHEDIR_TAG_FILE_NAME
                {
                    // The cache-directory tag is metadata for backup tools,
                    // not an entry (see lru_disk_cache).
                    continue;
                }
                println!("=========================");
                println!("Showing preprocessor entry file {}", path.display());
                let contents = std::fs::read(path)?;
                let preprocessor_cache_entry =
                    crate::compiler::PreprocessorCacheEntry::read(&contents)?;
                println!("{:#?}", preprocessor_cache_entry);
                println!("=========================");
            }
        }
        Command::InternalStartServer => {
            trace!("Command::InternalStartServer");
            if env::var("SCCACHE_ERROR_LOG").is_ok() {
                let (f, log_path) = create_error_log()?;
                #[cfg(not(windows))]
                let preserve = [f.as_raw_fd()];
                #[cfg(windows)]
                let preserve = [f.as_raw_handle()];
                // Can't report failure here, we're already daemonized.
                daemonize(&preserve)?;
                redirect_error_log(f)?;
                if let Some(max_size) = config.error_log_max_size {
                    start_error_log_size_limiter(
                        log_path,
                        max_size,
                        ERROR_LOG_SIZE_CHECK_INTERVAL,
                        redirect_stderr,
                    );
                }
            } else {
                // We aren't asking for a log file
                daemonize(&[])?;
            }
            server::start_server(config, &get_addr()?)?;
        }
        Command::StartServer => {
            trace!("Command::StartServer");
            // The server runs detached and could only report a bad address as a timeout.
            get_addr()?;
            println!("sccache: Starting the server...");
            let startup =
                run_server_process(startup_timeout).context("failed to start server process")?;
            match startup {
                ServerStartup::Ok { addr } => {
                    println!("sccache: Listening on address {addr}");
                }
                ServerStartup::TimedOut => bail!("Timed out waiting for server startup"),
                ServerStartup::AddrInUse => bail!("Server startup failed: Address in use"),
                ServerStartup::Err { reason } => bail!("Server startup failed: {}", reason),
            }
        }
        Command::StopServer => {
            trace!("Command::StopServer");
            println!("Stopping sccache server...");
            let server = connect_to_server(&get_addr()?).context("couldn't connect to server")?;
            let stats = request_shutdown(server)?;
            stats.print(false, None);
        }
        Command::ZeroStats => {
            trace!("Command::ZeroStats");
            let conn = connect_or_start_server(&get_addr()?, startup_timeout)?;
            request_zero_stats(conn).context("couldn't zero stats on server")?;
            eprintln!("Statistics zeroed.");
        }
        #[cfg(feature = "dist-client")]
        Command::DistAuth => {
            use crate::config;
            use crate::dist;
            use url::Url;

            match &config.dist.auth {
                config::DistAuth::Token { .. } => {
                    info!("No authentication needed for type 'token'");
                }
                config::DistAuth::Oauth2CodeGrantPKCE {
                    client_id,
                    auth_url,
                    token_url,
                } => {
                    let cached_config = config::CachedConfig::load()?;

                    let parsed_auth_url = Url::parse(auth_url)
                        .map_err(|_| anyhow!("Failed to parse URL {}", auth_url))?;
                    let token = dist::client_auth::get_token_oauth2_code_grant_pkce(
                        client_id,
                        parsed_auth_url,
                        token_url,
                    )?;

                    cached_config
                        .with_mut(|c| {
                            c.dist.auth_tokens.insert(auth_url.to_owned(), token);
                        })
                        .context("Unable to save auth token")?;
                    println!("Saved token");
                }
                config::DistAuth::Oauth2Implicit {
                    client_id,
                    auth_url,
                } => {
                    let cached_config = config::CachedConfig::load()?;

                    let parsed_auth_url = Url::parse(auth_url)
                        .map_err(|_| anyhow!("Failed to parse URL {}", auth_url))?;
                    let token =
                        dist::client_auth::get_token_oauth2_implicit(client_id, parsed_auth_url)?;

                    cached_config
                        .with_mut(|c| {
                            c.dist.auth_tokens.insert(auth_url.to_owned(), token);
                        })
                        .context("Unable to save auth token")?;
                    println!("Saved token");
                }
            }
        }
        #[cfg(not(feature = "dist-client"))]
        Command::DistAuth => bail!(
            "Distributed compilation not compiled in, please rebuild with the dist-client feature"
        ),
        Command::DistStatus => {
            trace!("Command::DistStatus");
            let srv = connect_or_start_server(&get_addr()?, startup_timeout)?;
            let status =
                request_dist_status(srv).context("failed to get dist-status from server")?;
            serde_json::to_writer(&mut io::stdout(), &status)?;
            println!();
        }
        #[cfg(feature = "dist-client")]
        Command::PackageToolchain(executable, out) => {
            use crate::compiler;

            trace!("Command::PackageToolchain({})", executable.display());
            let runtime = new_client_runtime()?;
            let jobserver = Client::new();
            let creator = ProcessCommandCreator::new(&jobserver);
            let args: Vec<_> = env::args_os().collect();
            let env: Vec<_> = env::vars_os().collect();
            let out_file = File::create(out)?;
            let cwd = env::current_dir().expect("A current working dir should exist");

            let pool = runtime.handle().clone();
            runtime.block_on(async move {
                compiler::get_compiler_info(creator, &executable, &cwd, &args, &env, &pool, None)
                    .await
                    .map(|compiler| compiler.0.get_toolchain_packager())
                    .and_then(|packager| packager.write_pkg(out_file))
            })?;
        }
        #[cfg(not(feature = "dist-client"))]
        Command::PackageToolchain(_executable, _out) => bail!(
            "Toolchain packaging not compiled in, please rebuild with the dist-client feature"
        ),
        Command::Dtlto(jobs) => {
            trace!("Command::Dtlto({})", jobs.display());
            return crate::dtlto::run(&jobs);
        }
        Command::Compile {
            exe,
            cmdline,
            cwd,
            env_vars,
        } => {
            trace!("Command::Compile {{ {:?}, {:?}, {:?} }}", exe, cmdline, cwd);

            // With the opt-in, `-C incremental=` compiles are left uncached (CannotCache),
            // or cached with `cache`.
            let allow_incremental =
                env::var("SCCACHE_ALLOW_INCREMENTAL").is_ok_and(|v| v == "1" || v == "cache");
            let incr_env_strs = ["CARGO_BUILD_INCREMENTAL", "CARGO_INCREMENTAL"];
            incr_env_strs
                .iter()
                .for_each(|incr_str| match env::var(incr_str) {
                    Ok(incr_val) if incr_val == "1" && !allow_incremental => {
                        println!(
                            "sccache: incremental compilation is prohibited: Unset {} to \
                             continue, or set SCCACHE_ALLOW_INCREMENTAL=1 to keep caching \
                             the non-incremental parts of the build, or \
                             SCCACHE_ALLOW_INCREMENTAL=cache to cache incremental crates too.",
                            incr_str
                        );
                        std::process::exit(1);
                    }
                    _ => (),
                });

            let jobserver = Client::from_env_fifo().unwrap_or_else(Client::new);
            // Not covered by SCCACHE_IGNORE_SERVER_IO_ERROR: a socket setting we can't honour
            // must be fixed, not worked around for every compile.
            let conn = match connect_or_start_server(&get_addr()?, startup_timeout) {
                Ok(conn) => conn,
                Err(error) if ignore_all_server_io_errors() => {
                    eprintln!(
                        "sccache: warning: failed to connect to or start server, \
                         compiling locally instead: {error:#}"
                    );
                    let mut runtime = new_client_runtime()?;
                    let exe = which_in(Path::new(&exe), env::var_os("PATH"), &cwd)?;
                    return run_compiler_locally(
                        ProcessCommandCreator::new(&jobserver),
                        &mut runtime,
                        false,
                        &exe,
                        cmdline,
                        &cwd,
                        &mut io::stdout(),
                        &mut io::stderr(),
                    )
                    .context("failed to execute compiler locally");
                }
                Err(error) => return Err(error),
            };
            // One compile needs no worker threads of its own: starting two in
            // every invocation cost about 1ms per cache hit. The blocking
            // thread pool still absorbs zstd/zip work.
            let mut runtime = new_client_runtime()?;
            if config.client_side_mode {
                let res = do_compile_client_side::<ProcessCommandCreator>(
                    &jobserver,
                    &mut runtime,
                    conn,
                    exe.as_ref(),
                    cmdline,
                    &cwd,
                    env::var_os("PATH"),
                    env_vars,
                    &mut io::stdout(),
                    &mut io::stderr(),
                );
                return res.context("failed to execute compile");
            }
            let res = do_compile(
                ProcessCommandCreator::new(&jobserver),
                &mut runtime,
                conn,
                exe.as_ref(),
                cmdline,
                &cwd,
                env::var_os("PATH"),
                env_vars,
                &mut io::stdout(),
                &mut io::stderr(),
            );
            return res.context("failed to execute compile");
        }
    }

    Ok(0)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::jobserver::Client;
    use crate::mock_command::{
        CommandCreator, ExitStatusValue, MockChild, MockCommandCreator, exit_status,
    };
    use crate::net::Connection;
    use std::sync::{Arc, Mutex};

    fn make_runtime() -> Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    // A socket path that is not UTF-8 used to make sccache silently listen on the TCP port.
    #[cfg(unix)]
    #[test]
    fn test_server_addr_keeps_non_utf8_socket_path() {
        use std::os::unix::ffi::OsStrExt;
        let path = OsStr::from_bytes(b"/home/\xe9quipe/sccache.sock");
        match server_addr(Some(path.to_owned()), None).unwrap() {
            crate::net::SocketAddr::Unix(p) => assert_eq!(p.as_os_str(), path),
            a => panic!("expected the socket path, got {a:?}"),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn test_server_addr_rejects_bad_abstract_socket() {
        assert!(server_addr(Some(r"\x00bad\xZZ".into()), None).is_err());
    }

    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    #[test]
    fn test_server_addr_rejects_abstract_socket_without_linux() {
        assert!(server_addr(Some(r"\x00name".into()), None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_server_addr_rejects_non_utf8_abstract_socket() {
        use std::os::unix::ffi::OsStrExt;
        let name = OsStr::from_bytes(b"\\x00\xe9quipe");
        assert!(server_addr(Some(name.to_owned()), None).is_err());
    }

    #[test]
    fn test_server_addr_defaults_to_tcp() {
        let addr = server_addr(None, Some("4321".into())).unwrap();
        assert!(
            matches!(addr, crate::net::SocketAddr::Net(a) if a.port() == 4321),
            "{addr:?}"
        );
    }

    #[test]
    fn test_rotate_error_log_if_oversized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.log");
        let rotated = dir.path().join("server.log.1");
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(b"0123456789").unwrap();

        // Under or at the limit: untouched.
        assert!(rotate_error_log_if_oversized(&path, 10).unwrap().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789");
        assert!(!rotated.exists());

        // Over the limit: the contents move to .1, and writes go to a fresh log.
        let mut f = rotate_error_log_if_oversized(&path, 9).unwrap().unwrap();
        assert_eq!(std::fs::read(&rotated).unwrap(), b"0123456789");
        f.write_all(b"abcdefghij").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"abcdefghij");

        // A second rotation replaces the earlier .1.
        rotate_error_log_if_oversized(&path, 9).unwrap().unwrap();
        assert_eq!(std::fs::read(&rotated).unwrap(), b"abcdefghij");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }

    #[test]
    fn test_error_log_size_limiter() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.log");
        let rotated = dir.path().join("server.log.1");
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(b"0123456789").unwrap();

        // Stands in for stderr: each new log is sent here.
        let (tx, rx) = std::sync::mpsc::channel();
        let redirect = move |f| {
            let _ = tx.send(f);
        };

        // A log already over the limit is rotated before the call returns.
        start_error_log_size_limiter(path.clone(), 5, Duration::from_millis(10), redirect);
        assert_eq!(std::fs::read(&rotated).unwrap(), b"0123456789");

        // Growth past the limit afterwards is caught by the background thread.
        rx.try_recv().unwrap().write_all(b"abcdefghij").unwrap();
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(std::fs::read(&rotated).unwrap(), b"abcdefghij");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }

    #[test]
    fn stats_output_serializes_effective_cache_mode() {
        let runtime = make_runtime();
        let info = runtime
            .block_on(ServerInfo::new(ServerStats::default(), None))
            .unwrap();
        let output = serde_json::to_value(StatsOutput {
            info: &info,
            effective_cache_mode: Some(CacheMode::ReadOnly),
        })
        .unwrap();

        assert_eq!(
            output.get("effective_cache_mode"),
            Some(&serde_json::Value::String("ReadOnly".to_owned()))
        );
    }

    /// A `Connection` that immediately returns EOF on reads and discards writes.
    /// Used to simulate a server that disconnects before sending `CompileFinished`.
    struct DisconnectedConnection;

    impl io::Read for DisconnectedConnection {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl io::Write for DisconnectedConnection {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Connection for DisconnectedConnection {
        fn try_clone(&self) -> io::Result<Box<dyn Connection>> {
            Ok(Box::new(DisconnectedConnection))
        }
    }

    /// A compile the client runs itself gets the build's `fifo:` jobserver,
    /// and only through a client opened on it: if that failed and we fell
    /// back to a private pool, the compile gets no jobserver. The environment
    /// is per process, so the test runs itself again in a child with
    /// `CARGO_MAKEFLAGS` set.
    #[test]
    #[cfg(unix)]
    fn local_compile_gets_fifo_jobserver() {
        const OUT: &str = "SCCACHE_TEST_FIFO_JOBSERVER_OUT";
        if let Some(out) = env::var_os(OUT) {
            let compile = |client: &Client, out: &Path| {
                let mut runtime = make_runtime();
                let cmdline = vec![
                    OsString::from("-c"),
                    OsString::from("printf %s \"$CARGO_MAKEFLAGS\" > \"$1\""),
                    OsString::from("sh"),
                    out.into(),
                ];
                handle_compile_result(
                    <ProcessCommandCreator as CommandCreatorSync>::new(client),
                    &mut runtime,
                    CompileResponse::UnhandledCompile,
                    None,
                    false,
                    Path::new("/bin/sh"),
                    cmdline,
                    Path::new("/"),
                    &mut vec![],
                    &mut vec![],
                )
                .unwrap()
            };
            let out = std::path::PathBuf::from(out);
            let client = Client::from_env_fifo().expect("fifo jobserver from the environment");
            assert_eq!(compile(&client, &out), 0);
            assert_eq!(
                compile(&Client::new_num(1), &out.with_extension("private")),
                0
            );
            return;
        }

        let tempdir = tempfile::tempdir().unwrap();
        let fifo = tempdir.path().join("jobserver");
        crate::util::make_fifo(&fifo);
        let out = tempdir.path().join("cargo_makeflags");
        let status = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "commands::test::local_compile_gets_fifo_jobserver",
                "--nocapture",
            ])
            .env(
                "CARGO_MAKEFLAGS",
                format!("-j2 --jobserver-auth=fifo:{}", fifo.display()),
            )
            .env(OUT, &out)
            .status()
            .unwrap();
        assert!(status.success());
        let seen = std::fs::read_to_string(&out).unwrap();
        assert!(
            seen.contains(&format!("--jobserver-auth=fifo:{}", fifo.display())),
            "the compile got {seen:?}"
        );
        let seen = std::fs::read_to_string(out.with_extension("private")).unwrap();
        assert_eq!(seen, "", "a private pool is not handed on");
    }

    /// A mid-compile server disconnect: the server sends CompileStarted then drops the
    /// connection before CompileFinished.  handle_compile_response must fall back to
    /// local compilation rather than panic.
    #[test]
    fn test_handle_compile_response_disconnect_falls_back_to_local() {
        let mut runtime = make_runtime();
        let client = Client::new_num(1);
        let creator = Arc::new(Mutex::new(MockCommandCreator::new(&client)));
        // exit_status takes a raw platform value: on Unix the wait(2) encoding
        // puts the exit code in bits 15:8, so exit code 1 is `1 << 8`.
        // On Windows the raw value is the exit code directly.
        #[cfg(unix)]
        let exit_val: ExitStatusValue = 1 << 8;
        #[cfg(windows)]
        let exit_val: ExitStatusValue = 1;
        creator
            .lock()
            .unwrap()
            .next_command_spawns(Ok(MockChild::new(exit_status(exit_val), "", "")));

        let mut conn = ServerConnection::new(Box::new(DisconnectedConnection)).unwrap();
        let exe = Path::new("cc");
        let cmdline = vec![OsString::from("foo.c")];
        let cwd = Path::new("/");
        let mut stdout = vec![];
        let mut stderr = vec![];

        let code = handle_compile_response(
            creator,
            &mut runtime,
            &mut conn,
            CompileResponse::CompileStarted,
            exe,
            cmdline,
            cwd,
            &mut stdout,
            &mut stderr,
        )
        .unwrap();

        assert_eq!(code, 1);
    }

    #[test]
    fn strip_ansi_bytes_keeps_latin1_and_strips_csi() {
        // ESC[31m café ESC[0m  — Latin-1 0xe9 must survive when colors are stripped.
        let input = b"\x1b[31mcaf\xe9\x1b[0m";
        assert_eq!(strip_ansi_bytes(input), b"caf\xe9");
    }

    #[test]
    fn strip_ansi_bytes_strips_osc_bel() {
        // OSC 8 hyperlink terminated by BEL.
        let input = b"caf\xe9 \x1b]8;;http://x\x07link\x1b]8;;\x07 \xe9";
        assert_eq!(strip_ansi_bytes(input), b"caf\xe9 link \xe9");
    }

    #[test]
    fn strip_ansi_bytes_strips_osc_st() {
        // OSC terminated by ST (ESC \).
        let input = b"caf\xe9\x1b]0;title\x1b\\ \xe9";
        assert_eq!(strip_ansi_bytes(input), b"caf\xe9 \xe9");
    }

    #[test]
    fn strip_ansi_bytes_strips_dcs() {
        let input = b"caf\xe9\x1bP1$r0m\x1b\\ \xe9";
        assert_eq!(strip_ansi_bytes(input), b"caf\xe9 \xe9");
    }

    #[test]
    fn strip_ansi_bytes_strips_nf() {
        // ESC ( B (designate G0 charset), ESC # 8, and a two-intermediate ESC SP SP F.
        let input = b"\x1b(Bcaf\xe9\x1b#8 \x1b  F\xe9";
        assert_eq!(strip_ansi_bytes(input), b"caf\xe9 \xe9");
    }

    #[test]
    fn strip_ansi_bytes_unterminated_csi_keeps_following_text() {
        // A CSI cut short by a byte outside 0x20..=0x7E must not eat the rest.
        let input = b"\x1b[31\ncaf\xe9";
        assert_eq!(strip_ansi_bytes(input), b"\ncaf\xe9");
        // A following ESC starts a new sequence.
        let input = b"\x1b[31\x1b[0mcaf\xe9";
        assert_eq!(strip_ansi_bytes(input), b"caf\xe9");
    }

    #[test]
    fn strip_ansi_bytes_handles_truncated_sequences() {
        // An unterminated sequence is stripped up to end of input; no panic.
        let cases: &[(&[u8], &[u8])] = &[
            (b"caf\xe9\x1b", b"caf\xe9"),
            (b"caf\xe9\x1b[", b"caf\xe9"),
            (b"caf\xe9\x1b[31", b"caf\xe9"),
            (b"\x1b[31\xe9", b"\xe9"),
            (b"caf\xe9\x1b]0;title", b"caf\xe9"),
            (b"caf\xe9\x1b]0;title\x1b", b"caf\xe9"),
            (b"caf\xe9\x1bPpayload", b"caf\xe9"),
            (b"caf\xe9\x1bPpayload\x1b", b"caf\xe9"),
            (b"caf\xe9\x1b(", b"caf\xe9"),
            (b"caf\xe9\x1b  ", b"caf\xe9"),
        ];
        for (input, expected) in cases {
            assert_eq!(strip_ansi_bytes(input), *expected, "input: {input:?}");
        }
    }

    #[test]
    fn strip_ansi_bytes_nf_and_single_escapes_keep_invalid_final() {
        // An nF escape whose final byte is outside 0x30..=0x7E keeps that byte.
        assert_eq!(strip_ansi_bytes(b"\x1b(\ncaf\xe9"), b"\ncaf\xe9");
        assert_eq!(strip_ansi_bytes(b"\x1b(\xe9"), b"\xe9");
        // A byte after ESC outside 0x30..=0x7E is not a single-character escape.
        assert_eq!(strip_ansi_bytes(b"\x1b\xe9"), b"\xe9");
        assert_eq!(strip_ansi_bytes(b"a\x1b\nb"), b"a\nb");
        // A following ESC still starts a new sequence.
        assert_eq!(strip_ansi_bytes(b"\x1b(\x1b[0mcaf\xe9"), b"caf\xe9");
        // Valid single-character escapes are still stripped.
        assert_eq!(strip_ansi_bytes(b"\x1bccaf\xe9\x1b7"), b"caf\xe9");
    }

    #[test]
    fn strip_ansi_bytes_keeps_cr_and_high_bytes() {
        let input = b"warn: caf\xe9\r\n";
        assert_eq!(strip_ansi_bytes(input), b"warn: caf\xe9\r\n");
    }

    #[test]
    fn handle_compile_finished_preserves_non_ascii_when_not_a_tty() {
        let response = CompileFinished {
            retcode: Some(0),
            signal: None,
            stdout: vec![],
            // ColorMode::Off forces the strip path regardless of IsTerminal.
            stderr: b"#warning caf\xe9 naive\n".to_vec(),
            color_mode: ColorMode::Off,
        };
        let mut stdout = vec![];
        let mut stderr = vec![];
        let code = handle_compile_finished(response, &mut stdout, &mut stderr).unwrap();
        assert_eq!(code, 0);
        assert_eq!(stderr, b"#warning caf\xe9 naive\n");
    }
}
