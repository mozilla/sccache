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
// limitations under the License.SCCACHE_MAX_FRAME_LENGTH

use crate::cache::readonly::ReadOnlyStorage;
use crate::cache::{CacheMode, Storage, storage_from_config};
use crate::client::ServerConnection;
use crate::compiler::{
    CacheControl, CompileResult, Compiler, CompilerArguments, CompilerHasher, CompilerKind,
    CompilerProxy, DistType, Language, MissType, NO_CRATE_TYPE_PASSED, get_compiler_info,
};
use crate::compiler::{DirectCacheType, PreprocessorCacheEntry};
#[cfg(feature = "dist-client")]
use crate::config;
use crate::config::Config;
use crate::dist;
use crate::jobserver::Client;
use crate::mock_command::{CommandCreatorSync, ProcessCommandCreator};
use crate::protocol::{
    Compile, CompileFinished, CompileResponse, Request, Response, StorageHandshakeInfo,
};
use crate::util;
use anyhow::Context as _;
use bytes::{Bytes, BytesMut, buf::BufMut};
use filetime::FileTime;
use fs::metadata;
use fs_err as fs;
use futures::channel::mpsc;
use futures::future::FutureExt;
use futures::{Sink, SinkExt, Stream, StreamExt, TryFutureExt, future};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::ffi::OsString;
use std::future::Future;
use std::io::{self, Write};
use std::marker::Unpin;
#[cfg(feature = "dist-client")]
use std::mem;
#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{ExitStatus, Output};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
#[cfg(feature = "dist-client")]
use std::time::Instant;
use tokio::sync::Mutex;
use tokio::sync::RwLock;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    runtime::Runtime,
    time::{self, Sleep, sleep},
};
use tokio_serde::Framed;
use tokio_util::codec::{LengthDelimitedCodec, length_delimited};
use tokio_util::sync::CancellationToken;
use tower_service::Service;
use unit_prefix::NumberPrefix;

use crate::errors::*;

/// If the server is idle for this many seconds, shut down.
const DEFAULT_IDLE_TIMEOUT: u64 = 600;

/// If the dist client couldn't be created, retry creation at this number
/// of seconds from now (or later)
#[cfg(feature = "dist-client")]
const DIST_CLIENT_RECREATE_TIMEOUT: Duration = Duration::from_secs(30);

/// Result of background server startup.
#[derive(Debug, Serialize, Deserialize)]
pub enum ServerStartup {
    /// Server started successfully on `addr`.
    Ok { addr: String },
    /// Server Addr already in suse
    AddrInUse,
    /// Timed out waiting for server startup.
    TimedOut,
    /// Server encountered an error.
    Err { reason: String },
}

#[cfg(unix)]
fn bind_unix_listener(path: &std::path::Path) -> io::Result<tokio::net::UnixListener> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixStream;

    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        // Never follow a symlink planted at the lock path, so that the chmod
        // below cannot be tricked into applying to the link's target.
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)?;
    let mut permissions = lock.metadata()?.permissions();
    permissions.set_mode(0o600);
    lock.set_permissions(permissions)?;

    // Keep the lock inode so that it also serializes startup after a crash.
    lock.lock()?;

    // The lock file was just opened and chmod'ed by us, so its owner is the
    // user allowed to clean up a stale socket below.
    let lock_uid = lock.metadata()?.uid();

    match UnixStream::connect(path) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "unix socket is already in use",
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            match std::fs::symlink_metadata(path) {
                Ok(metadata) if metadata.file_type().is_socket() && metadata.uid() == lock_uid => {
                    match std::fs::remove_file(path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "unix socket path {} is not a stale socket",
                        path.display()
                    )));
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                Err(_) => {}
            }
        }
        Err(error) => return Err(error),
    }

    tokio::net::UnixListener::bind(path)
}

/// Get the time the server should idle for before shutting down, in seconds.
fn get_idle_timeout() -> u64 {
    // A value of 0 disables idle shutdown entirely.
    env::var("SCCACHE_IDLE_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_IDLE_TIMEOUT)
}

fn notify_server_startup_internal<W: Write>(mut w: W, status: ServerStartup) -> Result<()> {
    util::write_length_prefixed_bincode(&mut w, status)
}

#[cfg(unix)]
fn notify_server_startup(name: Option<&OsString>, status: ServerStartup) -> Result<()> {
    use std::os::unix::net::UnixStream;
    let name = match name {
        Some(s) => s,
        None => return Ok(()),
    };
    debug!("notify_server_startup({:?})", status);
    let stream = UnixStream::connect(name)?;
    notify_server_startup_internal(stream, status)
}

#[cfg(windows)]
fn notify_server_startup(name: Option<&OsString>, status: ServerStartup) -> Result<()> {
    use fs::OpenOptions;

    let name = match name {
        Some(s) => s,
        None => return Ok(()),
    };
    let pipe = OpenOptions::new().write(true).read(true).open(name)?;
    notify_server_startup_internal(pipe, status)
}

#[cfg(unix)]
fn get_signal(status: ExitStatus) -> i32 {
    use std::os::unix::prelude::*;
    status.signal().expect("must have signal")
}
#[cfg(windows)]
fn get_signal(_status: ExitStatus) -> i32 {
    panic!("no signals on windows")
}

pub struct DistClientContainer {
    // The actual dist client state
    #[cfg(feature = "dist-client")]
    state: futures::lock::Mutex<DistClientState>,
}

#[cfg(feature = "dist-client")]
pub struct DistClientConfig {
    // Reusable items tied to an SccacheServer instance
    pool: tokio::runtime::Handle,

    // From the static dist configuration
    scheduler_url: Option<config::HTTPUrl>,
    auth: config::DistAuth,
    cache_dir: PathBuf,
    toolchain_cache_size: u64,
    toolchains: Vec<config::DistToolchainConfig>,
    rewrite_includes_only: bool,
}

#[cfg(feature = "dist-client")]
pub enum DistClientState {
    #[cfg(feature = "dist-client")]
    Some(Box<DistClientConfig>, Arc<dyn dist::Client>),
    #[cfg(feature = "dist-client")]
    FailWithMessage(Box<DistClientConfig>, String),
    #[cfg(feature = "dist-client")]
    RetryCreateAt(Box<DistClientConfig>, Instant),
    Disabled,
}

#[cfg(not(feature = "dist-client"))]
impl DistClientContainer {
    #[cfg(not(feature = "dist-client"))]
    fn new(config: &Config, _: &tokio::runtime::Handle) -> Self {
        if config.dist.scheduler_url.is_some() {
            warn!(
                "Scheduler address configured but dist feature disabled, disabling distributed sccache"
            )
        }
        Self {}
    }

    pub fn new_disabled() -> Self {
        Self {}
    }

    #[cfg(feature = "dist-client")]
    pub fn new_with_state(_: DistClientState) -> Self {
        Self {}
    }

    pub async fn reset_state(&self) {}

    pub async fn get_status(&self) -> DistInfo {
        DistInfo::Disabled("dist-client feature not selected".to_string())
    }

    async fn get_client(&self) -> Result<Option<Arc<dyn dist::Client>>> {
        Ok(None)
    }
}

#[cfg(feature = "dist-client")]
impl DistClientContainer {
    fn new(config: &Config, pool: &tokio::runtime::Handle) -> Self {
        let config = DistClientConfig {
            pool: pool.clone(),
            scheduler_url: config.dist.scheduler_url.clone(),
            auth: config.dist.auth.clone(),
            cache_dir: config.dist.cache_dir.clone(),
            toolchain_cache_size: config.dist.toolchain_cache_size,
            toolchains: config.dist.toolchains.clone(),
            rewrite_includes_only: config.dist.rewrite_includes_only,
        };
        let state = Self::create_state(config);
        let state = pool.block_on(state);
        Self {
            state: futures::lock::Mutex::new(state),
        }
    }

    #[cfg(feature = "dist-client")]
    pub fn new_with_state(state: DistClientState) -> Self {
        Self {
            state: futures::lock::Mutex::new(state),
        }
    }

    pub fn new_disabled() -> Self {
        Self {
            state: futures::lock::Mutex::new(DistClientState::Disabled),
        }
    }

    pub async fn reset_state(&self) {
        let mut guard = self.state.lock().await;
        let state = &mut *guard;
        match mem::replace(state, DistClientState::Disabled) {
            DistClientState::Some(cfg, _)
            | DistClientState::FailWithMessage(cfg, _)
            | DistClientState::RetryCreateAt(cfg, _) => {
                warn!("State reset. Will recreate");
                *state = DistClientState::RetryCreateAt(
                    cfg,
                    Instant::now()
                        .checked_sub(Duration::from_secs(1))
                        .expect("the monotonic clock started more than a second ago"),
                );
            }
            DistClientState::Disabled => (),
        }
    }

    pub async fn get_status(&self) -> DistInfo {
        let mut guard = self.state.lock().await;
        let state = &mut *guard;
        Self::maybe_recreate_state(state).await;
        let (client, scheduler_url) = match state {
            DistClientState::Disabled => return DistInfo::Disabled("disabled".to_string()),
            DistClientState::FailWithMessage(cfg, _) => {
                return DistInfo::NotConnected(
                    cfg.scheduler_url.clone(),
                    "enabled, auth not configured".to_string(),
                );
            }
            DistClientState::RetryCreateAt(cfg, time) => {
                return DistInfo::NotConnected(
                    cfg.scheduler_url.clone(),
                    format!(
                        "enabled, not connected, will retry in {:.1}s",
                        time.duration_since(Instant::now()).as_secs_f32()
                    ),
                );
            }
            DistClientState::Some(cfg, client) => (Arc::clone(client), cfg.scheduler_url.clone()),
        };

        match client.do_get_status().await {
            Ok(res) => DistInfo::SchedulerStatus(scheduler_url.clone(), res),
            Err(_) => DistInfo::NotConnected(
                scheduler_url.clone(),
                "could not communicate with scheduler".to_string(),
            ),
        }
    }

    async fn get_client(&self) -> Result<Option<Arc<dyn dist::Client>>> {
        let mut guard = self.state.lock().await;
        let state = &mut *guard;
        Self::maybe_recreate_state(state).await;
        let res = match state {
            DistClientState::Some(_, dc) => Ok(Some(dc.clone())),
            DistClientState::Disabled | DistClientState::RetryCreateAt(_, _) => Ok(None),
            DistClientState::FailWithMessage(_, msg) => Err(anyhow!(msg.clone())),
        };
        if res.is_err() {
            let config = match mem::replace(state, DistClientState::Disabled) {
                DistClientState::FailWithMessage(config, _) => config,
                _ => unreachable!(),
            };
            // The client is most likely mis-configured, make sure we
            // re-create on our next attempt.
            *state = DistClientState::RetryCreateAt(
                config,
                Instant::now()
                    .checked_sub(Duration::from_secs(1))
                    .expect("the monotonic clock started more than a second ago"),
            );
        }
        res
    }

    async fn maybe_recreate_state(state: &mut DistClientState) {
        if let DistClientState::RetryCreateAt(_, instant) = *state {
            if instant > Instant::now() {
                return;
            }
            let config = match mem::replace(state, DistClientState::Disabled) {
                DistClientState::RetryCreateAt(config, _) => config,
                _ => unreachable!(),
            };
            info!("Attempting to recreate the dist client");
            *state = Self::create_state(*config).await;
        }
    }

    // Attempt to recreate the dist client
    async fn create_state(config: DistClientConfig) -> DistClientState {
        macro_rules! try_or_retry_later {
            ($v:expr) => {{
                match $v {
                    Ok(v) => v,
                    Err(e) => {
                        // `{:?}` prints the full cause chain and backtrace.
                        error!("{:?}", e);
                        return DistClientState::RetryCreateAt(
                            Box::new(config),
                            Instant::now() + DIST_CLIENT_RECREATE_TIMEOUT,
                        );
                    }
                }
            }};
        }

        macro_rules! try_or_fail_with_message {
            ($v:expr) => {{
                match $v {
                    Ok(v) => v,
                    Err(e) => {
                        // `{:?}` prints the full cause chain and backtrace.
                        let errmsg = format!("{:?}", e);
                        error!("{}", errmsg);
                        return DistClientState::FailWithMessage(
                            Box::new(config),
                            errmsg.to_string(),
                        );
                    }
                }
            }};
        }
        match config.scheduler_url {
            Some(ref addr) => {
                let url = addr.to_url();
                info!("Enabling distributed sccache to {}", url);
                let auth_token = match &config.auth {
                    config::DistAuth::Token { token } => Ok(token.to_owned()),
                    config::DistAuth::Oauth2CodeGrantPKCE { auth_url, .. }
                    | config::DistAuth::Oauth2Implicit { auth_url, .. } => {
                        Self::get_cached_config_auth_token(auth_url)
                    }
                };
                let auth_token = try_or_fail_with_message!(
                    auth_token
                        .context("could not load client auth token, run |sccache --dist-auth|")
                );
                let dist_client = dist::http::Client::new(
                    &config.pool,
                    url,
                    &config.cache_dir.join("client"),
                    config.toolchain_cache_size,
                    &config.toolchains,
                    auth_token,
                    config.rewrite_includes_only,
                );
                let dist_client =
                    try_or_retry_later!(dist_client.context("failure during dist client creation"));
                use crate::dist::Client;
                match dist_client.do_get_status().await {
                    Ok(res) => {
                        info!(
                            "Successfully created dist client with {:?} cores across {:?} servers",
                            res.num_cpus, res.num_servers
                        );
                        DistClientState::Some(Box::new(config), Arc::new(dist_client))
                    }
                    Err(_) => {
                        warn!(
                            "Scheduler address configured, but could not communicate with scheduler"
                        );
                        DistClientState::RetryCreateAt(
                            Box::new(config),
                            Instant::now() + DIST_CLIENT_RECREATE_TIMEOUT,
                        )
                    }
                }
            }
            None => {
                info!("No scheduler address configured, disabling distributed sccache");
                DistClientState::Disabled
            }
        }
    }

    fn get_cached_config_auth_token(auth_url: &str) -> Result<String> {
        let cached_config = config::CachedConfig::reload()?;
        cached_config
            .with(|c| c.dist.auth_tokens.get(auth_url).map(String::to_owned))
            .with_context(|| format!("token for url {} not present in cached config", auth_url))
    }
}

thread_local! {
    /// catch_unwind doesn't provide panic location, so we store that
    /// information via a panic hook to be used when catch_unwind
    /// catches a panic.
    static PANIC_LOCATION: Cell<Option<(String, u32, u32)>> = const { Cell::new(None) };
}

/// Start an sccache server, listening on `addr`.
///
/// Spins an event loop handling client connections until a client
/// requests a shutdown.
pub fn start_server(config: &Config, addr: &crate::net::SocketAddr) -> Result<()> {
    info!("start_server: {addr}");
    let panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANIC_LOCATION.with(|l| {
            l.set(
                info.location()
                    .map(|loc| (loc.file().to_string(), loc.line(), loc.column())),
            );
        });
        panic_hook(info);
    }));
    let client = Client::new();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(std::cmp::max(20, 2 * util::num_cpus()))
        .build()?;
    let pool = runtime.handle().clone();
    let dist_client = DistClientContainer::new(config, &pool);

    let notify = env::var_os("SCCACHE_STARTUP_NOTIFY");

    let raw_storage = match storage_from_config(config, &pool) {
        Ok(storage) => storage,
        Err(err) => {
            error!("storage init failed for: {err:?}");

            notify_server_startup(
                notify.as_ref(),
                ServerStartup::Err {
                    reason: err.to_string(),
                },
            )?;

            return Err(err);
        }
    };

    let cache_mode = runtime.block_on(async {
        match raw_storage.check().await {
            Ok(mode) => Ok(mode),
            Err(err) => {
                error!("storage check failed for: {err:?}");

                notify_server_startup(
                    notify.as_ref(),
                    ServerStartup::Err {
                        reason: err.to_string(),
                    },
                )?;

                Err(err)
            }
        }
    })?;
    info!("server has setup with {cache_mode:?}");

    let storage = match cache_mode {
        CacheMode::ReadOnly => Arc::new(ReadOnlyStorage(raw_storage)),
        _ => raw_storage,
    };

    let res: io::Result<(crate::net::SocketAddr, Box<dyn FnOnce(_) -> io::Result<()>>)> =
        (|| match addr {
            crate::net::SocketAddr::Net(addr) => {
                trace!("binding TCP {addr}");
                let l = runtime.block_on(tokio::net::TcpListener::bind(addr))?;
                let srv = SccacheServer::<_>::with_listener(
                    l,
                    runtime,
                    client,
                    dist_client,
                    storage,
                    cache_mode,
                );
                Ok((
                    srv.local_addr()?
                        .expect("a TCP listener always has an address"),
                    Box::new(move |f| srv.run(f)) as Box<dyn FnOnce(_) -> _>,
                ))
            }
            #[cfg(unix)]
            crate::net::SocketAddr::Unix(path) => {
                trace!("binding unix socket {}", path.display());
                let l = {
                    let _guard = runtime.enter();
                    bind_unix_listener(path)?
                };
                let srv = SccacheServer::<_>::with_listener(
                    l,
                    runtime,
                    client,
                    dist_client,
                    storage,
                    cache_mode,
                );
                Ok((
                    srv.local_addr()?
                        .expect("a listener bound to a path reports that path"),
                    Box::new(move |f| srv.run(f)) as Box<dyn FnOnce(_) -> _>,
                ))
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            crate::net::SocketAddr::UnixAbstract(p) => {
                trace!("binding abstract unix socket {}", p.escape_ascii());
                let abstract_addr = std::os::unix::net::SocketAddr::from_abstract_name(p)?;
                let l = std::os::unix::net::UnixListener::bind_addr(&abstract_addr)?;
                l.set_nonblocking(true)?;
                let l = {
                    let _guard = runtime.enter();
                    tokio::net::UnixListener::from_std(l)?
                };
                let srv = SccacheServer::<_>::with_listener(
                    l,
                    runtime,
                    client,
                    dist_client,
                    storage,
                    cache_mode,
                );
                Ok((
                    srv.local_addr()?
                        .unwrap_or_else(|| crate::net::SocketAddr::UnixAbstract(p.clone())),
                    Box::new(move |f| srv.run(f)) as Box<dyn FnOnce(_) -> _>,
                ))
            }
        })();
    match res {
        Ok((addr, run)) => {
            info!("server started, listening on {addr}");
            notify_server_startup(
                notify.as_ref(),
                ServerStartup::Ok {
                    addr: addr.to_string(),
                },
            )?;
            run(future::pending::<()>()).map_err(anyhow::Error::from)?;
            Ok(())
        }
        Err(e) => {
            error!("failed to start server: {}", e);
            if io::ErrorKind::AddrInUse == e.kind() {
                notify_server_startup(notify.as_ref(), ServerStartup::AddrInUse)?;
            } else if cfg!(windows) && Some(10013) == e.raw_os_error() {
                // 10013 is the "WSAEACCES" error, which can occur if the requested port
                // has been allocated for other purposes, such as winNAT or Hyper-V.
                let windows_help_message = "A Windows port exclusion is blocking use of the configured port.\nTry setting SCCACHE_SERVER_PORT to a new value.";
                let reason: String = format!("{windows_help_message}\n{e}");
                notify_server_startup(notify.as_ref(), ServerStartup::Err { reason })?;
            } else {
                let reason = e.to_string();
                notify_server_startup(notify.as_ref(), ServerStartup::Err { reason })?;
            }
            Err(e.into())
        }
    }
}

pub struct SccacheServer<A: crate::net::Acceptor, C: CommandCreatorSync = ProcessCommandCreator> {
    runtime: Runtime,
    listener: A,
    rx: mpsc::Receiver<ServerMessage>,
    timeout: Duration,
    service: SccacheService<C>,
    wait: WaitUntilZero,
}

impl<C: CommandCreatorSync> SccacheServer<tokio::net::TcpListener, C> {
    pub fn new(
        port: u16,
        runtime: Runtime,
        client: Client,
        dist_client: DistClientContainer,
        storage: Arc<dyn Storage>,
        cache_mode: CacheMode,
    ) -> Result<Self> {
        let addr = crate::net::SocketAddr::with_port(port);
        let listener = runtime.block_on(tokio::net::TcpListener::bind(
            addr.as_net().expect("with_port builds a TCP address"),
        ))?;

        Ok(Self::with_listener(
            listener,
            runtime,
            client,
            dist_client,
            storage,
            cache_mode,
        ))
    }
}

impl<A: crate::net::Acceptor, C: CommandCreatorSync> SccacheServer<A, C> {
    pub fn with_listener(
        listener: A,
        runtime: Runtime,
        client: Client,
        dist_client: DistClientContainer,
        storage: Arc<dyn Storage>,
        cache_mode: CacheMode,
    ) -> Self {
        // Prepare the service which we'll use to service all incoming TCP
        // connections.
        let (tx, rx) = mpsc::channel(1);
        let (wait, info) = WaitUntilZero::new();
        let pool = runtime.handle().clone();
        let service =
            SccacheService::new(dist_client, storage, cache_mode, &client, pool, tx, info);

        SccacheServer {
            runtime,
            listener,
            rx,
            service,
            timeout: Duration::from_secs(get_idle_timeout()),
            wait,
        }
    }

    /// Configures how long this server will be idle before shutting down.
    #[allow(dead_code)]
    pub fn set_idle_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Set the storage this server will use.
    #[allow(dead_code)]
    pub fn set_storage(&mut self, storage: Arc<dyn Storage>) {
        self.service.storage = storage;
    }

    /// Returns a reference to a thread pool to run work on
    #[allow(dead_code)]
    pub fn pool(&self) -> &tokio::runtime::Handle {
        &self.service.rt
    }

    /// Returns a reference to the command creator this server will use
    #[allow(dead_code)]
    pub fn command_creator(&self) -> &C {
        &self.service.creator
    }

    /// Returns the port that this server is bound to
    #[allow(dead_code)]
    pub fn local_addr(&self) -> io::Result<Option<crate::net::SocketAddr>> {
        self.listener.local_addr()
    }

    /// Runs this server to completion.
    ///
    /// If the `shutdown` future resolves then the server will be shut down,
    /// otherwise the server may naturally shut down if it becomes idle for too
    /// long anyway.
    pub fn run<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future,
        C: Send,
        A::Socket: 'static,
    {
        let SccacheServer {
            runtime,
            listener,
            rx,
            service,
            timeout,
            wait,
        } = self;

        // Create our "server future" which will simply handle all incoming
        // connections in separate tasks.
        let listener_closed = service.listener_closed.clone();
        let server = async move {
            loop {
                let socket = listener.accept().await?;
                trace!("incoming connection");
                let conn = service.clone().bind(socket).map_err(|res| {
                    // `{:#}` so the cause chain comes along: the outer message
                    // says which half of the connection gave up, the causes say
                    // why.
                    error!("Error serving client connection: {:#}", res);
                });

                // We're not interested if the task panicked; immediately process
                // another connection
                #[allow(clippy::let_underscore_future)]
                let _ = tokio::spawn(conn);
            }
        };

        // Right now there's a whole bunch of ways to shut down this server for
        // various purposes. These include:
        //
        // 1. The `shutdown` future above.
        // 2. An RPC indicating the server should shut down
        // 3. A period of inactivity (no requests serviced)
        //
        // These are all encapsulated with the future that we're creating below.
        // The `ShutdownOrInactive` indicates the RPC or the period of
        // inactivity, and this is then select'd with the `shutdown` future
        // passed to this function.

        let shutdown = shutdown.map(|_| {
            info!("shutting down due to explicit signal");
        });

        let shutdown_idle = async {
            ShutdownOrInactive {
                rx,
                timeout: if timeout != Duration::new(0, 0) {
                    Some(Box::pin(sleep(timeout)))
                } else {
                    None
                },
                timeout_dur: timeout,
            }
            .await;
            info!("shutting down due to being idle or request");
        };

        runtime.block_on(async {
            futures::select! {
                server = server.fuse() => server,
                _res = shutdown.fuse() => Ok(()),
                _res = shutdown_idle.fuse() => Ok::<_, io::Error>(()),
            }
        })?;

        // Dropping the accept future releases the address. Wake shutdown RPCs
        // before waiting for clients, since those RPCs are themselves active.
        listener_closed.cancel();

        const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
        info!(
            "moving into the shutdown phase now, waiting at most {} seconds \
             for all client requests to complete",
            SHUTDOWN_TIMEOUT.as_secs()
        );

        // Once our server has shut down either due to inactivity or a manual
        // request we still need to give a bit of time for all active
        // connections to finish. This `wait` future will resolve once all
        // instances of `SccacheService` have been dropped.
        //
        // Note that we cap the amount of time this can take, however, as we
        // don't want to wait *too* long.
        runtime.block_on(async { time::timeout(SHUTDOWN_TIMEOUT, wait).await })?;

        info!("ok, fully shutting down now");

        Ok(())
    }
}

/// Maps a compiler proxy path to a compiler proxy and it's last modification time
type CompilerProxyMap<C> = HashMap<PathBuf, (Box<dyn CompilerProxy<C>>, FileTime)>;
type CompilerMap<C> = HashMap<PathBuf, Option<CompilerCacheEntry<C>>>;

/// entry of the compiler cache
struct CompilerCacheEntry<C> {
    /// compiler argument trait obj
    pub compiler: Box<dyn Compiler<C>>,
    /// modification time of the compilers executable file
    pub mtime: FileTime,
    /// distributed compilation extra info
    pub dist_info: Option<(PathBuf, FileTime)>,
}

impl<C> CompilerCacheEntry<C> {
    fn new(
        compiler: Box<dyn Compiler<C>>,
        mtime: FileTime,
        dist_info: Option<(PathBuf, FileTime)>,
    ) -> Self {
        Self {
            compiler,
            mtime,
            dist_info,
        }
    }
}
/// Service implementation for sccache
#[derive(Clone)]
pub struct SccacheService<C>
where
    C: Send,
{
    /// Server statistics.
    stats: Arc<Mutex<ServerStats>>,

    /// Distributed sccache client
    dist_client: Arc<DistClientContainer>,

    /// Cache storage.
    storage: Arc<dyn Storage>,

    /// Access mode selected when this service was constructed.
    effective_cache_mode: CacheMode,

    /// A cache of known compiler info.
    compilers: Arc<RwLock<CompilerMap<C>>>,

    /// map the cwd with compiler proxy path to a proxy resolver, which
    /// will dynamically resolve the input compiler for the current context
    /// (usually file or current working directory)
    /// the associated `FileTime` is the modification time of
    /// the compiler proxy, in order to track updates of the proxy itself
    compiler_proxies: Arc<RwLock<CompilerProxyMap<C>>>,

    /// Task pool for blocking (used mostly for disk I/O-bound tasks) and
    // non-blocking tasks
    rt: tokio::runtime::Handle,

    /// An object for creating commands.
    ///
    /// This is mostly useful for unit testing, where we
    /// can mock this out.
    creator: C,

    /// Message channel used to learn about requests received by this server.
    ///
    /// Note that messages sent along this channel will keep the server alive
    /// (reset the idle timer) and this channel can also be used to shut down
    /// the entire server immediately via a message.
    tx: mpsc::Sender<ServerMessage>,
    /// Cancelled once the listener is dropped, so that shutdown RPCs can reply.
    listener_closed: CancellationToken,

    /// Information tracking how many services (connected clients) are active.
    /// This field causes [WaitUntilZero] to wait until this struct drops.
    #[allow(dead_code)]
    info: ActiveInfo,

    /// Notifications to deliver to the client while compiler is still running,
    /// as [`Response::ArtifactNotification`], before [`CompileFinished`].
    ///
    /// * `Some` only on the clone [`SccacheService::check_compiler`] gives a
    ///   rustc compile task.
    /// * `None` on the shared service and every other clone.
    notification_tx: Option<futures::channel::mpsc::UnboundedSender<Vec<u8>>>,

    /// In client-side mode, the connection to the daemon, which detects the
    /// compilers this process doesn't know yet.
    compiler_info_daemon: Option<Arc<std::sync::Mutex<ServerConnection>>>,
}

type SccacheRequest = Message<Request, Body<()>>;
type SccacheResponse = Message<Response, Pin<Box<dyn Stream<Item = Result<Response>> + Send>>>;

fn storage_read_error(key: &str, error: Error) -> Response {
    let message = format!("{error:#}");
    warn!("Cache lookup failed for key {key}: {message}");
    Response::StorageReadError(message)
}

/// The transport's frame limit, overridable with `SCCACHE_MAX_FRAME_LENGTH`.
///
/// The codec streams frames of any size up to this; the limit is a guard against
/// a nonsense length header, not a chunk size. It has to sit above anything that
/// can legitimately be sent, because a frame that exceeds it is not merely
/// rejected: the codec cannot resynchronise, so the whole connection goes down
/// with it. In client-side mode a single frame carries a whole cache entry, and
/// `tokio_util`'s 8 MiB default is well inside the range those reach — a Rust
/// rlib alone can be tens of MB.
pub fn max_frame_length() -> usize {
    parse_max_frame_length(env::var("SCCACHE_MAX_FRAME_LENGTH").ok())
}

fn parse_max_frame_length(value: Option<String>) -> usize {
    /// Comfortably above any plausible cache entry.
    const DEFAULT: usize = 1024 * 1024 * 1024;

    let Some(value) = value else {
        return DEFAULT;
    };
    match value.parse::<usize>() {
        // The length prefix is 4 bytes wide, and `write_length_prefixed_bincode`
        // casts to `u32`, so a larger limit would let a payload's length wrap
        // rather than be caught here.
        Ok(len) => len.min(u32::MAX as usize),
        Err(_) => {
            warn!("Content of SCCACHE_MAX_FRAME_LENGTH is not a valid number, using default");
            DEFAULT
        }
    }
}

/// Messages sent from all services to the main event loop indicating activity.
///
/// Whenever a request is receive a `Request` message is sent which will reset
/// the idle shutdown timer, and otherwise a `Shutdown` message indicates that
/// a server shutdown was requested via an RPC.
pub enum ServerMessage {
    /// A message sent whenever a request is received.
    Request,
    /// Message sent whenever a shutdown request is received.
    Shutdown,
}

impl<C> Service<SccacheRequest> for Arc<SccacheService<C>>
where
    C: CommandCreatorSync + Send + Sync + 'static,
{
    type Response = SccacheResponse;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response>> + Send + 'static>>;

    fn call(&mut self, req: SccacheRequest) -> Self::Future {
        trace!("handle_client");

        // Opportunistically let channel know that we've received a request. We
        // ignore failures here as well as backpressure as it's not imperative
        // that every message is received.
        drop(self.tx.clone().start_send(ServerMessage::Request));

        let me = self.clone();
        Box::pin(async move {
            match req.into_inner() {
                Request::Compile(compile) => {
                    debug!("handle_client: compile");
                    me.stats.lock().await.compile_requests += 1;
                    me.handle_compile(compile).await
                }
                Request::GetStats => {
                    debug!("handle_client: get_stats");
                    me.get_info()
                        .await
                        .map(|i| Response::Stats(Box::new(i)))
                        .map(Message::WithoutBody)
                }
                Request::DistStatus => {
                    debug!("handle_client: dist_status");
                    me.get_dist_status()
                        .await
                        .map(Response::DistStatus)
                        .map(Message::WithoutBody)
                }
                Request::ZeroStats => {
                    debug!("handle_client: zero_stats");
                    me.zero_stats().await;
                    Ok(Message::WithoutBody(Response::ZeroStats))
                }
                Request::Shutdown => {
                    debug!("handle_client: shutdown");
                    let mut tx = me.tx.clone();
                    future::try_join(
                        async {
                            let _ = tx.send(ServerMessage::Shutdown).await;
                            me.listener_closed.cancelled().await;
                            Ok(())
                        },
                        me.get_info(),
                    )
                    .await
                    .map(move |(_, info)| {
                        Message::WithoutBody(Response::ShuttingDown(Box::new(info)))
                    })
                }
                Request::StorageHandshake => {
                    debug!("handle_client: storage_handshake");
                    let info = StorageHandshakeInfo {
                        location: me.storage.location(),
                        cache_type_name: me.storage.cache_type_name().to_owned(),
                        basedirs: me.storage.basedirs().to_vec(),
                        preprocessor_cache_mode_config: me.storage.preprocessor_cache_mode_config(),
                        cache_mode: me.effective_cache_mode,
                        max_size: me.storage.max_size().await.unwrap_or(None),
                        // The daemon may have been started with a different
                        // `SCCACHE_MAX_FRAME_LENGTH` than this client sees, and
                        // it is the daemon's value that governs.
                        max_frame_length: max_frame_length(),
                    };
                    Ok(Message::WithoutBody(Response::StorageHandshake(info)))
                }
                Request::StorageGetPath { key } => {
                    debug!("handle_client: storage_get_path key={}", key);
                    let response = match me.storage.get_path(&key).await {
                        Ok(result) => Response::StorageGetPath(result),
                        Err(error) => storage_read_error(&key, error),
                    };
                    Ok(Message::WithoutBody(response))
                }
                Request::StorageGetRaw { key } => {
                    debug!("handle_client: storage_get_raw key={}", key);
                    let response = match me.storage.get_raw(&key).await {
                        // Sending this would take the connection down with it,
                        // costing the client every later RPC. Report a miss: the
                        // client recompiles, which is what an unreadable entry
                        // leaves it doing anyway. Backends that expose a local
                        // path (the disk cache) never come through here.
                        Ok(Some(bytes)) if bytes.len() > max_frame_length() => {
                            warn!(
                                "storage_get_raw: entry for {key} is {} bytes, over the frame \
                                 limit of {}; reporting a miss. Raise SCCACHE_MAX_FRAME_LENGTH \
                                 and restart the server to read entries this large.",
                                bytes.len(),
                                max_frame_length()
                            );
                            Response::StorageGetRaw(None)
                        }
                        Ok(result) => Response::StorageGetRaw(result.map(|bytes| bytes.to_vec())),
                        Err(error) => storage_read_error(&key, error),
                    };
                    Ok(Message::WithoutBody(response))
                }
                Request::StoragePutRaw { key, data } => {
                    debug!("handle_client: storage_put_raw key={}", key);
                    let result = me
                        .storage
                        .put_raw(&key, data.into())
                        .await
                        .map(|_| ())
                        .map_err(|e| format!("{e:#}"));
                    Ok(Message::WithoutBody(Response::StoragePutRaw(result)))
                }
                Request::StorageGetPreprocessorEntry { key } => {
                    debug!("handle_client: storage_get_preprocessor_entry key={}", key);
                    let result = me
                        .storage
                        .get_preprocessor_cache_entry(&key)
                        .await
                        .map(|opt| {
                            opt.and_then(|mut seekable| {
                                use std::io::Read;
                                let mut buf = vec![];
                                seekable.read_to_end(&mut buf).ok()?;
                                Some(buf)
                            })
                        })
                        .map_err(|e| format!("{e:#}"));
                    Ok(Message::WithoutBody(Response::StorageGetPreprocessorEntry(
                        result,
                    )))
                }
                Request::StoragePutPreprocessorEntry { key, entry_bytes } => {
                    debug!("handle_client: storage_put_preprocessor_entry key={}", key);
                    let result = async {
                        let entry = PreprocessorCacheEntry::read(&entry_bytes)
                            .map_err(|e| format!("{e:#}"))?;
                        me.storage
                            .put_preprocessor_cache_entry(&key, entry)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    }
                    .await;
                    Ok(Message::WithoutBody(Response::StoragePutPreprocessorEntry(
                        result,
                    )))
                }
                Request::RecordStats(delta) => {
                    debug!("handle_client: record_stats");
                    me.merge_stats(*delta).await;
                    Ok(Message::WithoutBody(Response::RecordStats))
                }
                Request::CompilerInfo(compile) => {
                    debug!("handle_client: compiler_info");
                    let descriptor = me
                        .compiler_info(
                            compile.exe.into(),
                            compile.cwd.into(),
                            &compile.args,
                            &compile.env_vars,
                        )
                        .await
                        .ok()
                        .and_then(|c| c.descriptor());
                    Ok(Message::WithoutBody(Response::CompilerInfo(descriptor)))
                }
            }
        })
    }

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
}

use futures::TryStreamExt;

impl<C> SccacheService<C>
where
    C: CommandCreatorSync + Clone + Send + Sync + 'static,
{
    pub fn new(
        dist_client: DistClientContainer,
        storage: Arc<dyn Storage>,
        effective_cache_mode: CacheMode,
        client: &Client,
        rt: tokio::runtime::Handle,
        tx: mpsc::Sender<ServerMessage>,
        info: ActiveInfo,
    ) -> SccacheService<C> {
        SccacheService {
            stats: Arc::default(),
            dist_client: Arc::new(dist_client),
            storage,
            effective_cache_mode,
            compilers: Arc::default(),
            compiler_proxies: Arc::default(),
            rt,
            creator: C::new(client),
            tx,
            listener_closed: CancellationToken::new(),
            info,
            notification_tx: None,
            compiler_info_daemon: None,
        }
    }

    /// Get the compilers this service doesn't know yet from the daemon at the
    /// other end of `conn`, rather than detecting them.
    pub fn with_compiler_info_daemon(
        mut self,
        conn: Arc<std::sync::Mutex<ServerConnection>>,
    ) -> SccacheService<C> {
        self.compiler_info_daemon = Some(conn);
        self
    }

    pub fn mock_with_storage(
        storage: Arc<dyn Storage>,
        rt: tokio::runtime::Handle,
    ) -> SccacheService<C> {
        let (tx, _) = mpsc::channel(1);
        let (_, info) = WaitUntilZero::new();
        let client = Client::new_num(1);
        let dist_client = DistClientContainer::new_disabled();
        SccacheService {
            stats: Arc::default(),
            dist_client: Arc::new(dist_client),
            storage,
            effective_cache_mode: CacheMode::ReadWrite,
            compilers: Arc::default(),
            compiler_proxies: Arc::default(),
            rt,
            creator: C::new(&client),
            tx,
            listener_closed: CancellationToken::new(),
            info,
            notification_tx: None,
            compiler_info_daemon: None,
        }
    }

    #[cfg(feature = "dist-client")]
    pub fn mock_with_dist_client(
        dist_client: Arc<dyn dist::Client>,
        storage: Arc<dyn Storage>,
        rt: tokio::runtime::Handle,
    ) -> SccacheService<C> {
        let (tx, _) = mpsc::channel(1);
        let (_, info) = WaitUntilZero::new();
        let client = Client::new_num(1);
        SccacheService {
            stats: Arc::default(),
            dist_client: Arc::new(DistClientContainer::new_with_state(DistClientState::Some(
                Box::new(DistClientConfig {
                    pool: rt.clone(),
                    scheduler_url: None,
                    auth: config::DistAuth::Token {
                        token: String::new(),
                    },
                    cache_dir: "".into(),
                    toolchain_cache_size: 0,
                    toolchains: vec![],
                    rewrite_includes_only: false,
                }),
                dist_client,
            ))),
            storage,
            effective_cache_mode: CacheMode::ReadWrite,
            compilers: Arc::default(),
            compiler_proxies: Arc::default(),
            rt: rt.clone(),
            creator: C::new(&client),
            tx,
            listener_closed: CancellationToken::new(),
            info,
            notification_tx: None,
            compiler_info_daemon: None,
        }
    }

    async fn bind<T>(self, socket: T) -> Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut builder = length_delimited::Builder::new();
        builder.max_frame_length(max_frame_length());
        let io = builder.new_framed(socket);

        let (sink, mut stream) = SccacheTransport {
            inner: Framed::new(io.sink_err_into().err_into(), BincodeCodec),
        }
        .split();
        let mut sink = sink.sink_err_into::<Error>();

        let (reqs_tx, mut reqs_rx) = tokio::sync::mpsc::unbounded_channel();

        let me = Arc::new(self);

        // The reader loop below feeds requests into `reqs_tx`; this task drains
        // them, calls the service, and writes responses back to the sink.
        //
        // `handle` must stay bound for the lifetime of `bind` (not `let _ =`,
        // which would drop it immediately): it is an `AbortOnDropHandle`, so
        // dropping it aborts this task and its in-flight compile subtasks. That
        // is the cancellation we want once the client disconnects and the reader
        // loop below exits.
        let mut handle = util::spawn(async move {
            while let Some(req) = reqs_rx.recv().await {
                match util::spawn(me.clone().call(req)).await?? {
                    Message::WithoutBody(message) => {
                        sink.send(Frame::Message { message }).await?;
                    }
                    Message::WithBody(message, mut body) => {
                        sink.send(Frame::Message { message }).await?;
                        while let Some(chunk) = body.next().await {
                            sink.send(Frame::Body {
                                chunk: Some(chunk?),
                            })
                            .await?;
                        }
                        sink.send(Frame::Body { chunk: None }).await?;
                    }
                }
            }

            Ok::<_, Error>(())
        });

        // Read requests until the client disconnects (stream ends) or the
        // stream errors.
        let reader = async {
            while let Some(req) = stream.next().await {
                reqs_tx.send(req?)?;
            }
            Ok::<_, Error>(())
        };
        tokio::pin!(reader);

        // Stop as soon as either half is done. Watching the handler matters as
        // much as watching the reader: the two halves of the connection are
        // independent, so a handler that has given up — a response too large to
        // encode, a panic in a request handler — does not close the socket. The
        // reader would then keep the connection open with nobody left to answer,
        // and a client blocked reading its response would wait for one that is
        // never coming. Ending `bind` drops the transport, which closes the
        // socket, so the client fails instead of hanging.
        tokio::select! {
            result = &mut reader => result,
            result = &mut handle => match result {
                Ok(result) => result.context("failed while serving the connection"),
                Err(e) => Err(anyhow!("connection handler task failed: {e}")),
            },
        }
    }

    /// Get dist status.
    async fn get_dist_status(&self) -> Result<DistInfo> {
        Ok(self.dist_client.get_status().await)
    }

    /// Get info and stats about the cache.
    async fn get_info(&self) -> Result<ServerInfo> {
        let stats = self.stats.lock().await.clone();
        ServerInfo::new(stats, Some(&*self.storage)).await
    }

    /// Zero stats about the cache.
    async fn zero_stats(&self) {
        *self.stats.lock().await = ServerStats::default();
    }

    /// Snapshot and reset the current stats (used by client-side processes before exit).
    pub async fn take_stats(&self) -> ServerStats {
        let mut s = self.stats.lock().await;
        std::mem::take(&mut *s)
    }

    /// Artifact notifications to deliver to the client while the compiler is
    /// still running before [`CompileFinished`].
    ///
    /// See [`SccacheService::notification_tx`] for more.
    pub fn notification_tx(&self) -> Option<&futures::channel::mpsc::UnboundedSender<Vec<u8>>> {
        self.notification_tx.as_ref()
    }

    async fn merge_stats(&self, delta: ServerStats) {
        *self.stats.lock().await += delta;
    }

    /// Handle a compile request from a client.
    ///
    /// This will handle a compile request entirely, generating a response with
    /// the initial information and an optional body which will eventually
    /// contain the results of the compilation.
    async fn handle_compile(&self, compile: Compile) -> Result<SccacheResponse> {
        let exe = compile.exe;
        let cmd = compile.args;
        let cwd: PathBuf = compile.cwd.into();
        let env_vars = compile.env_vars;
        let me = self.clone();

        let info = self
            .compiler_info(exe.into(), cwd.clone(), &cmd, &env_vars)
            .await;
        Ok(me.check_compiler(info, cmd, cwd, env_vars).await)
    }

    /// Run a compile entirely in the current process (used in client-side mode).
    ///
    /// Returns a tuple of
    ///
    /// * the `CompileResponse` variant, and
    /// * when compilation started, the accompanying `CompileFinished` result, and
    /// * whether a notification was written to `stderr` while the compiler was running.
    pub async fn compile_direct(
        &self,
        compile: Compile,
        stderr: &mut dyn Write,
    ) -> Result<(CompileResponse, Option<CompileFinished>, bool)> {
        match self.handle_compile(compile).await? {
            Message::WithBody(Response::Compile(resp), mut body) => {
                let mut finished = None;
                let mut forwarded_notification = false;
                while let Some(item) = body.next().await {
                    match item? {
                        Response::ArtifactNotification(chunk) => {
                            stderr.write_all(&chunk)?;
                            stderr.flush()?;
                            forwarded_notification = true;
                        }
                        Response::CompileFinished(f) => finished = Some(f),
                        _ => bail!("unexpected body response from compile_direct"),
                    }
                }
                let finished = finished
                    .ok_or_else(|| anyhow!("compile body ended without CompileFinished"))?;
                Ok((resp, Some(finished), forwarded_notification))
            }
            Message::WithoutBody(Response::Compile(resp)) => Ok((resp, None, false)),
            _ => bail!("unexpected response from handle_compile in compile_direct"),
        }
    }

    /// Ask the daemon for the compiler `exe`, when this service has one.
    ///
    /// Returns `None` when the daemon can't tell, in which case the caller
    /// detects the compiler itself.
    async fn compiler_info_from_daemon(
        &self,
        exe: &Path,
        cwd: &Path,
        args: &[OsString],
        env: &[(OsString, OsString)],
    ) -> Option<Box<dyn Compiler<C>>> {
        let conn = Arc::clone(self.compiler_info_daemon.as_ref()?);
        let req = Request::CompilerInfo(Compile {
            exe: exe.into(),
            cwd: cwd.into(),
            args: args.to_vec(),
            env_vars: env.to_vec(),
        });
        let resp = tokio::task::spawn_blocking(move || conn.lock().unwrap().request(req))
            .await
            .ok()?;
        match resp {
            Ok(Response::CompilerInfo(descriptor)) => Some(descriptor?.into_compiler(cwd, env)),
            Ok(other) => {
                debug!("unexpected response to CompilerInfo: {other:?}");
                None
            }
            Err(e) => {
                debug!("CompilerInfo request failed: {e:#}");
                None
            }
        }
    }

    /// Look up compiler info from the cache for the compiler `path`.
    /// If not cached, determine the compiler type and cache the result.
    pub async fn compiler_info(
        &self,
        path: PathBuf,
        cwd: PathBuf,
        args: &[OsString],
        env: &[(OsString, OsString)],
    ) -> Result<Box<dyn Compiler<C>>> {
        trace!("compiler_info");

        let me = self.clone();
        let me1 = self.clone();
        // lookup if compiler proxy exists for the current compiler path

        let path2 = path.clone();
        let path1 = path.clone();
        let env = env.to_vec();

        let resolved_with_proxy = {
            let compiler_proxies_borrow = self.compiler_proxies.read().await;
            // Create an owned future - compiler proxy is not Send so we can't
            // really await while borrowing the proxy since rustc is too conservative
            let resolve_proxied_executable =
                compiler_proxies_borrow
                    .get(&path)
                    .map(|(compiler_proxy, _filetime)| {
                        compiler_proxy.resolve_proxied_executable(
                            self.creator.clone(),
                            cwd.clone(),
                            env.as_slice(),
                        )
                    });

            match resolve_proxied_executable {
                Some(fut) => fut.await.ok(),
                None => None,
            }
        };

        // use the supplied compiler path as fallback, lookup its modification time too
        let (resolved_compiler_path, mtime) = match resolved_with_proxy {
            Some(x) => x, // TODO resolve the path right away
            _ => {
                // fallback to using the path directly
                metadata(&path2)
                    .map(|attr| FileTime::from_last_modification_time(&attr))
                    .ok()
                    .map(move |filetime| (path2, filetime))
                    .expect("Must contain sane data, otherwise mtime is not avail")
            }
        };

        // canonicalize the path to follow symlinks
        // don't canonicalize if the file name differs so it works with clang's multicall
        let resolved_compiler_path = match resolved_compiler_path.canonicalize() {
            Ok(path) if matches!(path.file_name(), Some(name) if resolved_compiler_path.file_name() == Some(name)) => {
                path
            }
            _ => resolved_compiler_path,
        };

        let dist_info = match me1.dist_client.get_client().await {
            Ok(Some(ref client)) => {
                if let Some(archive) = client.get_custom_toolchain(&resolved_compiler_path) {
                    match metadata(&archive)
                        .map(|attr| FileTime::from_last_modification_time(&attr))
                    {
                        Ok(mtime) => Some((archive, mtime)),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            _ => None,
        };

        let opt = match me1.compilers.read().await.get(&resolved_compiler_path) {
            // It's a hit only if the mtime and dist archive data matches.
            Some(Some(entry)) => {
                if entry.mtime == mtime && entry.dist_info == dist_info {
                    Some(entry.compiler.box_clone())
                } else {
                    None
                }
            }
            _ => None,
        };

        match opt {
            Some(info) => {
                trace!("compiler_info cache hit");
                Ok(info)
            }
            None => {
                trace!("compiler_info cache miss");
                // Check the compiler type and return the result when
                // finished. This generally involves invoking the compiler,
                // so do it asynchronously.

                // the compiler path might be compiler proxy, so it is important to use
                // `path` (or its clone `path1`) to resolve using that one, not using `resolved_compiler_path`
                let info = match me.compiler_info_from_daemon(&path1, &cwd, args, &env).await {
                    Some(c) => Ok((c, None)),
                    None => {
                        get_compiler_info::<C>(
                            me.creator.clone(),
                            &path1,
                            &cwd,
                            args,
                            env.as_slice(),
                            &me.rt,
                            dist_info.clone().map(|(p, _)| p),
                        )
                        .await
                    }
                };

                let (c, proxy) = match info {
                    Ok((c, proxy)) => (c.clone(), proxy.clone()),
                    Err(err) => {
                        trace!("Inserting PLAIN cache map info for {:?}", path);
                        me.compilers.write().await.insert(path, None);

                        return Err(err);
                    }
                };

                // register the proxy for this compiler, so it will be used directly from now on
                // and the true/resolved compiler will create table hits in the hash map
                // based on the resolved path
                if let Some(proxy) = proxy {
                    trace!(
                        "Inserting new path proxy {:?} @ {:?} -> {:?}",
                        path, cwd, resolved_compiler_path
                    );
                    me.compiler_proxies
                        .write()
                        .await
                        .insert(path, (proxy, mtime));
                }
                // TODO add some safety checks in case a proxy exists, that the initial `path` is not
                // TODO the same as the resolved compiler binary

                // cache
                let map_info = CompilerCacheEntry::new(c.clone(), mtime, dist_info);
                trace!(
                    "Inserting POSSIBLY PROXIED cache map info for {:?}",
                    resolved_compiler_path
                );
                me.compilers
                    .write()
                    .await
                    .insert(resolved_compiler_path, Some(map_info));

                // drop the proxy information, response is compiler only
                Ok(c)
            }
        }
    }

    /// Check that we can handle and cache `cmd` when run with `compiler`.
    /// If so, run `start_compile_task` to execute it.
    async fn check_compiler(
        &self,
        compiler: Result<Box<dyn Compiler<C>>>,
        cmd: Vec<OsString>,
        cwd: PathBuf,
        env_vars: Vec<(OsString, OsString)>,
    ) -> SccacheResponse {
        match compiler {
            Err(e) => {
                debug!("check_compiler: Unsupported compiler: {e}");
                self.stats.lock().await.requests_unsupported_compiler += 1;
                return Message::WithoutBody(Response::Compile(
                    CompileResponse::UnsupportedCompiler(OsString::from(e.to_string())),
                ));
            }
            Ok(c) => {
                debug!("check_compiler: Supported compiler");
                // Now check that we can handle this compiler with
                // the provided commandline.
                match c.parse_arguments(&cmd, &cwd, &env_vars) {
                    CompilerArguments::Ok(hasher) => {
                        debug!("parse_arguments: Ok: {:?}", cmd);

                        let body = if c.kind() == CompilerKind::Rust {
                            // Only rustc emits artifact notifications,
                            // for `.rmeta` pipelining.
                            let (tx, rx) = futures::channel::mpsc::unbounded();
                            let mut me = self.clone();
                            me.notification_tx = Some(tx);
                            let finished = util::spawn_on(
                                &self.rt,
                                me.start_compile_task(c, hasher, cmd, cwd, env_vars),
                            );
                            rx.map(|chunk| Ok(Response::ArtifactNotification(chunk)))
                                .chain(futures::stream::once(async move {
                                    finished.await?.map(Response::CompileFinished)
                                }))
                                .boxed()
                        } else {
                            futures::stream::once(
                                self.clone()
                                    .start_compile_task(c, hasher, cmd, cwd, env_vars)
                                    .map_ok(Response::CompileFinished),
                            )
                            .boxed()
                        };

                        return Message::WithBody(
                            Response::Compile(CompileResponse::CompileStarted),
                            body,
                        );
                    }
                    CompilerArguments::CannotCache(why, extra_info) => {
                        if let Some(extra_info) = extra_info.as_deref() {
                            debug!(
                                "parse_arguments: CannotCache({}, {}): {:?}",
                                why, extra_info, cmd
                            );
                        } else {
                            debug!("parse_arguments: CannotCache({}): {:?}", why, cmd);
                        }
                        self.stats
                            .lock()
                            .await
                            .record_not_cacheable(why, extra_info.as_deref());
                    }
                    CompilerArguments::NotCompilation => {
                        debug!("parse_arguments: NotCompilation: {:?}", cmd);
                        self.stats.lock().await.requests_not_compile += 1;
                    }
                }
            }
        }

        let res = CompileResponse::UnhandledCompile;
        Message::WithoutBody(Response::Compile(res))
    }

    /// Given compiler arguments `arguments`, look up
    /// a compile result in the cache or execute the compilation and store
    /// the result in the cache.
    pub async fn start_compile_task(
        self,
        compiler: Box<dyn Compiler<C>>,
        mut hasher: Box<dyn CompilerHasher<C>>,
        arguments: Vec<OsString>,
        cwd: PathBuf,
        env_vars: Vec<(OsString, OsString)>,
    ) -> Result<CompileFinished> {
        self.stats.lock().await.requests_executed += 1;

        let force_recache = env_vars.iter().any(|(k, _v)| k == "SCCACHE_RECACHE");
        let force_no_cache = env_vars.iter().any(|(k, _v)| k == "SCCACHE_NO_CACHE");

        let cache_control = if force_no_cache {
            CacheControl::ForceNoCache
        } else if force_recache {
            CacheControl::ForceRecache
        } else {
            CacheControl::Default
        };

        let out_pretty = hasher.output_pretty().into_owned();
        let color_mode = hasher.color_mode();

        let (kind, lang) = {
            // HACK: See note in src/compiler/nvcc.rs
            if env_vars
                .iter()
                .any(|(k, _)| k == "__SCCACHE_THIS_IS_A_CUDA_COMPILATION__")
            {
                (
                    CompilerKind::C(crate::compiler::CCompilerKind::Nvcc),
                    Language::Cuda,
                )
            } else {
                (compiler.kind(), hasher.language())
            }
        };

        let me = self.clone();

        util::spawn_on(&self.rt, async move {
            let result = match me.dist_client.get_client().await {
                Ok(client) => std::panic::AssertUnwindSafe(hasher.get_cached_or_compile(
                    &me,
                    client,
                    me.creator.clone(),
                    me.storage.clone(),
                    arguments,
                    cwd,
                    env_vars,
                    cache_control,
                    me.rt.clone(),
                ))
                .catch_unwind()
                .await
                .map_err(|e| {
                    let panic = e
                        .downcast_ref::<&str>()
                        .map(|s| &**s)
                        .or_else(|| e.downcast_ref::<String>().map(|s| &**s))
                        .unwrap_or("An unknown panic was caught.");
                    let thread = std::thread::current();
                    let thread_name = thread.name().unwrap_or("unnamed");
                    if let Some((file, line, column)) = PANIC_LOCATION.with(|l| l.take()) {
                        anyhow!(
                            "thread '{thread_name}' panicked at {file}:{line}:{column}: {panic}"
                        )
                    } else {
                        anyhow!("thread '{thread_name}' panicked: {panic}")
                    }
                })
                .and_then(std::convert::identity),
                Err(e) => Err(e),
            };

            let mut cache_write = None;
            let mut res = CompileFinished {
                color_mode,
                ..Default::default()
            };

            let mut stats = me.stats.lock().await;
            match result {
                Ok((compiled, out)) => {
                    let mut dist_type = DistType::NoDist;

                    match compiled {
                        CompileResult::Error => {
                            debug!("[{}]: compile result: cache error", out_pretty);

                            stats.cache_errors.increment(&kind, &lang);
                        }
                        CompileResult::CacheHit(duration, direct_cache_type) => {
                            debug!(
                                "[{}]: compile result: cache hit ({})",
                                out_pretty, direct_cache_type
                            );
                            stats.cache_hits.increment(&kind, &lang);
                            if direct_cache_type == DirectCacheType::Hit {
                                stats.direct_cache_hits.increment(&kind, &lang);
                            } else if direct_cache_type == DirectCacheType::Miss {
                                stats.direct_cache_misses.increment(&kind, &lang);
                            }
                            stats.cache_read_hit_duration += duration;
                        }
                        CompileResult::CacheMiss(
                            miss_type,
                            dt,
                            duration,
                            direct_cache_type,
                            future,
                        ) => {
                            debug!(
                                "[{}]: compile result: cache miss ({:?}, {})",
                                out_pretty, miss_type, direct_cache_type
                            );
                            dist_type = dt;

                            match miss_type {
                                MissType::Normal => {}
                                MissType::ForcedNoCache => {}
                                MissType::ForcedRecache => {
                                    stats.forced_recaches += 1;
                                }
                                MissType::TimedOut => {
                                    stats.cache_timeouts += 1;
                                }
                                MissType::CacheReadError => {
                                    stats.cache_read_errors += 1;
                                    stats.cache_errors.increment(&kind, &lang);
                                }
                            }
                            stats.compilations += 1;
                            stats.cache_misses.increment(&kind, &lang);
                            // A direct hit whose object could not be read (e.g. it was
                            // evicted) still ends in a compilation, so it is a direct miss.
                            if direct_cache_type != DirectCacheType::NotAttempted {
                                stats.direct_cache_misses.increment(&kind, &lang);
                            }
                            stats.compiler_write_duration += duration;
                            debug!("stats after compile result: {stats:?}");
                            cache_write = Some(future);
                        }
                        CompileResult::NotCached(dt, duration) => {
                            debug!("[{}]: compile result: not cached", out_pretty);
                            dist_type = dt;
                            stats.compilations += 1;
                            stats.compiler_write_duration += duration;
                        }
                        CompileResult::NotCacheable(dt, duration) => {
                            debug!("[{}]: compile result: not cacheable", out_pretty);
                            dist_type = dt;
                            stats.compilations += 1;
                            stats.compiler_write_duration += duration;
                            stats.non_cacheable_compilations += 1;
                        }
                        CompileResult::CompileFailed(dt, duration) => {
                            debug!("[{}]: compile result: compile failed", out_pretty);
                            dist_type = dt;
                            stats.compilations += 1;
                            stats.compiler_write_duration += duration;
                            stats.compile_fails += 1;
                        }
                    }

                    match dist_type {
                        DistType::NoDist => {}
                        DistType::Ok(id) => {
                            let server = id.addr().to_string();
                            let server_count = stats.dist_compiles.entry(server).or_insert(0);
                            *server_count += 1;
                        }
                        DistType::Error => stats.dist_errors += 1,
                    }

                    // Make sure the write guard has been dropped ASAP.
                    drop(stats);

                    let Output {
                        status,
                        stdout,
                        stderr,
                    } = out;

                    trace!("CompileFinished retcode: {}", status);

                    match status.code() {
                        Some(code) => res.retcode = Some(code),
                        None => res.signal = Some(get_signal(status)),
                    }

                    res.stdout = stdout;
                    res.stderr = stderr;
                }
                Err(err) => {
                    match err.downcast::<ProcessError>() {
                        Ok(ProcessError(output)) => {
                            debug!("Compilation failed: {:?}", output);
                            stats.compile_fails += 1;
                            // Make sure the write guard has been dropped ASAP.
                            drop(stats);

                            match output.status.code() {
                                Some(code) => res.retcode = Some(code),
                                None => res.signal = Some(get_signal(output.status)),
                            }
                            res.stdout = output.stdout;
                            res.stderr = output.stderr;
                        }
                        Err(err) => match err.downcast::<HttpClientError>() {
                            Ok(HttpClientError(msg)) => {
                                // Make sure the write guard has been dropped ASAP.
                                drop(stats);
                                me.dist_client.reset_state().await;
                                let errmsg =
                                    format!("[{:?}] http error status: {}", out_pretty, msg);
                                error!("{}", errmsg);
                                res.retcode = Some(1);
                                res.stderr = errmsg.as_bytes().to_vec();
                            }
                            Err(err) => {
                                stats.cache_errors.increment(&kind, &lang);
                                // Make sure the write guard has been dropped ASAP.
                                drop(stats);

                                error!("[{:?}] fatal error: {}", out_pretty, err);
                                for e in err.chain().skip(1) {
                                    error!("[{:?}] \t{}", out_pretty, e);
                                }
                                //TODO: figure out a better way to communicate this?
                                res.retcode = Some(-2);
                                res.stderr = fatal_error_message(&err).into_bytes();
                            }
                        },
                    }
                }
            }

            if let Some(cache_write) = cache_write {
                match cache_write.await {
                    Err(e) => {
                        debug!("Error executing cache write: {}", e);
                        me.stats.lock().await.cache_write_errors += 1;
                    }
                    //TODO: save cache stats!
                    Ok(info) => {
                        debug!(
                            "[{}]: Cache write finished in {}",
                            info.object_file_pretty,
                            util::fmt_duration_as_secs(&info.duration)
                        );
                        let mut stats = me.stats.lock().await;
                        stats.cache_writes += 1;
                        stats.cache_write_duration += info.duration;
                    }
                }
            }

            Ok(res)
        })
        .map_err(anyhow::Error::new)
        .await?
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PerLanguageCount {
    counts: BTreeMap<String, u64>,
    adv_counts: BTreeMap<String, u64>,
}

impl PerLanguageCount {
    fn increment(&mut self, kind: &CompilerKind, lang: &Language) {
        let lang_comp_key = kind.lang_comp_kind(lang);
        let adv_count = self.adv_counts.entry(lang_comp_key).or_insert(0);
        *adv_count += 1;

        let lang_key = kind.lang_kind(lang);
        let count = self.counts.entry(lang_key).or_insert(0);
        *count += 1;
    }

    pub fn all(&self) -> u64 {
        self.counts.values().sum()
    }

    pub fn get(&self, key: &str) -> Option<&u64> {
        self.counts.get(key)
    }

    pub fn get_adv(&self, key: &str) -> Option<&u64> {
        self.adv_counts.get(key)
    }

    /// The per-language counts, keyed by language.
    pub fn counts(&self) -> &BTreeMap<String, u64> {
        &self.counts
    }

    /// The per-language-and-compiler counts, keyed by `language (compiler)`.
    pub fn adv_counts(&self) -> &BTreeMap<String, u64> {
        &self.adv_counts
    }

    pub fn new() -> PerLanguageCount {
        Self::default()
    }
}

impl std::ops::AddAssign for PerLanguageCount {
    fn add_assign(&mut self, rhs: Self) {
        for (k, v) in rhs.counts {
            *self.counts.entry(k).or_default() += v;
        }
        for (k, v) in rhs.adv_counts {
            *self.adv_counts.entry(k).or_default() += v;
        }
    }
}

/// Statistics about the server.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ServerStats {
    /// The count of client compile requests.
    pub compile_requests: u64,
    /// The count of client requests that used an unsupported compiler.
    pub requests_unsupported_compiler: u64,
    /// The count of client requests that were not compilation.
    pub requests_not_compile: u64,
    /// The count of client requests that were not cacheable.
    pub requests_not_cacheable: u64,
    /// The count of client requests that were executed.
    pub requests_executed: u64,
    /// The count of errors handling compile requests (per language).
    pub cache_errors: PerLanguageCount,
    /// The count of cache hits for handled compile requests (per language).
    pub cache_hits: PerLanguageCount,
    /// The count of direct cache hits for handled compile requests (per language).
    pub direct_cache_hits: PerLanguageCount,
    /// The count of cache misses for handled compile requests (per language).
    pub cache_misses: PerLanguageCount,
    /// The count of direct cache misses for handled compile requests (per language).
    pub direct_cache_misses: PerLanguageCount,
    /// The count of cache misses because the cache took too long to respond.
    pub cache_timeouts: u64,
    /// The count of errors reading cache entries.
    pub cache_read_errors: u64,
    /// The count of compilations which were successful but couldn't be cached.
    pub non_cacheable_compilations: u64,
    /// The count of compilations which forcibly ignored the cache.
    pub forced_recaches: u64,
    /// The count of errors writing to cache.
    pub cache_write_errors: u64,
    /// The number of successful cache writes.
    pub cache_writes: u64,
    /// The total time spent writing cache entries.
    pub cache_write_duration: Duration,
    /// The total time spent reading cache hits.
    pub cache_read_hit_duration: Duration,
    /// The number of compilations performed.
    pub compilations: u64,
    /// The total time spent compiling.
    pub compiler_write_duration: Duration,
    /// The count of compilation failures.
    pub compile_fails: u64,
    /// Counts of reasons why compiles were not cached.
    pub not_cached: BTreeMap<String, usize>,
    /// The count of compilations that were successfully distributed indexed
    /// by the server that ran those compilations.
    pub dist_compiles: BTreeMap<String, usize>,
    /// The count of compilations that were distributed but failed and had to be re-run locally
    pub dist_errors: u64,
    /// Multi-level cache statistics (if multi-level caching is enabled)
    pub multi_level: Option<crate::cache::multilevel::MultiLevelStats>,
}

impl std::ops::AddAssign for ServerStats {
    fn add_assign(&mut self, rhs: Self) {
        self.compile_requests += rhs.compile_requests;
        self.requests_unsupported_compiler += rhs.requests_unsupported_compiler;
        self.requests_not_compile += rhs.requests_not_compile;
        self.requests_not_cacheable += rhs.requests_not_cacheable;
        self.requests_executed += rhs.requests_executed;
        self.cache_errors += rhs.cache_errors;
        self.cache_hits += rhs.cache_hits;
        self.direct_cache_hits += rhs.direct_cache_hits;
        self.cache_misses += rhs.cache_misses;
        self.direct_cache_misses += rhs.direct_cache_misses;
        self.cache_timeouts += rhs.cache_timeouts;
        self.cache_read_errors += rhs.cache_read_errors;
        self.non_cacheable_compilations += rhs.non_cacheable_compilations;
        self.forced_recaches += rhs.forced_recaches;
        self.cache_write_errors += rhs.cache_write_errors;
        self.cache_writes += rhs.cache_writes;
        self.cache_write_duration += rhs.cache_write_duration;
        self.cache_read_hit_duration += rhs.cache_read_hit_duration;
        self.compilations += rhs.compilations;
        self.compiler_write_duration += rhs.compiler_write_duration;
        self.compile_fails += rhs.compile_fails;
        for (k, v) in rhs.not_cached {
            *self.not_cached.entry(k).or_default() += v;
        }
        for (k, v) in rhs.dist_compiles {
            *self.dist_compiles.entry(k).or_default() += v;
        }
        self.dist_errors += rhs.dist_errors;
        self.multi_level = match (self.multi_level.take(), rhs.multi_level) {
            (Some(mut a), Some(b)) => {
                a += b;
                Some(a)
            }
            (a, None) => a,
            (None, b) => b,
        };
    }
}

/// Info and stats about the server.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ServerInfo {
    pub stats: ServerStats,
    pub cache_location: String,
    pub cache_size: Option<u64>,
    pub max_cache_size: Option<u64>,
    pub use_preprocessor_cache_mode: bool,
    pub version: String,
    pub basedirs: Vec<String>,
}

/// Status of the dist client.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum DistInfo {
    Disabled(String),
    #[cfg(feature = "dist-client")]
    NotConnected(Option<config::HTTPUrl>, String),
    #[cfg(feature = "dist-client")]
    SchedulerStatus(Option<config::HTTPUrl>, dist::SchedulerStatusResult),
}

pub trait ServerStatsWriter {
    fn write(&mut self, text: &str);
}

pub struct StdoutServerStatsWriter;

impl ServerStatsWriter for StdoutServerStatsWriter {
    fn write(&mut self, text: &str) {
        println!("{text}");
    }
}

/// The rustc crate types sccache does not cache. Anything else comes from the command line as-is,
/// so it is counted under one key: a new key per value would grow the stats map without bound.
const UNCACHED_CRATE_TYPES: &[&str] = &["bin", "cdylib", "dylib", "proc-macro"];

impl ServerStats {
    fn record_not_cacheable(&mut self, why: &str, extra_info: Option<&str>) {
        self.requests_not_cacheable += 1;
        let reason = match (why, extra_info) {
            ("crate-type", Some(crate_type)) if crate_type != NO_CRATE_TYPE_PASSED => {
                if crate_type
                    .split(',')
                    .all(|t| UNCACHED_CRATE_TYPES.contains(&t))
                {
                    format!("crate-type ({crate_type})")
                } else {
                    "crate-type (unknown)".to_string()
                }
            }
            _ => why.to_string(),
        };
        *self.not_cached.entry(reason).or_insert(0) += 1;
    }

    /// Print stats in a human-readable format.
    ///
    /// Return the formatted width of each of the (name, value) columns.
    fn print<T: ServerStatsWriter>(&self, writer: &mut T, advanced: bool) -> (usize, usize) {
        macro_rules! set_stat {
            ($vec:ident, $var:expr, $name:expr) => {{
                // name, value, suffix length
                $vec.push(($name.to_string(), $var.to_string(), 0));
            }};
        }

        macro_rules! set_lang_stat {
            ($vec:ident, $var:expr, $name:expr) => {{
                $vec.push(($name.to_string(), $var.all().to_string(), 0));
                let mut sorted_stats: Vec<_> = $var.counts.iter().collect();
                sorted_stats.sort_by_key(|v| v.0);
                for (lang, count) in sorted_stats.iter() {
                    $vec.push((format!("{} ({})", $name, lang), count.to_string(), 0));
                }
            }};
        }
        macro_rules! set_compiler_stat {
            ($vec:ident, $var:expr, $name:expr) => {{
                $vec.push(($name.to_string(), $var.all().to_string(), 0));
                let mut sorted_stats: Vec<_> = $var.adv_counts.iter().collect();
                sorted_stats.sort_by_key(|v| v.0);
                for (lang, count) in sorted_stats.iter() {
                    $vec.push((format!("{} ({})", $name, lang), count.to_string(), 0));
                }
            }};
        }

        macro_rules! set_duration_stat {
            ($vec:ident, $dur:expr, $num:expr, $name:expr) => {{
                let s = if $num > 0 {
                    $dur / $num as u32
                } else {
                    Default::default()
                };
                // name, value, suffix length
                $vec.push(($name.to_string(), util::fmt_duration_as_secs(&s), 2));
            }};
        }

        let mut stats_vec = vec![];
        //TODO: this would be nice to replace with a custom derive implementation.
        set_stat!(stats_vec, self.compile_requests, "Compile requests");
        set_stat!(
            stats_vec,
            self.requests_executed,
            "Compile requests executed"
        );
        if advanced {
            set_compiler_stat!(stats_vec, self.cache_hits, "Cache hits");
            set_compiler_stat!(stats_vec, self.direct_cache_hits, "Direct cache hits");
            set_compiler_stat!(stats_vec, self.cache_misses, "Cache misses");
            set_compiler_stat!(stats_vec, self.direct_cache_misses, "Direct cache misses");
        } else {
            set_lang_stat!(stats_vec, self.cache_hits, "Cache hits");
            set_lang_stat!(stats_vec, self.direct_cache_hits, "Direct cache hits");
            set_lang_stat!(stats_vec, self.cache_misses, "Cache misses");
            set_lang_stat!(stats_vec, self.direct_cache_misses, "Direct cache misses");
        }

        self.set_percentage_stats(&mut stats_vec, advanced);

        set_stat!(stats_vec, self.cache_timeouts, "Cache timeouts");
        set_stat!(stats_vec, self.cache_read_errors, "Cache read errors");
        set_stat!(stats_vec, self.forced_recaches, "Forced recaches");
        set_stat!(stats_vec, self.cache_write_errors, "Cache write errors");
        if advanced {
            set_compiler_stat!(stats_vec, self.cache_errors, "Cache errors");
        } else {
            set_lang_stat!(stats_vec, self.cache_errors, "Cache errors");
        }

        set_stat!(stats_vec, self.compilations, "Compilations");
        set_stat!(stats_vec, self.compile_fails, "Compilation failures");

        set_stat!(
            stats_vec,
            self.non_cacheable_compilations,
            "Non-cacheable compilations"
        );
        set_stat!(
            stats_vec,
            self.requests_not_cacheable,
            "Non-cacheable calls"
        );
        set_stat!(
            stats_vec,
            self.requests_not_compile,
            "Non-compilation calls"
        );
        set_stat!(
            stats_vec,
            self.requests_unsupported_compiler,
            "Unsupported compiler calls"
        );
        set_duration_stat!(
            stats_vec,
            self.cache_write_duration,
            self.cache_writes,
            "Average cache write"
        );
        set_duration_stat!(
            stats_vec,
            self.compiler_write_duration,
            self.compilations,
            "Average compiler"
        );
        set_duration_stat!(
            stats_vec,
            self.cache_read_hit_duration,
            self.cache_hits.all(),
            "Average cache read hit"
        );
        set_stat!(
            stats_vec,
            self.dist_errors,
            "Failed distributed compilations"
        );

        // Add multi-level cache statistics if available
        if let Some(ref ml_stats) = self.multi_level {
            for (name, value, suffix_type) in ml_stats.format_stats() {
                stats_vec.push((name, value, suffix_type));
            }
        }

        let name_width = stats_vec.iter().map(|(n, _, _)| n.len()).max().unwrap_or(0);
        let stat_width = stats_vec.iter().map(|(_, s, _)| s.len()).max().unwrap_or(0);
        for (name, stat, suffix_len) in stats_vec {
            writer.write(&format!(
                "{:<name_width$} {:>stat_width$}",
                name,
                stat,
                name_width = name_width,
                stat_width = stat_width + suffix_len
            ));
        }

        // Compare values. If equal, compare keys to have a fully deterministic order.
        let sort_func =
            |(k1, v1): &(&String, &usize), (k2, v2): &(&String, &usize)| match v1.cmp(v2).reverse()
            {
                std::cmp::Ordering::Equal => k1.cmp(k2),
                other => other,
            };

        if !self.dist_compiles.is_empty() {
            writer.write("\nSuccessful distributed compiles");
            let mut counts: Vec<_> = self.dist_compiles.iter().collect();
            counts.sort_by(sort_func);
            for (reason, count) in counts {
                writer.write(&format!(
                    "  {:<name_width$} {:>stat_width$}",
                    reason,
                    count,
                    name_width = name_width - 2,
                    stat_width = stat_width,
                ));
            }
        }
        if !self.not_cached.is_empty() {
            writer.write("\nNon-cacheable reasons:");
            let mut counts: Vec<_> = self.not_cached.iter().collect();
            counts.sort_by(sort_func);
            for (reason, count) in counts {
                writer.write(&format!(
                    "{:<name_width$} {:>stat_width$}",
                    reason,
                    count,
                    name_width = name_width,
                    stat_width = stat_width,
                ));
            }
            writer.write("");
        }
        (name_width, stat_width)
    }

    fn set_percentage_stats(&self, stats_vec: &mut Vec<(String, String, usize)>, advanced: bool) {
        set_percentage_stat(
            stats_vec,
            self.cache_hits.all(),
            self.cache_misses.all() + self.cache_hits.all(),
            "Cache hits rate",
        );

        set_percentage_stat(
            stats_vec,
            self.direct_cache_hits.all(),
            self.direct_cache_misses.all() + self.direct_cache_hits.all(),
            "Direct cache hits rate",
        );

        let (stats_hits, stats_misses): (Vec<_>, Vec<_>) = if advanced {
            (
                self.cache_hits.adv_counts.iter().collect(),
                self.cache_misses.adv_counts.iter().collect(),
            )
        } else {
            (
                self.cache_hits.counts.iter().collect(),
                self.cache_misses.counts.iter().collect(),
            )
        };

        let mut all_languages: HashSet<&String> = HashSet::new();
        for (lang, _) in &stats_hits {
            all_languages.insert(lang);
        }
        for (lang, _) in &stats_misses {
            all_languages.insert(lang);
        }

        let mut all_languages: Vec<&String> = all_languages.into_iter().collect();
        all_languages.sort();

        for lang in all_languages {
            let count_hits = stats_hits
                .iter()
                .find(|&&(l, _)| l == lang)
                .map_or(0, |&(_, &count)| count);

            let count_misses = stats_misses
                .iter()
                .find(|&&(l, _)| l == lang)
                .map_or(0, |&(_, &count)| count);

            set_percentage_stat(
                stats_vec,
                count_hits,
                count_hits + count_misses,
                &format!("Cache hits rate ({})", lang),
            );
        }
    }
}

fn set_percentage_stat(
    vec: &mut Vec<(String, String, usize)>,
    count_hits: u64,
    total: u64,
    name: &str,
) {
    if total == 0 {
        vec.push((name.to_string(), "-".to_string(), 0));
    } else {
        let ratio = count_hits as f64 / total as f64;
        vec.push((name.to_string(), format!("{:.2} %", ratio * 100.0), 2));
    }
}

impl ServerInfo {
    pub async fn new(stats: ServerStats, storage: Option<&dyn Storage>) -> Result<Self> {
        let cache_location;
        let use_preprocessor_cache_mode;
        let cache_size;
        let max_cache_size;
        let basedirs;
        let multi_level;
        if let Some(storage) = storage {
            cache_location = storage.location();
            use_preprocessor_cache_mode = storage
                .preprocessor_cache_mode_config()
                .use_preprocessor_cache_mode;
            (cache_size, max_cache_size) =
                futures::try_join!(storage.current_size(), storage.max_size())?;
            basedirs = storage
                .basedirs()
                .iter()
                .map(|p| String::from_utf8_lossy(p).to_string())
                .collect();
            multi_level = storage.multilevel_stats();
        } else {
            cache_location = String::new();
            use_preprocessor_cache_mode = false;
            cache_size = None;
            max_cache_size = None;
            basedirs = Vec::new();
            multi_level = None;
        }
        let version = env!("CARGO_PKG_VERSION").to_string();
        Ok(ServerInfo {
            stats: ServerStats {
                multi_level,
                ..stats
            },
            cache_location,
            cache_size,
            max_cache_size,
            use_preprocessor_cache_mode,
            version,
            basedirs,
        })
    }

    /// Print info to stdout in a human-readable format.
    pub fn print(&self, advanced: bool, effective_cache_mode: Option<CacheMode>) {
        let (name_width, stat_width) = self.stats.print(&mut StdoutServerStatsWriter, advanced);
        println!(
            "{:<name_width$} {}",
            "Cache location",
            self.cache_location,
            name_width = name_width
        );
        if let Some(ref ml_stats) = self.stats.multi_level {
            for level in &ml_stats.0 {
                println!(
                    "{:<name_width$} {}",
                    format!("  {}", level.name),
                    level.location,
                    name_width = name_width
                );
            }
        }
        if advanced && let Some(cache_mode) = effective_cache_mode {
            println!(
                "{:<name_width$} {:?}",
                "Effective cache mode",
                cache_mode,
                name_width = name_width
            );
        }
        println!(
            "{:<name_width$} {}",
            "Base directories",
            if self.basedirs.is_empty() {
                "(none)".to_string()
            } else {
                self.basedirs.join(", ")
            },
            name_width = name_width
        );
        if self.cache_location.starts_with("Local disk") {
            println!(
                "{:<name_width$} {}",
                "Use direct/preprocessor mode?",
                if self.use_preprocessor_cache_mode {
                    "yes"
                } else {
                    "no"
                },
                name_width = name_width
            );
        }
        println!(
            "{:<name_width$} {}",
            "Version (client)",
            self.version,
            name_width = name_width
        );
        for &(name, val) in &[
            ("Cache size", &self.cache_size),
            ("Max cache size", &self.max_cache_size),
        ] {
            if let Some(val) = *val {
                let (val, suffix) = match NumberPrefix::binary(val as f64) {
                    NumberPrefix::Standalone(bytes) => (bytes.to_string(), "bytes".to_string()),
                    NumberPrefix::Prefixed(prefix, n) => {
                        (format!("{:.0}", n), format!("{}B", prefix))
                    }
                };
                println!(
                    "{:<name_width$} {:>stat_width$} {}",
                    name,
                    val,
                    suffix,
                    name_width = name_width,
                    stat_width = stat_width
                );
            }
        }
    }
}

enum Frame<R, R1> {
    Body { chunk: Option<R1> },
    Message { message: R },
}

struct Body<R> {
    receiver: mpsc::Receiver<Result<R>>,
}

impl<R> futures::Stream for Body<R> {
    type Item = Result<R>;
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        Pin::new(&mut self.receiver).poll_next(cx)
    }
}

enum Message<R, B> {
    WithBody(R, B),
    WithoutBody(R),
}

impl<R, B> Message<R, B> {
    fn into_inner(self) -> R {
        match self {
            Message::WithBody(r, _) => r,
            Message::WithoutBody(r) => r,
        }
    }
}

struct BincodeCodec;
impl<T> tokio_serde::Serializer<T> for BincodeCodec
where
    T: serde::Serialize,
{
    type Error = Error;

    fn serialize(self: Pin<&mut Self>, item: &T) -> std::result::Result<Bytes, Self::Error> {
        let mut bytes = BytesMut::new();
        bincode::serialize_into((&mut bytes).writer(), item)?;
        Ok(bytes.freeze())
    }
}

impl<T> tokio_serde::Deserializer<T> for BincodeCodec
where
    T: serde::de::DeserializeOwned,
{
    type Error = Error;

    fn deserialize(self: Pin<&mut Self>, buf: &BytesMut) -> std::result::Result<T, Self::Error> {
        let ret = bincode::deserialize(buf)?;
        Ok(ret)
    }
}

/// Implementation of `Stream + Sink` that tokio-proto is expecting
///
/// This type is composed of a few layers:
///
/// * First there's `I`, the I/O object implementing `AsyncRead` and
///   `AsyncWrite`
/// * Next that's framed using the `length_delimited` module in tokio-io giving
///   us a `Sink` and `Stream` of `BytesMut`.
/// * Next that sink/stream is wrapped in `ReadBincode` which will cause the
///   `Stream` implementation to switch from `BytesMut` to `Request` by parsing
///   the bytes  bincode.
/// * Finally that sink/stream is wrapped in `WriteBincode` which will cause the
///   `Sink` implementation to switch from `BytesMut` to `Response` meaning that
///   all `Response` types pushed in will be converted to `BytesMut` and pushed
///   below.
struct SccacheTransport<I: AsyncRead + AsyncWrite + Unpin> {
    inner: Framed<
        futures::stream::ErrInto<
            futures::sink::SinkErrInto<
                tokio_util::codec::Framed<I, LengthDelimitedCodec>,
                Bytes,
                Error,
            >,
            Error,
        >,
        Request,
        Response,
        BincodeCodec,
    >,
}

impl<I: AsyncRead + AsyncWrite + Unpin> Stream for SccacheTransport<I> {
    type Item = Result<Message<Request, Body<()>>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner)
            .poll_next(cx)
            .map(|r| r.map(|s| s.map(Message::WithoutBody)))
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin> Sink<Frame<Response, Response>> for SccacheTransport<I> {
    type Error = Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Frame<Response, Response>) -> Result<()> {
        match item {
            Frame::Message { message } => Pin::new(&mut self.inner).start_send(message),
            Frame::Body { chunk: Some(chunk) } => Pin::new(&mut self.inner).start_send(chunk),
            Frame::Body { chunk: None } => Ok(()),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

struct ShutdownOrInactive {
    rx: mpsc::Receiver<ServerMessage>,
    timeout: Option<Pin<Box<Sleep>>>,
    timeout_dur: Duration,
}

impl Future for ShutdownOrInactive {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            match Pin::new(&mut self.rx).poll_next(cx) {
                Poll::Pending => break,
                // Shutdown received!
                Poll::Ready(Some(ServerMessage::Shutdown)) => return Poll::Ready(()),
                Poll::Ready(Some(ServerMessage::Request)) => {
                    if self.timeout_dur != Duration::new(0, 0) {
                        self.timeout = Some(Box::pin(sleep(self.timeout_dur)));
                    }
                }
                // All services have shut down, in theory this isn't possible...
                Poll::Ready(None) => return Poll::Ready(()),
            }
        }
        match self.timeout {
            None => Poll::Pending,
            Some(ref mut timeout) => timeout.as_mut().poll(cx),
        }
    }
}

/// Helper future which tracks the `ActiveInfo` below. This future will resolve
/// once all instances of `ActiveInfo` have been dropped.
pub(crate) struct WaitUntilZero {
    info: std::sync::Weak<std::sync::Mutex<Info>>,
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct ActiveInfo {
    info: Arc<std::sync::Mutex<Info>>,
}

struct Info {
    waker: Option<Waker>,
}

impl Drop for Info {
    fn drop(&mut self) {
        if let Some(waker) = self.waker.as_ref() {
            waker.wake_by_ref();
        }
    }
}

impl WaitUntilZero {
    #[rustfmt::skip]
    pub(crate) fn new() -> (WaitUntilZero, ActiveInfo) {
        let info = Arc::new(std::sync::Mutex::new(Info { waker: None }));

        (WaitUntilZero { info: Arc::downgrade(&info) }, ActiveInfo { info })
    }
}

impl std::future::Future for WaitUntilZero {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> std::task::Poll<Self::Output> {
        match self.info.upgrade() {
            None => std::task::Poll::Ready(()),
            Some(arc) => {
                let mut info = arc.lock().expect("we can't panic when holding lock");
                info.waker = Some(cx.waker().clone());
                std::task::Poll::Pending
            }
        }
    }
}

#[test]
fn waits_until_zero() {
    let (wait, _active) = WaitUntilZero::new();
    assert_eq!(wait.now_or_never(), None);

    let (wait, active) = WaitUntilZero::new();
    let _active2 = active.clone();
    drop(active);
    assert_eq!(wait.now_or_never(), None);

    let (wait, _) = WaitUntilZero::new();
    assert_eq!(wait.now_or_never(), Some(()));

    let (wait, active) = WaitUntilZero::new();
    let active2 = active.clone();
    drop(active);
    drop(active2);
    assert_eq!(wait.now_or_never(), Some(()));
}

fn fatal_error_message(err: &anyhow::Error) -> String {
    use std::fmt::Write;

    let mut message = "sccache: encountered fatal error\n".to_string();
    let _ = writeln!(message, "sccache: error: {}", err);
    for e in err.chain().skip(1) {
        let _ = writeln!(message, "sccache: caused by: {}", e);
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheStorage;
    use crate::mock_command::{MockChild, MockCommandCreator, exit_status};
    use crate::test::utils::{TestFixture, next_command, next_command_calls};

    #[test]
    fn test_default_max_frame_length_fits_a_cache_entry() {
        // The default has to be above what a cache entry reaches, not a value
        // entries bump into: a frame over the limit kills the connection. Rust
        // rlibs are tens of MB, which the old 8 MiB default did not cover.
        assert!(parse_max_frame_length(None) >= 512 * 1024 * 1024);
    }

    #[test]
    fn test_max_frame_length_from_env_var() {
        assert_eq!(parse_max_frame_length(Some("4096".into())), 4096);
        // Larger than the 4-byte length prefix can describe.
        assert_eq!(
            parse_max_frame_length(Some("999999999999".into())),
            u32::MAX as usize
        );
        // Unparseable values fall back to the default.
        assert_eq!(
            parse_max_frame_length(Some("lots".into())),
            parse_max_frame_length(None)
        );
        assert_eq!(
            parse_max_frame_length(Some(String::new())),
            parse_max_frame_length(None)
        );
    }

    struct StringWriter {
        buffer: String,
    }

    impl StringWriter {
        fn new() -> StringWriter {
            StringWriter {
                buffer: String::new(),
            }
        }

        fn get_output(self) -> String {
            self.buffer
        }
    }

    impl ServerStatsWriter for StringWriter {
        fn write(&mut self, text: &str) {
            self.buffer.push_str(&format!("{}\n", text));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_binding_preserves_live_listener() {
        use std::os::unix::fs::PermissionsExt;

        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("server.sock");
        let lock_path = tempdir.path().join("server.sock.lock");
        let runtime = Runtime::new().unwrap();
        let _guard = runtime.enter();
        let _live = tokio::net::UnixListener::bind(&path).unwrap();

        let error = match bind_unix_listener(&path) {
            Ok(_) => panic!("a live Unix listener must not be replaced"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
        assert_eq!(
            std::fs::metadata(lock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // A socket that was bound but never listened refuses connections like one
    // left behind by a dead server. Dropping a real listener isn't enough on
    // macOS: there is no SOCK_CLOEXEC, so a process spawned concurrently by
    // another test can inherit the fd and keep the socket accepting.
    #[cfg(unix)]
    #[test]
    fn unix_socket_binding_replaces_stale_socket() {
        use socket2::{Domain, SockAddr, Socket, Type};

        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("server.sock");
        let runtime = Runtime::new().unwrap();
        let _guard = runtime.enter();

        let stale = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        stale.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        drop(stale);

        let replacement = bind_unix_listener(&path).unwrap();
        assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
        drop(replacement);
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_binding_keeps_regular_file() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("server.sock");
        std::fs::write(&path, b"not a socket").unwrap();

        assert!(
            bind_unix_listener(&path).is_err(),
            "a regular file at the socket path must not be replaced"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_binding_serializes_concurrent_startup() {
        use std::sync::Arc;
        use std::thread;

        let tempdir = tempfile::tempdir().unwrap();
        let path = Arc::new(tempdir.path().join("server.sock"));

        let spawn = |p: Arc<std::path::PathBuf>| {
            thread::spawn(move || {
                let runtime = Runtime::new().unwrap();
                let _guard = runtime.enter();
                bind_unix_listener(&p)
            })
        };
        let first = spawn(Arc::clone(&path));
        let second = spawn(Arc::clone(&path));

        let first = first.join().unwrap();
        let second = second.join().unwrap();

        let listeners = [&first, &second].iter().filter(|r| r.is_ok()).count();
        assert_eq!(
            listeners, 1,
            "exactly one call may end up with the listener"
        );
        let error = first
            .as_ref()
            .err()
            .or_else(|| second.as_ref().err())
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(std::os::unix::net::UnixStream::connect(&*path).is_ok());
    }

    #[test]
    #[cfg(feature = "dist-client")]
    fn test_dist_status_retries_expired_client_state() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let config = DistClientConfig {
            pool: runtime.handle().clone(),
            scheduler_url: None,
            auth: config::DistAuth::Token {
                token: String::new(),
            },
            cache_dir: PathBuf::new(),
            toolchain_cache_size: 0,
            toolchains: vec![],
            rewrite_includes_only: false,
        };
        let container = DistClientContainer::new_with_state(DistClientState::RetryCreateAt(
            Box::new(config),
            Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
        ));

        let status = runtime.block_on(container.get_status());

        assert!(matches!(status, DistInfo::Disabled(_)));
    }

    #[test]
    fn test_direct_cache_counts_of_clients_are_added_up() {
        let kind = CompilerKind::C(crate::compiler::CCompilerKind::Gcc);
        let mut delta = ServerStats::default();
        delta.direct_cache_hits.increment(&kind, &Language::C);
        delta.direct_cache_misses.increment(&kind, &Language::C);

        let mut stats = delta.clone();
        stats += delta;

        assert_eq!(stats.direct_cache_hits.all(), 2);
        assert_eq!(stats.direct_cache_misses.all(), 2);
    }

    #[test]
    fn test_print_cache_hits_rate_default_server_stats() {
        let stats = ServerStats::default();

        let mut writer = StringWriter::new();
        stats.print(&mut writer, false);

        let output = writer.get_output();

        assert!(output.contains("Cache hits rate                       -"));
        assert!(output.contains("Direct cache hits rate                -"));
    }

    #[test]
    fn test_print_cache_hits_rate_server_stats() {
        let mut cache_hits_counts = BTreeMap::new();
        cache_hits_counts.insert("Rust".to_string(), 100);
        cache_hits_counts.insert("C/C++".to_string(), 200);

        let mut cache_misses_counts = BTreeMap::new();
        cache_misses_counts.insert("Rust".to_string(), 50);
        cache_misses_counts.insert("Cuda".to_string(), 300);

        let stats = ServerStats {
            cache_hits: PerLanguageCount {
                counts: cache_hits_counts,
                ..Default::default()
            },
            cache_misses: PerLanguageCount {
                counts: cache_misses_counts,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut writer = StringWriter::new();
        stats.print(&mut writer, false);

        let output = writer.get_output();

        assert!(output.contains("Cache hits rate                    46.15 %"));
        assert!(output.contains("Direct cache hits rate                 -"));
        assert!(output.contains("Cache hits rate (C/C++)           100.00 %"));
        assert!(output.contains("Cache hits rate (Cuda)              0.00 %"));
        assert!(output.contains("Cache hits rate (Rust)             66.67 %"));
    }

    #[test]
    fn test_print_cache_hits_rate_advanced_server_stats() {
        let mut cache_hits_counts = BTreeMap::new();
        cache_hits_counts.insert("rust".to_string(), 50);
        cache_hits_counts.insert("c/c++ [clang]".to_string(), 30);

        let mut cache_misses_counts = BTreeMap::new();
        cache_misses_counts.insert("rust".to_string(), 100);
        cache_misses_counts.insert("cuda".to_string(), 70);

        let stats = ServerStats {
            cache_hits: PerLanguageCount {
                adv_counts: cache_hits_counts,
                ..Default::default()
            },
            cache_misses: PerLanguageCount {
                adv_counts: cache_misses_counts,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut writer = StringWriter::new();
        stats.print(&mut writer, true);

        let output = writer.get_output();

        assert!(output.contains("Cache hits rate                        -"));
        assert!(output.contains("Direct cache hits rate                 -"));
        assert!(output.contains("Cache hits rate (c/c++ [clang])   100.00 %"));
        assert!(output.contains("Cache hits rate (cuda)              0.00 %"));
        assert!(output.contains("Cache hits rate (rust)             33.33 %"));
    }

    // Test that 2 servers with the same hits will always be printed in the same order.
    // This test will **randomly** (not consistently) fail in case of a regression, due to HashMap iteration behaviour.
    #[test]
    fn test_print_deterministic_hits() {
        // Test a bunch of time to make the test fail often enough
        for _ in 0..5 {
            let mut stats = ServerStats::default();
            stats.dist_compiles.insert("server1".to_string(), 10);
            stats.dist_compiles.insert("server2".to_string(), 10);

            let mut writer = StringWriter::new();
            stats.print(&mut writer, false);

            // Check that the order is deterministic
            let output = writer.get_output();
            let lines: Vec<&str> = output.lines().collect();
            let find_s1 = lines
                .iter()
                .position(|line| line.contains("server1"))
                .unwrap();
            let find_s2 = lines
                .iter()
                .position(|line| line.contains("server2"))
                .unwrap();
            assert!(find_s1 < find_s2);
        }
    }

    #[test]
    fn test_json_stats_sorted() {
        let mut stats = ServerStats::default();
        let clang = CompilerKind::C(crate::compiler::CCompilerKind::Clang);
        for lang in [Language::Cxx, Language::Assembler, Language::C] {
            stats.cache_hits.increment(&clang, &lang);
        }
        stats
            .cache_hits
            .increment(&CompilerKind::Rust, &Language::Rust);
        for reason in ["-o", "-E", "crate-type (bin)", "-"] {
            stats.not_cached.insert(reason.to_string(), 1);
        }
        for server in ["server2", "server1"] {
            stats.dist_compiles.insert(server.to_string(), 1);
        }

        let json = serde_json::to_string(&stats).unwrap();
        assert!(json.contains(
            r#""cache_hits":{"counts":{"Assembler":1,"C/C++":2,"Rust":1},"adv_counts":{"assembler [clang]":1,"c [clang]":1,"c++ [clang]":1,"rust":1}}"#
        ));
        assert!(json.contains(r#""not_cached":{"-":1,"-E":1,"-o":1,"crate-type (bin)":1}"#));
        assert!(json.contains(r#""dist_compiles":{"server1":1,"server2":1}"#));
    }

    const RMETA_NOTIFICATION: &[u8] = b"{\"artifact\":\"/t/libdep.rmeta\",\"emit\":\"metadata\"}\n";
    const OTHER_STDERR: &[u8] = b"{\"artifact\":\"/t/libdep.rlib\",\"emit\":\"link\"}\n";

    type MockCreator = Arc<std::sync::Mutex<MockCommandCreator>>;

    #[test]
    fn storage_handshake_reports_installed_cache_mode() {
        use crate::cache::disk::DiskCache;
        use crate::config::PreprocessorCacheModeConfig;

        let fixture = TestFixture::new();
        let runtime = Runtime::new().unwrap();
        let storage = Arc::new(DiskCache::new(
            fixture.tempdir.path().join("cache-mode"),
            u64::MAX,
            runtime.handle(),
            PreprocessorCacheModeConfig::default(),
            CacheMode::ReadWrite,
            vec![],
        ));
        let client = Client::new_num(1);
        let (tx, _rx) = mpsc::channel(1);
        let (_wait, info) = WaitUntilZero::new();
        let service = SccacheService::<MockCreator>::new(
            DistClientContainer::new_disabled(),
            storage,
            CacheMode::ReadOnly,
            &client,
            runtime.handle().clone(),
            tx,
            info,
        );
        let request: SccacheRequest = Message::WithoutBody(Request::StorageHandshake);
        let response = runtime
            .block_on(Arc::new(service).call(request))
            .unwrap()
            .into_inner();

        let Response::StorageHandshake(handshake) = response else {
            panic!("unexpected response: {response:?}");
        };
        assert_eq!(handshake.cache_mode, CacheMode::ReadOnly);
    }

    fn mock_rustc_cache_miss(creator: &MockCreator, f: &TestFixture) {
        // rustc -vV
        next_command(
            creator,
            Ok(MockChild::new(
                exit_status(0),
                "rustc 1.90.0 (0000000 2026-01-01)\nhost: x86_64-unknown-linux-gnu\n",
                "",
            )),
        );
        // rustc +stable: not a rustup proxy
        next_command(creator, Ok(MockChild::new(exit_status(1), "", "")));
        // rustc --print=sysroot --print=target-libdir
        let sysroot = f.tempdir.path().to_str().unwrap();
        let sysroot_and_target_libdir =
            format!("{sysroot}\n{sysroot}/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        next_command(
            creator,
            Ok(MockChild::new(
                exit_status(0),
                sysroot_and_target_libdir,
                "",
            )),
        );
        mock_rustc_hash_inputs(creator);
        // The compile itself.
        let out_dir = f.tempdir.path().to_path_buf();
        next_command_calls(creator, move |_| {
            std::fs::write(out_dir.join("libdep.rlib"), "rlib")?;
            std::fs::write(out_dir.join("libdep.rmeta"), "rmeta")?;
            Ok(MockChild::new(
                exit_status(0),
                "",
                [RMETA_NOTIFICATION, OTHER_STDERR].concat(),
            ))
        });
    }

    fn mock_rustc_hash_inputs(creator: &MockCreator) {
        // rustc --emit dep-info -o <file>
        next_command_calls(creator, |args| {
            let dep_file = args.iter().skip_while(|a| *a != "-o").nth(1).unwrap();
            std::fs::write(dep_file, "libdep.rlib: lib.rs\nlib.rs:\n")?;
            Ok(MockChild::new(exit_status(0), "", ""))
        });
        // rustc --print file-names
        next_command(
            creator,
            Ok(MockChild::new(exit_status(0), "libdep.rlib\n", "")),
        );
    }

    type MockService = SccacheService<MockCreator>;

    /// A service whose mocked rustc is queued for one cache-miss compile of `dep`,
    /// and then a request for that compile.
    fn rustc_miss_fixture() -> (TestFixture, Runtime, MockService, Compile) {
        use crate::cache::disk::DiskCache;
        use crate::config::PreprocessorCacheModeConfig;

        let _ = env_logger::try_init();
        let f = TestFixture::new();
        let rustc = f.mk_bin("rustc").unwrap();
        // Windows uses bin, everything else uses lib. Just create both.
        std::fs::create_dir(f.tempdir.path().join("lib")).unwrap();
        std::fs::create_dir(f.tempdir.path().join("bin")).unwrap();
        f.touch("lib.rs").unwrap();

        let runtime = Runtime::new().unwrap();
        let storage = Arc::new(DiskCache::new(
            f.tempdir.path().join("cache"),
            u64::MAX,
            runtime.handle(),
            PreprocessorCacheModeConfig::default(),
            CacheMode::ReadWrite,
            vec![],
        ));
        let service = MockService::mock_with_storage(storage, runtime.handle().clone());
        mock_rustc_cache_miss(&service.creator, &f);

        let compile = dep_compile(&f, &rustc);
        (f, runtime, service, compile)
    }

    /// The request for compiling `dep`.
    fn dep_compile(f: &TestFixture, rustc: &std::path::Path) -> Compile {
        Compile {
            exe: rustc.into(),
            cwd: f.tempdir.path().into(),
            args: [
                "--crate-name",
                "dep",
                "lib.rs",
                "--crate-type",
                "lib",
                "--emit=link,metadata",
                "--out-dir",
                f.tempdir.path().to_str().unwrap(),
            ]
            .into_iter()
            .map(Into::into)
            .collect(),
            env_vars: vec![],
        }
    }

    fn compile_body(
        runtime: &Runtime,
        service: &MockService,
        compile: Compile,
    ) -> (Vec<Response>, CompileFinished) {
        let (resp, body) = match runtime.block_on(service.handle_compile(compile)).unwrap() {
            Message::WithBody(Response::Compile(resp), body) => (resp, body),
            other => panic!("unexpected response: {:?}", other.into_inner()),
        };
        assert!(matches!(resp, CompileResponse::CompileStarted));

        let mut body = runtime.block_on(body.try_collect::<Vec<_>>()).unwrap();
        let finished = match body.pop() {
            Some(Response::CompileFinished(finished)) => finished,
            other => panic!("body must end with CompileFinished, got {other:?}"),
        };
        (body, finished)
    }

    fn connect_ipc_storage(
        runtime: &Runtime,
        storage: Arc<dyn Storage>,
    ) -> (
        crate::cache::IpcStorage,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = crate::net::SocketAddr::Net(listener.local_addr().unwrap());
        let service = MockService::mock_with_storage(storage, runtime.handle().clone());
        let server = runtime.spawn(async move {
            let (socket, _) = listener.accept().await?;
            service.bind(socket).await
        });
        let connection = crate::client::connect_to_server(&addr).unwrap();
        let storage = crate::cache::ipc_storage::IpcStorage::connect(connection).unwrap();
        (storage, server)
    }

    #[test_case::test_case(Err(anyhow!("backend read failed")), true; "backend_error")]
    #[test_case::test_case(Ok(Some(bytes::Bytes::from_static(b"not a zip"))), true; "invalid_archive")]
    #[test_case::test_case(Ok(None), false; "normal_miss")]
    fn ipc_lookup_outcomes_reach_service_stats(
        lookup: Result<Option<bytes::Bytes>>,
        read_error: bool,
    ) {
        use crate::test::mock_storage::MockStorage;

        let (_f, runtime, mut service, compile) = rustc_miss_fixture();
        let backend = Arc::new(MockStorage::new(None, false));
        backend.next_get_raw(lookup);
        let (storage, server) = connect_ipc_storage(&runtime, backend);
        service.storage = Arc::new(storage);

        let (response, finished, _) = runtime
            .block_on(service.compile_direct(compile, &mut Vec::new()))
            .unwrap();
        assert!(matches!(response, CompileResponse::CompileStarted));
        assert_eq!(finished.unwrap().retcode, Some(0));
        assert_eq!(service.creator.lock().unwrap().children.len(), 0);
        let stats = runtime.block_on(service.take_stats());
        assert_eq!(stats.cache_read_errors, u64::from(read_error));
        assert_eq!(stats.cache_errors.all(), u64::from(read_error));
        assert_eq!(stats.cache_misses.all(), 1);
        assert_eq!(stats.compilations, 1);
        assert_eq!(stats.requests_executed, 1);
        assert_eq!(stats.cache_timeouts, 0);
        assert_eq!(stats.cache_hits.all(), 0);
        assert_eq!(stats.compile_fails, 0);

        drop(service);
        runtime.block_on(server).unwrap().unwrap();
    }

    #[test]
    fn ipc_invalid_raw_archive_error_identifies_key() {
        let runtime = Runtime::new().unwrap();
        let backend = Arc::new(crate::test::mock_storage::MockStorage::new(None, false));
        backend.next_get_raw(Ok(Some(bytes::Bytes::from_static(b"not a zip"))));
        let (storage, server) = connect_ipc_storage(&runtime, backend);

        let key = "0123456789abcdef";
        let error = runtime.block_on(storage.get(key)).err().unwrap();
        assert!(error.to_string().contains(key), "{error:#}");
        assert!(error.downcast_ref::<zip::result::ZipError>().is_some());

        drop(storage);
        runtime.block_on(server).unwrap().unwrap();
    }

    #[test]
    fn ipc_disk_lookup_preserves_hits_misses_and_archive_errors() {
        use crate::cache::{Cache, CacheWrite, GetPathResult};

        let (_f, runtime, service, _compile) = rustc_miss_fixture();
        let (storage, server) = connect_ipc_storage(&runtime, service.storage.clone());
        let key = "0123456789abcdef";
        assert!(matches!(
            runtime.block_on(storage.get(key)).unwrap(),
            Cache::Miss
        ));

        let mut entry = CacheWrite::new();
        entry.put_stdout(b"cached output").unwrap();
        runtime.block_on(service.storage.put(key, entry)).unwrap();
        match runtime.block_on(storage.get(key)).unwrap() {
            Cache::Hit(mut entry) => assert_eq!(entry.get_stdout(), b"cached output"),
            _ => panic!("expected a cache hit"),
        }

        runtime
            .block_on(
                service
                    .storage
                    .put_raw(key, bytes::Bytes::from_static(b"not a zip")),
            )
            .unwrap();
        let GetPathResult::Found(path) = runtime.block_on(service.storage.get_path(key)).unwrap()
        else {
            panic!("expected a cached archive path");
        };
        let error = runtime.block_on(storage.get(key)).err().unwrap();
        assert!(format!("{error:#}").contains(path.to_str().unwrap()));
        assert!(error.downcast_ref::<zip::result::ZipError>().is_some());

        drop(storage);
        runtime.block_on(server).unwrap().unwrap();
    }

    #[test_case::test_case(true; "initialization_error")]
    #[test_case::test_case(false; "normal_miss")]
    fn ipc_disk_path_lookup_outcomes_reach_service_stats(initialization_error: bool) {
        let (f, runtime, mut service, compile) = rustc_miss_fixture();
        if initialization_error {
            std::fs::write(f.tempdir.path().join("cache"), b"not a directory").unwrap();
        }
        let (storage, server) = connect_ipc_storage(&runtime, service.storage.clone());
        service.storage = Arc::new(storage);

        let (response, finished, _) = runtime
            .block_on(service.compile_direct(compile, &mut Vec::new()))
            .unwrap();
        assert!(matches!(response, CompileResponse::CompileStarted));
        assert_eq!(finished.unwrap().retcode, Some(0));
        assert_eq!(
            std::fs::read(f.tempdir.path().join("libdep.rlib")).unwrap(),
            b"rlib"
        );
        let stats = runtime.block_on(service.take_stats());
        assert_eq!(stats.cache_read_errors, u64::from(initialization_error));
        assert_eq!(stats.cache_errors.all(), u64::from(initialization_error));
        assert_eq!(stats.cache_misses.all(), 1);
        assert_eq!(stats.cache_hits.all(), 0);
        assert_eq!(stats.cache_timeouts, 0);
        assert_eq!(stats.compile_fails, 0);
        assert_eq!(stats.cache_writes, u64::from(!initialization_error));
        assert_eq!(stats.cache_write_errors, u64::from(initialization_error));

        drop(service);
        runtime.block_on(server).unwrap().unwrap();
    }

    #[test_case::test_case(true, false; "daemon_read_error")]
    #[test_case::test_case(false, false; "daemon_normal_miss")]
    #[test_case::test_case(true, true; "client_side_read_error")]
    #[test_case::test_case(false, true; "client_side_normal_miss")]
    fn cache_lookup_outcomes_preserve_service_stats(read_error: bool, client_side: bool) {
        use crate::cache::Cache;
        use crate::test::mock_storage::MockStorage;

        let (f, runtime, mut service, compile) = rustc_miss_fixture();
        let storage = Arc::new(MockStorage::new(None, false));
        storage.next_get(if read_error {
            Err(anyhow!("cache lookup failed"))
        } else {
            Ok(Cache::Miss)
        });
        service.storage = storage;

        let (finished, stats) = if client_side {
            let (response, finished, _) = runtime
                .block_on(service.compile_direct(compile, &mut Vec::new()))
                .unwrap();
            assert!(matches!(response, CompileResponse::CompileStarted));
            (
                finished.expect("compile started"),
                runtime.block_on(service.take_stats()),
            )
        } else {
            let (_, finished) = compile_body(&runtime, &service, compile);
            (
                finished,
                runtime.block_on(service.get_info()).unwrap().stats,
            )
        };

        assert_eq!(finished.retcode, Some(0));
        assert_eq!(
            std::fs::read(f.tempdir.path().join("libdep.rlib")).unwrap(),
            b"rlib"
        );
        assert_eq!(service.creator.lock().unwrap().children.len(), 0);
        assert_eq!(stats.requests_executed, 1);
        assert_eq!(stats.cache_read_errors, u64::from(read_error));
        assert_eq!(stats.cache_errors.all(), u64::from(read_error));
        assert_eq!(
            stats.cache_errors.get("Rust").copied().unwrap_or(0),
            u64::from(read_error)
        );
        assert_eq!(stats.cache_misses.all(), 1);
        assert_eq!(stats.cache_misses.get("Rust"), Some(&1));
        assert_eq!(stats.compilations, 1);
        assert_eq!(stats.cache_hits.all(), 0);
        assert_eq!(stats.cache_timeouts, 0);
        assert_eq!(stats.compile_fails, 0);
        assert_eq!(stats.cache_writes, 1);
        assert_eq!(stats.cache_write_errors, 0);
    }

    #[test]
    fn records_non_cacheable_crate_type_detail_in_existing_stats_map() {
        let mut stats = ServerStats::default();
        stats.record_not_cacheable("crate-type", Some("bin"));
        stats.record_not_cacheable("crate-type", Some("proc-macro"));
        stats.record_not_cacheable("crate-type", Some(NO_CRATE_TYPE_PASSED));
        stats.record_not_cacheable("missing input", None);

        assert_eq!(stats.requests_not_cacheable, 4);
        assert_eq!(stats.not_cached.get("crate-type (bin)"), Some(&1));
        assert_eq!(stats.not_cached.get("crate-type (proc-macro)"), Some(&1));
        assert_eq!(stats.not_cached.get("crate-type"), Some(&1));
        assert_eq!(stats.not_cached.get("missing input"), Some(&1));
    }

    #[test]
    fn unknown_crate_type_values_share_one_stats_key() {
        let mut stats = ServerStats::default();
        for i in 0..1000 {
            stats.record_not_cacheable("crate-type", Some(&format!("made-up-{i}")));
        }
        stats.record_not_cacheable("crate-type", Some("bin,made-up-x"));
        stats.record_not_cacheable("crate-type", Some("bin,proc-macro"));

        assert_eq!(stats.requests_not_cacheable, 1002);
        assert_eq!(stats.not_cached.get("crate-type (unknown)"), Some(&1001));
        assert_eq!(
            stats.not_cached.get("crate-type (bin,proc-macro)"),
            Some(&1)
        );
        assert_eq!(stats.not_cached.len(), 2);
    }

    #[test]
    fn daemon_mode_rmeta_notification_delivery_on_rustc_miss() {
        let (_f, runtime, service, compile) = rustc_miss_fixture();

        let (before_finished, finished) = compile_body(&runtime, &service, compile);

        assert_eq!(Some(0), finished.retcode);
        assert!(
            matches!(
                before_finished.as_slice(),
                [Response::ArtifactNotification(chunk)] if chunk == RMETA_NOTIFICATION
            ),
            "delivered while the compiler runs: {before_finished:?}"
        );
        // The daemon leaves rustc's stderr intact.
        // Client will dedup stderr if already forwarded.
        assert_eq!(
            [RMETA_NOTIFICATION, OTHER_STDERR].concat(),
            finished.stderr,
            "stderr delivered with CompileFinished"
        );
        assert_eq!(0, service.creator.lock().unwrap().children.len());
    }

    #[test]
    fn client_side_mode_rmeta_notification_delivery_on_rustc_miss() {
        let (_f, runtime, service, compile) = rustc_miss_fixture();

        let mut stderr = Vec::new();
        let (resp, finished, forwarded) = runtime
            .block_on(service.compile_direct(compile, &mut stderr))
            .unwrap();
        let finished = finished.expect("compile started");

        assert!(matches!(resp, CompileResponse::CompileStarted));
        assert_eq!(Some(0), finished.retcode);
        assert!(forwarded);
        assert_eq!(
            RMETA_NOTIFICATION,
            stderr.as_slice(),
            "forwarded while the compiler runs"
        );
        // The caller drops the copy in `CompileFinished`.
        assert_eq!(
            [RMETA_NOTIFICATION, OTHER_STDERR].concat(),
            finished.stderr,
            "stderr delivered with CompileFinished"
        );
        assert_eq!(0, service.creator.lock().unwrap().children.len());
    }

    #[test]
    fn test_fatal_error_message_does_not_repeat_the_error() {
        let err = anyhow::anyhow!("inner").context("outer");
        assert_eq!(
            fatal_error_message(&err),
            "sccache: encountered fatal error\n\
             sccache: error: outer\n\
             sccache: caused by: inner\n"
        );
    }
}
