// Copyright 2026 Mozilla Foundation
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

//! An OpenDAL service for the master behind Redis Sentinel.
//!
//! OpenDAL's own Redis service is bound to one address, so it can't follow a
//! failover. Here every new connection asks the sentinels for the master, and
//! a pooled connection is only reused while its node still is the master.
//! `+switch-master` retires those connections at once; `ROLE` still covers a
//! failover the subscription did not see.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use asyncband::pool::bounded::{Pool, PoolConfig};
use asyncband::pool::{ManageObject, ObjectStatus};
use bytes::Bytes;
use futures::StreamExt;
use opendal::raw::{
    OpCopy, OpCreateDir, OpList, OpPresign, OpRead, OpRename, OpStat, OpWrite, RpCreateDir,
    RpPresign, RpRead, RpRename, RpStat, Service, ServiceInfo, build_abs_path, normalize_root, oio,
};
use opendal::{
    Buffer, BytesRange, Capability, Error, ErrorKind, Metadata, MetadataBuilder, OperationContext,
};
use redis::aio::{MultiplexedConnection, PubSub};
use redis::sentinel::{SentinelClient, SentinelNodeConnectionInfo, SentinelServerType};
use redis::{
    Cmd, ConnectionAddr, ConnectionInfo, FromRedisValue, IntoConnectionInfo, RedisConnectionInfo,
    RedisError, RedisResult, Role,
};
use tokio::task::JoinSet;
use url::{Host, Url};

use crate::config::RedisCacheConfig;
use crate::errors::*;

pub(super) const SCHEME: &str = "redis-sentinel://";
const DEFAULT_SENTINEL_PORT: u16 = 26379;

// The pool and both values are what OpenDAL's own Redis service uses.
const POOL_SIZE: usize = 10;
const POOL_TIMEOUT: Duration = Duration::from_secs(10);

// Limits for the connection to the master. An entry can be large, so replies
// get more than the redis crate's default of 500 ms, but less than
// `POOL_TIMEOUT`. `io_timeout_secs` replaces `RESPONSE_TIMEOUT`.
// `SentinelClient` has no such setting: its own connections, to the sentinels
// and for the `ROLE` check during the lookup, keep the defaults of the crate
// (1 s to connect, 500 ms to answer).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

// For the `ROLE` check of a pooled connection. A master that lost its power or
// its network keeps its connections open, so each of them costs this much. A
// full pool of them has to be given up on within `POOL_TIMEOUT`.
const ROLE_TIMEOUT: Duration = Duration::from_millis(500);

// A sentinel publishes this the moment it learns of a failover. The other
// sentinels can learn of it a few seconds later, and the old master answers
// `ROLE` as master for even longer.
const SWITCH_CHANNEL: &str = "+switch-master";
// A lost subscription is retried, first after 1 s, then doubling up to 30 s.
const SUBSCRIBE_RETRY_MIN: Duration = Duration::from_secs(1);
const SUBSCRIBE_RETRY_MAX: Duration = Duration::from_secs(30);
// The subscription only reads, so it would wait forever on a connection that
// died without a FIN or RST: the sentinel's host lost power, or a NAT forgot
// the idle connection. 60 s stays below the 4 to 6 minutes after which common
// cloud load balancers and NATs do that.
const SUBSCRIBE_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const SUBSCRIBE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Parse `redis-sentinel://host1[:port1][,host2[:port2],...]/master_name`.
///
/// The errors don't repeat the URL, it can hold a password put there by mistake.
fn parse_url(url: &str) -> Result<(Vec<ConnectionAddr>, String)> {
    let rest = url
        .strip_prefix(SCHEME)
        .with_context(|| format!("a Sentinel endpoint starts with `{SCHEME}`"))?;
    if rest.contains('@') {
        bail!("credentials are not supported in a Sentinel endpoint, use the dedicated settings");
    }
    let (nodes, master_name) = rest.split_once('/').unwrap_or((rest, ""));
    if master_name.is_empty() || master_name.contains(['/', '?', '#']) {
        bail!("a Sentinel endpoint ends with `/` and the name of the master");
    }
    let nodes = nodes
        .split(',')
        .enumerate()
        .map(|(i, node)| parse_node(node).with_context(|| format!("invalid sentinel #{}", i + 1)))
        .collect::<Result<_>>()?;
    Ok((nodes, master_name.to_owned()))
}

fn parse_node(node: &str) -> Result<ConnectionAddr> {
    if node.contains(['?', '#']) {
        bail!("expected `host` or `host:port`");
    }
    let url = Url::parse(&format!("redis://{node}"))?;
    let host = match url.host().context("missing host")? {
        // `Url::host_str` keeps the brackets, which the resolver doesn't accept.
        Host::Ipv6(ip) => ip.to_string(),
        host => host.to_string(),
    };
    Ok(ConnectionAddr::Tcp(
        host,
        url.port().unwrap_or(DEFAULT_SENTINEL_PORT),
    ))
}

pub(super) struct SentinelBuilder {
    masters: MasterConnections,
    key_prefix: String,
    ttl: u64,
}

// `opendal::Builder` requires `Default`. `build` refuses it: it has no sentinels.
impl Default for SentinelBuilder {
    fn default() -> Self {
        Self {
            masters: MasterConnections {
                sentinels: Vec::new(),
                master_name: String::new(),
                master: SentinelNodeConnectionInfo::default(),
                switches: SwitchState::new(),
                response_timeout: RESPONSE_TIMEOUT,
                listeners: OnceLock::new(),
            },
            key_prefix: String::new(),
            ttl: 0,
        }
    }
}

impl SentinelBuilder {
    pub(super) fn new(url: &str, config: &RedisCacheConfig) -> Result<Self> {
        let (sentinels, master_name) = parse_url(url)?;
        let sentinel = connection_settings(
            config.sentinel_username.as_deref(),
            config.sentinel_password.as_deref(),
        );
        let sentinels = sentinels
            .into_iter()
            .map(|address| {
                let info = address.into_connection_info()?;
                Ok(info.set_redis_settings(sentinel.clone()))
            })
            .collect::<RedisResult<_>>()?;
        let master = connection_settings(config.username.as_deref(), config.password.as_deref())
            .set_db(config.db.into());
        let response_timeout = config
            .io_timeout_secs
            .map(|seconds| Duration::from_secs(seconds.get()))
            .unwrap_or(RESPONSE_TIMEOUT);
        Ok(Self {
            masters: MasterConnections {
                sentinels,
                master_name,
                master: SentinelNodeConnectionInfo::default().set_redis_connection_info(master),
                switches: SwitchState::new(),
                response_timeout,
                listeners: OnceLock::new(),
            },
            key_prefix: config.key_prefix.clone(),
            ttl: config.ttl,
        })
    }
}

fn connection_settings(username: Option<&str>, password: Option<&str>) -> RedisConnectionInfo {
    let mut settings = RedisConnectionInfo::default();
    if let Some(username) = username.filter(|s| !s.is_empty()) {
        settings = settings.set_username(username);
    }
    if let Some(password) = password.filter(|s| !s.is_empty()) {
        settings = settings.set_password(password);
    }
    settings
}

impl opendal::Builder for SentinelBuilder {
    type Config = ();

    fn build(self) -> opendal::Result<impl Service> {
        if self.masters.master_name.is_empty() || self.masters.sentinels.is_empty() {
            return Err(Error::new(
                ErrorKind::ConfigInvalid,
                "a Sentinel endpoint is required",
            ));
        }
        let root = normalize_root(&self.key_prefix);
        Ok(SentinelService {
            info: ServiceInfo::new("redis", &root, &self.masters.master_name),
            root,
            ttl: self.ttl,
            pool: Pool::new(PoolConfig::new(POOL_SIZE), self.masters),
        })
    }
}

/// Opens the connections to whichever node is the master.
struct MasterConnections {
    sentinels: Vec<ConnectionInfo>,
    master_name: String,
    master: SentinelNodeConnectionInfo,
    switches: Arc<SwitchState>,
    response_timeout: Duration,
    // Dropping the set aborts the listeners.
    listeners: OnceLock<JoinSet<()>>,
}

/// A connection, and the generation the master was looked up in.
struct MasterLink {
    connection: MultiplexedConnection,
    generation: u64,
}

/// What the listeners tell the pool.
///
/// They hold this and not the pool, so they don't keep it alive.
struct SwitchState {
    /// Raised by every switch. A connection of an older generation is dropped.
    generation: AtomicU64,
    /// The sentinel that announced the last switch.
    announcer: Mutex<Option<usize>>,
}

impl SwitchState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            generation: AtomicU64::new(0),
            announcer: Mutex::new(None),
        })
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn announcer(&self) -> Option<usize> {
        *self.announcer.lock().unwrap()
    }

    fn note_switch(&self, sentinel: usize) {
        *self.announcer.lock().unwrap() = Some(sentinel);
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// A new subscription does not tell of the switches before it.
    fn note_subscribed(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }
}

impl MasterConnections {
    fn ensure_listeners(&self) {
        // `build` can run outside a runtime; the first checkout cannot.
        self.listeners.get_or_init(|| {
            let mut listeners = JoinSet::new();
            for (index, info) in self.sentinels.iter().cloned().enumerate() {
                listeners.spawn(listen_for_switch(
                    index,
                    info,
                    self.master_name.clone(),
                    Arc::clone(&self.switches),
                ));
            }
            listeners
        });
    }

    fn sentinels_in_ask_order(&self) -> Vec<ConnectionInfo> {
        let mut sentinels = self.sentinels.clone();
        // The others may still name the old master.
        if let Some(index) = self.switches.announcer()
            && index < sentinels.len()
        {
            let announced = sentinels.remove(index);
            sentinels.insert(0, announced);
        }
        sentinels
    }
}

impl ManageObject for MasterConnections {
    type Object = MasterLink;
    type Error = RedisError;

    async fn create(&self) -> RedisResult<MasterLink> {
        self.ensure_listeners();
        let config = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(Some(CONNECT_TIMEOUT))
            .set_response_timeout(Some(self.response_timeout));
        // The pool does not check a new connection with `is_recyclable`, so a
        // switch during the lookup is handled here, by looking it up again.
        // `POOL_TIMEOUT` bounds the loop.
        loop {
            let generation = self.switches.generation();
            let mut client = SentinelClient::build(
                self.sentinels_in_ask_order(),
                self.master_name.clone(),
                Some(self.master.clone()),
                SentinelServerType::Master,
            )?;
            let connection = client.get_async_connection_with_config(&config).await?;
            if self.switches.generation() == generation {
                return Ok(MasterLink {
                    connection,
                    generation,
                });
            }
        }
    }

    async fn is_recyclable(
        &self,
        connection: &mut MasterLink,
        _: &ObjectStatus,
    ) -> RedisResult<()> {
        // The old master would still answer `ROLE` as master.
        if connection.generation < self.switches.generation() {
            return Err((redis::ErrorKind::Client, "the sentinel reported a failover").into());
        }
        // `PING` isn't enough: a master that was demoted still answers it, but
        // it is now a read-only replica.
        connection.connection.set_response_timeout(ROLE_TIMEOUT);
        let role = redis::cmd("ROLE")
            .query_async(&mut connection.connection)
            .await;
        connection
            .connection
            .set_response_timeout(self.response_timeout);
        match role? {
            Role::Primary { .. } => Ok(()),
            _ => Err((
                redis::ErrorKind::Client,
                "the node isn't the master anymore",
            )
                .into()),
        }
    }
}

async fn listen_for_switch(
    index: usize,
    info: ConnectionInfo,
    master_name: String,
    switches: Arc<SwitchState>,
) {
    let mut delay = SUBSCRIBE_RETRY_MIN;
    loop {
        match open_subscription(&info).await {
            Ok(mut pubsub) => {
                switches.note_subscribed();
                delay = SUBSCRIBE_RETRY_MIN;
                read_switches(&mut pubsub, index, &master_name, &switches).await;
                debug!("redis sentinel subscription ended, retrying in {delay:?}");
            }
            Err(err) => {
                debug!("redis sentinel subscription failed, retrying in {delay:?}: {err}");
            }
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(SUBSCRIBE_RETRY_MAX);
    }
}

fn subscription_info(info: &ConnectionInfo) -> ConnectionInfo {
    let keepalive = redis::io::tcp::socket2::TcpKeepalive::new()
        .with_time(SUBSCRIBE_KEEPALIVE_TIME)
        .with_interval(SUBSCRIBE_KEEPALIVE_INTERVAL);
    info.clone()
        .set_tcp_settings(redis::io::tcp::TcpSettings::default().set_keepalive(keepalive))
}

async fn open_subscription(info: &ConnectionInfo) -> RedisResult<PubSub> {
    let client = redis::Client::open(subscription_info(info))?;
    let subscribe = async {
        let mut pubsub = client.get_async_pubsub().await?;
        pubsub.subscribe(SWITCH_CHANNEL).await?;
        Ok(pubsub)
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, subscribe).await {
        Ok(result) => result,
        Err(_) => Err((redis::ErrorKind::Io, "sentinel subscription timed out").into()),
    }
}

async fn read_switches(
    pubsub: &mut PubSub,
    index: usize,
    master_name: &str,
    switches: &SwitchState,
) {
    let mut messages = pubsub.on_message();
    while let Some(msg) = messages.next().await {
        note_message(index, master_name, msg, switches);
    }
}

fn note_message(index: usize, master_name: &str, msg: redis::Msg, switches: &SwitchState) {
    let Ok(payload) = msg.get_payload::<String>() else {
        return;
    };
    // The channel carries every master this sentinel watches.
    if payload.split_whitespace().next() == Some(master_name) {
        switches.note_switch(index);
    }
}

#[derive(Clone)]
struct SentinelService {
    info: ServiceInfo,
    root: String,
    ttl: u64,
    pool: Arc<Pool<MasterConnections>>,
}

impl fmt::Debug for SentinelService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentinelService")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl SentinelService {
    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> opendal::Result<T> {
        let mut connection = tokio::time::timeout(POOL_TIMEOUT, self.pool.get())
            .await
            .map_err(|_| {
                Error::new(ErrorKind::Unexpected, "connection request: timeout").set_temporary()
            })?
            .map_err(redis_error)?;
        cmd.query_async(&mut connection.connection)
            .await
            .map_err(redis_error)
    }
}

fn redis_error(err: RedisError) -> Error {
    Error::new(ErrorKind::Unexpected, err.category())
        .set_source(err)
        .set_temporary()
}

fn unsupported() -> Error {
    Error::new(ErrorKind::Unsupported, "operation is not supported")
}

/// The cache only reads and writes whole entries.
impl Service for SentinelService {
    type Reader = oio::StreamReader<SentinelReader>;
    type Writer = SentinelWriter;
    type Lister = ();
    type Deleter = ();
    type Copier = ();
    type Composer = ();

    fn info(&self) -> ServiceInfo {
        self.info.clone()
    }

    fn capability(&self) -> Capability {
        Capability {
            read: true,
            write: true,
            write_can_empty: true,
            shared: true,
            ..Default::default()
        }
    }

    fn read(&self, _: &OperationContext, path: &str, _: OpRead) -> opendal::Result<Self::Reader> {
        Ok(oio::StreamReader::new(SentinelReader {
            service: self.clone(),
            key: build_abs_path(&self.root, path),
        }))
    }

    fn write(&self, _: &OperationContext, path: &str, _: OpWrite) -> opendal::Result<Self::Writer> {
        Ok(SentinelWriter {
            service: self.clone(),
            key: build_abs_path(&self.root, path),
            buffer: oio::QueueBuf::new(),
        })
    }

    async fn stat(&self, _: &OperationContext, _: &str, _: OpStat) -> opendal::Result<RpStat> {
        Err(unsupported())
    }

    async fn create_dir(
        &self,
        _: &OperationContext,
        _: &str,
        _: OpCreateDir,
    ) -> opendal::Result<RpCreateDir> {
        Err(unsupported())
    }

    fn delete(&self, _: &OperationContext) -> opendal::Result<Self::Deleter> {
        Err(unsupported())
    }

    fn list(&self, _: &OperationContext, _: &str, _: OpList) -> opendal::Result<Self::Lister> {
        Err(unsupported())
    }

    fn copy(
        &self,
        _: &OperationContext,
        _: &str,
        _: &str,
        _: OpCopy,
    ) -> opendal::Result<Self::Copier> {
        Err(unsupported())
    }

    async fn rename(
        &self,
        _: &OperationContext,
        _: &str,
        _: &str,
        _: OpRename,
    ) -> opendal::Result<RpRename> {
        Err(unsupported())
    }

    async fn presign(
        &self,
        _: &OperationContext,
        _: &str,
        _: OpPresign,
    ) -> opendal::Result<RpPresign> {
        Err(unsupported())
    }
}

struct SentinelReader {
    service: SentinelService,
    key: String,
}

impl oio::StreamRead for SentinelReader {
    async fn open(
        &self,
        range: BytesRange,
    ) -> opendal::Result<(RpRead, Box<dyn oio::ReadStreamDyn>)> {
        let value: Option<Bytes> = self.service.query(redis::cmd("GET").arg(&self.key)).await?;
        let value =
            value.ok_or_else(|| Error::new(ErrorKind::NotFound, "key not found in redis"))?;
        let metadata = MetadataBuilder::file(value.len() as u64).build();
        let content = value.slice(range.to_content_range(value.len())?);
        Ok((RpRead::new(metadata), Box::new(Buffer::from(content))))
    }
}

struct SentinelWriter {
    service: SentinelService,
    key: String,
    buffer: oio::QueueBuf,
}

impl oio::Write for SentinelWriter {
    async fn write(&mut self, bs: Buffer) -> opendal::Result<()> {
        self.buffer.push(bs);
        Ok(())
    }

    async fn close(&mut self) -> opendal::Result<Metadata> {
        let value = self.buffer.clone().collect().to_bytes();
        let mut cmd = redis::cmd("SET");
        cmd.arg(&self.key).arg(&value[..]);
        if self.service.ttl != 0 {
            cmd.arg("EX").arg(self.service.ttl);
        }
        self.service.query::<()>(&cmd).await?;
        Ok(MetadataBuilder::file(value.len() as u64).build())
    }

    async fn abort(&mut self) -> opendal::Result<()> {
        self.buffer.clear();
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use std::net::SocketAddr;
    use std::num::NonZeroU64;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use opendal::Operator;
    use opendal_layer_logging::LoggingLayer;
    use test_case::test_case;
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Lines};
    use tokio::net::TcpListener;
    use tokio::sync::{Notify, mpsc};

    use super::*;

    /// The address of the node that is the master, for all the nodes of a test.
    type Master = Arc<Mutex<Option<SocketAddr>>>;

    /// A fake Redis node, or sentinel, that remembers the commands it got.
    struct Node {
        address: SocketAddr,
        commands: Arc<Mutex<Vec<String>>>,
        /// How long the node waits before it writes a reply.
        reply_delay: Arc<Mutex<Duration>>,
        /// When set, the node never answers `ROLE`: a master that has gone
        /// silent while its connections stay open.
        role_silent: Arc<Mutex<bool>>,
        /// When set, the node answers `ROLE` with an error.
        role_error: Arc<Mutex<bool>>,
        /// When set, `ROLE` answers `master` even after this node was demoted.
        role_master: Arc<Mutex<bool>>,
        /// When set, `SET` succeeds even after this node was demoted.
        accept_writes: Arc<Mutex<bool>>,
        /// A sentinel reports this address instead of the shared master.
        pinned_master: Arc<Mutex<Option<SocketAddr>>>,
        /// `SUBSCRIBE` is answered with an error.
        refuse_subscribe: Arc<Mutex<bool>>,
        subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>>,
        subscriber_count: Arc<AtomicUsize>,
        /// Connections on this node that have run `SET`, one per connection.
        set_connections: Arc<AtomicUsize>,
        /// Command prefixes whose reply is held until `release_holds`.
        /// The reply is built when the command arrives.
        held: Arc<Mutex<Vec<String>>>,
        hold_notify: Arc<Notify>,
    }

    impl Node {
        async fn start(address: &str, is_sentinel: bool, master: &Master) -> std::io::Result<Self> {
            let listener = TcpListener::bind(address).await?;
            let node = Node {
                address: listener.local_addr()?,
                commands: Arc::default(),
                reply_delay: Arc::default(),
                role_silent: Arc::default(),
                role_error: Arc::default(),
                role_master: Arc::default(),
                accept_writes: Arc::default(),
                pinned_master: Arc::default(),
                refuse_subscribe: Arc::default(),
                subscribers: Arc::default(),
                subscriber_count: Arc::default(),
                set_connections: Arc::default(),
                held: Arc::default(),
                hold_notify: Arc::new(Notify::new()),
            };
            let shared = ConnShared {
                is_sentinel,
                address: node.address,
                commands: Arc::clone(&node.commands),
                master: Arc::clone(master),
                reply_delay: Arc::clone(&node.reply_delay),
                role_silent: Arc::clone(&node.role_silent),
                role_error: Arc::clone(&node.role_error),
                role_master: Arc::clone(&node.role_master),
                accept_writes: Arc::clone(&node.accept_writes),
                pinned_master: Arc::clone(&node.pinned_master),
                refuse_subscribe: Arc::clone(&node.refuse_subscribe),
                subscribers: Arc::clone(&node.subscribers),
                subscriber_count: Arc::clone(&node.subscriber_count),
                set_connections: Arc::clone(&node.set_connections),
                held: Arc::clone(&node.held),
                hold_notify: Arc::clone(&node.hold_notify),
            };
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let shared = shared.clone();
                    tokio::spawn(async move {
                        serve_client(stream, shared).await;
                    });
                }
            });
            Ok(node)
        }

        async fn redis(master: &Master) -> Self {
            Self::start("127.0.0.1:0", false, master).await.unwrap()
        }

        async fn sentinel(master: &Master) -> Self {
            Self::start("127.0.0.1:0", true, master).await.unwrap()
        }

        fn received(&self, command: &str) -> bool {
            self.commands.lock().unwrap().iter().any(|c| c == command)
        }

        fn received_prefix(&self, prefix: &str) -> bool {
            self.commands
                .lock()
                .unwrap()
                .iter()
                .any(|command| command.starts_with(prefix))
        }

        fn command_count(&self, prefix: &str) -> usize {
            self.commands
                .lock()
                .unwrap()
                .iter()
                .filter(|command| command.starts_with(prefix))
                .count()
        }

        fn set_commands(&self) -> Vec<String> {
            self.commands
                .lock()
                .unwrap()
                .iter()
                .filter(|command| command.starts_with("SET"))
                .cloned()
                .collect()
        }

        fn subscriber_count(&self) -> usize {
            self.subscriber_count.load(Ordering::SeqCst)
        }

        fn set_connections(&self) -> usize {
            self.set_connections.load(Ordering::SeqCst)
        }

        fn hold(&self, prefix: &str) {
            self.held.lock().unwrap().push(prefix.to_owned());
        }

        fn release_holds(&self) {
            self.held.lock().unwrap().clear();
            self.hold_notify.notify_waiters();
        }

        fn publish(&self, payload: &str) {
            let frame = format!(
                "*3\r\n$7\r\nmessage\r\n${}\r\n{SWITCH_CHANNEL}\r\n${}\r\n{payload}\r\n",
                SWITCH_CHANNEL.len(),
                payload.len()
            );
            self.subscribers
                .lock()
                .unwrap()
                .retain(|sender| sender.send(frame.clone()).is_ok());
        }

        fn disconnect_subscribers(&self) {
            self.subscribers.lock().unwrap().clear();
        }
    }

    #[derive(Clone)]
    struct ConnShared {
        is_sentinel: bool,
        address: SocketAddr,
        commands: Arc<Mutex<Vec<String>>>,
        master: Master,
        reply_delay: Arc<Mutex<Duration>>,
        role_silent: Arc<Mutex<bool>>,
        role_error: Arc<Mutex<bool>>,
        role_master: Arc<Mutex<bool>>,
        accept_writes: Arc<Mutex<bool>>,
        pinned_master: Arc<Mutex<Option<SocketAddr>>>,
        refuse_subscribe: Arc<Mutex<bool>>,
        subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>>,
        subscriber_count: Arc<AtomicUsize>,
        set_connections: Arc<AtomicUsize>,
        held: Arc<Mutex<Vec<String>>>,
        hold_notify: Arc<Notify>,
    }

    fn reply_is_held(shared: &ConnShared, command: &str) -> bool {
        shared
            .held
            .lock()
            .unwrap()
            .iter()
            .any(|prefix| command.starts_with(prefix.as_str()))
    }

    async fn wait_if_held(shared: &ConnShared, command: &str) {
        loop {
            if !reply_is_held(shared, command) {
                return;
            }
            let notified = shared.hold_notify.notified();
            if !reply_is_held(shared, command) {
                return;
            }
            notified.await;
        }
    }

    async fn serve_client(stream: tokio::net::TcpStream, shared: ConnShared) {
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut counted_set = false;
        while let Some(command) = read_command(&mut lines).await {
            let shared_master = *shared.master.lock().unwrap();
            let master = shared.pinned_master.lock().unwrap().or(shared_master);
            let reply = if shared.is_sentinel {
                sentinel_reply(&command, master)
            } else {
                redis_reply(
                    &command,
                    shared.address,
                    master == Some(shared.address),
                    *shared.role_error.lock().unwrap(),
                    *shared.role_master.lock().unwrap(),
                    *shared.accept_writes.lock().unwrap(),
                )
            };
            shared.commands.lock().unwrap().push(command.clone());
            // A silent master never answers `ROLE`: the connection stays
            // open and nothing is written back, so the caller's own limit
            // has to fire.
            if command.starts_with("ROLE") && *shared.role_silent.lock().unwrap() {
                continue;
            }
            if shared.is_sentinel && command.starts_with("SUBSCRIBE") {
                if *shared.refuse_subscribe.lock().unwrap() {
                    let error = b"-ERR NOPERM this user has no permissions to \
                        run the 'subscribe' command\r\n";
                    if writer.write_all(error).await.is_err() {
                        break;
                    }
                    continue;
                }
                wait_if_held(&shared, &command).await;
                hold_subscription(&mut writer, &mut lines, &shared, &command).await;
                break;
            }
            if command.starts_with("SET") && !counted_set {
                counted_set = true;
                shared.set_connections.fetch_add(1, Ordering::SeqCst);
            }
            // The delay stands in for a slow command reply on an
            // established connection, so it applies to the data commands
            // only, not the handshake.
            let delay = if command.starts_with("SET") || command.starts_with("GET") {
                *shared.reply_delay.lock().unwrap()
            } else {
                Duration::ZERO
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            // After the reply was built, so a held `SENTINEL MASTERS` still
            // names the master from when the command arrived.
            wait_if_held(&shared, &command).await;
            if writer.write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
    }

    async fn hold_subscription(
        writer: &mut (impl AsyncWrite + Unpin),
        lines: &mut Lines<BufReader<impl AsyncRead + Unpin>>,
        shared: &ConnShared,
        command: &str,
    ) {
        let channel = command
            .split_once(' ')
            .map(|(_, channel)| channel)
            .unwrap_or(SWITCH_CHANNEL);
        let confirmation = format!(
            "*3\r\n$9\r\nsubscribe\r\n${}\r\n{channel}\r\n:1\r\n",
            channel.len()
        );
        let (sender, mut published) = mpsc::unbounded_channel();
        shared.subscribers.lock().unwrap().push(sender);
        if writer.write_all(confirmation.as_bytes()).await.is_err() {
            drop(published);
            shared
                .subscribers
                .lock()
                .unwrap()
                .retain(|sender| !sender.is_closed());
            return;
        }
        shared.subscriber_count.fetch_add(1, Ordering::SeqCst);
        loop {
            tokio::select! {
                message = published.recv() => {
                    match message {
                        Some(frame) => {
                            if writer.write_all(frame.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                incoming = lines.next_line() => {
                    if incoming.ok().flatten().is_none() {
                        break;
                    }
                }
            }
        }
        drop(published);
        shared
            .subscribers
            .lock()
            .unwrap()
            .retain(|sender| !sender.is_closed());
        shared.subscriber_count.fetch_sub(1, Ordering::SeqCst);
    }

    async fn read_command(lines: &mut Lines<BufReader<impl AsyncRead + Unpin>>) -> Option<String> {
        let count = lines.next_line().await.ok()??;
        let mut args = Vec::new();
        for _ in 0..count.strip_prefix('*')?.parse().ok()? {
            let _length = lines.next_line().await.ok()??;
            args.push(lines.next_line().await.ok()??);
        }
        Some(args.join(" "))
    }

    fn redis_reply(
        command: &str,
        address: SocketAddr,
        is_master: bool,
        role_error: bool,
        role_master: bool,
        accept_writes: bool,
    ) -> String {
        let name = address.to_string();
        match command.split(' ').next().unwrap() {
            "ROLE" if role_error => "-ERR the ROLE check is failing on purpose\r\n".to_owned(),
            // `role_master` is only the `ROLE` answer. `accept_writes` is what
            // lets a demoted node keep accepting `SET`.
            "ROLE" if is_master || role_master => "*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n".to_owned(),
            "ROLE" => "*5\r\n$5\r\nslave\r\n$1\r\nh\r\n:1\r\n$9\r\nconnected\r\n:0\r\n".to_owned(),
            "SET" if !is_master && !accept_writes => {
                "-READONLY You can't write against a read only replica.\r\n".to_owned()
            }
            "GET" if command.ends_with("missing") => "$-1\r\n".to_owned(),
            // The value names the node, so a read shows which master answered.
            "GET" => format!("${}\r\n{name}\r\n", name.len()),
            _ => "+OK\r\n".to_owned(),
        }
    }

    fn sentinel_reply(command: &str, master: Option<SocketAddr>) -> String {
        match (command, master) {
            ("ROLE", _) => "*2\r\n$8\r\nsentinel\r\n*0\r\n".to_owned(),
            ("SENTINEL MASTERS", Some(master)) => {
                let (ip, port) = (master.ip().to_string(), master.port().to_string());
                let fields = ["name", "cache", "ip", &ip, "port", &port, "flags", "master"];
                let fields = fields.map(|field| format!("${}\r\n{field}\r\n", field.len()));
                format!("*1\r\n*{}\r\n{}", fields.len(), fields.concat())
            }
            ("SENTINEL MASTERS", None) => "*0\r\n".to_owned(),
            _ => "+OK\r\n".to_owned(),
        }
    }

    fn builder(sentinels: &[SocketAddr], config: &RedisCacheConfig) -> SentinelBuilder {
        let sentinels: Vec<_> = sentinels.iter().map(SocketAddr::to_string).collect();
        let url = format!("{SCHEME}{}/cache", sentinels.join(","));
        SentinelBuilder::new(&url, config).unwrap()
    }

    fn connect(sentinels: &[SocketAddr], config: &RedisCacheConfig) -> Operator {
        Operator::new(builder(sentinels, config))
            .unwrap()
            .layer(LoggingLayer::default())
    }

    /// Returns when every sentinel has its subscription. Each of them retires
    /// the connections made before it, and a test that is about something else
    /// must not get a new connection for that reason.
    async fn connect_subscribed(
        sentinels: &[SocketAddr],
        config: &RedisCacheConfig,
    ) -> (Operator, Arc<SwitchState>) {
        let builder = builder(sentinels, config);
        let switches = Arc::clone(&builder.masters.switches);
        let operator = Operator::new(builder)
            .unwrap()
            .layer(LoggingLayer::default());
        operator.read("warmup").await.unwrap();
        wait_until("subscribed", || {
            switches.generation() == sentinels.len() as u64
        })
        .await;
        (operator, switches)
    }

    fn node_bytes(node: &Node) -> Vec<u8> {
        node.address.to_string().into_bytes()
    }

    #[tokio::test]
    async fn test_follows_failover() {
        let master = Master::default();
        let nodes = [Node::redis(&master).await, Node::redis(&master).await];
        let sentinel = Node::sentinel(&master).await;
        *master.lock().unwrap() = Some(nodes[0].address);
        let (operator, _) =
            connect_subscribed(&[sentinel.address], &RedisCacheConfig::default()).await;

        // The old master stays up, so its connection isn't closed by the failover.
        for (node, key) in nodes.iter().zip(["first", "second"]) {
            *master.lock().unwrap() = Some(node.address);
            operator.write(key, "value").await.unwrap();
            assert_eq!(operator.read(key).await.unwrap().to_vec(), node_bytes(node));
            assert!(node.received(&format!("SET {key} value")));
        }
        assert!(!nodes[0].received("SET second value"));
    }

    #[tokio::test]
    async fn test_skips_unresponsive_sentinel() {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        // Connections are established by the system, but nothing ever answers.
        let unresponsive = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let operator = connect(
            &[unresponsive.local_addr().unwrap(), sentinel.address],
            &RedisCacheConfig::default(),
        );
        tokio::time::timeout(POOL_TIMEOUT, operator.write("key", "value"))
            .await
            .expect("stuck on the unresponsive sentinel")
            .unwrap();
        assert!(node.received("SET key value"));
    }

    #[tokio::test]
    async fn test_no_master() {
        let sentinel = Node::sentinel(&Master::default()).await;
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());
        let error = operator.read("key").await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unexpected);
        assert!(error.is_temporary());
    }

    #[tokio::test]
    async fn test_slow_master_reply() {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        // Slower than the redis crate's own 500 ms response default, well
        // inside the response timeout this service sets for itself.
        *node.reply_delay.lock().unwrap() = Duration::from_millis(1200);
        let sentinel = Node::sentinel(&master).await;
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());
        operator.write("key", "value").await.unwrap();
        assert!(node.received("SET key value"));
    }

    #[tokio::test]
    async fn test_io_timeout_secs_is_the_master_response_limit() {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        let config = RedisCacheConfig {
            io_timeout_secs: NonZeroU64::new(2),
            ..Default::default()
        };
        // Longer than 2 s and shorter than the 5 s default: a fresh connection
        // that ignored `io_timeout_secs` would still take this write.
        *node.reply_delay.lock().unwrap() = Duration::from_millis(2500);
        let operator = connect(&[sentinel.address], &config);
        let error = operator.write("slow", "value").await.unwrap_err();
        assert!(error.is_temporary());
        drop(operator);
        *node.reply_delay.lock().unwrap() = Duration::ZERO;

        // The next write is recycled, so `is_recyclable` has restored the
        // limit: 1.5 s still fits, and 2.5 s does not.
        let (operator, _) = connect_subscribed(&[sentinel.address], &config).await;
        operator.write("first", "value").await.unwrap();
        *node.reply_delay.lock().unwrap() = Duration::from_millis(1500);
        operator.write("within", "value").await.unwrap();
        *node.reply_delay.lock().unwrap() = Duration::from_millis(2500);
        let error = operator.write("beyond", "value").await.unwrap_err();
        assert!(error.is_temporary());
    }

    #[tokio::test]
    async fn test_failed_role_check_discards_the_connection() {
        let master = Master::default();
        let nodes = [Node::redis(&master).await, Node::redis(&master).await];
        let sentinel = Node::sentinel(&master).await;
        *master.lock().unwrap() = Some(nodes[0].address);
        let (operator, _) =
            connect_subscribed(&[sentinel.address], &RedisCacheConfig::default()).await;

        operator.write("first", "value").await.unwrap();
        assert!(nodes[0].received("SET first value"));

        // The master moves, and the old node's `ROLE` check now fails
        // outright instead of answering: the pooled connection has to be
        // dropped, not kept for the next write.
        *nodes[0].role_error.lock().unwrap() = true;
        *master.lock().unwrap() = Some(nodes[1].address);
        operator.write("second", "value").await.unwrap();
        assert!(nodes[1].received("SET second value"));
        assert!(!nodes[0].received("SET second value"));
    }

    #[tokio::test]
    async fn test_failover_with_two_connections_to_a_silent_master() {
        let master = Master::default();
        let nodes = [Node::redis(&master).await, Node::redis(&master).await];
        let sentinel = Node::sentinel(&master).await;
        *master.lock().unwrap() = Some(nodes[0].address);
        let (operator, _) =
            connect_subscribed(&[sentinel.address], &RedisCacheConfig::default()).await;

        // Two writes at once, so the pool ends up holding two connections
        // to the old master: the reply delay keeps the first write in
        // flight while the second checks out a connection of its own.
        *nodes[0].reply_delay.lock().unwrap() = Duration::from_millis(300);
        let (first, second) = tokio::join!(
            operator.write("first", "value"),
            operator.write("second", "value")
        );
        first.unwrap();
        second.unwrap();
        *nodes[0].reply_delay.lock().unwrap() = Duration::ZERO;

        // Now nothing answers on them. At `RESPONSE_TIMEOUT` each, the two
        // would use up the pool wait.
        *nodes[0].role_silent.lock().unwrap() = true;
        *master.lock().unwrap() = Some(nodes[1].address);
        tokio::time::timeout(POOL_TIMEOUT, operator.write("third", "value"))
            .await
            .expect("stuck on the silent master's connections")
            .unwrap();
        assert!(nodes[1].received("SET third value"));
        assert!(!nodes[0].received("SET third value"));
    }

    #[tokio::test]
    async fn test_switch_announcement_leaves_the_old_master() {
        let master = Master::default();
        let nodes = [Node::redis(&master).await, Node::redis(&master).await];
        let sentinel = Node::sentinel(&master).await;
        *master.lock().unwrap() = Some(nodes[0].address);
        let (operator, switches) =
            connect_subscribed(&[sentinel.address], &RedisCacheConfig::default()).await;
        operator.write("first", "value").await.unwrap();
        assert!(nodes[0].received("SET first value"));

        // Demoted, but `ROLE` still says master and `SET` still succeeds.
        // Once the announcement is handled, no later `SET` may land here.
        *nodes[0].role_master.lock().unwrap() = true;
        *nodes[0].accept_writes.lock().unwrap() = true;
        *master.lock().unwrap() = Some(nodes[1].address);
        let generation = switches.generation();
        let sets = nodes[0].set_commands();
        sentinel.publish(&switch_payload());
        wait_until("switch handled", || switches.generation() > generation).await;
        operator.write("switched", "value").await.unwrap();
        assert_eq!(nodes[0].set_commands(), sets);
        assert!(nodes[1].received("SET switched value"));
        assert_eq!(
            operator.read("switched").await.unwrap().to_vec(),
            node_bytes(&nodes[1])
        );
    }

    #[tokio::test]
    async fn test_switch_during_lookup_is_not_written_to_the_old_master() {
        let master = Master::default();
        let nodes = [Node::redis(&master).await, Node::redis(&master).await];
        // Still the master to `ROLE`, and still accepts `SET`, after the move.
        *nodes[0].role_master.lock().unwrap() = true;
        *nodes[0].accept_writes.lock().unwrap() = true;
        let sentinels = [Node::sentinel(&master).await, Node::sentinel(&master).await];
        *master.lock().unwrap() = Some(nodes[0].address);
        // Keeps answering the lookup with the old master across the switch.
        *sentinels[0].pinned_master.lock().unwrap() = Some(nodes[0].address);
        sentinels[0].hold("SENTINEL MASTERS");
        let builder = builder(
            &[sentinels[0].address, sentinels[1].address],
            &RedisCacheConfig::default(),
        );
        let switches = Arc::clone(&builder.masters.switches);
        let operator = Operator::new(builder)
            .unwrap()
            .layer(LoggingLayer::default());

        let pending = tokio::spawn({
            let operator = operator.clone();
            async move { operator.write("during", "value").await }
        });
        wait_until("lookup held", || sentinels[0].received("SENTINEL MASTERS")).await;
        wait_until("subscribed", || switches.generation() == 2).await;

        *master.lock().unwrap() = Some(nodes[1].address);
        let generation = switches.generation();
        sentinels[1].publish(&switch_payload());
        wait_until("switch handled", || switches.generation() > generation).await;
        sentinels[0].release_holds();

        pending.await.unwrap().unwrap();
        assert!(
            !nodes[0].received_prefix("SET"),
            "SET reached the old master"
        );
        assert!(nodes[1].received("SET during value"));
        assert_eq!(
            operator.read("during").await.unwrap().to_vec(),
            node_bytes(&nodes[1])
        );
    }

    #[test]
    fn test_only_our_master_counts() {
        let switches = SwitchState::new();
        let message = |payload: &str| {
            let parts = ["message", SWITCH_CHANNEL, payload];
            let parts = parts.map(|part| redis::Value::BulkString(part.into()));
            redis::Msg::from_owned_value(redis::Value::Array(parts.into())).unwrap()
        };
        for other in ["other 10.0.0.1 6379 10.0.0.2 6379", "cache2 a 1 b 2", ""] {
            note_message(1, "cache", message(other), &switches);
        }
        assert_eq!((switches.generation(), switches.announcer()), (0, None));
        note_message(1, "cache", message(&switch_payload()), &switches);
        assert_eq!((switches.generation(), switches.announcer()), (1, Some(1)));
    }

    #[tokio::test]
    async fn test_announcing_sentinel_is_asked_first() {
        let master = Master::default();
        let nodes = [Node::redis(&master).await, Node::redis(&master).await];
        let sentinels = [Node::sentinel(&master).await, Node::sentinel(&master).await];
        *master.lock().unwrap() = Some(nodes[0].address);
        // This sentinel keeps naming the old master across the switch.
        *sentinels[0].pinned_master.lock().unwrap() = Some(nodes[0].address);
        let (operator, switches) = connect_subscribed(
            &[sentinels[0].address, sentinels[1].address],
            &RedisCacheConfig::default(),
        )
        .await;
        operator.write("first", "value").await.unwrap();

        *nodes[0].role_master.lock().unwrap() = true;
        *nodes[0].accept_writes.lock().unwrap() = true;
        *master.lock().unwrap() = Some(nodes[1].address);
        let generation = switches.generation();
        let sets = nodes[0].set_commands();
        sentinels[1].publish(&switch_payload());
        wait_until("switch handled", || switches.generation() > generation).await;
        operator.write("moved", "value").await.unwrap();
        assert_eq!(nodes[0].set_commands(), sets);
        assert!(nodes[1].received("SET moved value"));
        assert_eq!(
            operator.read("moved").await.unwrap().to_vec(),
            node_bytes(&nodes[1])
        );
    }

    #[tokio::test]
    async fn test_subscription_drop_opens_one_new_connection() {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        let (operator, switches) =
            connect_subscribed(&[sentinel.address], &RedisCacheConfig::default()).await;
        operator.write("first", "value").await.unwrap();
        operator.write("second", "value").await.unwrap();
        assert_eq!(node.set_connections(), 1);

        // The next subscription can't tell whether a switch was missed.
        let generation = switches.generation();
        sentinel.disconnect_subscribers();
        wait_until("subscribed again", || switches.generation() > generation).await;
        operator.write("third", "value").await.unwrap();
        operator.write("fourth", "value").await.unwrap();
        assert_eq!(node.set_connections(), 2);
    }

    #[test_case(true; "refused")]
    #[test_case(false; "not answered")]
    #[tokio::test]
    async fn test_serves_without_a_subscription(refused: bool) {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        if refused {
            *sentinel.refuse_subscribe.lock().unwrap() = true;
        } else {
            sentinel.hold("SUBSCRIBE");
        }
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());

        operator.write("key", "value").await.unwrap();
        assert_eq!(
            operator.read("key").await.unwrap().to_vec(),
            node_bytes(&node)
        );
        // The second attempt shows that the listener gave up on the first.
        wait_until("subscribe retried", || {
            sentinel.command_count("SUBSCRIBE") >= 2
        })
        .await;
        operator.write("again", "value").await.unwrap();
        assert_eq!(node.set_connections(), 1);
        assert!(node.received("SET again value"));
    }

    #[tokio::test]
    async fn test_drop_closes_the_listeners() {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());
        operator.write("key", "value").await.unwrap();
        wait_until("subscribed", || sentinel.subscriber_count() > 0).await;

        drop(operator);
        wait_until("listener closed", || sentinel.subscriber_count() == 0).await;
    }

    fn switch_payload() -> String {
        "cache 10.0.0.1 6379 10.0.0.2 6379".to_owned()
    }

    async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            while !ready() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(waited.is_ok(), "{what}");
    }

    #[tokio::test]
    async fn test_ipv6_master() {
        let master = Master::default();
        let Ok(node) = Node::start("[::1]:0", false, &master).await else {
            eprintln!("test_ipv6_master did not run: no IPv6 loopback on this machine");
            return;
        };
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());
        operator.write("key", "value").await.unwrap();
        assert!(node.received("SET key value"));
    }

    #[tokio::test]
    async fn test_read() {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());
        let name = node.address.to_string();
        let value = operator.read_with("key").range(1..3).await.unwrap();
        assert_eq!(value.to_vec(), name.as_bytes()[1..3]);
        // The cache has to tell a miss from a failure.
        let error = operator.read("missing").await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }

    #[test_case("", None; "no password")]
    #[test_case("secret", Some("AUTH secret"); "password only")]
    #[tokio::test]
    async fn test_empty_credentials(password: &str, auth: Option<&str>) {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        let config = RedisCacheConfig {
            username: Some(String::new()),
            password: Some(password.to_owned()),
            ..Default::default()
        };
        let operator = connect(&[sentinel.address], &config);
        operator.write("key", "value").await.unwrap();
        let commands = node.commands.lock().unwrap();
        let sent = commands.iter().find(|command| command.starts_with("AUTH"));
        assert_eq!(sent.map(String::as_str), auth);
    }

    #[tokio::test]
    async fn test_settings() {
        let master = Master::default();
        let node = Node::redis(&master).await;
        *master.lock().unwrap() = Some(node.address);
        let sentinel = Node::sentinel(&master).await;
        let config = RedisCacheConfig {
            username: Some("user".to_owned()),
            password: Some("p@ss:/%41".to_owned()),
            sentinel_username: Some("sentinel".to_owned()),
            sentinel_password: Some("other".to_owned()),
            db: 3,
            ttl: 60,
            key_prefix: "prefix".to_owned(),
            ..Default::default()
        };
        let operator = connect(&[sentinel.address], &config);
        operator.write("key", "value").await.unwrap();
        assert!(node.received("AUTH user p@ss:/%41"));
        assert!(node.received("SELECT 3"));
        assert!(node.received("SET prefix/key value EX 60"));
        assert!(!sentinel.received("AUTH user p@ss:/%41"));
        assert!(sentinel.received("AUTH sentinel other"));
        assert!(!node.received("AUTH sentinel other"));
    }

    #[test]
    fn test_subscription_info_sets_keepalive() {
        let original = ConnectionAddr::Tcp("10.1.2.3".to_owned(), 26380)
            .into_connection_info()
            .unwrap()
            .set_redis_settings(
                RedisConnectionInfo::default()
                    .set_username("sentinel")
                    .set_password("other"),
            );
        let info = subscription_info(&original);
        assert!(info.tcp_settings().keepalive().is_some());
        assert_eq!(info.addr(), original.addr());
        assert_eq!(
            info.redis_settings().username(),
            original.redis_settings().username()
        );
        assert_eq!(
            info.redis_settings().password(),
            original.redis_settings().password()
        );
    }

    #[test]
    fn test_build_without_endpoint_is_refused() {
        // `Default` is unconfigured by construction; building it must fail
        // here, not at the first cache operation.
        let result = <SentinelBuilder as opendal::Builder>::build(SentinelBuilder::default());
        assert!(matches!(
            result,
            Err(error) if error.kind() == ErrorKind::ConfigInvalid
        ));
    }

    #[test_case("host/cache", &[("host", 26379)]; "default port")]
    #[test_case("a:1,10.0.0.1/cache", &[("a", 1), ("10.0.0.1", 26379)]; "several nodes")]
    #[test_case("[::1]:1,[::2]/cache", &[("::1", 1), ("::2", 26379)]; "ipv6")]
    fn test_parse_url(rest: &str, nodes: &[(&str, u16)]) {
        let nodes = nodes
            .iter()
            .map(|(host, port)| ConnectionAddr::Tcp((*host).to_owned(), *port))
            .collect();
        assert_eq!(
            parse_url(&format!("{SCHEME}{rest}")).unwrap(),
            (nodes, "cache".to_owned())
        );
    }

    #[test_case("user:secret@host/cache"; "credentials")]
    #[test_case("a,user:secret@b/cache"; "credentials in a later node")]
    #[test_case("host"; "no master name")]
    #[test_case("host/"; "empty master name")]
    #[test_case("host/cache/0"; "database")]
    #[test_case("host/cache?db=1"; "query")]
    #[test_case("/cache"; "no node")]
    #[test_case("a,/cache"; "empty node")]
    #[test_case("a?b/cache"; "query in a node")]
    #[test_case("host:65536/cache"; "port out of range")]
    #[test_case("::1/cache"; "ipv6 without brackets")]
    fn test_parse_url_rejects(rest: &str) {
        let error = parse_url(&format!("{SCHEME}{rest}")).unwrap_err();
        assert!(!format!("{error:?}").contains("secret"));
    }
}
