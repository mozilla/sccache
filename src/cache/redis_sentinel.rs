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

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use asyncband::pool::bounded::{Pool, PoolConfig};
use asyncband::pool::{ManageObject, ObjectStatus};
use bytes::Bytes;
use opendal::raw::{
    OpCopy, OpCreateDir, OpList, OpPresign, OpRead, OpRename, OpStat, OpWrite, RpCreateDir,
    RpPresign, RpRead, RpRename, RpStat, Service, ServiceInfo, build_abs_path, normalize_root, oio,
};
use opendal::{
    Buffer, BytesRange, Capability, Error, ErrorKind, Metadata, MetadataBuilder, OperationContext,
};
use redis::aio::MultiplexedConnection;
use redis::sentinel::{SentinelClient, SentinelNodeConnectionInfo, SentinelServerType};
use redis::{
    Cmd, ConnectionAddr, ConnectionInfo, FromRedisValue, IntoConnectionInfo, RedisConnectionInfo,
    RedisError, RedisResult, Role,
};
use url::{Host, Url};

use crate::config::RedisCacheConfig;
use crate::errors::*;

pub(super) const SCHEME: &str = "redis-sentinel://";
const DEFAULT_SENTINEL_PORT: u16 = 26379;

// Both are what OpenDAL's Redis service uses. The pool is asyncband's too:
// OpenDAL's Redis and Memcached services pool their connections with it,
// so it is already in the dependency tree, and its `ManageObject` hook is
// what the `ROLE` check below hangs off.
const POOL_SIZE: usize = 10;
const POOL_TIMEOUT: Duration = Duration::from_secs(10);

// The limits the master connection is opened with, set explicitly in
// `MasterConnections::create` through `AsyncConnectionConfig`: 1 s to
// connect and 5 s to answer a command. The 1 s is the redis crate's own
// connect default, now chosen rather than inherited; its response
// default is 500 ms, which a large cache value on a slow link can
// legitimately exceed, so the response limit is raised to 5 s, which
// stays well inside `POOL_TIMEOUT`, so one stuck node is given up on
// within a single pool wait. The connections to the sentinels
// themselves are opened inside `SentinelClient` and keep the crate
// defaults (1 s to connect, 500 ms to answer); a sentinel that answers
// slowly is skipped for the next one. The `ROLE` check that decides
// whether a pooled connection is reused gets a shorter limit of its
// own, `ROLE_TIMEOUT` below.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

// How long the `ROLE` check in `is_recyclable` waits for an answer. A
// master that has gone silent — power loss, a network split — keeps its
// connections open, so the check has to give up by itself: at 500 ms a
// pool holding several stale connections still drains well inside
// `POOL_TIMEOUT` and the operation reaches the new master, where at the
// full `RESPONSE_TIMEOUT` two stale connections would use the whole
// pool wait up between them.
const ROLE_TIMEOUT: Duration = Duration::from_millis(500);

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

// `opendal::Builder` requires `Default`. The default is deliberately
// unconfigured — no sentinels, no master name — and `build` refuses it
// below, so the impossible state fails where it is made instead of at the
// first cache operation.
impl Default for SentinelBuilder {
    fn default() -> Self {
        Self {
            masters: MasterConnections {
                sentinels: Vec::new(),
                master_name: String::new(),
                master: SentinelNodeConnectionInfo::default(),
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
        Ok(Self {
            masters: MasterConnections {
                sentinels,
                master_name,
                master: SentinelNodeConnectionInfo::default().set_redis_connection_info(master),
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
///
/// There is no `Default` of its own: an empty sentinel list with an empty
/// master name can only fail when it is used, so it is only ever built
/// field by field — from a parsed endpoint, or empty, for `build` to
/// refuse.
struct MasterConnections {
    sentinels: Vec<ConnectionInfo>,
    master_name: String,
    master: SentinelNodeConnectionInfo,
}

impl ManageObject for MasterConnections {
    type Object = MultiplexedConnection;
    type Error = RedisError;

    async fn create(&self) -> RedisResult<MultiplexedConnection> {
        let config = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(Some(CONNECT_TIMEOUT))
            .set_response_timeout(Some(RESPONSE_TIMEOUT));
        let mut client = SentinelClient::build(
            self.sentinels.clone(),
            self.master_name.clone(),
            Some(self.master.clone()),
            SentinelServerType::Master,
        )?;
        client.get_async_connection_with_config(&config).await
    }

    async fn is_recyclable(
        &self,
        connection: &mut MultiplexedConnection,
        _: &ObjectStatus,
    ) -> RedisResult<()> {
        // `PING` isn't enough: a master that was demoted still answers it, but
        // it is now a read-only replica. The check runs under
        // `ROLE_TIMEOUT`, not the connection's full response timeout, and
        // the full timeout is restored whatever the check's outcome: a
        // master that has gone silent keeps the connection open, and a
        // pool holding several such connections has to drain them all
        // before it can open a fresh one.
        connection.set_response_timeout(ROLE_TIMEOUT);
        let role = redis::cmd("ROLE").query_async(connection).await;
        connection.set_response_timeout(RESPONSE_TIMEOUT);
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
        cmd.query_async(&mut *connection).await.map_err(redis_error)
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
    use std::sync::Mutex;

    use opendal::Operator;
    use test_case::test_case;
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader, Lines};
    use tokio::net::TcpListener;

    use super::*;
    use crate::cache::redis::RedisCache;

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
            };
            let (address, commands, master) =
                (node.address, Arc::clone(&node.commands), Arc::clone(master));
            let (reply_delay, role_silent, role_error) = (
                Arc::clone(&node.reply_delay),
                Arc::clone(&node.role_silent),
                Arc::clone(&node.role_error),
            );
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (commands, master) = (Arc::clone(&commands), Arc::clone(&master));
                    let (reply_delay, role_silent, role_error) = (
                        Arc::clone(&reply_delay),
                        Arc::clone(&role_silent),
                        Arc::clone(&role_error),
                    );
                    tokio::spawn(async move {
                        let (reader, mut writer) = stream.into_split();
                        let mut lines = BufReader::new(reader).lines();
                        while let Some(command) = read_command(&mut lines).await {
                            let reply = {
                                let master = *master.lock().unwrap();
                                if is_sentinel {
                                    sentinel_reply(&command, master)
                                } else {
                                    redis_reply(
                                        &command,
                                        master == Some(address),
                                        *role_error.lock().unwrap(),
                                    )
                                }
                            };
                            commands.lock().unwrap().push(command.clone());
                            // A silent master never answers `ROLE`: the
                            // connection stays open and nothing is written
                            // back, so the caller's own limit has to fire.
                            if command.starts_with("ROLE") && *role_silent.lock().unwrap() {
                                continue;
                            }
                            // The delay stands in for a slow command reply
                            // on an established connection, so it applies
                            // to the data commands only, not the handshake.
                            let delay = if command.starts_with("SET") || command.starts_with("GET")
                            {
                                *reply_delay.lock().unwrap()
                            } else {
                                Duration::ZERO
                            };
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            if writer.write_all(reply.as_bytes()).await.is_err() {
                                break;
                            }
                        }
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

    fn redis_reply(command: &str, is_master: bool, role_error: bool) -> String {
        match command.split(' ').next().unwrap() {
            "ROLE" if role_error => "-ERR the ROLE check is failing on purpose\r\n",
            "ROLE" if is_master => "*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n",
            "ROLE" => "*5\r\n$5\r\nslave\r\n$1\r\nh\r\n:1\r\n$9\r\nconnected\r\n:0\r\n",
            "SET" if !is_master => "-READONLY You can't write against a read only replica.\r\n",
            "GET" if command.ends_with("missing") => "$-1\r\n",
            "GET" => "$5\r\nvalue\r\n",
            _ => "+OK\r\n",
        }
        .to_owned()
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

    fn connect(sentinels: &[SocketAddr], config: &RedisCacheConfig) -> Operator {
        let sentinels: Vec<_> = sentinels.iter().map(SocketAddr::to_string).collect();
        let url = format!("{SCHEME}{}/cache", sentinels.join(","));
        RedisCache::build_sentinel(&url, config, None).unwrap()
    }

    #[tokio::test]
    async fn test_follows_failover() {
        let master = Master::default();
        let nodes = [Node::redis(&master).await, Node::redis(&master).await];
        let sentinel = Node::sentinel(&master).await;
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());

        // The old master stays up, so its connection isn't closed by the failover.
        for (node, key) in nodes.iter().zip(["first", "second"]) {
            *master.lock().unwrap() = Some(node.address);
            operator.write(key, "value").await.unwrap();
            assert_eq!(operator.read(key).await.unwrap().to_vec(), b"value");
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
    async fn test_failed_role_check_discards_the_connection() {
        let master = Master::default();
        let nodes = [Node::redis(&master).await, Node::redis(&master).await];
        let sentinel = Node::sentinel(&master).await;
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());

        *master.lock().unwrap() = Some(nodes[0].address);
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
        let operator = connect(&[sentinel.address], &RedisCacheConfig::default());

        // Two writes at once, so the pool ends up holding two connections
        // to the old master: the reply delay keeps the first write in
        // flight while the second checks out a connection of its own.
        *master.lock().unwrap() = Some(nodes[0].address);
        *nodes[0].reply_delay.lock().unwrap() = Duration::from_millis(300);
        let (first, second) = tokio::join!(
            operator.write("first", "value"),
            operator.write("second", "value")
        );
        first.unwrap();
        second.unwrap();
        *nodes[0].reply_delay.lock().unwrap() = Duration::ZERO;

        // The old master goes silent — its connections stay open and
        // nothing answers — and the sentinels name the other node. Each
        // stale connection costs one `ROLE_TIMEOUT` (500 ms) to give up
        // on, so both drain well inside `POOL_TIMEOUT`; at the full 5 s
        // response timeout they would use the pool wait up between them
        // and this write would fail instead of reaching the new master.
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
    async fn test_ipv6_master() {
        let master = Master::default();
        let Ok(node) = Node::start("[::1]:0", false, &master).await else {
            // A skip that reports as a pass is how this regression would
            // retire undetected: where CI sets the variable below, having
            // no IPv6 loopback fails the test instead of passing it.
            assert!(
                std::env::var_os("SCCACHE_TEST_REQUIRE_IPV6_LOOPBACK").is_none(),
                "no IPv6 loopback, but SCCACHE_TEST_REQUIRE_IPV6_LOOPBACK is set"
            );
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
        let value = operator.read_with("key").range(1..3).await.unwrap();
        assert_eq!(value.to_vec(), b"al");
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
