# Redis

If you want to use [Redis](https://redis.io/) storage for the sccache cache, you need to set the `SCCACHE_REDIS_ENDPOINT` with the single-node redis URL.
If you want to use a Redis cluster, set `SCCACHE_REDIS_CLUSTER_ENDPOINTS` instead of `SCCACHE_REDIS_ENDPOINT` with the comma-separated list of redis node URLs.

Redis endpoint URL format can be found in the [OpenDAL source code](https://github.com/apache/opendal/blob/5f1d5d1d61ed28f63d4955538b33a4d582feebef/core/src/services/redis/backend.rs#L268-L307). Some valid examples:
* `redis://127.0.0.1:6379` or `tcp://127.0.0.1:6379` or `127.0.0.1:6379` - TCP-based Redis connection (non-secure)
* `rediss://@1.2.3.4:6379` - TLS-based Redis connection over TCP (secure)
* `unix://localhost/tmp/redis.sock` or `redis+unix://localhost/tmp/redis.sock` - Unix socket-based Redis connection

If Redis is monitored by [Sentinel](https://redis.io/docs/latest/operate/oss_and_stack/management/sentinel/), see [Redis Sentinel](#redis-sentinel) for the endpoint to use.

Redis can be configured as a LRU (least recently used) cache with a fixed maximum cache size. Set `maxmemory` and `maxmemory-policy` according to the [Redis documentation](https://redis.io/topics/lru-cache). The `allkeys-lru` policy which discards the *least recently accessed or modified* key fits well for the sccache use case.

Redis over TLS is supported. Use the [`rediss://`](https://www.iana.org/assignments/uri-schemes/prov/rediss) url scheme (note `rediss` vs `redis`). Append `#insecure` the url to disable hostname verification and accept self-signed certificates (dangerous!). Note that this also disables [SNI](https://en.wikipedia.org/wiki/Server_Name_Indication).

If you want to authenticate to Redis, set `SCCACHE_REDIS_USERNAME` and `SCCACHE_REDIS_PASSWORD` to the username and password accordingly.

`SCCACHE_REDIS_DB` is the database number to use. Default is 0.

Set `SCCACHE_REDIS_EXPIRATION` in seconds if you don't want your cache to live forever. This will override the default behavior of redis.

`SCCACHE_REDIS_TTL` is a deprecated synonym for `SCCACHE_REDIS_EXPIRATION`.

Set `SCCACHE_REDIS_KEY_PREFIX` if you want to prefix all cache keys. This can be
useful when sharing a Redis instance with another application or cache.

Set `SCCACHE_REDIS_IO_TIMEOUT_SECS` to a positive integer number of seconds to
limit Redis read/write IO, including connection-pool acquisition. For example,
`SCCACHE_REDIS_IO_TIMEOUT_SECS=2` makes an unavailable Redis tier fail faster.
If the Redis endpoint is configured in a file, set `io_timeout_secs` in the
same `[cache.redis]` section instead.
When unset, existing Redis backend timeouts are unchanged. The deadline applies
to each IO operation, not to the total compilation or the entire multilevel
lookup. Restart the sccache server after changing it.

`SCCACHE_REDIS` is deprecated for security reasons, use `SCCACHE_REDIS_ENDPOINT` instead. See mozilla/sccache#2083 for details.
If you really want to use `SCCACHE_REDIS`, you should URL in format `redis://[[<username>]:<passwd>@]<hostname>[:port][/?db=<db>]`.

The `SCCACHE_REDIS_RW_MODE` environment variable can be set to `READ_ONLY` to make sccache use this backend in read-only mode. The default is `READ_WRITE`.

## Redis Sentinel

Set `SCCACHE_REDIS_ENDPOINT` to the addresses of the sentinels and the name of the master they monitor:

```
redis-sentinel://<host1>[:port1][,<host2>[:port2]...]/<master name>
```

The default port is 26379, and IPv6 addresses are written in brackets. For example:
* `redis-sentinel://10.0.0.1,10.0.0.2,10.0.0.3/mymaster`
* `redis-sentinel://sentinel.example.com:26380,[2001:db8::1]:26379/mymaster`

sccache connects to the address the sentinels report for the master, so that address must be reachable from the build machine; behind NAT or in containers set `replica-announce-ip`/`sentinel announce-ip` or announce host names.

sccache asks the sentinels for the master each time it opens a connection. Before using a pooled connection again, it checks with `ROLE` and gives that check 500 ms. The connection is dropped when the check fails, the node is no longer the master, or it does not answer in time, and a new connection is opened to the master the sentinels name. When `io_timeout_secs` or `SCCACHE_REDIS_IO_TIMEOUT_SECS` is set, that limit also applies to replies from the master.

After a failover, sccache continues with the new master without a restart. It listens for `+switch-master` and leaves the old master as soon as an announcement names this master. The next connection asks the sentinel that announced the switch first.

An entry written to the old master between the failover and that announcement is lost when the node becomes a replica. It is compiled and stored again the next time it is needed. Without the subscription (a firewall, or an ACL that does not grant it), only the `ROLE` check remains, and the old master can still accept writes until it is demoted, which can take more than ten seconds.

`SCCACHE_REDIS_USERNAME`, `SCCACHE_REDIS_PASSWORD` and `SCCACHE_REDIS_DB` apply to the master. If the sentinels need authentication too, set `SCCACHE_REDIS_SENTINEL_USERNAME` and `SCCACHE_REDIS_SENTINEL_PASSWORD`. Credentials in the endpoint are rejected.

If you use ACLs, the user of the master needs `ROLE`, `GET` and `SET`, plus `SELECT` when `SCCACHE_REDIS_DB` is not 0. The user of the sentinels needs `ROLE`, `SENTINEL MASTERS`, and `SUBSCRIBE` on the channel `+switch-master`.

TLS is not supported with Sentinel.

Trust: connections to the sentinels and the master are not encrypted. Whoever can answer as a sentinel chooses the node sccache reads and writes, and receives the credentials sccache sends. Use this mode only on a trusted network or through a tunnel such as a VPN or SSH tunnel.

## Deprecated API Examples

Use the local Redis instance with no password:
```sh
SCCACHE_REDIS=redis://localhost
```

Use the local Redis instance on port `6379` with password `qwerty`:
```sh
SCCACHE_REDIS=redis://:qwerty@localhost:6379
```

Use the `192.168.1.10` Redis instance on port `6380` with username `alice`, password `qwerty123` and database `12` via TLS connection:
```sh
SCCACHE_REDIS=rediss://alice:qwerty123@192.168.1.10:6380/?db=12
```
