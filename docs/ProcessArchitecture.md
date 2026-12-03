# sccache process architecture

This document describes *which code runs in which process* when sccache intercepts a compiler
invocation. For the caching data-flow (hash → storage lookup → compile → store) see
[Architecture.md](Architecture.md). For distributed compilation see
[Distributed.md](Distributed.md) and `src/dist/`.

---

## The two processes

sccache is a single binary that plays two roles, chosen at startup:

| Process | How it is detected | Entry point |
|---|---|---|
| **CLI** (short-lived) | Normal invocation — `SCCACHE_START_SERVER` not set | `commands::run_command` |
| **Daemon** (long-lived) | `SCCACHE_START_SERVER=1` in the environment | `server::start_server` |

Both go through `cmdline::try_parse` and `run_command`. `try_parse` maps
`SCCACHE_START_SERVER=1` to `Command::InternalStartServer`, for which `run_command`
daemonizes, redirects stderr to `SCCACHE_ERROR_LOG`, and then calls `start_server`.

### Compiler symlink trick

If the binary is invoked under a name other than `sccache` (e.g. as a symlink named `gcc`),
`cmdline::try_parse` prepends the real `sccache` name to `argv` so that
the rest of the CLI acts as `sccache gcc …`. This lets users drop sccache into a build's `CC`
without changing Makefiles.

---

## Server autostart

When the CLI needs to send a compile request but no daemon is listening, it starts one
automatically:

```
CLI
 └─ connect_or_start_server()
     ├─ connect_to_server() → ConnectionRefused, TimedOut, or NotFound (UDS path)
     └─ run_server_process()
         ├─ listen for the startup notification (a Unix socket, a named pipe on Windows)
         ├─ spawn child: same binary + SCCACHE_START_SERVER=1 + SCCACHE_STARTUP_NOTIFY=<path>
         └─ await ServerStartup (length-prefixed bincode on the notification channel)
```

The daemon signals readiness by writing `ServerStartup::Ok { addr }` on the notification
channel before entering its accept loop. The CLI reads it with `read_server_startup_status`.

When several CLIs start a daemon at the same time, all but one get
`ServerStartup::AddrInUse`: they connect, with retries, to the daemon that won.

---

## IPC transport

Each CLI invocation opens its own TCP (or Unix domain socket) connection to the daemon,
which serves many connections at once:

- **Address**: `127.0.0.1:4226` by default, overridable with `SCCACHE_SERVER_PORT`; on Unix,
  a UDS path via `SCCACHE_SERVER_UDS`.
- **Framing**: 4-byte big-endian length prefix followed by a bincode-serialized payload.
- **CLI side**: synchronous `ServerConnection`; calls `request()` which writes a
  `Request`, then reads a `Response`.
- **Daemon side**: async `LengthDelimitedCodec` + `tokio_serde::Framed<BincodeCodec>`,
  driven by a Tower service.

---

## Wire protocol

Types live in `protocol.rs`.

A compile exchange uses a **two-response pattern**:

```
CLI                          Daemon
 ── Request::Compile ──────►
 ◄── Response::Compile ──────
       (CompileStarted |
        UnhandledCompile |
        UnsupportedCompiler)
 ◄── Response::ArtifactNotification ─   (rustc only, zero or more)
 ◄── Response::CompileFinished ─        (only when CompileStarted was sent)
```

Any other response between `CompileStarted` and `CompileFinished` is a protocol error.

Other requests get a single response: `GetStats`, `Shutdown`, `ZeroStats`, `DistStatus`,
and, used in client-side mode, `StorageHandshake`, `StorageGetPath`, `StorageGetRaw`,
`StoragePutRaw`, `StorageGetPreprocessorEntry`, `StoragePutPreprocessorEntry` and
`RecordStats`.

---

## What runs where

This is server mode. In client-side mode the CLI runs all of these steps itself
and uses the daemon only as a proxy to the cache storage; see
[Architecture.md](Architecture.md#client-side-mode-sccache_client_side).

| Step | Server mode |
|---|---|
| Parse compiler arguments | **Daemon** |
| `which` / resolve compiler path | CLI |
| Detect compiler type & version | **Daemon** |
| Preprocess source file | **Daemon** |
| Hash inputs (args + preprocessed output + env) | **Daemon** |
| Consult preprocessor cache (direct mode) | **Daemon** |
| Cache get | **Daemon** |
| Compile (on cache miss) | **Daemon** |
| Cache put | **Daemon** |
| Capture and return stdout / stderr | **Daemon** → written by CLI |
| Accumulate statistics | **Daemon** |
| Jobserver token management | **Daemon** (the CLI uses its own only for a local fallback compile) |
| IPC framing | CLI + Daemon |
| Local compile on `UnhandledCompile`, or when the daemon disconnects before `CompileFinished` | CLI |

---

## Daemon compile pipeline

```
start_server
 └─ accept loop → Tower Service::call
     └─ handle_compile
         ├─ compiler_info
         │    memoised in self.compilers; runs the compiler once to detect type & version
         ├─ check_compiler
         │    validates the detected compiler is cacheable
         └─ start_compile_task
             └─ CompilerHasher::get_cached_or_compile
                 ├─ generate_hash_key  — preprocess + hash
                 ├─ storage.get(key)   — cache lookup
                 ├─ [on miss] Compilation::compile
                 └─ storage.put(key, entry)
```

`SccacheService<C>` is generic over `C: CommandCreatorSync`, which
allows unit tests to inject a mock command runner. In production the daemon uses
`ProcessCommandCreator`.

---

## C/C++ preprocessor mode

`CCompilerHasher::generate_hash_key` drives the C/C++ cache key:

1. With direct mode enabled, look up the preprocessor cache first: on a hit, it
   gives the object cache key and the preprocessor does not run. See
   [Architecture.md](Architecture.md#direct-mode-preprocessor-cache).
2. Otherwise, run the preprocessor (`CCompilerImpl::preprocess`, e.g. `gcc.rs`) to
   expand all `#include`s and `#define`s.
3. Hash the preprocessed output with the digest of the compiler executable, the
   language, the arguments, the environment variables that affect the result, the
   digests of extra input files such as profiles, the input file name and, when the
   compiler uses an external assembler, the assembler's digest (`HashKeyParams` in
   `c.rs`).
