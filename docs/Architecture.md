# Sccache high level architecture

This schema shows at a high level how sccache decides whether to compile or to
reuse a cached result.


```mermaid
  flowchart LR
      id1[[Environment variables]] --> hash
      id2[[Compiler binary]] --> hash
      id3[[Compiler arguments]] --> hash
      id5[[Files]] --> |  | hash
      Compile --> Upload
      Storage[(Storage)] --> | yes | Download
      hash([hash]) --> | exists? | Storage
      Storage --> | no | Compile
      Upload --> Storage

      classDef input fill:#4fc3f7,stroke:#01579b,color:#000
      classDef store fill:#ffb74d,stroke:#e65100,color:#000
      classDef action fill:#81c784,stroke:#1b5e20,color:#000
      class id1,id2,id3,id5 input
      class Storage store
      class hash,Compile,Upload,Download action
```


For more details about how hash generation works, see [the caching documentation](Caching.md).


## Direct mode (preprocessor cache)

For C/C++, sccache can also cache the *preprocessor* result, so that a cache
lookup can skip preprocessing entirely. This is inspired by
[ccache's direct mode](https://ccache.dev/manual/3.7.9.html#_the_direct_mode)
and is described in the [local storage doc](Local.md).

Before computing the object-cache key, sccache looks up a **preprocessor cache
entry** keyed on the source file (path + contents) and the preprocessor
arguments. That entry records every file included by the source. If the entry
exists and all of those included files are unchanged, sccache reuses it and
never runs the preprocessor; otherwise it preprocesses normally and stores a
fresh entry. This step is shown as the blue region in the diagrams below and is
enabled by default (it is skipped for non-C/C++, when disabled, or when certain
flags such as `-Wp,*` / `-Xpreprocessor` are present).


## Execution modes

The caching logic above is the same regardless of *where* it runs. What differs
is which process actually runs the compiler and talks to the storage backend.

sccache is split in two:

- a short-lived **CLI process**, spawned once per compiler invocation (e.g. by
  `make -jN`), and
- a long-lived **daemon** (the background server), which holds the storage
  backend and the accumulated statistics.

The two communicate over a local IPC connection. There are two ways to divide
the work between them. [ProcessArchitecture.md](ProcessArchitecture.md) details
which code runs in which process, and the protocol between them.

### Server-side mode (default)

The CLI forwards the whole compilation to the daemon. The daemon runs the
direct-mode preprocessor cache lookup, computes the hash, looks up the object
cache, runs the compiler on a miss, and stores the result. It writes the output
files (e.g. the object file) to disk itself; only the output streams (stdout /
stderr) and the exit code travel back to the CLI.

```mermaid
  sequenceDiagram
      participant B as Build (make -jN)
      participant C as sccache CLI
      participant D as sccache daemon
      participant S as Storage backend
      B->>C: sccache cc -c foo.c
      C->>D: Compile request (IPC)
      rect rgba(33, 150, 243, 0.18)
          note over D,S: Direct mode — preprocessor cache (C/C++)
          D->>S: lookup preprocessor entry (source + args)
          alt entry found & included files unchanged
              S-->>D: manifest → reuse, skip preprocessing
          else miss / stale / disabled
              D->>D: run preprocessor
              D->>S: store preprocessor entry
          end
      end
      rect rgba(76, 175, 80, 0.18)
          note over D,S: Object cache
          D->>S: lookup object (hash)
          alt cache hit
              S-->>D: cached object
          else cache miss
              D->>D: run compiler
              D->>S: store object
          end
      end
      D-->>C: CompileFinished (stdout / stderr / exit code)
      C-->>B: exit code + outputs
```

### Client-side mode (`SCCACHE_CLIENT_SIDE`)

The compile pipeline runs **in the CLI process itself**; the daemon is used only
as a shared gateway to the storage backend (and as a place to aggregate stats).

On startup the CLI performs a one-shot `StorageHandshake` to fetch the cache
metadata (cache mode, max size, basedirs, preprocessor-cache config). It then
runs the same pipeline locally — including direct mode — and forwards each
individual cache operation to the daemon over IPC. On the client side this is
implemented by `IpcStorage`, which implements the same `Storage` trait as every
other backend, so the rest of the compile pipeline is unchanged.

```mermaid
  sequenceDiagram
      participant B as Build (make -jN)
      participant C as sccache CLI (IpcStorage)
      participant D as sccache daemon
      participant S as Storage backend
      B->>C: sccache cc -c foo.c
      C->>D: StorageHandshake (IPC)
      D-->>C: cache metadata (mode, max_size, basedirs, …)
      rect rgba(33, 150, 243, 0.18)
          note over C,S: Direct mode — preprocessor cache (C/C++)
          C->>D: StorageGetPreprocessorEntry (key)
          D->>S: lookup
          alt entry found & included files unchanged
              D-->>C: manifest → reuse, skip preprocessing
          else miss / stale / disabled
              D-->>C: miss
              C->>C: run preprocessor
              C->>D: StoragePutPreprocessorEntry (key, bytes)
              D->>S: store
          end
      end
      rect rgba(76, 175, 80, 0.18)
          note over C,S: Object cache
          C->>C: compute hash
          C->>D: StorageGetPath / StorageGetRaw (key)
          D->>S: lookup
          alt cache hit
              S-->>D: path / bytes
              D-->>C: path / bytes
          else cache miss
              D-->>C: miss
              C->>C: run compiler
              C->>D: StoragePutRaw (key, bytes)
              D->>S: store
          end
      end
      C->>D: RecordStats (delta)
      C-->>B: exit code + outputs
```

`StorageGetPath` lets the CLI read a cached entry straight off disk when the
backend exposes a local path; for backends that don't (S3, Redis, …) the CLI
falls back to fetching the raw bytes with `StorageGetRaw`. Direct-mode entries
are exchanged with `StorageGetPreprocessorEntry` / `StoragePutPreprocessorEntry`.
Because each CLI process accumulates its own statistics, it flushes them to the
daemon with `RecordStats` before exiting. That flush is retried on a fresh
connection if the compile's connection turns out to be unusable, since otherwise
an invocation's whole delta — the cache miss it counted included — would be lost
without a trace.

A cache entry normally crosses IPC in a single message, bounded by
`SCCACHE_MAX_FRAME_LENGTH`. It defaults to 1 GiB, above anything a compile
produces in practice. A message that exceeds the limit cannot be resynchronised
by the transport, so the daemon would have to drop the connection, failing every
later RPC on it rather than just the one cache operation. The daemon therefore
reports its limit during `StorageHandshake`, and an entry that does not fit is
written to a temporary file whose path is sent instead: `StoragePutRawFile` from
the CLI for a store, `StorageGetRawFile` from the daemon for a hit on a backend
without a local path (S3, GCS, Redis). The side that reads the file removes it.

`StorageGetPath` and `StorageGetRaw` preserve backend read errors across IPC
using a separate `StorageReadError` response. Hit and miss replies retain their
existing wire format; older clients cannot decode the new error response as a
miss. Restart the daemon after upgrading so both processes use the updated
error handling. If the CLI cannot decode a cached archive, the error identifies
the local path or, for raw bytes received over IPC, the cache key.

A compilation recorded as a cache miss also increments `Cache read errors` and
`Cache errors` if the lookup failed. Ordinary misses increment neither error
counter; overall lookup timeouts are counted separately as `Cache timeouts`.

A multilevel cache tries the next tier when a tier read fails. These failures
do not increment the aggregate error counters, even if the chain is exhausted.
If the chain returns raw bytes that the CLI cannot open as an archive, the CLI
reports a read error rather than trying another tier.

Client-side mode is enabled with the `SCCACHE_CLIENT_SIDE` environment variable
(or the `client_side_mode` config key). It is expected to become the only
supported configuration in the future, with server-side mode eventually
removed. It is currently mutually exclusive with **distributed compilation** (a
configured scheduler URL); if a scheduler is configured, the setting is ignored
and sccache stays in server-side mode.

### Logging

In client-side mode most of the logging happens in the CLI processes rather than
in the daemon, so under `make -jN` there are N+1 processes logging to the same
destination at once. Interleaving is unavoidable; instead, every line is made
attributable and atomic (see `src/logging.rs`):

- each line carries the pid of the emitting process, right after the level, and
  each invocation logs its own argv at `debug` level, so a pid can be matched
  back to what it was compiling;
- each record is written with a single `write_all`, which is one `write` syscall
  to stderr or to a file, or line by line when it is longer than a pipe writes
  atomically, so concurrent writers never tear each other's lines; and
- `SCCACHE_ERROR_LOG` is honored by every process, not just the daemon. The file
  is opened with `O_APPEND`, so appends from concurrent processes are serialised
  by the kernel. Only log output is redirected: a CLI process keeps its stderr
  for the compiler's diagnostics, which have to reach the build. The daemon,
  which has no such constraint, additionally redirects its stderr there so that
  panics and backtraces are captured.

To avoid a shared file altogether, `SCCACHE_ERROR_LOG` can name a per-process
path (`%p` is replaced with the pid) or a directory, in which case each process
writes `sccache.<pid>.log` inside it.
