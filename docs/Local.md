# Local

sccache defaults to using local disk storage. You can set the `SCCACHE_DIR` environment variable to change the disk cache location. By default it will use a sensible location for the current platform: `~/.cache/sccache` on Linux, `%LOCALAPPDATA%\Mozilla\sccache` on Windows, and `~/Library/Caches/Mozilla.sccache` on MacOS.

The default cache size is 10 gigabytes. To change this, set `SCCACHE_CACHE_SIZE`, for example `SCCACHE_CACHE_SIZE="1G"`. The value is a number of bytes, optionally followed by a single `K`, `M`, `G` or `T` suffix (powers of 1024). sccache refuses to start with any other value, such as `20GB` or `1.5G`.

The local storage only supports a single sccache server at a time. Multiple concurrent servers will race and cause spurious build failures.

## Preprocessor cache mode

This is inspired by [ccache's direct mode](https://ccache.dev/manual/3.7.9.html#_the_direct_mode) and works roughly the same.
It adds a cache that allows to skip preprocessing when compiling C/C++. This can make it much faster to return compilation results
from cache since preprocessing is a major expense for these.

Preprocessor cache mode is controlled by a configuration option which is true by default, as well as additional conditions described below.

To ensure that the cached preprocessor results for a source file correspond to the un-preprocessed inputs, sccache needs
to remember, among other things, all files included by the source file. sccache also needs to recognize
when "external factors" may change the results, such as system time if the `__TIME__` macro is used
in a source file. How conservative sccache is about some of these external factors is configurable, see below.

Preprocessor cache mode will be disabled in any of the following cases:

- Not compiling C or C++
- The configuration option is false
- Not using GCC, Clang or MSVC
- Not using local storage for the cache
- Any of the compiler options `-MP`, `-Xpreprocessor`, `-Wp,` are present
- The modification time of one of the header files is too new (avoids a race condition)
- Certain strings such as `__DATE__`, `__TIME__`, `__TIMESTAMP__` are present in the source code,
  indicating that the preprocessor result may change based on external factors

The preprocessor cache may silently produce stale results in any of the following cases:

- When a source file was compiled and its results were cached, a header file would have been included if it existed, but it did
  not exist at the time. sccache does not know about such files, so it cannot invalidate the result if the header file later exists.
  With `basedirs` this widens: a header that exists in one checkout and not in another, at a position the compiler searches first
  (the including file's own directory, for a quoted include, or an earlier `-I`), makes the two checkouts resolve the same
  `#include` to different files. sccache only remembers the files the preprocessor opened, never the directories it looked in and
  found nothing, so it cannot tell the two apart and the second checkout can be handed the first one's object. Compiler search-path
  precedence is not modelled. With MSVC, sccache does notice when the include directories change, or when a missing one
  is created.
- With `basedirs`, GCC finds a system header (`-isystem`) through a `..` or a symlink that leads out of the checkout. GCC only
  prints where the header really is, so another checkout is not known to have its own.
- A macro such as `__TIME__` (etc) is used in the source code and `ignore_time_macros` is enabled
- There are other external factors influencing the preprocessing result that sccache does not know about

The server remembers the digest of each file it hashes for this mode and reuses it while the file's size,
mtime, ctime, device and inode are unchanged, so a cache hit does not re-read unchanged headers. Files changed less than two
seconds before being hashed are not remembered, as their timestamps may not tell a quick rewrite apart. On Windows, the ctime is
the `ChangeTime` of NTFS. It does not change if a program writes to a file only through a memory mapping.

With MSVC, this mode preprocesses with `-E` instead of `-EP`, so that the line markers name the included files. The absolute
paths in them become part of the hash, so builds in different directories generally do not share cache entries unless
`SCCACHE_BASEDIRS` covers them. Turning the mode off restores `-EP`.

When [`basedirs`](Configuration.md) is set, headers under a base directory are cached under the path suffix excluding
the base, so that multiple checkouts that differ only by the base share a cache entry. A single translation unit uses
at most one base directory: the one containing the input file, or the working directory. Headers under other basedirs
are not shared. The dependency file (`-MD`, `-MMD`) is stored with that base directory left out and gets the base
directory of the checkout restoring it, so it names that checkout's files. The same is done for the
standard output, such as the headers that `/showIncludes` lists. A base directory that make would have to
escape in a dependency file, such as one containing a space, `#` or `$`, is not left out, and the dependency file keeps
naming the checkout that stored it. A checkout with such a base directory compiles instead of restoring a dependency file
another checkout stored.

Configuration options and their default values:

- `use_preprocessor_cache_mode`: `true`. Whether to use preprocessor cache mode. This can be overridden for an sccache invocation by setting the environment variable `SCCACHE_DIRECT` to `true`/`on`/`1` or `false`/`off`/`0`.
- `file_stat_matches`: `false`. If false, only compare header files by hashing their contents. If true, will use size + ctime + mtime to check whether a file has changed. See other flags below for more control over this behavior.
- `use_ctime_for_stat`: `true`. If true, uses the ctime (file status change on UNIX, creation time on Windows) to check that a file has/hasn't changed. Can be useful to disable when backdating modification times in a controlled manner.

- `ignore_time_macros`: `false`. If true, ignore `__DATE__`, `__TIME__` and `__TIMESTAMP__` being present in the source code. Will speed up preprocessor cache mode, but can produce stale results.

- `skip_system_headers`: `false`. If true, the preprocessor cache will only add the paths of included system headers to the cache key but ignore the headers' contents.

- `hash_working_directory`: `true`. If true, will add the current working directory to the cache key to distinguish two compilations from different directories.

See where to write the config in [the configuration doc](Configuration.md).

## Depend mode

On a miss, sccache normally runs the preprocessor to compute the hash key and then compiles. With `SCCACHE_DEPEND=1` in the
environment of the compile, it compiles right away, has the compiler report the headers it included, and hashes those instead.
The names of the headers are stored in the cache next to the objects, so this works with any storage, with or without
preprocessor cache mode. Of the settings of that mode, only `ignore_time_macros` has an effect.

It works with `cl.exe`, and not with distributed compilation, `/clr`, `/ZW`, `/sourceDependencies` or a time macro in `/D`.
Everything else is compiled as without it. Before Visual Studio 2019 16.7, the headers are those that `/showIncludes` prints, and
file names that the OEM code page cannot represent may be mixed up.

- An edit that does not change the preprocessor output, such as one to a comment, is a miss.
- Only the headers that a compile included are checked. If a header is added where it is now found first, or to be found by
  `__has_include`, the old object is returned until `SCCACHE_RECACHE` replaces it.
- With [`basedirs`](Configuration.md), checkouts share objects like with the preprocessor cache, and paths of the checkout inside
  its files are ignored too. An object is not shared if a header outside the checkout is in no absolute include directory, such
  as that of `#include "../other/a.h"`. `SCCACHE_BASEDIRS_GIT_ROOT` has no effect.
- An object is not cached if a file uses `__TIME__`, if it needs a C++ module or a type
  library, or if an input changes during the compile.

### Precompiled headers

Depend mode also caches `cl.exe` compilations that create (`/Yc`) or use (`/Yu`) a precompiled header, which are not cached
otherwise. They need the name of the `.pch` in `/Fp`, and `/Z7` instead of `/Zi` or `/ZI`. With `/analyze`, or if a macro in the
precompiled header uses `__DATE__`, `__TIME__` or `__TIMESTAMP__`, they are not cached. They are always compiled locally.

Without `/Brepro`, `cl.exe` writes a different `.pch` each time, so everything that uses one is compiled again after a miss for the
`.pch` itself. Checkouts in different directories do not share it.

## Read-only cache mode

By default, the local cache operates in read/write mode. The `SCCACHE_LOCAL_RW_MODE` environment variable can be set to `READ_ONLY` (or `READ_WRITE`) to modify this behavior.

You can use read-only mode to prevent sccache from writing new cache items to the disk. This can be useful, for example, if you want to use items that have already been cached, but not add new ones to the cache. 

Note that this feature is only effective if you already have items in your cache. Using this option on an empty cache will cause sccache to simply do nothing, just add overhead.
