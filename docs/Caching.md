# How caching works

To know if the storage contains the artifact we need, we are
computing some hashes to make sure the input is the same.

Because the configuration and environment matter, the hash
computation takes a few parameters into account.

## How hash keys are computed.

### Rust

We generate a blake3 digest for each file compiled.
In parallel, we also take into account in the hash:
* Path to the rustc executable
* Host triple for this rustc
* Path to the rustc sysroot
* digests of all the shared libraries in rustc's $sysroot/lib
* A shared, caching reader for rlib dependencies (for dist-client)
* Parsed arguments from the rustc invocation
  
See https://github.com/mozilla/sccache/blob/8567bbe2ba493153e76177c1f9a6f98cc7ba419f/src/compiler/rust.rs#L122 for the full list

### C/C++ compiler

For C/C++, the hash is generated with a blake3 digest of the preprocessed
file (-E with gcc/clang). Compilations that specify several different `-arch`
flags are only cached when the environment variable `SCCACHE_CACHE_MULTIARCH`
is set. The file is then preprocessed once per architecture, with only that
`-arch` flag, and every output goes into the hash, so that code only one of
the targets sees (e.g. under `__aarch64__`) is taken into account.

We also take into account in the hash:
* Hash of the compiler binary
* Hash of the assembler binary the compiler hands the compilation off to, and
  the version it reports, when there is one: GCC always assembles that way,
  clang only with `-fno-integrated-as`
* Programming language
* File name of the input, without its directory, since the compiler records it
  in the object file
* Flag required to compile for the given language
* File in which to generate dependencies.
* Commandline arguments for dependency generation
* Commandline arguments for the preprocessor
* Commandline arguments specifying the architecture to compile for
* With `native` as the value of `-march`, `-mcpu` or `-mtune`, what GCC or clang
  expands it to on this machine, so machines with different CPUs do not share
  entries. Such compilations are not distributed, as the build server may have
  another CPU, and not cached when `native` is the CPU of an offload device
* Extra files that need to have their contents hashed
* Whether the compilation is generating profiling or coverage data
* Color mode
* Environment variables

See https://github.com/mozilla/sccache/blob/8567bbe2ba493153e76177c1f9a6f98cc7ba419f/src/compiler/c.rs#L84

### C/C++ preprocessor

In "preprocessor cache mode", [explained in the local doc](Local.md), an
extra key is computed to cache the preprocessor output itself. It is very close
to the C/C++ compiler one, but with additional elements:

* The path of the input file
* The hash of the input file

A hit on this key hands back the C/C++ compiler key that was stored with the
entry, so the hash above is never computed on that path. What stands in for it
is the list of include files recorded with the entry: the entry only counts as
a hit if every one of them is still on disk with the contents it had.

For how that list is checked when [`basedirs`](Configuration.md) is set, and
what it cannot detect, see [the local doc](Local.md).

Note that some compiler options can disable preprocessor cache mode. As of this
writing, only `-Xpreprocessor` and `-Wp,*` do.
