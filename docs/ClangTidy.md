# clang-tidy

sccache can cache runs of `clang-tidy` that report nothing:

```sh
sccache clang-tidy --warnings-as-errors='*' foo.cpp -- clang++ -std=c++20 -Iinclude
```

With CMake:

```sh
cmake -DCMAKE_CXX_CLANG_TIDY="sccache;clang-tidy" ...
```

A run that prints a warning or an error isn't cached. If clang-tidy succeeds, its summary lines on stderr (`12 warnings generated.`) are left out.

The compiler after `--` preprocesses the source. The cache key holds its output, the version of clang-tidy, the effective configuration, the working directory, and the contents of each file it read with the `.clang-tidy` files above it. A change to a comment in a header therefore runs clang-tidy again.

With `SCCACHE_BASEDIRS`, checkouts share results, unless what is reported can depend on the path of the checkout. sccache assumes that it does with:

* a line filter, or a header filter other than `.*`
* the check `llvm-header-guard`
* the options `IgnoreHeaders` and `IgnoredFilesList` of a check

Other checks that look at the full path of a file, such as those of a custom clang-tidy, can report something else in another checkout. So can clang-tidy 19 and other releases that take the header filter from the `.clang-tidy` file of the working directory, if the source file has another one.

These run without the cache:

* no `--`, or no compiler after it, and `-p`: sccache doesn't read `compile_commands.json`
* more than one source file
* `--fix`, `--fix-errors` and `--fix-notes`
* options of clang-tidy that sccache doesn't know, including values given as a separate argument (`--checks X` instead of `--checks=X`)
* `ExtraArgs`, `ExtraArgsBefore`, `RemovedArgs` or a taint analysis configuration file in the configuration
* already preprocessed input (`.i`, `.ii`)
* response files, `--config` files, plugins, sanitizer ignore lists, warning suppression mappings, serialized diagnostics and C++ modules in the compile command
* `cl` or `clang-cl` without `--driver-mode=cl`, as clang-tidy then misreads the compile command. CMake adds it; otherwise pass `--extra-arg-before=--driver-mode=cl`
* with `cl` and `clang-cl`: `-external:I` and `-imsvc` with a space before the directory, which clang-tidy drops
* an `--extra-arg` that writes a dependency file, such as `-MD`
* with `cl`: an `--extra-arg` that `cl` doesn't know, except for warning flags

With `cl` and `clang-cl`, clang-tidy ignores flags after `--` that start with `/`, such as `/DNDEBUG`. sccache leaves them out when it preprocesses too. Write `-DNDEBUG` or `--extra-arg=/DNDEBUG` to have clang-tidy see them. The exception is a compile command with `--driver-mode=cl` after `--`: clang-tidy then reads them.

A header can be missing from the cache key if only clang-tidy includes it. The compiler after `--` decides what is included, but clang-tidy has the predefined macros and the include paths of its own clang. If a macro differs, such as `__clang__`, `__GNUC__`, `_MSC_VER`, or `__cplusplus` through another default standard, a change to a header behind a check of it doesn't run clang-tidy again. The same goes for a header that the two find in different places.

With `cl` and `clang-cl`, a header that is only looked for with `__has_include` isn't in the key either. If it appears or disappears and only changes which macros are defined, clang-tidy doesn't run again.

Default clang configuration files, such as `clang++.cfg` next to the compiler, aren't tracked either.
