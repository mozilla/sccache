#!/bin/bash
set -euo pipefail

SCCACHE="${SCCACHE_PATH:-/sccache/target/debug/sccache}"
TIDY="${CLANG_TIDY:-clang-tidy}"
NULLPTR='--checks=-*,modernize-use-nullptr'
FATAL='--warnings-as-errors=*'
# How clang-tidy has to read the compile command.
MODE=()
# Git Bash would turn these into Windows paths.
export MSYS2_ARG_CONV_EXCL='--extra-arg=;/D'

echo "=========================================="
echo "Testing: clang-tidy"
echo "=========================================="

WORK=$(mktemp -d)
export SCCACHE_DIR="$WORK/cache"
trap '"$SCCACHE" --stop-server &>/dev/null || true; rm -rf "$WORK"' EXIT

fail() {
    echo "FAIL: $1"
    exit 1
}

restart_server() {
    "$SCCACHE" --stop-server &>/dev/null || true
    rm -rf "$SCCACHE_DIR"
    "$SCCACHE" --start-server >/dev/null
}

hits() {
    "$SCCACHE" --show-stats | awk '/^Cache hits  / { print $3 }'
}

expect_hits() {
    [ "$(hits)" = "$1" ] || fail "$2: $(hits) cache hits, want $1"
}

# Fails unless the arguments pass with sccache and with plain clang-tidy.
expect_clean() {
    "$TIDY" "${MODE[@]}" "$@" &>/dev/null || fail "plain clang-tidy reports an error: $*"
    "$SCCACHE" "$TIDY" "${MODE[@]}" "$@" || fail "sccache reports an error: $*"
}

expect_error() {
    ! "$TIDY" "${MODE[@]}" "$@" &>/dev/null || fail "plain clang-tidy reports nothing: $*"
    ! "$SCCACHE" "$TIDY" "${MODE[@]}" "$@" &>/dev/null || fail "sccache hides an error: $*"
}

test_compiler() {
    local cxx="$1" force_include="$2" out
    echo "--- compile command for $cxx"
    rm -rf "$WORK/src"
    mkdir -p "$WORK/src/inc"
    cd "$WORK/src"
    restart_server

    echo "Test 1: a clean run is cached"
    echo 'int *p = nullptr;' > a.cpp
    expect_clean "$NULLPTR" "$FATAL" a.cpp -- "$cxx"
    expect_clean "$NULLPTR" "$FATAL" a.cpp -- "$cxx"
    expect_hits 1 "clean run"

    echo "Test 2: NOLINT comments"
    echo 'int *p = 0; // NOLINT' > a.cpp
    expect_clean "$NULLPTR" "$FATAL" a.cpp -- "$cxx"
    echo 'int *p = 0;' > a.cpp
    expect_error "$NULLPTR" "$FATAL" a.cpp -- "$cxx"
    echo '#include "inc/n.h"' > n.cpp
    echo 'inline int *q = 0; // NOLINT' > inc/n.h
    expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' n.cpp -- "$cxx"
    echo 'inline int *q = 0;' > inc/n.h
    expect_error "$NULLPTR" "$FATAL" '--header-filter=.*' n.cpp -- "$cxx"

    echo "Test 3: macro definitions"
    local macros='--checks=-*,cppcoreguidelines-macro-usage'
    printf '\nint m;\n' > m.cpp
    expect_clean "$macros" "$FATAL" m.cpp -- "$cxx"
    printf '#define K 5\nint m;\n' > m.cpp
    expect_error "$macros" "$FATAL" m.cpp -- "$cxx"

    echo "Test 4: every source file counts"
    echo 'int x;' > x.cpp
    echo 'int *y = nullptr;' > y.cpp
    expect_clean "$NULLPTR" "$FATAL" x.cpp y.cpp -- "$cxx"
    echo 'int *y = 0;' > y.cpp
    expect_error "$NULLPTR" "$FATAL" x.cpp y.cpp -- "$cxx"

    echo "Test 5: fixes are applied every time"
    for _ in 1 2; do
        echo 'int *f = 0;' > f.cpp
        "$SCCACHE" "$TIDY" "${MODE[@]}" "$NULLPTR" --fix-notes f.cpp -- "$cxx" &>/dev/null
        grep -q nullptr f.cpp || fail "--fix-notes did not change the file"
    done

    echo "Test 6: warnings are shown and not cached"
    local before
    before=$(hits)
    echo 'int *w = 0;' > w.cpp
    for _ in 1 2; do
        out=$("$SCCACHE" "$TIDY" "${MODE[@]}" "$NULLPTR" w.cpp -- "$cxx" 2>/dev/null)
        [[ "$out" == *modernize-use-nullptr* ]] || fail "the warning is not shown"
    done
    expect_hits "$before" "run with warnings"

    echo "Test 7: --extra-arg reaches the preprocessor"
    echo 'inline int *e = nullptr;' > inc/forced.h
    echo 'int x;' > e.cpp
    local extra=("--extra-arg=${force_include}inc/forced.h")
    expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' "${extra[@]}" e.cpp -- "$cxx"
    echo 'inline int *e = 0;' > inc/forced.h
    expect_error "$NULLPTR" "$FATAL" '--header-filter=.*' "${extra[@]}" e.cpp -- "$cxx"

    echo "Test 8: the configuration of a header"
    echo "Checks: '-*,readability-identifier-naming'" > .clang-tidy
    echo 'inline int Name;' > inc/c.h
    echo '#include "inc/c.h"' > c.cpp
    expect_clean "$FATAL" '--header-filter=.*' c.cpp -- "$cxx"
    cat > inc/.clang-tidy <<'YAML'
InheritParentConfig: true
CheckOptions:
  - key: readability-identifier-naming.VariableCase
    value: lower_case
YAML
    expect_error "$FATAL" '--header-filter=.*' c.cpp -- "$cxx"
    rm .clang-tidy inc/.clang-tidy

    echo "Test 9: headers that only clang-tidy or its configuration includes"
    printf '#ifdef __clang_analyzer__\n#include "inc/an.h"\n#endif\n' > an.cpp
    echo 'inline int *a = nullptr;' > inc/an.h
    expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' an.cpp -- "$cxx"
    expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' an.cpp -- "$cxx"
    echo 'inline int *a = 0;' > inc/an.h
    expect_error "$NULLPTR" "$FATAL" '--header-filter=.*' an.cpp -- "$cxx"
    printf "Checks: '-*,modernize-use-nullptr'\nExtraArgs: ['-DUSE_X']\n" > .clang-tidy
    printf '#ifdef USE_X\n#include "inc/x.h"\n#endif\n' > ex.cpp
    echo 'inline int *u = nullptr;' > inc/x.h
    expect_clean "$FATAL" '--header-filter=.*' ex.cpp -- "$cxx"
    echo 'inline int *u = 0;' > inc/x.h
    expect_error "$FATAL" '--header-filter=.*' ex.cpp -- "$cxx"
    rm .clang-tidy

    echo "Test 10: an old fixes file does not come back"
    echo 'int *p = 0;' > fx.cpp
    "$SCCACHE" "$TIDY" "${MODE[@]}" "$NULLPTR" --export-fixes=fx.yaml fx.cpp -- "$cxx" &>/dev/null
    [ -s fx.yaml ] || fail "--export-fixes wrote nothing"
    echo 'int *p = nullptr;' > fx.cpp
    expect_clean "$NULLPTR" --export-fixes=fx.yaml fx.cpp -- "$cxx"
    rm fx.yaml
    expect_clean "$NULLPTR" --export-fixes=fx.yaml fx.cpp -- "$cxx"
    [ ! -e fx.yaml ] || fail "the old fixes file came back"

    echo "Test 11: a run that can't be cached is not stored"
    local entries
    echo 'int x;' > s.cpp
    entries=$(find "$SCCACHE_DIR" -type f | wc -l)
    expect_clean "$NULLPTR" s.cpp -- no-such-compiler
    expect_clean "$NULLPTR" s.cpp -- no-such-compiler
    [ "$(find "$SCCACHE_DIR" -type f | wc -l)" = "$entries" ] || fail "an entry was stored"

    echo "Test 12: the configuration of the working directory"
    mkdir -p sub/src
    echo '#include "w.h"' > sub/src/w.cpp
    echo 'inline int *w = 0;' > sub/src/w.h
    echo "HeaderFilterRegex: '.*'" > sub/src/.clang-tidy
    local src="$PWD/sub/src/w.cpp" plain=0 cached=0
    ! command -v cygpath >/dev/null || src=$(cygpath -m "$src")
    expect_clean "$NULLPTR" "$FATAL" '--header-filter=' "$src" -- "$cxx"
    "$SCCACHE" "$TIDY" "${MODE[@]}" "$NULLPTR" "$FATAL" "$src" -- "$cxx" &>/dev/null || true
    cd sub/src
    "$TIDY" "${MODE[@]}" "$NULLPTR" "$FATAL" "$src" -- "$cxx" &>/dev/null || plain=$?
    "$SCCACHE" "$TIDY" "${MODE[@]}" "$NULLPTR" "$FATAL" "$src" -- "$cxx" &>/dev/null || cached=$?
    cd "$WORK/src"
    [ "$plain" = "$cached" ] || fail "exit status $cached, want $plain"

    echo "Test 13: a taint configuration file"
    local taint='clang-analyzer-optin.taint.TaintPropagation'
    [[ "$("$TIDY" "${MODE[@]}" '--checks=*' --list-checks)" == *"$taint"* ]] ||
        taint='clang-analyzer-alpha.security.taint.TaintPropagation'
    printf "Checks: '-*,clang-analyzer-*'\nCheckOptions:\n  - key: '%s:Config'\n    value: taint.yaml\n" \
        "$taint" > .clang-tidy
    echo 'int t;' > t.cpp
    echo 'Sinks: []' > taint.yaml
    before=$(hits)
    "$SCCACHE" "$TIDY" "${MODE[@]}" t.cpp -- "$cxx" &>/dev/null || true
    "$SCCACHE" "$TIDY" "${MODE[@]}" t.cpp -- "$cxx" &>/dev/null || true
    expect_hits "$before" "taint configuration file"
    rm .clang-tidy

    if [ "$cxx" = clang++ ]; then
        echo "Test 14: clang configuration files"
        local diagnostics='--checks=-*,clang-diagnostic-*,modernize-use-nullptr'
        echo 'void f(int unused) {}' > cfg.cpp
        echo '-Wall' > c.cfg
        expect_clean "$diagnostics" "$FATAL" cfg.cpp -- "$cxx" --config=./c.cfg
        echo '-Wextra' > c.cfg
        expect_error "$diagnostics" "$FATAL" cfg.cpp -- "$cxx" --config=./c.cfg
    fi

    if [ -z "${CL_EXE:-}" ]; then
        echo "Test 15: a C source with a C++ compiler"
        printf '#ifndef __cplusplus\n#include "inc/only_c.h"\n#endif\n' > lang.c
        local parentheses='--checks=-*,bugprone-macro-parentheses'
        echo '#define M(x) ((x) + 1)' > inc/only_c.h
        expect_clean "$parentheses" "$FATAL" '--header-filter=.*' lang.c -- "$cxx"
        before=$(hits)
        expect_clean "$parentheses" "$FATAL" '--header-filter=.*' lang.c -- "$cxx"
        expect_hits "$((before + 1))" "C source with a C++ compiler"
        echo '#define M(x) x + 1' > inc/only_c.h
        expect_error "$parentheses" "$FATAL" '--header-filter=.*' lang.c -- "$cxx"

        echo '#define M(x) ((x) + 1)' > inc/only_c.h
        expect_clean "$parentheses" "$FATAL" '--header-filter=.*' --extra-arg=-xc++ lang.c -- "$cxx"
        echo '#define M(x) x + 1' > inc/only_c.h
        expect_error "$parentheses" "$FATAL" '--header-filter=.*' --extra-arg=-xc++ lang.c -- "$cxx"

        local cc=gcc gxx=--extra-arg-before=--driver-mode=g++
        [ "$cxx" = g++ ] || cc=clang
        printf '#ifdef __cplusplus\n#include "inc/only_cxx.h"\n#endif\n' > lang2.c
        echo '#define M(x) ((x) + 1)' > inc/only_cxx.h
        expect_clean "$parentheses" "$FATAL" '--header-filter=.*' "$gxx" lang2.c -- "$cc"
        echo '#define M(x) x + 1' > inc/only_cxx.h
        expect_error "$parentheses" "$FATAL" '--header-filter=.*' "$gxx" lang2.c -- "$cc"

        echo "Test 16: a header that is only looked for"
        printf '#if __has_include("inc/opt.h")\n#define HAS_OPT 1\n#endif\nint o;\n' > opt.cpp
        expect_clean "$macros" "$FATAL" opt.cpp -- "$cxx"
        touch inc/opt.h
        expect_error "$macros" "$FATAL" opt.cpp -- "$cxx"
    fi

    if [ -n "${CL_EXE:-}" ]; then
        echo "Test 17: /D flags, which clang-tidy ignores"
        printf '#ifndef FOO\n#include "inc/d.h"\n#endif\n' > d.cpp
        echo 'inline int *d = nullptr;' > inc/d.h
        expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' d.cpp -- "$cxx" /DFOO
        CL=-DFOO expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' d.cpp -- "$cxx"
        echo 'inline int *d = 0;' > inc/d.h
        expect_error "$NULLPTR" "$FATAL" '--header-filter=.*' d.cpp -- "$cxx" /DFOO
        CL=-DFOO expect_error "$NULLPTR" "$FATAL" '--header-filter=.*' d.cpp -- "$cxx"

        echo "Test 18: non-ASCII paths"
        mkdir "incé"
        echo '#include "u.h"' > u.cpp
        echo 'inline int *u = nullptr;' > "incé/u.h"
        before=$(hits)
        expect_clean "$NULLPTR" "$FATAL" u.cpp -- "$cxx" "-Iincé"
        expect_clean "$NULLPTR" "$FATAL" u.cpp -- "$cxx" "-Iincé"
        expect_hits "$((before + 1))" "non-ASCII path"

        echo "Test 19: flags that clang-tidy reads in another way"
        echo 'inline int *d = nullptr;' > inc/d.h
        mkdir ext
        expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' d.cpp -- "$cxx" -external:I ext -DFOO
        MODE=()
        expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' d.cpp -- "$cxx" -MT -DFOO
        echo 'inline int *d = 0;' > inc/d.h
        expect_error "$NULLPTR" "$FATAL" '--header-filter=.*' d.cpp -- "$cxx" -MT -DFOO
        MODE=(--extra-arg-before=--driver-mode=cl)
        expect_error "$NULLPTR" "$FATAL" '--header-filter=.*' d.cpp -- "$cxx" -external:I ext -DFOO
        return
    fi

    echo "Test 20: no dependency file, and a second --"
    before=$(hits)
    expect_clean "$NULLPTR" s.cpp -- "$cxx" -MD -MF s.d -c -- s.cpp
    expect_clean "$NULLPTR" s.cpp -- "$cxx" -MD -MF s.d -c -- s.cpp
    expect_hits "$((before + 1))" "second --"
    expect_clean "$NULLPTR" --extra-arg=-MD s.cpp -- "$cxx"
    [ -z "$(find . -name '*.d')" ] || fail "preprocessing wrote a dependency file"

    # Git Bash on Windows copies instead of linking.
    mkdir -p real/sub real/inc
    ln -s real/sub link
    if [ -L link ]; then
        echo "Test 21: headers behind a symlink"
        echo 'inline int *l = nullptr;' > inc/l.h
        echo 'inline int *l = 0; // NOLINT' > real/inc/l.h
        echo '#include "l.h"' > l.cpp
        expect_clean "$NULLPTR" "$FATAL" '--header-filter=.*' l.cpp -- "$cxx" -Ilink/../inc
        echo 'inline int *l = 0;' > real/inc/l.h
        expect_error "$NULLPTR" "$FATAL" '--header-filter=.*' l.cpp -- "$cxx" -Ilink/../inc
    fi
}

test_preprocessed_input() {
    echo "--- preprocessed input"
    cd "$WORK/src"
    echo 'int *p = 0;' > pre.ii
    echo "Checks: '-*,modernize-use-override'" > .clang-tidy
    expect_clean "$FATAL" pre.ii -- clang++
    echo "Checks: '-*,modernize-use-nullptr'" > .clang-tidy
    expect_error "$FATAL" pre.ii -- clang++
    rm .clang-tidy
}

test_wrapper() {
    echo "--- clang-tidy behind a wrapper script"
    local real wrapper="$WORK/bin/clang-tidy"
    real=$(command -v "$TIDY")
    mkdir -p "$WORK/bin"
    printf '#!/bin/sh\nexec "%s/target" "$@"\n' "$WORK/bin" > "$wrapper"
    printf '#!/bin/sh\nexec "%s" "$@"\n' "$real" > "$WORK/bin/target"
    chmod +x "$WORK/bin/"*
    cd "$WORK/src"
    echo 'int wrapped;' > wr.cpp
    TIDY="$wrapper" expect_clean "$NULLPTR" wr.cpp -- clang++
    cat > "$WORK/bin/target" <<'SH'
#!/bin/sh
[ "$1" = --version ] && echo "LLVM version 99.0.0" && exit 0
[ "$1" = --dump-config ] && exec "$REAL_TIDY" "$@"
exit 1
SH
    export REAL_TIDY="$real"
    # The server remembers the version of a compiler for as long as it runs.
    "$SCCACHE" --stop-server >/dev/null
    TIDY="$wrapper" expect_error "$NULLPTR" wr.cpp -- clang++
}

test_no_compiler() {
    echo "--- no compiler in the compile command"
    cd "$WORK/src"
    echo 'int *p = nullptr;' > a.cpp
    expect_clean "$NULLPTR" "$FATAL" a.cpp --
    expect_clean "$NULLPTR" "$FATAL" a.cpp -- -std=c++17
    echo 'int *p = 0;' > a.cpp
    expect_error "$NULLPTR" "$FATAL" a.cpp -- -std=c++17
    echo 'int x;' > x.cpp
    expect_clean "$NULLPTR" --load=./missing.so x.cpp -- clang++
}

test_basedirs() {
    local cxx="$1" dir
    echo "--- checkouts share clean runs"
    for dir in one two; do
        mkdir -p "$WORK/$dir/inc"
        echo '#include "inc/b.h"' > "$WORK/$dir/b.cpp"
        echo 'inline int *b = nullptr; // comment' > "$WORK/$dir/inc/b.h"
        echo "Checks: '-*,modernize-use-nullptr'" > "$WORK/$dir/.clang-tidy"
    done
    local sep=:
    dir="$WORK"
    if command -v cygpath >/dev/null; then
        sep=';'
        dir=$(cygpath -m "$WORK")
    fi
    export SCCACHE_BASEDIRS="$dir/one$sep$dir/two"
    restart_server
    for dir in one two; do
        cd "$WORK/$dir"
        expect_clean "$FATAL" b.cpp -- "$cxx" "-I$PWD/inc"
    done
    expect_hits 1 "second checkout"
    echo 'inline int *b = 0; // comment' > inc/b.h
    expect_error "$FATAL" '--header-filter=.*' b.cpp -- "$cxx" "-I$PWD/inc"

    echo "--- a header filter on the checkout path"
    for dir in one two; do
        echo 'inline int *b = 0; // comment' > "$WORK/$dir/inc/b.h"
    done
    cd "$WORK/one"
    expect_clean "$FATAL" '--header-filter=.*two.inc.*' b.cpp -- "$cxx" "-I$PWD/inc"
    cd "$WORK/two"
    expect_error "$FATAL" '--header-filter=.*two.inc.*' b.cpp -- "$cxx" "-I$PWD/inc"

    # On Windows the guard that the check wants isn't a valid identifier.
    if ! command -v cygpath >/dev/null; then
        test_header_guard "$cxx"
    fi
    unset SCCACHE_BASEDIRS
    restart_server
}

test_header_guard() {
    local cxx="$1" dir
    echo "--- a check on the checkout path"
    local guard='--checks=-*,llvm-header-guard'
    for dir in one two; do
        echo '#include "inc/g.h"' > "$WORK/$dir/g.cpp"
    done
    cd "$WORK/one"
    printf '#ifndef G\n#define G\n#endif\n' > inc/g.h
    "$TIDY" "${MODE[@]}" "$guard" '--header-filter=.*' --fix g.cpp -- "$cxx" &>/dev/null
    cp inc/g.h ../two/inc/g.h
    expect_clean "$guard" "$FATAL" '--header-filter=.*' g.cpp -- "$cxx" "-I$PWD/inc"
    cd "$WORK/two"
    expect_error "$guard" "$FATAL" '--header-filter=.*' g.cpp -- "$cxx" "-I$PWD/inc"
}

if [ -n "${CL_EXE:-}" ]; then
    MODE=(--extra-arg-before=--driver-mode=cl)
    test_compiler "$CL_EXE" /FI
    test_basedirs "$CL_EXE"
    MODE=()
else
    for cxx in clang++ g++; do
        if ! command -v "$cxx" >/dev/null; then
            echo "SKIP: no $cxx"
            continue
        fi
        test_compiler "$cxx" -include
        test_basedirs "$cxx"
    done
fi
test_no_compiler
test_preprocessed_input
if ! command -v cygpath >/dev/null; then
    test_wrapper
fi

echo "PASS: clang-tidy test"
