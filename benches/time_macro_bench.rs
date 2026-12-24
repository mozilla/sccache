// Copyright 2026 Mozilla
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

//! Benchmarks for the time macro search done while hashing the files of a
//! compilation in preprocessor cache mode, on contents shaped like system
//! headers.
//!
//! The time macro benchmarks in `sccache_bench.rs` use data without a single
//! `_`, which the search skips over much faster than real headers, where
//! reserved identifiers such as `__first` or `__attribute__` are everywhere.
//! They are kept in their own file so that adding them does not change the
//! code layout, and with it the simulated results, of the other benchmarks.

use divan::{Bencher, black_box};
use sccache::util::{Digest, TimeMacroFinder};

/// Number of headers, about what a C++ file including a few standard headers
/// pulls in.
const HEADERS: usize = 300;

/// About 4KB of code in the style of libstdc++ and glibc headers, different
/// for each `index`.
fn header_contents(index: usize) -> Vec<u8> {
    let lines = [
        "  template<typename _InputIterator, typename _Tp>\n",
        "    _GLIBCXX20_CONSTEXPR inline _InputIterator\n",
        "    __find_if(_InputIterator __first, _InputIterator __last, _Tp __val)\n",
        "    {\n",
        "      while (__first != __last && !(*__first == __val))\n",
        "\t++__first;\n",
        "      return __first;\n",
        "    }\n",
        "extern int __fpclassify (double __value) __THROW __attribute__ ((__const__));\n",
        "extern void *memcpy (void *__restrict __dest, const void *__restrict __src,\n",
        "#if __cplusplus >= 201103L && defined(__GXX_EXPERIMENTAL_CXX0X__)\n",
        "      typedef typename __traits_type::__difference_type difference_type;\n",
        "  /// @brief Returns the time remaining before __timeout, see __timed_wait.\n",
        "#endif // __GLIBCXX_TYPE_INT_N_0\n",
    ];
    let mut contents = format!("// header {index}\n").into_bytes();
    let mut i = index;
    while contents.len() < 4096 {
        contents.extend_from_slice(lines[i % lines.len()].as_bytes());
        i += 1;
    }
    contents
}

/// Benchmark looking for time macros in headers that use none, as when they
/// are hashed for the first time.
#[divan::bench]
fn time_macro_finder_headers(bencher: Bencher) {
    let headers: Vec<_> = (0..HEADERS).map(header_contents).collect();

    bencher.bench(|| {
        for header in &headers {
            let mut finder = TimeMacroFinder::new();
            finder.find_time_macros(black_box(header));
            assert!(!finder.found_time_macros());
        }
    });
}

/// Benchmark hashing headers while looking for time macros in them, which is
/// what direct mode does with every header it has not hashed yet.
#[divan::bench]
fn digest_with_time_macros_headers(bencher: Bencher) {
    let headers: Vec<_> = (0..HEADERS).map(header_contents).collect();

    bencher.bench(|| {
        for header in &headers {
            black_box(Digest::reader_sync_time_macros(black_box(header.as_slice())).unwrap());
        }
    });
}

/// Benchmark looking for time macros in a large file that uses `__DATE__` and
/// `__TIMESTAMP__`, on lines between plenty of other reserved identifiers.
#[divan::bench]
fn time_macro_finder_large_file_with_macros(bencher: Bencher) {
    let mut data: Vec<u8> = (0..256).flat_map(header_contents).collect();
    let middle = data.len() / 2;
    data.splice(
        middle..middle,
        b"static const char __build_info[] = __DATE__ \" \" __TIMESTAMP__;\n"
            .iter()
            .copied(),
    );

    bencher.bench(|| {
        let mut finder = TimeMacroFinder::new();
        for chunk in data.chunks(128 * 1024) {
            finder.find_time_macros(black_box(chunk));
        }
        assert!(finder.found_date() && finder.found_timestamp() && !finder.found_time());
        black_box(finder.found_time_macros())
    });
}

fn main() {
    divan::main();
}
