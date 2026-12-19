// Copyright 2016 Mozilla Foundation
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

#![deny(rust_2018_idioms)]
#![allow(
    clippy::type_complexity,
    clippy::new_without_default,
    clippy::blocks_in_conditions
)]
#![recursion_limit = "256"]

#[macro_use]
extern crate log;
#[cfg(feature = "rouille")]
#[macro_use(router)]
extern crate rouille;
// To get macros in scope, this has to be first.
#[cfg(test)]
#[macro_use]
mod test;

#[macro_use]
pub mod errors;

pub mod cache;
mod client;
mod cmdline;
mod commands;
mod compiler;
pub mod config;
pub mod dist;
mod dtlto;
mod git;
mod jobserver;
pub mod lru_disk_cache;
mod mock_command;
#[cfg(feature = "monitor")]
mod monitor;
mod net;
mod protocol;
pub mod server;
#[doc(hidden)]
pub mod util;

// For benches/sccache_bench.rs.
#[doc(hidden)]
pub use compiler::PreprocessorCacheEntry;

use std::env;

/// VERSION is the pkg version of sccache.
///
/// This version is safe to be used in cache services to indicate the version
/// that sccache ie.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Used to denote the environment variable that controls
/// logging for sccache, and sccache-dist.
pub const LOGGING_ENV: &str = "SCCACHE_LOG";

// See `--cfg pgo_training` in scripts/build-pgo.sh.
#[cfg(all(pgo_training, windows))]
unsafe extern "C" {
    fn __llvm_profile_write_file() -> i32;
}

/// Terminates the process with `code`, flushing the PGO counters when the
/// binary was built for profile training on Windows.
fn exit(code: i32) -> ! {
    #[cfg(all(pgo_training, windows))]
    // SAFETY: the profiling runtime that defines it is linked in by the
    // `-Cprofile-generate` build that sets this cfg.
    unsafe {
        __llvm_profile_write_file();
    }
    std::process::exit(code)
}

pub fn main() {
    let command = match cmdline::try_parse() {
        Ok(cmd) => cmd,
        Err(e) => match e.downcast::<clap::error::Error>() {
            // Not `clap_err.exit()`: `--version` must also go through `exit`, the
            // PGO training reads the profile it writes to find sccache's.
            Ok(clap_err) => {
                let _ = clap_err.print();
                exit(clap_err.exit_code())
            }
            Err(some_other_err) => {
                println!("sccache: {some_other_err}");
                for source in some_other_err.chain().skip(1) {
                    println!("sccache: caused by: {source}");
                }
                exit(1);
            }
        },
    };

    if let Err(e) = init_logging(&command) {
        eprintln!("sccache: error: {}", e);
        exit(2);
    }

    #[cfg(feature = "redis")]
    init_rustls_provider();

    exit(match commands::run_command(command) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("sccache: error: {}", e);
            for e in e.chain().skip(1) {
                eprintln!("sccache: caused by: {}", e);
            }
            2
        }
    });
}

/// Installs `aws_lc_rs` as the default `rustls` provider for `redis`, which
/// calls `ClientConfig::builder()` and panics if zero or multiple are enabled.
#[cfg(feature = "redis")]
pub(crate) fn init_rustls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn init_logging(command: &cmdline::Command) -> anyhow::Result<()> {
    if env::var(LOGGING_ENV).is_ok() {
        let mut builder = env_logger::Builder::from_env(LOGGING_ENV);

        // Enable millisecond precision timestamps if SCCACHE_LOG_MILLIS is set
        if env::var("SCCACHE_LOG_MILLIS").is_ok() {
            builder.format_timestamp_millis();
        }

        // A compiler wrapper (`sccache <compiler> ...`) shares stderr with the
        // wrapped compiler, and build tools such as libtool treat anything on
        // stderr from a feature probe as a failure. SCCACHE_ERROR_LOG moves the
        // client's records to that file, as it already does for the server.
        if matches!(command, cmdline::Command::Compile { .. })
            && env::var("SCCACHE_ERROR_LOG").is_ok_and(|path| !path.is_empty())
        {
            let (file, _) = commands::create_error_log()?;
            builder.target(env_logger::Target::Pipe(Box::new(file)));
        }

        builder
            .try_init()
            .map_err(|e| anyhow::anyhow!("Failed to initialize logging: {e:?}"))?;
    }
    Ok(())
}
