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
mod jobserver;
pub mod lru_disk_cache;
mod mock_command;
mod net;
mod protocol;
pub mod server;
#[doc(hidden)]
pub mod util;

// For benches/sccache_bench.rs.
#[doc(hidden)]
pub use compiler::PreprocessorCacheEntry;

use logforth::append::Stderr;
use logforth::bridge::log::LogBridge;
use logforth::filter::rustlog::RustLogFilterBuilder;
use logforth::layout::TextLayout;
use logforth::{Diagnostic, Layout};
use std::env;
use std::fs::File;
use std::io::{IsTerminal, Write};
use std::sync::Mutex;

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

#[derive(Debug)]
struct FilePipe {
    file: Mutex<File>,
    layout: TextLayout,
}

impl logforth::Append for FilePipe {
    fn append(
        &self,
        record: &logforth::record::Record<'_>,
        diags: &dyn Diagnostic,
    ) -> Result<(), logforth::Error> {
        let mut bytes = Vec::new();
        self.layout.format(record, diags, &mut bytes)?;
        bytes.push(b'\n');
        self.file
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_all(&bytes)
            .map_err(|e| logforth::Error::new("failed to write error log").with_source(e))
    }

    fn flush(&self) -> Result<(), logforth::Error> {
        self.file
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flush()
            .map_err(|e| logforth::Error::new("failed to flush error log").with_source(e))
    }
}

fn init_logging(command: &cmdline::Command) -> anyhow::Result<()> {
    if env::var_os(LOGGING_ENV).is_none() {
        return Ok(());
    }
    let filter = RustLogFilterBuilder::from_env(LOGGING_ENV)?.build();
    let layout =
        TextLayout::new()
            .utc()
            .precision(if env::var_os("SCCACHE_LOG_MILLIS").is_some() {
                3
            } else {
                0
            });

    let builder = logforth::builder();
    // Build tools such as libtool treat stderr from a compiler feature probe as a failure.
    let builder = if matches!(command, cmdline::Command::Compile { .. })
        && env::var("SCCACHE_ERROR_LOG").is_ok_and(|path| !path.is_empty())
    {
        let pipe = FilePipe {
            file: Mutex::new(commands::create_error_log()?.into()),
            layout: layout.no_color(),
        };
        builder
            .error_sink(logforth::error::BlackHoleErrorSink::default())
            .dispatch(|d| d.filter(filter).append(pipe))
    } else {
        let layout = if std::io::stderr().is_terminal() {
            layout
        } else {
            layout.no_color()
        };
        builder.dispatch(|d| d.filter(filter).append(Stderr::new().with_layout(layout)))
    };

    LogBridge::new(builder.build()).try_install()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_pipe_formats_utc_records() {
        for (precision, fraction) in [(0, ""), (3, r"\.\d{3}")] {
            let file = tempfile::NamedTempFile::new().unwrap();
            let pipe = FilePipe {
                file: Mutex::new(file.reopen().unwrap()),
                layout: TextLayout::new().utc().precision(precision).no_color(),
            };
            let logger = logforth::builder().dispatch(|d| d.append(pipe)).build();
            logforth::info!(logger, "file record");
            logger.flush();
            let line = std::fs::read_to_string(file.path()).unwrap();
            let pattern = format!(
                r"^\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}}{fraction}Z\s+INFO\s+.*file record\n$"
            );
            assert!(
                regex::Regex::new(&pattern).unwrap().is_match(&line),
                "{line:?}"
            );
            assert!(!line.contains('\x1b'));
        }
    }
}
