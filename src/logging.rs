use crate::{LOGGING_ENV, cmdline, commands};
use logforth::append::{Append, Filtered, Stderr};
use logforth::bridge::log::LogBridge;
use logforth::context::Context;
use logforth::error::{BlackHoleErrorSink, Error};
use logforth::filter::rustlog::RustLogFilter;
use logforth::filter::{Filter, FilterResult, LevelHint};
use logforth::layout::Layout;
use logforth::layout::text::{TextLayout, color};
use logforth::record::{Level, Record};
use regex::Regex;
use std::env;
use std::io::Write;

#[cfg(all(feature = "dist-server", unix))]
mod syslog;

pub(crate) fn init(command: &cmdline::Command) -> anyhow::Result<()> {
    install(matches!(command, cmdline::Command::Compile { .. }), None)
}

#[cfg(all(feature = "dist-server", unix))]
pub fn init_dist_logging(
    syslog: Option<(&str, Level)>,
    warn: impl FnOnce(String),
) -> anyhow::Result<()> {
    let syslog = syslog.and_then(|(name, level)| {
        syslog::connect(name, level)
            .inspect_err(|err| warn(format!("--syslog disabled: {err:#}")))
            .ok()
    });
    install(false, syslog)
}

fn install(compile: bool, syslog: Option<Filtered>) -> anyhow::Result<()> {
    let text = env::var(LOGGING_ENV)
        .ok()
        .map(|spec| text_output(&spec, compile))
        .transpose()?;
    if text.is_some() || syslog.is_some() {
        build_logger(text, syslog).try_install()?;
    }
    Ok(())
}

fn build_logger(text: Option<Filtered>, syslog: Option<Filtered>) -> LogBridge {
    let mut builder = logforth::builder().error_sink(BlackHoleErrorSink::new());
    for output in text.into_iter().chain(syslog) {
        builder = builder.append(output);
    }
    LogBridge::new(builder.build())
}

fn text_output(spec: &str, compile: bool) -> anyhow::Result<Filtered> {
    let (directives, pattern) = spec.split_once('/').unwrap_or((spec, ""));
    let filter = directives.parse::<RustLogFilter>()?;
    let millis = env::var_os("SCCACHE_LOG_MILLIS").is_some();
    let layout = TextLayout::new()
        .utc()
        .no_file()
        .precision(if millis { 3 } else { 0 });

    // Some build tools treat any compiler probe output on stderr as a failure.
    let output = if compile && env::var("SCCACHE_ERROR_LOG").is_ok_and(|path| !path.is_empty()) {
        let (file, _) = commands::create_error_log()?;
        Filtered::new(ErrorLog { file, layout })
    } else {
        Filtered::new(Stderr::new().layout(layout.color(color::stderr())))
    };
    let mut output = output.filter(filter);
    if !pattern.is_empty() {
        output = output.filter(MessageFilter(Regex::new(pattern)?));
    }
    Ok(output)
}

// SCCACHE_LOG accepts a /regex suffix that applies to the message before formatting.
#[derive(Debug)]
struct MessageFilter(Regex);

impl Filter for MessageFilter {
    fn level_hint(&self, _: Level) -> LevelHint {
        LevelHint::MayDefer
    }

    fn filter(&self, record: &Record<'_>, _: &dyn Context) -> FilterResult {
        if record
            .message()
            .is_some_and(|msg| self.0.is_match(&msg.to_cow()))
        {
            FilterResult::Neutral
        } else {
            FilterResult::Reject
        }
    }
}

// Reuse the file opened by create_error_log so a missing parent directory stays an error.
#[derive(Debug)]
struct ErrorLog {
    file: fs_err::File,
    layout: TextLayout,
}

impl Append for ErrorLog {
    fn append(&self, record: &Record<'_>, ctx: &dyn Context) -> Result<(), Error> {
        let mut line = Vec::new();
        self.layout.format(record, ctx, &mut line)?;
        line.push(b'\n');
        (&self.file)
            .write_all(&line)
            .map_err(|e| Error::new("failed to write error log").with_source(e))
    }
}
