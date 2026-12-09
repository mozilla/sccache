// Copyright 2022 <LovecraftianHorror@pm.me>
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

use std::{
    env,
    ffi::OsString,
    fmt, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
    sync::Mutex,
    time::SystemTime,
};

use anyhow::{anyhow, bail};
use clap::{Arg, ArgGroup, Command as ClapCommand, ValueEnum};
use logforth_syslog::{Facility, Sender, Severity, SyslogContext, UtcOffset, format_rfc3164};
use sccache::{config, dist::ServerId};

use crate::cmdline::{AuthSubcommand, Command};

#[derive(Debug, Clone)]
struct TokenLength(usize);

impl TokenLength {
    fn as_bytes(&self) -> usize {
        self.0 / 8
    }

    fn from_bits(bits: &str) -> anyhow::Result<Self> {
        let bits: usize = bits.parse()?;

        if bits & 0x7 != 0 {
            Err(anyhow!("Number of bits must be divisible by 8"))
        } else if bits < 64 {
            Err(anyhow!(
                "Number of bits must be greater than or equal to 64"
            ))
        } else if bits > 4_096 {
            Err(anyhow!("Number of bits must be less than or equal to 4096"))
        } else {
            Ok(Self(bits))
        }
    }
}

impl fmt::Display for TokenLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl FromStr for LogLevel {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let variant = match s {
            "error" => Self::Error,
            "warn" => Self::Warn,
            "info" => Self::Info,
            "debug" => Self::Debug,
            "trace" => Self::Trace,
            _ => bail!("Unknown log level: {:?}", s),
        };

        Ok(variant)
    }
}

impl From<LogLevel> for log::LevelFilter {
    fn from(log_level: LogLevel) -> Self {
        match log_level {
            LogLevel::Error => Self::Error,
            LogLevel::Warn => Self::Warn,
            LogLevel::Info => Self::Info,
            LogLevel::Debug => Self::Debug,
            LogLevel::Trace => Self::Trace,
        }
    }
}

fn flag_infer_long(name: &'static str) -> Arg {
    Arg::new(name).long(name)
}

fn get_clap_command() -> ClapCommand {
    let syslog = flag_infer_long("syslog")
        .help("Log to the syslog with LEVEL")
        .value_name("LEVEL")
        .value_parser(clap::value_parser!(LogLevel));
    let config_with_help_message = |help: &'static str| {
        flag_infer_long("config")
            .help(help)
            .value_name("PATH")
            .value_parser(clap::value_parser!(PathBuf))
    };

    ClapCommand::new(env!("CARGO_PKG_NAME"))
        .version(env!("CARGO_PKG_VERSION"))
        .subcommand_required(true)
        .subcommand(
            ClapCommand::new("auth")
                .about("Helper commands to generate authentication tokens")
                .subcommand_required(true)
                .subcommand(ClapCommand::new("generate-jwt-hs256-key"))
                .subcommand(
                    ClapCommand::new("generate-jwt-hs256-server-token")
                        .args(&[
                            flag_infer_long("server")
                                .help("Generate a key for the specified server")
                                .value_name("SERVER_ADDR")
                                .value_parser(clap::value_parser!(SocketAddr))
                                .required(true),
                            flag_infer_long("secret-key")
                                .help("Use specified key to create the token")
                                .value_name("KEY")
                                // a key from `generate-jwt-hs256-key` can start with `-`
                                .allow_hyphen_values(true),
                            config_with_help_message(
                                "Use the key from the scheduler config file at PATH",
                            ),
                        ])
                        .group(
                            ArgGroup::new("key_source_mutual_exclusion")
                                .args(["config", "secret-key"])
                                .required(true),
                        ),
                )
                .subcommand(
                    ClapCommand::new("generate-shared-token").arg(
                        flag_infer_long("bits")
                            .help("Use the specified number of bits of randomness")
                            .value_name("BITS")
                            .default_value("256")
                            .value_parser(TokenLength::from_bits),
                    ),
                ),
        )
        .subcommand(
            ClapCommand::new("scheduler")
                .about(
                    "Launch as a scheduler, to dispatch distributed builds across multiple servers",
                )
                .args(&[
                    config_with_help_message("Use the scheduler config file at PATH")
                        .required(true),
                    syslog.clone(),
                ]),
        )
        .subcommand(
            ClapCommand::new("server")
                .about("Launch as a server, to handle distributed builds assigned by the scheduler")
                .args(&[
                    config_with_help_message("Use the server config file at PATH").required(true),
                    syslog,
                ]),
        )
}

const UNIX_SYSLOG_PATHS: [&str; 2] = ["/dev/log", "/var/run/log"];

struct SyslogLogger {
    sender: Mutex<Sender>,
    context: SyslogContext,
    level: log::LevelFilter,
}

impl SyslogLogger {
    fn connect(
        paths: &[impl AsRef<Path>],
        name: &str,
        level: log::LevelFilter,
    ) -> io::Result<Self> {
        for path in paths {
            let sender = match Sender::unix(path.as_ref()) {
                Ok(sender) => sender,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            return Ok(Self {
                sender: Mutex::new(sender),
                context: SyslogContext::empty()
                    .with_facility(Facility::Daemon)
                    .with_app_name(name)
                    .with_proc_id(std::process::id().to_string()),
                level,
            });
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no syslog unix socket found",
        ))
    }
}

impl log::Log for SyslogLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= self.level && metadata.level() <= log::STATIC_MAX_LEVEL
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let severity = match record.level() {
            log::Level::Error => Severity::Error,
            log::Level::Warn => Severity::Warning,
            log::Level::Info => Severity::Informational,
            log::Level::Debug | log::Level::Trace => Severity::Debug,
        };
        let message = record.args().to_string();
        let mut buf = Vec::new();
        let now = SystemTime::now();
        let offset = UtcOffset::from_seconds(
            chrono::DateTime::<chrono::Local>::from(now)
                .offset()
                .local_minus_utc(),
        )
        .unwrap_or(UtcOffset::UTC);
        if format_rfc3164(
            &mut buf,
            &self.context,
            severity,
            now,
            offset,
            message.as_bytes(),
        )
        .is_ok()
        {
            let mut sender = self.sender.lock().unwrap_or_else(|e| e.into_inner());
            let _ = sender.send(&buf);
        }
    }

    fn flush(&self) {
        let mut sender = self.sender.lock().unwrap_or_else(|e| e.into_inner());
        let _ = sender.flush();
    }
}

fn check_init_syslog(name: &str, log_level: LogLevel) {
    let level = log::LevelFilter::from(log_level);
    let Ok(logger) = SyslogLogger::connect(&UNIX_SYSLOG_PATHS, name, level) else {
        return;
    };
    if log::set_boxed_logger(Box::new(logger)).is_ok() {
        log::set_max_level(level);
    }
}

/// Parse commandline `args` into a `Result<Command>` to execute.
pub fn try_parse_from(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
) -> anyhow::Result<Command> {
    let matches = get_clap_command().try_get_matches_from(args)?;

    Ok(match matches.subcommand() {
        Some(("auth", matches)) => Command::Auth(match matches.subcommand() {
            // Size based on https://briansmith.org/rustdoc/ring/hmac/fn.recommended_key_len.html
            Some(("generate-jwt-hs256-key", _)) => AuthSubcommand::Base64 { num_bytes: 256 / 8 },
            Some(("generate-jwt-hs256-server-token", matches)) => {
                let server_addr = matches
                    .get_one("server")
                    .expect("`server` is required and it can be parsed to a `SocketAddr`");
                let server_id = ServerId::new(*server_addr);

                let secret_key = if matches.contains_id("config") {
                    let config_path = matches
                        .get_one::<PathBuf>("config")
                        .expect("`config` is required and it can be parsed to a `PathBuf`");
                    if let Some(config) = config::scheduler::from_path(config_path)? {
                        match config.server_auth {
                            config::scheduler::ServerAuth::JwtHS256 { secret_key } => secret_key,
                            config::scheduler::ServerAuth::Insecure
                            | config::scheduler::ServerAuth::Token { .. } => {
                                bail!("Scheduler not configured with JWT HS256")
                            }
                        }
                    } else {
                        bail!("Could not load config")
                    }
                } else {
                    matches
                        .get_one::<String>("secret-key")
                        .expect("`secret-key` is required")
                        .clone()
                };

                AuthSubcommand::JwtHS256ServerToken {
                    secret_key,
                    server_id,
                }
            }
            Some(("generate-shared-token", matches)) => {
                let token_bits = matches
                    .get_one::<TokenLength>("bits")
                    .expect("clap provides default");

                AuthSubcommand::Base64 {
                    num_bytes: token_bits.as_bytes(),
                }
            }
            _ => unreachable!("Subcommand is enforced by clap"),
        }),
        Some(("scheduler", matches)) => {
            if matches.contains_id("syslog") {
                let log_level = matches
                    .get_one::<LogLevel>("syslog")
                    .expect("`syslog` is required");
                check_init_syslog("sccache-scheduler", *log_level);
            }

            let config_path = matches
                .get_one::<PathBuf>("config")
                .expect("`config` is required");
            if let Some(config) = config::scheduler::from_path(config_path)? {
                Command::Scheduler(config)
            } else {
                bail!("Could not load config")
            }
        }
        Some(("server", matches)) => {
            if matches.contains_id("syslog") {
                let log_level = matches
                    .get_one::<LogLevel>("syslog")
                    .expect("`syslog` is required");
                check_init_syslog("sccache-buildserver", *log_level);
            }

            let config_path = matches
                .get_one::<PathBuf>("config")
                .expect("`config` is required");
            if let Some(config) = config::server::from_path(config_path)? {
                Command::Server(config)
            } else {
                bail!("Could not load config")
            }
        }
        _ => unreachable!("Subcommand is enforced by clap"),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::net::{UnixDatagram, UnixListener};

    use log::{Level, LevelFilter, Log, Record};

    use super::*;

    const EXE: &str = "sccache-dist";

    #[test]
    fn syslog_sends_filtered_rfc3164_datagrams() {
        let dir = tempfile::tempdir().unwrap();
        let missing_path = dir.path().join("missing");
        let sock_path = dir.path().join("log");
        let socket = UnixDatagram::bind(&sock_path).unwrap();
        socket.set_nonblocking(true).unwrap();
        let logger = SyslogLogger::connect(
            &[&missing_path, &sock_path],
            "sccache-scheduler",
            LevelFilter::Info,
        )
        .unwrap();

        for (level, enabled, message) in [
            (Level::Debug, false, "filtered"),
            (Level::Info, true, "ready"),
            (Level::Error, true, "failed"),
        ] {
            let args = format_args!("{message}");
            let record = Record::builder().level(level).args(args).build();
            assert_eq!(logger.enabled(record.metadata()), enabled);
            logger.log(&record);
        }

        let timestamp = regex::Regex::new(concat!(
            r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ",
            r"( [1-9]|[12][0-9]|3[01]) ([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$",
        ))
        .unwrap();
        let pid = std::process::id();
        let mut buf = [0; 256];
        for (priority, message) in [("<30>", "ready"), ("<27>", "failed")] {
            let len = socket.recv(&mut buf).unwrap();
            let packet = std::str::from_utf8(&buf[..len]).unwrap();
            let suffix = format!(" sccache-scheduler[{pid}]: {message}");
            let stamp = packet
                .strip_prefix(priority)
                .unwrap()
                .strip_suffix(&suffix)
                .unwrap();
            assert!(timestamp.is_match(stamp), "{packet}");
        }
        assert_eq!(
            socket.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn syslog_uses_nul_framing_on_unix_stream() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("log");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let logger =
            SyslogLogger::connect(&[&sock_path], "sccache-buildserver", LevelFilter::Warn).unwrap();

        for (level, message) in [(Level::Warn, "warning"), (Level::Error, "failed")] {
            logger.log(
                &Record::builder()
                    .level(level)
                    .args(format_args!("{message}"))
                    .build(),
            );
        }
        logger.flush();
        drop(logger);

        let (mut stream, _) = listener.accept().unwrap();
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).unwrap();
        let mut frames = payload.split(|&byte| byte == b'\0');
        let pid = std::process::id();
        for (priority, message) in [("<28>", "warning"), ("<27>", "failed")] {
            let frame = std::str::from_utf8(frames.next().unwrap()).unwrap();
            assert!(frame.starts_with(priority), "{frame}");
            assert!(
                frame.ends_with(&format!(" sccache-buildserver[{pid}]: {message}")),
                "{frame}"
            );
        }
        assert_eq!(frames.next(), Some([].as_slice()));
        assert_eq!(frames.next(), None);
    }

    #[test]
    fn syslog_reports_missing_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let paths = [dir.path().join("first"), dir.path().join("second")];
        let err = SyslogLogger::connect(&paths, "sccache-scheduler", LevelFilter::Info)
            .err()
            .expect("both socket paths are missing");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    fn auth_generate_shared_tokens_bits(bit_val: &'static str) -> Vec<&'static str> {
        vec![EXE, "auth", "generate-shared-token", "--bits", bit_val]
    }

    fn auth_generate_jwt_hs256_server_token(subcommand_args: &[&'static str]) -> Vec<&'static str> {
        let mut args = vec![EXE, "auth", "generate-jwt-hs256-server-token"];
        args.extend_from_slice(subcommand_args);
        args
    }

    #[test]
    fn debug_assert() {
        get_clap_command().debug_assert();
    }

    #[test]
    fn missing_required_subcommands_fails() {
        let args_sets = &[vec![EXE], vec![EXE, "auth"]];

        for args in args_sets {
            assert!(try_parse_from(args).is_err());
        }
    }

    #[test]
    fn invalid_token_bits_fails() {
        let invalid_vals = vec!["not_a_num", "58", "8000", "70"];

        for invalid_val in invalid_vals {
            let args = auth_generate_shared_tokens_bits(invalid_val);
            assert!(try_parse_from(args).is_err());
        }
    }

    #[test]
    fn auth_generate_server_token_needs_key_source() {
        let server_args = &["--server", "127.0.0.1:4321"];

        let no_key = auth_generate_jwt_hs256_server_token(server_args);
        assert!(try_parse_from(no_key).is_err());

        let mut too_many_keys = auth_generate_jwt_hs256_server_token(server_args);
        too_many_keys.extend_from_slice(&["--secret-key", "secret", "--config", "some/path.toml"]);
        assert!(try_parse_from(too_many_keys).is_err());
    }

    // This is all just to work around `PartialEq` not being on some of the values used in variants
    // for `Command` yet
    fn assert_args_parse_to_auth(args: Vec<&'static str>, ideal_auth: AuthSubcommand) {
        match try_parse_from(&args) {
            Ok(Command::Auth(auth)) => assert_eq!(auth, ideal_auth),
            _ => panic!("Bad parsing for: {:#?}", args),
        }
    }

    #[test]
    fn auth_generate_jwt_hs256_key_good() {
        let args = vec![EXE, "auth", "generate-jwt-hs256-key"];

        assert_args_parse_to_auth(args, AuthSubcommand::Base64 { num_bytes: 256 / 8 });
    }

    #[test]
    fn auth_generate_jwt_hs256_server_token_good() {
        let base = auth_generate_jwt_hs256_server_token(&["--server", "127.0.0.1:4321"]);
        let server_socket: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let server_id = ServerId::new(server_socket);

        let mut secret_key = base.clone();
        secret_key.extend_from_slice(&["--secret-key", "very secret"]);
        assert_args_parse_to_auth(
            secret_key,
            AuthSubcommand::JwtHS256ServerToken {
                server_id,
                secret_key: "very secret".to_owned(),
            },
        );
    }

    // `generate-jwt-hs256-key` prints URL-safe base64, so about one key in 64 starts with `-`
    #[test]
    fn auth_generate_jwt_hs256_server_token_secret_key_starting_with_hyphen() {
        let key = "-9LcjCfJykRqRV6hR4sb37JFaVEmSiXVPKr-GJGBtkU";
        let server_socket: SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let server_id = ServerId::new(server_socket);

        let key_first = auth_generate_jwt_hs256_server_token(&[
            "--secret-key",
            key,
            "--server",
            "127.0.0.1:4321",
        ]);
        let server_first = auth_generate_jwt_hs256_server_token(&[
            "--server",
            "127.0.0.1:4321",
            "--secret-key",
            key,
        ]);
        for args in [key_first, server_first] {
            assert_args_parse_to_auth(
                args,
                AuthSubcommand::JwtHS256ServerToken {
                    server_id,
                    secret_key: key.to_owned(),
                },
            );
        }

        // a forgotten key is still an error, not a key named after the next flag
        let missing_key =
            auth_generate_jwt_hs256_server_token(&["--secret-key", "--server", "127.0.0.1:4321"]);
        assert!(try_parse_from(missing_key).is_err());
    }

    #[test]
    fn auth_generate_shared_token_good() {
        let raw_to_expected_bit_vals = &[
            ("64", 64 / 8),
            ("128", 128 / 8),
            ("136", 136 / 8),
            ("4000", 4_000 / 8),
        ];

        for (raw, expected) in raw_to_expected_bit_vals {
            let args = auth_generate_shared_tokens_bits(raw);
            assert_args_parse_to_auth(
                args,
                AuthSubcommand::Base64 {
                    num_bytes: *expected,
                },
            );
        }
    }
}
