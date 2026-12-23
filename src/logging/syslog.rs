use logforth::append::Filtered;
use logforth::append::syslog::{Facility, SocketSyslogBuilder, SyslogFormat, SyslogHeader};
use logforth::error::Error;
use logforth::filter::LevelFilter;
use logforth::record::Level;
use std::error::Error as _;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

pub(super) fn connect(name: &str, level: Level) -> Result<Filtered, Error> {
    let paths = ["/dev/log", "/var/run/syslog", "/var/run/log"].map(Path::new);
    let socket = open(name, &paths, 601, 514)?;
    Ok(appender(socket, level))
}

fn appender(socket: SocketSyslogBuilder, level: Level) -> Filtered {
    let appender = socket.format(SyslogFormat::rfc3164()).build();
    Filtered::new(appender).filter(LevelFilter::MoreSevereEqual(level))
}

fn open(name: &str, paths: &[&Path], tcp: u16, udp: u16) -> Result<SocketSyslogBuilder, Error> {
    let header = SyslogHeader::from_system()
        .with_facility(Facility::Daemon)
        .with_app_name(name);
    for path in paths {
        match SocketSyslogBuilder::unix(path) {
            Ok(socket) => return Ok(socket.header(header.without_hostname())),
            Err(err) => {
                let cause = err.source().and_then(|e| e.downcast_ref::<io::Error>());
                if cause.map(io::Error::kind) != Some(io::ErrorKind::NotFound) {
                    break;
                }
            }
        }
    }
    let local = Ipv4Addr::LOCALHOST;
    let socket = SocketSyslogBuilder::tcp((local, tcp))
        .or_else(|_| SocketSyslogBuilder::udp_bind((local, 0), (local, udp)))?;
    Ok(socket.header(header))
}

#[cfg(test)]
mod tests {
    use super::*;
    use log::Log;
    use std::io::Read;
    use std::net::{TcpListener, UdpSocket};
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::time::Duration;

    fn send_records(paths: &[&Path], tcp: u16, udp: u16) {
        let socket = open("sccache-scheduler", paths, tcp, udp).unwrap();
        let text = crate::logging::text_output("debug/^$", false).unwrap();
        let syslog = appender(socket, Level::Warn);
        let logger = crate::logging::build_logger(Some(text), Some(syslog));
        assert_eq!(logger.max_level(), log::LevelFilter::Debug);
        for level in [log::Level::Info, log::Level::Warn] {
            logger.log(
                &log::Record::builder()
                    .level(level)
                    .args(format_args!("scheduler {level}"))
                    .build(),
            );
        }
    }

    fn assert_record(bytes: &[u8], host: &str, terminator: &str) {
        let wire = std::str::from_utf8(bytes).unwrap();
        let pattern = format!(
            r"^<28>[A-Z][a-z]{{2}} [ \d]\d \d\d:\d\d:\d\d {host}sccache-scheduler\[{}\]: scheduler WARN{terminator}$",
            std::process::id()
        );
        assert!(
            regex::Regex::new(&pattern).unwrap().is_match(wire),
            "{wire:?}"
        );
    }

    #[test]
    fn uses_first_unix_socket_and_filters_by_level() {
        // Isolate the process-wide time zone and its cache from other tests.
        const TZ: &str = "NPT-5:45";
        if std::env::var("TZ").as_deref() != Ok(TZ) {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "logging::syslog::tests::uses_first_unix_socket_and_filters_by_level",
                ])
                .env("TZ", TZ)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("dev-log");
        let second = dir.path().join("var-run-syslog");
        let socket = UnixDatagram::bind(&first).unwrap();
        let _fallback = UnixDatagram::bind(&second).unwrap();
        let start = chrono::Utc::now().timestamp();
        send_records(&[&first, &second], 0, 0);
        let end = chrono::Utc::now().timestamp();
        socket.set_nonblocking(true).unwrap();
        let mut bytes = [0; 256];
        let len = socket.recv(&mut bytes).unwrap();
        assert_record(&bytes[..len], "", "");
        let wire = std::str::from_utf8(&bytes[..len]).unwrap();
        let zone = chrono::FixedOffset::east_opt(5 * 3600 + 45 * 60).unwrap();
        assert!(
            (start..=end).any(|sec| {
                let local = chrono::DateTime::from_timestamp_secs(sec)
                    .unwrap()
                    .with_timezone(&zone);
                wire.starts_with(&format!("<28>{} ", local.format("%b %e %T")))
            }),
            "{wire:?}"
        );
    }

    #[test]
    fn skips_missing_paths_and_nul_terminates_unix_streams() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("var-run-log");
        let listener = UnixListener::bind(&path).unwrap();
        send_records(&[&dir.path().join("missing"), &path], 0, 0);
        listener.set_nonblocking(true).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        assert_record(&bytes, "", "\0");
    }

    #[test]
    fn falls_back_to_local_tcp_then_udp() {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = udp.local_addr().unwrap().port();
        send_records(&[], tcp.local_addr().unwrap().port(), port);
        tcp.set_nonblocking(true).unwrap();
        let (mut stream, _) = tcp.accept().unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        assert_record(&bytes, r"\S+ ", "\n");

        send_records(&[], 0, port);
        udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut bytes = [0; 256];
        let len = udp.recv(&mut bytes).unwrap();
        assert_record(&bytes[..len], r"\S+ ", "");
    }
}
