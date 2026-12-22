use env_logger::{Builder, Target};
use log::Level;
use logforth_syslog::{
    Facility, Sender, Severity, SyslogHeader, UdpSender, UtcOffset, format_rfc3164,
};
use std::env;
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::path::Path;

pub fn init(name: &str, level: Option<Level>, warn: impl FnOnce(String)) -> bool {
    // SCCACHE_LOG installs the stderr logger before parsing the command line.
    let Some(level) = level.filter(|_| env::var(sccache::LOGGING_ENV).is_err()) else {
        return false;
    };
    let paths = ["/dev/log", "/var/run/syslog", "/var/run/log"].map(Path::new);
    let (target, header) = match connect(&paths, 601, 514) {
        Ok(socket) => socket,
        Err(err) => {
            warn(format!(
                "--syslog disabled: failed to open syslog socket: {err}"
            ));
            return false;
        }
    };
    logger(target, header.with_app_name(name), level)
        .try_init()
        .is_ok()
}

// env_logger writes each formatted record to its pipe in a single write.
struct Syslog(Sender);

impl Write for Syslog {
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        self.0.send(record)?;
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn connect(paths: &[&Path], tcp: u16, udp: u16) -> io::Result<(Target, SyslogHeader)> {
    let header = SyslogHeader::from_system().with_facility(Facility::Daemon);
    let pipe = |sender| Target::Pipe(Box::new(Syslog(sender)));
    for path in paths {
        match Sender::unix(path) {
            Ok(sender) => return Ok((pipe(sender), header.without_hostname())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => break,
        }
    }

    let local = Ipv4Addr::LOCALHOST;
    // The previous TCP backend wrote raw RFC 3164 records without a delimiter.
    let target = match TcpStream::connect((local, tcp)) {
        Ok(stream) => Target::Pipe(Box::new(stream)),
        Err(_) => pipe(UdpSender::bind_connect((local, 0), (local, udp))?.into()),
    };
    Ok((target, header))
}

fn logger(target: Target, header: SyslogHeader, level: Level) -> Builder {
    let mut builder = Builder::new();
    builder
        .target(target)
        .filter_level(level.to_level_filter())
        .format(move |buf, record| {
            let severity = match record.level() {
                Level::Error => Severity::Error,
                Level::Warn => Severity::Warning,
                Level::Info => Severity::Informational,
                Level::Debug | Level::Trace => Severity::Debug,
            };
            let now = chrono::Local::now();
            let offset =
                UtcOffset::from_seconds(now.offset().local_minus_utc()).unwrap_or(UtcOffset::UTC);
            let mut prefix = Vec::with_capacity(128);
            format_rfc3164(&mut prefix, &header, severity, now.into(), offset, b"")
                .map_err(io::Error::other)?;
            buf.write_all(&prefix)?;
            write!(buf, "{}", record.args())
        });
    builder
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
        let (target, header) = connect(paths, tcp, udp).unwrap();
        let logger = logger(
            target,
            header.with_app_name("sccache-scheduler"),
            Level::Warn,
        )
        .build();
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
                    "syslog::tests::uses_first_unix_socket_and_filters_by_level",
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
        assert_record(&bytes, r"\S+ ", "");

        send_records(&[], 0, port);
        udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut bytes = [0; 256];
        let len = udp.recv(&mut bytes).unwrap();
        assert_record(&bytes[..len], r"\S+ ", "");
    }
}
