use std::fs::{File, TryLockError};

/// A free TCP port that other tests won't pick until this is dropped. The OS can
/// reuse a probed port right away, so it's also claimed with a file lock, which
/// is released even if the process is killed. Lock files are never deleted.
pub struct PortReservation {
    pub port: u16,
    _lock: File,
}

impl PortReservation {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join("sccache_test_ports");
        std::fs::create_dir_all(&dir).unwrap();
        for _ in 0..100 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let path = dir.join(port.to_string());
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .unwrap_or_else(|e| panic!("failed to open {}: {e}", path.display()));
            match file.try_lock() {
                Ok(()) => return PortReservation { port, _lock: file },
                Err(TryLockError::WouldBlock) => continue,
                Err(TryLockError::Error(e)) => panic!("failed to lock {}: {e}", path.display()),
            }
        }
        panic!("no free port that isn't locked in {}", dir.display());
    }
}
