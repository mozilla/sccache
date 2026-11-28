use std::fs::{File, TryLockError};

/// A free TCP port that other test processes won't pick until this is dropped.
/// The OS can hand the same port out again as soon as the probing listener
/// closes, so the port is also claimed with a lock on a file in a shared temp
/// directory. The lock goes away with the process, so a killed test doesn't
/// leave the port claimed. The files are never removed: unlinking one while
/// another process has it open would let two processes lock the same port.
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
