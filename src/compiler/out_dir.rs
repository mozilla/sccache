//! The check that a cached crate does not keep the `OUT_DIR` of another folder.
//!
//! With basedirs set, the key of a crate holds its `env-dep:OUT_DIR` without the Cargo build
//! root (#3051), so a crate that uses `include!(concat!(env!("OUT_DIR"), ...))` hits in each
//! folder and on each machine. But a crate that keeps the value, for example to read a file at
//! run time, holds the absolute `OUT_DIR` in its outputs: in another folder it would read the
//! files of the first one.
//!
//! rustc gets `--remap-path-prefix` for the `OUT_DIR`, which takes the folder out of the file
//! names in the outputs (debug info, panic locations, the source map in the metadata), but not
//! out of `env!` values. After the compile, an output that still holds the absolute `OUT_DIR`
//! keeps it as data. Then the entry holds a record with that `OUT_DIR`, and a hit in another
//! folder uses its own key, made from the key and its own `OUT_DIR`.
//!
//! A value that rustc computes from the path, for example its length, leaves no bytes and is
//! not found.

use crate::cache::{CacheRead, CacheWrite, FileObjectSource};
use crate::errors::*;
use crate::util::Digest;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The name of the record in a cache entry.
const RECORD: &str = "sccache-out-dir";

#[derive(Debug, Clone)]
pub struct OutDirCheck {
    /// The absolute `OUT_DIR` of this compile.
    out_dir: PathBuf,
    /// What rustc writes in place of `out_dir` in file names; the same in each folder.
    label: OsString,
    /// The prefix of log lines.
    prefix: String,
}

impl OutDirCheck {
    pub fn new(out_dir: PathBuf, label: OsString, prefix: String) -> Self {
        OutDirCheck {
            out_dir,
            label,
            prefix,
        }
    }

    /// The remap argument for rustc.
    pub fn arguments(&self) -> Vec<OsString> {
        let mut value = self.out_dir.as_os_str().to_owned();
        value.push("=");
        value.push(&self.label);
        vec![OsString::from("--remap-path-prefix"), value]
    }

    /// The key of this folder, for an entry that holds the `OUT_DIR` of another folder.
    pub fn own_key(&self, key: &str) -> String {
        let mut m = Digest::new();
        m.update(key.as_bytes());
        m.delimiter(b"out-dir");
        m.update(self.out_dir.as_os_str().as_encoded_bytes());
        m.finish()
    }

    /// Whether the entry holds the `OUT_DIR` of another folder.
    pub fn elsewhere(&self, entry: &mut CacheRead) -> bool {
        let mut record = Vec::new();
        if entry.get_object(RECORD, &mut record).is_err() {
            return false;
        }
        let other = record != self.out_dir.as_os_str().as_encoded_bytes();
        if other {
            debug!(
                "{}: the entry keeps the OUT_DIR {}",
                self.prefix,
                String::from_utf8_lossy(&record)
            );
        }
        other
    }

    /// Put the record into the entry if an output holds the `OUT_DIR`, after the compile.
    pub async fn put(
        self,
        mut entry: CacheWrite,
        outputs: &[FileObjectSource],
        pool: &tokio::runtime::Handle,
    ) -> Result<CacheWrite> {
        // The dependency file names the files of `OUT_DIR`; sccache keeps it as it is.
        let outputs: Vec<PathBuf> = outputs
            .iter()
            .filter(|output| output.key != "d")
            .map(|output| output.path.clone())
            .collect();
        pool.spawn_blocking(move || {
            let needle = self.out_dir.as_os_str().as_encoded_bytes();
            for path in &outputs {
                if holds(path, needle)? {
                    debug!("{}: {} keeps the OUT_DIR", self.prefix, path.display());
                    entry.put_object(RECORD, &mut &*needle, None)?;
                    break;
                }
            }
            Ok(entry)
        })
        .await?
    }
}

/// Whether the file holds `needle`. A missing file, such as an optional output, holds nothing.
fn holds(path: &Path, needle: &[u8]) -> Result<bool> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if needle.is_empty() || !file.metadata()?.is_file() {
        return Ok(false);
    }
    let finder = memchr::memmem::Finder::new(needle);
    // Read in parts; keep the end of each part, so a match across two parts is found.
    let mut buffer = vec![0; (1 << 20) + needle.len()];
    let mut kept = 0;
    loop {
        let read = file.read(&mut buffer[kept..])?;
        if read == 0 {
            return Ok(false);
        }
        let filled = kept + read;
        if finder.find(&buffer[..filled]).is_some() {
            return Ok(true);
        }
        kept = (needle.len() - 1).min(filled);
        buffer.copy_within(filled - kept..filled, 0);
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn a_file_holds_a_path_also_across_two_parts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.rmeta");
        let needle = b"/a/target/debug/build/x-1/out";
        let mut bytes = vec![b'.'; (1 << 20) - 10];
        bytes.extend_from_slice(needle);
        bytes.extend_from_slice(b"/data.txt");
        fs::write(&path, &bytes).unwrap();
        assert!(holds(&path, needle).unwrap());
        assert!(!holds(&path, b"/b/target/debug/build/x-1/out").unwrap());
        assert!(!holds(&dir.path().join("missing"), needle).unwrap());
    }

    #[test]
    fn each_folder_has_its_own_key() {
        let check = |dir: &str| OutDirCheck::new(dir.into(), "target/out".into(), "x".into());
        let (a, b) = (check("/a/target/out"), check("/b/target/out"));
        assert_ne!(a.own_key("k"), b.own_key("k"));
        assert_ne!(a.own_key("k"), "k");
        assert_eq!(
            a.arguments(),
            ["--remap-path-prefix", "/a/target/out=target/out"].map(OsString::from)
        );
    }
}
