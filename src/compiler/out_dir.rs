//! Keep apart the crates whose outputs hold their absolute `OUT_DIR` as data, see #3051.
//! A value that rustc computes from the path (for example its length) is not found.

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
    /// The objects are LLVM bitcode (`-C linker-plugin-lto`), which keeps strings in bit fields.
    bitcode: bool,
}

impl OutDirCheck {
    pub fn new(out_dir: PathBuf, label: OsString, prefix: String, bitcode: bool) -> Self {
        OutDirCheck {
            out_dir,
            label,
            prefix,
            bitcode,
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
        let outputs: Vec<PathBuf> = outputs.iter().map(|output| output.path.clone()).collect();
        pool.spawn_blocking(move || {
            let needle = self.out_dir.as_os_str().as_encoded_bytes();
            let patterns = if self.bitcode {
                bitcode_patterns(needle)
            } else {
                vec![needle.iter().map(|&byte| (byte, 0xff)).collect()]
            };
            for path in &outputs {
                if holds(path, &patterns)? {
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

/// A byte pattern: each byte with the mask of the bits that must match.
type Pattern = Vec<(u8, u8)>;

/// The patterns of `needle` in LLVM bitcode, where a string is an array of 8-bit or 7-bit
/// fields, or of VBR6 values in a record with no abbreviation, at any bit offset.
fn bitcode_patterns(needle: &[u8]) -> Vec<Pattern> {
    let field = |bits: &mut Vec<bool>, value: u32, width: u32| {
        bits.extend((0..width).map(|i| value >> i & 1 == 1));
    };
    let mut encodings: Vec<Vec<bool>> = vec![vec![], vec![], vec![]];
    for &byte in needle {
        let byte = u32::from(byte);
        field(&mut encodings[0], byte, 8);
        field(&mut encodings[1], byte, 7);
        if byte < 32 {
            field(&mut encodings[2], byte, 6);
        } else {
            field(&mut encodings[2], byte & 31 | 32, 6);
            field(&mut encodings[2], byte >> 5, 6);
        }
    }
    if needle.iter().any(|&byte| byte >= 128) {
        encodings.remove(1);
    }
    let mut patterns = Vec::new();
    for bits in &encodings {
        for shift in 0..8 {
            let mut pattern = vec![(0u8, 0u8); (shift + bits.len()).div_ceil(8)];
            for (i, &bit) in bits.iter().enumerate() {
                let (byte, bit_index) = ((shift + i) / 8, (shift + i) % 8);
                pattern[byte].1 |= 1 << bit_index;
                pattern[byte].0 |= u8::from(bit) << bit_index;
            }
            patterns.push(pattern);
        }
    }
    patterns
}

/// Whether the file holds one of the patterns. A missing file, such as an optional output,
/// holds nothing.
fn holds(path: &Path, patterns: &[Pattern]) -> Result<bool> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let longest = patterns.iter().map(Vec::len).max().unwrap_or(0);
    if longest == 0 || !file.metadata()?.is_file() {
        return Ok(false);
    }
    // Find the bytes that match in full, then check the bits at the two ends.
    let searches: Vec<_> = patterns
        .iter()
        .map(|pattern| {
            let start = usize::from(pattern[0].1 != 0xff);
            let end = pattern.len()
                - usize::from(pattern.len() > start + 1 && pattern[pattern.len() - 1].1 != 0xff);
            let core: Vec<u8> = pattern[start..end].iter().map(|&(byte, _)| byte).collect();
            (
                pattern,
                start,
                memchr::memmem::Finder::new(&core).into_owned(),
            )
        })
        .collect();
    let matches = |data: &[u8]| {
        searches.iter().any(|(pattern, start, finder)| {
            finder.find_iter(data).any(|at| {
                at >= *start
                    && data.len() - (at - start) >= pattern.len()
                    && pattern
                        .iter()
                        .zip(&data[at - start..])
                        .all(|(&(byte, mask), &found)| found & mask == byte)
            })
        })
    };
    // Read in parts; keep the end of each part, so a match across two parts is found.
    let mut buffer = vec![0; (1 << 20) + longest];
    let mut kept = 0;
    loop {
        let read = file.read(&mut buffer[kept..])?;
        if read == 0 {
            return Ok(false);
        }
        let filled = kept + read;
        if matches(&buffer[..filled]) {
            return Ok(true);
        }
        kept = (longest - 1).min(filled);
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
        assert!(holds(&path, &[plain(needle)]).unwrap());
        assert!(!holds(&path, &[plain(b"/b/target/debug/build/x-1/out")]).unwrap());
        assert!(!holds(&dir.path().join("missing"), &[plain(needle)]).unwrap());
    }

    fn plain(needle: &[u8]) -> Pattern {
        needle.iter().map(|&byte| (byte, 0xff)).collect()
    }

    /// Write `needle` as fields of `width` bits from bit `shift` on, as LLVM bitcode does.
    fn bit_fields(needle: &[u8], width: u32, shift: usize) -> Vec<u8> {
        let mut bits: Vec<bool> = (0..shift).map(|i| i % 2 == 0).collect();
        for &byte in needle {
            let values = if width == 6 && byte >= 32 {
                vec![u32::from(byte) & 31 | 32, u32::from(byte) >> 5]
            } else {
                vec![u32::from(byte)]
            };
            for value in values {
                bits.extend((0..width).map(|i| value >> i & 1 == 1));
            }
        }
        bits.extend([true, false, true]);
        let mut bytes = vec![0x5a; 3];
        bytes.extend(bits.chunks(8).map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .fold(0u8, |b, (i, &bit)| b | u8::from(bit) << i)
        }));
        bytes
    }

    #[test]
    fn bitcode_holds_a_path_in_bit_fields() {
        let dir = tempfile::tempdir().unwrap();
        let needle = b"/a/target/release/build/x-1/out";
        let patterns = bitcode_patterns(needle);
        for (width, shift) in [(8, 3), (7, 5), (6, 1), (8, 0)] {
            let path = dir.path().join(format!("{width}-{shift}.o"));
            fs::write(&path, bit_fields(needle, width, shift)).unwrap();
            assert!(holds(&path, &patterns).unwrap(), "{width} bits at {shift}");
            let other = bit_fields(b"/b/target/release/build/x-1/out", width, shift);
            fs::write(&path, other).unwrap();
            assert!(!holds(&path, &patterns).unwrap(), "{width} bits at {shift}");
        }
    }

    #[test]
    fn each_folder_has_its_own_key() {
        let check =
            |dir: &str| OutDirCheck::new(dir.into(), "target/out".into(), "x".into(), false);
        let (a, b) = (check("/a/target/out"), check("/b/target/out"));
        assert_ne!(a.own_key("k"), b.own_key("k"));
        assert_ne!(a.own_key("k"), "k");
        assert_eq!(
            a.arguments(),
            ["--remap-path-prefix", "/a/target/out=target/out"].map(OsString::from)
        );
    }
}
