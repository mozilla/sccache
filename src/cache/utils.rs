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

use fs_err as fs;

use std::path::{Path, PathBuf};

use crate::errors::*;

/// Validate that `key` is a single relative path component with at least
/// `prefix_len` leading ASCII non-dot characters for the bucket directories.
fn validate_key(key: &str, prefix_len: usize) -> Result<()> {
    if key.len() < prefix_len
        || !key.is_ascii()
        || key.as_bytes()[..prefix_len].contains(&b'.')
        || key
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b':' | b'\0'))
    {
        bail!("Invalid cache key: {key:?}");
    }
    Ok(())
}

/// Normalize key `abcdef` into `a/b/c/abcdef`
pub(in crate::cache) fn normalize_key(key: &str) -> String {
    format!("{}/{}/{}/{}", &key[0..1], &key[1..2], &key[2..3], key)
}

#[cfg(unix)]
pub(crate) fn get_file_mode(file: &fs::File) -> Result<Option<u32>> {
    use std::os::unix::fs::MetadataExt;
    Ok(Some(file.metadata()?.mode()))
}

#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn get_file_mode(_file: &fs::File) -> Result<Option<u32>> {
    Ok(None)
}

#[cfg(unix)]
pub(in crate::cache) fn set_file_mode(path: &Path, mode: u32) -> Result<()> {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    let p = Permissions::from_mode(mode);
    fs::set_permissions(path, p)?;
    Ok(())
}

#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)]
pub(in crate::cache) fn set_file_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

/// Make a path to the cache entry with key `key`.
/// e.g. `abcdefg` -> `a/b/abcdefg`
/// NOTE: This is different from `normalize_key`, which returns a String rather than a PathBuf.
pub(in crate::cache) fn make_key_path(key: &str) -> Result<PathBuf> {
    validate_key(key, 2)?;
    Ok(Path::new(&key[0..1]).join(&key[1..2]).join(key))
}

/// The path of the preprocessor cache entry for `key`: `normalize_key`'s layout, joined with
/// the platform separator, because a cache loaded from disk indexes entries by their relative
/// path as the platform spells it.
pub(in crate::cache) fn preprocessor_key_path(key: &str) -> Result<PathBuf> {
    validate_key(key, 3)?;
    Ok(normalize_key(key).split('/').collect())
}

#[cfg(test)]
mod test {
    use super::*;

    use std::str::FromStr as _;

    #[test]
    fn test_normalize_key() {
        assert_eq!(
            normalize_key("0123456789abcdef0123456789abcdef"),
            "0/1/2/0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn test_make_key_path() {
        assert_eq!(
            make_key_path("dinosaurbig").unwrap(),
            PathBuf::from_str("d/i/dinosaurbig").unwrap()
        );
    }

    const KEY: &str = "0123456789abcdef";

    #[test]
    fn test_make_key_path_rejects_invalid_keys() {
        for bad in [
            "",
            "a",
            "..",
            "..foo",
            "a.foo",
            "/tmp/outside",
            "ab/../../outside",
            r"ab\..\..\outside",
            "C:outside",
            "ab\0cd",
            "\u{e9}abcdef",
        ] {
            assert!(
                make_key_path(bad).is_err(),
                "make_key_path should reject {bad:?}"
            );
            assert!(
                preprocessor_key_path(bad).is_err(),
                "preprocessor_key_path should reject {bad:?}"
            );
        }
        assert!(preprocessor_key_path("ab").is_err());
        assert!(preprocessor_key_path("ab.foo").is_err());
        assert_eq!(
            make_key_path(KEY).unwrap(),
            Path::new("0").join("1").join(KEY)
        );
        assert_eq!(
            preprocessor_key_path(KEY).unwrap(),
            Path::new("0").join("1").join("2").join(KEY)
        );
    }
}
