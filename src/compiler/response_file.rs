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

//! Command lines that are too long for the platform go through a response file.

use crate::compiler::CompileCommandImpl;
use crate::errors::*;
use crate::mock_command::CommandCreatorSync;
use crate::server::SccacheService;
use async_trait::async_trait;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

/// Windows takes 32,767 characters with the nul (os error 206); this leaves some room.
#[cfg(windows)]
pub const COMMAND_LINE_LIMIT: Option<usize> = Some(32_000);

/// Unix's `ARG_MAX` is megabytes, far above what the command line of a compiler reaches.
#[cfg(not(windows))]
pub const COMMAND_LINE_LIMIT: Option<usize> = None;

/// An upper bound: every `\` and `"` counts as escaped, which overcounts paths a lot.
pub fn command_line_len(executable: &Path, arguments: &[OsString]) -> usize {
    let len = |arg: &OsStr| {
        let bytes = arg.as_encoded_bytes();
        bytes.len() + 3 + bytes.iter().filter(|b| matches!(b, b'"' | b'\\')).count()
    };
    len(executable.as_os_str()) + arguments.iter().map(|arg| len(arg)).sum::<usize>()
}

/// Like cargo, passes a command line too long to spawn as one `@file`, which must live
/// until the compiler has run. `contents` writes it, or returns `None` if the file would
/// change the arguments: they are left as they are then.
pub fn arguments_for_spawn_with(
    executable: &Path,
    arguments: &[OsString],
    limit: Option<usize>,
    contents: impl FnOnce(&[OsString]) -> Option<Vec<u8>>,
) -> Result<(Vec<OsString>, Option<tempfile::NamedTempFile>)> {
    let len = command_line_len(executable, arguments);
    if !matches!(limit, Some(limit) if len > limit) {
        return Ok((arguments.to_vec(), None));
    }
    let Some(contents) = contents(arguments) else {
        warn!(
            "a command line of {len} characters is too long for this platform, and holds an \
             argument no response file can pass to {}",
            executable.display()
        );
        return Ok((arguments.to_vec(), None));
    };
    let mut file = tempfile::Builder::new()
        .prefix("sccache-args")
        .suffix(".rsp")
        .tempfile()
        .context("Failed to create a response file")?;
    file.write_all(&contents)
        .and_then(|()| file.flush())
        .context("Failed to write a response file")?;
    debug!(
        "a command line of {len} characters is too long for this platform: {} reads its \
         {} arguments from {}",
        executable.display(),
        arguments.len(),
        file.path().display()
    );
    let mut arg = OsString::from("@");
    arg.push(file.path());
    Ok((vec![arg], Some(file)))
}

/// Keeps the response file of [`arguments_for_spawn_with`] until the compile has run.
pub struct WithResponseFile<C> {
    pub inner: C,
    pub _response_file: Option<tempfile::NamedTempFile>,
}

#[async_trait]
impl<C: CompileCommandImpl> CompileCommandImpl for WithResponseFile<C> {
    fn get_executable(&self) -> PathBuf {
        self.inner.get_executable()
    }
    fn get_arguments(&self) -> Vec<OsString> {
        self.inner.get_arguments()
    }
    fn get_env_vars(&self) -> Vec<(OsString, OsString)> {
        self.inner.get_env_vars()
    }
    fn get_cwd(&self) -> PathBuf {
        self.inner.get_cwd()
    }

    async fn execute<T>(&self, service: &SccacheService<T>, creator: &T) -> Result<process::Output>
    where
        T: CommandCreatorSync,
    {
        self.inner.execute(service, creator).await
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_command_line_len() {
        let len = |args: &[&str]| {
            command_line_len(
                Path::new("rustc"),
                &args.iter().map(OsString::from).collect::<Vec<_>>(),
            )
        };
        // The executable alone: its own bytes, a separator and both quotes.
        assert_eq!(len(&[]), "rustc".len() + 3);
        // An argument adds its bytes, a separator and both quotes...
        assert_eq!(len(&["--crate-name"]), len(&[]) + "--crate-name".len() + 3);
        // ...and an escape for every byte Windows may have to escape.
        assert_eq!(len(&[r"a\b"]), len(&["axb"]) + 1);
        assert_eq!(len(&["a\"b"]), len(&["axb"]) + 1);
    }
}
