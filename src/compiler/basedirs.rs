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

use crate::config::{
    BASEDIRS_GIT_ROOT_VAR, basedirs_display, normalize_basedirs, parse_bool, split_basedirs,
};
use crate::git::{worktree_root, worktree_root_via};
use crate::util::env_var_name_matches;
use std::borrow::Cow;
use std::ffi::OsString;
use std::path::Path;

/// Whether `SCCACHE_BASEDIRS_GIT_ROOT` is on in the compile's environment. An invalid value
/// warns and counts as off.
pub fn compile_uses_git_root(env_vars: &[(OsString, OsString)]) -> bool {
    const VAR: &str = BASEDIRS_GIT_ROOT_VAR;
    let Some((_, value)) = env_vars.iter().find(|(k, _)| env_var_name_matches(k, VAR)) else {
        return false;
    };
    let Some(value) = value.to_str() else {
        warn!("Ignoring {VAR}: not valid UTF-8: {value:?}");
        return false;
    };
    match parse_bool(value) {
        Some(uses) => uses,
        None => {
            warn!("Ignoring {VAR}={value:?}: must be 'true', 'on', '1', 'false', 'off' or '0'");
            false
        }
    }
}

/// `basedirs` and the roots of the git working trees holding `dirs`.
pub fn with_worktree_roots<'a>(basedirs: &'a [Vec<u8>], dirs: &[&Path]) -> Cow<'a, [Vec<u8>]> {
    let mut basedirs = Cow::Borrowed(basedirs);
    for root in dirs.iter().flat_map(|dir| {
        let root = worktree_root(dir);
        let via = root
            .as_deref()
            .and_then(|root| worktree_root_via(dir, root));
        root.into_iter().chain(via)
    }) {
        if let Ok(Some(root)) = normalize_basedirs(vec![root]).map(|mut roots| roots.pop())
            && !basedirs.contains(&root)
        {
            basedirs.to_mut().push(root);
        }
    }
    basedirs
}

/// The basedirs for one compile: `SCCACHE_BASEDIRS` from its environment when set,
/// else the configured ones. An invalid value is ignored.
pub fn compile_basedirs<'a>(
    env_vars: &[(OsString, OsString)],
    configured: &'a [Vec<u8>],
) -> Cow<'a, [Vec<u8>]> {
    const VAR: &str = "SCCACHE_BASEDIRS";
    let Some((_, value)) = env_vars.iter().find(|(k, _)| env_var_name_matches(k, VAR)) else {
        return Cow::Borrowed(configured);
    };
    let Some(value) = value.to_str() else {
        warn!("Ignoring {VAR}: not valid UTF-8: {value:?}");
        return Cow::Borrowed(configured);
    };
    match normalize_basedirs(split_basedirs(value)) {
        Ok(basedirs) if basedirs == configured => Cow::Borrowed(configured),
        Ok(basedirs) => {
            debug!(
                "Using basedirs from the compile environment: {:?}",
                basedirs_display(&basedirs)
            );
            Cow::Owned(basedirs)
        }
        Err(e) => {
            warn!("Ignoring {VAR}={value:?}: {e}");
            Cow::Borrowed(configured)
        }
    }
}

#[test]
fn test_compile_basedirs() {
    #[cfg(not(target_os = "windows"))]
    let (value, expected, relative) = (
        "/env/a:/env/./b/:/env/a",
        vec![b"/env/a/".to_vec(), b"/env/b/".to_vec()],
        "/env/a:relative",
    );
    #[cfg(target_os = "windows")]
    let (value, expected, relative) = (
        "C:\\Env\\A;c:/env/./b/;c:/env/a",
        vec![b"c:/env/a/".to_vec(), b"c:/env/b/".to_vec()],
        "c:/env/a;relative",
    );
    let configured = normalize_basedirs(split_basedirs(if cfg!(windows) {
        "c:/conf"
    } else {
        "/conf"
    }))
    .unwrap();
    let env = |k: &str, v: &str| vec![(OsString::from(k), OsString::from(v))];

    assert_eq!(compile_basedirs(&[], &configured), configured.as_slice());
    assert_eq!(
        compile_basedirs(&env("SCCACHE_BASEDIRS", value), &configured),
        expected.as_slice()
    );
    assert!(compile_basedirs(&env("SCCACHE_BASEDIRS", ""), &configured).is_empty());
    assert_eq!(
        compile_basedirs(&env("SCCACHE_BASEDIRS", relative), &configured),
        configured.as_slice()
    );

    let lowercase = compile_basedirs(&env("sccache_basedirs", value), &configured);
    #[cfg(windows)]
    assert_eq!(lowercase, expected.as_slice());
    #[cfg(not(windows))]
    assert_eq!(lowercase, configured.as_slice());

    #[cfg(unix)]
    let invalid = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![0xff])
    };
    #[cfg(windows)]
    let invalid = {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0xd800])
    };
    assert_eq!(
        compile_basedirs(&[("SCCACHE_BASEDIRS".into(), invalid)], &configured),
        configured.as_slice()
    );
}

#[test]
fn test_compile_uses_git_root() {
    let uses = |value: &str| compile_uses_git_root(&[(BASEDIRS_GIT_ROOT_VAR.into(), value.into())]);
    for value in ["true", "TRUE", "on", "1"] {
        assert!(uses(value), "{value}");
    }
    for value in ["false", "off", "0", "yes", ""] {
        assert!(!uses(value), "{value}");
    }
    assert!(!compile_uses_git_root(&[]));
}

#[test]
fn test_with_worktree_roots() {
    let tempdir = tempfile::tempdir().unwrap();
    let tmp = crate::git::real_path(tempdir.path()).unwrap();
    let roots = |dirs: &[&Path]| with_worktree_roots(&[], dirs).into_owned();
    let checkout = tmp.join("checkout");
    let nested = checkout.join("nested");
    let target = nested.join("target");
    let other = tmp.join("other");
    for dir in [&checkout, &nested, &other] {
        std::fs::create_dir_all(dir.join(".git")).unwrap();
    }
    let output = checkout.join("target");
    for dir in [&target, &output] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let [checkout_root, nested_root, other_root] =
        [&checkout, &nested, &other].map(|dir| roots(&[dir]));
    assert_eq!(checkout_root.len(), 1);
    assert_eq!(roots(&[&target]), nested_root);
    assert_ne!(nested_root, checkout_root);

    // Output inside the checkout's own repository: one root.
    assert_eq!(roots(&[&output, &checkout]), checkout_root);
    // A repository between the two still adds the outer one.
    assert_eq!(
        roots(&[&target, &checkout]),
        [nested_root.as_slice(), &checkout_root].concat()
    );
    // As does a current directory elsewhere.
    assert_eq!(
        roots(&[&target, &other]),
        [nested_root, other_root].concat()
    );
}
