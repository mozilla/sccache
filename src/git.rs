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

use std::path::{Path, PathBuf};

/// The root of the git working tree holding `dir`: the nearest directory holding `.git`, with
/// symlinks resolved.
///
/// Unlike git, this ignores `GIT_DIR`, `GIT_CEILING_DIRECTORIES` and `safe.directory`, and does
/// not check that `.git` is a repository.
pub fn worktree_root(dir: &Path) -> Option<String> {
    // From the real path, like git, so a symlink into a working tree finds that tree's root.
    let real = real_path(dir)?;
    // `.git` is a file in a linked worktree or a submodule.
    let toplevel = find_toplevel(&real, |d| d.join(".git").exists())?;
    toplevel.to_str().map(str::to_owned)
}

/// `root`, the working tree root of `dir`, as spelled in `dir` through a symlink, if it is.
pub fn worktree_root_via(dir: &Path, root: &str) -> Option<String> {
    if dir.starts_with(root) {
        return None;
    }
    dir.ancestors()
        .find(|via| real_path(via).is_some_and(|real| real == Path::new(root)))?
        .to_str()
        .map(str::to_owned)
}

/// The nearest of `real` and its parents that `holds_git`, but not a file system root: as a
/// basedir that would strip the leading `/` of every path, also of ones that aren't in the tree.
fn find_toplevel(real: &Path, holds_git: impl Fn(&Path) -> bool) -> Option<&Path> {
    real.ancestors()
        .filter(|dir| dir.parent().is_some())
        .find(|dir| holds_git(dir))
}

pub(crate) fn real_path(dir: &Path) -> Option<PathBuf> {
    let real = dir.canonicalize().ok()?;
    // `canonicalize` returns `\\?\C:\...`, which the paths in a compile never use.
    #[cfg(windows)]
    if let Some(path) = real.to_str().and_then(|p| p.strip_prefix(r"\\?\"))
        && path.as_bytes().get(1) == Some(&b':')
    {
        return Some(PathBuf::from(path));
    }
    Some(real)
}

#[cfg(test)]
mod test {
    use super::{find_toplevel, real_path, worktree_root};
    use std::fs;
    use std::path::Path;

    #[test]
    fn test_worktree_root() {
        let tempdir = tempfile::tempdir().unwrap();
        let tmp = real_path(tempdir.path()).unwrap();
        let [a, b] = ["a", "b"].map(|name| tmp.join(name));
        let src = a.join("src");
        fs::create_dir_all(src.join("deep")).unwrap();
        fs::create_dir_all(a.join(".git")).unwrap();
        let sub = a.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").unwrap();
        fs::create_dir(&b).unwrap();

        assert_eq!(worktree_root(&src.join("deep")).as_deref(), a.to_str());
        assert_eq!(worktree_root(&a).as_deref(), a.to_str());
        assert_eq!(worktree_root(&sub).as_deref(), sub.to_str());
        assert_eq!(worktree_root(&a.join("missing")), None);
        // The temporary directory may itself be inside a repository, e.g. a home directory
        // kept in git.
        assert!(worktree_root(&b).is_none_or(|root| !Path::new(&root).starts_with(&tmp)));

        #[cfg(unix)]
        {
            use super::worktree_root_via;
            let link = tmp.join("link");
            std::os::unix::fs::symlink(&a, &link).unwrap();
            assert_eq!(worktree_root(&link.join("src")).as_deref(), a.to_str());

            let a = a.to_str().unwrap();
            assert_eq!(
                worktree_root_via(&link.join("src"), a).as_deref(),
                link.to_str()
            );
            assert_eq!(worktree_root_via(&src, a), None);
            let into = tmp.join("into");
            std::os::unix::fs::symlink(&src, &into).unwrap();
            assert_eq!(worktree_root_via(&into.join("deep"), a), None);
            fs::create_dir(tmp.join("other")).unwrap();
            let same_name = tmp.join("other").join("src");
            std::os::unix::fs::symlink(&src, &same_name).unwrap();
            assert_eq!(worktree_root_via(&same_name.join("deep"), a), None);
            fs::create_dir_all(Path::new(a).join("x/y/deep")).unwrap();
            std::os::unix::fs::symlink(Path::new(a).join("x/y"), Path::new(a).join("short"))
                .unwrap();
            assert_eq!(
                worktree_root_via(&link.join("short/deep"), a).as_deref(),
                link.to_str()
            );
        }
    }

    #[test]
    fn test_find_toplevel() {
        #[cfg(not(windows))]
        let (root, src) = (Path::new("/"), Path::new("/src/a"));
        #[cfg(windows)]
        let (root, src) = (Path::new(r"C:\"), Path::new(r"C:\src\a"));
        let at = |dir: &'static Path| move |d: &Path| d == dir;
        assert_eq!(find_toplevel(src, at(src.parent().unwrap())), src.parent());
        assert_eq!(find_toplevel(src, at(src)), Some(src));
        assert_eq!(find_toplevel(src, at(root)), None);
    }
}
