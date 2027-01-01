// Copyright 2016 Mozilla Foundation
//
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

use anyhow::{Context, Error, Result, anyhow, bail};
use flate2::read::GzDecoder;
use fs_err as fs;
use libmount::Overlay;
use sccache::dist::{
    BuildResult, BuilderIncoming, CompileCommand, InputsReader, OutputData, ProcessOutput, TcCache,
    Toolchain,
};
use sccache::lru_disk_cache::Error as LruError;
use std::collections::{HashMap, hash_map};
use std::io;
use std::iter;
use std::os::unix::fs::chown;
use std::os::unix::process::CommandExt as _;
use std::path::{self, Path, PathBuf};
use std::process::{ChildStdin, Command, Output, Stdio};
use std::sync::Mutex;
use std::time::Instant;
use version_compare::Version;

trait CommandExt {
    fn check_stdout_trim(&mut self) -> Result<String>;
    fn check_piped(&mut self, pipe: &mut dyn FnMut(&mut ChildStdin) -> Result<()>) -> Result<()>;
    fn check_run(&mut self) -> Result<()>;
}

impl CommandExt for Command {
    fn check_stdout_trim(&mut self) -> Result<String> {
        let output = self.output().context("Failed to start command")?;
        check_output(&output)?;
        let stdout =
            String::from_utf8(output.stdout).context("Output from listing containers not UTF8")?;
        Ok(stdout.trim().to_owned())
    }
    // Should really take a FnOnce/FnBox
    fn check_piped(&mut self, pipe: &mut dyn FnMut(&mut ChildStdin) -> Result<()>) -> Result<()> {
        let mut process = self
            .stdin(Stdio::piped())
            .spawn()
            .context("Failed to start command")?;
        let mut stdin = process
            .stdin
            .take()
            .expect("Requested piped stdin but not present");
        pipe(&mut stdin).context("Failed to pipe input to process")?;
        let output = process
            .wait_with_output()
            .context("Failed to wait for process to return")?;
        check_output(&output)
    }
    fn check_run(&mut self) -> Result<()> {
        let output = self.output().context("Failed to start command")?;
        check_output(&output)
    }
}

fn check_output(output: &Output) -> Result<()> {
    if !output.status.success() {
        warn!(
            "===========\n{}\n==========\n\n\n\n=========\n{}\n===============\n\n\n",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        bail!("Command failed with status {}", output.status)
    }
    Ok(())
}

// Only this process and the bubblewrap it starts as the build user need to get in here: the
// overlay upper directories hold every client's inputs and outputs. The build group may go
// through, but not list it.
fn create_builder_dirs(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| {
            format!(
                "Failed to create base directory for builder {}",
                dir.display()
            )
        })?;
    chown(dir, None, Some(BUILD_GID)).context("Failed to change group of builder directory")?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o710))
        .context("Failed to set mode of builder directory")?;
    create_traversable_dir(&dir.join("builds"))
        .context("Failed to create builder builds directory")?;
    create_traversable_dir(&dir.join("toolchains"))
        .context("Failed to create builder toolchains directory")?;
    Ok(())
}

// The build user has to get through these to its job's tree, whatever our umask.
fn create_traversable_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir(dir)?;
    fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
}

// Sessions and process groups are not namespaced, so without --new-session the compile would
// share ours: it could signal this process with kill(0, ..) and, if we were started from a
// terminal, type into it via /dev/tty and TIOCSTI (CVE-2017-5226).
const BWRAP_ISOLATION_ARGS: &[&str] = &[
    "--die-with-parent",
    "--new-session",
    "--cap-drop",
    "ALL",
    "--unshare-user",
    "--unshare-cgroup",
    "--unshare-ipc",
    "--unshare-pid",
    "--unshare-net",
    "--unshare-uts",
];

// The job's environment goes to bwrap as `--setenv K V` arguments read from a file descriptor
// (`--args`), not on its command line, which any local user can read in /proc/<pid>/cmdline. It
// must not go in bwrap's own environment either: bwrap runs outside the sandbox, and a variable
// such as LD_PRELOAD would apply to it.
fn bwrap_setenv_args(env_vars: &[(String, String)]) -> Vec<u8> {
    let mut args = vec![];
    for (k, v) in env_vars {
        // A NUL would shift the argument list and could inject bwrap options.
        if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
            warn!("Skipping environment variable: {:?}", k);
            continue;
        }
        for arg in ["--setenv", k, v] {
            args.extend_from_slice(arg.as_bytes());
            args.push(0);
        }
    }
    args
}

// bwrap closes the `--args` descriptor once it has read it, so it can't be stdin: the job would
// lose /dev/null there and the next file bwrap opens could take its place. Use fd 3 instead.
const BWRAP_ARGS_FD: i32 = 3;

fn run_bwrap_job(
    mut bwrap: Command,
    env_vars: &[(String, String)],
    executable: &Path,
    arguments: &[String],
) -> Result<Output> {
    use std::io::{Seek, Write};
    use std::os::fd::AsRawFd;

    // An unnamed file rather than a pipe, so a large environment can't block us before
    // bwrap starts reading.
    let mut args_file = tempfile::tempfile().context("Failed to create the bwrap args file")?;
    args_file.write_all(&bwrap_setenv_args(env_vars))?;
    args_file.rewind()?;
    let args_fd = args_file.as_raw_fd();

    bwrap
        .args(["--args", &BWRAP_ARGS_FD.to_string()])
        .arg("--")
        .arg(executable)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        bwrap.pre_exec(move || {
            if args_fd == BWRAP_ARGS_FD {
                if libc::fcntl(args_fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
            } else if libc::dup2(args_fd, BWRAP_ARGS_FD) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = bwrap.output().context("Failed to run bwrap")?;
    drop(args_file);
    Ok(output)
}

fn join_suffix<P: AsRef<Path>>(path: &Path, suffix: P) -> PathBuf {
    let suffixpath = suffix.as_ref();
    let mut components = suffixpath.components();
    if suffixpath.has_root() {
        assert_eq!(components.next(), Some(path::Component::RootDir));
    }
    path.join(components)
}

// The build server has to be root to mount the overlay, but jobs must not run
// as its uid 0: bwrap started by root maps uid 0 in the sandbox onto uid 0 of
// the host, and dropping capabilities doesn't stop a uid 0 process from
// writing what root owns (/proc/sys, the bwrap binary as /proc/1/exe, /dev
// nodes). Jobs, and the files they work on, belong to `nobody` instead.
const BUILD_UID: u32 = 65534;
const BUILD_GID: u32 = 65534;

// Run `f` on a thread whose root directory is `root`. Toolchains and inputs are packaged on
// the client and routinely contain absolute symlinks (e.g. `lib -> /usr/lib`), which the
// sandboxed compiler resolves inside the toolchain. Resolve paths below them the same way here,
// instead of against the build server's own root directory.
fn run_in_root<T: Send>(root: &Path, f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                // Give this thread its own root directory and cwd, so the chroot affects
                // nothing else and ends when the thread does
                nix::sched::unshare(nix::sched::CloneFlags::CLONE_FS)
                    .context("Failed to unshare filesystem attributes")?;
                std::os::unix::fs::chroot(root).context("Failed to chroot")?;
                std::env::set_current_dir("/").context("Failed to chdir to new root")?;
                // Unpack client archives with the build user's file access, so it
                // owns what they create. Like the root directory, the fs ids only
                // apply to this thread. setfs[ug]id return the previous id and never
                // fail, so call them twice to check.
                let uid = nix::unistd::Uid::from_raw(BUILD_UID);
                let gid = nix::unistd::Gid::from_raw(BUILD_GID);
                nix::unistd::setfsgid(gid);
                nix::unistd::setfsuid(uid);
                if nix::unistd::setfsgid(gid) != gid || nix::unistd::setfsuid(uid) != uid {
                    bail!("Failed to switch to the build user's filesystem ids");
                }
                f()
            })
            .join()
            .unwrap_or_else(|_e| Err(anyhow!("Chroot thread exited unsuccessfully")))
    })
}

#[derive(Debug)]
struct OverlaySpec {
    build_dir: PathBuf,
    toolchain_dir: PathBuf,
}

#[derive(Debug, Clone)]
struct DeflatedToolchain {
    path: PathBuf,
    build_count: u64,
    ctime: Instant,
}

pub struct OverlayBuilder {
    bubblewrap: PathBuf,
    dir: PathBuf,
    toolchain_dir_map: Mutex<HashMap<Toolchain, DeflatedToolchain>>,
}

impl OverlayBuilder {
    pub fn new(bubblewrap: PathBuf, dir: PathBuf) -> Result<Self> {
        info!("Creating overlay builder");

        if !nix::unistd::getuid().is_root() || !nix::unistd::geteuid().is_root() {
            // Not root, or a setuid binary - haven't put enough thought into supporting this, bail
            bail!("not running as root")
        }

        let out = Command::new(&bubblewrap)
            .arg("--version")
            .check_stdout_trim()
            .context("Failed to execute bwrap for version check")?;
        if let Some(s) = out.split_whitespace().nth(1) {
            match (Version::from("0.3.0"), Version::from(s)) {
                (Some(min), Some(seen)) => {
                    if seen < min {
                        bail!(
                            "bubblewrap 0.3.0 or later is required, got {:?} for {:?}",
                            out,
                            bubblewrap
                        );
                    }
                }
                (_, _) => {
                    bail!(
                        "Unexpected version format running {:?}: got {:?}, expected \"bubblewrap x.x.x\"",
                        bubblewrap,
                        out
                    );
                }
            }
        } else {
            bail!(
                "Unexpected version format running {:?}: got {:?}, expected \"bubblewrap x.x.x\"",
                bubblewrap,
                out
            );
        }

        // TODO: pidfile
        let ret = Self {
            bubblewrap,
            dir,
            toolchain_dir_map: Mutex::new(HashMap::new()),
        };
        ret.cleanup()?;
        create_builder_dirs(&ret.dir)?;

        // Fail now rather than on every job if the build user can't create the
        // sandbox (some distributions restrict user namespaces) or reach build_dir.
        let builds_dir = fs::canonicalize(ret.dir.join("builds"))
            .context("Failed to resolve builder builds directory")?;
        Self::bubblewrap_command(&ret.bubblewrap, Path::new("/"))
            .arg("--chdir")
            .arg(builds_dir)
            .args(["--", "/proc/self/exe", "--version"])
            .check_run()
            .with_context(|| {
                format!(
                    "Failed to run bwrap as uid {BUILD_UID} and gid {BUILD_GID}, which must be \
                     allowed to create user namespaces and to access {:?}",
                    ret.dir
                )
            })?;
        Ok(ret)
    }

    fn cleanup(&self) -> Result<()> {
        if self.dir.exists() {
            fs::remove_dir_all(&self.dir).context("Failed to clean up builder directory")?;
        }
        Ok(())
    }

    fn prepare_overlay_dirs(
        &self,
        tc: &Toolchain,
        tccache: &Mutex<TcCache>,
    ) -> Result<OverlaySpec> {
        let DeflatedToolchain {
            path: toolchain_dir,
            build_count: id,
            ctime: _,
        } = {
            let mut toolchain_dir_map = self
                .toolchain_dir_map
                .lock()
                .expect("toolchain dir map lock poisoned");
            // Create the toolchain dir (if necessary) while we have an exclusive lock
            let toolchain_dir = self.dir.join("toolchains").join(&tc.archive_id);
            if let Some(entry) = toolchain_dir_map.get_mut(tc)
                && toolchain_dir.exists()
            {
                entry.build_count += 1;
                entry.clone()
            } else {
                // Before creating the directory: a toolchain whose upload was rejected or cut
                // short is not in the cache, and an empty directory left behind would make
                // every later job for it fail.
                let mut tccache = tccache.lock().expect("tccache lock poisoned");
                let toolchain_rdr = match tccache.get(tc) {
                    Ok(rdr) => rdr,
                    Err(LruError::FileNotInCache) => {
                        bail!("expected toolchain {}, but not available", tc.archive_id)
                    }
                    Err(e) => {
                        return Err(Error::from(e).context("failed to get toolchain from cache"));
                    }
                };

                trace!("Creating toolchain directory for {}", tc.archive_id);
                fs::create_dir(&toolchain_dir)?;
                chown(&toolchain_dir, Some(BUILD_UID), Some(BUILD_GID))
                    .context("Failed to change owner of toolchain directory")?;

                run_in_root(&toolchain_dir, || {
                    tar::Archive::new(GzDecoder::new(toolchain_rdr))
                        .unpack("/")
                        .map_err(Error::from)
                })
                .or_else(|e| {
                    warn!("Failed to unpack toolchain: {:?}", e);
                    fs::remove_dir_all(&toolchain_dir)
                        .context("Failed to remove unpacked toolchain")?;
                    tccache
                        .remove(tc)
                        .context("Failed to remove corrupt toolchain")?;
                    Err(e)
                })?;

                let entry = DeflatedToolchain {
                    path: toolchain_dir,
                    build_count: 1,
                    ctime: Instant::now(),
                };

                toolchain_dir_map.insert(tc.clone(), entry.clone());

                // Drop entries with nonexistent or empty (these somehow happen) extraction dirs
                // before deleting anything that might still be usable
                if toolchain_dir_map.len() > tccache.len() {
                    toolchain_dir_map.retain(|tc, _| {
                        let toolchain_dir = self.dir.join("toolchains").join(&tc.archive_id);
                        toolchain_dir.exists() && !fs::remove_dir(&toolchain_dir).is_ok()
                    });
                }

                if toolchain_dir_map.len() > tccache.len() {
                    let dir_map = toolchain_dir_map.clone();
                    let mut entries: Vec<_> = dir_map.iter().collect();
                    // In the pathological case, creation time for unpacked
                    // toolchains could be the opposite of the least recently
                    // recently used, so we clear out half of the accumulated
                    // toolchains to prevent repeated sort/delete cycles.
                    entries.sort_by_key(|a| (a.1).ctime);
                    entries.truncate(entries.len() / 2);
                    for (del_tc, _) in entries {
                        // In any case, don't delete the current toolchain
                        if del_tc.archive_id != tc.archive_id {
                            warn!("Removing old un-compressed toolchain: {:?}", del_tc);
                            assert!(toolchain_dir_map.remove(tc).is_some());
                            fs::remove_dir_all(
                                self.dir.join("toolchains").join(&del_tc.archive_id),
                            )
                            .context("Failed to remove old toolchain directory")?;
                        }
                    }
                }
                entry
            }
        };

        trace!("Creating build directory for {}-{}", tc.archive_id, id);
        let build_dir = self
            .dir
            .join("builds")
            .join(format!("{}-{}", tc.archive_id, id));
        create_traversable_dir(&build_dir)?;
        Ok(OverlaySpec {
            build_dir,
            toolchain_dir,
        })
    }

    // Bubblewrap notes:
    // - It is started as the build user (see BUILD_UID), without supplementary
    //   groups: std drops them when a command run by root changes its uid
    // - bubblewrap run by a non-root user leaves the command no capabilities;
    //   dropping them explicitly doesn't hurt
    // - --unshare-all is not ideal as it happily continues if it fails to unshare either
    //   the user or cgroups namespace, so we list everything explicitly
    // - The order of bind vs proc + dev is important - the new root must be put in place
    //   first, otherwise proc and dev get hidden
    fn bubblewrap_command(bubblewrap: &Path, root: &Path) -> Command {
        let mut cmd = Command::new(bubblewrap);
        cmd.uid(BUILD_UID)
            .gid(BUILD_GID)
            .args(BWRAP_ISOLATION_ARGS)
            .arg("--bind")
            .arg(root)
            .arg("/")
            .args(["--proc", "/proc"])
            .args(["--dev", "/dev"]);
        cmd
    }

    fn perform_build(
        bubblewrap: &Path,
        compile_command: CompileCommand,
        inputs_rdr: InputsReader,
        output_paths: Vec<String>,
        overlay: &OverlaySpec,
    ) -> Result<BuildResult> {
        trace!("Compile environment: {:?}", compile_command.env_vars);
        trace!(
            "Compile command: {:?} {:?}",
            compile_command.executable, compile_command.arguments
        );

        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // Now mounted filesystems will be automatically unmounted when this thread dies
                    // (and tmpfs filesystems will be completely destroyed)
                    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNS)
                        .context("Failed to enter a new Linux namespace")?;
                    // Make sure that all future mount changes are private to this namespace
                    // TODO: shouldn't need to add these annotations
                    let source: Option<&str> = None;
                    let fstype: Option<&str> = None;
                    let data: Option<&str> = None;
                    // Turn / into a 'slave', so it receives mounts from real root, but doesn't propagate back
                    nix::mount::mount(
                        source,
                        "/",
                        fstype,
                        nix::mount::MsFlags::MS_REC | nix::mount::MsFlags::MS_PRIVATE,
                        data,
                    )
                    .context("Failed to turn / into a slave")?;

                    let work_dir = overlay.build_dir.join("work");
                    let upper_dir = overlay.build_dir.join("upper");
                    let target_dir = overlay.build_dir.join("target");
                    fs::create_dir(&work_dir).context("Failed to create overlay work directory")?;
                    fs::create_dir(&upper_dir)
                        .context("Failed to create overlay upper directory")?;
                    fs::create_dir(&target_dir)
                        .context("Failed to create overlay target directory")?;
                    // The root of the overlay takes its owner from the upper directory
                    chown(&upper_dir, Some(BUILD_UID), Some(BUILD_GID))
                        .context("Failed to change owner of overlay upper directory")?;

                    let () = Overlay::writable(
                        iter::once(overlay.toolchain_dir.as_path()),
                        upper_dir,
                        work_dir,
                        &target_dir,
                        // This error is unfortunately not Send+Sync
                    )
                    .mount()
                    .map_err(|e| anyhow!("Failed to mount overlay FS: {}", e))?;

                    let CompileCommand {
                        executable,
                        arguments,
                        env_vars,
                        cwd,
                    } = compile_command;
                    let cwd = Path::new(&cwd);

                    // Resolve paths below target_dir the way the sandboxed command will see them
                    run_in_root(&target_dir, || {
                        let root = Path::new("/");

                        trace!("copying in inputs");
                        // Note that we don't unpack directly into the upperdir since there overlayfs has some
                        // special marker files that we don't want to create by accident (or malicious intent)
                        tar::Archive::new(inputs_rdr)
                            .unpack(root)
                            .context("Failed to unpack inputs to overlay")?;

                        trace!("creating output directories");
                        fs::create_dir_all(join_suffix(root, cwd))
                            .context("Failed to create cwd")?;
                        for path in output_paths.iter() {
                            // If it doesn't have a parent, nothing needs creating
                            let output_parent = if let Some(p) = Path::new(path).parent() {
                                p
                            } else {
                                continue;
                            };
                            fs::create_dir_all(join_suffix(root, cwd.join(output_parent)))
                                .context("Failed to create an output directory")?;
                        }
                        Ok(())
                    })?;

                    trace!("performing compile");
                    let mut cmd = Self::bubblewrap_command(bubblewrap, &target_dir);
                    cmd.arg("--chdir").arg(cwd);
                    let compile_output =
                        run_bwrap_job(cmd, &env_vars, Path::new(&executable), &arguments)
                            .context("Failed to retrieve output from compile")?;
                    trace!("compile_output: {:?}", compile_output);

                    trace!("retrieving {:?}", output_paths);
                    // The compile may have added symlinks of its own, so read the outputs
                    // from the same root as above
                    let outputs = run_in_root(&target_dir, || {
                        let mut outputs = vec![];
                        for path in output_paths {
                            let abspath = join_suffix(Path::new("/"), cwd.join(&path)); // Resolve in case it's relative since we copy it from the root level
                            match fs::File::open(abspath) {
                                Ok(file) => {
                                    let output = OutputData::try_from_reader(file)
                                        .context("Failed to read output file")?;
                                    outputs.push((path, output));
                                }
                                Err(e) => {
                                    if e.kind() == io::ErrorKind::NotFound {
                                        debug!("Missing output path {:?}", path);
                                    } else {
                                        return Err(
                                            Error::from(e).context("Failed to open output file")
                                        );
                                    }
                                }
                            }
                        }
                        Ok(outputs)
                    })?;
                    let compile_output = ProcessOutput::try_from(compile_output)
                        .context("Failed to convert compilation exit status")?;
                    Ok(BuildResult {
                        output: compile_output,
                        outputs,
                    })
                    // Bizarrely there's no way to actually get any information from a thread::Result::Err
                })
                .join()
                .unwrap_or_else(|_e| Err(anyhow!("Build thread exited unsuccessfully")))
        })
    }

    // Failing during cleanup is pretty unexpected, but we can still return the successful compile
    // TODO: if too many of these fail, we should mark this builder as faulty
    fn finish_overlay(&self, _tc: &Toolchain, overlay: OverlaySpec) {
        // TODO: collect toolchain directories

        if let Err(e) = fs::remove_dir_all(&overlay.build_dir) {
            error!(
                "Failed to remove build directory {}: {}",
                overlay.build_dir.display(),
                e
            );
        }
    }
}

impl BuilderIncoming for OverlayBuilder {
    fn run_build(
        &self,
        tc: Toolchain,
        command: CompileCommand,
        outputs: Vec<String>,
        inputs_rdr: InputsReader,
        tccache: &Mutex<TcCache>,
    ) -> Result<BuildResult> {
        debug!("Preparing overlay");
        let overlay = self
            .prepare_overlay_dirs(&tc, tccache)
            .context("failed to prepare overlay dirs")?;
        debug!("Performing build in {:?}", overlay);
        let res = Self::perform_build(&self.bubblewrap, command, inputs_rdr, outputs, &overlay);
        debug!("Finishing with overlay");
        self.finish_overlay(&tc, overlay);
        debug!("Returning result");
        res.context("Compilation execution failed")
    }
}

const BASE_DOCKER_IMAGE: &str = "aidanhs/busybox";
// Make sure sh doesn't exec the final command, since we need it to do
// init duties (reaping zombies). Also, because we kill -9 -1, that kills
// the sleep (it's not a builtin) so it needs to be a loop.
const DOCKER_SHELL_INIT: &str = "while true; do /busybox sleep 365d && /busybox true; done";

// Check the diff and clean up the FS
fn docker_diff(cid: &str) -> Result<String> {
    Command::new("docker")
        .args(["diff", cid])
        .check_stdout_trim()
        .context("Failed to Docker diff container")
}

// Force remove the container
fn docker_rm(cid: &str) -> Result<()> {
    Command::new("docker")
        .args(["rm", "-f", cid])
        .check_run()
        .context("Failed to force delete container")
}

pub struct DockerBuilder {
    image_map: Mutex<HashMap<Toolchain, String>>,
    container_lists: Mutex<HashMap<Toolchain, Vec<String>>>,
}

impl DockerBuilder {
    // TODO: this should accept a unique string, e.g. inode of the tccache directory
    // having locked a pidfile, or at minimum should loudly detect other running
    // instances - pidfile in /tmp
    pub fn new() -> Result<Self> {
        info!("Creating docker builder");

        let ret = Self {
            image_map: Mutex::new(HashMap::new()),
            container_lists: Mutex::new(HashMap::new()),
        };
        ret.cleanup()?;
        Ok(ret)
    }

    // TODO: this should really reclaim, and should check in the image map and container lists, so
    // that when things are removed from there it becomes a form of GC
    fn cleanup(&self) -> Result<()> {
        info!("Performing initial Docker cleanup");

        let containers = Command::new("docker")
            .args(["ps", "-a", "--format", "{{.ID}} {{.Image}}"])
            .check_stdout_trim()
            .context("Unable to list all Docker containers")?;
        if !containers.is_empty() {
            let mut containers_to_rm = vec![];
            for line in containers.split('\n') {
                let mut iter = line.splitn(2, ' ');
                let container_id = iter
                    .next()
                    .context("Malformed container listing - no container ID")?;
                let image_name = iter
                    .next()
                    .context("Malformed container listing - no image name")?;
                if iter.next().is_some() {
                    bail!("Malformed container listing - third field on row")
                }
                if image_name.starts_with("sccache-builder-") {
                    containers_to_rm.push(container_id);
                }
            }
            if !containers_to_rm.is_empty() {
                Command::new("docker")
                    .args(["rm", "-f"])
                    .args(containers_to_rm)
                    .check_run()
                    .context("Failed to start command to remove old containers")?;
            }
        }

        let images = Command::new("docker")
            .args(["images", "--format", "{{.ID}} {{.Repository}}"])
            .check_stdout_trim()
            .context("Failed to list all docker images")?;
        if !images.is_empty() {
            let mut images_to_rm = vec![];
            for line in images.split('\n') {
                let mut iter = line.splitn(2, ' ');
                let image_id = iter
                    .next()
                    .context("Malformed image listing - no image ID")?;
                let image_name = iter
                    .next()
                    .context("Malformed image listing - no image name")?;
                if iter.next().is_some() {
                    bail!("Malformed image listing - third field on row")
                }
                if image_name.starts_with("sccache-builder-") {
                    images_to_rm.push(image_id);
                }
            }
            if !images_to_rm.is_empty() {
                Command::new("docker")
                    .args(["rmi"])
                    .args(images_to_rm)
                    .check_run()
                    .context("Failed to remove image")?;
            }
        }

        info!("Completed initial Docker cleanup");
        Ok(())
    }

    // If we have a spare running container, claim it and remove it from the available list,
    // otherwise try and create a new container (possibly creating the Docker image along
    // the way)
    fn get_container(&self, tc: &Toolchain, tccache: &Mutex<TcCache>) -> Result<String> {
        let container = {
            let mut map = self
                .container_lists
                .lock()
                .expect("container lists lock poisoned");
            map.entry(tc.clone()).or_default().pop()
        };
        match container {
            Some(cid) => Ok(cid),
            None => {
                // TODO: can improve parallelism (of creating multiple images at a time) by using another
                // (more fine-grained) mutex around the entry value and checking if its empty a second time
                let image = {
                    let mut map = self.image_map.lock().expect("image map lock poisoned");
                    match map.entry(tc.clone()) {
                        hash_map::Entry::Occupied(e) => e.get().clone(),
                        hash_map::Entry::Vacant(e) => {
                            info!("Creating Docker image for {:?} (may block requests)", tc);
                            let image = Self::make_image(tc, tccache)?;
                            e.insert(image.clone());
                            image
                        }
                    }
                };
                Self::start_container(&image)
            }
        }
    }

    fn clean_container(&self, cid: &str) -> Result<()> {
        // Clean up any running processes
        Command::new("docker")
            .args(["exec", cid, "/busybox", "kill", "-9", "-1"])
            .check_run()
            .context("Failed to run kill on all processes in container")?;

        let diff = docker_diff(cid)?;
        if !diff.is_empty() {
            let mut lastpath = None;
            for line in diff.split('\n') {
                let mut iter = line.splitn(2, ' ');
                let changetype = iter
                    .next()
                    .context("Malformed container diff - no change type")?;
                let changepath = iter
                    .next()
                    .context("Malformed container diff - no change path")?;
                if iter.next().is_some() {
                    bail!("Malformed container diff - third field on row")
                }
                // TODO: If files are created in this dir, it gets marked as modified.
                // A similar thing applies to /root or /build etc
                if changepath == "/tmp" {
                    continue;
                }
                if changetype != "A" {
                    bail!(
                        "Path {} had a non-A changetype of {}",
                        changepath,
                        changetype
                    );
                }
                // Docker diff paths are in alphabetical order and we do `rm -rf`, so we might be able to skip
                // calling Docker more than necessary (since it's slow)
                if let Some(lastpath) = lastpath
                    && Path::new(changepath).starts_with(lastpath)
                {
                    continue;
                }
                lastpath = Some(changepath);
                if let Err(e) = Command::new("docker")
                    .args(["exec", cid, "/busybox", "rm", "-rf", changepath])
                    .check_run()
                {
                    // We do a final check anyway, so just continue
                    warn!("Failed to remove added path in a container: {}", e);
                }
            }

            let newdiff = docker_diff(cid)?;
            // See note about changepath == "/tmp" above
            if !newdiff.is_empty() && newdiff != "C /tmp" {
                bail!(
                    "Attempted to delete files, but container still has a diff: {:?}",
                    newdiff
                );
            }
        }

        Ok(())
    }

    // Failing during cleanup is pretty unexpected, but we can still return the successful compile
    // TODO: if too many of these fail, we should mark this builder as faulty
    fn finish_container(&self, tc: &Toolchain, cid: String) {
        // TODO: collect images

        if let Err(e) = self.clean_container(&cid) {
            info!("Failed to clean container {}: {}", cid, e);
            if let Err(e) = docker_rm(&cid) {
                warn!(
                    "Failed to remove container {} after failed clean: {}",
                    cid, e
                );
            }
            return;
        }

        // Good as new, add it back to the container list
        if let Some(entry) = self
            .container_lists
            .lock()
            .expect("container lists lock poisoned")
            .get_mut(tc)
        {
            debug!("Reclaimed container {}", cid);
            entry.push(cid);
        } else {
            warn!(
                "Was ready to reclaim container {} but toolchain went missing",
                cid
            );
            if let Err(e) = docker_rm(&cid) {
                warn!("Failed to remove container {}: {}", cid, e);
            }
        }
    }

    fn make_image(tc: &Toolchain, tccache: &Mutex<TcCache>) -> Result<String> {
        let cid = Command::new("docker")
            .args(["create", BASE_DOCKER_IMAGE, "/busybox", "true"])
            .check_stdout_trim()
            .context("Failed to create docker container")?;

        let mut tccache = tccache.lock().expect("tccache lock poisoned");
        let mut toolchain_rdr = match tccache.get(tc) {
            Ok(rdr) => rdr,
            Err(LruError::FileNotInCache) => bail!(
                "Expected to find toolchain {}, but not available",
                tc.archive_id
            ),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed to use toolchain {}", tc.archive_id));
            }
        };

        trace!("Copying in toolchain");
        Command::new("docker")
            .args(["cp", "-", &format!("{}:/", cid)])
            .check_piped(&mut |stdin| {
                io::copy(&mut toolchain_rdr, stdin)?;
                Ok(())
            })
            .context("Failed to copy toolchain tar into container")?;
        drop(toolchain_rdr);

        let imagename = format!("sccache-builder-{}", tc.archive_id);
        Command::new("docker")
            .args(["commit", &cid, &imagename])
            .check_run()
            .context("Failed to commit container after build")?;

        Command::new("docker")
            .args(["rm", "-f", &cid])
            .check_run()
            .context("Failed to remove temporary build container")?;

        Ok(imagename)
    }

    fn start_container(image: &str) -> Result<String> {
        Command::new("docker")
            .args([
                "run",
                "-d",
                image,
                "/busybox",
                "sh",
                "-c",
                DOCKER_SHELL_INIT,
            ])
            .check_stdout_trim()
            .context("Failed to run container")
    }

    fn perform_build(
        compile_command: CompileCommand,
        mut inputs_rdr: InputsReader,
        output_paths: Vec<String>,
        cid: &str,
    ) -> Result<BuildResult> {
        trace!("Compile environment: {:?}", compile_command.env_vars);
        trace!(
            "Compile command: {:?} {:?}",
            compile_command.executable, compile_command.arguments
        );

        trace!("copying in inputs");
        Command::new("docker")
            .args(["cp", "-", &format!("{}:/", cid)])
            .check_piped(&mut |stdin| {
                io::copy(&mut inputs_rdr, stdin)?;
                Ok(())
            })
            .context("Failed to copy inputs tar into container")?;
        drop(inputs_rdr);

        let CompileCommand {
            executable,
            arguments,
            env_vars,
            cwd,
        } = compile_command;
        let cwd = Path::new(&cwd);

        trace!("creating output directories");
        assert!(!output_paths.is_empty());
        let mut cmd = Command::new("docker");
        cmd.args(["exec", cid, "/busybox", "mkdir", "-p"]).arg(cwd);
        for path in output_paths.iter() {
            // If it doesn't have a parent, nothing needs creating
            let output_parent = if let Some(p) = Path::new(path).parent() {
                p
            } else {
                continue;
            };
            cmd.arg(cwd.join(output_parent));
        }
        cmd.check_run()
            .context("Failed to create directories required for compile in container")?;

        trace!("performing compile");
        // TODO: likely shouldn't perform the compile as root in the container
        let mut cmd = Command::new("docker");
        cmd.arg("exec");
        for (k, v) in env_vars {
            if k.contains('=') {
                warn!("Skipping environment variable: {:?}", k);
                continue;
            }
            let mut env = k;
            env.push('=');
            env.push_str(&v);
            cmd.arg("-e").arg(env);
        }
        let shell_cmd = "cd \"$1\" && shift && exec \"$@\"";
        cmd.args([cid, "/busybox", "sh", "-c", shell_cmd]);
        cmd.arg(&executable);
        cmd.arg(cwd);
        cmd.arg(executable);
        cmd.args(arguments);
        let compile_output = cmd.output().context("Failed to start executing compile")?;
        trace!("compile_output: {:?}", compile_output);

        let mut outputs = vec![];
        trace!("retrieving {:?}", output_paths);
        for path in output_paths {
            let abspath = cwd.join(&path); // Resolve in case it's relative since we copy it from the root level
            // TODO: this isn't great, but cp gives it out as a tar
            let output = Command::new("docker")
                .args(["exec", cid, "/busybox", "cat"])
                .arg(abspath)
                .output()
                .context("Failed to start command to retrieve output file")?;
            if output.status.success() {
                let output = OutputData::try_from_reader(&*output.stdout)
                    .expect("Failed to read compress output stdout");
                outputs.push((path, output));
            } else {
                debug!("Missing output path {:?}", path);
            }
        }

        let compile_output = ProcessOutput::try_from(compile_output)
            .context("Failed to convert compilation exit status")?;
        Ok(BuildResult {
            output: compile_output,
            outputs,
        })
    }
}

impl BuilderIncoming for DockerBuilder {
    // From Server
    fn run_build(
        &self,
        tc: Toolchain,
        command: CompileCommand,
        outputs: Vec<String>,
        inputs_rdr: InputsReader,
        tccache: &Mutex<TcCache>,
    ) -> Result<BuildResult> {
        debug!("Finding container");
        let cid = self
            .get_container(&tc, tccache)
            .context("Failed to get a container for build")?;
        debug!("Performing build with container {}", cid);
        let res = Self::perform_build(command, inputs_rdr, outputs, &cid)
            .context("Failed to perform build")?;
        debug!("Finishing with container {}", cid);
        self.finish_container(&tc, cid);
        debug!("Returning result");
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_dir_is_private() {
        if !nix::unistd::geteuid().is_root() {
            // The directory is given to the build group
            return;
        }
        // Whatever the umask, the build user must get through to its job's tree.
        // SAFETY: nextest runs each test in its own process.
        unsafe { libc::umask(0o077) };
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("build");
        create_builder_dirs(&dir).unwrap();
        let meta = std::fs::metadata(&dir).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o710, "{:o}", meta.mode());
        assert_eq!(meta.gid(), BUILD_GID);
        for sub in ["builds", "toolchains"] {
            let mode = std::fs::metadata(dir.join(sub)).unwrap().mode();
            assert_eq!(mode & 0o777, 0o755, "{sub}: {mode:o}");
        }
    }

    // A job in our session can kill the build server or type into its terminal.
    #[test]
    fn bwrap_puts_the_job_in_its_own_session() {
        assert!(BWRAP_ISOLATION_ARGS.contains(&"--new-session"));
        assert!(BWRAP_ISOLATION_ARGS.contains(&"--die-with-parent"));
    }

    #[test]
    fn bwrap_setenv_args_skips_unsafe_variables() {
        let env = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        let args = bwrap_setenv_args(&[
            env("CC", "gcc"),
            env("A=B", "x"),
            env("", "x"),
            env("NUL\0KEY", "x"),
            env("NUL_VALUE", "x\0--bind\0/\0/"),
        ]);
        assert_eq!(args, b"--setenv\0CC\0gcc\0");
    }

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sccache::util::Digest;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    fn sandbox_bwrap() -> Option<Command> {
        let bwrap = which::which("bwrap").ok()?;
        let sandbox = || {
            let mut cmd = Command::new(&bwrap);
            cmd.args(["--ro-bind", "/", "/", "--dev", "/dev"]);
            cmd
        };
        let works = sandbox()
            .args(["--", "true"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !works {
            eprintln!("skipping: bwrap can't create a sandbox here");
            return None;
        }
        Some(sandbox())
    }

    #[test]
    fn bwrap_job_gets_its_environment_off_the_command_line() {
        let Some(bwrap) = sandbox_bwrap() else {
            return;
        };
        let script = "env; echo stdin=$(readlink /proc/self/fd/0); \
                      awk '/^flags:/ { print \"stdin_flags=\" $2 }' /proc/self/fdinfo/0; \
                      for f in /proc/[0-9]*/cmdline; do tr '\\0' ' ' < $f; echo; done";
        // Unique, so that no other process on the host has it on its command line.
        let secret = format!("s3cr3t-{}-{:?}", std::process::id(), Instant::now());
        let output = run_bwrap_job(
            bwrap,
            &[("SCCACHE_TEST_VAR".to_owned(), secret.clone())],
            Path::new("/bin/sh"),
            &["-c".to_owned(), script.to_owned()],
        )
        .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{output:?}");
        assert!(
            stdout.contains(&format!("SCCACHE_TEST_VAR={secret}")),
            "{stdout}"
        );
        assert!(stdout.contains("stdin=/dev/null"), "{stdout}");
        // Still the read-only /dev/null we passed, not a file bwrap opened after closing the
        // `--args` descriptor.
        let flags = stdout
            .lines()
            .find_map(|l| l.strip_prefix("stdin_flags="))
            .and_then(|f| i32::from_str_radix(f, 8).ok())
            .unwrap_or_else(|| panic!("{stdout}"));
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY, "{stdout}");
        let cmdlines = stdout
            .lines()
            .filter(|l| !l.starts_with("SCCACHE_TEST_VAR="));
        for line in cmdlines {
            assert!(!line.contains(&secret), "{line}");
        }
    }

    fn test_builder() -> (tempfile::TempDir, OverlayBuilder, Mutex<TcCache>) {
        let tempdir = tempfile::Builder::new()
            .prefix("sccache_dist_overlay")
            .tempdir()
            .unwrap();
        let dir = tempdir.path().join("build");
        fs::create_dir_all(dir.join("builds")).unwrap();
        fs::create_dir_all(dir.join("toolchains")).unwrap();
        let builder = OverlayBuilder {
            bubblewrap: PathBuf::new(),
            dir,
            toolchain_dir_map: Mutex::new(HashMap::new()),
        };
        let tccache = Mutex::new(TcCache::new(&tempdir.path().join("tc"), u64::MAX).unwrap());
        (tempdir, builder, tccache)
    }

    // A job can still be run after its toolchain upload was rejected. It must fail without
    // leaving anything that breaks the jobs after it.
    #[test]
    fn overlay_missing_toolchain_leaves_nothing_behind() {
        let (_tempdir, builder, tccache) = test_builder();
        let tc = Toolchain {
            archive_id: "rejected".to_owned(),
        };
        for _ in 0..2 {
            let err = builder.prepare_overlay_dirs(&tc, &tccache).unwrap_err();
            assert!(err.to_string().contains("not available"), "{err:?}");
        }
        assert!(!builder.dir.join("toolchains").join("rejected").exists());
    }

    // A toolchain with an absolute symlink, followed by a file below that symlink,
    // must end up entirely inside the toolchain directory
    #[test]
    fn overlay_toolchain_symlinks_resolve_inside_toolchain() {
        if !nix::unistd::geteuid().is_root() {
            // Toolchains are unpacked in a chroot
            return;
        }
        let (tempdir, builder, tccache) = test_builder();

        // A directory that exists on the host, and under the same name in the toolchain
        let host_dir = tempdir.path().join("host");
        fs::create_dir(&host_dir).unwrap();
        let tc_dir = host_dir.strip_prefix("/").unwrap();

        let mut archive = tar::Builder::new(GzEncoder::new(vec![], Compression::default()));
        let mut file = tar::Header::new_gnu();
        file.set_mode(0o644);
        file.set_size(0);
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        archive
            .append_data(&mut file, tc_dir.join("direct"), io::empty())
            .unwrap();
        archive.append_link(&mut link, "link", &host_dir).unwrap();
        archive
            .append_data(&mut file, "link/through_link", io::empty())
            .unwrap();
        let archive = archive.into_inner().unwrap().finish().unwrap();
        let tc = Toolchain {
            archive_id: Digest::reader_sync(&archive[..]).unwrap(),
        };
        tccache
            .lock()
            .unwrap()
            .insert_with(&tc, |mut file| file.write_all(&archive))
            .unwrap();

        // SAFETY: nextest runs each test in its own process.
        unsafe { libc::umask(0o077) };
        let overlay = builder.prepare_overlay_dirs(&tc, &tccache).unwrap();
        let mode = fs::metadata(&overlay.build_dir).unwrap().mode();
        assert_eq!(mode & 0o777, 0o755, "{mode:o}");
        let tc_dir = overlay.toolchain_dir.join(tc_dir);
        assert!(tc_dir.join("direct").exists());
        assert!(tc_dir.join("through_link").exists());
        assert_eq!(fs::read_dir(&host_dir).unwrap().count(), 0);

        // Unpacked with the build user's fs ids, which this thread doesn't have
        let unpacked = fs::metadata(tc_dir.join("direct")).unwrap();
        assert_eq!((unpacked.uid(), unpacked.gid()), (BUILD_UID, BUILD_GID));
        let created_here = fs::File::create(host_dir.join("file")).unwrap();
        assert_eq!(created_here.metadata().unwrap().uid(), 0);
    }

    #[test]
    fn bwrap_jobs_do_not_run_as_root() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let Ok(bwrap) = which::which("bwrap") else {
            return;
        };
        let output = OverlayBuilder::bubblewrap_command(&bwrap, Path::new("/"))
            .args(["--", "sh", "-c", "id -u; id -g; id -G"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let ids = String::from_utf8(output.stdout).unwrap();
        assert_eq!(ids, format!("{BUILD_UID}\n{BUILD_GID}\n{BUILD_GID}\n"));
    }
}
