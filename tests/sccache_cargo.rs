//! System tests for compiling Rust code with cargo.
//!
//! Any copyright is dedicated to the Public Domain.
//! http://creativecommons.org/publicdomain/zero/1.0/

pub mod helpers;

use anyhow::{Context, Result, bail};
use helpers::{CARGO, cargo_clean, copy_test_crate, sccache_command, stop_sccache};

use assert_cmd::prelude::*;
use fs_err as fs;
use helpers::SccacheTest;
use predicates::prelude::*;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

#[macro_use]
extern crate log;

#[test]
fn test_rust_cargo_check() -> Result<()> {
    test_rust_cargo_cmd("check", SccacheTest::new(None)?)
}

#[test]
fn test_rust_cargo_check_readonly() -> Result<()> {
    test_rust_cargo_cmd_readonly("check", SccacheTest::new(None)?)
}

#[test]
fn test_rust_cargo_build() -> Result<()> {
    test_rust_cargo_cmd("build", SccacheTest::new(None)?)
}

#[test]
fn test_rust_cargo_build_readonly() -> Result<()> {
    test_rust_cargo_cmd_readonly("build", SccacheTest::new(None)?)
}

/// A server started on demand outlives the compile that started it, so it
/// must keep working after that compile's TMPDIR is deleted.
#[test]
#[cfg(unix)]
fn test_rust_cargo_build_after_starting_compile_tmpdir_deleted() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    // An address no server has used, so the first build below starts one; the
    // server `SccacheTest` started may still be shutting down at its own address.
    // Short, under /tmp: Unix socket paths are limited to about 100 bytes.
    let sock_dir = tempfile::Builder::new().prefix("srv").tempdir_in("/tmp")?;
    let sock = sock_dir.path().join("sock");
    let cache_dir = test_info.tempdir.path().join("cache");
    // Short, under /tmp: the starting client puts its startup socket in its
    // TMPDIR, and a nested path exceeds the Unix socket path limit on macOS.
    let job_tmp = tempfile::Builder::new().prefix("job").tempdir_in("/tmp")?;
    let build = |tmpdir: &Path| -> Result<()> {
        cargo_clean(&test_info)?;
        Command::new(CARGO.as_os_str())
            .arg("build")
            .envs(test_info.env.iter().cloned())
            .env("SCCACHE_DIR", &cache_dir)
            .env("SCCACHE_SERVER_UDS", &sock)
            .env("TMPDIR", tmpdir)
            .current_dir(&test_info.crate_dir)
            .assert()
            .try_success()?;
        Ok(())
    };
    // Errors are held until the started server is stopped, so a failure here
    // can't leave it running.
    let result = build(job_tmp.path()).and_then(|()| {
        fs::remove_dir_all(job_tmp.path())?;
        build(test_info.tempdir.path())
    });
    sccache_command()
        .arg("--stop-server")
        .env("SCCACHE_SERVER_UDS", &sock)
        .status()?;
    result
}

#[test]
#[cfg(unix)]
fn test_run_log_no_perm() -> Result<()> {
    trace!("sccache with log");
    stop_sccache()?;
    let mut cmd = sccache_command();
    cmd.arg("gcc")
        .env("SCCACHE_ERROR_LOG", "/no-perm.log") // Should not work
        .env("SCCACHE_LOG", "debug");

    cmd.assert().failure().stderr(predicate::str::contains(
        "Cannot open/write log file '/no-perm.log'",
    ));
    Ok(())
}

#[test]
fn test_run_log() -> Result<()> {
    trace!("sccache with log");
    stop_sccache()?;

    let tempdir = tempfile::Builder::new()
        .prefix("sccache_test_rust_cargo")
        .tempdir()
        .context("Failed to create tempdir")?;
    let tmppath = tempdir.path().join("perm.log");
    let mut cmd = sccache_command();
    cmd.arg("--start-server")
        .env("SCCACHE_ERROR_LOG", &tmppath) // Should not work
        .env("SCCACHE_LOG", "debug");

    cmd.assert().success();
    stop_sccache()?;
    assert!(Path::new(&tmppath).is_file());
    Ok(())
}

/// This test checks that changing an environment variable reference by env! is detected by
/// sccache, causes a rebuild and is correctly printed to stdout.
#[test]
fn test_rust_cargo_run_with_env_dep_parsing() -> Result<()> {
    test_rust_cargo_env_dep(SccacheTest::new(None)?)
}

#[cfg(feature = "unstable")]
#[test]
fn test_rust_cargo_check_nightly() -> Result<()> {
    use std::ffi::OsString;

    test_rust_cargo_cmd(
        "check",
        SccacheTest::new(Some(&[(
            "RUSTFLAGS",
            OsString::from("-Cprofile-generate=."),
        )]))?,
    )
}

#[cfg(feature = "unstable")]
#[test]
fn test_rust_cargo_check_nightly_readonly() -> Result<()> {
    use std::ffi::OsString;

    test_rust_cargo_cmd_readonly(
        "check",
        SccacheTest::new(Some(&[(
            "RUSTFLAGS",
            OsString::from("-Cprofile-generate=."),
        )]))?,
    )
}

#[cfg(feature = "unstable")]
#[test]
fn test_rust_cargo_build_nightly() -> Result<()> {
    use std::ffi::OsString;

    test_rust_cargo_cmd(
        "build",
        SccacheTest::new(Some(&[(
            "RUSTFLAGS",
            OsString::from("-Cprofile-generate=."),
        )]))?,
    )
}

#[cfg(feature = "unstable")]
#[test]
fn test_rust_cargo_build_nightly_readonly() -> Result<()> {
    use std::ffi::OsString;

    test_rust_cargo_cmd_readonly(
        "build",
        SccacheTest::new(Some(&[(
            "RUSTFLAGS",
            OsString::from("-Cprofile-generate=."),
        )]))?,
    )
}

/// Test that building a simple Rust crate with cargo using sccache results in a cache hit
/// when built a second time and a cache miss, when the environment variable referenced via
/// env! is changed.
fn test_rust_cargo_cmd(cmd: &str, test_info: SccacheTest) -> Result<()> {
    // `cargo clean` first, just to be sure there's no leftover build objects.
    cargo_clean(&test_info)?;

    // Now build the crate with cargo.
    Command::new(CARGO.as_os_str())
        .args([cmd, "--color=never"])
        .envs(test_info.env.iter().cloned())
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8().not())?
        .try_success()?;
    // Clean it so we can build it again.
    cargo_clean(&test_info)?;
    Command::new(CARGO.as_os_str())
        .args([cmd, "--color=always"])
        .envs(test_info.env.iter().cloned())
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_success()?;

    test_info
        .show_stats()?
        .try_stdout(
            predicates::str::contains(
                r#""cache_hits":{"counts":{"Rust":2},"adv_counts":{"rust":2}}"#,
            )
            .from_utf8(),
        )?
        .try_success()?;

    Ok(())
}

fn restart_sccache(
    test_info: &SccacheTest,
    additional_envs: Option<Vec<(String, String)>>,
) -> Result<()> {
    let cache_dir = test_info.tempdir.path().join("cache");

    stop_sccache()?;

    trace!("sccache --start-server");

    let mut cmd = sccache_command();
    cmd.arg("--start-server");
    cmd.env("SCCACHE_DIR", &cache_dir);

    if let Some(additional_envs) = additional_envs {
        cmd.envs(additional_envs);
    }

    cmd.assert()
        .try_success()
        .context("Failed to start sccache server")?;

    Ok(())
}

/// Test that building a simple Rust crate with cargo using sccache results in the following behaviors (for three different runs):
/// - In read-only mode, a cache miss.
/// - In read-write mode, a cache miss.
/// - In read-only mode, a cache hit.
///
/// The environment variable for read/write mode is added by this function.
fn test_rust_cargo_cmd_readonly(cmd: &str, test_info: SccacheTest) -> Result<()> {
    // `cargo clean` first, just to be sure there's no leftover build objects.
    cargo_clean(&test_info)?;

    // The cache must be put into read-only mode, and that can only be configured
    // when the server starts up, so we need to restart it.
    restart_sccache(
        &test_info,
        Some(vec![("SCCACHE_LOCAL_RW_MODE".into(), "READ_ONLY".into())]),
    )?;

    // Now build the crate with cargo.
    Command::new(CARGO.as_os_str())
        .args([cmd, "--color=never"])
        .envs(test_info.env.iter().cloned())
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8().not())?
        .try_success()?;

    // Stats reset on server restart, so this needs to be run for each build.
    test_info
        .show_stats()?
        .try_stdout(
            predicates::str::contains(r#""cache_hits":{"counts":{},"adv_counts":{}}"#).from_utf8(),
        )?
        .try_stdout(
            predicates::str::contains(
                r#""cache_misses":{"counts":{"Rust":2},"adv_counts":{"rust":2}}"#,
            )
            .from_utf8(),
        )?
        .try_success()?;

    cargo_clean(&test_info)?;
    restart_sccache(
        &test_info,
        Some(vec![("SCCACHE_LOCAL_RW_MODE".into(), "READ_WRITE".into())]),
    )?;
    Command::new(CARGO.as_os_str())
        .args([cmd, "--color=always"])
        .envs(test_info.env.iter().cloned())
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_success()?;

    test_info
        .show_stats()?
        .try_stdout(
            predicates::str::contains(r#""cache_hits":{"counts":{},"adv_counts":{}}"#).from_utf8(),
        )?
        .try_stdout(
            predicates::str::contains(
                r#""cache_misses":{"counts":{"Rust":2},"adv_counts":{"rust":2}}"#,
            )
            .from_utf8(),
        )?
        .try_success()?;

    cargo_clean(&test_info)?;
    restart_sccache(
        &test_info,
        Some(vec![("SCCACHE_LOCAL_RW_MODE".into(), "READ_ONLY".into())]),
    )?;
    Command::new(CARGO.as_os_str())
        .args([cmd, "--color=always"])
        .envs(test_info.env.iter().cloned())
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_success()?;

    assert_only_rust_hits(&test_info, 2)?;

    Ok(())
}

fn test_rust_cargo_env_dep(test_info: SccacheTest) -> Result<()> {
    cargo_clean(&test_info)?;
    // Now build the crate with cargo.
    Command::new(CARGO.as_os_str())
        .args(["run", "--color=never"])
        .envs(test_info.env.iter().cloned())
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8().not())?
        .try_stdout(predicates::str::contains("Env var: 1"))?
        .try_success()?;
    // Clean it so we can build it again.
    cargo_clean(&test_info)?;

    Command::new(CARGO.as_os_str())
        .args(["run", "--color=always"])
        .envs(test_info.env.iter().cloned())
        .env("TEST_ENV_VAR", "OTHER_VALUE")
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8())?
        .try_stdout(predicates::str::contains("Env var: OTHER_VALUE"))?
        .try_success()?;

    // Now get the stats and ensure that we had one cache hit for the second build.
    // The test crate has one dependency (itoa) so there are two separate compilations, but only
    // itoa should be cached (due to the changed environment variable).
    test_info
        .show_stats()?
        .try_stdout(predicates::str::contains(r#""cache_hits":{"counts":{"Rust":1}"#).from_utf8())?
        .try_success()?;

    drop(test_info);
    Ok(())
}

/// Test that building a simple Rust crate with cargo using sccache in read-only mode with an empty cache results in
/// a cache miss that is produced by the readonly storage wrapper (and does not attempt to write to the underlying cache).
#[test]
fn test_rust_cargo_cmd_readonly_preemtive_block() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    // `cargo clean` first, just to be sure there's no leftover build objects.
    cargo_clean(&test_info)?;

    let sccache_log = test_info.tempdir.path().join("sccache.log");

    stop_sccache()?;

    restart_sccache(
        &test_info,
        Some(vec![
            ("SCCACHE_LOCAL_RW_MODE".into(), "READ_ONLY".into()),
            ("SCCACHE_LOG".into(), "trace".into()),
            (
                "SCCACHE_ERROR_LOG".into(),
                sccache_log.to_str().unwrap().into(),
            ),
        ]),
    )?;

    // Now build the crate with cargo.
    // Assert that our cache miss is due to the readonly storage wrapper, not due to the underlying disk cache.
    Command::new(CARGO.as_os_str())
        .args(["build", "--color=never"])
        .envs(test_info.env.iter().cloned())
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("\x1b[").from_utf8().not())?
        .try_success()?;

    let log_contents = fs::read_to_string(sccache_log)?;
    assert!(
        predicates::str::contains("server has setup with ReadOnly").eval(log_contents.as_str())
    );
    assert!(
        predicates::str::contains("Error executing cache write: Cannot write to read-only storage")
            .eval(log_contents.as_str())
    );
    assert!(
        predicates::str::contains("DiskCache::finish_put")
            .not()
            .eval(log_contents.as_str())
    );

    // Stats reset on server restart, so this needs to be run for each build.
    test_info
        .show_stats()?
        .try_stdout(
            predicates::str::contains(r#""cache_hits":{"counts":{},"adv_counts":{}}"#).from_utf8(),
        )?
        .try_stdout(
            predicates::str::contains(
                r#""cache_misses":{"counts":{"Rust":2},"adv_counts":{"rust":2}}"#,
            )
            .from_utf8(),
        )?
        .try_success()?;
    Ok(())
}

/// Copy the test crate to `name` under the test tempdir
/// and build it there with its own target directory.
///
/// Returns the checkout's target directory.
fn build_checkout(test_info: &SccacheTest, name: &str) -> Result<PathBuf> {
    let checkout = copy_test_crate(test_info.tempdir.path(), name)?;
    cargo_build(test_info, &checkout)
}

/// Build the crate in `checkout` with its own target directory.
///
/// Returns the checkout's target directory.
fn cargo_build(test_info: &SccacheTest, checkout: &Path) -> Result<PathBuf> {
    cargo_build_with_env(test_info, checkout, &[])
}

fn cargo_build_with_env(
    test_info: &SccacheTest,
    checkout: &Path,
    env: &[(&str, &OsStr)],
) -> Result<PathBuf> {
    let target_dir = checkout.join("target");
    cargo_build_into(test_info, checkout, &target_dir, env)?;
    Ok(target_dir)
}

fn cargo_build_into(
    test_info: &SccacheTest,
    checkout: &Path,
    target_dir: &Path,
    env: &[(&str, &OsStr)],
) -> Result<()> {
    Command::new(CARGO.as_os_str())
        // `--target-dir` rather than `CARGO_TARGET_DIR`,
        // since cargo forwards `CARGO_*` to rustc and sccache hashes them.
        .args(["build", "--color=never", "--target-dir"])
        .arg(target_dir)
        .envs(test_info.env.iter().cloned())
        .env("CARGO_BUILD_BUILD_DIR", target_dir)
        .envs(env.iter().copied())
        .current_dir(checkout)
        .assert()
        .try_success()?;
    Ok(())
}

/// Read the dep-info file cargo keeps for the crate `name` under `target_dir`.
fn read_dep_info(target_dir: &Path, name: &str) -> Result<String> {
    /// Search rather than assume `target/debug/deps`,
    /// since cargo changed the build-dir layout in rust-lang/cargo#15010.
    fn collect(dir: &Path, prefix: &str, found: &mut Vec<PathBuf>) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                collect(&path, prefix, found)?;
            } else if path.extension().is_some_and(|e| e == "d")
                && path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with(prefix))
            {
                found.push(path);
            }
        }
        Ok(())
    }

    let mut found = Vec::new();
    collect(target_dir, &format!("{name}-"), &mut found)?;
    found.sort();

    // One profile and no `--target`, so the crate is built exactly once.
    match found.as_slice() {
        [dep_info] => Ok(fs::read_to_string(dep_info)?),
        [] => bail!("no {name} dep-info file under {}", target_dir.display()),
        _ => bail!(
            "several {name} dep-info files under {}: {found:?}",
            target_dir.display()
        ),
    }
}

/// The same dependency built from two checkouts, the second one being a cache hit.
/// Whose paths does the second checkout's dep-info name? (mozilla/sccache#984)
#[test]
fn test_rust_cargo_dep_info_from_other_checkout() -> Result<()> {
    let test_info = SccacheTest::new(None)?;

    let target_a = build_checkout(&test_info, "a")?;
    let target_b = build_checkout(&test_info, "b")?;

    // Only `itoa` is shared;
    // the crate's own lib and bin are keyed on their differing cwd.
    test_info
        .show_stats()?
        .try_stdout(
            predicates::str::contains(
                r#""cache_hits":{"counts":{"Rust":1},"adv_counts":{"rust":1}}"#,
            )
            .from_utf8(),
        )?
        .try_success()?;

    let dep_info = read_dep_info(&target_b, "itoa")?;
    assert!(
        !dep_info.contains(target_a.to_str().unwrap()),
        "dep-info names checkout a:\n{dep_info}"
    );
    assert!(
        dep_info.contains(target_b.to_str().unwrap()),
        "dep-info does not name checkout b:\n{dep_info}"
    );
    Ok(())
}

fn package_manifest(name: &str) -> String {
    format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
}

/// Write a crate to `checkout` whose path dependency includes build script output,
/// so the checkout's path reaches both crates' keys through the cwd,
/// `CARGO_MANIFEST_DIR` and the dependency's `OUT_DIR` env-dep.
fn write_out_dir_crate(checkout: &Path) -> Result<()> {
    write_out_dir_dep(&checkout.join("dep"))?;
    write_out_dir_main(checkout, "dep")
}

/// The crate of [`write_out_dir_crate`], with its dependency at `dep`, relative to `checkout`.
fn write_out_dir_main(checkout: &Path, dep: &str) -> Result<()> {
    fs::create_dir_all(checkout.join("src"))?;
    fs::write(
        checkout.join("Cargo.toml"),
        package_manifest("out-dir-test")
            + &format!("\n[dependencies]\ndep = {{ path = \"{dep}\" }}\n"),
    )?;
    fs::write(
        checkout.join("src/lib.rs"),
        "pub fn answer() -> u32 { dep::ANSWER }\n",
    )?;
    Ok(())
}

/// The dependency of [`write_out_dir_crate`], whose build script writes to `OUT_DIR`.
fn write_out_dir_dep(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir.join("src"))?;
    fs::write(dir.join("Cargo.toml"), package_manifest("dep"))?;
    fs::write(
        dir.join("build.rs"),
        r#"fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("answer.rs"), "pub const ANSWER: u32 = 42;").unwrap();
}
"#,
    )?;
    fs::write(
        dir.join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/answer.rs\"));\n",
    )?;
    Ok(())
}

/// The test's tempdir by its real path, which is how cargo names it in `CARGO_MANIFEST_DIR`
/// and `[env]` paths; on macOS the tempdir is under a symlink to /private. On Windows it can be
/// under an 8.3 name like `RUNNER~1`, which the git root lookup expands.
fn real_tempdir(test_info: &SccacheTest) -> Result<PathBuf> {
    let real = fs::canonicalize(test_info.tempdir.path())?;
    // `canonicalize` returns `\\?\C:\...`, which cargo doesn't use.
    #[cfg(windows)]
    if let Some(path) = real.to_str().and_then(|p| p.strip_prefix(r"\\?\")) {
        return Ok(PathBuf::from(path));
    }
    Ok(real)
}

/// A crate and its path dependency, built from two checkouts listed in `SCCACHE_BASEDIRS`,
/// hit in the second one, whose dep-info still names its own files.
#[test]
fn test_rust_cargo_basedirs_other_checkout() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    let tempdir = real_tempdir(&test_info)?;
    let [a, b] = ["a", "b"].map(|name| tempdir.join(name));
    let basedirs = std::env::join_paths([&a, &b])?.into_string().unwrap();
    restart_sccache(
        &test_info,
        Some(vec![("SCCACHE_BASEDIRS".into(), basedirs)]),
    )?;

    write_out_dir_crate(&a)?;
    cargo_build(&test_info, &a)?;
    zero_stats()?;
    write_out_dir_crate(&b)?;
    let target_b = cargo_build(&test_info, &b)?;

    assert_only_rust_hits(&test_info, 2)?;

    let dep_info = read_dep_info(&target_b, "dep")?;
    assert!(
        !dep_info.contains(a.to_str().unwrap()),
        "dep-info names checkout a:\n{dep_info}"
    );
    assert!(
        dep_info.contains(b.to_str().unwrap()),
        "dep-info does not name checkout b:\n{dep_info}"
    );

    Ok(())
}

/// `SCCACHE_BASEDIRS` set for each build rather than for the server: each checkout
/// names only its own root and the second one still hits.
#[test]
fn test_rust_cargo_basedirs_from_compile_env() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    let tempdir = real_tempdir(&test_info)?;
    let [a, b] = ["a", "b"].map(|name| tempdir.join(name));
    restart_sccache(&test_info, None)?;

    write_out_dir_crate(&a)?;
    cargo_build_with_env(&test_info, &a, &[("SCCACHE_BASEDIRS", a.as_os_str())])?;
    zero_stats()?;
    write_out_dir_crate(&b)?;
    cargo_build_with_env(&test_info, &b, &[("SCCACHE_BASEDIRS", b.as_os_str())])?;

    assert_only_rust_hits(&test_info, 2)?;

    Ok(())
}

fn zero_stats() -> Result<()> {
    sccache_command()
        .arg("--zero-stats")
        .assert()
        .try_success()?;
    Ok(())
}

fn assert_only_rust_hits(test_info: &SccacheTest, hits: u32) -> Result<()> {
    test_info
        .show_stats()?
        .try_stdout(
            predicates::str::contains(format!(
                r#""cache_hits":{{"counts":{{"Rust":{hits}}},"adv_counts":{{"rust":{hits}}}}}"#
            ))
            .from_utf8(),
        )?
        .try_stdout(
            predicates::str::contains(r#""cache_misses":{"counts":{},"adv_counts":{}}"#)
                .from_utf8(),
        )?
        .try_success()?;
    Ok(())
}

/// With `SCCACHE_BASEDIRS_GIT_ROOT` a second checkout hits without naming its root, also for a
/// dependency outside of it that reads `OUT_DIR`, like serde from the registry.
#[test]
fn test_rust_cargo_basedirs_git_root() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    let tempdir = real_tempdir(&test_info)?;
    restart_sccache(&test_info, None)?;

    write_out_dir_dep(&tempdir.join("dep"))?;
    let git_root = [("SCCACHE_BASEDIRS_GIT_ROOT", OsStr::new("true"))];
    for checkout in ["a", "b"].map(|name| tempdir.join(name)) {
        write_out_dir_main(&checkout, "../dep")?;
        fs::create_dir(checkout.join(".git"))?;
        zero_stats()?;
        cargo_build_with_env(&test_info, &checkout, &git_root)?;
    }

    assert_only_rust_hits(&test_info, 2)
}

/// With `SCCACHE_BASEDIRS_GIT_ROOT`, a dependency outside the checkout that reads `OUT_DIR` also
/// hits when each checkout's target directory is outside of any repository.
#[test]
fn test_rust_cargo_basedirs_git_root_target_outside() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    let tempdir = real_tempdir(&test_info)?;
    restart_sccache(&test_info, None)?;

    write_out_dir_dep(&tempdir.join("dep"))?;
    let git_root = [("SCCACHE_BASEDIRS_GIT_ROOT", OsStr::new("true"))];
    for name in ["a", "b"] {
        let checkout = tempdir.join(name);
        write_out_dir_main(&checkout, "../dep")?;
        fs::create_dir(checkout.join(".git"))?;
        zero_stats()?;
        let target_dir = tempdir.join(format!("target-{name}"));
        cargo_build_into(&test_info, &checkout, &target_dir, &git_root)?;
    }

    assert_only_rust_hits(&test_info, 2)
}

/// With `SCCACHE_BASEDIRS_GIT_ROOT`, a second checkout that builds into the target directory of
/// the first one hits. Not with a dependency that reads `OUT_DIR`: that misses with any basedirs.
#[test]
fn test_rust_cargo_basedirs_git_root_shared_target() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    let tempdir = real_tempdir(&test_info)?;
    restart_sccache(&test_info, None)?;

    let target_dir = tempdir.join("a").join("target");
    let git_root = [("SCCACHE_BASEDIRS_GIT_ROOT", OsStr::new("true"))];
    for checkout in ["a", "b"].map(|name| tempdir.join(name)) {
        fs::create_dir_all(checkout.join("src"))?;
        fs::write(
            checkout.join("Cargo.toml"),
            package_manifest("shared-target"),
        )?;
        fs::write(
            checkout.join("src/lib.rs"),
            "pub fn answer() -> u32 { 42 }\n",
        )?;
        fs::create_dir(checkout.join(".git"))?;
        zero_stats()?;
        cargo_build_into(&test_info, &checkout, &target_dir, &git_root)?;
    }

    assert_only_rust_hits(&test_info, 1)
}

/// Test that without `SCCACHE_ALLOW_INCREMENTAL`, enabling cargo's incremental
/// compilation still makes sccache refuse to run.
#[test]
fn test_rust_cargo_incremental_refused_by_default() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    // Clean before setting the env var below: the refusal fires on any rustc
    // invocation, including the `rustc -vV` probe `cargo clean` makes.
    cargo_clean(&test_info)?;

    Command::new(CARGO.as_os_str())
        .args(["build", "--color=never"])
        .envs(test_info.env.iter().cloned())
        .env("CARGO_INCREMENTAL", "1")
        // Explicitly off, so the default is still tested on a machine that opted
        // in globally (`.env_remove` cannot undo cargo's `[env]` table).
        .env("SCCACHE_ALLOW_INCREMENTAL", "0")
        .current_dir(&test_info.crate_dir)
        .assert()
        .try_stderr(predicates::str::contains("incremental compilation is prohibited").from_utf8())?
        .try_failure()?;

    Ok(())
}

/// Builds with `CARGO_INCREMENTAL=1` twice, each from a clean target, and returns whether
/// rustc left an incremental session for the workspace lib after each build.
fn build_incremental_twice(test_info: &SccacheTest, allow: &str) -> Result<[bool; 2]> {
    let incremental_dir = test_info.tempdir.path().join("cargo/debug/incremental");
    let mut sessions = [false; 2];
    for session in &mut sessions {
        cargo_clean(test_info)?;
        Command::new(CARGO.as_os_str())
            .args(["build", "--color=never"])
            .envs(test_info.env.iter().cloned())
            .env("CARGO_INCREMENTAL", "1")
            .env("SCCACHE_ALLOW_INCREMENTAL", allow)
            .current_dir(&test_info.crate_dir)
            .assert()
            .try_success()?;
        *session = std::fs::read_dir(&incremental_dir).is_ok_and(|dir| {
            dir.filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().starts_with("mylib"))
        });
    }
    Ok(sessions)
}

/// Test that with `SCCACHE_ALLOW_INCREMENTAL` an incremental build succeeds and
/// splits per invocation: the workspace crates cargo hands `-C incremental=`
/// bypass the cache, while its registry dependencies keep hitting it.
#[test]
fn test_rust_cargo_incremental_allowed_deps_cached() -> Result<()> {
    let test_info = SccacheTest::new(None)?;

    // The workspace lib really went through rustc's incremental machinery.
    assert_eq!(build_incremental_twice(&test_info, "1")?, [true, true]);

    test_info
        .show_stats()?
        // itoa: one miss (first build), one hit (second build).
        .try_stdout(predicates::str::contains(r#""cache_hits":{"counts":{"Rust":1}"#).from_utf8())?
        .try_stdout(
            predicates::str::contains(
                r#""cache_misses":{"counts":{"Rust":1},"adv_counts":{"rust":1}}"#,
            )
            .from_utf8(),
        )?
        // The workspace lib bypassed the cache in both builds. `mybin` is rejected
        // on `--crate-type bin` first, which cargo passes ahead of the flag.
        .try_stdout(predicates::str::contains(r#""incremental":2"#).from_utf8())?
        .try_success()?;

    Ok(())
}

/// Test that with `SCCACHE_ALLOW_INCREMENTAL=cache` the workspace crates cargo hands
/// `-C incremental=` are cached too.
#[test]
fn test_rust_cargo_incremental_cached() -> Result<()> {
    let test_info = SccacheTest::new(None)?;

    // Only the first build ran rustc on the workspace lib; the second hit the cache.
    assert_eq!(build_incremental_twice(&test_info, "cache")?, [true, false]);

    test_info
        .show_stats()?
        // itoa and mylib: a miss each in the first build, a hit each in the second.
        .try_stdout(predicates::str::contains(r#""cache_hits":{"counts":{"Rust":2}"#).from_utf8())?
        .try_stdout(
            predicates::str::contains(
                r#""cache_misses":{"counts":{"Rust":2},"adv_counts":{"rust":2}}"#,
            )
            .from_utf8(),
        )?
        .try_stdout(
            predicates::str::contains(r#""incremental":"#)
                .not()
                .from_utf8(),
        )?
        .try_success()?;

    Ok(())
}

/// Test that a crate using a proc-macro hits the cache when the proc-macro was built into a
/// different target directory. On macOS the linker writes the proc-macro dylib's own path into
/// it, so hashing the whole file gave every target directory its own key.
#[test]
fn test_rust_cargo_proc_macro_in_another_target_dir() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    let root = test_info.tempdir.path();
    let src = write_proc_macro_workspace(root)?;

    // The target directory goes on the command line, because sccache hashes every `CARGO_*`
    // variable and an exported CARGO_TARGET_DIR would itself make the keys differ.
    for target_dir in ["t1", "target-two"] {
        build_proc_macro_workspace(&test_info, &src, &root.join(target_dir), &[])?;
    }

    test_info
        .show_stats()?
        .try_stdout(
            predicates::str::contains(
                r#""cache_hits":{"counts":{"Rust":1},"adv_counts":{"rust":1}}"#,
            )
            .from_utf8(),
        )?
        .try_success()?;
    Ok(())
}

/// Test that with `SCCACHE_CACHE_PROC_MACROS=1` a proc-macro is cached, and that a crate
/// compiled against the proc-macro restored from the cache can expand its macro.
#[test]
fn test_rust_cargo_proc_macro_cached() -> Result<()> {
    let test_info = SccacheTest::new(None)?;
    let root = test_info.tempdir.path();
    let src = write_proc_macro_workspace(root)?;
    let opt_in = [("SCCACHE_CACHE_PROC_MACROS", OsStr::new("1"))];

    build_proc_macro_workspace(&test_info, &src, &root.join("t1"), &opt_in)?;
    // A change to the user only: it misses, and rustc loads the cached proc-macro.
    fs::write(
        src.join("user/src/lib.rs"),
        "pub fn answer() -> u32 { pm::answer!() + 1 }\n",
    )?;
    build_proc_macro_workspace(&test_info, &src, &root.join("t2"), &opt_in)?;

    let stats = test_info.show_stats()?;
    // With MSVC, cargo passes no `-C linker`, and the proc-macro stays uncached.
    if cfg!(target_env = "msvc") {
        stats
            .try_stdout(predicates::str::contains(r#""cache_hits":{"counts":{}"#).from_utf8())?
            .try_stdout(
                predicates::str::contains(
                    r#""cache_misses":{"counts":{"Rust":2},"adv_counts":{"rust":2}}"#,
                )
                .from_utf8(),
            )?
            .try_stdout(predicates::str::contains(r#""proc-macro linker":2"#).from_utf8())?
            .try_success()?;
        return Ok(());
    }
    stats
        .try_stdout(
            predicates::str::contains(
                r#""cache_hits":{"counts":{"Rust":1},"adv_counts":{"rust":1}}"#,
            )
            .from_utf8(),
        )?
        .try_stdout(
            predicates::str::contains(
                r#""cache_misses":{"counts":{"Rust":3},"adv_counts":{"rust":3}}"#,
            )
            .from_utf8(),
        )?
        .try_stdout(predicates::str::contains("proc-macro").not().from_utf8())?
        .try_success()?;
    Ok(())
}

/// Write a workspace under `root` with a proc-macro, `pm`, and a library using it, `user`.
///
/// Returns the workspace directory.
fn write_proc_macro_workspace(root: &Path) -> Result<PathBuf> {
    let src = root.join("src");
    fs::create_dir_all(src.join("pm/src"))?;
    fs::create_dir_all(src.join("user/src"))?;
    fs::write(
        src.join("Cargo.toml"),
        r#"[workspace]
        members = ["pm", "user"]
        resolver = "2"
        "#,
    )?;
    fs::write(
        src.join("pm/Cargo.toml"),
        r#"[package]
        name = "pm"
        version = "0.1.0"
        edition = "2021"
        [lib]
        proc-macro = true
        "#,
    )?;
    fs::write(
        src.join("pm/src/lib.rs"),
        r#"use proc_macro::TokenStream;
        #[proc_macro]
        pub fn answer(_: TokenStream) -> TokenStream {
            "42".parse().unwrap()
        }
        "#,
    )?;
    fs::write(
        src.join("user/Cargo.toml"),
        r#"[package]
        name = "user"
        version = "0.1.0"
        edition = "2021"
        [dependencies]
        pm = { path = "../pm" }
        "#,
    )?;
    fs::write(
        src.join("user/src/lib.rs"),
        "pub fn answer() -> u32 { pm::answer!() }\n",
    )?;
    Ok(src)
}

/// Build the workspace in `src` into `target_dir`, without CARGO_TARGET_DIR.
fn build_proc_macro_workspace(
    test_info: &SccacheTest,
    src: &Path,
    target_dir: &Path,
    env: &[(&str, &OsStr)],
) -> Result<()> {
    Command::new(CARGO.as_os_str())
        .args(["build", "--color=never", "--target-dir"])
        .arg(target_dir)
        .envs(
            test_info
                .env
                .iter()
                .filter(|(var, _)| *var != "CARGO_TARGET_DIR")
                .cloned(),
        )
        .env("CARGO_BUILD_BUILD_DIR", target_dir)
        .envs(env.iter().copied())
        .current_dir(src)
        .assert()
        .try_success()?;
    Ok(())
}
