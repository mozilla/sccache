// SPDX-License-Identifier: Apache-2.0

use super::c::{ArtifactDescriptor, CCompilerKind, ParsedArguments, hash_arguments};
use super::gcc::{language_to_gcc_arg, preprocess_cmd};
use crate::errors::*;
use crate::mock_command::CommandCreatorSync;
use crate::util::{Digest, HashToDigest, OsStrExt, run_input_output};
use anyhow::ensure;
use fs_err as fs;
use object::{Object as _, ObjectSection as _};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::process;

#[derive(Debug)]
pub(super) struct GccModuleScanFailed(pub PathBuf);

impl fmt::Display for GccModuleScanFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GCC module dependencies could not be determined")
    }
}

impl std::error::Error for GccModuleScanFailed {}

pub(super) fn enabled(args: &ParsedArguments) -> bool {
    matches!(
        args.too_hard_for_preprocessor_cache_mode
            .as_deref()
            .and_then(OsStr::to_str),
        Some("-fmodules" | "-fmodules-ts" | "-fmodule-only" | "-fmodule-mapper")
    )
}

pub(super) fn module_only(args: &ParsedArguments) -> bool {
    args.common_args
        .iter()
        .rev()
        .find(|arg| *arg == "-fmodule-only" || *arg == "-fno-module-only")
        .is_some_and(|arg| arg == "-fmodule-only")
}

pub(super) fn is_file_mapper(value: &OsStr) -> bool {
    // colon indicates a (possible) remote mapper
    // this does reject Windows drive letters, but most cases (e.g. CMake) are unaffected
    value.to_str().is_some_and(|s| {
        !s.is_empty() && !s.starts_with(['|', '<', '=', ':']) && !s.contains(['?', ':'])
    })
}

#[derive(Deserialize)]
struct Scan {
    version: u32,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    #[serde(default)]
    provides: Vec<Module>,
    #[serde(default)]
    requires: Vec<Module>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Module {
    logical_name: String,
    source_path: Option<String>,
    lookup_method: Option<String>,
}

impl Module {
    fn name(&self) -> Result<&str> {
        let name = self.logical_name.as_str();
        ensure!(
            self.source_path.is_none()
                && self.lookup_method.as_deref().is_none_or(|m| m == "by-name")
                && is_named_module(name),
            "unsupported GCC module dependency: {name}"
        );
        Ok(name)
    }
}

fn is_named_module(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ':'))
}

struct Mapper {
    root: PathBuf,
    paths: Option<HashMap<String, PathBuf>>,
}

impl Mapper {
    fn from_file(contents: &str) -> Result<Self> {
        let mut root = PathBuf::new();
        let mut paths = HashMap::new();

        for (i, line) in contents.split_inclusive('\n').enumerate() {
            let line = line
                .strip_suffix('\n')
                .context("unterminated GCC mapper line")?;
            let line = line.trim_start_matches([' ', '\t']);
            if line.is_empty() {
                continue;
            }
            let (name, path) = line
                .split_once([' ', '\t'])
                .context("unsupported GCC module mapper line")?;
            let path = path.trim_start_matches([' ', '\t']);
            ensure!(
                !path.is_empty() && !path.contains(['\0', '\r']),
                "unsupported GCC module mapper path"
            );
            if i == 0 && name == "$root" {
                root = path.into();
            } else {
                ensure!(
                    is_named_module(name) && paths.insert(name.into(), path.into()).is_none(),
                    "unsupported GCC module mapper entry: {name}"
                );
            }
        }
        Ok(Self {
            root,
            paths: Some(paths),
        })
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        match &self.paths {
            Some(paths) => Ok(self
                .root
                .join(paths.get(name).context("module not mapped")?)),
            None => Ok(self.root.join(format!("{}.gcm", name.replace(':', "-")))),
        }
    }

    fn hash_imports(
        &self,
        cwd: &Path,
        mut paths: Vec<PathBuf>,
        direct: &HashMap<String, PathBuf>,
        digest: &mut HashToDigest<'_>,
    ) -> Result<()> {
        let mut seen = HashSet::new();
        while let Some(path) = paths.pop() {
            let file = cwd.join(&path);
            if !seen.insert(file.clone()) {
                continue;
            }
            let data = fs::read(file)?;
            path.hash(digest);
            data.hash(digest);

            let cmi = object::File::parse(data.as_slice())?;
            let readme = cmi
                .section_by_name(".gnu.c++.README")
                .context("missing GCC CMI metadata")?
                .data()?;
            ensure!(readme.starts_with(b"GNU C++ "), "unrecognized GCC CMI");
            for line in std::str::from_utf8(readme)?.split('\0') {
                if let Some(import) = line
                    .strip_prefix("import: ")
                    .or_else(|| line.strip_prefix("export: "))
                {
                    let (name, stored) =
                        import.split_once(' ').context("invalid GCC CMI import")?;
                    ensure!(
                        is_named_module(name) && !stored.is_empty(),
                        "unsupported GCC CMI import"
                    );

                    paths.push(
                        direct
                            .get(name)
                            .cloned()
                            .unwrap_or_else(|| self.root.join(stored)),
                    );
                }
            }
        }
        Ok(())
    }
}

pub(super) async fn scan<T: CommandCreatorSync>(
    creator: &T,
    executable: &Path,
    args: &mut ParsedArguments,
    cwd: &Path,
    env_vars: &[(OsString, OsString)],
    pool: &tokio::runtime::Handle,
    basedirs: &[Vec<u8>],
) -> Result<(process::Output, String)> {
    let temp = tempfile::tempdir()?;
    let deps = temp.path().join("modules.json");
    let make_deps = temp.path().join("source.d");
    let obj = args.outputs["obj"].path.clone();
    let mut digest = Digest::new();
    hash_arguments(
        &mut digest,
        &[
            cwd.into(),
            args.input.as_os_str().into(),
            obj.as_os_str().into(),
        ],
        basedirs,
    );
    hash_arguments(&mut digest, &args.dependency_args, basedirs);
    let mapper = if let Some(file) = args
        .common_args
        .iter()
        .rev()
        .find_map(|arg| arg.split_prefix("-fmodule-mapper="))
    {
        let path = cwd.join(file);
        ensure!(fs::metadata(&path)?.is_file(), "not a GCC mapper file");
        let contents = fs::read_to_string(path)?;
        // Mapped filenames can be embedded into a CMI and used by later imports.
        contents.hash(&mut HashToDigest {
            digest: &mut digest,
        });
        Mapper::from_file(&contents)?
    } else {
        Mapper {
            root: "gcm.cache".into(),
            paths: None,
        }
    };
    let mut scan_args = args.clone();

    scan_args.dependency_args = vec![
        "-MD".into(),
        "-MF".into(),
        make_deps.clone().into_os_string(),
    ];
    scan_args.common_args.extend([
        "-fdeps-format=p1689r5".into(),
        joined_arg("-fdeps-file=", deps.as_os_str()),
        joined_arg("-fdeps-target=", obj.as_os_str()),
    ]);
    let mut cmd = creator
        .clone()
        .new_command_with_env(executable, env_vars.iter().cloned());
    preprocess_cmd(
        &mut cmd,
        &scan_args,
        &[],
        cwd,
        false,
        CCompilerKind::Gcc,
        false,
        vec![],
        language_to_gcc_arg,
    );
    let output = run_input_output(cmd, None).await?;
    if !basedirs.is_empty() && args.outputs.contains_key("gcc-depfile") {
        // The cached depfile is replayed verbatim. Keep its target and prerequisite
        // spellings in the key so it cannot refer to a different checkout.
        let mut hash = HashToDigest {
            digest: &mut digest,
        };
        fs::read(make_deps)?.hash(&mut hash);
        obj.hash(&mut hash);
        for pair in args.dependency_args.windows(2) {
            if pair[0] == "-MT" || pair[0] == "-MQ" {
                pair[1].hash(&mut hash);
            }
        }
    }
    let rules: Scan = serde_json::from_slice(&fs::read(deps)?)?;
    ensure!(rules.version == 0, "unknown GCC module scan version");
    let [rule] = rules.rules.as_slice() else {
        bail!("expected one GCC module scan rule");
    };
    let module = match rule.provides.as_slice() {
        [] if !module_only(args) => None,
        [module] => Some(mapper.path(module.name()?)?),
        _ => bail!("unexpected GCC module outputs"),
    };
    let mut imports = Vec::with_capacity(rule.requires.len());
    let mut direct = HashMap::with_capacity(rule.requires.len());
    for require in &rule.requires {
        let name = require.name()?;
        let path = mapper.path(name)?;
        imports.push(path.clone());
        direct.insert(name.to_owned(), path);
    }
    if let Some(path) = &module {
        ensure!(
            !imports.contains(path) && !args.outputs.values().any(|o| o.path == *path),
            "overlapping GCC module input/output paths"
        );
    }
    let cwd = cwd.to_owned();
    let cmi_dir = module
        .as_ref()
        .and_then(|path| cwd.join(path).parent().map(Path::to_owned));
    let digest = pool
        .spawn_blocking(move || -> Result<_> {
            mapper.hash_imports(
                &cwd,
                imports,
                &direct,
                &mut HashToDigest {
                    digest: &mut digest,
                },
            )?;
            if let Some(dir) = cmi_dir {
                fs::create_dir_all(dir)?;
            }
            Ok(digest.finish())
        })
        .await??;
    if let Some(path) = module {
        args.outputs.insert(
            "module",
            ArtifactDescriptor {
                path,
                optional: false,
            },
        );
    }
    Ok((output, digest))
}

fn joined_arg(prefix: &str, value: &OsStr) -> OsString {
    let mut arg = OsString::from(prefix);
    arg.push(value);
    arg
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::cache::{CacheMode, disk::DiskCache};
    use crate::compiler::c::CCompiler;
    use crate::compiler::gcc::Gcc;
    use crate::compiler::{CacheControl, CompileResult, Compiler, CompilerArguments, DistType};
    use crate::config::PreprocessorCacheModeConfig;
    use crate::mock_command::{MockChild, MockCommandCreator, exit_status};
    use crate::server::SccacheService;
    use crate::test::utils::{new_creator, next_command_calls, single_threaded_runtime};
    use crate::util::exit_status_from_code;
    use object::write::Object as WriteObject;
    use object::{Architecture, BinaryFormat, Endianness, SectionKind};
    use std::sync::{Arc, Mutex};
    use test_case::test_case;

    fn queue_scan(creator: &Arc<Mutex<MockCommandCreator>>, report: Option<&'static str>) {
        next_command_calls(creator, move |args| {
            assert!(args.iter().any(|arg| arg == "-E"));
            assert!(args.iter().any(|arg| arg == "-fdeps-format=p1689r5"));
            let deps = args
                .iter()
                .find_map(|arg| arg.split_prefix("-fdeps-file="))
                .unwrap();
            if let Some(report) = report {
                fs::write(deps, report)?;
            }
            Ok(MockChild::new(exit_status(0), "preprocessed source", ""))
        });
    }

    async fn gcc(cwd: &Path, pool: &tokio::runtime::Handle) -> CCompiler<Gcc> {
        let executable = cwd.join("mock-g++");
        fs::write(&executable, b"mock compiler").unwrap();
        CCompiler::new(
            Gcc {
                gplusplus: true,
                version: None,
                assembler_digest: None,
            },
            executable,
            pool,
        )
        .await
        .unwrap()
    }

    fn storage(cwd: &Path, pool: &tokio::runtime::Handle) -> Arc<DiskCache> {
        Arc::new(DiskCache::new(
            cwd.join("cache"),
            u64::MAX,
            pool,
            PreprocessorCacheModeConfig {
                use_preprocessor_cache_mode: true,
                ..Default::default()
            },
            CacheMode::ReadWrite,
            vec![],
        ))
    }

    fn write_cmi(path: &Path, readme: &[u8]) {
        let mut cmi = WriteObject::new(BinaryFormat::Elf, Architecture::I386, Endianness::Little);
        let section = cmi.add_section(vec![], b".gnu.c++.README".to_vec(), SectionKind::Other);
        cmi.set_section_data(section, readme, 1);
        fs::write(path, cmi.write().unwrap()).unwrap();
    }

    #[test]
    fn mapper_paths() {
        let mapper = Mapper::from_file("mod.name:part\t path with spaces/bmi\n").unwrap();
        assert_eq!(
            mapper.path("mod.name:part").unwrap(),
            Path::new("path with spaces/bmi")
        );
        assert!(mapper.path("unmapped").is_err());
        let mapper = Mapper::from_file("$root cmis\nmod.name:part bmi\n").unwrap();
        assert_eq!(mapper.path("mod.name:part").unwrap(), Path::new("cmis/bmi"));
        assert!(Mapper::from_file("module bmi").is_err());
        assert!(Mapper::from_file("module a\nmodule b\n").is_err());
    }

    #[test]
    fn transitive_cmi_contents_change_key() {
        let temp = tempfile::tempdir().unwrap();
        let mapper = Mapper::from_file("bridge bridge.gcm\nbase mapped.gcm\n").unwrap();
        let write = |name, readme: &[u8]| write_cmi(&temp.path().join(name), readme);
        let hash = |direct: HashMap<String, PathBuf>| {
            let mut digest = Digest::new();
            let mut imports = vec![mapper.path("bridge").unwrap()];
            imports.extend(direct.values().cloned());
            mapper.hash_imports(
                temp.path(),
                imports,
                &direct,
                &mut HashToDigest {
                    digest: &mut digest,
                },
            )?;
            Ok::<_, Error>(digest.finish())
        };
        write(
            "bridge.gcm",
            b"GNU C++ primary interface\0export: base base.gcm\0",
        );
        assert!(hash(HashMap::new()).is_err());
        write("base.gcm", b"GNU C++ primary interface\0source: old.cpp\0");
        let old = hash(HashMap::new()).unwrap();
        write("base.gcm", b"GNU C++ primary interface\0source: new.cpp\0");
        assert_ne!(hash(HashMap::new()).unwrap(), old);
        let direct = HashMap::from([("base".into(), mapper.path("base").unwrap())]);
        assert!(hash(direct.clone()).is_err());
        write(
            "mapped.gcm",
            b"GNU C++ primary interface\0source: mapped.cpp\0",
        );
        let mapped = hash(direct.clone()).unwrap();
        fs::remove_file(temp.path().join("base.gcm")).unwrap();
        assert_eq!(hash(direct).unwrap(), mapped);
    }

    #[test]
    fn basedirs_share_module_keys_but_not_checkout_specific_depfiles() {
        const REPORT: &str = r#"{"version":0,"rules":[{"provides":[{"logical-name":"m"}]}]}"#;
        let runtime = single_threaded_runtime();
        runtime.block_on(async {
            let temp = tempfile::tempdir().unwrap();
            let pool = runtime.handle();
            let gcc = gcc(temp.path(), pool).await;
            let storage = storage(temp.path(), pool);
            for (with_basedirs, depfile, expected_match) in [
                (false, false, false),
                (true, false, true),
                (true, true, false),
            ] {
                let mut keys = Vec::new();
                for tree in ["first", "second"] {
                    let cwd = temp.path().join(tree);
                    fs::create_dir_all(&cwd).unwrap();
                    let source = cwd.join("source.cppm");
                    let creator = new_creator();
                    let mut args = ovec!["-std=c++20", "-fmodules-ts", "-c"];
                    args.extend([
                        source.clone().into_os_string(),
                        "-o".into(),
                        cwd.join("source.o").into_os_string(),
                    ]);
                    if depfile {
                        args.push("-MD".into());
                    }
                    let env = if with_basedirs {
                        vec![("SCCACHE_BASEDIRS".into(), cwd.clone().into_os_string())]
                    } else {
                        vec![]
                    };
                    let CompilerArguments::Ok(mut hasher) = gcc.parse_arguments(&args, &cwd, &env)
                    else {
                        panic!("expected cacheable module compilation");
                    };
                    next_command_calls(&creator, move |args| {
                        let json = args
                            .iter()
                            .find_map(|arg| arg.split_prefix("-fdeps-file="))
                            .unwrap();
                        fs::write(json, REPORT)?;
                        let make = args.windows(2).find(|args| args[0] == "-MF").unwrap();
                        fs::write(&make[1], format!("source.o: {}\n", source.display()))?;
                        Ok(MockChild::new(
                            exit_status(0),
                            format!("# 1 \"{}\"\nexport module m;\n", source.display()),
                            "",
                        ))
                    });
                    let result = hasher
                        .generate_hash_key(
                            &creator,
                            cwd,
                            env,
                            false,
                            pool,
                            false,
                            storage.clone(),
                            CacheControl::Default,
                        )
                        .await
                        .unwrap();
                    keys.push(result.key);
                }
                assert_eq!(
                    keys[0] == keys[1],
                    expected_match,
                    "basedirs: {with_basedirs}, depfile: {depfile}"
                );
            }
        });
    }

    #[test_case(false; "default_mapper")]
    #[test_case(true; "file_mapper_module_only")]
    fn scan_cache_hit_and_invalidation(file_mapper: bool) {
        const REPORT: &str = r#"{"version":0,"rules":[{"provides":[{"logical-name":"m:part"}],"requires":[{"logical-name":"dep"}]}]}"#;
        let runtime = single_threaded_runtime();
        runtime.block_on(async {
            let temp = tempfile::tempdir().unwrap();
            let cwd = temp.path();
            let pool = runtime.handle();
            let creator = new_creator();
            let storage = storage(cwd, pool);
            let service = SccacheService::mock_with_storage(storage.clone(), pool.clone());
            let gcc = gcc(cwd, pool).await;
            let mut args = ovec![
                "-std=c++20",
                "-fmodules-ts",
                "-c",
                "source.cppm",
                "-o",
                "source.o",
                "-MD"
            ];
            let (dep, cmi) = if file_mapper {
                fs::write(
                    cwd.join("mapper"),
                    "dep dep.gcm\nm:part output/interface.bmi\n",
                )
                .unwrap();
                args.extend(ovec!["-fmodule-mapper=mapper", "-fmodule-only"]);
                (cwd.join("dep.gcm"), cwd.join("output/interface.bmi"))
            } else {
                fs::create_dir(cwd.join("gcm.cache")).unwrap();
                (
                    cwd.join("gcm.cache/dep.gcm"),
                    cwd.join("gcm.cache/m-part.gcm"),
                )
            };
            let obj = cwd.join("source.o");
            let depfile = cwd.join("source.d");

            for (input, hit) in [(b"first", false), (b"first", true), (b"other", false)] {
                write_cmi(
                    &dep,
                    &[b"GNU C++ primary interface\0source: ", input.as_slice()].concat(),
                );
                queue_scan(&creator, Some(REPORT));
                if !hit {
                    let (cmi, obj, depfile) = (cmi.clone(), obj.clone(), depfile.clone());
                    next_command_calls(&creator, move |args| {
                        assert!(args.iter().any(|arg| arg == "-c"));
                        fs::write(&cmi, input)?;
                        if !file_mapper {
                            fs::write(&obj, b"object")?;
                        }
                        fs::write(&depfile, b"source.o: source.cppm dep.gcm\n")?;
                        Ok(MockChild::new(exit_status(0), "", ""))
                    });
                }
                let CompilerArguments::Ok(mut hasher) = gcc.parse_arguments(&args, cwd, &[]) else {
                    panic!("expected cacheable module compilation");
                };
                let (result, output) = hasher
                    .get_cached_or_compile(
                        &service,
                        None,
                        creator.clone(),
                        storage.clone(),
                        args.clone(),
                        cwd.to_owned(),
                        vec![],
                        CacheControl::Default,
                        pool.clone(),
                    )
                    .await
                    .unwrap();
                match (hit, result) {
                    (true, CompileResult::CacheHit(..)) => {}
                    (false, CompileResult::CacheMiss(_, DistType::NoDist, _, _, write)) => {
                        write.await.unwrap();
                    }
                    (_, result) => panic!("unexpected compilation result: {result:?}"),
                }
                assert!(output.status.success());
                assert_eq!(fs::read(&cmi).unwrap(), input);
                assert_eq!(
                    fs::read(&depfile).unwrap(),
                    b"source.o: source.cppm dep.gcm\n"
                );
                if !file_mapper {
                    fs::remove_file(&obj).unwrap();
                } else {
                    assert!(!obj.exists());
                }
                fs::remove_file(&depfile).unwrap();
                fs::remove_dir_all(cmi.parent().unwrap()).unwrap();
                if !file_mapper {
                    fs::create_dir(cwd.join("gcm.cache")).unwrap();
                }
            }
        });
    }

    #[test_case(None, 0; "no_scan_output")]
    #[test_case(Some(r#"{"version":0,"rules":[{"requires":[{"logical-name":"./header.hpp"}]}]}"#), 0; "header_unit")]
    #[test_case(Some(r#"{"version":0,"rules":[{"requires":[{"logical-name":"missing"}]}]}"#), 1; "missing_import")]
    #[test_case(Some(r#"{"version":1,"rules":[{}]}"#), 0; "unknown_scan_version")]
    #[test_case(Some(r#"{"version":0,"rules":[]}"#), 0; "missing_scan_rule")]
    #[test_case(Some(r#"{"version":0,"rules":[{"provides":[{"logical-name":"m"},{"logical-name":"n"}]}]}"#), 0; "multiple_outputs")]
    fn unsupported_scan_runs_original_command(report: Option<&'static str>, status: i32) {
        let runtime = single_threaded_runtime();
        runtime.block_on(async {
            let temp = tempfile::tempdir().unwrap();
            let cwd = temp.path();
            let pool = runtime.handle();
            let creator = new_creator();
            let storage = storage(cwd, pool);
            let service = SccacheService::mock_with_storage(storage.clone(), pool.clone());
            let gcc = gcc(cwd, pool).await;
            let args = ovec!["-std=c++20", "-fmodules-ts", "-c", "source.cppm"];
            let CompilerArguments::Ok(mut hasher) = gcc.parse_arguments(&args, cwd, &[]) else {
                panic!("expected a scan before falling back");
            };
            queue_scan(&creator, report);
            let original = args.clone();
            next_command_calls(&creator, move |args| {
                assert_eq!(args, original);
                Ok(MockChild::new(
                    exit_status_from_code(status),
                    "",
                    "compiler diagnostic",
                ))
            });
            let (result, output) = hasher
                .get_cached_or_compile(
                    &service,
                    None,
                    creator,
                    storage,
                    args,
                    cwd.to_owned(),
                    vec![],
                    CacheControl::Default,
                    pool.clone(),
                )
                .await
                .unwrap();
            assert_eq!(output.status.code(), Some(status));
            assert_eq!(output.stderr, b"compiler diagnostic");
            assert!(match result {
                CompileResult::NotCacheable(DistType::NoDist, _) => status == 0,
                CompileResult::CompileFailed(DistType::NoDist, _) => status != 0,
                _ => false,
            });
        });
    }
}
