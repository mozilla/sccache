// SPDX-License-Identifier: Apache-2.0

use super::c::{ArtifactDescriptor, CCompilerKind, ParsedArguments};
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
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::process;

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
                    paths.push(self.root.join(stored));
                    if let Some(mapped) = self.paths.as_ref().and_then(|paths| paths.get(name)) {
                        paths.push(self.root.join(mapped));
                    }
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
) -> Result<(process::Output, String)> {
    let temp = tempfile::tempdir()?;
    let deps = temp.path().join("modules.json");
    let make_deps = temp.path().join("source.d");
    let obj = args.outputs["obj"].path.clone();
    let mut digest = Digest::new();
    let mut hash = HashToDigest {
        digest: &mut digest,
    };

    (cwd, &args.input, &obj, &args.dependency_args).hash(&mut hash);
    let mapper = if let Some(file) = args
        .common_args
        .iter()
        .rev()
        .find_map(|arg| arg.split_prefix("-fmodule-mapper="))
    {
        let path = cwd.join(file);
        ensure!(fs::metadata(&path)?.is_file(), "not a GCC mapper file");
        let contents = fs::read_to_string(path)?;
        contents.hash(&mut hash);
        Mapper::from_file(&contents)?
    } else {
        Mapper {
            root: "gcm.cache".into(),
            paths: None,
        }
    };
    let mut scan_args = args.clone();

    scan_args.dependency_args = vec!["-MD".into(), "-MF".into(), make_deps.into_os_string()];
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
    let imports: Vec<_> = rule
        .requires
        .iter()
        .map(|m| mapper.path(m.name()?))
        .collect::<Result<_>>()?;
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
    use object::write::Object as WriteObject;
    use object::{Architecture, BinaryFormat, Endianness, SectionKind};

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
    }

    #[test]
    fn transitive_cmi_contents_change_key() {
        let temp = tempfile::tempdir().unwrap();
        let mapper = Mapper::from_file("bridge bridge.gcm\n").unwrap();
        let write = |name, readme: &[u8]| {
            let mut cmi =
                WriteObject::new(BinaryFormat::Elf, Architecture::I386, Endianness::Little);
            let section = cmi.add_section(vec![], b".gnu.c++.README".to_vec(), SectionKind::Other);
            cmi.set_section_data(section, readme, 1);
            fs::write(temp.path().join(name), cmi.write().unwrap()).unwrap();
        };
        let hash = || {
            let mut digest = Digest::new();
            mapper.hash_imports(
                temp.path(),
                vec![mapper.path("bridge").unwrap()],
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
        assert!(hash().is_err());
        write("base.gcm", b"GNU C++ primary interface\0source: old.cpp\0");
        let old = hash().unwrap();
        write("base.gcm", b"GNU C++ primary interface\0source: new.cpp\0");
        assert_ne!(hash().unwrap(), old);
    }
}
