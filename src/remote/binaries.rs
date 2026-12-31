//! Finds the build of scry to send to a host.
//!
//! A host of this machine's architecture gets a copy of this binary. For
//! another architecture, there must be a file on this machine with a static
//! build for it, named after the architecture, such as `scry-aarch64`. See
//! `directories` below for where it can be.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use object::LittleEndian;
use object::elf::{FileHeader64, PT_INTERP};
use object::read::elf::{FileHeader, ProgramHeader};

use crate::arch::Arch;
use crate::imports::open_trusted;
use crate::output::escape_text;
use crate::protocol::VERSION;

/// The builds of scry that have been read so far.
#[derive(Default)]
pub struct Binaries {
    builds: BTreeMap<Arch, Arc<Vec<u8>>>,
}

impl Binaries {
    /// Returns a static build of scry for hosts of the given architecture. The
    /// error says why there is none.
    pub fn for_arch(&mut self, arch: Arch) -> Result<Arc<Vec<u8>>> {
        if let Some(binary) = self.builds.get(&arch) {
            return Ok(Arc::clone(binary));
        }
        let binary = if arch == Arch::NATIVE {
            let binary = std::fs::read("/proc/self/exe").context("reading this binary failed")?;
            check(&binary, arch).context("this build of scry can't be sent to another host")?;
            binary
        } else {
            read_build(arch, &directories())?
        };
        let binary = Arc::new(binary);
        self.builds.insert(arch, Arc::clone(&binary));
        Ok(binary)
    }
}

/// Returns the directories to look in for builds for other architectures, in
/// order: the one that this binary is in, and then
/// `$XDG_DATA_HOME/scry/agents/VERSION`, or the same under `~/.local/share` if
/// that isn't set.
fn directories() -> Vec<PathBuf> {
    let mut directories = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        directories.push(dir.to_owned());
    }
    let absolute = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let data = absolute("XDG_DATA_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/share")));
    if let Some(data) = data {
        directories.push(data.join("scry/agents").join(VERSION));
    }
    directories
}

/// Reads the build for `arch` from the first of `directories` that has one. If
/// that file can't be used, this fails rather than looking further, so that the
/// user learns about it.
fn read_build(arch: Arch, directories: &[PathBuf]) -> Result<Vec<u8>> {
    let name = format!("scry-{}", arch.name());
    let Some(path) = directories
        .iter()
        .map(|dir| dir.join(&name))
        .find(|path| path.exists())
    else {
        let places: Vec<String> = directories.iter().map(|dir| shown(dir)).collect();
        bail!(
            "the host is {}, and there is no build of scry for it on this machine; put a static scry {VERSION} for {} in a file named {name} in {}",
            arch.name(),
            arch.name(),
            places.join(" or ")
        );
    };
    read_file(&path, arch).with_context(|| format!("can't send {} to the host", shown(&path)))
}

fn read_file(path: &Path, arch: Arch) -> Result<Vec<u8>> {
    // The host will run this file as root.
    let (mut file, _) = open_trusted(path).map_err(|err| anyhow!(err))?;
    let mut binary = Vec::new();
    file.read_to_end(&mut binary).context("reading it failed")?;
    check(&binary, arch)?;
    Ok(binary)
}

fn shown(path: &Path) -> String {
    escape_text(&path.display().to_string()).to_string()
}

/// Checks that `binary` is an ELF file for `arch` and is statically linked. A
/// dynamically linked build would need the same libraries on the host.
fn check(binary: &[u8], arch: Arch) -> Result<()> {
    let header = FileHeader64::<LittleEndian>::parse(binary).context("it isn't an ELF file")?;
    let machine = header.e_machine.get(LittleEndian);
    ensure!(
        Arch::from_elf_machine(machine) == Some(arch),
        "it isn't built for {} (its ELF machine is {})",
        arch.name(),
        machine.0
    );
    let segments = header
        .program_headers(LittleEndian, binary)
        .context("its program headers can't be read")?;
    // Only a dynamically linked program names a dynamic loader.
    if segments
        .iter()
        .any(|segment| segment.p_type(LittleEndian) == PT_INTERP)
    {
        bail!("it is dynamically linked; use the static build (nix build .#static)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn refuses_dynamically_linked_builds() {
        // This test binary is only static in the static build. In either case,
        // the answer must match the libraries that were loaded.
        let binary = std::fs::read("/proc/self/exe").unwrap();
        let dynamic = std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .any(|line| line.contains("/ld-linux") || line.contains("/ld-musl"));
        assert_eq!(check(&binary, Arch::NATIVE).is_err(), dynamic);
    }

    #[test]
    fn refuses_builds_for_another_architecture() {
        let other = match Arch::NATIVE {
            Arch::X86_64 => Arch::Aarch64,
            Arch::Aarch64 => Arch::X86_64,
        };
        let binary = std::fs::read("/proc/self/exe").unwrap();
        let err = check(&binary, other).unwrap_err().to_string();
        assert!(err.contains(other.name()), "{err}");
    }

    // A directory that is removed when dropped.
    struct Directory(PathBuf);

    impl Directory {
        fn new(name: &str) -> Directory {
            let path = std::env::temp_dir().join(format!("scry-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir(&path).unwrap();
            Directory(path)
        }

        fn write(&self, name: &str, data: &[u8], mode: u32) {
            let path = self.0.join(name);
            std::fs::write(&path, data).unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Returns a minimal static ELF file: only a header, with no segments.
    fn static_build(arch: Arch) -> Vec<u8> {
        let machine = match arch {
            Arch::X86_64 => object::elf::EM_X86_64,
            Arch::Aarch64 => object::elf::EM_AARCH64,
        };
        let mut binary = vec![0; 64];
        binary[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        binary[18..20].copy_from_slice(&machine.0.to_le_bytes());
        binary
    }

    #[test]
    fn takes_the_first_build_it_finds() {
        let (empty, full) = (Directory::new("no-builds"), Directory::new("builds"));
        let build = static_build(Arch::Aarch64);
        full.write("scry-aarch64", &build, 0o755);
        let directories = [empty.0.clone(), full.0.clone()];
        assert_eq!(read_build(Arch::Aarch64, &directories).unwrap(), build);
    }

    #[test]
    fn says_where_it_looked() {
        let empty = Directory::new("missing-build");
        let err = read_build(Arch::Aarch64, std::slice::from_ref(&empty.0)).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("scry-aarch64"), "{err}");
        assert!(err.contains(empty.0.to_str().unwrap()), "{err}");
    }

    #[test]
    fn refuses_a_build_with_the_wrong_name() {
        let dir = Directory::new("wrong-build");
        dir.write("scry-aarch64", &static_build(Arch::X86_64), 0o755);
        let err = read_build(Arch::Aarch64, std::slice::from_ref(&dir.0)).unwrap_err();
        assert!(
            format!("{err:#}").contains("isn't built for aarch64"),
            "{err:#}"
        );
    }

    #[test]
    fn refuses_a_build_that_any_user_can_write_to() {
        let dir = Directory::new("open-build");
        dir.write("scry-aarch64", &static_build(Arch::Aarch64), 0o777);
        let err = read_build(Arch::Aarch64, std::slice::from_ref(&dir.0)).unwrap_err();
        assert!(format!("{err:#}").contains("any user can write"), "{err:#}");
    }

    #[test]
    fn refuses_files_that_are_not_elf() {
        assert!(check(b"#!/bin/sh\n", Arch::NATIVE).is_err());
    }
}
