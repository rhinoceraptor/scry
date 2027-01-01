//! Chooses the build of scry to send to a host.
//!
//! A host gets a copy of this binary, unless the user gave another one with
//! `--remote-scry-binary` and it is for the host's architecture.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use object::LittleEndian;
use object::elf::{FileHeader64, PT_INTERP};
use object::read::elf::{FileHeader, ProgramHeader};

use crate::arch::Arch;
use crate::output::escape_text;

/// The builds of scry that can be sent to hosts.
#[derive(Default)]
pub struct Binaries {
    /// The one given with `--remote-scry-binary`.
    given: Option<Build>,
    /// This binary, once it has been read.
    own: Option<Arc<Vec<u8>>>,
}

struct Build {
    arch: Arch,
    binary: Arc<Vec<u8>>,
}

impl Binaries {
    /// Reads the build given with `--remote-scry-binary`, if there is one.
    /// Fails if it can't be read, or can't run on any host.
    pub fn new(given: Option<&Path>) -> Result<Binaries> {
        let Some(path) = given else {
            return Ok(Binaries::default());
        };
        let read = || {
            let binary = std::fs::read(path)?;
            let arch = static_arch(&binary)?;
            anyhow::Ok(Build {
                arch,
                binary: Arc::new(binary),
            })
        };
        let build = read().with_context(|| {
            let path = path.display().to_string();
            format!("can't use --remote-scry-binary {}", escape_text(&path))
        })?;
        Ok(Binaries {
            given: Some(build),
            own: None,
        })
    }

    /// Returns a static build of scry for hosts of the given architecture. The
    /// error says why there is none.
    pub fn for_arch(&mut self, arch: Arch) -> Result<Arc<Vec<u8>>> {
        if let Some(build) = &self.given
            && build.arch == arch
        {
            return Ok(Arc::clone(&build.binary));
        }
        if arch != Arch::NATIVE {
            let given = match &self.given {
                Some(build) => format!(" (the one given is for {})", build.arch.name()),
                None => String::new(),
            };
            bail!(
                "the host is {}, but this scry is for {}; give a static build for {} with --remote-scry-binary{given}",
                arch.name(),
                Arch::NATIVE.name(),
                arch.name()
            );
        }
        if let Some(binary) = &self.own {
            return Ok(Arc::clone(binary));
        }
        let binary = std::fs::read("/proc/self/exe").context("reading this binary failed")?;
        static_arch(&binary).context("this build of scry can't be sent to another host")?;
        let binary = Arc::new(binary);
        self.own = Some(Arc::clone(&binary));
        Ok(binary)
    }
}

/// Returns the architecture that an ELF file is for. Fails if scry doesn't
/// support it, or if the file is dynamically linked, because it would then need
/// the same libraries on the host.
pub(crate) fn static_arch(binary: &[u8]) -> Result<Arch> {
    let header = FileHeader64::<LittleEndian>::parse(binary).context("it isn't an ELF file")?;
    let machine = header.e_machine.get(LittleEndian);
    let arch = Arch::from_elf_machine(machine).with_context(|| {
        format!(
            "it isn't built for x86_64 or aarch64 (its ELF machine is {})",
            machine.0
        )
    })?;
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
    Ok(arch)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: Arch = match Arch::NATIVE {
        Arch::X86_64 => Arch::Aarch64,
        Arch::Aarch64 => Arch::X86_64,
    };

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

    fn given(arch: Arch) -> Binaries {
        Binaries {
            given: Some(Build {
                arch,
                binary: Arc::new(static_build(arch)),
            }),
            own: None,
        }
    }

    #[test]
    fn refuses_dynamically_linked_builds() {
        // This test binary is only static in the static build. In either case,
        // the answer must match the libraries that were loaded.
        let binary = std::fs::read("/proc/self/exe").unwrap();
        let dynamic = std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .any(|line| line.contains("/ld-linux") || line.contains("/ld-musl"));
        assert_eq!(static_arch(&binary).is_err(), dynamic);
    }

    #[test]
    fn reads_the_architecture() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            assert_eq!(static_arch(&static_build(arch)).unwrap(), arch);
        }
    }

    #[test]
    fn refuses_files_that_are_not_elf() {
        assert!(static_arch(b"#!/bin/sh\n").is_err());
    }

    #[test]
    fn sends_the_given_build_to_hosts_it_is_for() {
        for arch in [Arch::NATIVE, OTHER] {
            let binary = given(arch).for_arch(arch).unwrap();
            assert_eq!(*binary, static_build(arch));
        }
    }

    #[test]
    fn other_architectures_need_a_given_build() {
        let missing = Binaries::default().for_arch(OTHER).unwrap_err().to_string();
        assert!(missing.contains("--remote-scry-binary"), "{missing}");
        let wrong = given(Arch::NATIVE).for_arch(OTHER).unwrap_err().to_string();
        let expected = format!("the one given is for {}", Arch::NATIVE.name());
        assert!(wrong.contains(&expected), "{wrong}");
    }

    #[test]
    fn names_a_given_file_that_cannot_be_read() {
        let err = Binaries::new(Some(Path::new("/nonexistent/scry")))
            .err()
            .unwrap();
        assert!(err.to_string().contains("/nonexistent/scry"), "{err:#}");
    }
}
