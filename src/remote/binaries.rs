//! Finds the build of scry to send to a host.

use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use object::LittleEndian;
use object::elf::{FileHeader64, PT_INTERP};
use object::read::elf::{FileHeader, ProgramHeader};

use crate::arch::Arch;

/// The builds of scry that have been read so far, one for each architecture.
#[derive(Default)]
pub struct Binaries {
    native: Option<Arc<Vec<u8>>>,
}

impl Binaries {
    /// Returns a static build of scry for hosts of the given architecture. The
    /// error says why there is none.
    pub fn for_arch(&mut self, arch: Arch) -> Result<Arc<Vec<u8>>> {
        ensure!(
            arch == Arch::NATIVE,
            "the host is {}, but this binary is {}; only the same architecture is supported for now",
            arch.name(),
            Arch::NATIVE.name()
        );
        if let Some(binary) = &self.native {
            return Ok(Arc::clone(binary));
        }
        let binary = std::fs::read("/proc/self/exe").context("reading this binary failed")?;
        check(&binary, arch).context("this build of scry can't be sent to another host")?;
        let binary = Arc::new(binary);
        self.native = Some(Arc::clone(&binary));
        Ok(binary)
    }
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

    #[test]
    fn refuses_files_that_are_not_elf() {
        assert!(check(b"#!/bin/sh\n", Arch::NATIVE).is_err());
    }
}
