//! Lists the BPF programs loaded on this machine, for `fentry:bpf:NAME` and
//! `fexit:bpf:NAME`, using `bpf(2)`. This never changes a program. We only
//! hold a descriptor of it while we read its functions, and while one of our
//! probes is attached to it.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use super::trampoline::{
    BPF_BTF_GET_FD_BY_ID, BPF_OBJ_GET_INFO_BY_FD, BPF_PROG_TYPE_TRACING, BtfInfo, GetIdAttr,
    InfoAttr, bpf, bpf_with,
};
use crate::btf::Btf;
use crate::types::target::BpfFunction;

const BPF_PROG_GET_NEXT_ID: libc::c_long = 11;
const BPF_PROG_GET_FD_BY_ID: libc::c_long = 13;

/// The size of `struct bpf_func_info`, which holds the offset of an
/// instruction and the type ID of the function that starts there.
const FUNC_INFO_SIZE: usize = 8;

/// The most functions that the kernel allows in one program
/// (`BPF_MAX_SUBPROGS`), and more than the BTF of any program needs. A larger
/// size is treated as an error.
const MAX_FUNCTIONS: u32 = 256;
const MAX_BTF_SIZE: u32 = 16 << 20;

/// Returns the functions of every loaded BPF program that a probe can attach
/// to, by program ID. These are the programs that have BTF, except for tracing
/// programs, which the kernel doesn't let other programs trace.
pub fn functions() -> Result<Vec<BpfFunction>, String> {
    let mut found = Vec::new();
    let mut id = 0;
    loop {
        let mut attr = GetIdAttr {
            start_id: id,
            next_id: 0,
            open_flags: 0,
        };
        match bpf_with(BPF_PROG_GET_NEXT_ID, &mut attr) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => return Ok(found),
            Err(err) if err.raw_os_error() == Some(libc::EPERM) => {
                return Err("only root can list them".to_string());
            }
            Err(err) => return Err(err.to_string()),
        }
        id = attr.next_id;
        // Leave out a program that was unloaded after it was listed, or whose
        // BTF can't be read, so that the others are still found.
        let Ok(program) = open(id) else {
            continue;
        };
        found.extend(functions_of(id, &program).unwrap_or_default());
    }
}

/// Opens a descriptor of the program with this ID.
pub fn open(id: u32) -> io::Result<OwnedFd> {
    bpf(
        BPF_PROG_GET_FD_BY_ID,
        &GetIdAttr {
            start_id: id,
            next_id: 0,
            open_flags: 0,
        },
    )
}

// Returns the functions of one program, or `None` if it has no BTF or can't be
// traced.
fn functions_of(id: u32, program: &OwnedFd) -> Option<Vec<BpfFunction>> {
    // The first call returns how many functions there are, and the second
    // reads them.
    let mut info = ProgInfo::default();
    info_of(program, &mut info).ok()?;
    if info.prog_type == BPF_PROG_TYPE_TRACING || info.btf_id == 0 {
        return None;
    }
    let count = info.nr_func_info.min(MAX_FUNCTIONS);
    let mut records = vec![[0u32; 2]; count as usize];
    let mut info = ProgInfo {
        func_info_rec_size: FUNC_INFO_SIZE as u32,
        func_info: records.as_mut_ptr() as u64,
        nr_func_info: count,
        ..ProgInfo::default()
    };
    info_of(program, &mut info).ok()?;
    let btf = program_btf(info.btf_id)?;
    let named = records.iter().filter_map(|&[_, type_id]| {
        Some(BpfFunction {
            program: id,
            type_id,
            name: btf.function_name(type_id)?.to_string(),
        })
    });
    Some(named.collect())
}

// Reads the BTF object with this ID.
fn program_btf(id: u32) -> Option<Btf> {
    let fd = bpf(
        BPF_BTF_GET_FD_BY_ID,
        &GetIdAttr {
            start_id: id,
            next_id: 0,
            open_flags: 0,
        },
    )
    .ok()?;
    let mut info = BtfInfo::default();
    info_of(&fd, &mut info).ok()?;
    if info.btf_size > MAX_BTF_SIZE {
        return None;
    }
    let mut data = vec![0u8; info.btf_size as usize];
    let mut info = BtfInfo {
        btf: data.as_mut_ptr() as u64,
        btf_size: data.len() as u32,
        ..BtfInfo::default()
    };
    info_of(&fd, &mut info).ok()?;
    Btf::parse(&data).ok()
}

// Fills in `info` with the kernel's information about a program or BTF object.
// The buffers that `info` points to must have room for the lengths it gives.
fn info_of<T>(fd: &OwnedFd, info: &mut T) -> io::Result<()> {
    bpf_with(
        BPF_OBJ_GET_INFO_BY_FD,
        &mut InfoAttr {
            bpf_fd: fd.as_raw_fd() as u32,
            info_len: size_of::<T>() as u32,
            info: std::ptr::from_mut(info) as u64,
        },
    )
}

/// `struct bpf_prog_info`, up to `nr_line_info`. The kernel fills in as many
/// bytes as we ask for. Each length gives the size of its buffer, so a length
/// of 0 asks for nothing.
#[repr(C)]
#[derive(Default)]
struct ProgInfo {
    prog_type: u32,
    id: u32,
    tag: [u8; 8],
    jited_prog_len: u32,
    xlated_prog_len: u32,
    jited_prog_insns: u64,
    xlated_prog_insns: u64,
    load_time: u64,
    created_by_uid: u32,
    nr_map_ids: u32,
    map_ids: u64,
    name: [u8; 16],
    ifindex: u32,
    gpl_compatible: u32,
    netns_dev: u64,
    netns_ino: u64,
    nr_jited_ksyms: u32,
    nr_jited_func_lens: u32,
    jited_ksyms: u64,
    jited_func_lens: u64,
    btf_id: u32,
    func_info_rec_size: u32,
    func_info: u64,
    nr_func_info: u32,
    nr_line_info: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_info_has_the_kernels_layout() {
        assert_eq!(std::mem::offset_of!(ProgInfo, name), 64);
        assert_eq!(std::mem::offset_of!(ProgInfo, netns_dev), 88);
        assert_eq!(std::mem::offset_of!(ProgInfo, jited_ksyms), 112);
        assert_eq!(std::mem::offset_of!(ProgInfo, btf_id), 128);
        assert_eq!(std::mem::offset_of!(ProgInfo, func_info), 136);
        assert_eq!(size_of::<ProgInfo>(), 152);
    }
}
