//! Loads and attaches two kinds of programs through `bpf(2)` directly: fentry,
//! fexit and raw tracepoint programs on kernel modules, and fentry and fexit
//! programs on other BPF programs.
//!
//! For a module, the kernel needs the type ID of the function or tracepoint,
//! and also the module's BTF object that the ID belongs to
//! (`attach_btf_obj_fd`). aya 0.16 only passes that object for extension
//! programs. For a BPF program, the kernel needs the program, and the type ID
//! of the function in the program's own BTF.
//!
//! aya still parses the object and creates the maps. This module then puts the
//! fds of the maps into the program, links its callbacks in after it, and
//! loads and attaches it. Closing the returned descriptor detaches the
//! program.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use anyhow::{Context, Result, bail};

use crate::codegen::Program;
use crate::codegen::insn::{INSN_SIZE, Insn};
use crate::elf::{BTF_PROGRAM, LICENSE, callback_btf, function_btf};

const BPF_PROG_LOAD: libc::c_long = 5;
pub(super) const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_RAW_TRACEPOINT_OPEN: libc::c_long = 17;
const BPF_BTF_LOAD: libc::c_long = 18;
pub(super) const BPF_BTF_GET_FD_BY_ID: libc::c_long = 19;
const BPF_BTF_GET_NEXT_ID: libc::c_long = 23;

pub(super) const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_PSEUDO_FUNC: u8 = 4;

/// What a program attaches to. The values are the kernel's.
#[derive(Debug, Clone, Copy)]
pub enum AttachType {
    RawTracepoint = 23,
    Fentry = 24,
    Fexit = 25,
}

/// How much of the verifier's log is kept when it refuses a program.
const LOG_SIZE: usize = 1 << 20;

/// The verifier refused a program. This has its log.
pub struct Refused {
    pub error: io::Error,
    pub log: String,
}

/// Loads `program` for the function or tracepoint with type `btf_id` in
/// `target`, and attaches it. `target` is a BPF program, or the BTF object of
/// a module from [`module_btf`]. `map_fd` returns the fd of each of the
/// object's maps.
pub fn attach(
    program: &Program,
    attach_type: AttachType,
    target: BorrowedFd,
    btf_id: u32,
    map_fd: &dyn Fn(usize) -> Result<RawFd>,
) -> Result<std::result::Result<OwnedFd, Refused>> {
    let (insns, callbacks) = link(program, map_fd)?;
    // The kernel requires BTF that describes the functions of a program that
    // passes a callback.
    let program_btf = if callbacks.is_empty() {
        None
    } else {
        let (btf, _) = function_btf(&[], &[]);
        Some(load_btf(&btf).context("loading the program's BTF failed")?)
    };
    let mut func_info: Vec<[u32; 2]> = Vec::new();
    if program_btf.is_some() {
        func_info.push([0, BTF_PROGRAM]);
        let kinds = program.callbacks.iter().map(|c| callback_btf(c.kind));
        func_info.extend(callbacks.iter().zip(kinds).map(|(&slot, ty)| [slot, ty]));
    }
    let mut name = [0u8; 16];
    for (to, from) in name.iter_mut().zip(program.name.bytes().take(15)) {
        *to = from;
    }
    let mut log = vec![0u8; LOG_SIZE];
    let attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_TRACING,
        insn_cnt: (insns.len() / INSN_SIZE) as u32,
        insns: insns.as_ptr() as u64,
        license: LICENSE.as_ptr() as u64,
        log_level: 1,
        log_size: log.len() as u32,
        log_buf: log.as_mut_ptr() as u64,
        kern_version: 0,
        prog_flags: 0,
        prog_name: name,
        prog_ifindex: 0,
        expected_attach_type: attach_type as u32,
        prog_btf_fd: program_btf.as_ref().map_or(0, |fd| fd.as_raw_fd() as u32),
        func_info_rec_size: if func_info.is_empty() { 0 } else { 8 },
        func_info: func_info.as_ptr() as u64,
        func_info_cnt: func_info.len() as u32,
        line_info_rec_size: 0,
        line_info: 0,
        line_info_cnt: 0,
        attach_btf_id: btf_id,
        attach_btf_obj_fd: target.as_raw_fd() as u32,
        core_relo_cnt: 0,
    };
    let program_fd = match bpf(BPF_PROG_LOAD, &attr) {
        Ok(fd) => fd,
        Err(error) => {
            let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
            return Ok(Err(Refused {
                error,
                log: String::from_utf8_lossy(&log[..end]).into_owned(),
            }));
        }
    };
    let attr = RawTracepointAttr {
        name: 0,
        prog_fd: program_fd.as_raw_fd() as u32,
        pad: 0,
    };
    let link = bpf(BPF_RAW_TRACEPOINT_OPEN, &attr).context("attaching the program failed")?;
    Ok(Ok(link))
}

// Returns the instructions of the program followed by those of its callbacks,
// and the slot where each callback starts. As the kernel expects, map
// references contain the fds of the maps, and callback references the offsets
// of the callbacks.
fn link(program: &Program, map_fd: &dyn Fn(usize) -> Result<RawFd>) -> Result<(Vec<u8>, Vec<u32>)> {
    let slots = |insns: &[Insn]| insns.iter().map(|i| i.slots()).sum::<usize>();
    let mut starts = Vec::new();
    let mut next = slots(&program.insns);
    for callback in &program.callbacks {
        starts.push(next as u32);
        next += slots(&callback.insns);
    }
    let all = program
        .insns
        .iter()
        .chain(program.callbacks.iter().flat_map(|c| &c.insns));
    let mut bytes = Vec::new();
    let mut slot = 0;
    for insn in all {
        let at = bytes.len();
        insn.encode(&mut bytes);
        let patch = match *insn {
            Insn::LoadMap { map, .. } => Some((BPF_PSEUDO_MAP_FD, map_fd(map.0)?)),
            Insn::LoadFunc { func, .. } => {
                let Some(&start) = starts.get(func) else {
                    bail!("program {:?} has no callback {func}", program.name);
                };
                Some((BPF_PSEUDO_FUNC, start as i32 - (slot as i32 + 1)))
            }
            _ => None,
        };
        if let Some((source, imm)) = patch {
            bytes[at + 1] = (bytes[at + 1] & 0x0f) | (source << 4);
            bytes[at + 4..at + 8].copy_from_slice(&imm.to_le_bytes());
        }
        slot += insn.slots();
    }
    Ok((bytes, starts))
}

/// Finds the kernel's BTF object for `module` by name, among all loaded BTF
/// objects.
pub fn module_btf(module: &str) -> Result<OwnedFd> {
    let mut id = 0u32;
    loop {
        let mut attr = GetIdAttr {
            start_id: id,
            next_id: 0,
            open_flags: 0,
        };
        match bpf_with(BPF_BTF_GET_NEXT_ID, &mut attr) {
            Ok(_) => {}
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
                bail!("the kernel has no BTF object for module `{module}`")
            }
            Err(err) => return Err(err).context("listing the kernel's BTF objects failed"),
        }
        id = attr.next_id;
        let attr = GetIdAttr {
            start_id: id,
            next_id: 0,
            open_flags: 0,
        };
        // Skip an object that was freed after it was listed.
        let Ok(fd) = bpf(BPF_BTF_GET_FD_BY_ID, &attr) else {
            continue;
        };
        let mut name = [0u8; 64];
        let mut info = BtfInfo {
            btf: 0,
            btf_size: 0,
            id: 0,
            name: name.as_mut_ptr() as u64,
            name_len: name.len() as u32,
            kernel_btf: 0,
        };
        let mut attr = InfoAttr {
            bpf_fd: fd.as_raw_fd() as u32,
            info_len: size_of::<BtfInfo>() as u32,
            info: &mut info as *mut BtfInfo as u64,
        };
        if bpf_with(BPF_OBJ_GET_INFO_BY_FD, &mut attr).is_err() {
            continue;
        }
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        if info.kernel_btf != 0 && &name[..end] == module.as_bytes() {
            return Ok(fd);
        }
    }
}

fn load_btf(btf: &[u8]) -> io::Result<OwnedFd> {
    let attr = BtfLoadAttr {
        btf: btf.as_ptr() as u64,
        btf_log_buf: 0,
        btf_size: btf.len() as u32,
        btf_log_size: 0,
        btf_log_level: 0,
        pad: 0,
    };
    bpf(BPF_BTF_LOAD, &attr)
}

// Runs a command that returns a new descriptor.
pub(super) fn bpf<T>(cmd: libc::c_long, attr: &T) -> io::Result<OwnedFd> {
    // SAFETY: `attr` is a valid attribute for `cmd`, and the buffers it
    // points to outlive the call.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *const T, size_of::<T>()) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel gave us this new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

// Runs a command that writes its results into its attribute.
pub(super) fn bpf_with<T>(cmd: libc::c_long, attr: &mut T) -> io::Result<()> {
    // SAFETY: as for `bpf`.
    let result = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut T, size_of::<T>()) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `union bpf_attr` for `BPF_PROG_LOAD`, up to `core_relo_cnt`. The fields
/// cover every byte, with no padding, because the kernel reads all of the
/// bytes we pass.
#[repr(C)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
    // The BPF program or BTF object to attach to. In the kernel this is in a
    // union with `attach_prog_fd`, which is the only name for it in Linux 5.10
    // and older.
    attach_btf_obj_fd: u32,
    core_relo_cnt: u32,
}

#[repr(C)]
struct RawTracepointAttr {
    name: u64,
    prog_fd: u32,
    pad: u32,
}

#[repr(C)]
struct BtfLoadAttr {
    btf: u64,
    btf_log_buf: u64,
    btf_size: u32,
    btf_log_size: u32,
    btf_log_level: u32,
    pad: u32,
}

#[repr(C)]
pub(super) struct GetIdAttr {
    pub(super) start_id: u32,
    pub(super) next_id: u32,
    pub(super) open_flags: u32,
}

#[repr(C)]
pub(super) struct InfoAttr {
    pub(super) bpf_fd: u32,
    pub(super) info_len: u32,
    pub(super) info: u64,
}

/// `struct bpf_btf_info`.
#[repr(C)]
#[derive(Default)]
pub(super) struct BtfInfo {
    pub(super) btf: u64,
    pub(super) btf_size: u32,
    pub(super) id: u32,
    pub(super) name: u64,
    pub(super) name_len: u32,
    pub(super) kernel_btf: u32,
}

/// Returns the fd of an aya map, for the kinds of map that we create.
pub fn map_fd(map: &aya::maps::Map) -> Result<RawFd> {
    use aya::maps::Map;
    match map {
        Map::Array(data)
        | Map::PerCpuArray(data)
        | Map::HashMap(data)
        | Map::PerCpuHashMap(data)
        | Map::LruHashMap(data)
        | Map::PerCpuLruHashMap(data)
        | Map::RingBuf(data) => Ok(data.fd().as_fd().as_raw_fd()),
        other => bail!("unexpected map {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_have_the_kernels_layout() {
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, prog_name), 48);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, expected_attach_type), 68);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, func_info), 80);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, line_info), 96);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, attach_btf_id), 108);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, attach_btf_obj_fd), 112);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, core_relo_cnt), 116);
        assert_eq!(size_of::<ProgLoadAttr>(), 120);
        assert_eq!(std::mem::offset_of!(BtfInfo, name), 16);
        assert_eq!(std::mem::offset_of!(BtfInfo, kernel_btf), 28);
    }
}
