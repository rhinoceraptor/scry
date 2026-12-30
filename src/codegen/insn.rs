//! Codegen encoding layer for the BPF instruction set.
//! documentation:
//!   - <https://docs.kernel.org/bpf/standardization/instruction-set.html>
//!
//! relevant kernel headers:
//!   - include/uapi/linux/bpf.h
//!   - include/uapi/linux/bpf_common.h

use std::fmt;

/// BPF's ISA registers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
pub enum Reg {
    /// R0: func call retval, and exit value for eBPF programs
    R0 = 0,
    /// R1-R5: func call args, clobbered by helper calls.
    /// A value held across calls must be stashed in R6-R9 or pushed to the stack.
    ///
    /// Note: At program entry, R1 holds the context pointer,
    /// so the first program instruction saves it in R6.
    R1,
    R2,
    R3,
    R4,
    R5,
    /// R6-R9: callee saved registers, preserved by func calls
    R6,
    R7,
    R8,
    R9,
    /// R10: stack frame pointer, read-only
    R10,
}

/// memory access widths - how many bytes a load/store moves
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Size {
    U8,
    U16,
    U32,
    U64,
}

/// Subset of kernel helper functions which can be invoked by eBPF programs. Each has a stable
/// number defined in the kernel UAPI. This serves as an allowlist for code generation to enforce
/// our safety constraint, so that we cannot emit helper functions that change system behavior
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(i32)]
pub enum BpfHelperFunction {
    MapLookupElem = 1,
    MapUpdateElem = 2,
    MapDeleteElem = 3,
    KtimeGetNs = 5,
    GetPrandomU32 = 7,
    GetSmpProcessorId = 8,
    GetCurrentPidTgid = 14,
    GetCurrentUidGid = 15,
    GetCurrentComm = 16,
    GetCurrentTask = 35,
    GetNumaNodeId = 42,
    /// Returns a socket's cookie (allowed in tracing programs since Linux
    /// 5.12). This is the only helper here that can change something outside
    /// our own maps and output: the kernel assigns a cookie to a socket that
    /// doesn't have one yet.
    GetSocketCookie = 46,
    GetStack = 67,
    GetCurrentCgroupId = 80,
    Jiffies64 = 118,
    GetNsCurrentPidTgid = 120,
    ProbeReadUser = 112,
    ProbeReadKernel = 113,
    ProbeReadUserStr = 114,
    ProbeReadKernelStr = 115,
    /// Writes to the output of the iterator that the program belongs to. Only
    /// the process reading the iterator sees it.
    SeqWrite = 127,
    RingbufOutput = 130,
    /// Writes the path of a `struct path` to a buffer (Linux 5.10). The kernel
    /// only allows it in trampolines on a few functions.
    DPath = 147,
    /// Runs a callback for each entry of one of our maps (Linux 5.13), for
    /// loops through maps. Only emitted if the target has it.
    ForEachMapElem = 164,
    /// Runs a callback up to a given number of times (Linux 5.17), for long
    /// loops. Only emitted if the target has it.
    Loop = 181,
}

impl BpfHelperFunction {
    /// The helper's name in the kernel, for disassembly.
    pub fn name(self) -> &'static str {
        match self {
            BpfHelperFunction::MapLookupElem => "bpf_map_lookup_elem",
            BpfHelperFunction::MapUpdateElem => "bpf_map_update_elem",
            BpfHelperFunction::MapDeleteElem => "bpf_map_delete_elem",
            BpfHelperFunction::KtimeGetNs => "bpf_ktime_get_ns",
            BpfHelperFunction::GetCurrentUidGid => "bpf_get_current_uid_gid",
            BpfHelperFunction::GetCurrentTask => "bpf_get_current_task",
            BpfHelperFunction::GetCurrentCgroupId => "bpf_get_current_cgroup_id",
            BpfHelperFunction::GetSmpProcessorId => "bpf_get_smp_processor_id",
            BpfHelperFunction::GetPrandomU32 => "bpf_get_prandom_u32",
            BpfHelperFunction::GetNumaNodeId => "bpf_get_numa_node_id",
            BpfHelperFunction::GetSocketCookie => "bpf_get_socket_cookie",
            BpfHelperFunction::Jiffies64 => "bpf_jiffies64",
            BpfHelperFunction::GetCurrentPidTgid => "bpf_get_current_pid_tgid",
            BpfHelperFunction::GetCurrentComm => "bpf_get_current_comm",
            BpfHelperFunction::GetStack => "bpf_get_stack",
            BpfHelperFunction::GetNsCurrentPidTgid => "bpf_get_ns_current_pid_tgid",
            BpfHelperFunction::ProbeReadUser => "bpf_probe_read_user",
            BpfHelperFunction::ProbeReadKernel => "bpf_probe_read_kernel",
            BpfHelperFunction::ProbeReadUserStr => "bpf_probe_read_user_str",
            BpfHelperFunction::ProbeReadKernelStr => "bpf_probe_read_kernel_str",
            BpfHelperFunction::SeqWrite => "bpf_seq_write",
            BpfHelperFunction::RingbufOutput => "bpf_ringbuf_output",
            BpfHelperFunction::DPath => "bpf_d_path",
            BpfHelperFunction::ForEachMapElem => "bpf_for_each_map_elem",
            BpfHelperFunction::Loop => "bpf_loop",
        }
    }
}

/// An index into the eBPF program's list of maps. The ELF builder turns each reference into a
/// relocation, and aya replaces it with the map's fd at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct MapId(pub usize);

/// The second operand of an ALU or jump instruction: a register, or a 32-bit immediate that the
/// CPU sign-extends to 64 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Operand {
    Reg(Reg),
    Imm(i32),
}

/// 64-bit ALU operations. Division, modulo and right shift are unsigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum AluOp {
    Add,
    Sub,
    Mul,
    Div,
    Or,
    And,
    Lsh,
    Rsh,
    Mod,
    Xor,
    Mov,
    /// Arithmetic (sign-extending) right shift
    Arsh,
}

/// Conditional jump comparisons. `Gt` to `Le` compare unsigned, and `Sgt` to
/// `Sle` signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum JmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Sgt,
    Sge,
    Slt,
    Sle,
}

/// How many bytes [`Insn::Swap`] reverses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum SwapWidth {
    U16,
    U32,
    U64,
}

impl SwapWidth {
    pub fn bits(self) -> i32 {
        match self {
            SwapWidth::U16 => 16,
            SwapWidth::U32 => 32,
            SwapWidth::U64 => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Insn {
    /// `dst op= src`, or `dst = src` for [`AluOp::Mov`]
    Alu64 { op: AluOp, dst: Reg, src: Operand },
    /// `dst = -dst`
    Neg64 { dst: Reg },
    /// Reverses the order of the low `width` bytes of `dst` and clears the
    /// rest. This is `BPF_END` converting to big-endian, which always swaps
    /// because our targets are little-endian.
    Swap { dst: Reg, width: SwapWidth },
    /// `dst = imm`, for constants that don't fit a sign-extended 32-bit immediate. Two slots.
    LoadImm64 { dst: Reg, imm: u64 },
    /// `dst = *(size *)(src + off)`
    Load {
        size: Size,
        dst: Reg,
        src: Reg,
        off: i16,
    },
    /// `*(size *)(dst + off) = src`
    Store {
        size: Size,
        dst: Reg,
        off: i16,
        src: Reg,
    },
    /// `*(size *)(dst + off) = imm`
    StoreImm {
        size: Size,
        dst: Reg,
        off: i16,
        imm: i32,
    },
    /// Loads a reference to the map given by `map` into `dst`.
    /// Pseudo-instruction for `ld_imm64`. We emit `src_reg` = 0 and both immediate slots of 0, aya
    /// sets `BPF_PSEUDO_MAP_FD` and the fd at load time.
    LoadMap { dst: Reg, map: MapId },
    /// Loads the address of the program's callback number `func` into `dst`,
    /// for `bpf_loop` or `bpf_for_each_map_elem`. Pseudo-instruction for
    /// `ld_imm64`: the ELF builder adds a relocation to the callback's symbol,
    /// then aya links the callback in and sets `BPF_PSEUDO_FUNC` and the
    /// offset.
    LoadFunc { dst: Reg, func: usize },
    /// Jump `off` slots, counted from the instruction after the jump.
    Ja { off: i16 },
    /// Jump `off` slots if `dst op src`, counted from the instruction after the jump.
    Jmp {
        op: JmpOp,
        dst: Reg,
        src: Operand,
        off: i16,
    },
    /// Calls a kernel helper function by number.
    /// Args go in R1-R5, result comes back in R0, and R1-R5 are clobbered.
    Call(BpfHelperFunction),
    /// Returns from the program with return value of R0
    Exit,
}

pub const INSN_SIZE: usize = 8;

// The 3 LSBs of the opcode field store instruction class
/// non-standard load operations
const BPF_LD: u8 = 0x00;
/// load into register operations
const BPF_LDX: u8 = 0x01;
/// store from immediate operations
const BPF_ST: u8 = 0x02;
/// store from register operations
const BPF_STX: u8 = 0x03;
/// jump operations
const BPF_JMP: u8 = 0x05;
/// 64 bit arithmetic operations
const BPF_ALU64: u8 = 0x07;
/// 32 bit arithmetic operations, and byte swaps
const BPF_ALU: u8 = 0x04;
/// A byte swap, to big-endian
const BPF_END_TO_BE: u8 = 0xd8;

// Instruction source operand locations:
/// use 32 bit immediate value as source operand
const BPF_K: u8 = 0x00;
/// use source register value as source operand
const BPF_X: u8 = 0x08;

// BPF arithmetic instruction codes
const BPF_ADD: u8 = 0x00;
const BPF_SUB: u8 = 0x10;
const BPF_MUL: u8 = 0x20;
const BPF_DIV: u8 = 0x30;
const BPF_OR: u8 = 0x40;
const BPF_AND: u8 = 0x50;
const BPF_LSH: u8 = 0x60;
const BPF_RSH: u8 = 0x70;
const BPF_NEG: u8 = 0x80;
const BPF_MOD: u8 = 0x90;
const BPF_XOR: u8 = 0xa0;
const BPF_MOV: u8 = 0xb0;
const BPF_ARSH: u8 = 0xc0;

// BPF control flow instruction codes
const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JGT: u8 = 0x20;
const BPF_JGE: u8 = 0x30;
const BPF_JNE: u8 = 0x50;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_JLT: u8 = 0xa0;
const BPF_JLE: u8 = 0xb0;
const BPF_JSGT: u8 = 0x60;
const BPF_JSGE: u8 = 0x70;
const BPF_JSLT: u8 = 0xc0;
const BPF_JSLE: u8 = 0xd0;

// BPF instruction mode modifiers:
/// 64 bit immediate
const BPF_IMM: u8 = 0x00;
/// regular load and store operations
const BPF_MEM: u8 = 0x60;

// BPF size modifiers. Somewhat confusing artifact of history: classic BPF had a
// 32-bit word as the default size (hence the 0x00 value), along with byte and
// half word. eBPF later added double word.
/// Word, 4 bytes.
const BPF_W: u8 = 0x00;
/// Half word, 2 bytes.
const BPF_H: u8 = 0x08;
/// Byte.
const BPF_B: u8 = 0x10;
/// Double word, 8 bytes.
const BPF_DW: u8 = 0x18;

impl Size {
    fn opcode_bits(self) -> u8 {
        match self {
            Size::U8 => BPF_B,
            Size::U16 => BPF_H,
            Size::U32 => BPF_W,
            Size::U64 => BPF_DW,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Size::U8 => "u8",
            Size::U16 => "u16",
            Size::U32 => "u32",
            Size::U64 => "u64",
        }
    }
}

impl AluOp {
    fn opcode_bits(self) -> u8 {
        match self {
            AluOp::Add => BPF_ADD,
            AluOp::Sub => BPF_SUB,
            AluOp::Mul => BPF_MUL,
            AluOp::Div => BPF_DIV,
            AluOp::Or => BPF_OR,
            AluOp::And => BPF_AND,
            AluOp::Lsh => BPF_LSH,
            AluOp::Rsh => BPF_RSH,
            AluOp::Mod => BPF_MOD,
            AluOp::Xor => BPF_XOR,
            AluOp::Mov => BPF_MOV,
            AluOp::Arsh => BPF_ARSH,
        }
    }

    fn symbol(self) -> &'static str {
        match self {
            AluOp::Add => "+=",
            AluOp::Sub => "-=",
            AluOp::Mul => "*=",
            AluOp::Div => "/=",
            AluOp::Or => "|=",
            AluOp::And => "&=",
            AluOp::Lsh => "<<=",
            AluOp::Rsh => ">>=",
            AluOp::Mod => "%=",
            AluOp::Xor => "^=",
            AluOp::Mov => "=",
            AluOp::Arsh => "s>>=",
        }
    }
}

impl JmpOp {
    fn opcode_bits(self) -> u8 {
        match self {
            JmpOp::Eq => BPF_JEQ,
            JmpOp::Ne => BPF_JNE,
            JmpOp::Gt => BPF_JGT,
            JmpOp::Ge => BPF_JGE,
            JmpOp::Lt => BPF_JLT,
            JmpOp::Le => BPF_JLE,
            JmpOp::Sgt => BPF_JSGT,
            JmpOp::Sge => BPF_JSGE,
            JmpOp::Slt => BPF_JSLT,
            JmpOp::Sle => BPF_JSLE,
        }
    }

    fn symbol(self) -> &'static str {
        match self {
            JmpOp::Eq => "==",
            JmpOp::Ne => "!=",
            JmpOp::Gt => ">",
            JmpOp::Ge => ">=",
            JmpOp::Lt => "<",
            JmpOp::Le => "<=",
            JmpOp::Sgt => "s>",
            JmpOp::Sge => "s>=",
            JmpOp::Slt => "s<",
            JmpOp::Sle => "s<=",
        }
    }
}

impl Operand {
    // The source-operand bit and the `src` and `imm` fields for this operand.
    fn fields(self) -> (u8, Reg, i32) {
        match self {
            Operand::Reg(src) => (BPF_X, src, 0),
            Operand::Imm(imm) => (BPF_K, Reg::R0, imm),
        }
    }
}

impl Insn {
    /// Returns instruction size in slots. Jump offsets count slots, and the ELF builder uses slot
    /// counts to find each `LoadMap`'s byte offset for its relocation.
    pub fn slots(&self) -> usize {
        match self {
            Insn::LoadMap { .. } | Insn::LoadFunc { .. } | Insn::LoadImm64 { .. } => 2,
            _ => 1,
        }
    }

    /// The most slots that the kernel may rewrite this instruction into after
    /// verifying it, rounded up generously. A jump's 16-bit offset must still
    /// fit once the instructions it spans have grown, or the kernel refuses
    /// the program ("cannot be patched due to 16-bit range").
    ///
    /// - Map lookups are inlined (about 8 slots for an array), as are a few
    ///   other helpers and possibly all of `bpf_loop` (about 18).
    /// - Division and modulo by a register are guarded against 0 (about 4).
    /// - Some context loads in `perf_event` programs become two.
    ///
    /// This assumes that we run as root, which avoids the extra instructions
    /// of the kernel's Spectre hardening, and that arithmetic is 64-bit, which
    /// needs no zero-extension on x86_64 or arm64.
    pub fn most_patched_slots(&self) -> usize {
        match *self {
            Insn::Call(BpfHelperFunction::Loop) => 32,
            Insn::Call(_) => 16,
            Insn::Alu64 {
                op: AluOp::Div | AluOp::Mod,
                src: Operand::Reg(_),
                ..
            } => 8,
            Insn::Load { .. } => 2,
            _ => self.slots(),
        }
    }

    /// Appends instruction's bytes to `out` program text in LE order
    pub fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            Insn::Alu64 { op, dst, src } => {
                let (source, src, imm) = src.fields();
                out.extend(raw(BPF_ALU64 | op.opcode_bits() | source, dst, src, 0, imm));
            }
            Insn::Neg64 { dst } => {
                out.extend(raw(BPF_ALU64 | BPF_NEG, dst, Reg::R0, 0, 0));
            }
            Insn::Swap { dst, width } => {
                out.extend(raw(BPF_ALU | BPF_END_TO_BE, dst, Reg::R0, 0, width.bits()));
            }
            Insn::LoadImm64 { dst, imm } => {
                // The low 32 bits go in the first slot's immediate, the high 32 bits in the
                // second's.
                let code = BPF_LD | BPF_IMM | Size::U64.opcode_bits();
                out.extend(raw(code, dst, Reg::R0, 0, imm as u32 as i32));
                out.extend(raw(0, Reg::R0, Reg::R0, 0, (imm >> 32) as u32 as i32));
            }
            Insn::Load {
                size,
                dst,
                src,
                off,
            } => {
                let code = BPF_LDX | BPF_MEM | size.opcode_bits();
                out.extend(raw(code, dst, src, off, 0));
            }
            Insn::Store {
                size,
                dst,
                off,
                src,
            } => {
                let code = BPF_STX | BPF_MEM | size.opcode_bits();
                out.extend(raw(code, dst, src, off, 0));
            }
            Insn::StoreImm {
                size,
                dst,
                off,
                imm,
            } => {
                let code = BPF_ST | BPF_MEM | size.opcode_bits();
                out.extend(raw(code, dst, Reg::R0, off, imm));
            }
            Insn::LoadMap { dst, map: _ } | Insn::LoadFunc { dst, func: _ } => {
                // aya sets the map fd at load time, which is why map is ignored here and both
                // immediates are 0.
                let code = BPF_LD | BPF_IMM | Size::U64.opcode_bits();
                out.extend(raw(code, dst, Reg::R0, 0, 0));
                out.extend([0; INSN_SIZE]);
            }
            Insn::Ja { off } => {
                out.extend(raw(BPF_JMP | BPF_JA, Reg::R0, Reg::R0, off, 0));
            }
            Insn::Jmp { op, dst, src, off } => {
                let (source, src, imm) = src.fields();
                out.extend(raw(BPF_JMP | op.opcode_bits() | source, dst, src, off, imm));
            }
            Insn::Call(helper) => {
                out.extend(raw(BPF_JMP | BPF_CALL, Reg::R0, Reg::R0, 0, helper as i32));
            }
            Insn::Exit => {
                out.extend(raw(BPF_JMP | BPF_EXIT, Reg::R0, Reg::R0, 0, 0));
            }
        }
    }
}

impl fmt::Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "r{}", *self as u8)
    }
}

impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operand::Reg(reg) => write!(f, "{reg}"),
            Operand::Imm(imm) => write!(f, "{imm}"),
        }
    }
}

/// Disassembles in the style of `llvm-objdump -d`, so snapshot tests read like the kernel's
/// verifier log. Maps print as `map#N`, since names aren't known here.
impl fmt::Display for Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Offsets print as `(r10 - 4)` rather than `(r10 + -4)`.
        let addr = |reg: Reg, off: i16| {
            if off < 0 {
                format!("({reg} - {})", -(off as i32))
            } else {
                format!("({reg} + {off})")
            }
        };
        let target = |off: i16| format!("{off:+}");
        match *self {
            Insn::Alu64 { op, dst, src } => write!(f, "{dst} {} {src}", op.symbol()),
            Insn::Neg64 { dst } => write!(f, "{dst} = -{dst}"),
            Insn::Swap { dst, width } => write!(f, "{dst} = be{} {dst}", width.bits()),
            Insn::LoadImm64 { dst, imm } => write!(f, "{dst} = {imm:#x} ll"),
            Insn::Load {
                size,
                dst,
                src,
                off,
            } => write!(f, "{dst} = *({} *){}", size.name(), addr(src, off)),
            Insn::Store {
                size,
                dst,
                off,
                src,
            } => write!(f, "*({} *){} = {src}", size.name(), addr(dst, off)),
            Insn::StoreImm {
                size,
                dst,
                off,
                imm,
            } => write!(f, "*({} *){} = {imm}", size.name(), addr(dst, off)),
            Insn::LoadMap { dst, map } => write!(f, "{dst} = map#{} ll", map.0),
            Insn::LoadFunc { dst, func } => write!(f, "{dst} = callback#{func} ll"),
            Insn::Ja { off } => write!(f, "goto {}", target(off)),
            Insn::Jmp { op, dst, src, off } => {
                write!(f, "if {dst} {} {src} goto {}", op.symbol(), target(off))
            }
            Insn::Call(helper) => write!(f, "call {}", helper.name()),
            Insn::Exit => write!(f, "exit"),
        }
    }
}

/// The layout of one 8-byte slot
/// - byte 0: opcode
/// - byte 1: registers, `dst` in the 4 low bits and `src` in the 4 high bits
/// - byte 2-3: `off` - LE signed 16 bit value
/// - byte 4-7: `imm` - LE signed 32 bit value
fn raw(code: u8, dst: Reg, src: Reg, off: i16, imm: i32) -> [u8; INSN_SIZE] {
    let regs = (src as u8) << 4 | dst as u8;
    let off = off.to_le_bytes();
    let imm = imm.to_le_bytes();
    [code, regs, off[0], off[1], imm[0], imm[1], imm[2], imm[3]]
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // Checks that every instruction encodes to the right number of slots, with
    // the class, registers, offset and immediate where the eBPF instruction
    // format puts them. The expected values are worked out here rather than
    // taken from `encode`. The property test only samples instructions, while
    // this covers all of them.
    #[kani::proof]
    #[kani::unwind(17)]
    fn puts_each_field_in_its_place() {
        let insn: Insn = kani::any();
        let mut out = Vec::new();
        insn.encode(&mut out);
        assert_eq!(out.len(), insn.slots() * INSN_SIZE);
        let operand = |src| match src {
            Operand::Reg(reg) => (reg, 0, BPF_X),
            Operand::Imm(imm) => (Reg::R0, imm, BPF_K),
        };
        let (class, dst, src, off, imm) = match insn {
            Insn::Alu64 { dst, src, .. } => {
                let (src, imm, source) = operand(src);
                assert_eq!(out[0] & BPF_X, source);
                (BPF_ALU64, dst, src, 0, imm)
            }
            Insn::Neg64 { dst } => (BPF_ALU64, dst, Reg::R0, 0, 0),
            Insn::Swap { dst, width } => (BPF_ALU, dst, Reg::R0, 0, width.bits()),
            Insn::LoadImm64 { dst, imm } => {
                let high = i32::from_le_bytes([out[12], out[13], out[14], out[15]]);
                assert_eq!(high, (imm >> 32) as u32 as i32);
                assert_eq!(&out[8..12], &[0; 4]);
                (BPF_LD, dst, Reg::R0, 0, imm as i32)
            }
            Insn::LoadMap { dst, .. } | Insn::LoadFunc { dst, .. } => {
                assert_eq!(&out[8..16], &[0; 8]);
                (BPF_LD, dst, Reg::R0, 0, 0)
            }
            Insn::Load { dst, src, off, .. } => (BPF_LDX, dst, src, off, 0),
            Insn::Store { dst, off, src, .. } => (BPF_STX, dst, src, off, 0),
            Insn::StoreImm { dst, off, imm, .. } => (BPF_ST, dst, Reg::R0, off, imm),
            Insn::Ja { off } => (BPF_JMP, Reg::R0, Reg::R0, off, 0),
            Insn::Jmp { dst, src, off, .. } => {
                let (src, imm, source) = operand(src);
                assert_eq!(out[0] & BPF_X, source);
                (BPF_JMP, dst, src, off, imm)
            }
            Insn::Call(helper) => (BPF_JMP, Reg::R0, Reg::R0, 0, helper as i32),
            Insn::Exit => (BPF_JMP, Reg::R0, Reg::R0, 0, 0),
        };
        assert_eq!(out[0] & 0x07, class);
        assert_eq!(out[1], (src as u8) << 4 | dst as u8);
        assert_eq!(i16::from_le_bytes([out[2], out[3]]), off);
        assert_eq!(i32::from_le_bytes([out[4], out[5], out[6], out[7]]), imm);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test hand-derived instruction vectors so the tests aren't tautological

    fn encoded(insn: Insn) -> Vec<u8> {
        let mut out = Vec::new();
        insn.encode(&mut out);
        assert_eq!(out.len(), insn.slots() * INSN_SIZE);
        out
    }

    #[test]
    fn mov_reg() {
        let insn = Insn::Alu64 {
            op: AluOp::Mov,
            dst: Reg::R6,
            src: Operand::Reg(Reg::R1),
        };
        assert_eq!(encoded(insn), [0xbf, 0x16, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn mov_imm() {
        let insn = Insn::Alu64 {
            op: AluOp::Mov,
            dst: Reg::R0,
            src: Operand::Imm(0),
        };
        assert_eq!(encoded(insn), [0xb7, 0x00, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn add_negative_imm() {
        let insn = Insn::Alu64 {
            op: AluOp::Add,
            dst: Reg::R2,
            src: Operand::Imm(-4),
        };
        assert_eq!(encoded(insn), [0x07, 0x02, 0, 0, 0xfc, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn load_u64() {
        let insn = Insn::Load {
            size: Size::U64,
            dst: Reg::R1,
            src: Reg::R0,
            off: 0,
        };
        assert_eq!(encoded(insn), [0x79, 0x01, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn store_u64() {
        let insn = Insn::Store {
            size: Size::U64,
            dst: Reg::R0,
            off: 0,
            src: Reg::R1,
        };
        assert_eq!(encoded(insn), [0x7b, 0x10, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn store_imm_u32_below_frame_pointer() {
        let insn = Insn::StoreImm {
            size: Size::U32,
            dst: Reg::R10,
            off: -4,
            imm: 0,
        };
        assert_eq!(encoded(insn), [0x62, 0x0a, 0xfc, 0xff, 0, 0, 0, 0]);
    }

    #[test]
    fn store_imm_sizes() {
        let store = |size| Insn::StoreImm {
            size,
            dst: Reg::R10,
            off: -8,
            imm: 0,
        };
        assert_eq!(encoded(store(Size::U8))[0], 0x72);
        assert_eq!(encoded(store(Size::U16))[0], 0x6a);
        assert_eq!(encoded(store(Size::U32))[0], 0x62);
        assert_eq!(encoded(store(Size::U64))[0], 0x7a);
    }

    #[test]
    fn load_map_takes_two_slots_with_zero_immediates() {
        let insn = Insn::LoadMap {
            dst: Reg::R1,
            map: MapId(0),
        };
        let mut expected = vec![0x18, 0x01, 0, 0, 0, 0, 0, 0];
        expected.extend([0; INSN_SIZE]);
        assert_eq!(encoded(insn), expected);
    }

    #[test]
    fn jeq_imm() {
        let insn = Insn::Jmp {
            op: JmpOp::Eq,
            dst: Reg::R0,
            src: Operand::Imm(0),
            off: 3,
        };
        assert_eq!(encoded(insn), [0x15, 0x00, 0x03, 0x00, 0, 0, 0, 0]);
    }

    #[test]
    fn call_map_lookup_elem() {
        let insn = Insn::Call(BpfHelperFunction::MapLookupElem);
        assert_eq!(encoded(insn), [0x85, 0x00, 0, 0, 0x01, 0, 0, 0]);
    }

    #[test]
    fn exit() {
        assert_eq!(encoded(Insn::Exit), [0x95, 0x00, 0, 0, 0, 0, 0, 0]);
    }

    // Opcodes from the table in the kernel's instruction-set documentation.
    #[test]
    fn alu64_opcodes() {
        let alu = |op, src| Insn::Alu64 {
            op,
            dst: Reg::R1,
            src,
        };
        for (op, imm_code) in [
            (AluOp::Add, 0x07),
            (AluOp::Sub, 0x17),
            (AluOp::Mul, 0x27),
            (AluOp::Div, 0x37),
            (AluOp::Or, 0x47),
            (AluOp::And, 0x57),
            (AluOp::Lsh, 0x67),
            (AluOp::Rsh, 0x77),
            (AluOp::Mod, 0x97),
            (AluOp::Xor, 0xa7),
            (AluOp::Mov, 0xb7),
            (AluOp::Arsh, 0xc7),
        ] {
            assert_eq!(encoded(alu(op, Operand::Imm(7)))[0], imm_code, "{op:?}");
            assert_eq!(
                encoded(alu(op, Operand::Reg(Reg::R2)))[0],
                imm_code | 0x08,
                "{op:?}"
            );
        }
        assert_eq!(
            encoded(alu(AluOp::Sub, Operand::Reg(Reg::R2))),
            [0x1f, 0x21, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn neg64() {
        assert_eq!(
            encoded(Insn::Neg64 { dst: Reg::R0 }),
            [0x87, 0x00, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn load_imm64_splits_the_constant() {
        let insn = Insn::LoadImm64 {
            dst: Reg::R3,
            imm: 0x1122_3344_5566_7788,
        };
        assert_eq!(
            encoded(insn),
            [
                0x18, 0x03, 0, 0, 0x88, 0x77, 0x66, 0x55, //
                0x00, 0x00, 0, 0, 0x44, 0x33, 0x22, 0x11,
            ]
        );
    }

    #[test]
    fn jump_opcodes() {
        let jmp = |op, src| Insn::Jmp {
            op,
            dst: Reg::R1,
            src,
            off: -2,
        };
        for (op, imm_code) in [
            (JmpOp::Eq, 0x15),
            (JmpOp::Gt, 0x25),
            (JmpOp::Ge, 0x35),
            (JmpOp::Ne, 0x55),
            (JmpOp::Lt, 0xa5),
            (JmpOp::Le, 0xb5),
            (JmpOp::Sgt, 0x65),
            (JmpOp::Sge, 0x75),
            (JmpOp::Slt, 0xc5),
            (JmpOp::Sle, 0xd5),
        ] {
            assert_eq!(encoded(jmp(op, Operand::Imm(0)))[0], imm_code, "{op:?}");
            assert_eq!(
                encoded(jmp(op, Operand::Reg(Reg::R2)))[0],
                imm_code | 0x08,
                "{op:?}"
            );
        }
        assert_eq!(
            encoded(jmp(JmpOp::Ne, Operand::Reg(Reg::R2))),
            [0x5d, 0x21, 0xfe, 0xff, 0, 0, 0, 0]
        );
        assert_eq!(encoded(Insn::Ja { off: 5 }), [0x05, 0, 5, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn calls_new_helpers_by_number() {
        let call = |helper| encoded(Insn::Call(helper))[4];
        assert_eq!(call(BpfHelperFunction::GetCurrentPidTgid), 14);
        assert_eq!(call(BpfHelperFunction::GetCurrentComm), 16);
        assert_eq!(call(BpfHelperFunction::GetSmpProcessorId), 8);
        assert_eq!(call(BpfHelperFunction::KtimeGetNs), 5);
        assert_eq!(call(BpfHelperFunction::GetCurrentUidGid), 15);
        assert_eq!(call(BpfHelperFunction::GetCurrentTask), 35);
        assert_eq!(call(BpfHelperFunction::GetCurrentCgroupId), 80);
        assert_eq!(call(BpfHelperFunction::GetStack), 67);
        assert_eq!(call(BpfHelperFunction::GetNsCurrentPidTgid), 120);
        assert_eq!(call(BpfHelperFunction::ProbeReadUser), 112);
        assert_eq!(call(BpfHelperFunction::ProbeReadKernel), 113);
        assert_eq!(call(BpfHelperFunction::ProbeReadUserStr), 114);
        assert_eq!(call(BpfHelperFunction::ProbeReadKernelStr), 115);
        assert_eq!(call(BpfHelperFunction::SeqWrite), 127);
        assert_eq!(call(BpfHelperFunction::RingbufOutput), 130);
        assert_eq!(call(BpfHelperFunction::DPath), 147);
        assert_eq!(call(BpfHelperFunction::Loop), 181);
        assert_eq!(call(BpfHelperFunction::GetPrandomU32), 7);
        assert_eq!(call(BpfHelperFunction::GetNumaNodeId), 42);
        assert_eq!(call(BpfHelperFunction::GetSocketCookie), 46);
        assert_eq!(call(BpfHelperFunction::Jiffies64), 118);
    }

    #[test]
    fn disassembles_like_llvm_objdump() {
        let cases = [
            (
                Insn::Alu64 {
                    op: AluOp::Mov,
                    dst: Reg::R6,
                    src: Operand::Reg(Reg::R1),
                },
                "r6 = r1",
            ),
            (
                Insn::Alu64 {
                    op: AluOp::Rsh,
                    dst: Reg::R0,
                    src: Operand::Imm(32),
                },
                "r0 >>= 32",
            ),
            (Insn::Neg64 { dst: Reg::R0 }, "r0 = -r0"),
            (
                Insn::LoadImm64 {
                    dst: Reg::R0,
                    imm: u64::MAX,
                },
                "r0 = 0xffffffffffffffff ll",
            ),
            (
                Insn::Load {
                    size: Size::U64,
                    dst: Reg::R1,
                    src: Reg::R10,
                    off: -24,
                },
                "r1 = *(u64 *)(r10 - 24)",
            ),
            (
                Insn::Store {
                    size: Size::U64,
                    dst: Reg::R7,
                    off: 16,
                    src: Reg::R0,
                },
                "*(u64 *)(r7 + 16) = r0",
            ),
            (
                Insn::StoreImm {
                    size: Size::U32,
                    dst: Reg::R10,
                    off: -8,
                    imm: 0,
                },
                "*(u32 *)(r10 - 8) = 0",
            ),
            (
                Insn::LoadMap {
                    dst: Reg::R1,
                    map: MapId(2),
                },
                "r1 = map#2 ll",
            ),
            (
                Insn::Jmp {
                    op: JmpOp::Eq,
                    dst: Reg::R0,
                    src: Operand::Imm(0),
                    off: 7,
                },
                "if r0 == 0 goto +7",
            ),
            (Insn::Ja { off: -3 }, "goto -3"),
            (
                Insn::Call(BpfHelperFunction::GetCurrentComm),
                "call bpf_get_current_comm",
            ),
            (Insn::Exit, "exit"),
        ];
        for (insn, text) in cases {
            assert_eq!(insn.to_string(), text);
        }
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        fn reg() -> impl Strategy<Value = Reg> {
            use Reg::*;
            prop::sample::select(vec![R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10])
        }

        fn operand() -> impl Strategy<Value = Operand> {
            prop_oneof![
                reg().prop_map(Operand::Reg),
                any::<i32>().prop_map(Operand::Imm)
            ]
        }

        fn size() -> impl Strategy<Value = Size> {
            prop::sample::select(vec![Size::U8, Size::U16, Size::U32, Size::U64])
        }

        fn insn() -> impl Strategy<Value = Insn> {
            use AluOp::*;
            use JmpOp::*;
            let alu = prop::sample::select(vec![
                Add, Sub, Mul, Div, Or, And, Lsh, Rsh, Mod, Xor, Mov, Arsh,
            ]);
            let jmp = prop::sample::select(vec![Eq, Ne, Gt, Ge, Lt, Le, Sgt, Sge, Slt, Sle]);
            prop_oneof![
                (alu, reg(), operand()).prop_map(|(op, dst, src)| Insn::Alu64 { op, dst, src }),
                reg().prop_map(|dst| Insn::Neg64 { dst }),
                (
                    reg(),
                    prop::sample::select(vec![SwapWidth::U16, SwapWidth::U32, SwapWidth::U64])
                )
                    .prop_map(|(dst, width)| Insn::Swap { dst, width }),
                (reg(), any::<u64>()).prop_map(|(dst, imm)| Insn::LoadImm64 { dst, imm }),
                (size(), reg(), reg(), any::<i16>()).prop_map(|(size, dst, src, off)| Insn::Load {
                    size,
                    dst,
                    src,
                    off
                }),
                (size(), reg(), any::<i16>(), reg()).prop_map(|(size, dst, off, src)| {
                    Insn::Store {
                        size,
                        dst,
                        off,
                        src,
                    }
                }),
                (size(), reg(), any::<i16>(), any::<i32>()).prop_map(|(size, dst, off, imm)| {
                    Insn::StoreImm {
                        size,
                        dst,
                        off,
                        imm,
                    }
                }),
                (reg(), any::<usize>()).prop_map(|(dst, map)| Insn::LoadMap {
                    dst,
                    map: MapId(map)
                }),
                (reg(), any::<usize>()).prop_map(|(dst, func)| Insn::LoadFunc { dst, func }),
                any::<i16>().prop_map(|off| Insn::Ja { off }),
                (jmp, reg(), operand(), any::<i16>()).prop_map(|(op, dst, src, off)| Insn::Jmp {
                    op,
                    dst,
                    src,
                    off
                }),
                Just(Insn::Call(BpfHelperFunction::MapLookupElem)),
                Just(Insn::Call(BpfHelperFunction::Loop)),
                Just(Insn::Exit),
            ]
        }

        // Returns what each instruction's first slot should hold: the class,
        // the registers, the offset and the immediate. They are worked out
        // from the eBPF instruction format rather than from `encode`.
        fn expected(insn: Insn) -> (u8, Reg, Reg, i16, i32) {
            let operand = |src| match src {
                Operand::Reg(reg) => (reg, 0),
                Operand::Imm(imm) => (Reg::R0, imm),
            };
            match insn {
                Insn::Alu64 { dst, src, .. } => {
                    let (src, imm) = operand(src);
                    (BPF_ALU64, dst, src, 0, imm)
                }
                Insn::Neg64 { dst } => (BPF_ALU64, dst, Reg::R0, 0, 0),
                Insn::Swap { dst, width } => (BPF_ALU, dst, Reg::R0, 0, width.bits()),
                Insn::LoadImm64 { dst, imm } => (BPF_LD, dst, Reg::R0, 0, imm as i32),
                Insn::LoadMap { dst, .. } | Insn::LoadFunc { dst, .. } => {
                    (BPF_LD, dst, Reg::R0, 0, 0)
                }
                Insn::Load { dst, src, off, .. } => (BPF_LDX, dst, src, off, 0),
                Insn::Store { dst, off, src, .. } => (BPF_STX, dst, src, off, 0),
                Insn::StoreImm { dst, off, imm, .. } => (BPF_ST, dst, Reg::R0, off, imm),
                Insn::Ja { off } => (BPF_JMP, Reg::R0, Reg::R0, off, 0),
                Insn::Jmp { dst, src, off, .. } => {
                    let (src, imm) = operand(src);
                    (BPF_JMP, dst, src, off, imm)
                }
                Insn::Call(helper) => (BPF_JMP, Reg::R0, Reg::R0, 0, helper as i32),
                Insn::Exit => (BPF_JMP, Reg::R0, Reg::R0, 0, 0),
            }
        }

        proptest! {
            #[test]
            fn puts_each_field_in_its_place(insn in insn()) {
                let bytes = encoded(insn);
                let (class, dst, src, off, imm) = expected(insn);
                prop_assert_eq!(bytes[0] & 0x07, class, "{}", insn);
                prop_assert_eq!(bytes[1], (src as u8) << 4 | dst as u8, "{}", insn);
                prop_assert_eq!(i16::from_le_bytes([bytes[2], bytes[3]]), off, "{}", insn);
                prop_assert_eq!(i32::from_le_bytes(bytes[4..8].try_into().unwrap()), imm, "{}", insn);
                // Register sources set the source bit, and immediates don't.
                if let Insn::Alu64 { src, .. } | Insn::Jmp { src, .. } = insn {
                    prop_assert_eq!(bytes[0] & BPF_X != 0, matches!(src, Operand::Reg(_)), "{}", insn);
                }
            }

            // A 64-bit immediate is split across two slots, low half first,
            // and the second slot holds nothing else.
            #[test]
            fn splits_wide_immediates(dst in reg(), imm in any::<u64>()) {
                let bytes = encoded(Insn::LoadImm64 { dst, imm });
                prop_assert_eq!(&bytes[8..12], &[0; 4]);
                let low = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
                let high = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
                prop_assert_eq!(u64::from(high) << 32 | u64::from(low), imm);
            }
        }
    }
}
