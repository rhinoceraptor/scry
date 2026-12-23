//! Codegen encoding layer for the BPF instruction set.
//! documentation:
//!   - <https://docs.kernel.org/bpf/standardization/instruction-set.html>
//!
//! relevant kernel headers:
//!   - include/uapi/linux/bpf.h
//!   - include/uapi/linux/bpf_common.h

/// BPF's ISA registers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[repr(i32)]
pub enum BpfHelperFunction {
    MapLookupElem = 1,
    MapUpdateElem = 2,
    MapDeleteElem = 3,
}

/// An index into the eBPF program's list of maps. The ELF builder turns each reference into a
/// relocation, and aya replaces it with the map's fd at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insn {
    /// `dst = src`
    MovReg { dst: Reg, src: Reg },
    /// `dst = imm`
    MovImm { dst: Reg, imm: i32 },
    /// `dst += imm`
    AddImm { dst: Reg, imm: i32 },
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
    /// Jump `off` number of slots if `dst` == `imm`, counted from the instruction after the jump
    JeqImm { dst: Reg, imm: i32, off: i16 },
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

// Instruction source operand locations:
/// use 32 bit immediate value as source operand
const BPF_K: u8 = 0x00;
/// use source register value as source operand
const BPF_X: u8 = 0x08;

// BPF arithmetic instruction codes
const BPF_ADD: u8 = 0x00;
const BPF_MOV: u8 = 0xb0;

// BPF control flow instruction codes
const BPF_JEQ: u8 = 0x10;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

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
}

impl Insn {
    /// Returns instruction size in slots. Jump offsets count slots, and the ELF builder uses slot
    /// counts to find each `LoadMap`'s byte offset for its relocation.
    pub fn slots(&self) -> usize {
        match self {
            Insn::LoadMap { .. } => 2,
            _ => 1,
        }
    }

    /// Appends instruction's bytes to `out` program text in LE order
    pub fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            Insn::MovReg { dst, src } => {
                out.extend(raw(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0));
            }
            Insn::MovImm { dst, imm } => {
                out.extend(raw(BPF_ALU64 | BPF_MOV | BPF_K, dst, Reg::R0, 0, imm));
            }
            Insn::AddImm { dst, imm } => {
                out.extend(raw(BPF_ALU64 | BPF_ADD | BPF_K, dst, Reg::R0, 0, imm));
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
            Insn::LoadMap { dst, map: _ } => {
                // aya sets the map fd at load time, which is why map is ignored here and both
                // immediates are 0.
                let code = BPF_LD | BPF_IMM | Size::U64.opcode_bits();
                out.extend(raw(code, dst, Reg::R0, 0, 0));
                out.extend([0; INSN_SIZE]);
            }
            Insn::JeqImm { dst, imm, off } => {
                out.extend(raw(BPF_JMP | BPF_JEQ | BPF_K, dst, Reg::R0, off, imm));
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
        let insn = Insn::MovReg {
            dst: Reg::R6,
            src: Reg::R1,
        };
        assert_eq!(encoded(insn), [0xbf, 0x16, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn mov_imm() {
        let insn = Insn::MovImm {
            dst: Reg::R0,
            imm: 0,
        };
        assert_eq!(encoded(insn), [0xb7, 0x00, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn add_negative_imm() {
        let insn = Insn::AddImm {
            dst: Reg::R2,
            imm: -4,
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
        let insn = Insn::JeqImm {
            dst: Reg::R0,
            imm: 0,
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
}
