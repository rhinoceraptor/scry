pub mod insn;

use insn::{AluOp, BpfHelperFunction, Insn, JmpOp, MapId, Operand, Reg, Size};

/// an eBPF program, name, and its maps for communicating back to userspace
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub name: String,
    pub insns: Vec<Insn>,
    /// `MapId(n)` refers to `maps[n]`
    pub maps: Vec<MapDef>,
}

/// an eBPF map definition - legacy maps for now, not BTF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapDef {
    pub name: String,
    pub kind: MapType,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

/// an eBPF map's type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapType {
    PerCpuArray,
}

impl MapType {
    pub fn kernel_map_type(self) -> u32 {
        match self {
            MapType::PerCpuArray => 6,
        }
    }
}

/// Demo program to prove out building an in-memory ELF for aya
pub fn count_program() -> Program {
    let counts = MapId(0);
    let maps = vec![MapDef {
        name: "counts".to_string(),
        kind: MapType::PerCpuArray,
        key_size: size_of::<u32>() as u32,
        value_size: size_of::<u64>() as u32,
        max_entries: 1,
    }];

    // Demo program instructions
    let insns = vec![
        Insn::Alu64 {
            op: AluOp::Mov,
            dst: Reg::R6,
            src: Operand::Reg(Reg::R1),
        },
        Insn::StoreImm {
            size: Size::U32,
            dst: Reg::R10,
            off: -4,
            imm: 0,
        },
        Insn::Alu64 {
            op: AluOp::Mov,
            dst: Reg::R2,
            src: Operand::Reg(Reg::R10),
        },
        Insn::Alu64 {
            op: AluOp::Add,
            dst: Reg::R2,
            src: Operand::Imm(-4),
        },
        Insn::LoadMap {
            dst: Reg::R1,
            map: counts,
        },
        Insn::Call(BpfHelperFunction::MapLookupElem),
        Insn::Jmp {
            op: JmpOp::Eq,
            dst: Reg::R0,
            src: Operand::Imm(0),
            off: 3,
        },
        Insn::Load {
            size: Size::U64,
            dst: Reg::R1,
            src: Reg::R0,
            off: 0,
        },
        Insn::Alu64 {
            op: AluOp::Add,
            dst: Reg::R1,
            src: Operand::Imm(1),
        },
        Insn::Store {
            size: Size::U64,
            dst: Reg::R0,
            off: 0,
            src: Reg::R1,
        },
        Insn::Alu64 {
            op: AluOp::Mov,
            dst: Reg::R0,
            src: Operand::Imm(0),
        },
        Insn::Exit,
    ];

    Program {
        name: "count_events".to_string(),
        insns,
        maps,
    }
}
