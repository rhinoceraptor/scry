pub mod insn;
pub mod lower;
#[cfg(test)]
pub(crate) mod strategies;
pub mod validate;

use insn::{AluOp, BpfHelperFunction, Insn, JmpOp, MapId, Operand, Reg, Size};

use crate::syntax::span::Span;
use crate::types::AttachPoint;

/// Everything to load for one script: its programs, and the maps they share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub programs: Vec<Program>,
    /// `MapId(n)` in any program refers to `maps[n]`.
    pub maps: Vec<MapDef>,
}

/// One eBPF program, and where to attach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// The program's symbol name. The kernel keeps only 15 bytes of it.
    pub name: String,
    pub insns: Vec<Insn>,
    /// The script span each instruction came from, one per instruction.
    pub spans: Vec<Span>,
    pub attach: Vec<AttachPoint>,
    /// Functions that `bpf_loop` calls, referred to by `Insn::LoadFunc`.
    /// aya appends them after the program's own instructions, in order.
    pub callbacks: Vec<Callback>,
}

/// A function the program passes to `bpf_loop`: `long f(u64 index, void
/// *ctx)`, returning 0 to go on and 1 to stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    pub insns: Vec<Insn>,
    /// The script span each instruction came from, one per instruction.
    pub spans: Vec<Span>,
}

impl Program {
    /// The instructions as the kernel sees them once aya has linked the
    /// callbacks in after the program's own, with their spans.
    pub fn linked(&self) -> impl Iterator<Item = (&Insn, &Span)> {
        self.insns.iter().zip(&self.spans).chain(
            self.callbacks
                .iter()
                .flat_map(|c| c.insns.iter().zip(&c.spans)),
        )
    }

    /// The name of callback number `index`'s symbol.
    pub fn callback_name(&self, index: usize) -> String {
        format!("{}_loop{index}", self.name)
    }
}

impl Object {
    /// Estimates the kernel memory the maps will take on a host with `cpus`
    /// possible CPUs, in bytes. Erring high is fine: this decides whether a
    /// run is allowed, before anything is loaded.
    ///
    /// Hash maps are preallocated: every entry is allocated up front, with a
    /// per-CPU copy of its value. Each entry also carries a kernel header,
    /// counted here as 64 bytes, and each bucket (one per entry, rounded up to
    /// a power of two) is 16 bytes.
    pub fn estimated_memory(&self, cpus: u32) -> u64 {
        self.maps
            .iter()
            .map(|map| {
                let entries = u64::from(map.max_entries);
                let key = u64::from(map.key_size).next_multiple_of(8);
                let per_cpu = u64::from(map.value_size).next_multiple_of(8) * u64::from(cpus);
                match map.kind {
                    MapType::PerCpuHash => {
                        entries * (64 + key + per_cpu) + entries.next_power_of_two() * 16
                    }
                    MapType::PerCpuArray => entries * per_cpu,
                    MapType::Array => entries * u64::from(map.value_size).next_multiple_of(8),
                    // The data pages, plus a page each for the consumer and
                    // producer positions (counted as 64 KiB, the largest
                    // page size, to err high).
                    MapType::RingBuf => entries + 2 * (64 << 10),
                    MapType::Hash => {
                        let value = u64::from(map.value_size).next_multiple_of(8);
                        entries * (64 + key + value) + entries.next_power_of_two() * 16
                    }
                }
            })
            .sum()
    }
}

/// an eBPF map definition - legacy maps for now, not BTF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapDef {
    /// The map's symbol name. The kernel keeps only 15 bytes of it, and
    /// allows only letters, digits, `_` and `.`.
    pub name: String,
    pub kind: MapType,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

/// an eBPF map's type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapType {
    PerCpuHash,
    PerCpuArray,
    /// A ring buffer shared by all CPUs. `max_entries` is its size in bytes,
    /// and the key and value sizes are 0.
    RingBuf,
    /// A hash map shared by all CPUs.
    Hash,
    /// An array shared by all CPUs.
    Array,
}

impl MapType {
    /// The map type's number in the kernel's `enum bpf_map_type`.
    pub fn kernel_map_type(self) -> u32 {
        match self {
            MapType::PerCpuHash => 5,
            MapType::PerCpuArray => 6,
            MapType::RingBuf => 27,
            MapType::Hash => 1,
            MapType::Array => 2,
        }
    }
}

/// Demo program to prove out building an in-memory ELF for aya
pub fn count_object() -> Object {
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

    let spans = vec![Span::new(0, 0); insns.len()];
    Object {
        programs: vec![Program {
            name: "count_events".to_string(),
            insns,
            spans,
            attach: vec![AttachPoint::Tracepoint {
                category: "raw_syscalls".to_string(),
                name: "sys_enter".to_string(),
                span: Span::new(0, 0),
            }],
            callbacks: Vec::new(),
        }],
        maps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_map_memory() {
        let map = |kind, key_size, max_entries| MapDef {
            name: "m".to_string(),
            kind,
            key_size,
            value_size: 8,
            max_entries,
        };
        let object = Object {
            programs: Vec::new(),
            maps: vec![
                map(MapType::PerCpuHash, 20, 1000),
                map(MapType::PerCpuArray, 4, 1),
            ],
        };
        // Hash: 1000 × (64 + 24 + 8 × 4) + 1024 × 16. Array: 1 × 8 × 4.
        assert_eq!(object.estimated_memory(4), 120_000 + 16_384 + 32);
    }
}
