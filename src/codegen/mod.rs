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
    /// The program's symbol name. The kernel only keeps its first 15 bytes.
    pub name: String,
    pub insns: Vec<Insn>,
    /// The script span each instruction came from, one per instruction.
    pub spans: Vec<Span>,
    pub attach: Vec<AttachPoint>,
    /// Functions called by `bpf_loop` and `bpf_for_each_map_elem`, referred to
    /// by `Insn::LoadFunc`. aya appends them after the program's own
    /// instructions, in order.
    pub callbacks: Vec<Callback>,
}

/// Which helper calls a [`Callback`], which decides the arguments it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackKind {
    /// `bpf_loop`: `long f(u64 index, void *ctx)`.
    Loop,
    /// `bpf_for_each_map_elem`: `long f(struct bpf_map *map, void *key,
    /// void *value, void *ctx)`.
    MapElement,
}

/// A function that the program passes to a helper, which runs it many times.
/// It returns 0 to continue and 1 to stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    pub kind: CallbackKind,
    pub insns: Vec<Insn>,
    /// The script span each instruction came from, one per instruction.
    pub spans: Vec<Span>,
}

impl Program {
    /// The instructions as the kernel sees them, with their spans: the
    /// program's own, then those of its callbacks, which aya links in after
    /// it.
    pub fn linked(&self) -> impl Iterator<Item = (&Insn, &Span)> {
        self.insns.iter().zip(&self.spans).chain(
            self.callbacks
                .iter()
                .flat_map(|c| c.insns.iter().zip(&c.spans)),
        )
    }

    /// The symbol name of callback number `index`.
    pub fn callback_name(&self, index: usize) -> String {
        format!("{}_loop{index}", self.name)
    }
}

impl Object {
    /// Estimates how much kernel memory the maps will take on a host with
    /// `cpus` possible CPUs, in bytes. The estimate decides whether a run is
    /// allowed, before anything is loaded, so it is better too high than too
    /// low.
    pub fn estimated_memory(&self, cpus: u32) -> u64 {
        self.maps.iter().map(|map| map.estimated_memory(cpus)).sum()
    }
}

/// The size we assume for a map's own kernel struct, whatever its kind. It is
/// really a few hundred bytes, and differs between kernels.
const MAP_STRUCT: u64 = 4 << 10;

impl MapDef {
    /// Estimates how much kernel memory this map will take on a host with
    /// `cpus` possible CPUs, in bytes, erring on the high side. The root test
    /// `estimates_at_least_the_map_memory_the_kernel_charges` compares the
    /// estimate with what the kernel charges.
    ///
    /// Hash maps are preallocated: every entry is allocated up front, with a
    /// copy of its value per CPU. Each entry also has a kernel header, counted
    /// here as 64 bytes, and each bucket (one per entry, rounded up to a power
    /// of two) takes 16 bytes. A hash map shared by all CPUs has an extra
    /// entry for each CPU, and a per-CPU array has a pointer for each entry.
    pub fn estimated_memory(&self, cpus: u32) -> u64 {
        let entries = u64::from(self.max_entries);
        let key = u64::from(self.key_size).next_multiple_of(8);
        let value = u64::from(self.value_size).next_multiple_of(8);
        let per_cpu = value * u64::from(cpus);
        let buckets = entries.next_power_of_two() * 16;
        MAP_STRUCT
            + match self.kind {
                MapType::PerCpuHash | MapType::LruPerCpuHash => {
                    entries * (64 + key + per_cpu) + buckets
                }
                MapType::PerCpuArray => entries * (8 + per_cpu),
                MapType::Array => entries * value,
                // The data pages, plus a page each for the consumer and
                // producer positions (counted as 64 KiB, the largest page
                // size, to err high).
                MapType::RingBuf => entries + 2 * (64 << 10),
                MapType::Hash | MapType::LruHash => {
                    (entries + u64::from(cpus)) * (64 + key + value) + buckets
                }
            }
    }
}

/// an eBPF map definition - legacy maps for now, not BTF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapDef {
    /// The map's symbol name. The kernel only keeps its first 15 bytes, and
    /// only allows letters, digits, `_` and `.`.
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
    /// Like `Hash`, but a full map evicts the least recently used keys.
    LruHash,
    /// Like `PerCpuHash`, but a full map evicts the least recently used keys.
    LruPerCpuHash,
}

impl MapType {
    /// The name of this kind of map, as declared in a script if scripts can
    /// declare it.
    pub fn name(self) -> &'static str {
        match self {
            MapType::PerCpuHash => "percpuhash",
            MapType::PerCpuArray => "percpuarray",
            MapType::RingBuf => "ringbuf",
            MapType::Hash => "hash",
            MapType::Array => "array",
            MapType::LruHash => "lruhash",
            MapType::LruPerCpuHash => "percpulruhash",
        }
    }

    /// The map type's number in the kernel's `enum bpf_map_type`.
    pub fn kernel_map_type(self) -> u32 {
        match self {
            MapType::PerCpuHash => 5,
            MapType::PerCpuArray => 6,
            MapType::RingBuf => 27,
            MapType::Hash => 1,
            MapType::Array => 2,
            MapType::LruHash => 9,
            MapType::LruPerCpuHash => 10,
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
        // Hash: 1000 × (64 + 24 + 8 × 4) + 1024 × 16. Array: 1 × (8 + 8 ×
        // 4). And each map's struct.
        assert_eq!(
            object.estimated_memory(4),
            120_000 + 16_384 + 40 + 2 * MAP_STRUCT
        );
    }
}
