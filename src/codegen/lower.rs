//! Lowers a [`TypedScript`] to eBPF programs: one program per probe block, all
//! sharing one set of maps.
//!
//! The generated code is deliberately naive, so that it is easy to read and
//! easy for the verifier to follow:
//!
//! - `r6` holds the context pointer, saved at entry. `r7` points to the
//!   per-CPU scratch buffer, where map keys are built.
//! - An expression leaves its value in `r0`. A binary operator spills its left
//!   side to a stack slot while it evaluates the right side, because helper
//!   calls clobber `r0`-`r5`.
//! - Failed map updates are counted per map in the `errors` map, so a full map
//!   never loses data silently.

mod strings;

use super::insn::{AluOp, BpfHelperFunction, Insn, JmpOp, MapId, Operand, Reg, Size, SwapWidth};
use super::{Callback, CallbackKind, MapDef, MapType, Object, Program, validate};
use crate::ir::{Builder, Label};
use crate::protocol::{Process, Report};
use crate::syntax::ast::{BinaryOp, UnaryOp};
use crate::syntax::diagnostic::{Code, Diagnostic};
use crate::syntax::span::Span;
use crate::types::AttachPoint;
use crate::types::{
    BlockKind, Builtin, BytesFrom, Counter, JOIN_ARG_LEN, JOIN_ARGS, Keep, MAX_LONG_LOOP_PASSES,
    MAX_NESTING, MAX_STR_LEN, MapInfo, MapValue, PairInfo, SeriesValue, StartPart, Type,
    TypedBlock, TypedExpr, TypedExprKind, TypedScript, TypedStmt, all_stmts, operation_is_signed,
    reads_var,
};
use std::time::Duration;

/// How many entries each keyed map holds unless the user says otherwise. Hash
/// maps are preallocated, so this is memory spent up front. See
/// [`Object::estimated_memory`].
pub const DEFAULT_MAP_ENTRIES: u32 = 4096;

/// The largest map key, in bytes. This limits the size of the scratch buffer.
/// The runtime also reads keys through fixed-size arrays of up to this size.
pub const MAX_KEY_SIZE: u32 = 128;

/// Runs with at least this many probes have their programs check whether the
/// run has stopped, so that it can print results before detaching them.
pub const STOP_FLAG_PROBES: usize = 20;

/// The kernel's stack limit for one eBPF program.
const STACK_SIZE: i16 = 512;
/// The stack slot for a u32 key, for array lookups.
const ARRAY_KEY: i16 = -8;
/// The 16-byte stack slot for a map update. It holds the argument of the
/// aggregate, then the value that a new entry starts with.
const UPDATE: i16 = -24;
/// The stack slot that says whether an assignment's key is a new one, for maps
/// that evict entries. An assignment only uses the first 8 bytes at
/// [`UPDATE`], so this uses the rest.
const IS_NEW: i16 = UPDATE + 8;
/// The stack slot of the first temporary value. More of them grow downwards
/// from here.
const TEMPS: i16 = -32;
const MAX_TEMPS: usize = ((STACK_SIZE + TEMPS) / 8 + 1) as usize;
/// Linux 6.8 adds the stack of a `bpf_loop` callback to its program's, each
/// rounded up to a multiple of this, and limits the total to [`STACK_SIZE`].
const STACK_ROUNDING: i64 = 32;

/// How many bytes of stack a function uses if it has at most `temps`
/// temporaries in use at once: the fixed slots above [`TEMPS`], then the
/// temporaries.
fn stack_bytes(temps: usize) -> i64 {
    -i64::from(TEMPS) - 8 + 8 * temps as i64
}

/// A function's stack as the kernel counts it towards its program's total.
fn rounded_stack(temps: usize) -> i64 {
    (stack_bytes(temps) + STACK_ROUNDING - 1) / STACK_ROUNDING * STACK_ROUNDING
}

/// `bpf_map_update_elem` flag: create the entry or replace it.
const BPF_ANY: i32 = 0;
/// `bpf_ringbuf_output` flag: don't wake up the reader. Userspace polls on a
/// timer instead, which saves a wakeup per event on a busy host.
const BPF_RB_NO_WAKEUP: i32 = 1;

/// The size of the ring buffer in bytes. It must be a power-of-two multiple of
/// the page size, which any power of two of at least 64 KiB is for every page
/// size that Linux uses (4, 16 and 64 KiB).
pub const RING_BUFFER_SIZE: u32 = 256 << 10;

/// The size of the header of a ring buffer record: a `u32` kind and a `u32`
/// format index. The arguments of a `printf` follow it, laid out as in
/// [`KeyLayout`].
pub const RECORD_HEADER_SIZE: u32 = 8;
/// The kind of record sent by `printf`. The header holds its format index.
pub const RECORD_PRINTF: u32 = 1;
/// The kind of record sent by `exit()`.
pub const RECORD_EXIT: u32 = 2;
/// Asks userspace to print a map, whose number is in the header instead of a
/// format index. A `u64` follows: how many entries to show, or 0 for all.
pub const RECORD_PRINT: u32 = 3;
/// Asks userspace to clear a map, whose number is in the header instead of a
/// format index. A `u64` follows: 0 to remove everything, [`CLEAR_ZERO`] to
/// set every value to zero, or N to keep the N largest entries.
pub const RECORD_CLEAR: u32 = 4;
/// Asks userspace to divide the values of a map by a `u64`, which follows the
/// header, whenever it shows them from now on. The map's number is in the
/// header instead of a format index.
pub const RECORD_NORMALIZE: u32 = 6;
/// Asks userspace to `printa()` a map, whose number is in the header instead
/// of a format index. A `u64` follows, with the format's index in its low 32
/// bits and the position of the value among the arguments in its high 32 bits.
pub const RECORD_PRINTA: u32 = 7;
/// The value sent with [`RECORD_CLEAR`] for `zero()`.
pub const CLEAR_ZERO: u64 = u64::MAX;
/// Asks userspace to print the open starts of a pair, whose number is in the
/// header instead of a format index.
pub const RECORD_PRINT_OPEN: u32 = 5;

/// A compiled script, with what userspace needs to read its maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    pub object: Object,
    /// The script's maps, in the same order as [`TypedScript::maps`].
    pub maps: Vec<CompiledMap>,
    /// A per-CPU array of error counts: one `u64` per script map for failed
    /// updates, then one for events lost because the ring buffer was full.
    pub errors: MapId,
    /// Every `printf` format, in the order of [`TypedScript::formats`].
    pub formats: Vec<CompiledFormat>,
    /// Every `strftime()` format, as [`TypedScript::time_formats`].
    pub time_formats: Vec<String>,
    /// Every enum's names, as [`TypedScript::enums`].
    pub enums: Vec<crate::types::EnumNames>,
    /// The ring buffer that sends `printf`, `exit()` and other records to
    /// userspace, if any probe in the kernel uses it.
    pub ring: Option<MapId>,
    /// The map that holds the frames of stacks by their hash, if any map has
    /// stacks in its key.
    pub stacks: Option<MapId>,
    /// Whether the frames of user stacks are `bpf_stack_build_id` structs, of
    /// [`BUILD_ID_FRAME_SIZE`] bytes, rather than addresses.
    pub build_ids: bool,
    /// A one-entry array that holds the time when the run started, as returned
    /// by `bpf_ktime_get_ns`. The runtime writes it before attaching anything.
    /// It only exists if a kernel probe uses `elapsed`.
    pub start: Option<MapId>,
    /// A one-entry array that the runtime sets to 1 when the run stops. Every
    /// program checks it first and does nothing once it is set. The maps then
    /// stop changing, so results can be printed before the probes are
    /// detached.
    ///
    /// It only exists for runs with at least [`STOP_FLAG_PROBES`] probes,
    /// because detaching takes the kernel about 50ms for each one.
    pub stopped: Option<MapId>,
    /// The statements of every `BEGIN` block, in order. Userspace runs them
    /// once the probes are attached.
    pub begin: Vec<TypedStmt>,
    /// The statements of every `END` block, in order. Userspace runs them once
    /// the probes have stopped.
    pub end: Vec<TypedStmt>,
    /// The `interval` blocks, which userspace runs on a timer for now.
    pub intervals: Vec<Interval>,
    /// The processes that the probes ignore.
    pub excluded: Vec<Process>,
    /// The script's pairs, in the order of [`TypedScript::pairs`].
    pub pairs: Vec<CompiledPair>,
    /// The one process kernel probes trace, from `-p`.
    pub only: Option<u32>,
}

/// A pair, and the hash map of its open starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPair {
    pub info: PairInfo,
    pub map: MapId,
    pub key: KeyLayout,
    /// The layout of one start: the time as a `u64`, then each kept value.
    pub value: KeyLayout,
}

impl CompiledPair {
    fn new(info: &PairInfo, map: MapId) -> CompiledPair {
        let mut value = vec![Type::U64];
        value.extend(&info.capture_types);
        CompiledPair {
            info: info.clone(),
            map,
            key: KeyLayout::new(&info.key),
            value: KeyLayout::new(&value),
        }
    }

    /// The size in bytes of an entry in the pair's map. Usually that is one
    /// start. For a nested pair it is a `u64` count of open starts, with room
    /// for [`MAX_NESTING`] of them.
    pub fn map_value_size(&self) -> u32 {
        if self.info.nested {
            8 + MAX_NESTING * self.value.size
        } else {
            self.value.size
        }
    }
}

/// The problems counted for each pair in [`Compiled::errors`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairCounter {
    /// A start for a key that was already open. It replaced the earlier one.
    Restarted = 0,
    /// An end with no open start for its key.
    Unmatched = 1,
    /// A start that couldn't be recorded, because the map was full.
    Dropped = 2,
    /// A start for a nested pair that already had [`MAX_NESTING`] open.
    TooDeep = 3,
}

/// How many counters each pair has in [`Compiled::errors`].
pub const PAIR_COUNTERS: u32 = 4;

impl Compiled {
    /// The index in [`Compiled::errors`] of one of a pair's counters.
    pub fn pair_counter_index(&self, pair: usize, counter: PairCounter) -> u32 {
        self.maps.len() as u32 + 1 + PAIR_COUNTERS * pair as u32 + counter as u32
    }
}

// Why a `bpf_loop` callback stopped early. The callback writes this to a flag
// in the program's stack.
const STOP_BREAK: i32 = 1;
const STOP_EXIT: i32 = 2;
const STOP_RETURN: i32 = 3;

/// An `interval` block to run every `period` while the probes are attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interval {
    pub period: Duration,
    pub stmts: Vec<TypedStmt>,
}

impl Compiled {
    /// The object's definition of one of the script's maps.
    pub fn map_def(&self, map: &CompiledMap) -> &MapDef {
        &self.object.maps[map.map.0]
    }

    /// The index in [`Compiled::errors`] of the counter for lost events.
    pub fn lost_events_index(&self) -> u32 {
        self.maps.len() as u32
    }

    /// The index in [`Compiled::errors`] of the counter for loops that reached
    /// their limit on passes.
    pub fn cut_loops_index(&self) -> u32 {
        cut_loops_index(self.maps.len(), self.pairs.len())
    }
}

/// A `printf` format, and the layout of its arguments, which follow the header
/// of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFormat {
    pub text: String,
    pub args: KeyLayout,
    /// See [`crate::types::FormatInfo::report`].
    pub report: Option<Report>,
}

/// One of the script's maps, and how to decode its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledMap {
    pub info: MapInfo,
    pub map: MapId,
    /// The layout of the key as written in the script. The kernel's key for a
    /// histogram also has the bucket after it: see
    /// [`CompiledMap::kernel_key_size`].
    pub key: KeyLayout,
    /// For a map that evicts entries, the index in [`Compiled::errors`] of a
    /// counter for the keys added by probes, less the ones they deleted. The
    /// kernel doesn't report evictions, but if this is more than the number of
    /// keys in the map, some were evicted.
    pub stored: Option<u32>,
}

impl CompiledMap {
    /// See [`MapValue::has_buckets`].
    pub fn has_buckets(&self) -> bool {
        self.info.value.has_buckets()
    }

    /// Whether the map holds assigned values, which all CPUs share, rather
    /// than aggregates, which are kept separately for each CPU.
    pub fn is_shared(&self) -> bool {
        self.info.value.is_assigned()
    }

    /// Whether the map evicts entries when it is full.
    pub fn is_lru(&self) -> bool {
        self.info.declared.is_some_and(|(kind, _)| kind.is_lru())
    }

    /// Whether the size of the values differs from map to map, which it does
    /// for strings and tuples. aya's typed maps can't read these, so the
    /// runtime uses `bpf(2)` directly. In the kernel, an update builds the
    /// value in scratch after the key.
    pub fn is_raw(&self) -> bool {
        matches!(self.info.value, MapValue::Str { .. } | MapValue::Tuple(_))
    }

    /// The layout of the map's tuples, if it holds tuples.
    pub fn tuple_layout(&self) -> Option<KeyLayout> {
        match self.info.value {
            MapValue::Tuple(elements) => Some(KeyLayout::new(elements)),
            _ => None,
        }
    }

    /// Whether the map is a one-entry array. Maps with no key are, except for
    /// histograms and series, whose kernel keys have a bucket.
    pub fn is_array(&self) -> bool {
        self.key.size == 0 && !self.has_buckets()
    }

    /// The size of the kernel's key: the script's key, plus a `u64` bucket
    /// index for a histogram or series.
    pub fn kernel_key_size(&self) -> u32 {
        self.key.size + if self.has_buckets() { 8 } else { 0 }
    }
}

/// Returns the histogram bucket for a value: 0 for negative values, 1 for
/// zero, and `k` for values from `2^(k-2)` up to but not including `2^(k-1)`.
/// So bucket 2 holds 1, bucket 3 holds 2 and 3, bucket 4 holds 4 to 7, and 65
/// is the last bucket.
pub fn hist_bucket(value: u64, signed: bool) -> u32 {
    if signed && (value as i64) < 0 {
        0
    } else if value == 0 {
        1
    } else {
        2 + value.ilog2()
    }
}

/// The position of each part of a map's key, or of each `printf` argument,
/// within its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLayout {
    /// Each key part's type and byte offset.
    pub fields: Vec<(Type, u32)>,
    pub size: u32,
}

impl KeyLayout {
    /// Lays out the parts of `key` in order. The size of every part is a
    /// multiple of 8 bytes, so integers stay aligned and there is no padding
    /// between parts.
    pub fn new(key: &[Type]) -> KeyLayout {
        let mut fields = Vec::new();
        let mut size = 0;
        for &ty in key {
            fields.push((ty, size));
            size += ty.size();
        }
        KeyLayout { fields, size }
    }
}

/// The size in bytes of one CPU's value in a map.
///
/// - `count()` and `sum()` keep a `u64`.
/// - `min()` and `max()` keep the value and a flag that says whether it is
///   set. The flag is needed because a per-CPU entry created on one CPU reads
///   as zero on the others.
/// - `avg()` keeps the sum and the count.
/// - `tseries()` keeps the value and the time of its last update, from
///   `bpf_ktime_get_ns`, which is never 0.
pub fn value_size(value: MapValue) -> u32 {
    match value {
        MapValue::Count
        | MapValue::Sum { .. }
        | MapValue::Hist { .. }
        | MapValue::Lhist { .. }
        | MapValue::Llhist { .. }
        | MapValue::Value { .. } => 8,
        MapValue::Str { len } => (len as u32).next_multiple_of(8),
        MapValue::Tuple(elements) => Type::Tuple(elements).size(),
        MapValue::Min { .. }
        | MapValue::Max { .. }
        | MapValue::Avg { .. }
        | MapValue::Stats { .. }
        | MapValue::Tseries { .. } => 16,
    }
}

/// The most processes that [`compile`] can leave out of a trace. Each costs
/// one comparison at the start of every probe.
pub const MAX_EXCLUDED: usize = 16;

/// A PID namespace, identified by the device and inode of `/proc/self/ns/pid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidNamespace {
    pub dev: u64,
    pub ino: u64,
}

/// Compiles `script` into an [`Object`] ready for the ELF builder. Each keyed
/// map holds up to `map_entries` entries. Probes do nothing in the processes
/// listed in `exclude`, whose IDs are kernel tgids, which userspace calls
/// process IDs. With `only`, they do nothing in any other process.
pub fn compile(
    script: &TypedScript,
    map_entries: u32,
    exclude: &[Process],
    only: Option<u32>,
) -> Result<Compiled, Diagnostic> {
    compile_in(script, map_entries, exclude, only, None, false)
}

/// Like [`compile`], but with options for containers and for stacks.
///
/// If `namespace` is given, the process IDs in `exclude` and `only` are from
/// that PID namespace rather than the root one.
///
/// With `build_ids`, user stacks record each frame as a build ID and an offset
/// in the file. Stacks can then be named after their process has exited, at
/// the cost of four times the memory and a build ID lookup for every frame.
pub fn compile_in(
    script: &TypedScript,
    map_entries: u32,
    exclude: &[Process],
    only: Option<u32>,
    namespace: Option<PidNamespace>,
    build_ids: bool,
) -> Result<Compiled, Diagnostic> {
    assert!(map_entries > 0, "maps need at least one entry");
    assert!(
        exclude.len() <= MAX_EXCLUDED,
        "too many processes to exclude"
    );
    let excluded_pids: Vec<u32> = exclude.iter().map(|p| p.pid).collect();
    let mut maps: Vec<CompiledMap> = Vec::new();
    let mut defs = Vec::new();
    // In the errors map, the counts of keys in maps that evict entries come
    // last.
    let first_stored = cut_loops_index(script.maps.len(), script.pairs.len()) + 1;
    for (index, info) in script.maps.iter().enumerate() {
        let mut key = KeyLayout::new(&info.key);
        let raw = matches!(info.value, MapValue::Str { .. } | MapValue::Tuple(_));
        if info.key.is_empty() && (info.deleted || raw) && !info.value.has_buckets() {
            // Use a one-entry hash with a key of 8 zero bytes. A delete then
            // empties it on every CPU. Strings and tuples also use this,
            // because they are read through `bpf(2)`, like those in maps with
            // keys, which doesn't work for an array.
            key.size = 8;
        }
        let map = CompiledMap {
            info: info.clone(),
            map: MapId(index),
            key,
            stored: info
                .declared
                .is_some_and(|(kind, _)| kind.is_lru())
                .then_some(first_stored + index as u32),
        };
        let key_size = map.kernel_key_size();
        if key_size > MAX_KEY_SIZE {
            let note = if map.has_buckets() {
                "integers take 8 bytes, `comm` takes 16, and the bucket of a histogram or series takes 8"
            } else {
                "integers take 8 bytes and `comm` takes 16"
            };
            return Err(Diagnostic::new(
                Code::MapKeyTooLarge,
                info.span,
                format!(
                    "the key of `{}` takes {key_size} bytes, over the limit of {MAX_KEY_SIZE}",
                    info.display_name(),
                ),
            )
            .with_note(note));
        }
        let value_size = value_size(info.value);
        let (array, hash) = match (map.is_shared(), map.is_lru()) {
            (true, false) => (MapType::Array, MapType::Hash),
            (true, true) => (MapType::Array, MapType::LruHash),
            (false, false) => (MapType::PerCpuArray, MapType::PerCpuHash),
            (false, true) => (MapType::PerCpuArray, MapType::LruPerCpuHash),
        };
        defs.push(if map.is_array() {
            MapDef {
                name: format!("m{index}"),
                kind: array,
                key_size: 4,
                value_size,
                max_entries: 1,
            }
        } else {
            MapDef {
                name: format!("m{index}"),
                kind: hash,
                key_size,
                value_size,
                max_entries: info.declared.map_or(map_entries, |(_, entries)| entries),
            }
        });
        maps.push(map);
    }

    check_map_loops(script, &maps, &defs)?;

    let errors = MapId(defs.len());
    defs.push(MapDef {
        name: "errors".to_string(),
        kind: MapType::PerCpuArray,
        key_size: 4,
        value_size: 8,
        max_entries: maps
            .iter()
            .filter_map(|m| m.stored)
            .max()
            .map_or(first_stored, |last| last + 1),
    });

    let mut pairs = Vec::new();
    for (index, info) in script.pairs.iter().enumerate() {
        let key = KeyLayout::new(&info.key);
        if key.size > MAX_KEY_SIZE {
            return Err(Diagnostic::new(
                Code::MapKeyTooLarge,
                info.span,
                format!(
                    "the key of pair `{}` takes {} bytes, over the limit of {MAX_KEY_SIZE}",
                    info.name, key.size
                ),
            ));
        }
        defs.push(MapDef {
            name: format!("pair{index}"),
            kind: MapType::Hash,
            key_size: key.size,
            value_size: CompiledPair::new(info, MapId(0)).map_value_size(),
            max_entries: map_entries,
        });
        pairs.push(CompiledPair::new(info, MapId(defs.len() - 1)));
    }

    let formats: Vec<CompiledFormat> = script
        .formats
        .iter()
        .map(|f| CompiledFormat {
            text: f.text.clone(),
            args: KeyLayout::new(&f.args),
            report: f.report.clone(),
        })
        .collect();
    let kernel_blocks = || script.blocks.iter().filter(|b| b.kind == BlockKind::Probe);
    let sends_events = kernel_blocks()
        .flat_map(|b| all_stmts(&b.stmts))
        .any(|stmt| {
            matches!(
                stmt,
                TypedStmt::Printf { .. }
                    | TypedStmt::Exit { .. }
                    | TypedStmt::Print { .. }
                    | TypedStmt::PrintOpen { .. }
                    | TypedStmt::Clear { .. }
                    | TypedStmt::Normalize { .. }
                    | TypedStmt::Printa { .. }
            )
        });
    let prints = kernel_blocks()
        .flat_map(|b| all_stmts(&b.stmts))
        .any(|stmt| {
            matches!(
                stmt,
                TypedStmt::Print { .. }
                    | TypedStmt::Clear { .. }
                    | TypedStmt::Normalize { .. }
                    | TypedStmt::Printa { .. }
            )
        });
    let ring = sends_events.then(|| {
        defs.push(MapDef {
            name: "events".to_string(),
            kind: MapType::RingBuf,
            key_size: 0,
            value_size: 0,
            max_entries: RING_BUFFER_SIZE,
        });
        MapId(defs.len() - 1)
    });

    let mut uses_elapsed = false;
    for block in kernel_blocks() {
        crate::types::visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |e| {
            uses_elapsed |= e.kind == TypedExprKind::Builtin(Builtin::Elapsed);
        });
    }
    let start = uses_elapsed.then(|| {
        defs.push(MapDef {
            name: "start".to_string(),
            kind: MapType::Array,
            key_size: 4,
            value_size: 8,
            max_entries: 1,
        });
        MapId(defs.len() - 1)
    });
    let probes: usize = kernel_blocks().map(|b| b.attach.len()).sum();
    let stopped = (probes >= STOP_FLAG_PROBES).then(|| {
        defs.push(MapDef {
            name: "stopped".to_string(),
            kind: MapType::Array,
            key_size: 4,
            value_size: 8,
            max_entries: 1,
        });
        MapId(defs.len() - 1)
    });
    let uses_stacks = script
        .maps
        .iter()
        .flat_map(|m| &m.key)
        .chain(script.pairs.iter().flat_map(|p| &p.capture_types))
        .any(|t| matches!(t, Type::Stack { .. }));
    let build_ids = build_ids
        && script
            .maps
            .iter()
            .flat_map(|m| &m.key)
            .chain(script.pairs.iter().flat_map(|p| &p.capture_types))
            .any(|t| matches!(t, Type::Stack { user: true, .. }));
    // Values are sized for user stacks. Kernel stacks use the start of one.
    let stack_size = MAX_STACK_DEPTH * if build_ids { BUILD_ID_FRAME_SIZE } else { 8 };
    let stacks = uses_stacks.then(|| {
        defs.push(MapDef {
            name: "stacks".to_string(),
            kind: MapType::Hash,
            key_size: 8,
            value_size: stack_size,
            // Room for as many stacks as the largest map with stacks in its
            // key can hold.
            max_entries: script
                .maps
                .iter()
                .filter(|m| m.key.iter().any(|t| matches!(t, Type::Stack { .. })))
                .filter_map(|m| m.declared)
                .map(|(_, entries)| entries)
                .fold(map_entries, u32::max),
        });
        MapId(defs.len() - 1)
    });

    let scratch = MapId(defs.len());
    let largest_record = formats
        .iter()
        .map(|f| RECORD_HEADER_SIZE + f.args.size)
        .max()
        .unwrap_or(RECORD_HEADER_SIZE)
        .max(if prints { RECORD_HEADER_SIZE + 8 } else { 0 });
    // The start of scratch is used to build keys and records, and the scratch
    // variables come after it. This part must be large enough for:
    //
    // - keys, each followed by its value when updating a map of strings or
    //   tuples
    // - tuples that are written out to assign to a variable, before they are
    //   copied there
    // - strings calculated from the variable that they are assigned to
    let vars_base = maps
        .iter()
        .map(|m| {
            m.kernel_key_size()
                + if m.is_raw() {
                    value_size(m.info.value)
                } else {
                    0
                }
        })
        .chain(pairs.iter().map(|p| p.key.size))
        .chain(kernel_blocks().flat_map(|b| {
            b.var_types
                .iter()
                .filter(|t| matches!(t, Type::Tuple(_)))
                .map(|t| t.size())
        }))
        .chain(
            kernel_blocks()
                .flat_map(|b| all_stmts(&b.stmts))
                .filter_map(|stmt| match stmt {
                    TypedStmt::Let { var, value, .. } if reads_var(value, *var) => {
                        Some(value.ty.size())
                    }
                    _ => None,
                }),
        )
        .max()
        .unwrap_or(0)
        .max(largest_record)
        .next_multiple_of(8);
    // After the variables comes space for string comparisons to copy their
    // operands to. Each level of nested comparisons has two areas.
    let strings_base = vars_base
        + kernel_blocks()
            .map(|b| b.vars.iter().sum::<u32>())
            .max()
            .unwrap_or(0);
    let mut compare_depth = 0;
    for block in kernel_blocks() {
        let depth = block_compare_depth(block);
        if depth > MAX_COMPARE_DEPTH {
            return Err(Diagnostic::new(
                Code::ExpressionTooComplex,
                block.span,
                format!(
                    "string functions and comparisons are nested {depth} deep, over the limit of {MAX_COMPARE_DEPTH}"
                ),
            ));
        }
        compare_depth = compare_depth.max(depth);
    }
    // Next is the space where the frames of a stack are read.
    let mut string_area = COMPARE_AREA;
    for block in kernel_blocks() {
        crate::types::visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |e| {
            if strings::finds_variable(e) {
                string_area = strings::SEARCH_AREA;
            }
        });
    }
    let stack_base = strings_base + compare_depth * string_area;
    // The key of a map read comes after that. It needs its own space because
    // maps can be read while keys and records are being built.
    let lookup_base = stack_base + if uses_stacks { stack_size } else { 0 };
    // That space must fit the key of any map that a probe reads (which can
    // only be a shared map) or checks with `has_key()`, and of any pair whose
    // open starts are read by a probe.
    let mut looked_in = vec![false; maps.len()];
    let mut starts_read = vec![false; pairs.len()];
    for block in &script.blocks {
        crate::types::visit_exprs(
            &block.stmts,
            block.predicate.as_ref(),
            &mut |e| match &e.kind {
                TypedExprKind::HasKey { map, .. } => looked_in[map.0] = true,
                TypedExprKind::OpenStart { pair, .. } => starts_read[*pair] = true,
                _ => {}
            },
        );
    }
    let lookup_size = maps
        .iter()
        .zip(&looked_in)
        .filter(|(m, looked)| m.is_shared() || **looked)
        .map(|(m, _)| m.key.size)
        .chain(
            pairs
                .iter()
                .zip(&starts_read)
                .filter(|(_, read)| **read)
                .map(|(p, _)| p.key.size),
        )
        .max()
        .unwrap_or(0);
    // A read inside the key of another read builds its own key in the next
    // area.
    let mut read_depth = 0;
    for block in kernel_blocks() {
        let depth = block_read_depth(block);
        if depth > MAX_READ_DEPTH {
            return Err(Diagnostic::new(
                Code::ExpressionTooComplex,
                block.span,
                format!("map reads are nested {depth} deep, over the limit of {MAX_READ_DEPTH}"),
            ));
        }
        read_depth = read_depth.max(depth);
    }
    // The start time and kept values of a pair are built at the end of
    // scratch.
    let pair_base = lookup_base + lookup_size * read_depth.max(1);
    // The start of a nested pair also needs room to build an empty stack.
    let pair_size = pairs
        .iter()
        .map(|p| p.value.size + if p.info.nested { p.map_value_size() } else { 0 })
        .max()
        .unwrap_or(0);
    let scratch_size = pair_base + pair_size;
    defs.push(MapDef {
        name: "scratch".to_string(),
        kind: MapType::PerCpuArray,
        key_size: 4,
        value_size: scratch_size,
        max_entries: 1,
    });

    let programs = kernel_blocks()
        .enumerate()
        .map(|(index, block)| {
            let mut vars = Vec::new();
            let mut off = vars_base;
            for size in &block.vars {
                vars.push(off as i16);
                off += size;
            }
            Lower {
                b: Builder::new(block.span),
                vars,
                var_types: &block.var_types,
                var_sizes: &block.vars,
                strings_base: strings_base as i16,
                string_area: string_area as i16,
                compare_level: 0,
                maps: &maps,
                errors,
                lost_events_index: maps.len() as i32,
                formats: &formats,
                ring,
                stacks,
                build_ids,
                image: script.image.as_ref(),
                start,
                stopped,
                stack_base: stack_base as i16,
                lookup_base: lookup_base as i16,
                lookup_size: lookup_size as i16,
                read_level: 0,
                pair_base: pair_base as i16,
                pairs: &pairs,
                scratch,
                iterator: matches!(block.attach.as_slice(), [AttachPoint::Iter { .. }, ..]),
                exclude: &excluded_pids,
                only,
                namespace,
                temps: 0,
                most_temps: 0,
                callback_temps: 0,
                breaks: Vec::new(),
                continues: Vec::new(),
                returns: Vec::new(),
                callbacks: Vec::new(),
                cut_loops_index: cut_loops_index(maps.len(), pairs.len()),
            }
            .block(index, block)
        })
        .collect::<Result<_, _>>()?;
    let userspace = |kind| {
        script
            .blocks
            .iter()
            .filter(|b| b.kind == kind)
            .flat_map(|b| b.stmts.iter().cloned())
            .collect()
    };

    let object = Object {
        programs,
        maps: defs,
    };
    // `runtime::load` checks every object before loading it. Debug builds also
    // check it here, so that every test that compiles a script runs the check,
    // even without root.
    if cfg!(debug_assertions)
        && let Err(violation) = validate::object(&object)
    {
        panic!("{violation}");
    }

    Ok(Compiled {
        object,
        maps,
        errors,
        formats,
        time_formats: script.time_formats.clone(),
        enums: script.enums.clone(),
        ring,
        stacks,
        build_ids,
        start,
        stopped,
        begin: userspace(BlockKind::Begin),
        end: userspace(BlockKind::End),
        intervals: script
            .blocks
            .iter()
            .filter_map(|b| match b.kind {
                BlockKind::Interval { period } => Some(Interval {
                    period,
                    stmts: b.stmts.clone(),
                }),
                _ => None,
            })
            .collect(),
        excluded: exclude.to_vec(),
        only,
        pairs,
    })
}

// Refuses a loop in a probe through a map that can hold more entries than such
// a loop can go through.
fn check_map_loops(
    script: &TypedScript,
    maps: &[CompiledMap],
    defs: &[MapDef],
) -> Result<(), Diagnostic> {
    let kernel_blocks = script.blocks.iter().filter(|b| b.kind == BlockKind::Probe);
    for stmt in kernel_blocks.flat_map(|b| all_stmts(&b.stmts)) {
        let TypedStmt::MapLoop { map, span, .. } = stmt else {
            continue;
        };
        let entries = defs[maps[map.0].map.0].max_entries;
        if u64::from(entries) <= MAX_LONG_LOOP_PASSES {
            continue;
        }
        let name = maps[map.0].info.display_name();
        let error = Diagnostic::new(
            Code::Unsupported,
            *span,
            format!(
                "`{name}` can hold {entries} entries, but a loop in a probe goes through at most {MAX_LONG_LOOP_PASSES}"
            ),
        );
        return Err(error
            .with_note(format!(
                "give the map less room, as in `let {name} = hash({MAX_LONG_LOOP_PASSES});`"
            ))
            .with_note("or loop in an `interval` or `END` block, which has no such limit"));
    }
    Ok(())
}

// The index in the errors map of the counter for loops that reached their
// limit on passes. Before it come a counter for each map, the one for lost
// events, and those of each pair.
fn cut_loops_index(maps: usize, pairs: usize) -> u32 {
    maps as u32 + 1 + PAIR_COUNTERS * pairs as u32
}

/// The most frames that a stack keeps, which is the kernel's default for
/// `kernel.perf_event_max_stack`.
pub const MAX_STACK_DEPTH: u32 = 127;

/// `bpf_get_stack` flag: get the user stack rather than the kernel's.
const BPF_F_USER_STACK: i32 = 1 << 8;

/// `bpf_get_stack` flag, used with [`BPF_F_USER_STACK`]: return each frame as
/// a `struct bpf_stack_build_id` rather than an address.
const BPF_F_USER_BUILD_ID: i32 = 1 << 11;

/// The size of a `struct bpf_stack_build_id`. It has a status, a 20-byte build
/// ID, and a file offset, or an address if the build ID couldn't be read.
pub const BUILD_ID_FRAME_SIZE: u32 = 32;

/// `bpf_map_update_elem` flag: fail if the key already exists.
const BPF_NOEXIST: i32 = 1;

/// The multiplier of the stack hash: 2^64 divided by the golden ratio.
const STACK_HASH_MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;

/// How deeply string comparisons and functions can nest.
const MAX_COMPARE_DEPTH: u32 = 4;

/// How deeply map reads can be nested in a probe, with one inside the key of
/// another.
const MAX_READ_DEPTH: u32 = 4;

// Returns how deeply map reads are nested in a block: 1 for `@a[tid]`, 2 for
// `@a[@b[tid]]`.
fn block_read_depth(block: &TypedBlock) -> u32 {
    fn depth(expr: &TypedExpr) -> u32 {
        let inner = crate::types::children(expr)
            .into_iter()
            .map(depth)
            .max()
            .unwrap_or(0);
        match expr.kind {
            TypedExprKind::MapRead { .. }
            | TypedExprKind::HasKey { .. }
            | TypedExprKind::OpenStart { .. } => inner + 1,
            _ => inner,
        }
    }
    let mut deepest = 0;
    crate::types::visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |e| {
        deepest = deepest.max(depth(e))
    });
    deepest
}
/// The size of the scratch space for one level of string comparisons, which
/// holds two operands of the longest string.
const COMPARE_AREA: u32 = 2 * MAX_STR_LEN as u32;

// Where one side of a string comparison is.
enum StringOperand {
    // The words of a literal, including its NUL and padding.
    Literal(Vec<u64>),
    // A string at `off` in scratch, with `len` bytes of space.
    Scratch { off: i16, len: u32 },
}

// One word of an operand of a string comparison.
#[derive(Clone, Copy)]
enum Word {
    Const(u64),
    At(i16),
}

impl StringOperand {
    fn words(&self) -> usize {
        match self {
            StringOperand::Literal(words) => words.len(),
            StringOperand::Scratch { len, .. } => len.div_ceil(8) as usize,
        }
    }

    fn word(&self, index: usize) -> Word {
        match self {
            StringOperand::Literal(words) => Word::Const(words[index]),
            StringOperand::Scratch { off, .. } => Word::At(off + 8 * index as i16),
        }
    }
}

// The load size for an integer of `bytes` bytes, which is 1, 2, 4 or 8.
fn size_of_bytes(bytes: u32) -> Size {
    match bytes {
        8 => Size::U64,
        4 => Size::U32,
        2 => Size::U16,
        _ => Size::U8,
    }
}

// The bytes of a literal as little-endian words that cover `len` bytes,
// including its NUL and zero padding.
fn literal_words(bytes: &[u8], len: u32) -> Vec<u64> {
    let mut padded = bytes.to_vec();
    padded.resize(len.next_multiple_of(8) as usize, 0);
    padded
        .chunks(8)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()))
        .collect()
}

// Returns how deeply string comparisons are nested in a block: 0 if there are
// none, 1 if no comparison has another one in its operands, and so on.
fn block_compare_depth(block: &TypedBlock) -> u32 {
    fn depth(expr: &TypedExpr) -> u32 {
        let inner = crate::types::children(expr)
            .into_iter()
            .map(depth)
            .max()
            .unwrap_or(0);
        inner + u32::from(uses_string_area(expr))
    }
    let mut deepest = 0;
    crate::types::visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |e| {
        deepest = deepest.max(depth(e))
    });
    deepest
}

// Whether evaluating an expression copies strings into an area of its own.
fn uses_string_area(expr: &TypedExpr) -> bool {
    match &expr.kind {
        TypedExprKind::Binary { lhs, .. } => !lhs.ty.is_int(),
        TypedExprKind::StrNcmp { .. }
        | TypedExprKind::StrLen(_)
        | TypedExprKind::StrConcat { .. }
        | TypedExprKind::StrSearch { .. } => true,
        _ => false,
    }
}

struct Lower<'a> {
    b: Builder,
    // The position in scratch of each of the block's variables.
    vars: Vec<i16>,
    var_types: &'a [Type],
    // The size in bytes of each variable.
    var_sizes: &'a [u32],
    // Where string comparisons copy their operands, and how many
    // comparisons are under way, one inside another.
    strings_base: i16,
    compare_level: i16,
    // The size of the space for each level of string comparisons.
    string_area: i16,
    maps: &'a [CompiledMap],
    errors: MapId,
    lost_events_index: i32,
    formats: &'a [CompiledFormat],
    ring: Option<MapId>,
    stacks: Option<MapId>,
    // Whether user stacks are read with `BPF_F_USER_BUILD_ID`.
    build_ids: bool,
    // Identifies the program run by the process. It is stored after the
    // process ID.
    image: Option<&'a TypedExpr>,
    start: Option<MapId>,
    stopped: Option<MapId>,
    // Where in scratch the frames of a stack are read.
    stack_base: i16,
    // Where the key of a map read is built, in scratch, and how much room
    // one takes. A read in a read's key uses the next area.
    lookup_base: i16,
    lookup_size: i16,
    // How many map reads are under way, one inside another's key.
    read_level: i16,
    // Where in scratch the start time and kept values of a pair are built.
    pair_base: i16,
    pairs: &'a [CompiledPair],
    scratch: MapId,
    // Whether the block is for an iterator.
    iterator: bool,
    // The processes in which the program does nothing.
    exclude: &'a [u32],
    // The only process to trace, if `-p` was given.
    only: Option<u32>,
    // The PID namespace of `exclude` and `only`, if it isn't the root one.
    namespace: Option<PidNamespace>,
    // How many temporary stack slots are in use.
    temps: usize,
    // The most temporary slots that have been in use at once in the function
    // being lowered.
    most_temps: usize,
    // The most temporary slots in use at once in any callback lowered so far.
    callback_temps: usize,
    // Where `break` jumps to in each of the loops around the code being
    // lowered, and whether any `break` does.
    breaks: Vec<(Label, bool)>,
    // Where `continue` jumps to in each of those loops, and whether any
    // `continue` does.
    continues: Vec<(Label, bool)>,
    // Where `return` jumps to, which is the end of the block or pair handler
    // being lowered, and whether any `return` does.
    returns: Vec<(Label, bool)>,
    // The index in the errors map of the counter for loops that reached their
    // limit on passes.
    cut_loops_index: u32,
    // The functions `bpf_loop` calls, lowered so far.
    callbacks: Vec<Callback>,
}

// What the callback of a loop is called for.
#[derive(Clone, Copy)]
enum Each<'a> {
    /// A pass of a counted loop.
    Pass(&'a Counter),
    /// An entry of a map, put in the variables `keys` and `value`.
    Entry {
        map: &'a CompiledMap,
        keys: &'a [usize],
        value: usize,
    },
}

impl Lower<'_> {
    fn block(mut self, index: usize, block: &TypedBlock) -> Result<Program, Diagnostic> {
        let exit = self.b.label();
        self.mov(Reg::R6, Operand::Reg(Reg::R1));

        // Do nothing if the run has stopped.
        if let Some(stopped) = self.stopped {
            self.lookup_array(stopped, 0);
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), exit);
            self.load_u64(Reg::R1, Reg::R0, 0);
            self.b.jump_if(JmpOp::Ne, Reg::R1, Operand::Imm(0), exit);
        }

        if let [
            AttachPoint::Iter {
                object, task, tgid, ..
            },
        ] = block.attach.as_slice()
        {
            self.next_object(*object, *task, *tgid, block.span, exit)?;
        // Leave out excluded processes before doing anything else. Process IDs
        // are at most 2^22, so they fit in an immediate.
        } else if !self.exclude.is_empty() || self.only.is_some() {
            let outside = self.b.label();
            let compared = self.b.label();
            match self.namespace {
                None => {
                    self.b
                        .emit(Insn::Call(BpfHelperFunction::GetCurrentPidTgid));
                    self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
                }
                // Get the process's ID in that namespace. This fails for a
                // process that isn't in it. Such a process is never left out,
                // and is never the only one to trace.
                Some(namespace) => {
                    self.b.emit(Insn::LoadImm64 {
                        dst: Reg::R1,
                        imm: namespace.dev,
                    });
                    self.b.emit(Insn::LoadImm64 {
                        dst: Reg::R2,
                        imm: namespace.ino,
                    });
                    self.mov(Reg::R3, Operand::Reg(Reg::R10));
                    self.alu(AluOp::Add, Reg::R3, Operand::Imm(UPDATE.into()));
                    self.mov(Reg::R4, Operand::Imm(8));
                    self.b
                        .emit(Insn::Call(BpfHelperFunction::GetNsCurrentPidTgid));
                    self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), outside);
                    // struct bpf_pidns_info { u32 pid; u32 tgid; }
                    self.b.emit(Insn::Load {
                        size: Size::U32,
                        dst: Reg::R0,
                        src: Reg::R10,
                        off: UPDATE + 4,
                    });
                }
            }
            for &pid in self.exclude {
                let pid = i32::try_from(pid).expect("process IDs are under 2^22");
                self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(pid), exit);
            }
            if let Some(pid) = self.only {
                let pid = i32::try_from(pid).expect("process IDs are under 2^22");
                self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(pid), exit);
            }
            if self.namespace.is_some() {
                self.b.jump(compared);
                self.b.bind(outside);
                if self.only.is_some() {
                    self.b.jump(exit);
                }
            }
            self.b.bind(compared);
        }

        let maps = self.maps;
        // Reading a map that has a key builds the key in scratch.
        let mut reads_keyed_map = false;
        crate::types::visit_exprs(
            &block.stmts,
            block.predicate.as_ref(),
            &mut |e| match &e.kind {
                TypedExprKind::MapRead { map, .. } | TypedExprKind::HasKey { map, .. } => {
                    reads_keyed_map |= !maps[map.0].is_array();
                }
                TypedExprKind::OpenStart { .. } => reads_keyed_map = true,
                _ => {}
            },
        );
        let uses_scratch = block_compare_depth(block) > 0
            || reads_keyed_map
            || all_stmts(&block.stmts).iter().any(|stmt| match stmt {
                TypedStmt::Update { map, .. } => !maps[map.0].is_array(),
                // Their statements are in the list too.
                TypedStmt::If { .. }
                | TypedStmt::Loop { counter: None, .. }
                | TypedStmt::Pass { .. } => false,
                TypedStmt::Break { .. } | TypedStmt::Continue { .. } | TypedStmt::Return { .. } => {
                    false
                }
                // The counter is a variable.
                TypedStmt::Loop {
                    counter: Some(_), ..
                } => true,
                TypedStmt::MapLoop { .. }
                | TypedStmt::Printf { .. }
                | TypedStmt::Exit { .. }
                | TypedStmt::Let { .. }
                | TypedStmt::Delete { .. }
                | TypedStmt::PairStart { .. }
                | TypedStmt::PairEnd { .. }
                | TypedStmt::Print { .. }
                | TypedStmt::PrintOpen { .. }
                | TypedStmt::Clear { .. }
                | TypedStmt::Normalize { .. }
                | TypedStmt::Printa { .. } => true,
            });
        if uses_scratch {
            self.lookup_array(self.scratch, 0);
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), exit);
            self.mov(Reg::R7, Operand::Reg(Reg::R0));
        }

        if let Some(predicate) = &block.predicate {
            self.expr(predicate)?;
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), exit);
        }

        self.returns.push((exit, false));
        self.stmts(&block.stmts, exit)?;
        self.returns.pop();

        self.b.set_span(block.span);
        self.b.bind(exit);
        self.mov(Reg::R0, Operand::Imm(0));
        self.finish_block(index, block)
    }

    // Starts an iterator's program. It returns at the end of the iteration,
    // when the object is null, and for objects that belong to a process other
    // than the one to trace. The program always runs in scry's own process, so
    // the current process can't be used for this.
    fn next_object(
        &mut self,
        object: u32,
        task: u32,
        tgid: u32,
        span: Span,
        exit: Label,
    ) -> Result<(), Diagnostic> {
        self.load_u64(Reg::R1, Reg::R6, object as i16);
        self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), exit);
        // Write one byte of output for each object. Reading N bytes from the
        // iterator then goes through at most N objects, whereas without any
        // output, one read goes through up to a million.
        //
        // The output goes to a `seq_file`. The context starts with a pointer
        // to a `struct bpf_iter_meta`, which starts with a pointer to that
        // `seq_file`.
        self.b.emit(Insn::StoreImm {
            size: Size::U64,
            dst: Reg::R10,
            off: UPDATE,
            imm: 0,
        });
        self.load_u64(Reg::R1, Reg::R6, 0);
        self.load_u64(Reg::R1, Reg::R1, 0);
        self.mov(Reg::R2, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(UPDATE.into()));
        self.mov(Reg::R3, Operand::Imm(1));
        self.b.emit(Insn::Call(BpfHelperFunction::SeqWrite));
        let Some(only) = self.only else {
            return Ok(());
        };
        if self.namespace.is_some() {
            return Err(Diagnostic::new(
                Code::Unsupported,
                span,
                "`iter` probes can't be limited to one process, with -p or -c, in a container with its own process IDs",
            ));
        }
        self.load_u64(Reg::R3, Reg::R6, task as i16);
        self.b.jump_if(JmpOp::Eq, Reg::R3, Operand::Imm(0), exit);
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(tgid as i32));
        self.mov(Reg::R1, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(UPDATE.into()));
        self.mov(Reg::R2, Operand::Imm(4));
        self.b.emit(Insn::Call(BpfHelperFunction::ProbeReadKernel));
        self.b.emit(Insn::Load {
            size: Size::U32,
            dst: Reg::R0,
            src: Reg::R10,
            off: UPDATE,
        });
        let only = i32::try_from(only).expect("process IDs are under 2^22");
        self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(only), exit);
        Ok(())
    }

    // Lowers statements until one that always leaves, such as `exit()` or
    // `break`. Returns whether there was one, in which case nothing after it
    // can be reached.
    fn stmts(&mut self, stmts: &[TypedStmt], exit: Label) -> Result<bool, Diagnostic> {
        let maps = self.maps;
        for stmt in stmts {
            match stmt {
                TypedStmt::Break { span }
                | TypedStmt::Continue { span }
                | TypedStmt::Return { span } => {
                    let previous = self.b.set_span(*span);
                    let targets = match stmt {
                        TypedStmt::Break { .. } => &mut self.breaks,
                        TypedStmt::Continue { .. } => &mut self.continues,
                        _ => &mut self.returns,
                    };
                    let (target, used) = targets
                        .last_mut()
                        .expect("the parser keeps `break` and `continue` in loops");
                    *used = true;
                    let target = *target;
                    self.b.jump(target);
                    self.b.set_span(previous);
                    return Ok(true);
                }
                TypedStmt::Pass { body, .. } => {
                    // A pass of an unrolled loop. A `continue` jumps past the
                    // rest of it.
                    let end = self.b.label();
                    self.continues.push((end, false));
                    let ended = self.stmts(body, exit);
                    let (_, used) = self.continues.pop().expect("pushed above");
                    self.b.bind(end);
                    if ended? && !used {
                        return Ok(true);
                    }
                }
                TypedStmt::Loop {
                    counter: None,
                    body,
                    ..
                } => {
                    // The passes of an unrolled loop. A `break` jumps past the
                    // rest of them.
                    let end = self.b.label();
                    self.breaks.push((end, false));
                    let ended = self.stmts(body, exit);
                    let (_, used) = self.breaks.pop().expect("pushed above");
                    self.b.bind(end);
                    if ended? && !used {
                        return Ok(true);
                    }
                }
                TypedStmt::Loop {
                    counter: Some(counter),
                    body,
                    span,
                } => self.counted_loop(counter, body, exit, *span)?,
                TypedStmt::MapLoop {
                    map,
                    keys,
                    value,
                    body,
                    span,
                } => {
                    let entry = Each::Entry {
                        map: &maps[map.0],
                        keys,
                        value: *value,
                    };
                    self.map_loop(entry, map.0, body, exit, *span)?
                }
                TypedStmt::If {
                    cond,
                    then,
                    otherwise,
                    span,
                } => {
                    let (other_side, end) = (self.b.label(), self.b.label());
                    let previous = self.b.set_span(*span);
                    self.expr(cond)?;
                    self.b.set_span(*span);
                    self.b
                        .jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), other_side);
                    let then_exits = self.stmts(then, exit)?;
                    // There is nothing to jump over after an `exit()`.
                    if !then_exits {
                        self.b.jump(end);
                    }
                    self.b.bind(other_side);
                    let otherwise_exits = self.stmts(otherwise, exit)?;
                    self.b.bind(end);
                    self.b.set_span(previous);
                    if then_exits && otherwise_exits {
                        return Ok(true);
                    }
                }
                TypedStmt::PairStart {
                    pair,
                    keys,
                    captures,
                    span,
                } => self.pair_start(*pair, keys, captures, *span)?,
                TypedStmt::PairEnd {
                    pair,
                    keys,
                    vars,
                    handlers,
                    span,
                } => {
                    self.pair_end(*pair, keys, vars, exit, *span)?;
                    for handler in handlers {
                        let next = self.b.label();
                        if let Some(predicate) = &handler.predicate {
                            self.b.set_span(handler.span);
                            self.expr(predicate)?;
                            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), next);
                        }
                        // A `return` only leaves this handler.
                        self.returns.push((next, false));
                        let ended = self.stmts(&handler.stmts, exit);
                        let (_, returned) = self.returns.pop().expect("pushed above");
                        self.b.bind(next);
                        // Code after an unconditional exit() can't be
                        // reached, and the kernel refuses that.
                        if ended? && !returned && handler.predicate.is_none() {
                            return Ok(true);
                        }
                    }
                }
                TypedStmt::Update {
                    map,
                    keys,
                    value,
                    span,
                } => self.update(&maps[map.0], keys, value.as_ref(), *span)?,
                TypedStmt::Printf { format, args, span } => self.printf(*format, args, *span)?,
                TypedStmt::Let { var, value, span } => self.set_var(*var, value, *span)?,
                TypedStmt::Delete { map, keys, span } => self.delete(&maps[map.0], keys, *span)?,
                TypedStmt::Exit { span } => {
                    let previous = self.b.set_span(*span);
                    self.send_record(RECORD_EXIT, 0, RECORD_HEADER_SIZE);
                    self.b.jump(exit);
                    self.b.set_span(previous);
                    // The kernel rejects programs with unreachable code, so
                    // don't generate the statements after this.
                    return Ok(true);
                }
                // Userspace does these when it reads the record.
                TypedStmt::Print { map, top, span } => {
                    let previous = self.b.set_span(*span);
                    self.load_const(Reg::R1, top.unwrap_or(0));
                    self.store_u64(Reg::R7, RECORD_HEADER_SIZE as i16, Reg::R1);
                    self.send_record(RECORD_PRINT, map.0 as i32, RECORD_HEADER_SIZE + 8);
                    self.b.set_span(previous);
                }
                TypedStmt::Clear { map, keep, span } => {
                    let previous = self.b.set_span(*span);
                    let how = match keep {
                        Keep::Nothing => 0,
                        Keep::Keys => CLEAR_ZERO,
                        Keep::Largest(n) => *n,
                    };
                    self.load_const(Reg::R1, how);
                    self.store_u64(Reg::R7, RECORD_HEADER_SIZE as i16, Reg::R1);
                    self.send_record(RECORD_CLEAR, map.0 as i32, RECORD_HEADER_SIZE + 8);
                    self.b.set_span(previous);
                }
                TypedStmt::Normalize { map, by, span } => {
                    let previous = self.b.set_span(*span);
                    self.load_const(Reg::R1, *by);
                    self.store_u64(Reg::R7, RECORD_HEADER_SIZE as i16, Reg::R1);
                    self.send_record(RECORD_NORMALIZE, map.0 as i32, RECORD_HEADER_SIZE + 8);
                    self.b.set_span(previous);
                }
                TypedStmt::Printa {
                    map,
                    format,
                    value_at,
                    span,
                } => {
                    let previous = self.b.set_span(*span);
                    self.load_const(Reg::R1, ((*value_at as u64) << 32) | *format as u64);
                    self.store_u64(Reg::R7, RECORD_HEADER_SIZE as i16, Reg::R1);
                    self.send_record(RECORD_PRINTA, map.0 as i32, RECORD_HEADER_SIZE + 8);
                    self.b.set_span(previous);
                }
                TypedStmt::PrintOpen { pair, span } => {
                    let previous = self.b.set_span(*span);
                    self.send_record(RECORD_PRINT_OPEN, *pair as i32, RECORD_HEADER_SIZE);
                    self.b.set_span(previous);
                }
            }
        }
        Ok(false)
    }

    // Lowers a loop that runs as a loop: the body runs once for each value of
    // the counter, up to but not including the end, and at most `max_passes`
    // times.
    //
    // The verifier follows every pass, so it has to see that their number is
    // limited. The counter and the end are in scratch, where it doesn't know
    // their values. So this also counts the passes in a stack slot, where it
    // does.
    fn counted_loop(
        &mut self,
        counter: &Counter,
        body: &[TypedStmt],
        exit: Label,
        span: Span,
    ) -> Result<(), Diagnostic> {
        if counter.callback {
            return self.callback_loop(counter, body, exit, span);
        }
        let previous = self.b.set_span(span);
        self.set_var(counter.var, &counter.start, span)?;
        self.set_var(counter.end_var, &counter.end, span)?;
        self.b.set_span(span);
        let passes = self.push_temp(span)?;
        self.mov(Reg::R0, Operand::Imm(0));
        self.store_u64(Reg::R10, passes, Reg::R0);
        let (top, cut, end) = (self.b.label(), self.b.label(), self.b.label());
        let (var, end_var) = (self.vars[counter.var], self.vars[counter.end_var]);
        self.b.bind(top);
        self.load_u64(Reg::R1, Reg::R7, var);
        self.load_u64(Reg::R2, Reg::R7, end_var);
        let at_end = if counter.signed {
            JmpOp::Sge
        } else {
            JmpOp::Ge
        };
        self.b.jump_if(at_end, Reg::R1, Operand::Reg(Reg::R2), end);
        self.load_u64(Reg::R0, Reg::R10, passes);
        self.b.jump_if(
            JmpOp::Ge,
            Reg::R0,
            Operand::Imm(counter.max_passes as i32),
            cut,
        );
        let next = self.b.label();
        self.breaks.push((end, false));
        self.continues.push((next, false));
        let ended = self.stmts(body, exit);
        self.breaks.pop();
        let (_, continued) = self.continues.pop().expect("pushed above");
        self.b.set_span(span);
        // If the body always leaves without `continue`, the end of the loop
        // can't be reached, and the kernel refuses unreachable code.
        if !ended? || continued {
            self.b.bind(next);
            self.load_u64(Reg::R0, Reg::R10, passes);
            self.alu(AluOp::Add, Reg::R0, Operand::Imm(1));
            self.store_u64(Reg::R10, passes, Reg::R0);
            self.load_u64(Reg::R0, Reg::R7, var);
            self.alu(AluOp::Add, Reg::R0, Operand::Imm(1));
            self.store_u64(Reg::R7, var, Reg::R0);
            self.b.jump(top);
        }
        self.b.bind(cut);
        self.count_error(self.cut_loops_index);
        self.b.bind(end);
        self.temps -= 1;
        self.b.set_span(previous);
        Ok(())
    }

    // Lowers a loop that runs through `bpf_loop`. The body becomes a callback,
    // which the verifier checks only once, however many passes there are.
    //
    // The program passes two stack slots to the callback. The first holds the
    // context. The callback sets the second to say why it stopped early:
    // `STOP_BREAK`, `STOP_EXIT` or `STOP_RETURN`. The counter and the end are
    // scratch variables, which the callback reaches through r7 like the
    // program does.
    fn callback_loop(
        &mut self,
        counter: &Counter,
        body: &[TypedStmt],
        exit: Label,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        self.set_var(counter.var, &counter.start, span)?;
        self.set_var(counter.end_var, &counter.end, span)?;
        self.b.set_span(span);
        let (var, end_var) = (self.vars[counter.var], self.vars[counter.end_var]);
        let wanted = self.push_temp(span)?;
        let stop = self.push_temp(span)?;
        let context = self.push_temp(span)?;
        let done = self.b.label();

        // Calculate the number of passes: 0 if the counter starts at or after
        // the end, or else the difference, limited to the most allowed.
        self.load_u64(Reg::R1, Reg::R7, var);
        self.load_u64(Reg::R2, Reg::R7, end_var);
        let at_end = if counter.signed {
            JmpOp::Sge
        } else {
            JmpOp::Ge
        };
        self.b.jump_if(at_end, Reg::R1, Operand::Reg(Reg::R2), done);
        self.alu(AluOp::Sub, Reg::R2, Operand::Reg(Reg::R1));
        self.store_u64(Reg::R10, wanted, Reg::R2);
        let fits = self.b.label();
        self.b.jump_if(
            JmpOp::Le,
            Reg::R2,
            Operand::Imm(counter.max_passes as i32),
            fits,
        );
        self.mov(Reg::R2, Operand::Imm(counter.max_passes as i32));
        self.b.bind(fits);
        self.mov(Reg::R1, Operand::Reg(Reg::R2));

        let func = self.lower_callback(Each::Pass(counter), body, span)?;
        self.b.emit(Insn::LoadFunc { dst: Reg::R2, func });
        self.store_u64(Reg::R10, context, Reg::R6);
        self.b.emit(Insn::StoreImm {
            size: Size::U64,
            dst: Reg::R10,
            off: stop,
            imm: 0,
        });
        self.mov(Reg::R3, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(context.into()));
        self.mov(Reg::R4, Operand::Imm(0));
        self.b.emit(Insn::Call(BpfHelperFunction::Loop));

        self.leave_loop(stop, body, exit);
        // A loop that stopped early on its own didn't reach its limit on
        // passes.
        self.b.jump_if(JmpOp::Ne, Reg::R1, Operand::Imm(0), done);
        self.load_u64(Reg::R1, Reg::R10, wanted);
        self.b.jump_if(
            JmpOp::Le,
            Reg::R1,
            Operand::Imm(counter.max_passes as i32),
            done,
        );
        self.count_error(self.cut_loops_index);
        self.b.bind(done);
        self.temps -= 3;
        self.b.set_span(previous);
        Ok(())
    }

    // Lowers a loop through the entries of a map. `bpf_for_each_map_elem`
    // calls the body for each entry, with the same two stack slots as in
    // `callback_loop`.
    fn map_loop(
        &mut self,
        entry: Each,
        map: usize,
        body: &[TypedStmt],
        exit: Label,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let stop = self.push_temp(span)?;
        let context = self.push_temp(span)?;
        let func = self.lower_callback(entry, body, span)?;
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: self.maps[map].map,
        });
        self.b.emit(Insn::LoadFunc { dst: Reg::R2, func });
        self.store_u64(Reg::R10, context, Reg::R6);
        self.store_imm_u64(stop, 0);
        self.mov(Reg::R3, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(context.into()));
        self.mov(Reg::R4, Operand::Imm(0));
        self.b.emit(Insn::Call(BpfHelperFunction::ForEachMapElem));
        self.leave_loop(stop, body, exit);
        self.temps -= 2;
        self.b.set_span(previous);
        Ok(())
    }

    // Finishes a loop whose helper ran `body` as a callback. If the callback
    // left through `exit()` or `return`, according to the flag at `stop`, this
    // jumps to where that goes. The flag is left in r1.
    fn leave_loop(&mut self, stop: i16, body: &[TypedStmt], exit: Label) {
        let has = |kind: fn(&TypedStmt) -> bool| all_stmts(body).into_iter().any(kind);
        self.load_u64(Reg::R1, Reg::R10, stop);
        if has(|s| matches!(s, TypedStmt::Exit { .. })) {
            self.b
                .jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(STOP_EXIT), exit);
        }
        if has(|s| matches!(s, TypedStmt::Return { .. })) {
            let (end, used) = self.returns.last_mut().expect("blocks set where to return");
            *used = true;
            let end = *end;
            self.b
                .jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(STOP_RETURN), end);
        }
    }

    // Lowers the callback for `callback_loop` or `map_loop` and returns its
    // index in `callbacks`. The callback's last argument points at two stack
    // slots of the program: the context, then the flag that says why it
    // stopped.
    fn lower_callback(
        &mut self,
        each: Each,
        body: &[TypedStmt],
        span: Span,
    ) -> Result<usize, Diagnostic> {
        let program = std::mem::replace(&mut self.b, Builder::new(span));
        let temps = std::mem::replace(&mut self.temps, 0);
        let most_temps = std::mem::replace(&mut self.most_temps, 0);
        let breaks = std::mem::take(&mut self.breaks);
        let continues = std::mem::take(&mut self.continues);
        let returns = std::mem::take(&mut self.returns);
        let lowered = self.callback_body(each, body, span);
        self.breaks = breaks;
        self.continues = continues;
        self.returns = returns;
        self.temps = temps;
        self.callback_temps = self.callback_temps.max(self.most_temps);
        self.most_temps = most_temps;
        let callback = std::mem::replace(&mut self.b, program);
        lowered?;
        let lowered = callback.finish()?;
        self.callbacks.push(Callback {
            kind: match each {
                Each::Pass(_) => CallbackKind::Loop,
                Each::Entry { .. } => CallbackKind::MapElement,
            },
            insns: lowered.insns,
            spans: lowered.spans,
        });
        Ok(self.callbacks.len() - 1)
    }

    // Starts a `map_loop` callback by copying the entry's key and value, which
    // r8 and r9 point to, into the variables of the loop. The body can then
    // safely delete the entry.
    fn read_entry(&mut self, map: &CompiledMap, keys: &[usize], value: usize) {
        for (&var, &(ty, off)) in keys.iter().zip(&map.key.fields) {
            self.copy_words(Reg::R8, off as i16, self.vars[var], ty.size());
        }
        let var = self.vars[value];
        self.copy_words(Reg::R9, 0, var, value_size(map.info.value));
    }

    fn callback_body(
        &mut self,
        each: Each,
        body: &[TypedStmt],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let slots = self.push_temp(span)?;
        let context = match each {
            Each::Pass(_) => Reg::R2,
            Each::Entry { .. } => {
                self.mov(Reg::R8, Operand::Reg(Reg::R2));
                self.mov(Reg::R9, Operand::Reg(Reg::R3));
                Reg::R4
            }
        };
        self.store_u64(Reg::R10, slots, context);
        self.load_u64(Reg::R6, context, 0);
        let failed = self.b.label();
        self.lookup_array(self.scratch, 0);
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), failed);
        self.mov(Reg::R7, Operand::Reg(Reg::R0));

        if let Each::Entry { map, keys, value } = each {
            self.read_entry(map, keys, value);
        }
        let (broke, exited, next) = (self.b.label(), self.b.label(), self.b.label());
        let returned = self.b.label();
        self.breaks.push((broke, false));
        self.continues.push((next, false));
        self.returns.push((returned, false));
        let ended = self.stmts(body, exited)?;
        let (_, used_break) = self.breaks.pop().expect("pushed above");
        let (_, continued) = self.continues.pop().expect("pushed above");
        let (_, used_return) = self.returns.pop().expect("pushed above");
        let has_exit = all_stmts(body)
            .iter()
            .any(|s| matches!(s, TypedStmt::Exit { .. }));
        self.b.set_span(span);
        // If the body always leaves without `continue`, the end of the loop
        // can't be reached, and the kernel refuses unreachable code.
        if !ended || continued {
            self.b.bind(next);
            if let Each::Pass(counter) = each {
                let var = self.vars[counter.var];
                self.load_u64(Reg::R0, Reg::R7, var);
                self.alu(AluOp::Add, Reg::R0, Operand::Imm(1));
                self.store_u64(Reg::R7, var, Reg::R0);
            }
            self.mov(Reg::R0, Operand::Imm(0));
            self.b.emit(Insn::Exit);
        }
        for (used, label, why) in [
            (used_break, broke, STOP_BREAK),
            (has_exit, exited, STOP_EXIT),
            (used_return, returned, STOP_RETURN),
        ] {
            if used {
                self.b.bind(label);
                self.load_u64(Reg::R1, Reg::R10, slots);
                self.b.emit(Insn::StoreImm {
                    size: Size::U64,
                    dst: Reg::R1,
                    off: 8,
                    imm: why,
                });
                self.mov(Reg::R0, Operand::Imm(1));
                self.b.emit(Insn::Exit);
            }
        }
        self.b.bind(failed);
        self.mov(Reg::R0, Operand::Imm(1));
        self.b.emit(Insn::Exit);
        Ok(())
    }

    // Leaves an ID of the current task in r0, as seen in scry's own PID
    // namespace. It is the process ID if `process`, and the thread ID
    // otherwise. For a task outside that namespace it is 0. In the initial
    // namespace, this is the same as `pid` and `tid`.
    fn id_in_namespace(&mut self, process: bool, span: Span) -> Result<(), Diagnostic> {
        let Some(namespace) = self.namespace else {
            self.b
                .emit(Insn::Call(BpfHelperFunction::GetCurrentPidTgid));
            if process {
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            } else {
                self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(32));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            return Ok(());
        };
        // `struct bpf_pidns_info`: the thread's ID, then the process's.
        let info = self.push_temp(span)?;
        self.b.emit(Insn::LoadImm64 {
            dst: Reg::R1,
            imm: namespace.dev,
        });
        self.b.emit(Insn::LoadImm64 {
            dst: Reg::R2,
            imm: namespace.ino,
        });
        self.mov(Reg::R3, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(info.into()));
        self.mov(Reg::R4, Operand::Imm(8));
        self.b
            .emit(Insn::Call(BpfHelperFunction::GetNsCurrentPidTgid));
        let (outside, done) = (self.b.label(), self.b.label());
        self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), outside);
        self.b.emit(Insn::Load {
            size: Size::U32,
            dst: Reg::R0,
            src: Reg::R10,
            off: info + if process { 4 } else { 0 },
        });
        self.b.jump(done);
        self.b.bind(outside);
        self.mov(Reg::R0, Operand::Imm(0));
        self.b.bind(done);
        self.temps -= 1;
        Ok(())
    }

    // Adds 1 to a counter in the errors map.
    fn count_error(&mut self, index: u32) {
        let done = self.b.label();
        self.lookup_array(self.errors, index as i32);
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
        self.increment_r0();
        self.b.bind(done);
    }

    // The index in the errors map of one of a pair's counters.
    fn pair_counter(&self, pair: usize, counter: PairCounter) -> u32 {
        self.maps.len() as u32 + 1 + PAIR_COUNTERS * pair as u32 + counter as u32
    }

    // Records that pair `pair` started for `keys`. The time and each kept
    // value are built in scratch at `pair_base` and stored under the key. If
    // the key already has an open start, the new one replaces it, and this is
    // counted.
    fn pair_start(
        &mut self,
        pair: usize,
        keys: &[TypedExpr],
        captures: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let compiled = &self.pairs[pair];
        let (map, key, value) = (compiled.map, compiled.key.clone(), compiled.value.clone());
        let base = self.pair_base;
        // Strings need zeros in the bytes after their end.
        self.zero_range(base, value.size);
        let kept = KeyLayout {
            fields: value.fields[1..].to_vec(),
            size: value.size,
        };
        self.write_values(base, &kept, captures, span)?;
        self.zero_scratch(key.size);
        self.write_values(0, &key, keys, span)?;
        if self.pairs[pair].info.nested {
            self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
            self.store_u64(Reg::R7, base, Reg::R0);
            self.nested_push(pair);
            self.b.set_span(previous);
            return Ok(());
        }
        let new = self.b.label();
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), new);
        self.count_error(self.pair_counter(pair, PairCounter::Restarted));
        self.b.bind(new);
        self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
        self.store_u64(Reg::R7, base, Reg::R0);
        let done = self.b.label();
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(base.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_ANY));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
        self.count_error(self.pair_counter(pair, PairCounter::Dropped));
        self.b.bind(done);
        self.b.set_span(previous);
        Ok(())
    }

    // Pushes the start built in scratch at `pair_base` onto a nested pair's
    // stack, for the key at the start of scratch. If the key has no stack,
    // this creates one. If the stack or the map is full, the start is dropped
    // and counted.
    fn nested_push(&mut self, pair: usize) {
        let compiled = &self.pairs[pair];
        let (map, record, size) = (compiled.map, compiled.value.size, compiled.map_value_size());
        let base = self.pair_base;
        let (found, too_deep, done) = (self.b.label(), self.b.label(), self.b.label());
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), found);
        // Insert an empty stack, built after the start in scratch. If another
        // CPU inserts one first, this insert fails and the lookup finds the
        // other CPU's stack.
        let empty = base + record as i16;
        self.zero_range(empty, size);
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(empty.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_NOEXIST));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), found);
        self.count_error(self.pair_counter(pair, PairCounter::Dropped));
        self.b.jump(done);

        self.b.bind(found);
        // r8 points to the stack, which has the depth and then the starts. r9
        // points to the free slot.
        self.mov(Reg::R8, Operand::Reg(Reg::R0));
        self.load_u64(Reg::R1, Reg::R8, 0);
        self.b.jump_if(
            JmpOp::Ge,
            Reg::R1,
            Operand::Imm(MAX_NESTING as i32),
            too_deep,
        );
        self.alu(AluOp::Mul, Reg::R1, Operand::Imm(record as i32));
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(8));
        self.mov(Reg::R9, Operand::Reg(Reg::R8));
        self.alu(AluOp::Add, Reg::R9, Operand::Reg(Reg::R1));
        for word in (0..record).step_by(8) {
            self.load_u64(Reg::R1, Reg::R7, base + word as i16);
            self.store_u64(Reg::R9, word as i16, Reg::R1);
        }
        self.load_u64(Reg::R1, Reg::R8, 0);
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(1));
        self.store_u64(Reg::R8, 0, Reg::R1);
        self.b.jump(done);

        self.b.bind(too_deep);
        self.count_error(self.pair_counter(pair, PairCounter::TooDeep));
        self.b.bind(done);
    }

    // Pops the latest start of nested pair `pair` from the stack that r0
    // points to, leaving a pointer to the stack in r8 and to the start in r9.
    // If the stack is empty, the end is counted as unmatched and the program
    // returns.
    fn nested_pop(&mut self, pair: usize, exit: Label) {
        let record = self.pairs[pair].value.size;
        let (empty, popped) = (self.b.label(), self.b.label());
        self.mov(Reg::R8, Operand::Reg(Reg::R0));
        self.load_u64(Reg::R1, Reg::R8, 0);
        // Subtract first, then do a single unsigned comparison. For an empty
        // stack the subtraction wraps around, and the comparison also shows
        // the verifier that the slot is inside the value. Checking for 0
        // before subtracting doesn't work: older kernels (5.10) don't narrow a
        // range on `== 0`, so they would still consider -1 possible.
        self.alu(AluOp::Sub, Reg::R1, Operand::Imm(1));
        self.b
            .jump_if(JmpOp::Ge, Reg::R1, Operand::Imm(MAX_NESTING as i32), empty);
        self.store_u64(Reg::R8, 0, Reg::R1);
        self.alu(AluOp::Mul, Reg::R1, Operand::Imm(record as i32));
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(8));
        self.mov(Reg::R9, Operand::Reg(Reg::R8));
        self.alu(AluOp::Add, Reg::R9, Operand::Reg(Reg::R1));
        self.b.jump(popped);
        self.b.bind(empty);
        self.count_error(self.pair_counter(pair, PairCounter::Unmatched));
        self.b.jump(exit);
        self.b.bind(popped);
    }

    fn load_u64(&mut self, dst: Reg, src: Reg, off: i16) {
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst,
            src,
            off,
        });
    }

    // Ends pair `pair` for `keys`. This copies the start time and kept values
    // into `vars`, replaces the start time with the time since then, and
    // removes the entry. If there is no open start, it is counted and the
    // program returns.
    //
    // Two ends for the same key on different CPUs can both find the start.
    // Only the one whose delete succeeds uses it, and the other is counted as
    // unmatched, so no start is timed twice.
    fn pair_end(
        &mut self,
        pair: usize,
        keys: &[TypedExpr],
        vars: &[usize],
        exit: Label,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let compiled = &self.pairs[pair];
        let (map, key, value) = (compiled.map, compiled.key.clone(), compiled.value.clone());
        self.zero_scratch(key.size);
        self.write_values(0, &key, keys, span)?;
        self.b.set_span(span);
        let found = self.b.label();
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), found);
        self.count_error(self.pair_counter(pair, PairCounter::Unmatched));
        self.b.jump(exit);
        self.b.bind(found);
        let nested = self.pairs[pair].info.nested;
        let start = if nested {
            self.nested_pop(pair, exit);
            Reg::R9
        } else {
            Reg::R0
        };
        for (&var, &(ty, off)) in vars.iter().zip(&value.fields) {
            let size = ty.size();
            for word in (0..size).step_by(8) {
                self.load_u64(Reg::R1, start, (off + word) as i16);
                self.store_u64(Reg::R7, self.vars[var] + word as i16, Reg::R1);
            }
        }
        if nested {
            // Delete the stack once it is empty.
            let keep = self.b.label();
            self.load_u64(Reg::R1, Reg::R8, 0);
            self.b.jump_if(JmpOp::Ne, Reg::R1, Operand::Imm(0), keep);
            self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
            self.mov(Reg::R2, Operand::Reg(Reg::R7));
            self.b.emit(Insn::Call(BpfHelperFunction::MapDeleteElem));
            self.b.bind(keep);
        }
        let ns = self.vars[vars[0]];
        self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: Reg::R1,
            src: Reg::R7,
            off: ns,
        });
        self.alu(AluOp::Sub, Reg::R0, Operand::Reg(Reg::R1));
        self.store_u64(Reg::R7, ns, Reg::R0);
        if nested {
            self.b.set_span(previous);
            return Ok(());
        }
        // The key is still at the start of scratch.
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapDeleteElem));
        // This repeats the code for an unmatched end, so that every jump goes
        // forward.
        let owned = self.b.label();
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), owned);
        self.count_error(self.pair_counter(pair, PairCounter::Unmatched));
        self.b.jump(exit);
        self.b.bind(owned);
        self.b.set_span(previous);
        Ok(())
    }

    fn finish_block(mut self, index: usize, block: &TypedBlock) -> Result<Program, Diagnostic> {
        self.b.emit(Insn::Exit);

        if !self.callbacks.is_empty() {
            let needed = rounded_stack(self.most_temps) + rounded_stack(self.callback_temps);
            if needed > i64::from(STACK_SIZE) {
                return Err(Diagnostic::new(
                    Code::ExpressionTooComplex,
                    block.span,
                    format!(
                        "this probe needs {needed} bytes of stack with its loop bodies, \
                         over the limit of {STACK_SIZE}"
                    ),
                )
                .with_note(
                    "the kernel counts the stack of a loop body run by `bpf_loop` with its \
                     probe's. Keep parts of long expressions in variables, which aren't on \
                     the stack",
                ));
            }
        }

        let lowered = self.b.finish()?;
        Ok(Program {
            name: format!("p{index}"),
            insns: lowered.insns,
            spans: lowered.spans,
            attach: block.attach.clone(),
            callbacks: self.callbacks,
        })
    }

    // Lowers `@map[keys] = count()`, `sum(value)` and the like. This updates
    // the current CPU's value for the key, or inserts a starting value if the
    // key is new.
    fn update(
        &mut self,
        map: &CompiledMap,
        keys: &[TypedExpr],
        value: Option<&TypedExpr>,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let done = self.b.label();
        let aggregate = map.info.value;

        if map.is_raw() {
            let value = value.expect("a map of strings or tuples is assigned a value");
            self.assign_raw(map, keys, value, span)?;
            self.b.set_span(previous);
            return Ok(());
        }

        // The argument goes on the stack, which the helper calls made while
        // building the key don't overwrite.
        if let Some(value) = value {
            self.expr(value)?;
            self.b.set_span(span);
            self.store_u64(Reg::R10, UPDATE, Reg::R0);
        }

        if map.is_shared() {
            self.assign(map, keys, span)?;
            self.b.set_span(previous);
            return Ok(());
        }
        if map.is_array() {
            // The map is a one-entry array, so the entry always exists.
            self.lookup_array(map.map, 0);
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
            self.apply(aggregate, done);
            self.b.bind(done);
            self.b.set_span(previous);
            return Ok(());
        }

        self.zero_scratch(map.kernel_key_size());
        self.write_values(0, &map.key, keys, span)?;
        match aggregate {
            MapValue::Hist { signed } => self.hist_bucket(map.key.size as i16, signed),
            MapValue::Lhist {
                signed,
                min,
                max,
                step,
            } => self.lhist_bucket(map.key.size as i16, signed, min, max, step),
            MapValue::Llhist { signed, log } => {
                self.llhist_bucket(map.key.size as i16, signed, &log.bounds())
            }
            MapValue::Tseries {
                interval,
                intervals,
                ..
            } => self.tseries_bucket(map.key.size as i16, interval, intervals),
            _ => {}
        }

        let insert = self.b.label();
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: map.map,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), insert);
        self.apply(aggregate, done);
        self.b.jump(done);

        // Insert the starting value: 1 for a count, the argument for a sum, or
        // the argument and 1 for the others, where the 1 means that the value
        // is set or counts it.
        //
        // This uses BPF_ANY rather than BPF_NOEXIST. If another CPU has
        // inserted the key since our lookup, the insert only sets our CPU's
        // value, which is still correct.
        self.b.bind(insert);
        let (first, second) = match aggregate {
            MapValue::Count
            | MapValue::Hist { .. }
            | MapValue::Lhist { .. }
            | MapValue::Llhist { .. } => (Some(1), None),
            // `tseries_bucket` has already stored the time after the argument.
            MapValue::Sum { .. } | MapValue::Tseries { .. } => (None, None),
            MapValue::Min { .. }
            | MapValue::Max { .. }
            | MapValue::Avg { .. }
            | MapValue::Stats { .. } => (None, Some(1)),
            MapValue::Value { .. } | MapValue::Str { .. } | MapValue::Tuple(_) => {
                unreachable!("assign() stores values")
            }
        };
        for (off, imm) in [(UPDATE, first), (UPDATE + 8, second)] {
            if let Some(imm) = imm {
                self.b.emit(Insn::StoreImm {
                    size: Size::U64,
                    dst: Reg::R10,
                    off,
                    imm,
                });
            }
        }
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: map.map,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(UPDATE.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_ANY));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.count_update(map, false, done);
        self.b.bind(done);
        self.b.set_span(previous);
        Ok(())
    }

    // Lowers `@map[keys] = value` for an integer, which is already on the
    // stack.
    fn assign(
        &mut self,
        map: &CompiledMap,
        keys: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let done = self.b.label();
        if map.is_array() {
            self.lookup_array(map.map, 0);
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R1,
                src: Reg::R10,
                off: UPDATE,
            });
            self.store_u64(Reg::R0, 0, Reg::R1);
            self.b.bind(done);
            return Ok(());
        }
        self.zero_scratch(map.key.size);
        self.write_values(0, &map.key, keys, span)?;
        self.update_elem(map, Reg::R10, UPDATE);
        Ok(())
    }

    // Lowers `@map[keys] = value` for a string or tuple. The key is built in
    // scratch with the value after it, and then stored with one update.
    fn assign_raw(
        &mut self,
        map: &CompiledMap,
        keys: &[TypedExpr],
        value: &TypedExpr,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let key_size = map.kernel_key_size();
        self.zero_scratch(key_size + value_size(map.info.value));
        self.write_values(0, &map.key, keys, span)?;
        match map.info.value {
            MapValue::Str { len } => self.string(value, key_size as i16, len as i32)?,
            MapValue::Tuple(elements) => {
                self.tuple(value, key_size as i16, &KeyLayout::new(elements))?
            }
            _ => unreachable!("only strings and tuples are built in scratch"),
        }
        self.b.set_span(span);
        self.update_elem(map, Reg::R7, key_size as i16);
        Ok(())
    }

    // Sets the map's entry for the key at the start of scratch to the value at
    // `base` + `off`. If this fails, the map is most likely full, and the
    // failure is counted.
    fn update_elem(&mut self, map: &CompiledMap, base: Reg, off: i16) {
        let done = self.b.label();
        if map.stored.is_some() {
            // Check whether the key is new, so that new keys can be counted.
            let missing = self.b.label();
            self.store_imm_u64(IS_NEW, 1);
            self.b.emit(Insn::LoadMap {
                dst: Reg::R1,
                map: map.map,
            });
            self.mov(Reg::R2, Operand::Reg(Reg::R7));
            self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
            self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
            self.store_imm_u64(IS_NEW, 0);
            self.b.bind(missing);
        }
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: map.map,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Reg(base));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(off.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_ANY));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.count_update(map, true, done);
        self.b.bind(done);
    }

    // Counts the result of an update, which is in r0. A failure most likely
    // means that the map is full. In a map that evicts entries, keys that were
    // added are counted too. With `may_exist`, the slot at `IS_NEW` says
    // whether the key is new. Otherwise it always is. This ends by continuing
    // after the code or jumping to `done`.
    fn count_update(&mut self, map: &CompiledMap, may_exist: bool, done: Label) {
        let failed = self.b.label();
        match map.stored {
            Some(stored) => {
                self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), failed);
                if may_exist {
                    self.load_u64(Reg::R1, Reg::R10, IS_NEW);
                    self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), done);
                }
                self.add_to_error(stored, 1, done);
                self.b.jump(done);
                self.b.bind(failed);
            }
            None => self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done),
        }
        self.add_to_error(map.map.0 as u32, 1, done);
    }

    // Adds `n` to a counter in the errors map. The lookup can't fail, but the
    // verifier requires a check, which jumps to `done`.
    fn add_to_error(&mut self, index: u32, n: i32, done: Label) {
        self.lookup_array(self.errors, index as i32);
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
        self.load_u64(Reg::R1, Reg::R0, 0);
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(n));
        self.store_u64(Reg::R0, 0, Reg::R1);
    }

    fn store_imm_u64(&mut self, off: i16, imm: i32) {
        self.b.emit(Insn::StoreImm {
            size: Size::U64,
            dst: Reg::R10,
            off,
            imm,
        });
    }

    // Evaluates `@map[keys]` into r0, or 0 if the key isn't in the map.
    fn read_map(
        &mut self,
        map: crate::types::MapId,
        keys: &[TypedExpr],
        span: Span,
        exists: bool,
    ) -> Result<(), Diagnostic> {
        let missing = self.b.label();
        let done = self.b.label();
        self.lookup_key(map, keys, span)?;
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
        if exists {
            self.mov(Reg::R0, Operand::Imm(1));
        } else {
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R0,
                src: Reg::R0,
                off: 0,
            });
        }
        self.b.jump(done);
        self.b.bind(missing);
        self.mov(Reg::R0, Operand::Imm(0));
        self.b.bind(done);
        Ok(())
    }

    // Looks up `@map[keys]`, leaving a pointer to its value in r0, or 0 if the
    // key isn't in the map. The key is built in the lookup area for the
    // current level.
    fn lookup_key(
        &mut self,
        map: crate::types::MapId,
        keys: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let map = &self.maps[map.0];
        if map.is_array() {
            self.lookup_array(map.map, 0);
            return Ok(());
        }
        self.lookup_in(map.map, &map.key, keys, span)
    }

    // Looks up `keys` in `map`, laid out as in `layout`. Leaves a pointer to
    // the value in r0, or 0 if the key isn't in the map.
    fn lookup_in(
        &mut self,
        map: MapId,
        layout: &KeyLayout,
        keys: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let base = self.lookup_base + self.read_level * self.lookup_size;
        self.zero_range(base, layout.size);
        self.read_level += 1;
        let written = self.write_values(base, layout, keys, span);
        self.read_level -= 1;
        written?;
        self.b.set_span(span);
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(base.into()));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
        Ok(())
    }

    // Leaves a pointer in r0 to the latest open start of pair `pair` for
    // `keys`, or jumps to `missing` if there is none.
    fn find_open_start(
        &mut self,
        pair: usize,
        keys: &[TypedExpr],
        span: Span,
        missing: Label,
    ) -> Result<(), Diagnostic> {
        let compiled = &self.pairs[pair];
        let (map, key) = (compiled.map, compiled.key.clone());
        let (record, nested) = (compiled.value.size, compiled.info.nested);
        self.lookup_in(map, &key, keys, span)?;
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
        if nested {
            // Get the top of the stack. This is checked in the same way as in
            // `nested_pop`: the depth of an empty stack wraps around, and the
            // comparison shows the verifier that the slot is inside the value.
            self.load_u64(Reg::R1, Reg::R0, 0);
            self.alu(AluOp::Sub, Reg::R1, Operand::Imm(1));
            self.b.jump_if(
                JmpOp::Ge,
                Reg::R1,
                Operand::Imm(MAX_NESTING as i32),
                missing,
            );
            self.alu(AluOp::Mul, Reg::R1, Operand::Imm(record as i32));
            self.alu(AluOp::Add, Reg::R1, Operand::Imm(8));
            self.alu(AluOp::Add, Reg::R0, Operand::Reg(Reg::R1));
        }
        Ok(())
    }

    // Writes the histogram bucket of the argument on the stack into scratch at
    // `off`, as defined by the `hist_bucket` function. floor(log2(v)) takes
    // six halving steps, without a loop.
    fn hist_bucket(&mut self, off: i16, signed: bool) {
        let (value, bucket, shifted) = (Reg::R1, Reg::R0, Reg::R2);
        let store = self.b.label();
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: value,
            src: Reg::R10,
            off: UPDATE,
        });
        self.mov(bucket, Operand::Imm(0));
        if signed {
            self.b.jump_if(JmpOp::Slt, value, Operand::Imm(0), store);
        }
        self.mov(bucket, Operand::Imm(1));
        self.b.jump_if(JmpOp::Eq, value, Operand::Imm(0), store);
        self.mov(bucket, Operand::Imm(2));
        for shift in [32, 16, 8, 4, 2, 1] {
            let smaller = self.b.label();
            self.mov(shifted, Operand::Reg(value));
            self.alu(AluOp::Rsh, shifted, Operand::Imm(shift));
            self.b.jump_if(JmpOp::Eq, shifted, Operand::Imm(0), smaller);
            self.mov(value, Operand::Reg(shifted));
            self.alu(AluOp::Add, bucket, Operand::Imm(shift));
            self.b.bind(smaller);
        }
        self.b.bind(store);
        self.store_u64(Reg::R7, off, bucket);
    }

    // Writes the `lhist()` bucket of the argument on the stack into scratch at
    // `off`. The bucket is 0 below `min`, 1 + (v - min) / step up to `max`,
    // and the one after that for `max` and above. If `min` is negative, even
    // an unsigned value is compared as signed.
    fn lhist_bucket(&mut self, off: i16, signed: bool, min: i64, max: i64, step: i64) {
        let (value, bucket, limit) = (Reg::R1, Reg::R0, Reg::R2);
        let (below, at_least) = if signed || min < 0 {
            (JmpOp::Slt, JmpOp::Sge)
        } else {
            (JmpOp::Lt, JmpOp::Ge)
        };
        let store = self.b.label();
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: value,
            src: Reg::R10,
            off: UPDATE,
        });
        self.mov(bucket, Operand::Imm(0));
        self.load_const(limit, min as u64);
        self.b.jump_if(below, value, Operand::Reg(limit), store);
        let buckets = MapValue::lhist_buckets(min, max, step);
        self.load_const(bucket, buckets + 1);
        self.load_const(limit, max as u64);
        self.b.jump_if(at_least, value, Operand::Reg(limit), store);
        self.load_const(limit, min as u64);
        self.alu(AluOp::Sub, value, Operand::Reg(limit));
        self.load_const(limit, step as u64);
        self.alu(AluOp::Div, value, Operand::Reg(limit));
        self.mov(bucket, Operand::Reg(value));
        self.alu(AluOp::Add, bucket, Operand::Imm(1));
        self.b.bind(store);
        self.store_u64(Reg::R7, off, bucket);
    }

    // Writes the `llhist()` bucket of the argument on the stack into scratch
    // at `off`. The bucket is the number of `bounds` that are less than or
    // equal to the value.
    //
    // This is a binary search, unrolled into a tree of comparisons that only
    // jumps forward, so each value takes about log2(buckets) comparisons. The
    // bounds fit in an i64, so signed comparisons put negative values in
    // bucket 0.
    fn llhist_bucket(&mut self, off: i16, signed: bool, bounds: &[u64]) {
        let (value, bucket) = (Reg::R1, Reg::R0);
        let at_least = if signed { JmpOp::Sge } else { JmpOp::Ge };
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: value,
            src: Reg::R10,
            off: UPDATE,
        });
        let store = self.b.label();
        self.bucket_tree(bounds, 0, bounds.len(), at_least, store);
        self.b.bind(store);
        self.store_u64(Reg::R7, off, bucket);
    }

    // Writes the `tseries()` bucket of the current time into scratch at `off`,
    // and the time itself at `UPDATE + 8`, which becomes the second word of a
    // new entry.
    fn tseries_bucket(&mut self, off: i16, interval: u64, intervals: u32) {
        self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
        self.store_u64(Reg::R10, UPDATE + 8, Reg::R0);
        self.load_const(Reg::R1, interval);
        self.alu(AluOp::Div, Reg::R0, Operand::Reg(Reg::R1));
        self.load_const(Reg::R1, u64::from(intervals));
        self.alu(AluOp::Mod, Reg::R0, Operand::Reg(Reg::R1));
        self.store_u64(Reg::R7, off, Reg::R0);
    }

    // Updates the `tseries()` bucket that r0 points to with the argument and
    // the time from the stack. Clobbers r1 to r4.
    fn apply_tseries(&mut self, signed: bool, interval: u64, keeps: SeriesValue) {
        let (current, new) = (Reg::R1, Reg::R2);
        let replace = self.b.label();
        self.load_u64(new, Reg::R10, UPDATE);
        self.load_u64(Reg::R4, Reg::R10, UPDATE + 8);
        // Start the bucket again if it is left over from an earlier interval,
        // or if this CPU has never updated it, in which case its time is 0.
        if keeps != SeriesValue::Last {
            self.load_u64(current, Reg::R0, 8);
            self.b.jump_if(JmpOp::Eq, current, Operand::Imm(0), replace);
            self.load_const(Reg::R3, interval);
            self.alu(AluOp::Div, current, Operand::Reg(Reg::R3));
            self.alu(AluOp::Div, Reg::R4, Operand::Reg(Reg::R3));
            self.b
                .jump_if(JmpOp::Ne, current, Operand::Reg(Reg::R4), replace);
            self.load_u64(current, Reg::R0, 0);
        }
        let better = match (keeps, signed) {
            (SeriesValue::Last, _) => None,
            (SeriesValue::Sum, _) => {
                self.alu(AluOp::Add, new, Operand::Reg(current));
                None
            }
            (SeriesValue::Min, false) => Some(JmpOp::Lt),
            (SeriesValue::Min, true) => Some(JmpOp::Slt),
            (SeriesValue::Max, false) => Some(JmpOp::Gt),
            (SeriesValue::Max, true) => Some(JmpOp::Sgt),
        };
        if let Some(better) = better {
            self.b.jump_if(better, new, Operand::Reg(current), replace);
            self.mov(new, Operand::Reg(current));
        }
        self.b.bind(replace);
        self.store_u64(Reg::R0, 0, new);
        self.load_u64(Reg::R1, Reg::R10, UPDATE + 8);
        self.store_u64(Reg::R0, 8, Reg::R1);
    }

    // Sets r0 to the bucket of the value in r1, which is known to be between
    // `low` and `high`. Every leaf of the tree then jumps to `store`, except
    // for the last one, which is followed by it. Clobbers r2.
    fn bucket_tree(
        &mut self,
        bounds: &[u64],
        low: usize,
        high: usize,
        at_least: JmpOp,
        store: Label,
    ) {
        if low == high {
            self.mov(Reg::R0, Operand::Imm(low as i32));
            if high != bounds.len() {
                self.b.jump(store);
            }
            return;
        }
        // The bucket is `middle` or higher if the value is at least the bound
        // where bucket `middle` starts.
        let middle = (low + high).div_ceil(2);
        let above = self.b.label();
        self.load_const(Reg::R2, bounds[middle - 1]);
        self.b
            .jump_if(at_least, Reg::R1, Operand::Reg(Reg::R2), above);
        self.bucket_tree(bounds, low, middle - 1, at_least, store);
        self.b.bind(above);
        self.bucket_tree(bounds, middle, high, at_least, store);
    }

    // Updates the value that r0 points to with the argument from the stack.
    // Clobbers r1 to r4.
    fn apply(&mut self, aggregate: MapValue, done: Label) {
        let load = |b: &mut Builder, dst, src, off| {
            b.emit(Insn::Load {
                size: Size::U64,
                dst,
                src,
                off,
            })
        };
        match aggregate {
            MapValue::Count
            | MapValue::Hist { .. }
            | MapValue::Lhist { .. }
            | MapValue::Llhist { .. } => self.increment_r0(),
            MapValue::Value { .. } | MapValue::Str { .. } | MapValue::Tuple(_) => {
                unreachable!("assign() stores values")
            }
            MapValue::Sum { .. } => {
                load(&mut self.b, Reg::R1, Reg::R0, 0);
                load(&mut self.b, Reg::R2, Reg::R10, UPDATE);
                self.alu(AluOp::Add, Reg::R1, Operand::Reg(Reg::R2));
                self.store_u64(Reg::R0, 0, Reg::R1);
            }
            MapValue::Tseries {
                signed,
                interval,
                keeps,
                ..
            } => self.apply_tseries(signed, interval, keeps),
            MapValue::Avg { .. } | MapValue::Stats { .. } => {
                load(&mut self.b, Reg::R1, Reg::R0, 0);
                load(&mut self.b, Reg::R2, Reg::R10, UPDATE);
                self.alu(AluOp::Add, Reg::R1, Operand::Reg(Reg::R2));
                self.store_u64(Reg::R0, 0, Reg::R1);
                load(&mut self.b, Reg::R1, Reg::R0, 8);
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(1));
                self.store_u64(Reg::R0, 8, Reg::R1);
            }
            MapValue::Min { signed } | MapValue::Max { signed } => {
                // Keep the current value if it is set and the new one doesn't
                // replace it as the smallest or largest.
                let keep = match (aggregate, signed) {
                    (MapValue::Min { .. }, false) => JmpOp::Ge,
                    (MapValue::Min { .. }, true) => JmpOp::Sge,
                    (_, false) => JmpOp::Le,
                    (_, true) => JmpOp::Sle,
                };
                let set = self.b.label();
                load(&mut self.b, Reg::R2, Reg::R10, UPDATE);
                load(&mut self.b, Reg::R1, Reg::R0, 8);
                self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), set);
                load(&mut self.b, Reg::R1, Reg::R0, 0);
                self.b.jump_if(keep, Reg::R2, Operand::Reg(Reg::R1), done);
                self.b.bind(set);
                self.store_u64(Reg::R0, 0, Reg::R2);
                self.b.emit(Insn::StoreImm {
                    size: Size::U64,
                    dst: Reg::R0,
                    off: 8,
                    imm: 1,
                });
            }
        }
    }

    // Lowers `printf(format, args)`. The record is built in scratch and copied
    // into the ring buffer.
    fn printf(&mut self, format: usize, args: &[TypedExpr], span: Span) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let layout = &self.formats[format].args;
        let size = RECORD_HEADER_SIZE + layout.size;
        self.zero_scratch(size);
        self.write_values(RECORD_HEADER_SIZE as i16, layout, args, span)?;
        self.send_record(RECORD_PRINTF, format as i32, size);
        self.b.set_span(previous);
        Ok(())
    }

    // Writes the record header into scratch and sends the first `size` bytes
    // of scratch to the ring buffer. If the buffer is full, the event is
    // counted as lost.
    fn send_record(&mut self, kind: u32, format: i32, size: u32) {
        let ring = self
            .ring
            .expect("a script that sends records has a ring buffer");
        for (off, imm) in [(0, kind as i32), (4, format)] {
            self.b.emit(Insn::StoreImm {
                size: Size::U32,
                dst: Reg::R7,
                off,
                imm,
            });
        }
        let done = self.b.label();
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: ring,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.mov(Reg::R3, Operand::Imm(size as i32));
        self.mov(Reg::R4, Operand::Imm(BPF_RB_NO_WAKEUP));
        self.b.emit(Insn::Call(BpfHelperFunction::RingbufOutput));
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
        self.lookup_array(self.errors, self.lost_events_index);
        self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), done);
        self.increment_r0();
        self.b.bind(done);
    }

    // Zeroes the first `size` bytes of scratch, so that a key or record
    // doesn't contain bytes left over from the last event. `size` is a
    // multiple of 8.
    fn zero_scratch(&mut self, size: u32) {
        self.zero_range(0, size);
    }

    // Zeroes `size` bytes of scratch at `start`. `size` is a multiple of 8.
    fn zero_range(&mut self, start: i16, size: u32) {
        for off in (0..size).step_by(8) {
            self.b.emit(Insn::StoreImm {
                size: Size::U64,
                dst: Reg::R7,
                off: start + off as i16,
                imm: 0,
            });
        }
    }

    // Lowers `delete(@map[keys])`. Deleting a key that isn't in the map does
    // nothing.
    fn delete(
        &mut self,
        map: &CompiledMap,
        keys: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        self.zero_scratch(map.kernel_key_size());
        self.write_values(0, &map.key, keys, span)?;
        // An entry of a histogram or series has one kernel key per bucket,
        // with the bucket after the script's key.
        let buckets = match map.info.value {
            MapValue::Hist { .. } => Some(u64::from(hist_bucket(u64::MAX, false)) + 1),
            MapValue::Lhist { min, max, step, .. } => {
                Some(MapValue::lhist_buckets(min, max, step) + 2)
            }
            MapValue::Llhist { log, .. } => Some(log.bounds().len() as u64 + 1),
            MapValue::Tseries { intervals, .. } => Some(u64::from(intervals)),
            _ => None,
        };
        for bucket in 0..buckets.unwrap_or(1) {
            if buckets.is_some() {
                self.mov(Reg::R1, Operand::Imm(bucket as i32));
                self.store_u64(Reg::R7, map.key.size as i16, Reg::R1);
            }
            self.b.emit(Insn::LoadMap {
                dst: Reg::R1,
                map: map.map,
            });
            self.mov(Reg::R2, Operand::Reg(Reg::R7));
            self.b.emit(Insn::Call(BpfHelperFunction::MapDeleteElem));
            if let Some(stored) = map.stored {
                // Only count the key as removed if the delete found it.
                let next = self.b.label();
                self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), next);
                self.add_to_error(stored, -1, next);
                self.b.bind(next);
            }
        }
        self.b.set_span(previous);
        Ok(())
    }

    // Lowers `$var = value`.
    fn set_var(&mut self, var: usize, value: &TypedExpr, span: Span) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(span);
        let off = self.vars[var];
        match value.ty {
            Type::Int { .. } | Type::Stack { .. } | Type::Formatted(_) => {
                self.expr(value)?;
                self.b.set_span(span);
                self.store_u64(Reg::R7, off, Reg::R0);
            }
            Type::UserSymbol | Type::Joined | Type::Bytes { .. } | Type::Prefix { .. } => {
                unreachable!(
                    "the type checker keeps join(), buf() and ntop() of arrays out of variables"
                )
            }
            // Assigning a variable to itself changes nothing. Zeroing the
            // variable first would lose its value.
            Type::Str { .. } if value.kind == TypedExprKind::Var(var) => {}
            // Zero the whole slot, even if this string is shorter. After an
            // `if`, the variable is read at the length of its longest string,
            // and bytes left from an earlier value would end up in a key.
            Type::Str { len } if reads_var(value, var) => {
                // The value reads the variable, which is zeroed before it is
                // assigned, so build the string at the start of scratch first.
                let size = value.ty.size();
                self.zero_scratch(size);
                self.string(value, 0, len as i32)?;
                self.b.set_span(span);
                self.zero_range(off, self.var_sizes[var]);
                self.copy_words(Reg::R7, 0, off, size);
            }
            Type::Str { len } => {
                self.zero_range(off, self.var_sizes[var]);
                self.string(value, off, len as i32)?;
            }
            Type::Tuple(_) if value.kind == TypedExprKind::Var(var) => {}
            Type::Tuple(_) => {
                let Type::Tuple(elements) = self.var_types[var] else {
                    unreachable!("a variable set to a tuple holds tuples")
                };
                let layout = KeyLayout::new(elements);
                if let TypedExprKind::Tuple(_) = value.kind {
                    // Build the tuple at the start of scratch first, because
                    // its elements can read the variable, as in
                    // `$t = ($t.1, $t.0)`.
                    self.zero_scratch(layout.size);
                    self.tuple(value, 0, &layout)?;
                    self.b.set_span(span);
                    self.copy_words(Reg::R7, 0, off, layout.size);
                } else {
                    self.zero_range(off, layout.size);
                    self.tuple(value, off, &layout)?;
                }
            }
        }
        self.b.set_span(previous);
        Ok(())
    }

    // Returns the layout of the tuple `expr`. A variable or map is laid out
    // for the widest of all the tuples assigned to it, which can be wider than
    // the type of the expression itself.
    fn tuple_layout(&self, expr: &TypedExpr) -> KeyLayout {
        let ty = match &expr.kind {
            TypedExprKind::Var(var) => self.var_types[*var],
            TypedExprKind::MapRead { map, .. } => match self.maps[map.0].info.value {
                MapValue::Tuple(elements) => Type::Tuple(elements),
                other => unreachable!("{other:?} isn't a tuple"),
            },
            _ => expr.ty,
        };
        let Type::Tuple(elements) = ty else {
            unreachable!("{ty:?} isn't a tuple")
        };
        KeyLayout::new(elements)
    }

    // Writes the tuple `value` into scratch at `off`, laid out as in `layout`.
    // The caller has zeroed the space. A tuple from a variable or map is
    // copied element by element, because the space for its strings can be a
    // different size.
    fn tuple(&mut self, value: &TypedExpr, off: i16, layout: &KeyLayout) -> Result<(), Diagnostic> {
        self.b.set_span(value.span);
        match &value.kind {
            TypedExprKind::Tuple(items) => self.write_values(off, layout, items, value.span)?,
            TypedExprKind::Var(var) => {
                let from = self.tuple_layout(value);
                self.copy_tuple(Reg::R7, self.vars[*var], &from, off, layout);
            }
            TypedExprKind::MapRead { map, keys } => {
                // If the key isn't in the map, the space stays zeroed, which
                // reads as zeros and empty strings.
                let from = self.tuple_layout(value);
                let missing = self.b.label();
                self.lookup_key(*map, keys, value.span)?;
                self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
                self.copy_tuple(Reg::R0, 0, &from, off, layout);
                self.b.bind(missing);
            }
            other => unreachable!("{other:?} isn't a tuple"),
        }
        Ok(())
    }

    // Copies a tuple laid out as in `from`, at `src` + `src_off`, into scratch
    // at `off`, laid out as in `to`. Strings are zero after their NUL, so this
    // copies whole words, as many as fit in both spaces.
    fn copy_tuple(&mut self, src: Reg, src_off: i16, from: &KeyLayout, off: i16, to: &KeyLayout) {
        for (&(from_ty, from_off), &(to_ty, to_off)) in from.fields.iter().zip(&to.fields) {
            let words = from_ty.size().min(to_ty.size());
            for done in (0..words as i16).step_by(8) {
                self.load_u64(Reg::R1, src, src_off + from_off as i16 + done);
                self.store_u64(Reg::R7, off + to_off as i16 + done, Reg::R1);
            }
        }
    }

    // Copies `size` bytes within scratch. `size` is a multiple of 8.
    fn copy_words(&mut self, src: Reg, from: i16, off: i16, size: u32) {
        for done in (0..size as i16).step_by(8) {
            self.load_u64(Reg::R1, src, from + done);
            self.store_u64(Reg::R7, off + done, Reg::R1);
        }
    }

    // Finds element `index` of a tuple in a variable or map. Returns its
    // register and offset, and its type in the tuple's layout. For a map, this
    // looks up the entry, leaves the address of its value in r0, and jumps to
    // `missing` if the key isn't there.
    fn element(
        &mut self,
        tuple: &TypedExpr,
        index: usize,
        missing: Label,
    ) -> Result<(Reg, i16, Type), Diagnostic> {
        let layout = self.tuple_layout(tuple);
        let (ty, off) = layout.fields[index];
        match &tuple.kind {
            TypedExprKind::Var(var) => Ok((Reg::R7, self.vars[*var] + off as i16, ty)),
            TypedExprKind::MapRead { map, keys } => {
                self.lookup_key(*map, keys, tuple.span)?;
                self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
                Ok((Reg::R0, off as i16, ty))
            }
            other => unreachable!("{other:?} isn't a tuple held anywhere"),
        }
    }

    // Evaluates `values` into scratch, each at `base` plus the offset of its
    // field.
    fn write_values(
        &mut self,
        base: i16,
        layout: &KeyLayout,
        values: &[TypedExpr],
        span: Span,
    ) -> Result<(), Diagnostic> {
        for (value, &(ty, off)) in values.iter().zip(&layout.fields) {
            let off = base + off as i16;
            match ty {
                // A formatted value is an integer until userspace shows it as
                // text.
                Type::Int { .. } | Type::Formatted(_) => {
                    self.expr(value)?;
                    self.b.set_span(span);
                    self.store_u64(Reg::R7, off, Reg::R0);
                }
                Type::UserSymbol => {
                    self.expr(value)?;
                    self.store_u64(Reg::R7, off, Reg::R0);
                    self.store_process(off + 8)?;
                }
                Type::Stack { user, frames } => {
                    self.b.set_span(value.span);
                    // A stack kept by a pair was recorded at its start,
                    // possibly in a different process. Copy both the hash and
                    // the process ID, if there is one.
                    match &value.kind {
                        TypedExprKind::Builtin(_) => self.stack(user, frames.depth, off)?,
                        TypedExprKind::Var(var) => {
                            for word in (0..ty.size() as i16).step_by(8) {
                                self.load_u64(Reg::R1, Reg::R7, self.vars[*var] + word);
                                self.store_u64(Reg::R7, off + word, Reg::R1);
                            }
                        }
                        TypedExprKind::OpenStart {
                            pair,
                            keys,
                            part: StartPart::Kept(index),
                        } => {
                            let from = self.pairs[*pair].value.fields[index + 1].1 as i16;
                            let missing = self.b.label();
                            self.find_open_start(*pair, keys, value.span, missing)?;
                            for word in (0..ty.size() as i16).step_by(8) {
                                self.load_u64(Reg::R1, Reg::R0, from + word);
                                self.store_u64(Reg::R7, off + word, Reg::R1);
                            }
                            self.b.bind(missing);
                        }
                        _ => unreachable!("only builtins and pair fields hold stacks"),
                    }
                    self.b.set_span(span);
                }
                Type::Joined => {
                    let TypedExprKind::Join { ptr, user } = &value.kind else {
                        unreachable!("only join() makes joined strings")
                    };
                    self.join(ptr, *user, off)?;
                    self.b.set_span(span);
                }
                Type::Str { len } => {
                    self.string(value, off, len as i32)?;
                    self.b.set_span(span);
                }
                Type::Prefix { max } => {
                    let TypedExprKind::ReadPrefix { ptr, user, len } = &value.kind else {
                        unreachable!("only buf() makes prefixes")
                    };
                    self.prefix(ptr, *user, len, max as i32, off)?;
                    self.b.set_span(span);
                }
                Type::Bytes { len, .. } => {
                    let TypedExprKind::ReadBytes(from) = &value.kind else {
                        unreachable!("only buf() and ntop() make bytes")
                    };
                    self.bytes(from, off, len as u32)?;
                    self.b.set_span(span);
                }
                Type::Tuple(elements) => {
                    self.tuple(value, off, &KeyLayout::new(elements))?;
                    self.b.set_span(span);
                }
            }
        }
        Ok(())
    }

    // The caller has zeroed the length and all the padding. The length given
    // to the helper is the exact one, which the verifier knows is within
    // bounds, rather than the maximum. A short read that ends at a page
    // boundary then never touches the next page.
    fn prefix(
        &mut self,
        ptr: &TypedExpr,
        user: bool,
        len: &TypedExpr,
        max: i32,
        off: i16,
    ) -> Result<(), Diagnostic> {
        let (bounded, done) = (self.b.label(), self.b.label());
        self.expr(ptr)?;
        let slot = self.push_temp(ptr.span)?;
        self.store_u64(Reg::R10, slot, Reg::R0);
        self.expr(len)?;
        self.temps -= 1;
        let empty = if len.ty.is_signed() {
            JmpOp::Sle
        } else {
            JmpOp::Eq
        };
        self.b.jump_if(empty, Reg::R0, Operand::Imm(0), done);
        self.b
            .jump_if(JmpOp::Le, Reg::R0, Operand::Imm(max), bounded);
        self.mov(Reg::R0, Operand::Imm(max));
        self.b.bind(bounded);
        self.store_u64(Reg::R7, off, Reg::R0);
        self.mov(Reg::R2, Operand::Reg(Reg::R0));
        self.load_u64(Reg::R3, Reg::R10, slot);
        self.mov(Reg::R1, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(i32::from(off) + 8));
        self.b.emit(Insn::Call(if user {
            BpfHelperFunction::ProbeReadUser
        } else {
            BpfHelperFunction::ProbeReadKernel
        }));
        self.b.bind(done);
        Ok(())
    }

    // Copies `len` bytes into scratch at `off`. Unlike for strings, the bytes
    // after a NUL are kept.
    fn bytes(&mut self, from: &BytesFrom, off: i16, len: u32) -> Result<(), Diagnostic> {
        match from {
            BytesFrom::Context { offset } => self.copy_context(*offset, off, len),
            BytesFrom::Memory { ptr, user } => {
                self.expr(ptr)?;
                self.mov(Reg::R3, Operand::Reg(Reg::R0));
                self.mov(Reg::R1, Operand::Reg(Reg::R7));
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(off.into()));
                self.mov(Reg::R2, Operand::Imm(len as i32));
                // If the read fails, the helper zeroes the bytes.
                self.b.emit(Insn::Call(if *user {
                    BpfHelperFunction::ProbeReadUser
                } else {
                    BpfHelperFunction::ProbeReadKernel
                }));
            }
        }
        Ok(())
    }

    // Copies `len` bytes at `offset` in the context into scratch at `off`. It
    // uses the largest pieces that keep both sides aligned, because the
    // verifier requires context loads to be aligned.
    fn copy_context(&mut self, offset: u32, off: i16, len: u32) {
        let mut done = 0;
        while done < len {
            let at = offset + done;
            let size = [8, 4, 2, 1]
                .into_iter()
                .find(|&s| at.is_multiple_of(s) && done.is_multiple_of(s) && done + s <= len)
                .unwrap();
            let size_kind = match size {
                8 => Size::U64,
                4 => Size::U32,
                2 => Size::U16,
                _ => Size::U8,
            };
            self.b.emit(Insn::Load {
                size: size_kind,
                dst: Reg::R0,
                src: Reg::R6,
                off: at as i16,
            });
            self.b.emit(Insn::Store {
                size: size_kind,
                dst: Reg::R7,
                off: off + done as i16,
                src: Reg::R0,
            });
            done += size;
        }
    }

    // Writes a string expression into scratch at `off`. The caller has zeroed
    // the space, including the bytes after the string's end.
    fn string(&mut self, value: &TypedExpr, off: i16, len: i32) -> Result<(), Diagnostic> {
        self.b.set_span(value.span);
        match &value.kind {
            TypedExprKind::Builtin(Builtin::Comm) => {
                self.mov(Reg::R1, Operand::Reg(Reg::R7));
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(off.into()));
                self.mov(Reg::R2, Operand::Imm(len));
                self.b.emit(Insn::Call(BpfHelperFunction::GetCurrentComm));
            }
            TypedExprKind::CharArrayArg { offset, len } => {
                self.copy_context(*offset, off, *len);
                self.truncate_at_nul(off, *len);
            }
            TypedExprKind::DataLocArg { offset } => {
                // The low 16 bits are the string's offset in the record,
                // which starts at the context.
                self.b.emit(Insn::Load {
                    size: Size::U32,
                    dst: Reg::R3,
                    src: Reg::R6,
                    off: *offset as i16,
                });
                self.alu(AluOp::And, Reg::R3, Operand::Imm(0xffff));
                self.alu(AluOp::Add, Reg::R3, Operand::Reg(Reg::R6));
                self.mov(Reg::R1, Operand::Reg(Reg::R7));
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(off.into()));
                self.mov(Reg::R2, Operand::Imm(len));
                // If the read fails, the space stays zeroed, which is an empty
                // string.
                self.b
                    .emit(Insn::Call(BpfHelperFunction::ProbeReadKernelStr));
            }
            TypedExprKind::ReadStr { ptr, user } => {
                self.expr(ptr)?;
                self.b.set_span(value.span);
                self.mov(Reg::R3, Operand::Reg(Reg::R0));
                self.mov(Reg::R1, Operand::Reg(Reg::R7));
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(off.into()));
                self.mov(Reg::R2, Operand::Imm(len));
                // If the read fails, the space stays zeroed, which is an empty
                // string.
                self.b.emit(Insn::Call(if *user {
                    BpfHelperFunction::ProbeReadUserStr
                } else {
                    BpfHelperFunction::ProbeReadKernelStr
                }));
            }
            TypedExprKind::Path {
                slot,
                through,
                offset: inside,
            } => self.path(*slot, *through, *inside, value, off),
            TypedExprKind::StrConcat { lhs, rhs } => self.concat(lhs, rhs, off, value.span)?,
            TypedExprKind::Str(bytes) => {
                // The caller has zeroed the space, so only store the words
                // that aren't all zero.
                for (index, word) in literal_words(bytes, len as u32).into_iter().enumerate() {
                    if word != 0 {
                        self.load_const(Reg::R0, word);
                        self.store_u64(Reg::R7, off + 8 * index as i16, Reg::R0);
                    }
                }
            }
            TypedExprKind::Var(var) => {
                // Both sides are padded with zeros to a multiple of 8 bytes,
                // so copy whole words. The variable can be shorter than the
                // space, for example when a map's key is as long as its
                // longest use. The rest of the space is already zero.
                let from = self.vars[*var];
                let own = match value.ty {
                    Type::Str { len: own } => (own as i32).min(len),
                    _ => len,
                };
                for done in (0..own as i16).step_by(8) {
                    self.b.emit(Insn::Load {
                        size: Size::U64,
                        dst: Reg::R0,
                        src: Reg::R7,
                        off: from + done,
                    });
                    self.store_u64(Reg::R7, off + done, Reg::R0);
                }
            }
            TypedExprKind::Cond {
                cond,
                then,
                otherwise,
            } => {
                // Whichever side is written, the space after it is already
                // zero.
                let (other_side, end) = (self.b.label(), self.b.label());
                self.expr(cond)?;
                self.b
                    .jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), other_side);
                self.string(then, off, len)?;
                self.b.jump(end);
                self.b.bind(other_side);
                self.string(otherwise, off, len)?;
                self.b.bind(end);
            }
            TypedExprKind::OpenStart {
                pair,
                keys,
                part: StartPart::Kept(index),
            } => {
                // Copy whole words, as for a string from a map below.
                let (ty, from) = self.pairs[*pair].value.fields[index + 1];
                let Type::Str { len: own } = ty else {
                    unreachable!("a kept string")
                };
                let missing = self.b.label();
                self.find_open_start(*pair, keys, value.span, missing)?;
                let words = ((own as u32).next_multiple_of(8) as i32).min(len);
                for done in (0..words as i16).step_by(8) {
                    self.load_u64(Reg::R1, Reg::R0, from as i16 + done);
                    self.store_u64(Reg::R7, off + done, Reg::R1);
                }
                self.b.bind(missing);
            }
            TypedExprKind::Element { tuple, index } => {
                // The caller has zeroed the space, so a missing key leaves an
                // empty string.
                let missing = self.b.label();
                let (src, from, ty) = self.element(tuple, *index, missing)?;
                let words = (ty.size() as i32).min(len);
                for done in (0..words as i16).step_by(8) {
                    self.load_u64(Reg::R1, src, from + done);
                    self.store_u64(Reg::R7, off + done, Reg::R1);
                }
                self.b.bind(missing);
            }
            TypedExprKind::MapRead { map, keys } => {
                // The caller has zeroed the space, so a missing key leaves an
                // empty string. Strings in maps are also zero after their NUL,
                // so copy whole words, as many as fit in both spaces.
                let own = value_size(self.maps[map.0].info.value) as i32;
                let missing = self.b.label();
                self.lookup_key(*map, keys, value.span)?;
                self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
                for done in (0..own.min(len) as i16).step_by(8) {
                    self.b.emit(Insn::Load {
                        size: Size::U64,
                        dst: Reg::R1,
                        src: Reg::R0,
                        off: done,
                    });
                    self.store_u64(Reg::R7, off + done, Reg::R1);
                }
                self.b.bind(missing);
            }
            other => unreachable!("{other:?} isn't a string"),
        }
        Ok(())
    }

    // Compares two strings, or only their first `limit` bytes. Leaves 1 in r0
    // if they match and `equal` is true, or if they differ and `equal` is
    // false, and leaves 0 otherwise.
    //
    // Every string in scratch is zero from its first NUL to the end of its
    // space, which is rounded up to 8 bytes. Two strings are therefore equal
    // if their words are, where any words missing from the shorter space count
    // as zero. Of the words after the shorter space, only the first one needs
    // to be checked.
    fn compare_strings(
        &mut self,
        equal: bool,
        lhs: &TypedExpr,
        rhs: &TypedExpr,
        limit: Option<usize>,
        span: Span,
    ) -> Result<(), Diagnostic> {
        let area = self.enter_string_area();
        let a = self.string_operand(lhs, area)?;
        let b = self.string_operand(rhs, area + MAX_STR_LEN as i16)?;
        self.compare_level -= 1;
        self.b.set_span(span);

        let (wa, wb) = (a.words(), b.words());
        let mut pairs: Vec<(Word, Word)> =
            (0..wa.min(wb)).map(|i| (a.word(i), b.word(i))).collect();
        if wa > wb {
            pairs.push((a.word(wb), Word::Const(0)));
        } else if wb > wa {
            pairs.push((b.word(wa), Word::Const(0)));
        }
        // Only compare the words that contain the first `limit` bytes, and
        // mask off any other bytes in the last one.
        let mut mask: Option<u64> = None;
        if let Some(limit) = limit {
            pairs.truncate(limit.div_ceil(8));
            if limit % 8 != 0 && pairs.len() == limit.div_ceil(8) {
                let bits = (1u64 << (8 * (limit % 8))) - 1;
                let last = pairs.last_mut().expect("a partial word");
                for word in [&mut last.0, &mut last.1] {
                    if let Word::Const(value) = word {
                        *value &= bits;
                    }
                }
                mask = Some(bits);
            }
        }
        let last = pairs.len().saturating_sub(1);
        let mut pairs: Vec<(Word, Word, Option<u64>)> = pairs
            .into_iter()
            .enumerate()
            .map(|(i, (x, y))| (x, y, mask.filter(|_| i == last)))
            .collect();
        // Some pairs of words are known at compile time. If any of those
        // differ, so do the strings. The ones that match need no code.
        let differ = pairs
            .iter()
            .any(|pair| matches!(pair, (Word::Const(x), Word::Const(y), _) if x != y));
        pairs.retain(|pair| !matches!(pair, (Word::Const(_), Word::Const(_), _)));
        if differ || pairs.is_empty() {
            let result = !differ == equal;
            self.mov(Reg::R0, Operand::Imm(result.into()));
            return Ok(());
        }

        let (different, done) = (self.b.label(), self.b.label());
        for (x, y, mask) in pairs {
            for (reg, word) in [(Reg::R1, x), (Reg::R2, y)] {
                match word {
                    Word::Const(value) => self.load_const(reg, value),
                    Word::At(off) => {
                        self.b.emit(Insn::Load {
                            size: Size::U64,
                            dst: reg,
                            src: Reg::R7,
                            off,
                        });
                        if let Some(bits) = mask {
                            self.load_const(Reg::R3, bits);
                            self.alu(AluOp::And, reg, Operand::Reg(Reg::R3));
                        }
                    }
                }
            }
            self.b
                .jump_if(JmpOp::Ne, Reg::R1, Operand::Reg(Reg::R2), different);
        }
        self.mov(Reg::R0, Operand::Imm(equal.into()));
        self.b.jump(done);
        self.b.bind(different);
        self.mov(Reg::R0, Operand::Imm((!equal).into()));
        self.b.bind(done);
        Ok(())
    }

    // Returns the scratch space for an expression that copies strings, and
    // reserves it until the caller lowers `compare_level` again. Anything
    // evaluated before that uses the space after it.
    fn enter_string_area(&mut self) -> i16 {
        let area = self.strings_base + self.compare_level * self.string_area;
        self.compare_level += 1;
        area
    }

    // Returns where an operand of a string comparison is. A literal stays a
    // constant, a variable is already in scratch, and anything else is written
    // to `area`.
    fn string_operand(&mut self, expr: &TypedExpr, area: i16) -> Result<StringOperand, Diagnostic> {
        let (Type::Str { len } | Type::Bytes { len, .. }) = expr.ty else {
            unreachable!("{:?} isn't a string or bytes", expr.ty)
        };
        let len = len as u32;
        Ok(match &expr.kind {
            TypedExprKind::ReadBytes(from) => {
                self.zero_range(area, len.next_multiple_of(8));
                self.bytes(from, area, len)?;
                StringOperand::Scratch { off: area, len }
            }
            TypedExprKind::Str(bytes) => StringOperand::Literal(literal_words(bytes, len)),
            TypedExprKind::Var(var) => StringOperand::Scratch {
                off: self.vars[*var],
                len,
            },
            _ => {
                self.zero_range(area, len.next_multiple_of(8));
                self.string(expr, area, len as i32)?;
                StringOperand::Scratch { off: area, len }
            }
        })
    }

    // Zeroes the bytes after the first NUL of the string at `off` in scratch,
    // which takes `len` bytes, a multiple of 8. The kernel copies whole
    // `char[N]` fields, so the bytes after the NUL can hold anything. In a
    // key, they would split one string into several entries that print the
    // same.
    //
    // This doesn't use loops. In each 8-byte word, the lowest set bit of
    // `(w - 0x01..01) & !w & 0x80..80` is in the first zero byte, and every
    // word after that one is zeroed.
    fn truncate_at_nul(&mut self, off: i16, len: u32) {
        const ONES: u64 = 0x0101_0101_0101_0101;
        const HIGHS: u64 = 0x8080_8080_8080_8080;
        let (word, zeros, temp, seen) = (Reg::R0, Reg::R1, Reg::R2, Reg::R3);
        self.mov(seen, Operand::Imm(0));
        for at in (0..len as i16).step_by(8) {
            let at = off + at;
            let (next, clear) = (self.b.label(), self.b.label());
            self.b.jump_if(JmpOp::Ne, seen, Operand::Imm(0), clear);
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: word,
                src: Reg::R7,
                off: at,
            });
            self.mov(zeros, Operand::Reg(word));
            self.load_const(temp, ONES);
            self.alu(AluOp::Sub, zeros, Operand::Reg(temp));
            self.mov(temp, Operand::Reg(word));
            self.alu(AluOp::Xor, temp, Operand::Imm(-1));
            self.alu(AluOp::And, zeros, Operand::Reg(temp));
            self.load_const(temp, HIGHS);
            self.alu(AluOp::And, zeros, Operand::Reg(temp));
            self.b.jump_if(JmpOp::Eq, zeros, Operand::Imm(0), next);
            // Keep the bytes up to the zero byte. Isolate its bit, then make a
            // mask of that bit and every bit below it. If it is in the last
            // byte, the shift overflows to 0, and 0 - 1 keeps the whole word.
            self.mov(temp, Operand::Reg(zeros));
            self.b.emit(Insn::Neg64 { dst: temp });
            self.alu(AluOp::And, zeros, Operand::Reg(temp));
            self.alu(AluOp::Lsh, zeros, Operand::Imm(1));
            self.alu(AluOp::Sub, zeros, Operand::Imm(1));
            self.alu(AluOp::And, word, Operand::Reg(zeros));
            self.store_u64(Reg::R7, at, word);
            self.mov(seen, Operand::Imm(1));
            self.b.jump(next);
            self.b.bind(clear);
            self.b.emit(Insn::StoreImm {
                size: Size::U64,
                dst: Reg::R7,
                off: at,
                imm: 0,
            });
            self.b.bind(next);
        }
    }

    // Evaluates an integer expression into r0.
    fn expr(&mut self, expr: &TypedExpr) -> Result<(), Diagnostic> {
        let previous = self.b.set_span(expr.span);
        match &expr.kind {
            TypedExprKind::Int(value) => self.load_const(Reg::R0, *value),
            TypedExprKind::Cond {
                cond,
                then,
                otherwise,
            } => {
                let (other_side, end) = (self.b.label(), self.b.label());
                self.expr(cond)?;
                self.b
                    .jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), other_side);
                self.expr(then)?;
                self.b.jump(end);
                self.b.bind(other_side);
                self.expr(otherwise)?;
                self.b.bind(end);
            }
            TypedExprKind::Str(_) => unreachable!("a string isn't an integer"),
            TypedExprKind::Tuple(_) => unreachable!("a tuple isn't an integer"),
            TypedExprKind::Element { tuple, index } => {
                // If the key is missing, 0 is left in r0.
                let missing = self.b.label();
                let (src, off, _) = self.element(tuple, *index, missing)?;
                self.load_u64(Reg::R0, src, off);
                self.b.bind(missing);
            }
            TypedExprKind::Var(var) => self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R0,
                src: Reg::R7,
                off: self.vars[*var],
            }),
            TypedExprKind::Builtin(Builtin::Pid) => {
                // The tgid is in the upper 32 bits.
                self.b
                    .emit(Insn::Call(BpfHelperFunction::GetCurrentPidTgid));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            TypedExprKind::Builtin(Builtin::KStack | Builtin::UStack) => {
                unreachable!("stacks are only map keys, which `write_values` writes")
            }
            TypedExprKind::Builtin(Builtin::Cpu) => {
                self.b
                    .emit(Insn::Call(BpfHelperFunction::GetSmpProcessorId));
            }
            TypedExprKind::Builtin(Builtin::Rand) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetPrandomU32));
            }
            TypedExprKind::Builtin(Builtin::NumaId) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetNumaNodeId));
            }
            TypedExprKind::Builtin(Builtin::Jiffies) => {
                self.b.emit(Insn::Call(BpfHelperFunction::Jiffies64));
            }
            TypedExprKind::MapRead { map, keys } => self.read_map(*map, keys, expr.span, false)?,
            TypedExprKind::HasKey { map, keys } => self.read_map(*map, keys, expr.span, true)?,
            TypedExprKind::StrNcmp { lhs, rhs, len } => {
                self.compare_strings(false, lhs, rhs, Some(*len), expr.span)?
            }
            TypedExprKind::StrLen(string) => self.string_length(string, expr.span)?,
            TypedExprKind::StrSearch {
                haystack,
                needle,
                index,
            } => self.search(haystack, needle, *index, expr.span)?,
            TypedExprKind::Avenrun(_) => unreachable!("kglobal() is only in userspace blocks"),
            TypedExprKind::MapLen { .. } => unreachable!("len() is only in userspace blocks"),
            TypedExprKind::MapStat { .. } => {
                unreachable!("aggregates are only read in userspace blocks")
            }
            TypedExprKind::Builtin(Builtin::Nsecs) => {
                self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
            }
            TypedExprKind::Builtin(Builtin::Elapsed) => {
                // Subtract the start time written by the runtime from `nsecs`.
                // The result is 0 if the lookup somehow fails.
                let start = self.start.expect("a start map when elapsed is used");
                let missing = self.b.label();
                let done = self.b.label();
                self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
                let slot = self.push_temp(expr.span)?;
                self.store_u64(Reg::R10, slot, Reg::R0);
                self.lookup_array(start, 0);
                self.b.jump_if(JmpOp::Eq, Reg::R0, Operand::Imm(0), missing);
                self.b.emit(Insn::Load {
                    size: Size::U64,
                    dst: Reg::R1,
                    src: Reg::R0,
                    off: 0,
                });
                self.b.emit(Insn::Load {
                    size: Size::U64,
                    dst: Reg::R0,
                    src: Reg::R10,
                    off: slot,
                });
                self.alu(AluOp::Sub, Reg::R0, Operand::Reg(Reg::R1));
                self.b.jump(done);
                self.b.bind(missing);
                self.mov(Reg::R0, Operand::Imm(0));
                self.b.bind(done);
                self.temps -= 1;
            }
            TypedExprKind::OpenStart { pair, keys, part } => {
                let (missing, done) = (self.b.label(), self.b.label());
                self.find_open_start(*pair, keys, expr.span, missing)?;
                self.b.set_span(expr.span);
                match part {
                    StartPart::Open => self.mov(Reg::R0, Operand::Imm(1)),
                    StartPart::Kept(index) => {
                        let (_, off) = self.pairs[*pair].value.fields[index + 1];
                        self.load_u64(Reg::R0, Reg::R0, off as i16);
                    }
                    StartPart::Ns => {
                        // Keep the start time on the stack during the helper
                        // call.
                        let slot = self.push_temp(expr.span)?;
                        self.load_u64(Reg::R1, Reg::R0, 0);
                        self.store_u64(Reg::R10, slot, Reg::R1);
                        self.b.emit(Insn::Call(BpfHelperFunction::KtimeGetNs));
                        self.load_u64(Reg::R1, Reg::R10, slot);
                        self.alu(AluOp::Sub, Reg::R0, Operand::Reg(Reg::R1));
                        self.temps -= 1;
                    }
                }
                self.b.jump(done);
                self.b.bind(missing);
                self.mov(Reg::R0, Operand::Imm(0));
                self.b.bind(done);
            }
            TypedExprKind::Builtin(Builtin::Uid) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetCurrentUidGid));
                self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(32));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            TypedExprKind::Builtin(Builtin::Gid) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetCurrentUidGid));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            TypedExprKind::Builtin(Builtin::Cgroup) => {
                self.b
                    .emit(Insn::Call(BpfHelperFunction::GetCurrentCgroupId));
            }
            TypedExprKind::Builtin(Builtin::CurTask) => {
                self.b.emit(Insn::Call(BpfHelperFunction::GetCurrentTask));
            }
            TypedExprKind::Builtin(Builtin::Func) => {
                unreachable!("the checker replaces func with a string")
            }
            TypedExprKind::Builtin(builtin @ (Builtin::NsPid | Builtin::NsTid)) => {
                self.id_in_namespace(*builtin == Builtin::NsPid, expr.span)?
            }
            TypedExprKind::Builtin(Builtin::Cpid) => {
                unreachable!("fill_cpid replaces cpid with the command's process ID")
            }
            TypedExprKind::Builtin(Builtin::Tid) => {
                // The kernel's pid is in the lower 32 bits. Shift up and back
                // down to clear the rest, because an `and` immediate of
                // 0xffffffff would be sign-extended to all ones.
                self.b
                    .emit(Insn::Call(BpfHelperFunction::GetCurrentPidTgid));
                self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(32));
                self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
            }
            TypedExprKind::Arg { offset, size } => {
                let size_kind = match size {
                    8 => Size::U64,
                    4 => Size::U32,
                    2 => Size::U16,
                    _ => Size::U8,
                };
                // Loads zero-extend, so sign-extend signed values of less than
                // 8 bytes by shifting them to the top and back.
                self.b.emit(Insn::Load {
                    size: size_kind,
                    dst: Reg::R0,
                    src: Reg::R6,
                    off: *offset as i16,
                });
                if expr.ty.is_signed() && *size < 8 {
                    let shift = 64 - 8 * *size as i32;
                    self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(shift));
                    self.alu(AluOp::Arsh, Reg::R0, Operand::Imm(shift));
                }
            }
            TypedExprKind::Context => self.mov(Reg::R0, Operand::Reg(Reg::R6)),
            TypedExprKind::Load {
                ptr,
                offset,
                size,
                user,
            } => {
                // bpf_probe_read_kernel(slot, size, ptr + offset), or the
                // version for user memory. If the read faults, the helper
                // zeroes the slot, so the value is 0.
                self.expr(ptr)?;
                self.b.set_span(expr.span);
                let slot = self.push_temp(expr.span)?;
                self.mov(Reg::R3, Operand::Reg(Reg::R0));
                if *offset != 0 {
                    self.alu(AluOp::Add, Reg::R3, Operand::Imm(*offset as i32));
                }
                self.mov(Reg::R1, Operand::Reg(Reg::R10));
                self.alu(AluOp::Add, Reg::R1, Operand::Imm(slot.into()));
                self.mov(Reg::R2, Operand::Imm(*size as i32));
                self.b.emit(Insn::Call(if *user {
                    BpfHelperFunction::ProbeReadUser
                } else {
                    BpfHelperFunction::ProbeReadKernel
                }));
                self.b.emit(Insn::Load {
                    size: size_of_bytes(*size),
                    dst: Reg::R0,
                    src: Reg::R10,
                    off: slot,
                });
                self.temps -= 1;
                if expr.ty.is_signed() && *size < 8 {
                    let shift = 64 - 8 * *size as i32;
                    self.alu(AluOp::Lsh, Reg::R0, Operand::Imm(shift));
                    self.alu(AluOp::Arsh, Reg::R0, Operand::Imm(shift));
                }
            }
            TypedExprKind::SocketCookie { slot, through } => self.socket_cookie(*slot, *through),
            TypedExprKind::Builtin(Builtin::Comm)
            | TypedExprKind::CharArrayArg { .. }
            | TypedExprKind::DataLocArg { .. }
            | TypedExprKind::StrConcat { .. }
            | TypedExprKind::Path { .. }
            | TypedExprKind::Join { .. }
            | TypedExprKind::ReadPrefix { .. }
            | TypedExprKind::ReadBytes(_)
            | TypedExprKind::ReadStr { .. } => {
                unreachable!("the type checker keeps strings out of integer expressions")
            }
            TypedExprKind::Builtin(Builtin::Probe) => {
                unreachable!("the type checker replaces `probe` with its name")
            }
            TypedExprKind::Unary { op, operand } => {
                self.expr(operand)?;
                match op {
                    UnaryOp::Neg => self.b.emit(Insn::Neg64 { dst: Reg::R0 }),
                    UnaryOp::BitNot => self.alu(AluOp::Xor, Reg::R0, Operand::Imm(-1)),
                    UnaryOp::Not => {
                        self.mov(Reg::R1, Operand::Reg(Reg::R0));
                        self.set_if(JmpOp::Eq, Reg::R1, Operand::Imm(0));
                    }
                }
            }
            TypedExprKind::Swap { operand, width } => {
                self.expr(operand)?;
                let width = match width {
                    2 => SwapWidth::U16,
                    4 => SwapWidth::U32,
                    _ => SwapWidth::U64,
                };
                self.b.emit(Insn::Swap {
                    dst: Reg::R0,
                    width,
                });
            }
            TypedExprKind::Binary { op, lhs, rhs } => self.binary(*op, lhs, rhs, expr.span)?,
        }
        self.b.set_span(previous);
        Ok(())
    }

    fn binary(
        &mut self,
        op: BinaryOp,
        lhs: &TypedExpr,
        rhs: &TypedExpr,
        span: Span,
    ) -> Result<(), Diagnostic> {
        if !lhs.ty.is_int() {
            return self.compare_strings(op == BinaryOp::Eq, lhs, rhs, None, span);
        }
        // `&&` and `||` skip the right side if the left side decides the
        // result.
        if let BinaryOp::And | BinaryOp::Or = op {
            let (decided, decided_value) = match op {
                BinaryOp::And => (JmpOp::Eq, 0),
                _ => (JmpOp::Ne, 1),
            };
            let short = self.b.label();
            let end = self.b.label();
            self.expr(lhs)?;
            self.b.jump_if(decided, Reg::R0, Operand::Imm(0), short);
            self.expr(rhs)?;
            self.b.jump_if(decided, Reg::R0, Operand::Imm(0), short);
            self.mov(Reg::R0, Operand::Imm(1 - decided_value));
            self.b.jump(end);
            self.b.bind(short);
            self.mov(Reg::R0, Operand::Imm(decided_value));
            self.b.bind(end);
            return Ok(());
        }

        // Evaluate the left side and save it on the stack. Then evaluate the
        // right side, and load the left side back into r1.
        self.expr(lhs)?;
        let slot = self.push_temp(span)?;
        self.store_u64(Reg::R10, slot, Reg::R0);
        self.expr(rhs)?;
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: Reg::R1,
            src: Reg::R10,
            off: slot,
        });
        self.temps -= 1;

        let signed = operation_is_signed(op, lhs.ty, rhs.ty);
        let alu = match op {
            BinaryOp::Add => AluOp::Add,
            BinaryOp::Sub => AluOp::Sub,
            BinaryOp::Mul => AluOp::Mul,
            BinaryOp::Div | BinaryOp::Mod if signed => {
                self.signed_divide(op);
                return Ok(());
            }
            BinaryOp::Div => AluOp::Div,
            BinaryOp::Mod => AluOp::Mod,
            BinaryOp::Shl => AluOp::Lsh,
            BinaryOp::Shr if signed => AluOp::Arsh,
            BinaryOp::Shr => AluOp::Rsh,
            BinaryOp::BitAnd => AluOp::And,
            BinaryOp::BitOr => AluOp::Or,
            BinaryOp::BitXor => AluOp::Xor,
            comparison => {
                let jmp = match (comparison, signed) {
                    (BinaryOp::Eq, _) => JmpOp::Eq,
                    (BinaryOp::Ne, _) => JmpOp::Ne,
                    (BinaryOp::Lt, false) => JmpOp::Lt,
                    (BinaryOp::Le, false) => JmpOp::Le,
                    (BinaryOp::Gt, false) => JmpOp::Gt,
                    (BinaryOp::Ge, false) => JmpOp::Ge,
                    (BinaryOp::Lt, true) => JmpOp::Slt,
                    (BinaryOp::Le, true) => JmpOp::Sle,
                    (BinaryOp::Gt, true) => JmpOp::Sgt,
                    (BinaryOp::Ge, true) => JmpOp::Sge,
                    _ => unreachable!("{comparison:?} handled above"),
                };
                self.mov(Reg::R2, Operand::Reg(Reg::R0));
                self.set_if(jmp, Reg::R1, Operand::Reg(Reg::R2));
                return Ok(());
            }
        };
        self.alu(alu, Reg::R1, Operand::Reg(Reg::R0));
        self.mov(Reg::R0, Operand::Reg(Reg::R1));
        Ok(())
    }

    // Sets r0 to r1 / r0 or r1 % r0, signed and rounded toward zero as in C.
    //
    // eBPF only has signed division since Linux 6.6, so this divides the
    // magnitudes and then fixes the sign. Dividing by zero gives 0, and `%` by
    // zero gives the dividend, which matches eBPF's unsigned division.
    // `i64::MIN / -1` wraps to `i64::MIN`.
    fn signed_divide(&mut self, op: BinaryOp) {
        // r2 records whether to negate the result. The sign of a quotient
        // depends on both sides, and that of a remainder only on the dividend.
        let is_div = op == BinaryOp::Div;
        self.mov(Reg::R2, Operand::Imm(0));
        self.make_positive(Reg::R1, true);
        self.make_positive(Reg::R0, is_div);
        let alu = if is_div { AluOp::Div } else { AluOp::Mod };
        self.alu(alu, Reg::R1, Operand::Reg(Reg::R0));
        let done = self.b.label();
        self.b.jump_if(JmpOp::Eq, Reg::R2, Operand::Imm(0), done);
        self.b.emit(Insn::Neg64 { dst: Reg::R1 });
        self.b.bind(done);
        self.mov(Reg::R0, Operand::Reg(Reg::R1));
    }

    // Negates `reg` if it is negative, in which case it also flips r2 if
    // `flip` is set.
    fn make_positive(&mut self, reg: Reg, flip: bool) {
        let positive = self.b.label();
        self.b.jump_if(JmpOp::Sge, reg, Operand::Imm(0), positive);
        self.b.emit(Insn::Neg64 { dst: reg });
        if flip {
            self.alu(AluOp::Xor, Reg::R2, Operand::Imm(1));
        }
        self.b.bind(positive);
    }

    // Reads the cookie of a socket into r0. The context's value at `slot`
    // points to the socket. If `through` is given, it instead points to a
    // struct that has a pointer to the socket at that offset. The pointers are
    // loaded directly, as for `path()`, so that the verifier knows their
    // types.
    fn socket_cookie(&mut self, slot: u32, through: Option<u32>) {
        self.load_u64(Reg::R1, Reg::R6, slot as i16);
        if let Some(through) = through {
            // The kernel makes this load return 0 if the address is bad.
            self.load_u64(Reg::R1, Reg::R1, through as i16);
        }
        // The verifier accepts a function's arguments and return value here,
        // but the helper follows the pointer without checking it. So skip the
        // call for null and for errors returned as pointers, which are the
        // last 4095 addresses.
        let (failed, done) = (self.b.label(), self.b.label());
        self.b.jump_if(JmpOp::Eq, Reg::R1, Operand::Imm(0), failed);
        self.b
            .jump_if(JmpOp::Ge, Reg::R1, Operand::Imm(-4095), failed);
        self.b.emit(Insn::Call(BpfHelperFunction::GetSocketCookie));
        self.b.jump(done);
        self.b.bind(failed);
        self.mov(Reg::R0, Operand::Imm(0));
        self.b.bind(done);
    }

    // Sets r0 to 1 if `dst op src`, otherwise 0.
    fn set_if(&mut self, op: JmpOp, dst: Reg, src: Operand) {
        let end = self.b.label();
        self.mov(Reg::R0, Operand::Imm(1));
        self.b.jump_if(op, dst, src, end);
        self.mov(Reg::R0, Operand::Imm(0));
        self.b.bind(end);
    }

    // Reads strings into scratch at `off` through the array of pointers at
    // `ptr`, each into a slot of `JOIN_ARG_LEN` bytes. It stops at the first
    // null pointer, or the first pointer that can't be read. The caller has
    // zeroed the slots, so the rest stay empty. The loop is unrolled because
    // the verifier needs the offset of every slot to be fixed.
    fn join(&mut self, ptr: &TypedExpr, user: bool, off: i16) -> Result<(), Diagnostic> {
        let (read, read_str) = if user {
            (
                BpfHelperFunction::ProbeReadUser,
                BpfHelperFunction::ProbeReadUserStr,
            )
        } else {
            (
                BpfHelperFunction::ProbeReadKernel,
                BpfHelperFunction::ProbeReadKernelStr,
            )
        };
        self.expr(ptr)?;
        self.b.set_span(ptr.span);
        let array = self.push_temp(ptr.span)?;
        let element = self.push_temp(ptr.span)?;
        self.store_u64(Reg::R10, array, Reg::R0);
        let end = self.b.label();
        for index in 0..JOIN_ARGS {
            // element = array[index]
            self.mov(Reg::R1, Operand::Reg(Reg::R10));
            self.alu(AluOp::Add, Reg::R1, Operand::Imm(element.into()));
            self.mov(Reg::R2, Operand::Imm(8));
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R3,
                src: Reg::R10,
                off: array,
            });
            self.alu(AluOp::Add, Reg::R3, Operand::Imm(8 * index as i32));
            self.b.emit(Insn::Call(read));
            self.b.jump_if(JmpOp::Ne, Reg::R0, Operand::Imm(0), end);
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R3,
                src: Reg::R10,
                off: element,
            });
            self.b.jump_if(JmpOp::Eq, Reg::R3, Operand::Imm(0), end);
            self.mov(Reg::R1, Operand::Reg(Reg::R7));
            let slot = off as i32 + (index * JOIN_ARG_LEN) as i32;
            self.alu(AluOp::Add, Reg::R1, Operand::Imm(slot));
            self.mov(Reg::R2, Operand::Imm(JOIN_ARG_LEN as i32));
            self.b.emit(Insn::Call(read_str));
        }
        self.b.bind(end);
        self.temps -= 2;
        Ok(())
    }

    // Reserves a stack slot for a temporary value and returns its offset from
    // r10. The caller frees it by decrementing `temps`.
    fn push_temp(&mut self, span: Span) -> Result<i16, Diagnostic> {
        if self.temps == MAX_TEMPS {
            return Err(Diagnostic::new(
                Code::ExpressionTooComplex,
                span,
                format!(
                    "this expression is too complex: it needs more than {MAX_TEMPS} \
                     temporary values on the {STACK_SIZE}-byte eBPF stack"
                ),
            ));
        }
        let slot = TEMPS - 8 * self.temps as i16;
        self.temps += 1;
        self.most_temps = self.most_temps.max(self.temps);
        Ok(slot)
    }

    // Looks up `index` in a per-CPU array, leaving a pointer to the current
    // CPU's value in r0, or null.
    fn lookup_array(&mut self, map: MapId, index: i32) {
        self.b.emit(Insn::StoreImm {
            size: Size::U32,
            dst: Reg::R10,
            off: ARRAY_KEY,
            imm: index,
        });
        self.b.emit(Insn::LoadMap { dst: Reg::R1, map });
        self.mov(Reg::R2, Operand::Reg(Reg::R10));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(ARRAY_KEY.into()));
        self.b.emit(Insn::Call(BpfHelperFunction::MapLookupElem));
    }

    // Adds 1 to the u64 that r0 points to. The value is per-CPU, so this
    // doesn't need to be atomic.
    fn increment_r0(&mut self) {
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst: Reg::R1,
            src: Reg::R0,
            off: 0,
        });
        self.alu(AluOp::Add, Reg::R1, Operand::Imm(1));
        self.store_u64(Reg::R0, 0, Reg::R1);
    }

    // Loads a constant. This uses a 32-bit immediate if sign-extending it
    // gives back `value`, and a two-slot 64-bit load otherwise.
    fn load_const(&mut self, dst: Reg, value: u64) {
        match i32::try_from(value as i64) {
            Ok(imm) => self.mov(dst, Operand::Imm(imm)),
            Err(_) => self.b.emit(Insn::LoadImm64 { dst, imm: value }),
        }
    }

    fn mov(&mut self, dst: Reg, src: Operand) {
        self.alu(AluOp::Mov, dst, src);
    }

    fn alu(&mut self, op: AluOp, dst: Reg, src: Operand) {
        self.b.emit(Insn::Alu64 { op, dst, src });
    }

    // Writes a stack into a key at `off` in scratch. The key holds a hash of
    // the frames, which are saved in the stacks map under that hash. For a
    // user stack, the process ID follows it. The top bit of the hash is always
    // set. If it isn't, the word is instead the error returned by
    // `bpf_get_stack`, for userspace to report.
    //
    // This uses a hash map, which keeps stacks whose hashes collide in the
    // same bucket. The kernel's own stack trace map instead refuses a stack if
    // its bucket already holds another one.
    //
    // If there are fewer than `MAX_STACK_DEPTH` frames, the rest of the saved
    // value is left over from earlier stacks, so userspace only reads `depth`
    // of them.
    fn stack(&mut self, user: bool, depth: u8, off: i16) -> Result<(), Diagnostic> {
        let stacks = self.stacks.expect("a stack map when stacks are used");
        let failed = self.b.label();
        let done = self.b.label();
        // bpf_get_stack(ctx, frames, size, flags) zeroes the part of the
        // buffer that it doesn't fill, so what was there before doesn't affect
        // the hash or the saved frames.
        self.mov(Reg::R1, Operand::Reg(Reg::R6));
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(self.stack_base.into()));
        let build_ids = user && self.build_ids;
        let frame_size = if build_ids { BUILD_ID_FRAME_SIZE } else { 8 };
        let words = (u32::from(depth) * frame_size / 8) as i16;
        self.mov(Reg::R3, Operand::Imm(8 * i32::from(words)));
        let flags = match (user, build_ids) {
            (false, _) => 0,
            (true, false) => BPF_F_USER_STACK,
            (true, true) => BPF_F_USER_STACK | BPF_F_USER_BUILD_ID,
        };
        self.mov(Reg::R4, Operand::Imm(flags));
        self.b.emit(Insn::Call(BpfHelperFunction::GetStack));
        self.b.jump_if(JmpOp::Slt, Reg::R0, Operand::Imm(0), failed);

        // h = (h ^ word) * M; h ^= h >> 32, over every word.
        self.mov(Reg::R1, Operand::Imm(0));
        self.b.emit(Insn::LoadImm64 {
            dst: Reg::R4,
            imm: STACK_HASH_MULTIPLIER,
        });
        for word in 0..words {
            self.b.emit(Insn::Load {
                size: Size::U64,
                dst: Reg::R2,
                src: Reg::R7,
                off: self.stack_base + 8 * word,
            });
            self.alu(AluOp::Xor, Reg::R1, Operand::Reg(Reg::R2));
            self.alu(AluOp::Mul, Reg::R1, Operand::Reg(Reg::R4));
            self.mov(Reg::R2, Operand::Reg(Reg::R1));
            self.alu(AluOp::Rsh, Reg::R2, Operand::Imm(32));
            self.alu(AluOp::Xor, Reg::R1, Operand::Reg(Reg::R2));
        }
        self.mov(Reg::R2, Operand::Imm(1));
        self.alu(AluOp::Lsh, Reg::R2, Operand::Imm(63));
        self.alu(AluOp::Or, Reg::R1, Operand::Reg(Reg::R2));
        self.store_u64(Reg::R7, off, Reg::R1);

        // Save the frames, unless there is already a stack with this hash. If
        // the map is full, the key refers to a stack that isn't there, which
        // userspace reports as lost.
        self.b.emit(Insn::LoadMap {
            dst: Reg::R1,
            map: stacks,
        });
        self.mov(Reg::R2, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R2, Operand::Imm(off.into()));
        self.mov(Reg::R3, Operand::Reg(Reg::R7));
        self.alu(AluOp::Add, Reg::R3, Operand::Imm(self.stack_base.into()));
        self.mov(Reg::R4, Operand::Imm(BPF_NOEXIST));
        self.b.emit(Insn::Call(BpfHelperFunction::MapUpdateElem));
        self.b.jump(done);

        self.b.bind(failed);
        self.mov(Reg::R1, Operand::Imm(0));
        self.alu(AluOp::Sub, Reg::R1, Operand::Reg(Reg::R0));
        self.store_u64(Reg::R7, off, Reg::R1);

        self.b.bind(done);
        if user {
            self.store_process(off + 8)?;
        }
        Ok(())
    }

    // Writes the process ID as a u64 at `off`. If the kernel's types allow it,
    // the upper half then gets the identity of the program run by the process.
    fn store_process(&mut self, off: i16) -> Result<(), Diagnostic> {
        self.b
            .emit(Insn::Call(BpfHelperFunction::GetCurrentPidTgid));
        self.alu(AluOp::Rsh, Reg::R0, Operand::Imm(32));
        self.store_u64(Reg::R7, off, Reg::R0);
        if let Some(image) = self.image {
            self.expr(image)?;
            self.b.emit(Insn::Store {
                size: Size::U32,
                dst: Reg::R7,
                off: off + 4,
                src: Reg::R0,
            });
        }
        Ok(())
    }

    fn store_u64(&mut self, dst: Reg, off: i16, src: Reg) {
        self.b.emit(Insn::Store {
            size: Size::U64,
            dst,
            off,
            src,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Bucket;
    use crate::syntax::parser::parse;
    use crate::syntax::span::Source;
    use crate::types;
    use crate::types::target::EveryTracepoint;

    fn compile_ok(text: &str) -> Compiled {
        let source = Source::new("-e", text).unwrap();
        let result = parse(&source)
            .and_then(|script| types::check(&source, &script, &EveryTracepoint))
            .and_then(|checked| compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None));
        result.unwrap_or_else(|d| panic!("{}", d.render(&source)))
    }

    #[test]
    fn reads_ids_in_scrys_pid_namespace() {
        let text = "tracepoint:a:b { @[pid(curr_ns), tid(curr_ns), pid(init)] = count(); }";
        let source = Source::new("-e", text).unwrap();
        let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
        let calls = |namespace| {
            let compiled = compile_in(
                &checked.script,
                DEFAULT_MAP_ENTRIES,
                &[],
                None,
                namespace,
                false,
            )
            .unwrap();
            let listing = listing(&compiled.object.programs[0]);
            listing.matches("call bpf_get_ns_current_pid_tgid").count()
        };
        // In the initial namespace, these are the same as `pid` and `tid`.
        assert_eq!(calls(None), 0);
        assert_eq!(
            calls(Some(PidNamespace {
                dev: 4,
                ino: 0xf000_0001
            })),
            2
        );
    }

    #[test]
    fn returns_from_one_pair_handler_only() {
        let length = |handlers: &str| {
            let compiled = compile_ok(&format!(
                "pair io[tid] = tracepoint:a:start -> tracepoint:a:end\n{handlers}"
            ));
            let end = compiled.object.programs.last().unwrap();
            listing(end).lines().count()
        };
        let one = length("io:end { return; }");
        let two = length("io:end { return; } io:end { @n = count(); }");
        assert!(two > one + 5, "{one} {two}");
        // The handler after an `exit()` can't be reached, so it isn't
        // generated.
        let exits = length("io:end { exit(); } io:end { @n = count(); }");
        assert_eq!(exits, length("io:end { exit(); }"));
    }

    #[test]
    fn only_walks_kept_stacks_at_the_start() {
        let compiled = compile_ok("pair nested io[tid] = tracepoint:a:start with { k = kstack, u = ustack } -> tracepoint:a:end
            tracepoint:a:other { @[io[tid].u] = count(); }
            io:end { @us[io.k, io.u] = hist(io.ns); }");
        assert_eq!(compiled.pairs[0].value.size, 32);
        let programs = &compiled.object.programs;
        assert_eq!(
            listing(&programs[0]).matches("call bpf_get_stack").count(),
            2
        );
        for program in &programs[1..] {
            assert!(!listing(program).contains("call bpf_get_stack"));
        }
        assert!(
            compile_ok("pair io[tid] = tracepoint:a:start with { k = kstack } -> tracepoint:a:end")
                .stacks
                .is_some()
        );
    }

    #[test]
    fn keeps_the_program_image_with_user_stacks_and_addresses() {
        let text = "tracepoint:sched:sched_switch { @[ustack, usym(0x1000)] = count(); }";
        let source = Source::new("-e", text).unwrap();
        let mut script = parse(&source)
            .and_then(|script| types::check(&source, &script, &EveryTracepoint))
            .unwrap()
            .script;
        let stores = |script: &TypedScript| {
            let compiled = compile(script, DEFAULT_MAP_ENTRIES, &[], None).unwrap();
            let listing = listing(&compiled.object.programs[0]);
            listing.matches("*(u32 *)(r7").count()
        };
        assert_eq!(stores(&script), 0);
        script.image = Some(TypedExpr {
            kind: TypedExprKind::Int(7),
            ty: Type::U64,
            span: Span::new(0, 0),
        });
        // Over the upper half of the process ID after each.
        assert_eq!(stores(&script), 2);
    }

    #[test]
    fn reads_user_stacks_by_build_id_when_asked() {
        let text = "tracepoint:sched:sched_switch { @[kstack, ustack] = count(); }";
        let source = Source::new("-e", text).unwrap();
        let checked = parse(&source)
            .and_then(|script| types::check(&source, &script, &EveryTracepoint))
            .unwrap();
        let compiled =
            compile_in(&checked.script, DEFAULT_MAP_ENTRIES, &[], None, None, true).unwrap();
        assert!(compiled.build_ids);
        let def = &compiled.object.maps[compiled.stacks.unwrap().0];
        assert_eq!(def.value_size, 32 * 127);
        let listing = listing(&compiled.object.programs[0]);
        // The kernel stack's size and flags, then the user stack's.
        assert!(listing.contains("r3 = 1016\n"), "{listing}");
        assert!(listing.contains("r3 = 4064\n"), "{listing}");
        assert!(
            listing.contains(&format!("r4 = {}\n", (1 << 8) | (1 << 11))),
            "{listing}"
        );

        // Kernel stacks alone don't need it.
        let source = Source::new("-e", "tracepoint:a:b { @[kstack] = count(); }").unwrap();
        let checked = parse(&source)
            .and_then(|script| types::check(&source, &script, &EveryTracepoint))
            .unwrap();
        let compiled =
            compile_in(&checked.script, DEFAULT_MAP_ENTRIES, &[], None, None, true).unwrap();
        assert!(!compiled.build_ids);
    }

    #[test]
    fn keeps_stacks_in_a_stack_map() {
        let compiled = compile_ok("tracepoint:sched:sched_switch { @[ustack] = count(); }");
        let stacks = compiled.stacks.expect("a stack map");
        let def = &compiled.object.maps[stacks.0];
        assert_eq!(
            (def.kind, def.key_size, def.value_size),
            (MapType::Hash, 8, 8 * 127)
        );
        assert_eq!(def.max_entries, DEFAULT_MAP_ENTRIES);
        let listing = listing(&compiled.object.programs[0]);
        assert!(listing.contains("call bpf_get_stack"), "{listing}");
        assert!(
            compile_ok("tracepoint:sched:sched_switch { @[comm] = count(); }")
                .stacks
                .is_none()
        );
    }

    // Disassembles the program and its callbacks, one instruction per line,
    // with slot numbers as in the verifier's log.
    fn listing(program: &Program) -> String {
        let mut out = String::new();
        let mut slot = 0;
        for (insn, _) in program.linked() {
            out.push_str(&format!("{slot:>3}: {insn}\n"));
            slot += insn.slots();
        }
        out
    }

    // Null and error pointers are never passed to the helper.
    #[test]
    fn checks_the_pointer_socket_cookie_follows() {
        let text = "fentry:inet_sendmsg { @[socket_cookie(args.sock->sk)] = count(); }";
        let source = Source::new("-e", text).unwrap();
        let checked = types::check(
            &source,
            &parse(&source).unwrap(),
            &crate::types::target::FakeKernel { bpf_loop: true },
        )
        .unwrap();
        let compiled = compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None).unwrap();
        let program = &compiled.object.programs[0];
        let lines: Vec<String> = program.insns.iter().map(|i| i.to_string()).collect();
        let call = lines
            .iter()
            .position(|l| l == "call bpf_get_socket_cookie")
            .unwrap();
        assert_eq!(
            lines[call - 4..=call + 2],
            [
                "r1 = *(u64 *)(r6 + 0)",
                "r1 = *(u64 *)(r1 + 24)",
                "if r1 == 0 goto +3",
                "if r1 >= -4095 goto +2",
                "call bpf_get_socket_cookie",
                "goto +1",
                "r0 = 0",
            ]
        );
    }

    #[test]
    fn runs_long_loops_as_callbacks() {
        let text =
            "tracepoint:a:b { for $i in 0..args.a { @n = count(); if ($i == 3) { break; } } }";
        let source = Source::new("-e", text).unwrap();
        let checked = types::check(
            &source,
            &parse(&source).unwrap(),
            &crate::types::target::FakeKernel { bpf_loop: true },
        )
        .unwrap();
        let compiled = compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None).unwrap();
        let program = &compiled.object.programs[0];
        assert_eq!(program.callbacks.len(), 1);
        let listing = listing(program);
        assert!(listing.contains("r2 = callback#0 ll"), "{listing}");
        assert!(listing.contains("call bpf_loop"), "{listing}");
        // The callback reloads the context and scratch pointers. For `break`,
        // it sets the flag on the program's stack and returns 1.
        let callback = &program.callbacks[0];
        let lines: Vec<String> = callback.insns.iter().map(|i| i.to_string()).collect();
        assert_eq!(
            lines[..3],
            [
                "*(u64 *)(r10 - 32) = r2",
                "r6 = *(u64 *)(r2 + 0)",
                "*(u32 *)(r10 - 8) = 0",
            ],
            "{listing}"
        );
        assert!(
            lines.iter().any(|l| l == "*(u64 *)(r1 + 8) = 1"),
            "{listing}"
        );
        assert_eq!(callback.insns.last(), Some(&Insn::Exit));
    }

    // Linux 6.8 adds the stack of a `bpf_loop` callback to its program's, each
    // rounded up to 32 bytes, and refuses a total of more than 512 bytes.
    #[test]
    fn keeps_a_program_and_its_callbacks_within_one_stack() {
        // Use the stack that scry gives scripts, because the frames of a debug
        // build are large.
        crate::syntax::on_script_stack(keeps_within_one_stack).unwrap();
    }

    fn keeps_within_one_stack() {
        // `pid + (pid + (...))` keeps n temporaries at once. With the update
        // slot above them, that takes 24 + 8n bytes.
        let compile_nested = |n: usize| {
            let expr = (0..n).fold("pid".to_string(), |acc, _| format!("pid + ({acc})"));
            let text =
                format!("tracepoint:a:b /({expr}) > 0/ {{ for $i in 0..pid {{ @c = count(); }} }}");
            let source = Source::new("-e", text).unwrap();
            let checked = types::check(
                &source,
                &parse(&source).unwrap(),
                &crate::types::target::FakeKernel { bpf_loop: true },
            )
            .unwrap();
            compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None)
        };
        // 480 bytes for the program, and 32 for the callback.
        let compiled = compile_nested(57).unwrap();
        assert_eq!(compiled.object.programs[0].callbacks.len(), 1);
        // 488 bytes, rounded up to 512, and 32.
        let err = compile_nested(58).unwrap_err();
        assert_eq!(err.code, Code::ExpressionTooComplex);
        assert_eq!(
            err.message,
            "this probe needs 544 bytes of stack with its loop bodies, over the limit of 512"
        );
    }

    #[test]
    fn compiles_the_milestone_one_script() {
        let compiled =
            compile_ok("tracepoint:raw_syscalls:sys_enter /pid != 0/ { @[comm] = count(); }");
        assert_eq!(
            listing(&compiled.object.programs[0]),
            "  0: r6 = r1
  1: *(u32 *)(r10 - 8) = 0
  2: r1 = map#2 ll
  4: r2 = r10
  5: r2 += -8
  6: call bpf_map_lookup_elem
  7: if r0 == 0 goto +45
  8: r7 = r0
  9: call bpf_get_current_pid_tgid
 10: r0 >>= 32
 11: *(u64 *)(r10 - 32) = r0
 12: r0 = 0
 13: r1 = *(u64 *)(r10 - 32)
 14: r2 = r0
 15: r0 = 1
 16: if r1 != r2 goto +1
 17: r0 = 0
 18: if r0 == 0 goto +34
 19: *(u64 *)(r7 + 0) = 0
 20: *(u64 *)(r7 + 8) = 0
 21: r1 = r7
 22: r1 += 0
 23: r2 = 16
 24: call bpf_get_current_comm
 25: r1 = map#0 ll
 27: r2 = r7
 28: call bpf_map_lookup_elem
 29: if r0 == 0 goto +4
 30: r1 = *(u64 *)(r0 + 0)
 31: r1 += 1
 32: *(u64 *)(r0 + 0) = r1
 33: goto +19
 34: *(u64 *)(r10 - 24) = 1
 35: r1 = map#0 ll
 37: r2 = r7
 38: r3 = r10
 39: r3 += -24
 40: r4 = 0
 41: call bpf_map_update_elem
 42: if r0 == 0 goto +10
 43: *(u32 *)(r10 - 8) = 0
 44: r1 = map#1 ll
 46: r2 = r10
 47: r2 += -8
 48: call bpf_map_lookup_elem
 49: if r0 == 0 goto +3
 50: r1 = *(u64 *)(r0 + 0)
 51: r1 += 1
 52: *(u64 *)(r0 + 0) = r1
 53: r0 = 0
 54: exit
"
        );
    }

    #[test]
    fn lays_out_the_maps() {
        let compiled = compile_ok(
            "tracepoint:a:b { @[comm] = count(); @n[pid, comm, tid] = count(); @total = count(); }",
        );
        let defs: Vec<_> = compiled
            .object
            .maps
            .iter()
            .map(|d| {
                (
                    d.name.as_str(),
                    d.kind,
                    d.key_size,
                    d.value_size,
                    d.max_entries,
                )
            })
            .collect();
        assert_eq!(
            defs,
            [
                ("m0", MapType::PerCpuHash, 16, 8, DEFAULT_MAP_ENTRIES),
                ("m1", MapType::PerCpuHash, 32, 8, DEFAULT_MAP_ENTRIES),
                ("m2", MapType::PerCpuArray, 4, 8, 1),
                // One counter per map, then lost events, then loops that
                // reached their limit.
                ("errors", MapType::PerCpuArray, 4, 8, 5),
                ("scratch", MapType::PerCpuArray, 4, 32, 1),
            ]
        );
        assert_eq!(
            compiled.maps[1].key.fields,
            [(Type::U64, 0), (Type::Str { len: 16 }, 8), (Type::U64, 24)]
        );
        assert_eq!(compiled.errors, MapId(3));
    }

    #[test]
    fn keyless_maps_skip_the_scratch_buffer() {
        let compiled = compile_ok("tracepoint:a:b { @total = count(); }");
        let text = listing(&compiled.object.programs[0]);
        assert!(!text.contains("r7"), "{text}");
        assert!(!text.contains("bpf_map_update_elem"), "{text}");
    }

    #[test]
    fn loops_through_maps_with_a_callback() {
        let compile_for = |text: &str| {
            let source = Source::new("-e", text).unwrap();
            let target = crate::types::target::FakeKernel { bpf_loop: true };
            parse(&source)
                .and_then(|script| types::check(&source, &script, &target))
                .and_then(|checked| compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None))
        };
        let text = "kprobe:vfs_read { @a[comm, tid] = 1; }
             kprobe:vfs_write { for ($c, $t, $v) in @a { if ($v == 1) { delete(@a[$c, $t]); } } }";
        let compiled = compile_for(text).unwrap();
        let program = &compiled.object.programs[1];
        assert_eq!(program.callbacks.len(), 1);
        assert_eq!(program.callbacks[0].kind, CallbackKind::MapElement);
        let calls = |insns: &[Insn], helper| {
            let call = Insn::Call(helper);
            insns.iter().filter(|i| **i == call).count()
        };
        assert_eq!(calls(&program.insns, BpfHelperFunction::ForEachMapElem), 1);
        let body = &program.callbacks[0].insns;
        assert_eq!(calls(body, BpfHelperFunction::MapDeleteElem), 1);

        // A probe has to get through the whole map.
        let err = compile_for(&format!("let @a = hash(10001); {text}")).unwrap_err();
        assert_eq!(
            err.message,
            "`@a` can hold 10001 entries, but a loop in a probe goes through at most 10000"
        );
        compile_for(&format!("let @a = lruhash(10000); {text}")).unwrap();
    }

    #[test]
    fn makes_maps_as_declared() {
        let compiled = compile_ok(
            "let @seen = lruhash(10); let @n = percpulruhash(20); let @s = percpuhash(9000);
             kprobe:vfs_read {
                 @seen[tid] = 1; @n[tid] = count(); @s[kstack] = count(); @other[tid] = 1;
                 delete(@seen[tid]);
             }",
        );
        let map = |name: &str| {
            let map = compiled.object.maps.iter().find(|m| m.name == name);
            map.map(|m| (m.kind, m.max_entries)).unwrap()
        };
        assert_eq!(map("m0"), (MapType::LruHash, 10));
        assert_eq!(map("m1"), (MapType::LruPerCpuHash, 20));
        assert_eq!(map("m2"), (MapType::PerCpuHash, 9000));
        assert_eq!(map("m3"), (MapType::Hash, DEFAULT_MAP_ENTRIES));
        // Room for every stack in the largest map that has stacks.
        assert_eq!(map("stacks"), (MapType::Hash, 9000));
        // Counters for four maps, lost events and loops that reached their
        // limit, then the stored keys of the two maps that evict entries.
        assert_eq!(map("errors"), (MapType::PerCpuArray, 8));
        let stored: Vec<_> = compiled.maps.iter().map(|m| m.stored).collect();
        assert_eq!(stored, [Some(6), Some(7), None, None]);
    }

    #[test]
    fn deletes_keyless_maps_and_histograms() {
        let compiled = compile_ok(
            "tracepoint:a:b { @total = count(); @h[pid] = hist(pid); }\ntracepoint:c:d { delete(@total); delete(@h[1]); }",
        );
        // A map with no key that is deleted from is a hash with a key of 8
        // zero bytes.
        let total = &compiled.object.maps[0];
        assert_eq!((total.kind, total.key_size), (MapType::PerCpuHash, 8));
        let deletes = |program: &Program| {
            program
                .insns
                .iter()
                .filter(|i| matches!(i, Insn::Call(BpfHelperFunction::MapDeleteElem)))
                .count()
        };
        // One for @total, then one for each of the histogram's 66 buckets.
        assert_eq!(deletes(&compiled.object.programs[1]), 1 + 66);
    }

    #[test]
    fn makes_one_program_per_block() {
        let compiled = compile_ok(
            "tracepoint:a:b, tracepoint:c:d { @ = count() }\ntracepoint:e:f { @ = count() }",
        );
        let programs = &compiled.object.programs;
        let names: Vec<_> = programs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["p0", "p1"]);
        assert_eq!(programs[0].attach.len(), 2);
        assert_eq!(compiled.object.maps.len(), 3, "both blocks share @");
    }

    #[test]
    fn gives_every_instruction_a_span() {
        let text = "tracepoint:a:b /pid > 1 && tid < 2/ { @[comm, pid] = count(); }";
        let compiled = compile_ok(text);
        let program = &compiled.object.programs[0];
        assert_eq!(program.spans.len(), program.insns.len());
        let covered: Vec<_> = program
            .insns
            .iter()
            .zip(&program.spans)
            .filter(|(insn, _)| matches!(insn, Insn::Call(BpfHelperFunction::GetCurrentComm)))
            .map(|(_, span)| &text[span.range()])
            .collect();
        assert_eq!(covered, ["comm"]);
    }

    #[test]
    fn loads_constants_by_size() {
        let text = |n: &str| {
            let compiled = compile_ok(&format!("tracepoint:a:b /{n}/ {{ }}"));
            listing(&compiled.object.programs[0])
        };
        assert!(text("2147483647").contains("r0 = 2147483647\n"));
        assert!(text("2147483648").contains("r0 = 0x80000000 ll\n"));
        assert!(text("0xffffffffffffffff").contains("r0 = -1\n"));
        assert!(text("0xffffffff80000000").contains("r0 = -2147483648\n"));
    }

    #[test]
    fn short_circuits_logical_operators() {
        let compiled = compile_ok("tracepoint:a:b /pid && tid/ { }");
        let text = listing(&compiled.object.programs[0]);
        assert_eq!(text.matches("call bpf_get_current_pid_tgid").count(), 2);
        assert!(text.contains("if r0 == 0 goto"), "{text}");
    }

    #[test]
    fn compares_and_shifts_by_signedness() {
        let unsigned = listing(
            &compile_ok("tracepoint:a:b /pid < tid && pid >> 1/ { }")
                .object
                .programs[0],
        );
        assert!(unsigned.contains("if r1 < r2 goto"), "{unsigned}");
        assert!(unsigned.contains("r1 >>= r0"), "{unsigned}");
        let signed = listing(
            &compile_ok("tracepoint:a:b /pid < -1 && -pid >> 1/ { }")
                .object
                .programs[0],
        );
        assert!(signed.contains("if r1 s< r2 goto"), "{signed}");
        assert!(signed.contains("r1 s>>= r0"), "{signed}");
    }

    #[test]
    fn keeps_scratch_variables_after_keys_and_records() {
        let compiled = compile_ok(
            "tracepoint:a:b { $x = args.a; $s = comm; @[$s, $x] = count(); printf(\"%s\", $s); }",
        );
        let scratch = compiled
            .object
            .maps
            .iter()
            .find(|d| d.name == "scratch")
            .unwrap();
        // A 24-byte key, a 24-byte record, then 8 bytes for `$x` and 16 for
        // `$s`.
        assert_eq!(scratch.value_size, 24 + 8 + 16);
        let listing = listing(&compiled.object.programs[0]);
        assert!(listing.contains("*(u64 *)(r7 + 24) = r0"), "{listing}");
        // `$s` is zeroed, filled by bpf_get_current_comm, then copied into
        // the key a word at a time.
        assert!(listing.contains("*(u64 *)(r7 + 32) = 0"), "{listing}");
        assert!(listing.contains("*(u64 *)(r7 + 40) = 0"), "{listing}");
        assert!(listing.contains("r0 = *(u64 *)(r7 + 40)"), "{listing}");
        assert!(listing.contains("r0 = *(u64 *)(r7 + 24)"), "{listing}");
    }

    #[test]
    fn leaves_out_excluded_processes_first() {
        let source = Source::new("-e", "tracepoint:a:b { @n = count(); }").unwrap();
        let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
        let exclude = [4242, 77].map(|pid| Process {
            pid,
            name: Vec::new(),
        });
        let compiled = compile(&checked.script, DEFAULT_MAP_ENTRIES, &exclude, None).unwrap();
        let text = listing(&compiled.object.programs[0]);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[1].contains("call"), "{text}");
        assert!(lines[2].contains(">>= 32"), "{text}");
        assert!(
            lines[3].contains("== 4242") && lines[4].contains("== 77"),
            "{text}"
        );
        assert_eq!(compiled.excluded, exclude);
        let plain = listing(
            &compile_ok("tracepoint:a:b { @n = count(); }")
                .object
                .programs[0],
        );
        assert!(!plain.lines().nth(1).unwrap().contains("call"), "{plain}");
    }

    #[test]
    fn truncates_char_arrays_at_the_nul() {
        let compiled = compile_ok("tracepoint:a:b { @[args.name] = count(); }");
        let listing = listing(&compiled.object.programs[0]);
        // `char name[13]` takes two words, each checked for a zero byte.
        assert_eq!(
            listing.matches("0x8080808080808080").count(),
            2,
            "{listing}"
        );
    }

    #[test]
    fn compares_strings_a_word_at_a_time() {
        let compiled =
            compile_ok(r#"tracepoint:a:b /comm == "systemd-journal"/ { @n = count(); }"#);
        let text = listing(&compiled.object.programs[0]);
        // Two words of `comm` (16 bytes) are compared with the literal's,
        // including its NUL: "systemd-" and "journal\0".
        assert!(
            text.contains(&format!("{:#x}", u64::from_le_bytes(*b"systemd-"))),
            "{text}"
        );
        assert!(
            text.contains(&format!("{:#x}", u64::from_le_bytes(*b"journal\0"))),
            "{text}"
        );
        assert_eq!(text.matches("if r1 != r2").count(), 2, "{text}");
        // Scratch holds an 8-byte record header, then the comparison area.
        let scratch = compiled
            .object
            .maps
            .iter()
            .find(|d| d.name == "scratch")
            .unwrap();
        assert_eq!(scratch.value_size, RECORD_HEADER_SIZE + COMPARE_AREA);

        // The result is known at compile time for two literals, or for a
        // literal that is too long to match.
        for (predicate, result) in [
            (r#""ab" == "ab""#, 1),
            (r#""ab" != "ab""#, 0),
            (r#""ab" == "abc""#, 0),
            (r#"comm == "a-name-of-16-chars""#, 0),
        ] {
            let compiled = compile_ok(&format!("tracepoint:a:b /{predicate}/ {{ @n = count(); }}"));
            let text = listing(&compiled.object.programs[0]);
            assert!(!text.contains("if r1 != r2"), "{predicate}: {text}");
            assert!(
                text.contains(&format!("r0 = {result}\n")),
                "{predicate}: {text}"
            );
        }
    }

    #[test]
    fn buckets_values_by_powers_of_two() {
        let cases = [
            (0, false, 1),
            (1, false, 2),
            (2, false, 3),
            (3, false, 3),
            (4, false, 4),
            (1023, false, 11),
            (1024, false, 12),
            (u64::MAX, false, 65),
            (u64::MAX, true, 0),
            (-5i64 as u64, true, 0),
            (i64::MAX as u64, true, 64),
        ];
        for (value, signed, bucket) in cases {
            assert_eq!(hist_bucket(value, signed), bucket, "{value} {signed}");
            if bucket > 0 {
                let (min, max) = Bucket {
                    index: bucket,
                    count: 1,
                }
                .range();
                assert!(min <= i128::from(value) && i128::from(value) <= max);
            }
        }
    }

    #[test]
    fn keys_histograms_by_bucket() {
        let compiled = compile_ok(
            "tracepoint:raw_syscalls:sys_enter { @h = hist(pid); @k[comm] = hist(args.a); }",
        );
        assert!(compiled.maps.iter().all(CompiledMap::has_buckets));
        assert_eq!(compiled.maps[0].kernel_key_size(), 8);
        assert_eq!(compiled.maps[1].kernel_key_size(), 24);
        let listing = listing(&compiled.object.programs[0]);
        // Each histogram takes six halving steps for floor(log2), and the
        // bucket is stored after the key.
        assert_eq!(listing.matches("r2 >>= 32").count(), 2, "{listing}");
        assert!(listing.contains("*(u64 *)(r7 + 0) = r0"), "{listing}");
        assert!(listing.contains("*(u64 *)(r7 + 16) = r0"), "{listing}");

        let text = format!(
            "tracepoint:a:b {{ @[{}] = hist(1); }}",
            ["comm"; 8].join(", ")
        );
        let source = Source::new("-e", &text).unwrap();
        let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
        let err = compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None).unwrap_err();
        assert_eq!(err.code, Code::MapKeyTooLarge);
        assert!(err.message.contains("136 bytes"), "{}", err.message);

        // Scratch holds the key and the bucket.
        let scratch = |compiled: &Compiled| {
            let def = compiled.object.maps.iter().find(|d| d.name == "scratch");
            def.unwrap().value_size
        };
        assert_eq!(
            scratch(&compile_ok("tracepoint:a:b { @[tid] = hist(1); }")),
            16
        );
    }

    #[test]
    fn reads_the_latest_open_start() {
        let compiled = compile_ok(
            "pair nested r[tid] = tracepoint:a:b with { n = pid } -> tracepoint:a:c
             tracepoint:a:d { @ = r[tid].n; }",
        );
        let text = listing(compiled.object.programs.last().unwrap());
        // The top of the stack, its count checked as an unsigned bound.
        assert!(text.contains("r1 -= 1"), "{text}");
        assert!(
            text.contains(&format!("if r1 >= {MAX_NESTING} goto")),
            "{text}"
        );
        assert!(text.contains("r1 *= 16"), "{text}");
        assert!(text.contains("r0 += r1"), "{text}");
        // The kept value is after the start time.
        assert!(text.contains("r0 = *(u64 *)(r0 + 8)"), "{text}");
    }

    #[test]
    fn keeps_strings_after_their_keys() {
        let compiled =
            compile_ok("tracepoint:a:b { @s[tid] = comm; @t = @s[tid]; printf(\"%s\", @s[tid]); }");
        // A map of strings with no key is a hash with a key of 8 zero bytes.
        assert!(!compiled.maps[1].is_array());
        assert_eq!(compiled.maps[1].kernel_key_size(), 8);
        let def = |name: &str| {
            compiled
                .object
                .maps
                .iter()
                .find(|d| d.name == name)
                .unwrap()
        };
        assert_eq!(def("m0").value_size, 16);
        let text = listing(&compiled.object.programs[0]);
        // The value, `comm`, is built after the 8-byte key, and the update
        // uses it from there.
        assert!(
            text.contains("r1 += 8\n") || text.contains("r1 += 8"),
            "{text}"
        );
        assert!(text.contains("r3 += 8"), "{text}");
        // A read copies the map's two words.
        assert_eq!(text.matches("r1 = *(u64 *)(r0 + 8)").count(), 2, "{text}");
    }

    #[test]
    fn builds_nested_read_keys_in_their_own_areas() {
        let scratch = |compiled: &Compiled| {
            let def = compiled.object.maps.iter().find(|d| d.name == "scratch");
            def.unwrap().value_size
        };
        let one = compile_ok("tracepoint:a:b { @x[tid] = 1; @y = @x[tid]; }");
        let two = compile_ok("tracepoint:a:b { @x[tid] = 1; @y = @x[@x[tid]]; }");
        // One more 8-byte key area.
        assert_eq!(scratch(&two), scratch(&one) + 8);
        let text = listing(&two.object.programs[0]);
        // The outer key is in the first area and the inner one in the next.
        // The result of the inner read is stored in the outer key.
        let base = scratch(&one) as usize - 8;
        let inner = format!("*(u64 *)(r7 + {}) = r0", base + 8);
        let outer = format!("*(u64 *)(r7 + {base}) = r0");
        let (inner_at, outer_at) = (text.find(&inner), text.rfind(&outer));
        assert!(inner_at.is_some() && outer_at > inner_at, "{text}");

        let source_text = "tracepoint:a:b { @x[tid] = 1; @y = @x[@x[@x[@x[@x[tid]]]]]; }";
        let source = Source::new("-e", source_text).unwrap();
        let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
        let err = compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None).unwrap_err();
        assert_eq!(err.code, Code::ExpressionTooComplex);
        assert!(err.message.contains("nested 5 deep"), "{}", err.message);
    }

    #[test]
    fn finds_log_linear_buckets_with_a_tree() {
        // Bounds 1, 2, 4, 6, 8 and 10: buckets 0 to 6.
        let compiled = compile_ok("tracepoint:a:b { @ = llhist(pid, 10, 0, 0, 5); }");
        let text = listing(&compiled.object.programs[0]);
        let tree = text
            .lines()
            .skip_while(|line| !line.contains("r1 = *(u64 *)(r10 - 24)"))
            .skip(1)
            .take_while(|line| !line.contains("*(u64 *)(r7 + 0) = r0"))
            .map(|line| line.split_once(": ").unwrap().1)
            .collect::<Vec<_>>();
        // Compare with bound 4 first, then with 1 and 2 below it, or 8, 6 and
        // 10 above it. Every leaf except the last jumps to the store after the
        // tree.
        assert_eq!(
            tree,
            [
                "r2 = 4",
                "if r1 >= r2 goto +10",
                "r2 = 1",
                "if r1 >= r2 goto +2",
                "r0 = 0",
                "goto +19",
                "r2 = 2",
                "if r1 >= r2 goto +2",
                "r0 = 1",
                "goto +15",
                "r0 = 2",
                "goto +13",
                "r2 = 8",
                "if r1 >= r2 goto +6",
                "r2 = 6",
                "if r1 >= r2 goto +2",
                "r0 = 3",
                "goto +7",
                "r0 = 4",
                "goto +5",
                "r2 = 10",
                "if r1 >= r2 goto +2",
                "r0 = 5",
                "goto +1",
                "r0 = 6",
            ]
        );
        // A signed value is compared as signed, so negative values go in
        // bucket 0.
        let signed = compile_ok("tracepoint:a:b { @ = llhist(pid - 5, 10, 0, 0, 5); }");
        assert!(listing(&signed.object.programs[0]).contains("if r1 s>= r2 goto +10"));
    }

    #[test]
    fn emulates_signed_division() {
        let program = &compile_ok("tracepoint:a:b /pid / -2/ { }").object.programs[0];
        let text = listing(program);
        // r1 = pid, r0 = -2 at this point.
        let division = text
            .lines()
            .skip_while(|line| !line.contains("r1 = *(u64 *)(r10 - 32)"))
            .skip(1)
            .take(11)
            .map(|line| line.split_once(": ").unwrap().1)
            .collect::<Vec<_>>();
        assert_eq!(
            division,
            [
                "r2 = 0",
                "if r1 s>= 0 goto +2",
                "r1 = -r1",
                "r2 ^= 1",
                "if r0 s>= 0 goto +2",
                "r0 = -r0",
                "r2 ^= 1",
                "r1 /= r0",
                "if r2 == 0 goto +1",
                "r1 = -r1",
                "r0 = r1",
            ],
            "{text}"
        );
        // The sign of a remainder only depends on the dividend.
        let text = listing(&compile_ok("tracepoint:a:b /pid % -2/ { }").object.programs[0]);
        assert_eq!(text.matches("r2 ^= 1").count(), 1, "{text}");
        assert!(text.contains("r1 %= r0"), "{text}");
    }

    #[test]
    fn sends_printf_and_exit_through_the_ring_buffer() {
        let compiled =
            compile_ok(r#"tracepoint:a:b { printf("%d %s\n", pid, comm); exit(); @x = count(); }"#);
        let ring = compiled.ring.expect("a ring buffer");
        assert_eq!(compiled.object.maps[ring.0].kind, MapType::RingBuf);
        assert_eq!(compiled.object.maps[ring.0].max_entries, RING_BUFFER_SIZE);
        assert_eq!(compiled.formats[0].text, "%d %s\n");
        assert_eq!(compiled.formats[0].args.size, 24);
        let text = listing(&compiled.object.programs[0]);
        let body: Vec<&str> = text
            .lines()
            .map(|line| line.split_once(": ").unwrap().1)
            .collect();
        // The record: zeroed, pid at 8, comm at 16, then the header.
        let start = body
            .iter()
            .position(|l| *l == "*(u64 *)(r7 + 0) = 0")
            .unwrap();
        assert_eq!(
            body[start..start + 20],
            [
                "*(u64 *)(r7 + 0) = 0",
                "*(u64 *)(r7 + 8) = 0",
                "*(u64 *)(r7 + 16) = 0",
                "*(u64 *)(r7 + 24) = 0",
                "call bpf_get_current_pid_tgid",
                "r0 >>= 32",
                "*(u64 *)(r7 + 8) = r0",
                "r1 = r7",
                "r1 += 16",
                "r2 = 16",
                "call bpf_get_current_comm",
                "*(u32 *)(r7 + 0) = 1",
                "*(u32 *)(r7 + 4) = 0",
                "r1 = map#2 ll",
                "r2 = r7",
                "r3 = 32",
                "r4 = 1",
                "call bpf_ringbuf_output",
                "if r0 == 0 goto +10",
                "*(u32 *)(r10 - 8) = 1",
            ],
            "{text}"
        );
        // exit() sends a header-only record, then skips the rest of the block.
        assert_eq!(text.matches("call bpf_ringbuf_output").count(), 2, "{text}");
        assert!(text.contains("*(u32 *)(r7 + 0) = 2"), "{text}");
        assert!(text.contains("r3 = 8"), "{text}");
        // Nothing after `exit()` is generated. `@x` would be map#0.
        assert!(!text.contains("map#0"), "{text}");
    }

    #[test]
    fn has_no_ring_buffer_without_events() {
        let compiled = compile_ok("tracepoint:a:b { @x = count(); }");
        assert!(compiled.ring.is_none());
        assert!(
            compiled
                .object
                .maps
                .iter()
                .all(|m| m.kind != MapType::RingBuf)
        );
    }

    #[test]
    fn reads_tracepoint_arguments() {
        let compiled = compile_ok(
            "tracepoint:a:b /args.a + args.b + args.c + args.big/ { @[args.name, str(args.path, 8)] = count(); }",
        );
        let text = listing(&compiled.object.programs[0]);
        let body: Vec<&str> = text
            .lines()
            .map(|l| l.split_once(": ").unwrap().1)
            .collect();
        // Signed fields narrower than 8 bytes are sign-extended; unsigned and
        // 8-byte ones aren't.
        for expected in [
            ["r0 = *(u32 *)(r6 + 8)", "r0 <<= 32", "r0 s>>= 32"].as_slice(),
            &["r0 = *(u8 *)(r6 + 12)", "r1 = *(u64 *)(r10 - 32)"],
            &["r0 = *(u16 *)(r6 + 14)", "r0 <<= 48", "r0 s>>= 48"],
            &["r0 = *(u64 *)(r6 + 40)", "r1 = *(u64 *)(r10 - 32)"],
            // char name[13] at 16: copied in aligned pieces of 8, 4 and 1.
            &[
                "r0 = *(u64 *)(r6 + 16)",
                "*(u64 *)(r7 + 0) = r0",
                "r0 = *(u32 *)(r6 + 24)",
                "*(u32 *)(r7 + 8) = r0",
                "r0 = *(u8 *)(r6 + 28)",
                "*(u8 *)(r7 + 12) = r0",
            ],
            // A kernel pointer, since `a:b` isn't a syscall tracepoint.
            &[
                "r0 = *(u64 *)(r6 + 32)",
                "r3 = r0",
                "r1 = r7",
                "r1 += 16",
                "r2 = 8",
                "call bpf_probe_read_kernel_str",
            ],
        ] {
            assert!(
                body.windows(expected.len()).any(|w| w == expected),
                "{expected:?} in\n{text}"
            );
        }
        assert_eq!(compiled.maps[0].key.size, 24);
    }

    #[test]
    fn reports_expressions_that_need_too_much_stack() {
        // `1 + (1 + (...))` keeps each left side in a temporary while it
        // evaluates the right side, so n levels need n temporaries at once.
        let nested = |n: usize| {
            let expr = (0..n).fold("1".to_string(), |acc, _| format!("1 + ({acc})"));
            let source = Source::new("-e", format!("tracepoint:a:b /{expr}/ {{ }}")).unwrap();
            let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint);
            compile(&checked.unwrap().script, DEFAULT_MAP_ENTRIES, &[], None)
        };
        // Use the stack that scry gives scripts, because the frames of a debug
        // build are large.
        crate::syntax::on_script_stack(|| {
            assert!(nested(MAX_TEMPS).is_ok());
            let err = nested(MAX_TEMPS + 1).unwrap_err();
            assert_eq!(err.code, Code::ExpressionTooComplex);
        })
        .unwrap();
    }

    #[test]
    fn caps_key_size_and_uses_the_entry_count() {
        let source = Source::new(
            "-e",
            "tracepoint:a:b { @big[comm, comm, comm, comm, comm, comm, comm, comm, pid] = count(); }",
        )
        .unwrap();
        let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
        let err = compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None).unwrap_err();
        assert_eq!(err.code, Code::MapKeyTooLarge);
        assert_eq!(
            err.message,
            "the key of `@big` takes 136 bytes, over the limit of 128"
        );

        let source = Source::new("-e", "tracepoint:a:b { @[pid] = count(); }").unwrap();
        let checked = types::check(&source, &parse(&source).unwrap(), &EveryTracepoint).unwrap();
        let compiled = compile(&checked.script, 10, &[], None).unwrap();
        assert_eq!(compiled.object.maps[0].max_entries, 10);
    }

    mod props {
        use proptest::prelude::*;

        use super::*;
        use crate::codegen::strategies::{FAKE, script};

        proptest! {
            // Statements in a macro compile to the same code as they do where
            // the macro is used.
            #[test]
            fn macros_compile_as_what_they_stand_for(text in script(&FAKE)) {
                let start = "$x = 1; $y = 2; ";
                let mut macros = String::new();
                let mut uses = String::new();
                for (i, line) in text.lines().enumerate() {
                    match line.split_once(start) {
                        Some((head, body)) if !body.contains("return") => {
                            let body = body.strip_suffix('}').unwrap();
                            // The last statement ends with `;`, so it isn't
                            // the macro's value.
                            macros += &format!("macro b{i}($x, $y) {{ {body}; }}\n");
                            uses += &format!("{head}{start}b{i}($x, $y); }}\n");
                        }
                        _ => uses += &format!("{line}\n"),
                    }
                }
                let compiled = |text: &str| {
                    let source = Source::new("-e", text).unwrap();
                    let target = crate::types::target::FakeKernel { bpf_loop: true };
                    parse(&source)
                        .and_then(|script| types::check(&source, &script, &target))
                        .and_then(|checked| compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None))
                        .map(|c| {
                            let programs = c.object.programs.into_iter();
                            programs
                                .map(|p| (p.insns, p.callbacks.into_iter().map(|c| c.insns).collect::<Vec<_>>()))
                                .collect::<Vec<_>>()
                        })
                        .map_err(|d| d.message)
                };
                prop_assert_eq!(compiled(&text), compiled(&(macros + &uses)));
            }

            #[test]
            fn compiles_any_script_or_says_why(text in script(&FAKE), bpf_loop in any::<bool>()) {
                let source = Source::new("-e", text.as_str()).unwrap();
                let target = crate::types::target::FakeKernel { bpf_loop };
                let result = parse(&source)
                    .and_then(|script| types::check(&source, &script, &target))
                    .and_then(|checked| compile(&checked.script, DEFAULT_MAP_ENTRIES, &[], None));
                let compiled = match result {
                    Ok(compiled) => compiled,
                    Err(diagnostic) => {
                        prop_assert!(diagnostic.span.end as usize <= text.len(), "{:?}", diagnostic);
                        diagnostic.render(&source);
                        return Ok(());
                    }
                };
                if let Err(violation) = validate::object(&compiled.object) {
                    return Err(TestCaseError::fail(violation.to_string()));
                }
                for program in &compiled.object.programs {
                    prop_assert_eq!(program.insns.len(), program.spans.len());
                    for callback in &program.callbacks {
                        prop_assert_eq!(callback.insns.len(), callback.spans.len());
                    }
                    for (_, span) in program.linked() {
                        prop_assert!(span.start <= span.end && span.end as usize <= text.len(), "{:?}", span);
                    }
                }
            }
        }
    }
}
