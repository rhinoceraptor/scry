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

mod aggregates;
mod exprs;
mod layout;
mod loops;
mod maps;
mod pairs;
mod plan;
mod strings;
mod values;

use std::time::Duration;

use super::insn::{AluOp, BpfHelperFunction, Insn, JmpOp, MapId, Operand, Reg, Size, SwapWidth};
use super::{Callback, CallbackKind, MapDef, MapType, Object, Program, validate};
use crate::ir::{Builder, Label};
use crate::protocol::{Linear, Process, Report};
use crate::syntax::ast::{BinaryOp, UnaryOp};
use crate::syntax::diagnostic::{Code, Diagnostic};
use crate::syntax::span::Span;
use crate::types::AttachPoint;
use crate::types::{
    BlockKind, Builtin, BytesFrom, Counter, JOIN_ARG_LEN, JOIN_ARGS, Keep, MAX_LONG_LOOP_PASSES,
    MAX_NESTING, MAX_STR_LEN, MapInfo, MapValue, PairInfo, SeriesValue, StartPart, Type,
    TypedBlock, TypedExpr, TypedExprKind, TypedScript, TypedStmt, all_stmts, operation_is_signed,
    reads_var, visit_exprs,
};

pub use layout::{ErrorsLayout, PairCounter};
use layout::{ScratchLayout, block_compare_depth};
use loops::Each;
use plan::{
    MapDefs, check_map_loops, kernel_blocks, kernel_stmts, largest_record, plan_maps, plan_pairs,
};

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
    /// A per-CPU array of `u64` counters, mostly of errors. See
    /// [`Compiled::errors_layout`].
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

    /// Where each counter is in [`Compiled::errors`].
    pub fn errors_layout(&self) -> ErrorsLayout {
        ErrorsLayout::new(self.maps.len(), self.pairs.len())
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
        self.info.value.is_raw()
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

/// How to compile a script.
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// The most entries in each map with a key, unless its declaration says
    /// otherwise. This must be above 0.
    pub map_entries: u32,
    /// The processes in which probes do nothing, of which there can be at most
    /// [`MAX_EXCLUDED`]. Their IDs are kernel tgids, which userspace calls
    /// process IDs.
    pub exclude: &'a [Process],
    /// The only process in which probes do anything.
    pub only: Option<u32>,
    /// The PID namespace that the IDs in `exclude` and `only` are from, if it
    /// isn't the root one.
    pub namespace: Option<PidNamespace>,
    /// Whether user stacks record each frame as a build ID and an offset in
    /// the file. Stacks can then be named after their process has exited, at
    /// the cost of four times the memory and a build ID lookup for every
    /// frame.
    pub build_ids: bool,
}

impl Options<'_> {
    /// Options to trace every process.
    pub fn new(map_entries: u32) -> Options<'static> {
        Options {
            map_entries,
            exclude: &[],
            only: None,
            namespace: None,
            build_ids: false,
        }
    }
}

/// Compiles `script` into an [`Object`] ready for the ELF builder.
pub fn compile(script: &TypedScript, options: &Options) -> Result<Compiled, Diagnostic> {
    let &Options {
        map_entries,
        exclude,
        only,
        namespace,
        build_ids,
    } = options;
    assert!(map_entries > 0, "maps need at least one entry");
    assert!(
        exclude.len() <= MAX_EXCLUDED,
        "too many processes to exclude"
    );
    let mut defs = MapDefs(Vec::new());
    let errors_layout = ErrorsLayout::new(script.maps.len(), script.pairs.len());
    let maps = plan_maps(script, map_entries, errors_layout, &mut defs)?;
    check_map_loops(script, &maps, &defs.0)?;
    let errors = defs.push(MapDef {
        name: "errors".to_string(),
        kind: MapType::PerCpuArray,
        key_size: 4,
        value_size: 8,
        max_entries: errors_layout.size(&maps),
    });
    let pairs = plan_pairs(script, map_entries, &mut defs)?;

    let formats: Vec<CompiledFormat> = script
        .formats
        .iter()
        .map(|f| CompiledFormat {
            text: f.text.clone(),
            args: KeyLayout::new(&f.args),
            report: f.report.clone(),
        })
        .collect();
    let sends_events = kernel_stmts(script).any(|stmt| {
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
    let ring = sends_events.then(|| {
        defs.push(MapDef {
            name: "events".to_string(),
            kind: MapType::RingBuf,
            key_size: 0,
            value_size: 0,
            max_entries: RING_BUFFER_SIZE,
        })
    });

    let mut uses_elapsed = false;
    for block in kernel_blocks(script) {
        visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |e| {
            uses_elapsed |= e.kind == TypedExprKind::Builtin(Builtin::Elapsed);
        });
    }
    let start = uses_elapsed.then(|| defs.push(MapDef::one_u64("start")));
    let probes: usize = kernel_blocks(script).map(|b| b.attach.len()).sum();
    let stopped = (probes >= STOP_FLAG_PROBES).then(|| defs.push(MapDef::one_u64("stopped")));

    let stack_types = || {
        script
            .maps
            .iter()
            .flat_map(|m| &m.key)
            .chain(script.pairs.iter().flat_map(|p| &p.capture_types))
            .filter(|t| matches!(t, Type::Stack { .. }))
    };
    let build_ids = build_ids && stack_types().any(|t| matches!(t, Type::Stack { user: true, .. }));
    // Values are sized for user stacks. Kernel stacks use the start of one.
    let stack_size = MAX_STACK_DEPTH * if build_ids { BUILD_ID_FRAME_SIZE } else { 8 };
    let stacks = stack_types().next().map(|_| {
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
        })
    });

    let layout = ScratchLayout::new(
        script,
        &maps,
        &pairs,
        largest_record(script, &formats),
        if stacks.is_some() { stack_size } else { 0 },
    )?;
    let scratch = defs.push(MapDef {
        name: "scratch".to_string(),
        kind: MapType::PerCpuArray,
        key_size: 4,
        value_size: layout.size,
        max_entries: 1,
    });

    let excluded_pids: Vec<u32> = exclude.iter().map(|p| p.pid).collect();
    let programs = kernel_blocks(script)
        .enumerate()
        .map(|(index, block)| {
            let mut vars = Vec::new();
            let mut off = layout.vars;
            for &size in &block.vars {
                vars.push(off);
                off += size as i16;
            }
            Lower {
                b: Builder::new(block.span),
                vars,
                var_types: &block.var_types,
                var_sizes: &block.vars,
                layout,
                compare_level: 0,
                maps: &maps,
                errors,
                errors_layout,
                formats: &formats,
                ring,
                stacks,
                build_ids,
                image: script.image.as_ref(),
                start,
                stopped,
                read_level: 0,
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
        maps: defs.0,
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

// The load size for an integer of `bytes` bytes, which is 1, 2, 4 or 8.
fn size_of_bytes(bytes: u32) -> Size {
    match bytes {
        8 => Size::U64,
        4 => Size::U32,
        2 => Size::U16,
        _ => Size::U8,
    }
}

struct Lower<'a> {
    b: Builder,
    // The position in scratch of each of the block's variables.
    vars: Vec<i16>,
    var_types: &'a [Type],
    // The size in bytes of each variable.
    var_sizes: &'a [u32],
    layout: ScratchLayout,
    // How many string comparisons are under way, one inside another.
    compare_level: i16,
    maps: &'a [CompiledMap],
    errors: MapId,
    errors_layout: ErrorsLayout,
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
    // How many map reads are under way, one inside another's key.
    read_level: i16,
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
    // The functions `bpf_loop` calls, lowered so far.
    callbacks: Vec<Callback>,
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
        visit_exprs(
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

    fn load_u64(&mut self, dst: Reg, src: Reg, off: i16) {
        self.b.emit(Insn::Load {
            size: Size::U64,
            dst,
            src,
            off,
        });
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
        self.lookup_array(self.errors, self.errors_layout.lost_events() as i32);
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
mod tests;
