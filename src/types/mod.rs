//! Checks a parsed script against the language and the target host, and
//! produces a typed tree for the IR stage. It only accepts what the compiler
//! can generate code for.

mod busy;
mod evaluate;
pub mod events;
mod host;
pub mod iterators;
mod options;
mod pairs;
pub mod pattern;
mod places;
mod probes;
mod strings;
pub mod target;
pub mod tracepoint;

use std::time::Duration;

use crate::format;
use crate::protocol::{LogLinear, Report, Value};
use crate::syntax::ast::{self, AssignOp, BinaryOp, ExprKind, HashKind, Place, StmtKind, UnaryOp};
use crate::syntax::diagnostic::{Code, Diagnostic, Severity};
use crate::syntax::macros::{is_script_arg, shown_var};
use crate::syntax::span::{Source, Span};
pub use busy::busy_probe_warnings;
pub use evaluate::{evaluate, evaluate_str};
use events::{Event, EventKind};
use iterators::IteratorKind;
pub use pairs::{MAX_CAPTURES, MAX_NESTING, MAX_PAIRS};
use pairs::{PairState, check_pair_probes, names_probe, open_start_of, pair_blocks};
use pattern::Pattern;
use places::{KernelPlace, Location, btf_field, field_value};
use probes::{block_kind, interval_period};
use target::{Lookup, Target, is_tracefs_name};
use tracepoint::{Field, FieldKind, FieldSource, parse_format};

/// A checked script, ready to be lowered to IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedScript {
    pub blocks: Vec<TypedBlock>,
    /// Every map the script uses. [`MapId`] indexes into this.
    pub maps: Vec<MapInfo>,
    /// Every `printf` format. [`TypedStmt::Printf`] indexes into this.
    pub formats: Vec<FormatInfo>,
    /// Every `strftime()` format. [`Formatted::Time`] indexes into this.
    pub time_formats: Vec<String>,
    /// The names of every enum that is shown by a `%s`. [`Formatted::Enum`]
    /// indexes into this.
    pub enums: Vec<EnumNames>,
    /// Every pair. [`TypedStmt::PairStart`] and [`TypedStmt::PairEnd`]
    /// index into this.
    pub pairs: Vec<PairInfo>,
    /// Identifies the program that the current process is running. It is
    /// stored with user stacks and addresses, so that they are named from the
    /// right memory map. `None` if the kernel's types don't have the members
    /// it needs.
    pub image: Option<TypedExpr>,
}

/// A pair, with the types of its key and of the values that it keeps from the
/// start, which are integers or strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairInfo {
    pub name: String,
    pub key: Vec<Type>,
    pub captures: Vec<String>,
    /// The type of each kept value.
    pub capture_types: Vec<Type>,
    /// Whether this is a `pair nested`, for which a key can have several open
    /// starts.
    pub nested: bool,
    /// How many `NAME:end` blocks it has.
    pub handlers: usize,
    /// The probes that it starts and ends at, with wildcards expanded.
    pub start: Vec<String>,
    pub end: Vec<String>,
    pub span: Span,
}

/// A `NAME:end` block, which the pair's end probe runs if the predicate is
/// true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handler {
    pub predicate: Option<TypedExpr>,
    pub stmts: Vec<TypedStmt>,
    pub span: Span,
}

/// A `printf` format and the types of its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatInfo {
    /// The format string, after converting escapes.
    pub text: String,
    pub args: Vec<Type>,
    /// For `errorf()` and `warnf()`, how to report the text.
    pub report: Option<Report>,
}

// Returns what a format conversion needs, if a value of type `ty` doesn't fit
// it.
fn unfit(kind: crate::format::Kind, ty: Type) -> Option<&'static str> {
    let text = matches!(
        ty,
        Type::Str { .. }
            | Type::Formatted(_)
            | Type::UserSymbol
            | Type::Joined
            | Type::Bytes { address: true, .. }
            | Type::Tuple(_)
    );
    let (fits, wanted) = match kind {
        crate::format::Kind::Str => (text, "a string"),
        crate::format::Kind::Raw(_) => (
            matches!(
                ty,
                Type::Str { .. } | Type::Bytes { address: false, .. } | Type::Prefix { .. }
            ),
            "a buffer from `buf()`",
        ),
        _ => (ty.is_int(), "an integer"),
    };
    (!fits).then_some(wanted)
}

/// The most arguments that one `printf` can take.
pub const MAX_PRINTF_ARGS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedBlock {
    pub kind: BlockKind,
    /// Empty for `BEGIN` and `END`.
    pub attach: Vec<AttachPoint>,
    pub predicate: Option<TypedExpr>,
    pub stmts: Vec<TypedStmt>,
    /// The size in bytes of each scratch variable, by [`TypedExprKind::Var`]
    /// id. This is 8 for integers, and the length of the longest string
    /// rounded up to 8.
    pub vars: Vec<u32>,
    /// The type of each scratch variable, which is wide enough for every value
    /// assigned to it.
    pub var_types: Vec<Type>,
    pub span: Span,
}

/// The most bytes that all scratch variables of a block can take together.
pub const MAX_VAR_BYTES: u32 = 4096;

/// Where a block runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockKind {
    /// In the kernel, as an eBPF program attached to probes.
    Probe,
    /// In userspace, once every probe is attached.
    Begin,
    /// In userspace, after the probes are detached and before the maps are
    /// printed.
    End,
    /// Every `period`, while the probes are attached.
    Interval { period: Duration },
}

impl BlockKind {
    /// Whether the block runs in userspace, which limits what it can use.
    /// `BEGIN` and `END` always will. `interval` blocks also do, but they
    /// could become kernel timers without changing what scripts mean.
    pub fn in_userspace(self) -> bool {
        self != BlockKind::Probe
    }
}

/// The shortest period that an `interval` probe can have.
pub const MIN_INTERVAL: Duration = Duration::from_millis(10);
/// The longest period that an `interval` probe can have, which is also the
/// longest time limit of a run.
pub const MAX_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// What the program of a block is attached to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachPoint {
    Tracepoint {
        category: String,
        name: String,
        span: Span,
    },
    /// The entry or return of a kernel function.
    Function {
        function: String,
        /// The offset into the function in bytes, for
        /// `kprobe:FUNCTION+OFFSET`.
        into: u64,
        probe: FunctionProbe,
        /// The kernel module that has the function, if it isn't in the kernel
        /// itself and the module has BTF.
        module: Option<String>,
        /// The module named in the script, as in `kprobe:MODULE:FUNCTION`,
        /// whether or not it has BTF. This can also be [`target::KERNEL`].
        named_module: Option<String>,
        span: Span,
    },
    /// `fentry:bpf:NAME` or `fexit:bpf:NAME`: the entry, or the return if
    /// `ret`, of a function in a BPF program that was loaded before the run.
    BpfProgram {
        function: String,
        /// The ID of the program, and the type ID of the function in the
        /// program's BTF.
        program: u32,
        type_id: u32,
        ret: bool,
        span: Span,
    },
    /// `usdt:BINARY:PROVIDER:NAME`: one site of a USDT probe, `offset` bytes
    /// into the file.
    Usdt {
        binary: String,
        provider: String,
        name: String,
        offset: u64,
        /// The offset in the file of the probe's semaphore, if it has one. The
        /// kernel raises the semaphore while the probe is attached.
        semaphore: Option<u64>,
        span: Span,
    },
    /// `profile:hz:N` and the other `profile` probes: a timer on every CPU.
    Profile { rate: ProfileRate, span: Span },
    /// `rawtracepoint:NAME`: a tracepoint, which reads the arguments passed by
    /// the kernel instead of the record that is made from them.
    RawTracepoint {
        name: String,
        /// The kernel module that has the tracepoint, if it isn't in the
        /// kernel itself.
        module: Option<String>,
        span: Span,
    },
    /// `iter:NAME`: runs once for every kernel object of a kind, when the run
    /// starts.
    Iter {
        iterator: IteratorKind,
        /// The offsets of the object and its task in the program's context,
        /// and of the process ID in the task, as in [`iterators::Context`].
        object: u32,
        task: u32,
        tgid: u32,
        span: Span,
    },
    /// `software:EVENT:N` or `hardware:EVENT:N`: fires on each CPU after every
    /// `period` events.
    Event {
        kind: EventKind,
        event: &'static Event,
        period: u64,
        span: Span,
    },
    /// `uprobe:BINARY:SYMBOL`, or `uretprobe:...` if `ret`: a function in a
    /// program or library, `offset` bytes into the file.
    User {
        binary: String,
        /// The function, or the address if there is no symbol for it.
        symbol: String,
        /// The offset into the function in bytes, for
        /// `uprobe:BINARY:SYMBOL+OFFSET`.
        into: u64,
        /// The address in the file, if the script gives one, as in
        /// `uprobe:BINARY:0xADDRESS`.
        address: Option<u64>,
        offset: u64,
        ret: bool,
        span: Span,
    },
}

/// How often a profile probe fires on each CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRate {
    /// This many times a second, which the kernel spreads evenly.
    Hz(u64),
    /// Once every this many nanoseconds of CPU time.
    Period(u64),
}

/// The most times per second that a profile probe may fire on each CPU.
pub const MAX_PROFILE_HZ: u64 = 1000;

/// The ways to trace a kernel function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionProbe {
    /// A kprobe at the entry of the function. It reads the arguments from the
    /// registers that they are passed in.
    Kprobe,
    /// A kprobe at the return of the function. It can only read the return
    /// value.
    Kretprobe,
    /// A BPF trampoline at the entry of the function. This is cheaper than a
    /// kprobe, and can read every argument.
    Fentry,
    /// A trampoline at the return of the function. It can read the arguments
    /// and the return value.
    Fexit,
}

impl FunctionProbe {
    pub fn name(self) -> &'static str {
        match self {
            FunctionProbe::Kprobe => "kprobe",
            FunctionProbe::Kretprobe => "kretprobe",
            FunctionProbe::Fentry => "fentry",
            FunctionProbe::Fexit => "fexit",
        }
    }

    pub fn from_name(name: &str) -> Option<FunctionProbe> {
        [
            FunctionProbe::Kprobe,
            FunctionProbe::Kretprobe,
            FunctionProbe::Fentry,
            FunctionProbe::Fexit,
        ]
        .into_iter()
        .find(|p| p.name() == name)
    }

    /// Whether each program can only be attached to a single function. This is
    /// the case for trampolines, which are loaded for their function.
    pub fn one_function_per_program(self) -> bool {
        matches!(self, FunctionProbe::Fentry | FunctionProbe::Fexit)
    }
}

// Formats a place in a function as in a stack frame, such as `vfs_read+0x1f`.
// At the start of the function, this is only its name.
fn with_offset(function: &str, into: u64) -> String {
    if into == 0 {
        function.to_string()
    } else {
        format!("{function}+{into:#x}")
    }
}

impl AttachPoint {
    /// The name of the probe as in a script, such as
    /// `tracepoint:sched:sched_switch` or `kprobe:vfs_read`.
    pub fn name(&self) -> String {
        match self {
            AttachPoint::Tracepoint { category, name, .. } => {
                format!("tracepoint:{category}:{name}")
            }
            AttachPoint::Function {
                function,
                into,
                probe,
                named_module,
                ..
            } => {
                let function = with_offset(function, *into);
                match named_module {
                    Some(module) => format!("{}:{module}:{function}", probe.name()),
                    None => format!("{}:{function}", probe.name()),
                }
            }
            AttachPoint::BpfProgram {
                function, program, ..
            } => format!("{}:bpf:{program}:{function}", self.kind()),
            AttachPoint::User {
                binary,
                symbol,
                into,
                address,
                ret,
                ..
            } => format!(
                "{}:{binary}:{}",
                if *ret { "uretprobe" } else { "uprobe" },
                match address {
                    Some(address) => format!("{address:#x}"),
                    None => with_offset(symbol, *into),
                }
            ),
            AttachPoint::Usdt {
                binary,
                provider,
                name,
                ..
            } => format!("usdt:{binary}:{provider}:{name}"),
            AttachPoint::RawTracepoint { name, .. } => format!("rawtracepoint:{name}"),
            AttachPoint::Iter { iterator, .. } => format!("iter:{}", iterator.name()),
            AttachPoint::Event {
                kind,
                event,
                period,
                ..
            } => format!("{}:{}:{period}", kind.name(), event.name),
            AttachPoint::Profile { rate, .. } => match *rate {
                ProfileRate::Hz(hz) => format!("profile:hz:{hz}"),
                ProfileRate::Period(ns) if ns % 1_000_000_000 == 0 => {
                    format!("profile:s:{}", ns / 1_000_000_000)
                }
                ProfileRate::Period(ns) if ns % 1_000_000 == 0 => {
                    format!("profile:ms:{}", ns / 1_000_000)
                }
                ProfileRate::Period(ns) => format!("profile:us:{}", ns / 1000),
            },
        }
    }

    /// Whether each attach point of this kind needs its own program.
    /// Trampolines are loaded for one function, raw tracepoint programs for
    /// one tracepoint, and iterators for one kind of object. For USDT, each
    /// site has its arguments in different places.
    pub fn one_per_program(&self) -> bool {
        match self {
            AttachPoint::Function { probe, .. } => probe.one_function_per_program(),
            AttachPoint::Usdt { .. }
            | AttachPoint::BpfProgram { .. }
            | AttachPoint::RawTracepoint { .. }
            | AttachPoint::Iter { .. } => true,
            _ => false,
        }
    }

    /// The probe in the script that this came from.
    pub fn span(&self) -> Span {
        match self {
            AttachPoint::Tracepoint { span, .. }
            | AttachPoint::Function { span, .. }
            | AttachPoint::BpfProgram { span, .. }
            | AttachPoint::User { span, .. }
            | AttachPoint::Usdt { span, .. }
            | AttachPoint::Event { span, .. }
            | AttachPoint::RawTracepoint { span, .. }
            | AttachPoint::Iter { span, .. }
            | AttachPoint::Profile { span, .. } => *span,
        }
    }

    /// The kind of probe, such as `tracepoint`. All attach points of a program
    /// have the same kind, because each kind has a different context.
    pub fn kind(&self) -> &'static str {
        match self {
            AttachPoint::Tracepoint { .. } => "tracepoint",
            AttachPoint::Function { probe, .. } => probe.name(),
            AttachPoint::BpfProgram { ret: false, .. } => "fentry",
            AttachPoint::BpfProgram { ret: true, .. } => "fexit",
            AttachPoint::User { ret: false, .. } => "uprobe",
            AttachPoint::User { ret: true, .. } => "uretprobe",
            AttachPoint::Usdt { .. } => "usdt",
            AttachPoint::Profile { .. } => "profile",
            AttachPoint::Event { kind, .. } => kind.name(),
            AttachPoint::RawTracepoint { .. } => "rawtracepoint",
            AttachPoint::Iter { .. } => "iter",
        }
    }
}

/// An index into [`TypedScript::maps`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapId(pub usize);

/// The name, key and value of a map, which are determined by its first use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapInfo {
    /// `None` for the anonymous map `@`.
    pub name: Option<String>,
    /// The type of each part of the key. This is empty for a map with no key,
    /// such as `@x`.
    pub key: Vec<Type>,
    pub value: MapValue,
    /// Where the map is first used, for notes in errors.
    pub span: Span,
    /// Whether a probe deletes from the map. If the map has no key, it is then
    /// a one-entry hash rather than an array, because deleting an entry from a
    /// hash removes it on every CPU.
    pub deleted: bool,
    /// The kind and size of the map, if the script declares them.
    pub declared: Option<(HashKind, u32)>,
}

impl MapInfo {
    /// The map's name as written in a script: `@` or `@name`.
    pub fn display_name(&self) -> String {
        map_name(&self.name)
    }
}

/// What the values of a map contain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapValue {
    /// The number of times the statement ran, from `count()`.
    Count,
    /// The total of the values, from `sum(x)`.
    Sum { signed: bool },
    /// The smallest value, from `min(x)`.
    Min { signed: bool },
    /// The largest value, from `max(x)`.
    Max { signed: bool },
    /// The mean of the values, rounded toward zero, from `avg(x)`.
    Avg { signed: bool },
    /// The count, mean and total of the values, from `stats(x)`. The map has
    /// the same layout as for `avg()`.
    Stats { signed: bool },
    /// How many values fell in each power-of-two bucket, from `hist(x)`.
    Hist { signed: bool },
    /// How many values fell in each bucket of width `step` from `min` up to
    /// `max`, from `lhist(x, min, max, step)`. The map has the same layout as
    /// for `hist()`. Bucket 0 is for values below `min`, followed by
    /// [`MapValue::lhist_buckets`] buckets, and one for values of `max` and
    /// above.
    Lhist {
        signed: bool,
        min: i64,
        max: i64,
        step: i64,
    },
    /// How many values fell in each bucket of a log-linear histogram, from
    /// `llhist(x, factor, low, high, steps)`. The map has the same layout as
    /// for `hist()`. Bucket `i` has the values below
    /// [`LogLinear::bounds`]`[i]` that aren't below the previous bound.
    Llhist { signed: bool, log: LogLinear },
    /// One value for each of the last `intervals` intervals, each `interval`
    /// nanoseconds long, from `tseries(x, interval, intervals)`. The map has
    /// the same layout as for `hist()`, with a bucket for each interval. A
    /// bucket is reused after `intervals` intervals. It also stores the time
    /// of its last update, which shows whether it is left over from an earlier
    /// interval.
    Tseries {
        signed: bool,
        interval: u64,
        intervals: u32,
        keeps: SeriesValue,
    },
    /// The last value assigned, as in `@start[tid] = nsecs`. Unlike
    /// aggregates, it is shared by all CPUs, so a probe can read it.
    Value { signed: bool },
    /// The last string assigned, as in `@file[tid] = str(args.filename)`. It
    /// is shared by all CPUs, like [`MapValue::Value`]. `len` is the length of
    /// the longest string assigned.
    Str { len: usize },
    /// The last tuple assigned, shared by all CPUs, like [`MapValue::Value`].
    Tuple(&'static [Type]),
}

/// Which value a `tseries()` keeps for each interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeriesValue {
    Last,
    Sum,
    Min,
    Max,
}

impl SeriesValue {
    const ALL: [SeriesValue; 4] = [
        SeriesValue::Last,
        SeriesValue::Sum,
        SeriesValue::Min,
        SeriesValue::Max,
    ];

    /// The name that selects it in a script.
    fn name(self) -> &'static str {
        match self {
            SeriesValue::Last => "last",
            SeriesValue::Sum => "sum",
            SeriesValue::Min => "min",
            SeriesValue::Max => "max",
        }
    }
}

impl MapValue {
    /// Whether the map holds assigned values, which all CPUs share, rather
    /// than aggregates, which are kept separately for each CPU.
    pub fn is_assigned(self) -> bool {
        matches!(
            self,
            MapValue::Value { .. } | MapValue::Str { .. } | MapValue::Tuple(_)
        )
    }

    /// The type of the values as written in a script, such as `count()` or
    /// `sum(int)`.
    pub fn name(self) -> String {
        let (function, signed) = match self {
            MapValue::Count => return "count()".to_string(),
            MapValue::Sum { signed } => ("sum", signed),
            MapValue::Min { signed } => ("min", signed),
            MapValue::Max { signed } => ("max", signed),
            MapValue::Avg { signed } => ("avg", signed),
            MapValue::Stats { signed } => ("stats", signed),
            MapValue::Hist { signed } => ("hist", signed),
            MapValue::Lhist {
                signed,
                min,
                max,
                step,
            } => {
                let ty = Type::Int { signed }.name();
                return format!("lhist({ty}, {min}, {max}, {step})");
            }
            MapValue::Llhist { signed, log } => {
                let ty = Type::Int { signed }.name();
                return format!(
                    "llhist({ty}, {}, {}, {}, {})",
                    log.factor, log.low, log.high, log.steps
                );
            }
            MapValue::Tseries {
                signed,
                interval,
                intervals,
                keeps,
            } => {
                let ty = Type::Int { signed }.name();
                return format!("tseries({ty}, {interval}, {intervals}, {})", keeps.name());
            }
            MapValue::Value { signed } => return Type::Int { signed }.name().to_string(),
            MapValue::Str { len } => return Type::Str { len }.name(),
            MapValue::Tuple(elements) => return Type::Tuple(elements).name(),
        };
        format!("{function}({})", Type::Int { signed }.name())
    }

    /// Whether the values are signed. Counts are unsigned.
    pub fn is_signed(self) -> bool {
        match self {
            MapValue::Count | MapValue::Str { .. } | MapValue::Tuple(_) => false,
            MapValue::Sum { signed }
            | MapValue::Min { signed }
            | MapValue::Max { signed }
            | MapValue::Avg { signed }
            | MapValue::Stats { signed }
            | MapValue::Hist { signed }
            | MapValue::Lhist { signed, .. }
            | MapValue::Llhist { signed, .. }
            | MapValue::Tseries { signed, .. }
            | MapValue::Value { signed } => signed,
        }
    }

    /// The number of buckets that an `lhist()` has between its `min` and
    /// `max`.
    pub fn lhist_buckets(min: i64, max: i64, step: i64) -> u64 {
        ((max as i128 - min as i128) as u128).div_ceil(step as u128) as u64
    }

    /// Whether the map's kernel key also has a bucket, which it does for
    /// histograms and series.
    pub fn has_buckets(self) -> bool {
        self.is_hist() || matches!(self, MapValue::Tseries { .. })
    }

    /// Whether the map is a histogram.
    pub fn is_hist(self) -> bool {
        matches!(
            self,
            MapValue::Hist { .. } | MapValue::Lhist { .. } | MapValue::Llhist { .. }
        )
    }

    // Combines two uses of the same map. If they use the same function, but
    // one value is signed and the other isn't, the result is signed.
    fn unify(self, other: MapValue) -> Option<MapValue> {
        use MapValue::*;
        Some(match (self, other) {
            (Count, Count) => Count,
            (Sum { signed: a }, Sum { signed: b }) => Sum { signed: a || b },
            (Min { signed: a }, Min { signed: b }) => Min { signed: a || b },
            (Max { signed: a }, Max { signed: b }) => Max { signed: a || b },
            (Avg { signed: a }, Avg { signed: b }) => Avg { signed: a || b },
            (Stats { signed: a }, Stats { signed: b }) => Stats { signed: a || b },
            (Hist { signed: a }, Hist { signed: b }) => Hist { signed: a || b },
            (
                Lhist {
                    signed: a,
                    min,
                    max,
                    step,
                },
                Lhist {
                    signed: b,
                    min: min2,
                    max: max2,
                    step: step2,
                },
            ) if (min, max, step) == (min2, max2, step2) => Lhist {
                signed: a || b,
                min,
                max,
                step,
            },
            (
                Llhist { signed: a, log },
                Llhist {
                    signed: b,
                    log: log2,
                },
            ) if log == log2 => Llhist {
                signed: a || b,
                log,
            },
            (
                Tseries {
                    signed: a,
                    interval,
                    intervals,
                    keeps,
                },
                Tseries {
                    signed: b,
                    interval: interval2,
                    intervals: intervals2,
                    keeps: keeps2,
                },
            ) if (interval, intervals, keeps) == (interval2, intervals2, keeps2) => Tseries {
                signed: a || b,
                interval,
                intervals,
                keeps,
            },
            (Value { signed: a }, Value { signed: b }) => Value { signed: a || b },
            (Str { len: a }, Str { len: b }) => Str { len: a.max(b) },
            (Tuple(a), Tuple(b)) => {
                let Some(Type::Tuple(widened)) = Type::Tuple(a).widen(Type::Tuple(b)) else {
                    return None;
                };
                Tuple(widened)
            }
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    /// A 64-bit integer. Whether it is signed decides how it is compared,
    /// divided, shifted right and printed.
    Int { signed: bool },
    /// A NUL-padded string of exactly `len` bytes, such as `comm`.
    Str { len: usize },
    /// A stack trace: `kstack`, or `ustack` if `user`. It can only be used in
    /// a map key. In the kernel it takes 8 bytes for the ID of the stack in
    /// the stack map, and a user stack takes another 8 for the process ID.
    /// Userspace names the frames when it reads the map.
    Stack { user: bool, frames: Frames },
    /// An integer in the kernel that userspace shows as text, such as a user
    /// ID shown as the name of the user. It can be used in a map key or as a
    /// `%s` argument of `printf`.
    Formatted(Formatted),
    /// A user address and its process ID, shown as a symbol.
    UserSymbol,
    /// The strings from an array of pointers, such as the `argv` of `execve`,
    /// from `join()`. It has [`JOIN_ARGS`] slots of [`JOIN_ARG_LEN`] bytes,
    /// and userspace joins the strings with spaces. It can only be used as a
    /// `%s` argument of `printf`.
    Joined,
    /// `len` bytes, including any NULs. These are from `buf()`, which are
    /// printed with `%r`, or if `address` is set, a network address that is
    /// shown as text. That is 4 or 16 bytes from `ntop()` of an array, or 6
    /// from `macaddr()`. It can be used in a map key or as an argument of
    /// `printf`.
    Bytes { len: usize, address: bool },
    /// A length that is only known when the probe runs, followed by at most
    /// `max` bytes, padded with zeros.
    Prefix { max: usize },
    /// `(a, b, ...)`, a group of integers and strings. They are laid out one
    /// after another, like the parts of a map key. The element types are
    /// interned by [`Type::tuple`], so that `Type` can be `Copy`.
    Tuple(&'static [Type]),
}

/// How many of a stack's frames are kept, and how they are shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frames {
    /// The most frames to keep, starting at the innermost.
    pub depth: u8,
    pub style: FrameStyle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameStyle {
    /// As in `vfs_read+0x1f`, with the module or file if there is one.
    Named,
    /// In the format of `perf script`: the address, then the name and the
    /// file.
    Perf,
    /// Only the address.
    Raw,
}

impl Frames {
    /// The most frames that a stack can have, which is the kernel's default
    /// limit (`PERF_MAX_STACK_DEPTH`).
    pub const MAX_DEPTH: u8 = 127;

    /// The frames of a plain `kstack` or `ustack`.
    pub const ALL: Frames = Frames {
        depth: Frames::MAX_DEPTH,
        style: FrameStyle::Named,
    };

    // Returns the arguments that select these frames, such as `(perf, 3)`.
    fn arguments(self) -> String {
        let style = match self.style {
            FrameStyle::Named => None,
            FrameStyle::Perf => Some("perf".to_string()),
            FrameStyle::Raw => Some("raw".to_string()),
        };
        let depth = (self.depth != Frames::MAX_DEPTH).then(|| self.depth.to_string());
        match (style, depth) {
            (None, None) => String::new(),
            (Some(only), None) | (None, Some(only)) => format!("({only})"),
            (Some(style), Some(depth)) => format!("({style}, {depth})"),
        }
    }
}

/// The most elements that a tuple can have.
pub const MAX_TUPLE_LEN: usize = 8;

/// The size of a MAC address in bytes.
pub const MAC_LEN: usize = 6;

/// The most bytes that `buf()` can read.
pub const MAX_BUF_LEN: usize = 64;

/// Where [`TypedExprKind::ReadBytes`] copies from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BytesFrom {
    /// The tracepoint record, at `offset` in the context.
    Context { offset: u32 },
    /// The memory at the address `ptr`, which is user memory if `user` and
    /// kernel memory otherwise.
    Memory { ptr: Box<TypedExpr>, user: bool },
}

// The argument of `buf()` or `ntop()`: either something whose bytes can be
// copied, or a plain value.
enum ByteSource {
    Bytes { from: BytesFrom, len: usize },
    Value(TypedExpr),
}

/// How many strings `join()` reads, followed by the most bytes it reads of
/// each.
pub const JOIN_ARGS: usize = 16;
pub const JOIN_ARG_LEN: usize = 64;

/// How to show a [`Type::Formatted`] integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Formatted {
    /// The number of a system call in the native ABI of the traced machine.
    Syscall,
    /// The name of a user, from its ID: `username`.
    User,
    /// An IPv4 address in network byte order, as the kernel stores it:
    /// `ntop(x)`.
    Ipv4,
    /// A time from `nsecs`, formatted by `strftime()` with the format at this
    /// index in [`TypedScript::time_formats`].
    Time { format: u32 },
    /// The name of a value of a kernel enum, from [`TypedScript::enums`] at
    /// this index.
    Enum { names: u32 },
    /// The symbol at a kernel address: `ksym(x)`.
    KernelSymbol,
    /// The meaning of an error number, which can also be negative:
    /// `strerror(x)`.
    Error,
    /// The name of a signal, from its number: `signal_name(x)`.
    Signal,
    /// The path of a cgroup v2, from its ID: `cgroup_path(x)`.
    Cgroup,
}

/// The values of a kernel enum, with their names. The values of a signed enum
/// are sign-extended, like those loaded in a probe.
pub type EnumNames = Vec<(u64, String)>;

impl Type {
    pub const I64: Type = Type::Int { signed: true };
    pub const U64: Type = Type::Int { signed: false };
    pub const KSTACK: Type = Type::Stack {
        user: false,
        frames: Frames::ALL,
    };
    pub const USTACK: Type = Type::Stack {
        user: true,
        frames: Frames::ALL,
    };

    /// A short name for listings, such as `int`, `uint` or `string[16]`.
    pub fn name(self) -> String {
        match self {
            Type::Int { signed: true } => "int".to_string(),
            Type::Int { signed: false } => "uint".to_string(),
            Type::Str { len } => format!("string[{len}]"),
            Type::Stack { user, frames } => {
                let name = if user { "ustack" } else { "kstack" };
                format!("{name}{}", frames.arguments())
            }
            Type::UserSymbol => "usym".to_string(),
            Type::Formatted(Formatted::Syscall) => "syscall".to_string(),
            Type::Formatted(Formatted::User) => "username".to_string(),
            Type::Formatted(Formatted::Error) => "strerror".to_string(),
            Type::Formatted(Formatted::Signal) => "signal_name".to_string(),
            Type::Formatted(Formatted::Cgroup) => "cgroup_path".to_string(),
            Type::Bytes {
                len: MAC_LEN,
                address: true,
            } => "macaddr".to_string(),
            Type::Formatted(Formatted::Ipv4) | Type::Bytes { address: true, .. } => {
                "ntop".to_string()
            }
            Type::Bytes { address: false, .. } | Type::Prefix { .. } => "buf".to_string(),
            Type::Formatted(Formatted::Time { .. }) => "strftime".to_string(),
            Type::Formatted(Formatted::Enum { .. }) => "enum".to_string(),
            Type::Formatted(Formatted::KernelSymbol) => "ksym".to_string(),
            Type::Joined => "join".to_string(),
            Type::Tuple(elements) => {
                let names: Vec<String> = elements.iter().map(|e| e.name()).collect();
                format!("({})", names.join(", "))
            }
        }
    }

    /// Returns the tuple type with these elements. Each distinct list of
    /// elements is kept until the process exits, so the memory this takes only
    /// depends on how many tuple types there are in the scripts being checked.
    pub fn tuple(elements: &[Type]) -> Type {
        static TUPLES: std::sync::Mutex<Vec<&'static [Type]>> = std::sync::Mutex::new(Vec::new());
        let mut tuples = TUPLES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&found) = tuples.iter().find(|&&t| t == elements) {
            return Type::Tuple(found);
        }
        let kept: &'static [Type] = Box::leak(elements.to_vec().into_boxed_slice());
        tuples.push(kept);
        Type::Tuple(kept)
    }

    /// The size in bytes of a value of this type in a key, record, variable or
    /// map value. This is always a multiple of 8, so that integers stay
    /// aligned.
    pub fn size(self) -> u32 {
        match self {
            Type::Int { .. } | Type::Stack { user: false, .. } | Type::Formatted(_) => 8,
            Type::Joined => (JOIN_ARGS * JOIN_ARG_LEN) as u32,
            Type::Prefix { max } => 8 + (max as u32).next_multiple_of(8),
            Type::Str { len } | Type::Bytes { len, .. } => (len as u32).next_multiple_of(8),
            // These have the hash of a stack or an address, followed by the
            // process ID.
            Type::Stack { user: true, .. } | Type::UserSymbol => 16,
            Type::Tuple(elements) => elements.iter().map(|e| e.size()).sum(),
        }
    }

    /// Returns the type that can hold values of both `self` and `other`, for a
    /// variable or map that is assigned in several places. An integer is
    /// signed if either type is, a string has the longer length, and the
    /// elements of a tuple are widened one by one. Returns `None` if there is
    /// no such type.
    pub fn widen(self, other: Type) -> Option<Type> {
        match (self, other) {
            (Type::Int { signed: a }, Type::Int { signed: b }) => {
                Some(Type::Int { signed: a || b })
            }
            (Type::Str { len: a }, Type::Str { len: b }) => Some(Type::Str { len: a.max(b) }),
            (Type::Tuple(a), Type::Tuple(b)) if a.len() == b.len() => {
                let elements = a
                    .iter()
                    .zip(b)
                    .map(|(a, b)| a.widen(*b))
                    .collect::<Option<Vec<_>>>()?;
                Some(Type::tuple(&elements))
            }
            _ => None,
        }
    }

    /// A description for error messages, such as "an integer".
    pub fn describe(self) -> String {
        match self {
            Type::Int { .. } => "an integer".to_string(),
            Type::Str { len } => format!("a string of up to {len} bytes"),
            Type::Stack { user, frames } => {
                let what = if user {
                    "a user stack"
                } else {
                    "a kernel stack"
                };
                match frames.arguments() {
                    plain if plain.is_empty() => what.to_string(),
                    arguments => format!("{what} `{arguments}`"),
                }
            }
            Type::UserSymbol => "a user symbol".to_string(),
            Type::Formatted(Formatted::Syscall) => "a syscall name".to_string(),
            Type::Formatted(Formatted::User) => "a user name".to_string(),
            Type::Formatted(Formatted::Ipv4) => "an IP address".to_string(),
            Type::Formatted(Formatted::Time { .. }) => "a formatted time".to_string(),
            Type::Formatted(Formatted::Enum { .. }) => "an enum's name".to_string(),
            Type::Formatted(Formatted::KernelSymbol) => "a kernel symbol".to_string(),
            Type::Joined => "joined strings".to_string(),
            Type::Formatted(Formatted::Error) => "an error's meaning".to_string(),
            Type::Formatted(Formatted::Signal) => "a signal's name".to_string(),
            Type::Formatted(Formatted::Cgroup) => "a cgroup's path".to_string(),
            Type::Bytes {
                len: MAC_LEN,
                address: true,
            } => "a MAC address".to_string(),
            Type::Bytes { address: true, .. } => "an IP address".to_string(),
            Type::Prefix { max } => format!("a buffer of up to {max} bytes"),
            Type::Bytes { len, .. } => format!("a buffer of {len} bytes"),
            Type::Tuple(_) => format!("a tuple {}", self.name()),
        }
    }

    pub fn is_int(self) -> bool {
        matches!(self, Type::Int { .. })
    }

    pub fn is_signed(self) -> bool {
        self == Type::I64
    }

    // Returns the type that can hold values of both `self` and `other`, if
    // there is one. If one integer is signed and the other isn't, the result
    // is signed.
    fn unify(self, other: Type) -> Option<Type> {
        match (self, other) {
            (Type::Int { signed: a }, Type::Int { signed: b }) => {
                Some(Type::Int { signed: a || b })
            }
            (a, b) if a == b => Some(a),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedStmt {
    /// `if (cond) { then } else { otherwise }`.
    If {
        cond: TypedExpr,
        then: Vec<TypedStmt>,
        otherwise: Vec<TypedStmt>,
        span: Span,
    },
    /// `delete(@map[keys])`: removes one key from a keyed map.
    Delete {
        map: MapId,
        keys: Vec<TypedExpr>,
        span: Span,
    },
    /// `$name = value`, with the index of the variable in
    /// [`TypedBlock::vars`].
    Let {
        var: usize,
        value: TypedExpr,
        span: Span,
    },
    /// `@map[keys] = count()`, `sum(value)` and the like. The map's
    /// [`MapValue`] says which function it is. `value` is `None` for
    /// `count()`.
    Update {
        map: MapId,
        keys: Vec<TypedExpr>,
        value: Option<TypedExpr>,
        span: Span,
    },
    /// `printf("format", args...)`. `format` indexes
    /// [`TypedScript::formats`].
    Printf {
        format: usize,
        args: Vec<TypedExpr>,
        span: Span,
    },
    /// `exit()`: skips the rest of the block, and stops the run once userspace
    /// receives the record.
    Exit { span: Span },
    /// A `for` loop that isn't unrolled, which runs `body` once for each value
    /// of the counter, at most [`Counter::max_passes`] times.
    ///
    /// If there is no counter, `body` has all the passes of an unrolled loop
    /// that uses `break`, which jumps past them.
    Loop {
        counter: Option<Counter>,
        body: Vec<TypedStmt>,
        span: Span,
    },
    /// `for (...) in @map`: runs `body` once for each entry. The parts of its
    /// key are in the variables `keys`, and its value is in `value`.
    MapLoop {
        map: MapId,
        keys: Vec<usize>,
        value: usize,
        body: Vec<TypedStmt>,
        span: Span,
    },
    /// One pass of an unrolled loop that uses `continue`, which jumps to the
    /// end of the pass.
    Pass { body: Vec<TypedStmt>, span: Span },
    /// `break`: leaves the innermost [`TypedStmt::Loop`].
    Break { span: Span },
    /// `continue`: jumps to the end of the innermost [`TypedStmt::Pass`], or
    /// to the next value of a [`TypedStmt::Loop`] with a counter.
    Continue { span: Span },
    /// `return`: leaves the block, or the handler of a pair.
    Return { span: Span },
    /// Records the start of pair `pair` for `keys`, with the values that it
    /// keeps. The checker creates this for the pair's start probe.
    PairStart {
        pair: usize,
        keys: Vec<TypedExpr>,
        captures: Vec<TypedExpr>,
        span: Span,
    },
    /// Ends pair `pair` for `keys`. This finds and removes the start, sets
    /// `vars` to the nanoseconds since then and to each kept value, and runs
    /// each handler whose predicate is true. The checker creates this for the
    /// pair's end probe.
    PairEnd {
        pair: usize,
        keys: Vec<TypedExpr>,
        vars: Vec<usize>,
        handlers: Vec<Handler>,
        span: Span,
    },
    /// `print(@map)`: prints the map now. `print(@map, top)` only prints the
    /// `top` largest entries. If a probe does this, it sends a request to
    /// userspace.
    Print {
        map: MapId,
        top: Option<u64>,
        span: Span,
    },
    /// `print(open(NAME))`: prints the open starts of pair `pair`, with their
    /// ages. Only in userspace.
    PrintOpen { pair: usize, span: Span },
    /// `clear(@map)`, which removes every entry, or `zero()` or `trunc()`,
    /// which keep some. If a probe does this, it sends a request to userspace,
    /// as for `print()`.
    Clear { map: MapId, keep: Keep, span: Span },
    /// `normalize(@map, by)`: divides the values of the map by `by` whenever
    /// they are shown from now on. Userspace does this, as for `print()`.
    Normalize { map: MapId, by: u64, span: Span },
    /// `printa(format, @map)`: runs a `printf` with format number `format` for
    /// each entry. Its arguments are the parts of the key, with the value
    /// inserted at position `value_at`. Userspace does this, as for `print()`.
    Printa {
        map: MapId,
        format: usize,
        value_at: usize,
        span: Span,
    },
}

/// The counter of a [`TypedStmt::Loop`]. Variable `var` goes from `start` up
/// to, but not including, `end`. Both are evaluated once, before the first
/// pass, and the end is kept in variable `end_var`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counter {
    pub var: usize,
    pub end_var: usize,
    pub start: TypedExpr,
    pub end: TypedExpr,
    /// Whether the counter and the end are compared as signed numbers.
    pub signed: bool,
    /// The most passes that the loop runs. If a loop reaches this limit before
    /// its end, it stops there and is counted.
    ///
    /// The limit is [`MAX_LONG_LOOP_PASSES`] for a callback or in userspace.
    /// Otherwise it is [`MAX_LOOP_PASSES`] divided by the number of times that
    /// the unrolled loops around it and in it repeat.
    pub max_passes: u64,
    /// Whether the body is a callback of `bpf_loop`, which the verifier checks
    /// once, rather than a loop in which it follows every pass.
    pub callback: bool,
}

/// The part of an open start that [`TypedExprKind::OpenStart`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartPart {
    /// The nanoseconds since the start.
    Ns,
    /// The kept value with this index.
    Kept(usize),
    /// 1 if the key has an open start, and 0 if not.
    Open,
}

/// The numbers that a `stats()` map keeps for each key. In a loop through such
/// a map, the value is a tuple with these in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stat {
    Count,
    Avg,
    Total,
}

impl Stat {
    const ALL: [Stat; 3] = [Stat::Count, Stat::Avg, Stat::Total];

    /// The name of the field in a script.
    fn name(self) -> &'static str {
        match self {
            Stat::Count => "count",
            Stat::Avg => "avg",
            Stat::Total => "total",
        }
    }

    // The type of the number, given whether the map's values are signed.
    fn ty(self, signed: bool) -> Type {
        match self {
            Stat::Count => Type::U64,
            Stat::Avg | Stat::Total => Type::Int { signed },
        }
    }

    fn named(field: &str, span: Span) -> Result<Stat, Diagnostic> {
        let found = Stat::ALL.into_iter().find(|s| s.name() == field);
        found.ok_or_else(|| {
            Diagnostic::new(
                Code::UnknownName,
                span,
                format!("`stats()` values have no `.{field}`, only `.count`, `.avg` and `.total`"),
            )
        })
    }
}

/// What [`TypedStmt::Clear`] keeps of a map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// Nothing: `clear(@m)` or `trunc(@m)`.
    Nothing,
    /// Every key, with its value set to zero: `zero(@m)`.
    Keys,
    /// The N largest entries, which are the ones shown by `print(@m, N)`:
    /// `trunc(@m, N)`.
    Largest(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedExpr {
    pub kind: TypedExprKind,
    pub ty: Type,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedExprKind {
    Int(u64),
    /// One of the kernel's load averages, by its index in the values read for
    /// the block.
    Avenrun(usize),
    /// `(a, b, ...)`, whose type is [`Type::Tuple`].
    Tuple(Vec<TypedExpr>),
    /// Element `index` of a tuple in a variable or map. For a tuple written
    /// directly in the script, the checker uses the element itself instead.
    Element {
        tuple: Box<TypedExpr>,
        index: usize,
    },
    /// The bytes of a string literal, without a NUL. The length in its type
    /// includes the NUL.
    Str(Vec<u8>),
    Builtin(Builtin),
    /// An integer argument of a tracepoint, which has `size` bytes at `offset`
    /// in the context. Pointers are also integers here.
    Arg {
        offset: u32,
        size: u32,
    },
    /// The value of `@map[keys]` in a map of assigned values, or 0 if the key
    /// isn't there.
    MapRead {
        map: MapId,
        keys: Vec<TypedExpr>,
    },
    /// An integer of `size` bytes read from memory at `ptr + offset`. This
    /// uses `bpf_probe_read_user` if `user`, and the kernel version otherwise.
    /// If the read faults, the value is 0.
    Load {
        ptr: Box<TypedExpr>,
        offset: u32,
        size: u32,
        user: bool,
    },
    /// The address of the program's context, for reading the arguments of a
    /// trampoline with [`TypedExprKind::Load`]. With a direct load, the
    /// verifier would treat the result as a typed pointer and not let us
    /// calculate with it.
    Context,
    /// A `__data_loc char[]` argument of a tracepoint. There is a `u32` at
    /// `offset`, whose low 16 bits are the position of the string in the
    /// record.
    DataLocArg {
        offset: u32,
    },
    /// A `char[len]` argument of a tracepoint at `offset`, as a string.
    CharArrayArg {
        offset: u32,
        len: u32,
    },
    /// `str(ptr)`: the NUL-terminated string at an address. This is read with
    /// `bpf_probe_read_user_str` if `user`, and with the kernel version
    /// otherwise. The length is in the type of the expression.
    ReadStr {
        ptr: Box<TypedExpr>,
        user: bool,
    },
    /// `path(p)`: the path of a `struct path`. The argument at `slot` in the
    /// context points to a struct, and the `struct path` is `offset` bytes
    /// into it. If `through` is given, that struct instead has a pointer at
    /// offset `through`, and the `struct path` is `offset` bytes into what
    /// this pointer points to. The length is in the type of the expression.
    Path {
        slot: u32,
        through: Option<u32>,
        offset: u32,
    },
    /// `socket_cookie(sk)`: the cookie of a socket. The value at `slot` in the
    /// context points to the socket. If `through` is given, it instead points
    /// to a struct that has a pointer to the socket at that offset.
    SocketCookie {
        slot: u32,
        through: Option<u32>,
    },
    /// Copied bytes. The [`Type::Bytes`] of the expression says how many.
    ReadBytes(BytesFrom),
    /// `buf(ptr, len)`, where `len` is only known when the probe runs. Only
    /// that many bytes are copied, up to the maximum in the type of the
    /// expression.
    ReadPrefix {
        ptr: Box<TypedExpr>,
        user: bool,
        len: Box<TypedExpr>,
    },
    /// A scratch variable, by its index in [`TypedBlock::vars`]. The type of
    /// the expression is the type of the variable at this point in the script.
    Var(usize),
    Unary {
        op: UnaryOp,
        operand: Box<TypedExpr>,
    },
    /// `bswap(x)`: the low `width` bytes of `operand` in reverse order.
    /// `width` is 2, 4 or 8.
    Swap {
        operand: Box<TypedExpr>,
        width: u32,
    },
    /// `join(ptr)`: the strings in the array of pointers at `ptr`, which are
    /// read from user memory if `user`.
    Join {
        ptr: Box<TypedExpr>,
        user: bool,
    },
    /// `strncmp(lhs, rhs, len)`, or `memcmp()`, for which the sides can also
    /// be [`Type::Bytes`]. This is 0 if the first `len` bytes match, and 1 if
    /// not.
    StrNcmp {
        lhs: Box<TypedExpr>,
        rhs: Box<TypedExpr>,
        len: usize,
    },
    /// `strlen(string)`: the number of bytes before the NUL.
    StrLen(Box<TypedExpr>),
    /// `str_concat(lhs, rhs)`: `lhs` followed by `rhs`.
    StrConcat {
        lhs: Box<TypedExpr>,
        rhs: Box<TypedExpr>,
    },
    /// With `index`, this is `strstr(haystack, needle)`: the position of the
    /// first `needle` in `haystack`, or -1. Without it, this is
    /// `strcontains()`: 1 if there is a match, and 0 if not.
    StrSearch {
        haystack: Box<TypedExpr>,
        needle: Box<TypedExpr>,
        index: bool,
    },
    /// `has_key(@map[keys])`: 1 if the map has the key, and 0 if not.
    HasKey {
        map: MapId,
        keys: Vec<TypedExpr>,
    },
    /// `len(@map)`: how many keys the map has. Only in userspace, where the
    /// runtime fills in the number before it runs the block.
    MapLen {
        map: MapId,
    },
    /// `@map[keys].count` and the like: one of the numbers in an entry of a
    /// `stats()` map, or 0 if there is no entry. Only in userspace.
    MapStat {
        map: MapId,
        keys: Vec<TypedExpr>,
        stat: Stat,
    },
    /// A part of the latest open start of pair number `pair` for `keys`, in a
    /// probe: `read[tid].ns`, `read[tid].fd` or `has_key(read[tid])`. This is
    /// 0 or an empty string if there is no open start.
    OpenStart {
        pair: usize,
        keys: Vec<TypedExpr>,
        part: StartPart,
    },
    /// `cond ? then : otherwise`, where both results are integers or both are
    /// strings.
    Cond {
        cond: Box<TypedExpr>,
        then: Box<TypedExpr>,
        otherwise: Box<TypedExpr>,
    },
    /// Comparisons, `&&` and `||` give 0 or 1.
    Binary {
        op: BinaryOp,
        lhs: Box<TypedExpr>,
        rhs: Box<TypedExpr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    /// The process ID (the kernel's tgid).
    Pid,
    /// The thread ID (the kernel's pid).
    Tid,
    /// The thread's name, up to 16 bytes.
    Comm,
    /// The CPU the probe fired on.
    Cpu,
    /// Nanoseconds since boot, from `bpf_ktime_get_ns`.
    Nsecs,
    /// Nanoseconds since the run started.
    Elapsed,
    Uid,
    Gid,
    /// The cgroup v2 ID of the task.
    Cgroup,
    /// The current `struct task_struct *`. Its type comes from BTF, so
    /// `curtask->...` can read its members.
    CurTask,
    /// The name of the traced function. As with `probe`, the checker replaces
    /// this with a string constant.
    Func,
    /// The kernel stack, as a [`Type::Stack`].
    KStack,
    /// The user stack and process ID, as a [`Type::Stack`].
    UStack,
    /// A pseudo-random 32-bit number, from `bpf_get_prandom_u32`.
    Rand,
    /// The NUMA node of the CPU the probe fired on.
    NumaId,
    /// The kernel's `jiffies`, which counts ticks since boot.
    Jiffies,
    /// `pid(curr_ns)` and `tid(curr_ns)`: the process and thread IDs in
    /// scry's own PID namespace, or 0 for a task outside it.
    NsPid,
    NsTid,
    /// The process ID of the command started with `-c`. [`fill_cpid`] replaces
    /// this with a constant once the command has been started.
    Cpid,
    /// The name of the probe that fired, as in a script, such as
    /// `tracepoint:sched:sched_switch`. The checker replaces this with a
    /// string constant, so later stages never see it. If a block has several
    /// probes, the checker first splits it into one block per probe.
    Probe,
}

/// The length of `probe`'s string type, including the NUL. The names of real
/// tracepoints have at most about 60 bytes, and longer ones are refused.
pub const PROBE_LEN: usize = 64;

/// The length of `comm`, the kernel's `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;

const BUILTINS: [(&str, Builtin, Type); 18] = [
    ("pid", Builtin::Pid, Type::U64),
    ("username", Builtin::Uid, Type::Formatted(Formatted::User)),
    ("nsecs", Builtin::Nsecs, Type::U64),
    ("elapsed", Builtin::Elapsed, Type::U64),
    ("uid", Builtin::Uid, Type::U64),
    ("gid", Builtin::Gid, Type::U64),
    ("cgroup", Builtin::Cgroup, Type::U64),
    ("func", Builtin::Func, Type::Str { len: PROBE_LEN }),
    ("kstack", Builtin::KStack, Type::KSTACK),
    ("ustack", Builtin::UStack, Type::USTACK),
    ("cpu", Builtin::Cpu, Type::U64),
    ("tid", Builtin::Tid, Type::U64),
    ("comm", Builtin::Comm, Type::Str { len: COMM_LEN }),
    ("probe", Builtin::Probe, Type::Str { len: PROBE_LEN }),
    ("rand", Builtin::Rand, Type::U64),
    ("numaid", Builtin::NumaId, Type::U64),
    ("jiffies", Builtin::Jiffies, Type::U64),
    ("cpid", Builtin::Cpid, Type::U64),
];

/// The builtins that are read from `curtask` using the kernel's types. Each
/// has its name, and the members of `struct task_struct` that lead to it.
pub(crate) const TASK_BUILTINS: [(&str, &[&str]); 4] = [
    ("ppid", &["real_parent", "tgid"]),
    ("pcomm", &["real_parent", "comm"]),
    ("leader_comm", &["group_leader", "comm"]),
    ("leader_tid", &["group_leader", "pid"]),
];

/// Whether a bare name has a meaning in the language, as a builtin or another
/// name known to the checker. Probe groups and filters can't use such a name.
pub fn is_builtin_name(name: &str) -> bool {
    BUILTINS.iter().any(|(n, ..)| *n == name)
        || matches!(
            name,
            "args" | "retval" | "curtask" | "ncpus" | "BEGIN" | "END" | "true" | "false"
        )
        || TASK_BUILTINS.iter().any(|(n, _)| *n == name)
}

/// Every function that a script can call.
pub const FUNCTIONS: [&str; 60] = [
    // Aggregates.
    "count",
    "sum",
    "min",
    "max",
    "avg",
    "stats",
    "hist",
    "lhist",
    "llhist",
    "tseries",
    // Actions.
    "printf",
    "errorf",
    "warnf",
    "print",
    "printa",
    "clear",
    "zero",
    "trunc",
    "normalize",
    "delete",
    "exit",
    // Values.
    "str",
    "buf",
    "ntop",
    "user_field",
    "kglobal",
    "syscall",
    "usym",
    "ksym",
    "kaddr",
    "strerror",
    "signal_name",
    "macaddr",
    "cgroup_path",
    "cgroupid",
    "reg",
    "kstack",
    "ustack",
    "kptr",
    "uptr",
    "uaddr",
    "getopt",
    "join",
    "strftime",
    "strncmp",
    "strlen",
    "strcontains",
    "strstr",
    "str_concat",
    "memcmp",
    "path",
    "socket_cookie",
    "len",
    "has_key",
    "bswap",
    "sizeof",
    "offsetof",
    "container_of",
    "is_err",
    "pton",
];

/// Functions that only appear inside `print()`: `print(open(PAIR))`.
pub const PAIR_FUNCTIONS: [&str; 1] = ["open"];

// Names that we plan to support. The error for these is "isn't supported yet"
// rather than "unknown".
const LATER_BUILTINS: [&str; 0] = [];
// Functions that are statements by themselves and have no value.
const STATEMENTS: [&str; 7] = [
    "printf", "errorf", "warnf", "print", "clear", "delete", "exit",
];

/// How many bytes `str()` reads by default, followed by the most it can read.
pub const DEFAULT_STR_LEN: usize = 64;
pub const MAX_STR_LEN: usize = 256;
/// The default length of a `path()`. If a path is longer than the space for
/// it, the result is empty rather than shortened, so this is more than for
/// `str()`.
pub const DEFAULT_PATH_LEN: usize = 128;

// The kinds of probe, which can't be used as names of pairs.
const PROBE_KINDS: [&str; 16] = [
    "iter",
    "rawtracepoint",
    "tracepoint",
    "kprobe",
    "kretprobe",
    "fentry",
    "fexit",
    "uprobe",
    "uretprobe",
    "usdt",
    "profile",
    "software",
    "hardware",
    "interval",
    "BEGIN",
    "END",
];

// The most argument slots that a trampoline passes to a program.
const MAX_TRAMPOLINE_SLOTS: u32 = 12;

/// The arguments and return value of a kernel function for a certain kind of
/// probe, or the reason why the probe can't read them.
pub type FunctionFields = (Result<Vec<Field>, String>, Result<Field, String>);

/// Returns what a `kind` probe can read of `function`, whose signature is
/// `sig`.
pub fn function_fields(
    btf: &crate::btf::Btf,
    function: &str,
    sig: &crate::btf::Signature,
    kind: FunctionProbe,
) -> FunctionFields {
    let named = |index: usize, name: &str| {
        if name.is_empty() {
            format!("arg{index}")
        } else {
            name.to_string()
        }
    };
    let unsupported = |name: String, ty, what| Field {
        name,
        c_type: btf.describe(ty),
        offset: 0,
        kind: FieldKind::Unsupported(what),
        btf_type: Some(ty),
        source: FieldSource::Context,
    };
    // A trampoline passes an array of 8-byte slots. Each argument takes one or
    // more, and the return value comes last.
    let mut slot = 0;
    let mut trampoline_fields = Vec::new();
    for (index, (name, ty)) in sig.params.iter().enumerate() {
        let slots = btf.size(*ty).unwrap_or(8).div_ceil(8).max(1);
        let name = named(index, name);
        trampoline_fields.push(if slot + slots > MAX_TRAMPOLINE_SLOTS {
            unsupported(name, *ty, "arguments past the twelfth slot")
        } else {
            Field {
                source: FieldSource::Slot,
                ..btf_field(btf, name, *ty, 8 * slot)
            }
        });
        slot += slots;
    }
    let returns = |offset: u32, source: FieldSource| {
        if sig.ret == 0 {
            Err(format!("`{function}` returns nothing"))
        } else {
            Ok(Field {
                source,
                ..btf_field(btf, "retval".to_string(), sig.ret, offset)
            })
        }
    };
    let no_retval = || Err("only kretprobe, fexit and uretprobe blocks have `retval`".to_string());
    match kind {
        FunctionProbe::Kprobe => {
            let fields = sig
                .params
                .iter()
                .enumerate()
                .map(|(index, (name, ty))| {
                    let name = named(index, name);
                    match crate::arch::arg_offset(index) {
                        Some(offset) => btf_field(btf, name, *ty, offset),
                        None => unsupported(name, *ty, "arguments passed on the stack"),
                    }
                })
                .collect();
            (Ok(fields), no_retval())
        }
        FunctionProbe::Kretprobe => (
            Err("a kretprobe can't see the arguments, since the registers that held them are reused by then; fexit can".to_string()),
            returns(crate::arch::RETVAL_OFFSET, FieldSource::Context),
        ),
        FunctionProbe::Fentry => (Ok(trampoline_fields), no_retval()),
        FunctionProbe::Fexit => {
            let retval = if slot >= MAX_TRAMPOLINE_SLOTS {
                Err("its arguments fill every slot, so there is no room for the return value".to_string())
            } else {
                returns(8 * slot, FieldSource::Slot)
            };
            (Ok(trampoline_fields), retval)
        }
    }
}

/// Returns the arguments of a raw tracepoint with signature `sig`. As with a
/// trampoline, the program gets each one in 8 bytes.
pub fn raw_tracepoint_fields(btf: &crate::btf::Btf, sig: &crate::btf::Signature) -> Vec<Field> {
    sig.params
        .iter()
        .enumerate()
        .map(|(index, (name, ty))| {
            let name = if name.is_empty() {
                format!("arg{index}")
            } else {
                name.clone()
            };
            Field {
                source: FieldSource::Slot,
                ..btf_field(btf, name, *ty, 8 * index as u32)
            }
        })
        .collect()
}

/// Converts a USDT argument to a field. The note gives its location, its size
/// and whether it is signed.
pub fn usdt_field(index: usize, arg: &crate::usdt::Arg) -> Field {
    use crate::usdt::Location;
    let kind = match (arg.size, arg.signed) {
        // An unsigned 64-bit value may be a pointer, for `str()`.
        (8, false) => FieldKind::Pointer,
        (size, signed) => FieldKind::Int { size, signed },
    };
    let (offset, source, kind) = match arg.location {
        Ok(Location::Register(offset)) => (offset, FieldSource::Context, kind),
        Ok(Location::Memory { base, offset }) => (
            0,
            FieldSource::UserMemory {
                base: Some(base),
                index: None,
                disp: offset,
            },
            kind,
        ),
        Ok(Location::Indexed {
            base,
            index,
            scale,
            offset,
        }) => (
            0,
            FieldSource::UserMemory {
                base,
                index: Some((index, scale)),
                disp: offset,
            },
            kind,
        ),
        Ok(Location::Constant(value)) => (0, FieldSource::Constant(value), kind),
        Err(ref reason) => (
            0,
            FieldSource::Context,
            FieldKind::Unsupported(if reason.contains("isn't in the file's symbols") {
                "USDT operands naming a variable that neither the file's symbols nor its debug symbols have"
            } else {
                "USDT operands of this form"
            }),
        ),
    };
    Field {
        name: format!("arg{index}"),
        c_type: arg.text.clone(),
        offset,
        kind,
        btf_type: None,
        source,
    }
}

// Returns the error for a `container_of()` that the parser couldn't turn into
// other expressions, or for a `struct NAME` in a place where it isn't allowed.
// This is separate from `expr` to keep that function's frame small, because it
// recurses for every level of an expression.
#[inline(never)]
fn misplaced_type(expr: &ast::Expr) -> Diagnostic {
    match &expr.kind {
        ExprKind::StructType(name) => Diagnostic::new(
            Code::TypeMismatch,
            expr.span,
            format!("`struct {name}` is a type, not a value"),
        )
        .with_note("types go in `sizeof()`, `offsetof()`, `container_of()` and casts"),
        ExprKind::Call { name, .. } if name == "is_err" => Diagnostic::new(
            Code::WrongArgCount,
            expr.span,
            "`is_err()` takes one pointer",
        ),
        _ => Diagnostic::new(
            Code::WrongArgCount,
            expr.span,
            "`container_of()` takes a pointer, a struct and its member, as in `container_of(p, struct sock, sk_node)`",
        ),
    }
}

fn no_struct(name: &str, span: Span) -> Diagnostic {
    Diagnostic::new(
        Code::UnknownName,
        span,
        format!("the kernel's types have no `struct {name}`"),
    )
}

// `pton("10.1.2.3")`: converts an IPv4 address to an integer in network byte
// order, which is how the kernel stores it. `ntop()` shows this integer as the
// same address.
#[inline(never)]
fn pton(args: &[ast::Expr], span: Span) -> Result<u64, Diagnostic> {
    let [
        ast::Expr {
            kind: ExprKind::Str(text),
            span: arg_span,
        },
    ] = args
    else {
        return Err(Diagnostic::new(
            Code::WrongArgCount,
            span,
            "`pton()` takes an address as a string, as in `pton(\"10.1.2.3\")`",
        ));
    };
    match text.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(address)) => Ok(u32::from_le_bytes(address.octets()).into()),
        Ok(std::net::IpAddr::V6(_)) => Err(unsupported(
            *arg_span,
            "`pton()` of an IPv6 address isn't supported yet",
        )),
        Err(_) => Err(Diagnostic::new(
            Code::TypeMismatch,
            *arg_span,
            format!("{text:?} isn't an IP address"),
        )),
    }
}

// Returns the script argument `$N` from `params`, or an error if it wasn't
// given.
fn param<'p>(params: &'p [String], name: &str, span: Span) -> Result<&'p str, Diagnostic> {
    let index: usize = name.parse().unwrap_or(0);
    match index.checked_sub(1).and_then(|i| params.get(i)) {
        Some(param) => Ok(param),
        None => Err(Diagnostic::new(
            Code::MissingArgument,
            span,
            format!(
                "the script uses `${name}`, but {} given",
                match params.len() {
                    0 => "no arguments were".to_string(),
                    1 => "only 1 argument was".to_string(),
                    n => format!("only {n} arguments were"),
                }
            ),
        )
        .with_note("arguments follow the script's file, or all come after -e SCRIPT")),
    }
}

// Parses a script argument as a decimal or 0x hex integer, with an optional
// `-`.
fn parse_int_param(text: &str) -> Option<i64> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let value = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => i64::from_str_radix(hex, 16).ok()?,
        None => digits.parse::<i64>().ok()?,
    };
    Some(if negative { -value } else { value })
}

// Converts an integer for a cast such as `(u32)x`. An unsigned value is masked
// to its size. A signed one is shifted up and back down, which extends its
// sign.
fn int_cast(operand: TypedExpr, size: u32, signed: bool) -> TypedExpr {
    let span = operand.span;
    let ty = Type::Int { signed };
    if size == 8 {
        return TypedExpr { ty, ..operand };
    }
    let int = |n: u64| {
        Box::new(TypedExpr {
            kind: TypedExprKind::Int(n),
            ty: Type::U64,
            span,
        })
    };
    let bits = u64::from(size) * 8;
    if !signed {
        return TypedExpr {
            kind: TypedExprKind::Binary {
                op: BinaryOp::BitAnd,
                lhs: Box::new(TypedExpr { ty, ..operand }),
                rhs: int((1 << bits) - 1),
            },
            ty,
            span,
        };
    }
    // The shift right is arithmetic because its left side is signed.
    let up = TypedExpr {
        kind: TypedExprKind::Binary {
            op: BinaryOp::Shl,
            lhs: Box::new(operand),
            rhs: int(64 - bits),
        },
        ty,
        span,
    };
    TypedExpr {
        kind: TypedExprKind::Binary {
            op: BinaryOp::Shr,
            lhs: Box::new(up),
            rhs: int(64 - bits),
        },
        ty,
        span,
    }
}

/// Returns the arguments and return value of a user function. These are
/// registers without types.
pub fn user_fields(ret: bool) -> FunctionFields {
    let register = |name: String, offset: u32, kind: FieldKind| Field {
        name,
        c_type: "u64, untyped".to_string(),
        offset,
        kind,
        btf_type: None,
        source: FieldSource::Context,
    };
    if ret {
        return (
            Err("a uretprobe can't see the arguments, since the registers that held them are reused by then".to_string()),
            Ok(register("retval".to_string(), crate::arch::RETVAL_OFFSET, FieldKind::Int { size: 8, signed: true })),
        );
    }
    let fields = (0..crate::arch::REGISTER_ARGS)
        .map(|i| {
            let offset = crate::arch::arg_offset(i).expect("a register argument");
            // This can be used as a pointer in `str()`, and is a number
            // everywhere else.
            register(format!("arg{i}"), offset, FieldKind::Pointer)
        })
        .collect();
    (
        Ok(fields),
        Err("only kretprobe, fexit and uretprobe blocks have `retval`".to_string()),
    )
}

/// Refuses a script that attaches to more than `max` probes. The error points
/// at the probe in the script that matched the most.
pub fn check_probe_limit(script: &TypedScript, max: u32) -> Result<(), Diagnostic> {
    let spans: Vec<Span> = script
        .blocks
        .iter()
        .flat_map(|b| &b.attach)
        .map(AttachPoint::span)
        .collect();
    if spans.len() <= max as usize {
        return Ok(());
    }
    let count = |span: &Span| spans.iter().filter(|s| *s == span).count();
    let widest = spans
        .iter()
        .max_by_key(|s| count(s))
        .expect("over the limit");
    Err(Diagnostic::new(
        Code::TooManyProbes,
        *widest,
        format!(
            "the script attaches to {} probes, over the limit of {max}; this matches {}",
            spans.len(),
            count(widest)
        ),
    )
    .with_note("narrow the wildcard, or raise the limit with --max-probes"))
}

/// The result of a successful check: the typed script, plus any warnings to
/// show the user.
#[derive(Debug)]
pub struct Checked {
    pub script: TypedScript,
    pub warnings: Vec<Diagnostic>,
}

/// Checks `script` against the language and `target`. Stops at the first
/// error.
pub fn check(
    source: &Source,
    script: &ast::Script,
    target: &dyn Target,
) -> Result<Checked, Diagnostic> {
    check_with_params(source, script, target, &[], None)
}

/// Like [`check`], but with the arguments of the script, for `$1`, `str($1)`
/// and `$#`. `process` is the process that the run is limited to, if it is
/// already running, for `uaddr()`.
pub fn check_with_params(
    source: &Source,
    script: &ast::Script,
    target: &dyn Target,
    params: &[String],
    process: Option<u32>,
) -> Result<Checked, Diagnostic> {
    let options::Arguments {
        positional: params,
        named,
    } = &options::split(script, params)?;
    let substituted = probes::with_params(script, params)?;
    let script = substituted.as_ref().unwrap_or(script);
    // The checker reads the script from top to bottom, so it may not have all
    // the information about a map when it is used. For example, a `delete()`
    // or a loop can come before the first assignment to the map, or a loop
    // before an assignment that makes its strings longer. The checker
    // therefore repeats the check with the maps found by the last pass, until
    // they stay the same. Only loops can need more than two passes.
    let mut later: Option<Vec<MapInfo>> = None;
    for _ in 0..MAX_PASSES {
        let pass = check_pass(
            source,
            script,
            target,
            params,
            named,
            process,
            later.as_deref(),
        );
        let settled = match &later {
            None => !pass.deferred,
            Some(later) => same_maps(later, &pass.maps),
        };
        if settled {
            // If a map is still missing, that is the cause of the other error.
            return match pass.missing {
                Some(missing) => Err(missing),
                None => pass.checked,
            };
        }
        later = Some(pass.maps);
    }
    let span = script.probes.first().map_or(Span::new(0, 0), |b| b.span);
    Err(unsupported(
        span,
        "the script's loops through maps put ever longer strings in the maps they go through",
    ))
}

// The most times that the checker goes through a script.
const MAX_PASSES: usize = 8;

// Whether two passes found the same maps with the same types.
fn same_maps(a: &[MapInfo], b: &[MapInfo]) -> bool {
    a.len() == b.len()
        && a.iter().all(|a| {
            b.iter()
                .any(|b| a.name == b.name && a.key == b.key && a.value == b.value)
        })
}

// The result of one pass of the checker.
struct Pass {
    checked: Result<Checked, Diagnostic>,
    // The maps found by this pass, up to the first error if there was one.
    maps: Vec<MapInfo>,
    // Whether a map was used before its types were fully known, so that
    // another pass is needed.
    deferred: bool,
    // The error for the first use of a map that no pass had found yet. This
    // pass skipped that use.
    missing: Option<Diagnostic>,
}

fn check_pass(
    source: &Source,
    script: &ast::Script,
    target: &dyn Target,
    params: &[String],
    named: &[options::Named],
    process: Option<u32>,
    later: Option<&[MapInfo]>,
) -> Pass {
    let mut checker = Checker {
        later,
        deferred: false,
        missing: None,
        source,
        target,
        params,
        named,
        options: Vec::new(),
        process,
        maps: Vec::new(),
        formats: Vec::new(),
        time_formats: Vec::new(),
        enums: Vec::new(),
        warnings: Vec::new(),
        context: BlockKind::Probe,
        probes: Vec::new(),
        vars: Vec::new(),
        pairs: script
            .pairs
            .iter()
            .map(|decl| PairState {
                decl: decl.clone(),
                key: None,
                captures: Vec::new(),
                capture_btf: Vec::new(),
            })
            .collect(),
        current_pair: None,
        counters: Vec::new(),
        unrolled: 1,
        in_loop: false,
        loop_vars: 0,
        deepest: 1,
    };
    let checked = checker.script(script);
    Pass {
        checked,
        maps: checker.maps,
        deferred: checker.deferred,
        missing: checker.missing,
    }
}

// Replaces `probe` and `func` in a block with the names of its probe and
// function. If a kernel block with several probes uses one of them, it becomes
// one block per probe.
fn split_by_probe(block: TypedBlock, ast: &ast::ProbeBlock) -> Result<Vec<TypedBlock>, Diagnostic> {
    let mut uses_probe = false;
    let mut func: Option<Span> = None;
    let mut block = block;
    for_each_expr(&mut block, &mut |expr| {
        uses_probe |= expr.kind == TypedExprKind::Builtin(Builtin::Probe);
        if expr.kind == TypedExprKind::Builtin(Builtin::Func) {
            func.get_or_insert(expr.span);
        }
    });
    if !uses_probe && func.is_none() {
        return Ok(vec![block]);
    }
    // The function of a probe, for `func`.
    let function = |point: &AttachPoint| match point {
        AttachPoint::Function { function, .. } | AttachPoint::BpfProgram { function, .. } => {
            Some(function.clone())
        }
        AttachPoint::User { symbol, .. } => Some(symbol.clone()),
        _ => None,
    };
    if let Some(span) = func
        && (block.kind.in_userspace() || block.attach.iter().any(|p| function(p).is_none()))
    {
        return Err(Diagnostic::new(
            Code::Unsupported,
            span,
            "only kprobe, kretprobe, fentry, fexit, uprobe and uretprobe blocks have `func`",
        ));
    }
    let named = |name: String, func: Option<String>, mut block: TypedBlock| {
        if uses_probe && name.len() >= PROBE_LEN {
            return Err(Diagnostic::new(
                Code::Unsupported,
                block.span,
                format!(
                    "`probe` can't hold `{name}`, which is over {} bytes",
                    PROBE_LEN - 1
                ),
            ));
        }
        for_each_expr(&mut block, &mut |expr| {
            if expr.kind == TypedExprKind::Builtin(Builtin::Probe) {
                expr.kind = TypedExprKind::Str(name.as_bytes().to_vec());
            }
            if let (TypedExprKind::Builtin(Builtin::Func), Some(func)) = (&expr.kind, &func) {
                expr.kind =
                    TypedExprKind::Str(func.as_bytes()[..func.len().min(PROBE_LEN - 1)].to_vec());
            }
        });
        Ok(block)
    };
    if block.kind.in_userspace() {
        // The name as written in the script: `BEGIN`, `END` or `interval:s:1`.
        let name = ast.probes[0].parts.join(":");
        return Ok(vec![named(name, None, block)?]);
    }
    let attach = std::mem::take(&mut block.attach);
    attach
        .into_iter()
        .map(|point| {
            let full = point.name();
            named(
                full,
                function(&point),
                TypedBlock {
                    attach: vec![point],
                    ..block.clone()
                },
            )
        })
        .collect()
}

/// Whether `stmt` always ends the run. This is true for `exit()`, for an `if`
/// where both sides always end the run, and for an unrolled loop or pass that
/// always does so without a `break` or `continue`.
pub fn always_exits(stmt: &TypedStmt) -> bool {
    match stmt {
        TypedStmt::Exit { .. } => true,
        TypedStmt::If {
            then, otherwise, ..
        } => then.iter().any(always_exits) && otherwise.iter().any(always_exits),
        TypedStmt::Loop {
            counter: None,
            body,
            ..
        } => body.iter().any(always_exits) && !breaks_out(body),
        TypedStmt::Pass { body, .. } => body.iter().any(always_exits) && !continues(body),
        _ => false,
    }
}

/// Whether `stmt` always leaves its block, through `exit()` or `return`. As in
/// [`always_exits`], a pass with a `continue` doesn't, because that can skip
/// them.
pub fn always_ends(stmt: &TypedStmt) -> bool {
    match stmt {
        TypedStmt::Exit { .. } | TypedStmt::Return { .. } => true,
        TypedStmt::If {
            then, otherwise, ..
        } => then.iter().any(always_ends) && otherwise.iter().any(always_ends),
        TypedStmt::Loop {
            counter: None,
            body,
            ..
        } => body.iter().any(always_ends) && !breaks_out(body),
        TypedStmt::Pass { body, .. } => body.iter().any(always_ends) && !continues(body),
        _ => false,
    }
}

/// Whether `stmt` always leaves the loop it is in, through `exit()`, `return`
/// or `break`. A pass with a `continue` doesn't, as in [`always_exits`].
pub fn always_stops(stmt: &TypedStmt) -> bool {
    match stmt {
        TypedStmt::Break { .. } => true,
        TypedStmt::If {
            then, otherwise, ..
        } => then.iter().any(always_stops) && otherwise.iter().any(always_stops),
        TypedStmt::Pass { body, .. } => body.iter().any(always_stops) && !continues(body),
        _ => always_ends(stmt),
    }
}

/// Whether nothing after `stmt` in its list can run, because it always calls
/// `exit()` or `return`, or always leaves the pass of its loop through `break`
/// or `continue`.
pub fn always_leaves(stmt: &TypedStmt) -> bool {
    match stmt {
        TypedStmt::Continue { .. } => true,
        TypedStmt::If {
            then, otherwise, ..
        } => then.iter().any(always_leaves) && otherwise.iter().any(always_leaves),
        _ => always_stops(stmt),
    }
}

/// Returns every statement in `stmts`, including those in pair handlers. A
/// statement comes before the ones inside it.
pub fn all_stmts(stmts: &[TypedStmt]) -> Vec<&TypedStmt> {
    let mut all = Vec::new();
    for stmt in stmts {
        all.push(stmt);
        match stmt {
            TypedStmt::PairEnd { handlers, .. } => {
                for handler in handlers {
                    all.extend(all_stmts(&handler.stmts));
                }
            }
            TypedStmt::If {
                then, otherwise, ..
            } => {
                all.extend(all_stmts(then));
                all.extend(all_stmts(otherwise));
            }
            TypedStmt::Loop { body, .. }
            | TypedStmt::MapLoop { body, .. }
            | TypedStmt::Pass { body, .. } => all.extend(all_stmts(body)),
            _ => {}
        }
    }
    all
}

/// Whether `stmts` can `break` out of the loop that they are in. A `break` in
/// a loop inside `stmts` doesn't count.
pub fn breaks_out(stmts: &[TypedStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        TypedStmt::Break { .. } => true,
        TypedStmt::If {
            then, otherwise, ..
        } => breaks_out(then) || breaks_out(otherwise),
        TypedStmt::Pass { body, .. } => breaks_out(body),
        _ => false,
    })
}

/// Whether `stmts` can `continue` the loop that they are in. A `continue` in a
/// loop or pass inside `stmts` doesn't count.
pub fn continues(stmts: &[TypedStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        TypedStmt::Continue { .. } => true,
        TypedStmt::If {
            then, otherwise, ..
        } => continues(then) || continues(otherwise),
        _ => false,
    })
}

/// Replaces `cpid` with the process ID of the command started with `-c`, or
/// returns an error if the script uses it and there is no command. `command`
/// is `Some(0)` if the command hasn't been started yet, for example in
/// `check`.
pub fn fill_cpid(script: &mut TypedScript, command: Option<u32>) -> Result<(), Diagnostic> {
    let mut unfilled = None;
    for block in &mut script.blocks {
        for_each_expr(block, &mut |e| {
            if e.kind == TypedExprKind::Builtin(Builtin::Cpid) {
                match command {
                    Some(pid) => e.kind = TypedExprKind::Int(pid.into()),
                    None => unfilled = unfilled.or(Some(e.span)),
                }
            }
        });
    }
    match unfilled {
        Some(span) => Err(Diagnostic::new(
            Code::Unsupported,
            span,
            "`cpid` is the process ID of the command `-c` starts, but there is none",
        )
        .with_note("give one, as in `scry run -c 'CMD' SCRIPT`")),
        None => Ok(()),
    }
}

/// Calls `f` on every expression in `stmts` and `predicate`. An expression
/// comes before the ones inside it.
pub fn visit_exprs(
    stmts: &[TypedStmt],
    predicate: Option<&TypedExpr>,
    f: &mut dyn FnMut(&TypedExpr),
) {
    let mut block = TypedBlock {
        kind: BlockKind::Probe,
        attach: Vec::new(),
        predicate: predicate.cloned(),
        stmts: stmts.to_vec(),
        vars: Vec::new(),
        var_types: Vec::new(),
        span: Span::new(0, 0),
    };
    for_each_expr(&mut block, &mut |e| f(e));
}

/// Calls `f` on every expression in `stmts`, which can change it. An
/// expression comes before the ones inside it. The runtime uses this to put
/// the time into userspace blocks.
pub fn map_exprs(stmts: &mut [TypedStmt], f: &mut dyn FnMut(&mut TypedExpr)) {
    let mut block = TypedBlock {
        kind: BlockKind::Probe,
        attach: Vec::new(),
        predicate: None,
        stmts: stmts.to_vec(),
        vars: Vec::new(),
        var_types: Vec::new(),
        span: Span::new(0, 0),
    };
    for_each_expr(&mut block, f);
    stmts.clone_from_slice(&block.stmts);
}

/// Returns the direct subexpressions of `expr`, such as the two sides of a
/// binary operation or the keys of a map read.
pub fn children(expr: &TypedExpr) -> Vec<&TypedExpr> {
    match &expr.kind {
        TypedExprKind::ReadStr { ptr, .. }
        | TypedExprKind::ReadBytes(BytesFrom::Memory { ptr, .. })
        | TypedExprKind::Load { ptr, .. }
        | TypedExprKind::Join { ptr, .. } => vec![&**ptr],
        TypedExprKind::ReadPrefix { ptr, len, .. } => vec![&**ptr, &**len],
        TypedExprKind::Element { tuple, .. } => vec![&**tuple],
        TypedExprKind::MapRead { keys, .. }
        | TypedExprKind::HasKey { keys, .. }
        | TypedExprKind::MapStat { keys, .. }
        | TypedExprKind::OpenStart { keys, .. }
        | TypedExprKind::Tuple(keys) => keys.iter().collect(),
        TypedExprKind::Unary { operand, .. } | TypedExprKind::Swap { operand, .. } => {
            vec![&**operand]
        }
        TypedExprKind::StrLen(string) => vec![&**string],
        TypedExprKind::Binary { lhs, rhs, .. }
        | TypedExprKind::StrNcmp { lhs, rhs, .. }
        | TypedExprKind::StrConcat { lhs, rhs }
        | TypedExprKind::StrSearch {
            haystack: lhs,
            needle: rhs,
            ..
        } => vec![&**lhs, &**rhs],
        TypedExprKind::Cond {
            cond,
            then,
            otherwise,
        } => vec![&**cond, &**then, &**otherwise],
        TypedExprKind::Int(_)
        | TypedExprKind::Context
        | TypedExprKind::Str(_)
        | TypedExprKind::Builtin(_)
        | TypedExprKind::Arg { .. }
        | TypedExprKind::CharArrayArg { .. }
        | TypedExprKind::ReadBytes(BytesFrom::Context { .. })
        | TypedExprKind::DataLocArg { .. }
        | TypedExprKind::Path { .. }
        | TypedExprKind::SocketCookie { .. }
        | TypedExprKind::Avenrun(_)
        | TypedExprKind::MapLen { .. }
        | TypedExprKind::Var(_) => Vec::new(),
    }
}

/// Whether `expr` reads variable `var`.
pub fn reads_var(expr: &TypedExpr, var: usize) -> bool {
    expr.kind == TypedExprKind::Var(var) || children(expr).into_iter().any(|c| reads_var(c, var))
}

/// Like [`children`], but the expressions can be changed.
pub fn children_mut(expr: &mut TypedExpr) -> Vec<&mut TypedExpr> {
    match &mut expr.kind {
        TypedExprKind::ReadStr { ptr, .. }
        | TypedExprKind::ReadBytes(BytesFrom::Memory { ptr, .. })
        | TypedExprKind::Load { ptr, .. }
        | TypedExprKind::Join { ptr, .. } => vec![&mut **ptr],
        TypedExprKind::ReadPrefix { ptr, len, .. } => vec![&mut **ptr, &mut **len],
        TypedExprKind::Element { tuple, .. } => vec![&mut **tuple],
        TypedExprKind::MapRead { keys, .. }
        | TypedExprKind::HasKey { keys, .. }
        | TypedExprKind::MapStat { keys, .. }
        | TypedExprKind::OpenStart { keys, .. }
        | TypedExprKind::Tuple(keys) => keys.iter_mut().collect(),
        TypedExprKind::Unary { operand, .. } | TypedExprKind::Swap { operand, .. } => {
            vec![&mut **operand]
        }
        TypedExprKind::StrLen(string) => vec![&mut **string],
        TypedExprKind::Binary { lhs, rhs, .. }
        | TypedExprKind::StrNcmp { lhs, rhs, .. }
        | TypedExprKind::StrConcat { lhs, rhs }
        | TypedExprKind::StrSearch {
            haystack: lhs,
            needle: rhs,
            ..
        } => vec![&mut **lhs, &mut **rhs],
        TypedExprKind::Cond {
            cond,
            then,
            otherwise,
        } => vec![&mut **cond, &mut **then, &mut **otherwise],
        TypedExprKind::Int(_)
        | TypedExprKind::Context
        | TypedExprKind::Str(_)
        | TypedExprKind::Builtin(_)
        | TypedExprKind::Arg { .. }
        | TypedExprKind::CharArrayArg { .. }
        | TypedExprKind::ReadBytes(BytesFrom::Context { .. })
        | TypedExprKind::DataLocArg { .. }
        | TypedExprKind::Path { .. }
        | TypedExprKind::SocketCookie { .. }
        | TypedExprKind::Avenrun(_)
        | TypedExprKind::MapLen { .. }
        | TypedExprKind::Var(_) => Vec::new(),
    }
}

// Calls `f` on every expression in a block. An expression comes before the
// ones inside it.
fn for_each_expr(block: &mut TypedBlock, f: &mut dyn FnMut(&mut TypedExpr)) {
    fn walk(expr: &mut TypedExpr, f: &mut dyn FnMut(&mut TypedExpr)) {
        f(expr);
        for child in children_mut(expr) {
            walk(child, f);
        }
    }
    if let Some(predicate) = &mut block.predicate {
        walk(predicate, f);
    }
    for stmt in &mut block.stmts {
        match stmt {
            TypedStmt::Update { keys, value, .. } => {
                keys.iter_mut()
                    .chain(value.iter_mut())
                    .for_each(|e| walk(e, f));
            }
            TypedStmt::Delete { keys, .. } => keys.iter_mut().for_each(|e| walk(e, f)),
            TypedStmt::If {
                cond,
                then,
                otherwise,
                ..
            } => {
                walk(cond, f);
                for side in [then, otherwise] {
                    let mut inner = TypedBlock {
                        kind: BlockKind::Probe,
                        attach: Vec::new(),
                        predicate: None,
                        stmts: std::mem::take(side),
                        vars: Vec::new(),
                        var_types: Vec::new(),
                        span: Span::new(0, 0),
                    };
                    for_each_expr(&mut inner, f);
                    *side = inner.stmts;
                }
            }
            TypedStmt::Let { value, .. } => walk(value, f),
            TypedStmt::Loop { counter, body, .. } => {
                if let Some(counter) = counter {
                    walk(&mut counter.start, f);
                    walk(&mut counter.end, f);
                }
                let mut inner = TypedBlock {
                    kind: BlockKind::Probe,
                    attach: Vec::new(),
                    predicate: None,
                    stmts: std::mem::take(body),
                    vars: Vec::new(),
                    var_types: Vec::new(),
                    span: Span::new(0, 0),
                };
                for_each_expr(&mut inner, f);
                *body = inner.stmts;
            }
            TypedStmt::Printf { args, .. } => args.iter_mut().for_each(|e| walk(e, f)),
            TypedStmt::PairStart { keys, captures, .. } => {
                keys.iter_mut().chain(captures).for_each(|e| walk(e, f))
            }
            TypedStmt::PairEnd { keys, handlers, .. } => {
                keys.iter_mut().for_each(|e| walk(e, f));
                for handler in handlers {
                    let mut inner = TypedBlock {
                        kind: BlockKind::Probe,
                        attach: Vec::new(),
                        predicate: handler.predicate.take(),
                        stmts: std::mem::take(&mut handler.stmts),
                        vars: Vec::new(),
                        var_types: Vec::new(),
                        span: handler.span,
                    };
                    for_each_expr(&mut inner, f);
                    handler.predicate = inner.predicate;
                    handler.stmts = inner.stmts;
                }
            }
            TypedStmt::Pass { body, .. } | TypedStmt::MapLoop { body, .. } => {
                let mut inner = TypedBlock {
                    kind: BlockKind::Probe,
                    attach: Vec::new(),
                    predicate: None,
                    stmts: std::mem::take(body),
                    vars: Vec::new(),
                    var_types: Vec::new(),
                    span: Span::new(0, 0),
                };
                for_each_expr(&mut inner, f);
                *body = inner.stmts;
            }
            TypedStmt::Exit { .. }
            | TypedStmt::Break { .. }
            | TypedStmt::Continue { .. }
            | TypedStmt::Return { .. }
            | TypedStmt::Print { .. }
            | TypedStmt::PrintOpen { .. }
            | TypedStmt::Clear { .. }
            | TypedStmt::Normalize { .. }
            | TypedStmt::Printa { .. } => {}
        }
    }
}

struct Checker<'a> {
    source: &'a Source,
    // The maps found by the last pass, or `None` in the first pass. They are
    // needed for a `delete()` or loop that comes before the statement that
    // gives a map its types.
    later: Option<&'a [MapInfo]>,
    // See [`Pass`].
    deferred: bool,
    missing: Option<Diagnostic>,
    target: &'a dyn Target,
    maps: Vec<MapInfo>,
    formats: Vec<FormatInfo>,
    time_formats: Vec<String>,
    enums: Vec<EnumNames>,
    warnings: Vec<Diagnostic>,
    // The kind of block being checked.
    context: BlockKind,
    // The probes of the block being checked, for `args`.
    probes: Vec<ProbeArgs>,
    // The scratch variables of the block being checked.
    vars: Vec<VarInfo>,
    // The script's arguments, other than its `--NAME` options.
    params: &'a [String],
    // The options given to the script, and the names that `getopt()` has asked
    // for so far.
    named: &'a [options::Named],
    options: Vec<String>,
    // The only process to trace, from `-p`.
    process: Option<u32>,
    // The script's pairs, with what the checker has found out about them so
    // far.
    pairs: Vec<PairState>,
    // The pair whose end handlers are being checked, if any.
    current_pair: Option<usize>,
    // The counters of the `for` loops around the current statement. A counter
    // is a constant in each pass of an unrolled loop, and a variable
    // otherwise.
    counters: Vec<(String, LoopCounter)>,
    // How many times the unrolled loops around the current statement repeat it
    // in total.
    unrolled: u64,
    // Whether the current statement is in a loop that isn't unrolled.
    in_loop: bool,
    // How many variables there were before that loop.
    loop_vars: usize,
    // The highest value of `unrolled` for any statement in the loop being
    // checked.
    deepest: u64,
}

#[derive(Clone, Copy)]
enum LoopCounter {
    Constant(u64),
    // The variable with this index and type.
    Var(usize, Type),
    // The variable with this index, which holds an entry of a `stats()` map as
    // a tuple with every [`Stat`]. The flag says whether the values are
    // signed.
    Stats(usize, bool),
}

/// The most times that `for` loops can repeat a statement, where the passes of
/// nested loops are multiplied. For an unrolled loop, we generate code for
/// every pass. For other loops, the verifier follows every pass and keeps
/// track of the branches that it hasn't taken yet, and it gives up when there
/// are more than 8192 of them.
pub const MAX_LOOP_PASSES: u64 = 100;

/// The most passes of a loop that uses `bpf_loop`, whose body the verifier
/// only checks once, or of a loop in a `BEGIN`, `END` or `interval` block. In
/// a probe, every pass takes time for every event.
pub const MAX_LONG_LOOP_PASSES: u64 = 10_000;

struct VarInfo {
    name: String,
    // Whether the variable is set on every path that leads here. It isn't
    // after an `if` that only sets it on one side.
    set: bool,
    // The type of the last value assigned to it. If several paths lead here,
    // this type can hold the values from all of them.
    ty: Type,
    // The type that can hold every value ever assigned to it.
    widest: Type,
    // The size in bytes of the largest value assigned to it.
    size: u32,
    // Where it was first assigned, for notes in errors.
    span: Span,
}

// The arguments and return value of a probe, or the reasons why we couldn't
// read them.
#[derive(Clone)]
struct ProbeArgs {
    // The probe in messages, such as "tracepoint `sched:sched_switch`".
    what: String,
    // The probe in notes that compare probes, such as "sched:sched_switch".
    label: String,
    // Whether pointers point to user memory, which is the case for syscall
    // tracepoints and uprobes.
    user_memory: bool,
    fields: Result<Vec<Field>, String>,
    retval: Result<Field, String>,
    // Whether the context of the probe is the registers, for `reg()`.
    registers: bool,
    // The program or library of a user probe, for `uaddr()`.
    binary: Option<String>,
    // The kernel module that the function is in, if any. The types of its
    // arguments are in the BTF of the module.
    module: Option<String>,
}

impl Checker<'_> {
    // Checks the whole script, stopping at the first error.
    fn script(&mut self, script: &ast::Script) -> Result<Checked, Diagnostic> {
        let probes = pair_blocks(script)?;
        // Check the kernel blocks first, so that `print(@m)` in `BEGIN` can
        // use a map that is created by a later probe.
        let mut blocks: Vec<Option<Vec<TypedBlock>>> = vec![None; probes.len()];
        // Whether the key of each pair includes the name of the probe, through
        // `func` or `probe`.
        let mut keyed_by_probe = vec![false; script.pairs.len()];
        for userspace in [false, true] {
            for (index, block) in probes.iter().enumerate() {
                if block_kind(block).in_userspace() == userspace {
                    let mut split = Vec::new();
                    for typed in self.block(block)? {
                        if let Some(
                            TypedStmt::PairStart { pair, keys, .. }
                            | TypedStmt::PairEnd { pair, keys, .. },
                        ) = typed.stmts.first()
                        {
                            keyed_by_probe[*pair] |= names_probe(keys);
                        }
                        split.extend(split_by_probe(typed, block)?);
                    }
                    blocks[index] = Some(split);
                }
            }
        }
        let blocks: Vec<TypedBlock> = blocks.into_iter().flat_map(Option::unwrap).collect();
        let mut sides = Vec::new();
        for (index, pair) in script.pairs.iter().enumerate() {
            sides.push(check_pair_probes(
                index,
                pair,
                &blocks,
                keyed_by_probe[index],
                &mut self.warnings,
            )?);
        }
        let handlers: Vec<usize> = (0..script.pairs.len())
            .map(|index| {
                blocks
                    .iter()
                    .find_map(|b| match b.stmts.first() {
                        Some(TypedStmt::PairEnd { pair, handlers, .. }) if *pair == index => {
                            Some(handlers.len())
                        }
                        _ => None,
                    })
                    .unwrap_or(0)
            })
            .collect();
        self.apply_map_decls(&script.maps)?;
        self.check_options(script)?;
        Ok(Checked {
            script: TypedScript {
                image: places::image_identity(self.target),
                blocks,
                maps: self.maps.clone(),
                formats: std::mem::take(&mut self.formats),
                time_formats: std::mem::take(&mut self.time_formats),
                enums: std::mem::take(&mut self.enums),
                pairs: std::mem::take(&mut self.pairs)
                    .into_iter()
                    .zip(sides)
                    .enumerate()
                    .map(|(index, (p, (start, end)))| PairInfo {
                        handlers: handlers[index],
                        start,
                        end,
                        key: p.key.unwrap_or_default(),
                        captures: p
                            .decl
                            .captures
                            .iter()
                            .map(|(name, _)| name.clone())
                            .collect(),
                        capture_types: p.captures,
                        nested: p.decl.nested,
                        name: p.decl.name,
                        span: p.decl.span,
                    })
                    .collect(),
            },
            warnings: std::mem::take(&mut self.warnings),
        })
    }

    // Checks a block, which can result in several typed blocks. Probes that
    // each need their own program are checked one at a time, because `args`
    // can be in different places for each.
    fn block(&mut self, block: &ast::ProbeBlock) -> Result<Vec<TypedBlock>, Diagnostic> {
        let mut kind = block_kind(block);
        if let BlockKind::Interval { period } = &mut kind {
            *period = interval_period(&block.probes[0])?;
        }
        self.context = kind;
        self.probes.clear();
        self.vars.clear();
        let attach = if kind.in_userspace() {
            let name = &block.probes[0].parts[0];
            if let Some(other) = block.probes.get(1) {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    other.span,
                    format!("`{name}` must be the only probe in its block"),
                ));
            }
            if let Some(predicate) = &block.predicate {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    predicate.span,
                    format!("`{name}` blocks can't have a predicate"),
                ));
            }
            Vec::new()
        } else {
            let mut attach = Vec::new();
            for probe in &block.probes {
                self.probe(probe, &mut attach)?;
            }
            attach
        };
        if attach.is_empty() {
            return Ok(vec![self.body(block, kind, attach)?]);
        }
        // Each kind of probe has a different context. If a block has several
        // kinds of probes, check it once for each kind, in the order in which
        // the kinds first appear.
        let mut groups: Vec<(Vec<AttachPoint>, Vec<ProbeArgs>)> = Vec::new();
        for (point, probe) in attach.into_iter().zip(std::mem::take(&mut self.probes)) {
            match groups.iter_mut().find(|(a, _)| a[0].kind() == point.kind()) {
                Some((a, p)) => {
                    a.push(point);
                    p.push(probe);
                }
                None => groups.push((vec![point], vec![probe])),
            }
        }
        let warnings_start = self.warnings.len();
        let mut typed = Vec::new();
        for (attach, probes) in groups {
            // The type IDs of every module continue those of the kernel, so
            // the types of two modules can't be told apart. If a block has
            // functions in several modules, check it one probe at a time.
            let mut modules: Vec<&str> =
                probes.iter().filter_map(|p| p.module.as_deref()).collect();
            modules.sort();
            modules.dedup();
            let several_modules = modules.len() > 1;
            if attach.len() < 2 || (!attach[0].one_per_program() && !several_modules) {
                self.probes = probes;
                self.vars.clear();
                typed.push(self.body(block, kind, attach)?);
                continue;
            }
            // The number of warnings after checking the first probe. The other
            // probes would only repeat the same warnings.
            let mut warnings_end = None;
            for (point, probe) in attach.into_iter().zip(probes) {
                self.probes = vec![probe];
                self.vars.clear();
                typed.push(self.body(block, kind, vec![point])?);
                match warnings_end {
                    None => warnings_end = Some(self.warnings.len()),
                    Some(end) => self.warnings.truncate(end),
                }
            }
        }
        // Checking each kind can give the same warning, so only keep one of
        // each.
        let mut seen = std::collections::HashSet::new();
        let mut index = 0;
        self.warnings.retain(|w| {
            index += 1;
            index <= warnings_start || seen.insert((w.code, w.span, w.message.clone()))
        });
        Ok(typed)
    }

    // Checks the predicate and statements of a block for the probes in
    // `self.probes`.
    fn body(
        &mut self,
        block: &ast::ProbeBlock,
        kind: BlockKind,
        attach: Vec<AttachPoint>,
    ) -> Result<TypedBlock, Diagnostic> {
        let predicate = match &block.predicate {
            Some(expr) => Some(self.int_expr(expr, "a predicate")?),
            None => None,
        };
        let stmts = self.stmts(&block.body.stmts)?;
        let typed = TypedBlock {
            kind,
            attach,
            predicate,
            stmts,
            vars: self.vars.iter().map(|v| v.size).collect(),
            var_types: self.vars.iter().map(|v| v.ty).collect(),
            span: block.span,
        };
        iterators::check_block(&typed)?;
        Ok(typed)
    }

    // Checks statements in order. An unrolled `for` loop becomes the
    // statements of its body, once for each pass.
    //
    // Statements after one that always leaves, such as `exit()` or `break`,
    // are checked but not included in the result, and there is a warning about
    // them. This is because the kernel refuses code that can't be reached.
    fn stmts(&mut self, stmts: &[ast::Stmt]) -> Result<Vec<TypedStmt>, Diagnostic> {
        let mut typed = Vec::new();
        let mut reachable = true;
        for (i, stmt) in stmts.iter().enumerate() {
            let checked = match &stmt.kind {
                StmtKind::For {
                    var,
                    start,
                    end,
                    body,
                } => self.for_loop(var, start, end, body, stmt.span)?,
                StmtKind::ForMap {
                    vars,
                    map,
                    map_span,
                    body,
                } => vec![self.map_loop(vars, map, *map_span, body, stmt.span)?],
                StmtKind::Break => vec![TypedStmt::Break { span: stmt.span }],
                StmtKind::Continue => vec![TypedStmt::Continue { span: stmt.span }],
                StmtKind::Return => vec![TypedStmt::Return { span: stmt.span }],
                _ => vec![self.stmt(stmt)?],
            };
            if !reachable {
                continue;
            }
            typed.extend(checked);
            let Some(last) = typed.last().filter(|s| always_leaves(s)) else {
                continue;
            };
            reachable = false;
            if i + 1 < stmts.len() {
                let first = if always_exits(last) {
                    "`exit()`"
                } else if always_ends(last) {
                    "`return`"
                } else if always_stops(last) {
                    "`break`"
                } else {
                    "`continue`"
                };
                self.warnings.push(Diagnostic::warning(
                    Code::UnreachableCode,
                    stmts[i + 1].span.to(stmts[stmts.len() - 1].span),
                    format!("this never runs, because {first} comes first"),
                ));
            }
        }
        Ok(typed)
    }

    // Checks `for $var in start..end { body }`. If the bounds are constant and
    // there are few enough passes, the loop is unrolled: its body is checked
    // and generated once for each value, with `$var` as a constant. Otherwise
    // it stays a loop.
    fn for_loop(
        &mut self,
        var: &str,
        start: &ast::Expr,
        end: &ast::Expr,
        body: &ast::Block,
        span: Span,
    ) -> Result<Vec<TypedStmt>, Diagnostic> {
        let first = self.int_expr(start, "a loop's first value")?;
        let last = self.int_expr(end, "a loop's end")?;
        self.loop_var_is_new(var, span, "the loop's counter")?;
        let constant =
            |typed: &TypedExpr| is_constant(typed).then(|| evaluate::evaluate(typed, &[]) as i64);
        // Loops can have more passes if the verifier doesn't have to follow
        // each one, which is the case in userspace, and in the kernel with
        // `bpf_loop`.
        let userspace = self.context.in_userspace();
        let callback = !userspace && self.target.has_bpf_loop();
        let long = userspace || callback;
        let constant_passes = match (constant(&first), constant(&last)) {
            (Some(first), Some(last)) => Some((
                first,
                last,
                u64::try_from(last.saturating_sub(first)).unwrap_or(0),
            )),
            _ => None,
        };
        // A loop with constant bounds that is too long to unroll stays a loop,
        // if it can have that many passes.
        let unrollable = constant_passes.is_some_and(|(_, _, passes)| {
            self.unrolled.saturating_mul(passes) <= MAX_LOOP_PASSES || !long || self.in_loop
        });
        if let Some((first, last, passes)) = constant_passes.filter(|_| unrollable) {
            if self.unrolled.saturating_mul(passes) > MAX_LOOP_PASSES {
                return Err(Diagnostic::new(
                    Code::Unsupported,
                    start.span.to(end.span),
                    format!(
                        "this loop repeats its body {passes} times{}, but at most {MAX_LOOP_PASSES} are allowed",
                        if self.unrolled > 1 { " for each pass of the loops around it" } else { "" }
                    ),
                )
                .with_note("the kernel's verifier must see every loop end, and it follows each pass")
                .with_note(if long {
                    "a loop inside a loop whose bounds aren't constants is unrolled".to_string()
                } else {
                    "Linux 5.17 and later run loops of up to 10000 passes, through `bpf_loop`".to_string()
                }));
            }
            return self.unroll(var, first, last, body, span);
        }
        if let Some((_, _, passes)) = constant_passes
            && passes > MAX_LONG_LOOP_PASSES
        {
            return Err(Diagnostic::new(
                Code::Unsupported,
                start.span.to(end.span),
                format!(
                    "this loop repeats its body {passes} times, but at most {MAX_LONG_LOOP_PASSES} are allowed"
                ),
            )
            .with_note("each pass runs in the probe, for every event"));
        }
        if self.in_loop {
            let note = if long {
                "only the outer loop can run as a loop; an inner one must be unrolled, so it needs constant bounds".to_string()
            } else {
                format!(
                    "loops, nested ones multiplied, repeat a body at most {MAX_LOOP_PASSES} times, and this one could take them all"
                )
            };
            return Err(unsupported(
                start.span.to(end.span),
                "a loop inside a loop whose bounds aren't constants needs constant bounds",
            )
            .with_note(note));
        }
        let signed = first.ty.is_signed() || last.ty.is_signed();
        let ty = Type::Int { signed };
        let counter = self.hidden_var(&format!("for {var}"), ty, span);
        let end_var = self.hidden_var(&format!("for {var} end"), ty, span);
        let counters = vec![(var.to_string(), LoopCounter::Var(counter, ty))];
        let (typed, deepest) = self.loop_body(counters, body)?;
        // The limit also covers the unrolled loops around this one and in it.
        let max_passes = if long {
            MAX_LONG_LOOP_PASSES
        } else {
            MAX_LOOP_PASSES / deepest.max(1)
        };
        Ok(vec![TypedStmt::Loop {
            counter: Some(Counter {
                var: counter,
                end_var,
                start: first,
                end: last,
                signed,
                max_passes,
                callback,
            }),
            body: typed,
            span,
        }])
    }

    // Returns an error if a loop's variable is a script argument or is already
    // in use.
    fn loop_var_is_new(&self, var: &str, span: Span, what: &str) -> Result<(), Diagnostic> {
        if is_script_arg(var)
            || self.vars.iter().any(|v| v.name == var)
            || self.counters.iter().any(|(name, _)| name == var)
        {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                format!(
                    "`${}` is already in use; name {what} something else",
                    shown_var(var)
                ),
            ));
        }
        Ok(())
    }

    // Checks the body of a loop that isn't unrolled. `counters` are its
    // variables. Also returns the most times that the unrolled loops around it
    // and in it repeat a statement.
    fn loop_body(
        &mut self,
        counters: Vec<(String, LoopCounter)>,
        body: &ast::Block,
    ) -> Result<(Vec<TypedStmt>, u64), Diagnostic> {
        let before: Vec<bool> = self.vars.iter().map(|v| v.set).collect();
        let types_before = self.var_types();
        let outer_counters = self.counters.len();
        self.counters.extend(counters);
        self.in_loop = true;
        self.loop_vars = types_before.len();
        let outer_deepest = std::mem::replace(&mut self.deepest, self.unrolled);
        let typed = self.stmts(&body.stmts);
        let deepest = std::mem::replace(&mut self.deepest, outer_deepest);
        self.in_loop = false;
        self.counters.truncate(outer_counters);
        let typed = typed?;
        // The body may not run at all, so a variable that is only set in it
        // isn't set after the loop.
        for (i, var) in self.vars.iter_mut().enumerate() {
            var.set = before.get(i).copied().unwrap_or(false);
        }
        self.widen_vars_after_loop(&types_before);
        Ok((typed, deepest))
    }

    // Checks `for ($key, ..., $value) in @map { ... }`.
    fn map_loop(
        &mut self,
        vars: &[(String, Span)],
        name: &Option<String>,
        map_span: Span,
        body: &ast::Block,
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let userspace = self.context.in_userspace();
        if !userspace && !self.target.has_for_each_map_elem() {
            return Err(unsupported(
                span,
                "a loop through a map in a probe needs Linux 5.13 or later",
            )
            .with_note("BEGIN, END and interval blocks can loop through maps on any kernel"));
        }
        if self.in_loop {
            return Err(unsupported(
                span,
                "a loop through a map can't be inside another loop whose bounds aren't constants",
            ));
        }
        let known = self.maps.iter().position(|m| &m.name == name);
        // In a probe, the size of the variables depends on the types of the
        // map. Code further down can still make those wider, or even be the
        // first to set them. In userspace blocks, which are checked last, the
        // types are final.
        let found = if userspace {
            known.map(|index| self.maps[index].clone())
        } else {
            self.deferred = true;
            self.later_map(name)
                .or(known.map(|index| &self.maps[index]))
                .cloned()
        };
        let Some(info) = found else {
            let error = self.unknown_map(name, map_span);
            if userspace {
                return Err(error);
            }
            self.defer(error);
            return Ok(TypedStmt::Pass {
                body: Vec::new(),
                span,
            });
        };
        let index = known.unwrap_or_else(|| {
            self.maps.push(info.clone());
            self.maps.len() - 1
        });
        if info.key.is_empty() {
            return Err(unsupported(
                map_span,
                format!(
                    "`{0}` has no key, so it holds one value: use `{0}` itself",
                    info.display_name()
                ),
            ));
        }
        if vars.len() != info.key.len() + 1 {
            let (first, last) = (vars[0].1, vars[vars.len() - 1].1);
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                first.to(last),
                format!(
                    "`{}`'s key is {}, so this needs {} variables: one for each part of the key, then one for the value",
                    info.display_name(),
                    describe_key(&info.key),
                    info.key.len() + 1
                ),
            ));
        }
        let stats = match info.value {
            MapValue::Stats { signed } if userspace => Some(signed),
            _ => None,
        };
        let value = match stats {
            Some(signed) => Type::tuple(&Stat::ALL.map(|stat| stat.ty(signed))),
            None => self.readable_value(info.value, name, map_span)?,
        };
        let mut ids = Vec::new();
        let mut counters: Vec<(String, LoopCounter)> = Vec::new();
        for ((var, at), &ty) in vars.iter().zip(info.key.iter().chain([&value])) {
            self.loop_var_is_new(var, *at, "this one")?;
            if !userspace
                && matches!(
                    ty,
                    Type::UserSymbol | Type::Joined | Type::Bytes { .. } | Type::Prefix { .. }
                )
            {
                return Err(unsupported(
                    map_span,
                    format!(
                        "`{}`'s key holds {}, which a probe can't keep in a variable",
                        info.display_name(),
                        ty.describe()
                    ),
                )
                .with_note("BEGIN, END and interval blocks can loop through this map"));
            }
            if counters.iter().any(|(name, _)| name == var) {
                return Err(Diagnostic::new(
                    Code::DuplicateName,
                    *at,
                    format!("this loop already has a `${}`", shown_var(var)),
                ));
            }
            // Each loop has its own variables, because the types of the maps
            // differ.
            let id = self.hidden_var(&format!("for {var} at {}", at.start), ty, *at);
            ids.push(id);
            counters.push((var.clone(), LoopCounter::Var(id, ty)));
        }
        if let Some(signed) = stats
            && let Some((_, counter)) = counters.last_mut()
            && let LoopCounter::Var(id, _) = *counter
        {
            *counter = LoopCounter::Stats(id, signed);
        }
        self.check_var_bytes(span)?;
        let (body, _) = self.loop_body(counters, body)?;
        let value = ids.pop().expect("a variable for the value");
        let map = MapId(index);
        self.keep_loops_map(&body, map, &ids)?;
        Ok(TypedStmt::MapLoop {
            map,
            keys: ids,
            value,
            body,
            span,
        })
    }

    // Returns an error if a loop through `map` changes the map. An entry that
    // is added during the loop may or may not be visited, and one that is
    // deleted may already have been visited. The only change allowed is to
    // delete the current entry, whose key is in the variables `keys`.
    fn keep_loops_map(
        &self,
        body: &[TypedStmt],
        map: MapId,
        keys: &[usize],
    ) -> Result<(), Diagnostic> {
        for stmt in all_stmts(body) {
            let at_hand = |deleted: &[TypedExpr]| {
                let vars = keys.iter().map(|&k| TypedExprKind::Var(k));
                deleted.iter().map(|k| k.kind.clone()).eq(vars)
            };
            let (span, does) = match stmt {
                TypedStmt::Update { map: m, span, .. } if *m == map => (span, "assign to"),
                TypedStmt::Delete { map: m, keys, span } if *m == map && !at_hand(keys) => {
                    (span, "delete other entries of")
                }
                _ => continue,
            };
            return Err(unsupported(
                *span,
                format!(
                    "a loop through `{}` can't {does} it",
                    self.maps[map.0].display_name()
                ),
            )
            .with_note("it can delete the entry it is at, by the loop's own variables"));
        }
        Ok(())
    }

    // Returns the map called `name`, if the last pass found it.
    fn later_map(&self, name: &Option<String>) -> Option<&MapInfo> {
        self.later?.iter().find(|m| &m.name == name)
    }

    // Skips a use of a map that isn't known yet, so that a later pass can
    // check it. `error` is reported if no pass finds the map.
    fn defer(&mut self, error: Diagnostic) {
        self.deferred = true;
        self.missing.get_or_insert(error);
    }

    // Checks a loop with constant bounds, and generates its body once for each
    // pass.
    fn unroll(
        &mut self,
        var: &str,
        first: i64,
        last: i64,
        body: &ast::Block,
        span: Span,
    ) -> Result<Vec<TypedStmt>, Diagnostic> {
        let passes = u64::try_from(last.saturating_sub(first)).unwrap_or(0);
        let outer = self.unrolled;
        self.unrolled = outer.saturating_mul(passes).max(outer);
        self.deepest = self.deepest.max(self.unrolled);
        let before: Vec<bool> = self.vars.iter().map(|v| v.set).collect();
        let types_before = self.var_types();
        let mut typed = Vec::new();
        let mut result = Ok(());
        for value in first..last.max(first) {
            self.counters
                .push((var.to_string(), LoopCounter::Constant(value as u64)));
            let pass_before: Vec<bool> = self.vars.iter().map(|v| v.set).collect();
            let pass_types = self.var_types();
            let pass = self.stmts(&body.stmts);
            self.counters.pop();
            match pass {
                // A `continue` jumps to the end of its pass. The pass
                // therefore needs a statement of its own, and variables set in
                // it may not be set after it.
                Ok(pass) if continues(&pass) => {
                    for (i, var) in self.vars.iter_mut().enumerate() {
                        var.set = pass_before.get(i).copied().unwrap_or(false);
                    }
                    self.widen_vars_after_loop(&pass_types);
                    typed.push(TypedStmt::Pass { body: pass, span });
                }
                Ok(pass) => typed.extend(pass),
                Err(err) => {
                    result = Err(err);
                    break;
                }
            }
            // If a pass always stops the loop, the passes after it can't be
            // reached.
            if typed.iter().any(always_stops) {
                break;
            }
        }
        self.unrolled = outer;
        result?;
        if !breaks_out(&typed) {
            return Ok(typed);
        }
        // A `break` can skip any part of the loop, so variables that are only
        // set in the loop aren't set after it.
        for (i, var) in self.vars.iter_mut().enumerate() {
            var.set = before.get(i).copied().unwrap_or(false);
        }
        self.widen_vars_after_loop(&types_before);
        Ok(vec![TypedStmt::Loop {
            counter: None,
            body: typed,
            span,
        }])
    }

    fn var_types(&self) -> Vec<Type> {
        self.vars.iter().map(|v| v.ty).collect()
    }

    // Widens the types of variables where two paths meet. A variable can then
    // hold its value from either path, with the types in `self.vars` or in
    // `other`.
    fn widen_vars(&mut self, other: &[Type]) {
        for (var, &other) in self.vars.iter_mut().zip(other) {
            if let Some(widened) = var.ty.widen(other) {
                var.ty = widened;
            }
        }
    }

    // Widens the types of variables after a loop, which can end after any
    // number of passes, including none, or in the middle of one. `before` has
    // the types before the loop.
    fn widen_vars_after_loop(&mut self, before: &[Type]) {
        self.widen_vars(before);
        for var in &mut self.vars {
            if let Type::Str { .. } = var.ty {
                var.ty = var.widest;
            }
        }
    }

    // Returns the index of a variable that the script can't name, such as the
    // end of a loop.
    fn hidden_var(&mut self, name: &str, ty: Type, span: Span) -> usize {
        if let Some(id) = self.vars.iter().position(|v| v.name == name) {
            self.vars[id].ty = ty;
            self.vars[id].size = ty.size();
            return id;
        }
        self.vars.push(VarInfo {
            name: name.to_string(),
            set: true,
            ty,
            widest: ty,
            size: ty.size(),
            span,
        });
        self.vars.len() - 1
    }

    // Checks `if (cond) { ... } else { ... }`. A variable is set after it if
    // it is set on every side that continues past it.
    fn if_stmt(
        &mut self,
        cond: &ast::Expr,
        then: &ast::Block,
        otherwise: Option<&ast::Block>,
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let cond = self.int_expr(cond, "an `if` condition")?;
        let before: Vec<bool> = self.vars.iter().map(|v| v.set).collect();
        let types_before = self.var_types();
        let then = self.stmts(&then.stmts)?;
        let after_then: Vec<bool> = self.vars.iter().map(|v| v.set).collect();
        let then_types = self.var_types();
        for (i, var) in self.vars.iter_mut().enumerate() {
            var.set = before.get(i).copied().unwrap_or(false);
            if let Some(ty) = types_before.get(i) {
                var.ty = *ty;
            }
        }
        let otherwise = match otherwise {
            Some(block) => self.stmts(&block.stmts)?,
            None => Vec::new(),
        };
        let (then_exits, otherwise_exits) = (
            then.iter().any(always_leaves),
            otherwise.iter().any(always_leaves),
        );
        for (i, var) in self.vars.iter_mut().enumerate() {
            let in_then = after_then.get(i).copied().unwrap_or(false);
            var.set = match (then_exits, otherwise_exits) {
                (true, _) => var.set,
                (_, true) => in_then,
                _ => in_then && var.set,
            };
        }
        self.widen_vars(&then_types);
        Ok(TypedStmt::If {
            cond,
            then,
            otherwise,
            span,
        })
    }

    fn stmt(&mut self, stmt: &ast::Stmt) -> Result<TypedStmt, Diagnostic> {
        let (target, op, value) = match &stmt.kind {
            StmtKind::PairStart { pair } => return self.pair_start(*pair, stmt.span),
            StmtKind::PairEnd { pair, handlers } => {
                return self.pair_end(*pair, handlers, stmt.span);
            }
            StmtKind::Assign { target, op, value } => (target, op, value),
            StmtKind::For { .. }
            | StmtKind::ForMap { .. }
            | StmtKind::Break
            | StmtKind::Continue
            | StmtKind::Return => {
                unreachable!("stmts() checks these")
            }
            StmtKind::If {
                cond,
                then,
                otherwise,
            } => return self.if_stmt(cond, then, otherwise.as_ref(), stmt.span),
            StmtKind::Expr(expr) => {
                if let ExprKind::Call { name, args } = &expr.kind {
                    match name.as_str() {
                        "printf" | "errorf" | "warnf" => {
                            return self.printf(name, args, stmt.span);
                        }
                        "printa" => return self.printa(args, stmt.span),
                        "print" | "clear" | "zero" | "trunc" | "normalize" => {
                            return self.map_action(name, args, stmt.span);
                        }
                        "delete" => return self.delete(args, stmt.span),
                        "exit" => {
                            if let Some(arg) = args.first() {
                                return Err(Diagnostic::new(
                                    Code::WrongArgCount,
                                    arg.span.to(args[args.len() - 1].span),
                                    "`exit()` takes no arguments",
                                ));
                            }
                            return Ok(TypedStmt::Exit { span: stmt.span });
                        }
                        _ => {}
                    }
                    if AGGREGATES.contains(&name.as_str()) {
                        return Err(aggregate_outside_assignment(name, expr.span));
                    }
                }
                return Err(Diagnostic::new(
                    Code::Unsupported,
                    stmt.span,
                    "this statement does nothing: use it in a map key, a predicate or `printf`",
                ));
            }
        };

        let (name, keys, span) = match target {
            Place::Map { name, keys, span } => (name, keys, span),
            Place::Var { name, span } if self.counters.iter().any(|(c, _)| c == name) => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    *span,
                    format!(
                        "`${}` is set by the loop, so it can't be set here",
                        shown_var(name)
                    ),
                ));
            }
            Place::Var { name, span } => return self.set_var(name, *span, *op, value, stmt.span),
        };
        if *op != AssignOp::Assign {
            return Err(unsupported(
                stmt.span,
                "compound assignment such as `+=` isn't supported yet",
            ));
        }
        let (function, args) = match &value.kind {
            ExprKind::Call { name, args } if AGGREGATES.contains(&name.as_str()) => {
                (name.as_str(), args)
            }
            // Anything else is a value to assign, as in `@start[tid] = nsecs`.
            _ => return self.assign_map(name, keys, *span, value, stmt.span),
        };
        if ast::is_thread_map(name) {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                value.span,
                format!(
                    "`{}` holds a value per thread, so it can't keep `{function}()`",
                    map_name(name)
                ),
            )
            .with_note("aggregate in a map such as `@name[tid]`"));
        }
        let wants_value = function != "count";
        let (args, limits) = match (function, args.as_slice()) {
            ("lhist", [value, limits @ ..]) if limits.len() == 3 => {
                (std::slice::from_ref(value), limits)
            }
            ("lhist", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    value.span,
                    "`lhist()` takes a value, then the smallest, the largest and the step, as in `lhist(x, 0, 100, 10)`",
                ));
            }
            ("llhist", [value, limits @ ..]) if limits.len() == 4 => {
                (std::slice::from_ref(value), limits)
            }
            ("llhist", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    value.span,
                    "`llhist()` takes a value, then the factor, the lowest and highest powers of it, and the buckets per power, as in `llhist(x, 10, 0, 6, 10)`",
                ));
            }
            ("tseries", [value, limits @ ..]) if (2..=3).contains(&limits.len()) => {
                (std::slice::from_ref(value), limits)
            }
            ("tseries", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    value.span,
                    "`tseries()` takes a value, then the interval and how many of them to keep, as in `tseries(x, 1s, 60)`",
                ));
            }
            _ => (args.as_slice(), &[][..]),
        };
        match (wants_value, args) {
            (false, []) | (true, [_]) => {}
            (false, [first, .., last]) | (false, [first @ last]) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    first.span.to(last.span),
                    "`count()` takes no arguments",
                ));
            }
            (true, _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    value.span,
                    format!("`{function}()` takes one integer"),
                ));
            }
        }

        if self.context.in_userspace() {
            return Err(unsupported(
                stmt.span,
                "maps can only be updated in kernel probes so far",
            ));
        }
        let keys = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        let argument = match args.first() {
            Some(arg) => Some(self.int_expr(arg, &format!("the argument of `{function}()`"))?),
            None => None,
        };
        let signed = argument.as_ref().is_some_and(|a| a.ty.is_signed());
        let map_value = match function {
            "sum" => MapValue::Sum { signed },
            "min" => MapValue::Min { signed },
            "max" => MapValue::Max { signed },
            "avg" => MapValue::Avg { signed },
            "stats" => MapValue::Stats { signed },
            "hist" => MapValue::Hist { signed },
            "llhist" => self.llhist(signed, limits)?,
            "tseries" => self.tseries(signed, limits)?,
            "lhist" => {
                let [min, max, step] = limits else {
                    unreachable!("lhist has three limits")
                };
                let mut constant = |expr: &ast::Expr, what: &str| self.constant(expr, what);
                let (min_value, max_value, step_value) = (
                    constant(min, "`lhist()`'s smallest value")?,
                    constant(max, "`lhist()`'s largest value")?,
                    constant(step, "`lhist()`'s step")?,
                );
                if min_value >= max_value {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        min.span.to(max.span),
                        "`lhist()`'s smallest value must be below its largest",
                    ));
                }
                if step_value <= 0 {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        step.span,
                        "`lhist()`'s step must be above 0",
                    ));
                }
                let buckets = MapValue::lhist_buckets(min_value, max_value, step_value);
                if buckets > MAX_LHIST_BUCKETS {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        step.span,
                        format!(
                            "`lhist()` would have {buckets} buckets, more than {MAX_LHIST_BUCKETS}; use a larger step"
                        ),
                    ));
                }
                MapValue::Lhist {
                    signed,
                    min: min_value,
                    max: max_value,
                    step: step_value,
                }
            }
            _ => MapValue::Count,
        };
        let map = self.map(name, &keys, map_value, *span, value.span)?;
        Ok(TypedStmt::Update {
            map,
            keys,
            value: argument,
            span: stmt.span,
        })
    }

    // Checks `@map[keys] = value`, which stores a value that probes can read.
    fn assign_map(
        &mut self,
        name: &Option<String>,
        keys: &[ast::Expr],
        place_span: Span,
        value: &ast::Expr,
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        if self.context.in_userspace() {
            return Err(unsupported(
                span,
                "maps can only be updated in kernel probes so far",
            ));
        }
        let keys = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        // Create the map before checking the value, so that the value can read
        // it, as in `@calls[tid] = @calls[tid] + 1`. The type of the map's
        // values is known once the value has been checked.
        let created = !self.maps.iter().any(|m| &m.name == name);
        if created {
            self.map(
                name,
                &keys,
                MapValue::Value { signed: false },
                place_span,
                value.span,
            )?;
        }
        let typed = self.expr(value)?;
        let map_value = match typed.ty {
            Type::Int { signed } => MapValue::Value { signed },
            Type::Str { len } => MapValue::Str { len },
            Type::Tuple(elements) => MapValue::Tuple(elements),
            other => {
                return Err(unsupported(
                    value.span,
                    format!(
                        "maps can only hold integers, strings and tuples, but this is {}",
                        other.describe()
                    ),
                ));
            }
        };
        if created && let Some(info) = self.maps.iter_mut().find(|m| &m.name == name) {
            info.value = map_value;
        }
        let map = self.map(name, &keys, map_value, place_span, value.span)?;
        Ok(TypedStmt::Update {
            map,
            keys,
            value: Some(typed),
            span,
        })
    }

    // Checks `@map[keys]` in an expression. This is the last value assigned
    // for the key, or 0 if there is none.
    fn read_map(
        &mut self,
        name: &Option<String>,
        keys: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let Some(existing) = self.maps.iter().find(|m| &m.name == name) else {
            return Err(self.unknown_map(name, span));
        };
        let value = existing.value;
        let ty = self.readable_value(value, name, span)?;
        let keys = self.read_keys(keys)?;
        let map = self.map(name, &keys, value, span, span)?;
        Ok((TypedExprKind::MapRead { map, keys }, ty))
    }

    // Checks `@map[keys].count`, or `$value.count` in a loop through a
    // `stats()` map, and the other fields. Returns `None` if `base` isn't a
    // `stats()` value.
    #[inline(never)]
    fn stat(
        &mut self,
        base: &ast::Expr,
        field: &str,
        span: Span,
    ) -> Result<Option<(TypedExprKind, Type)>, Diagnostic> {
        match &base.kind {
            ExprKind::Var(var) => {
                let Some(&(_, LoopCounter::Stats(id, signed))) =
                    self.counters.iter().find(|(name, _)| name == var)
                else {
                    return Ok(None);
                };
                let stat = Stat::named(field, span)?;
                let tuple = TypedExpr {
                    kind: TypedExprKind::Var(id),
                    ty: self.vars[id].ty,
                    span: base.span,
                };
                let element = TypedExprKind::Element {
                    tuple: Box::new(tuple),
                    index: stat as usize,
                };
                Ok(Some((element, stat.ty(signed))))
            }
            ExprKind::Map { name, keys } => {
                let Some(value @ MapValue::Stats { signed }) =
                    self.maps.iter().find(|m| &m.name == name).map(|m| m.value)
                else {
                    return Ok(None);
                };
                if !self.context.in_userspace() {
                    // The error explains why a probe can't read it.
                    self.readable_value(value, name, span)?;
                }
                let stat = Stat::named(field, span)?;
                let keys = self.read_keys(keys)?;
                let map = self.map(name, &keys, value, base.span, span)?;
                Ok(Some((
                    TypedExprKind::MapStat { map, keys, stat },
                    stat.ty(signed),
                )))
            }
            _ => Ok(None),
        }
    }

    fn unknown_map(&self, name: &Option<String>, span: Span) -> Diagnostic {
        Diagnostic::new(
            Code::UnknownName,
            span,
            format!("unknown map `{}`", map_name(name)),
        )
        .with_note("a map exists once a probe above assigns to it, as in `@start[tid] = nsecs`")
    }

    // Returns the type that the values of map `name` have when this block
    // reads them, or an error if it can't read them.
    fn readable_value(
        &self,
        value: MapValue,
        name: &Option<String>,
        span: Span,
    ) -> Result<Type, Diagnostic> {
        // Userspace merges the values of an aggregate from every CPU, like
        // `print()`. A probe can only see the value of its own CPU.
        let userspace = self.context.in_userspace();
        Ok(match value {
            MapValue::Value { signed } => Type::Int { signed },
            MapValue::Str { len } => Type::Str { len },
            MapValue::Tuple(elements) => Type::Tuple(elements),
            MapValue::Count if userspace => Type::U64,
            MapValue::Sum { signed }
            | MapValue::Min { signed }
            | MapValue::Max { signed }
            | MapValue::Avg { signed }
                if userspace =>
            {
                Type::Int { signed }
            }
            MapValue::Stats { .. } if userspace => {
                return Err(unsupported(
                    span,
                    format!(
                        "`{}` holds `stats()` values, which aren't one number; read one with `.count`, `.avg` or `.total`",
                        map_name(name)
                    ),
                ));
            }
            _ if userspace => {
                return Err(unsupported(
                    span,
                    format!(
                        "`{}` holds {} values, which aren't one number; `print()` shows them",
                        map_name(name),
                        aggregate_name(value)
                    ),
                ));
            }
            _ => {
                return Err(unsupported(
                    span,
                    format!(
                        "`{}` holds {} values, which each CPU keeps apart, so a probe can't read them",
                        map_name(name),
                        aggregate_name(value)
                    ),
                )
                .with_note("BEGIN, END and interval blocks can read them, adding up every CPU's")
                .with_note("a map that is assigned to, as in `@start[tid] = nsecs`, can be read anywhere"));
            }
        })
    }

    // Checks the keys of a map read or `has_key()`. In userspace they must be
    // integers or strings, because the runtime can't create any other keys.
    fn read_keys(&mut self, keys: &[ast::Expr]) -> Result<Vec<TypedExpr>, Diagnostic> {
        let userspace = self.context.in_userspace();
        let typed = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        if userspace
            && let Some(key) = typed
                .iter()
                .find(|k| !matches!(k.ty, Type::Int { .. } | Type::Str { .. }))
        {
            return Err(unsupported(
                key.span,
                format!(
                    "BEGIN, END and interval blocks can only look up integers and strings, but this is {}",
                    key.ty.describe()
                ),
            ));
        }
        Ok(typed)
    }

    // Checks `strncmp(a, b, n)`, which compares the first `n` bytes of two
    // strings.
    fn strncmp(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [lhs, rhs, len] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`strncmp()` takes two strings and how many bytes to compare, as in `strncmp(comm, \"node\", 4)`",
            ));
        };
        let mut string = |expr: &ast::Expr| -> Result<TypedExpr, Diagnostic> {
            let typed = self.expr(expr)?;
            if !matches!(typed.ty, Type::Str { .. }) {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    expr.span,
                    format!("`strncmp()` compares strings, not {}", typed.ty.describe()),
                ));
            }
            Ok(typed)
        };
        let (lhs, rhs) = (string(lhs)?, string(rhs)?);
        let what = "how many bytes `strncmp()` compares";
        let typed = self.int_expr(len, what)?;
        let count = is_constant(&typed).then(|| evaluate::evaluate(&typed, &[]) as i64);
        let Some(count @ 1..) = count else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                len.span,
                format!("{what} must be a constant above 0"),
            ));
        };
        Ok((
            TypedExprKind::StrNcmp {
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                // Strings are never longer than this, and are followed by
                // zeros.
                len: (count as usize).min(MAX_STR_LEN),
            },
            Type::I64,
        ))
    }

    // Checks `has_key(@map[keys])` in a probe.
    fn has_key(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        if let [arg] = args
            && open_start_of(arg, &self.pairs).is_some()
        {
            return self.open_start(arg, None, span);
        }
        let [
            ast::Expr {
                kind: ExprKind::Map { name, keys },
                ..
            },
        ] = args
        else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`has_key()` takes a map and a key, as in `has_key(@start[tid])`",
            ));
        };
        let Some(existing) = self.maps.iter().find(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                span,
                format!("unknown map `{}`", map_name(name)),
            )
            .with_note(
                "a map exists once a probe above assigns to it, as in `@start[tid] = nsecs`",
            ));
        };
        let value = existing.value;
        if existing.key.is_empty() || keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`has_key()` needs a map with keys, and a key",
            ));
        }
        if value.has_buckets() {
            return Err(unsupported(
                span,
                "`has_key()` can't look in a histogram or a series yet",
            ));
        }
        let keys = self.read_keys(keys)?;
        let map = self.map(name, &keys, value, span, span)?;
        Ok((TypedExprKind::HasKey { map, keys }, Type::U64))
    }

    // Checks `len(@map)` in a userspace block.
    fn map_len(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [
            ast::Expr {
                kind: ExprKind::Map { name, keys },
                ..
            },
        ] = args
        else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`len()` takes a whole map, as in `len(@calls)`",
            ));
        };
        if !keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`len()` takes a whole map, without a key",
            ));
        }
        if !self.context.in_userspace() {
            return Err(unsupported(
                span,
                "`len()` can only be used in BEGIN, END and interval blocks",
            ));
        }
        let Some(index) = self.maps.iter().position(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                span,
                format!("unknown map `{}`", map_name(name)),
            ));
        };
        Ok((TypedExprKind::MapLen { map: MapId(index) }, Type::U64))
    }

    // Checks `printf("format", args...)`, `errorf()` or `warnf()`. The format
    // must be a string literal, and each argument must fit its conversion.
    fn printf(
        &mut self,
        function: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let Some((first, rest)) = args.split_first() else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                format!("`{function}()` needs a format string"),
            ));
        };
        let ExprKind::Str(text) = &first.kind else {
            return Err(Diagnostic::new(
                Code::InvalidFormat,
                first.span,
                "the format must be a string literal, such as \"%d\\n\"",
            ));
        };
        let parsed = format::parse(text)
            .map_err(|err| Diagnostic::new(Code::InvalidFormat, first.span, err.message))?;
        let conversions: Vec<_> = parsed.conversions().collect();
        if conversions.len() != rest.len() {
            let range = rest
                .first()
                .map_or(first.span, |a| a.span.to(rest[rest.len() - 1].span));
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                range,
                format!(
                    "the format has {} conversion{}, but {} argument{} follow{}",
                    conversions.len(),
                    if conversions.len() == 1 { "" } else { "s" },
                    rest.len(),
                    if rest.len() == 1 { "" } else { "s" },
                    if rest.len() == 1 { "s" } else { "" },
                ),
            ));
        }
        if rest.len() > MAX_PRINTF_ARGS {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                format!(
                    "`{function}()` takes at most {MAX_PRINTF_ARGS} arguments after the format"
                ),
            ));
        }
        if conversions.iter().any(|c| c.value) {
            return Err(Diagnostic::new(
                Code::InvalidFormat,
                first.span,
                format!(
                    "`%@` marks where `printa()` shows each value, so `{function}()` can't use it"
                ),
            ));
        }
        let mut typed = Vec::new();
        for (arg, conversion) in rest.iter().zip(conversions) {
            let named = match conversion.kind {
                format::Kind::Str => self.enum_name(arg)?,
                _ => None,
            };
            let arg = match named {
                Some(named) => named,
                None => self.expr(arg)?,
            };
            if !matches!(
                arg.ty,
                Type::Formatted(_)
                    | Type::UserSymbol
                    | Type::Joined
                    | Type::Prefix { .. }
                    | Type::Bytes { .. }
                    | Type::Tuple(_)
            ) {
                self.refuse_stack(&arg)?;
            }
            if let Some(wanted) = unfit(conversion.kind, arg.ty) {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    arg.span,
                    format!(
                        "this conversion needs {wanted}, but this is {}",
                        arg.ty.describe()
                    ),
                ));
            }
            typed.push(arg);
        }
        let severity = match function {
            "errorf" => Some(Severity::Error),
            "warnf" => Some(Severity::Warning),
            _ => None,
        };
        let stmt = self.push_printf(text.clone(), typed, span);
        if let Some(severity) = severity
            && let Some(format) = self.formats.last_mut()
        {
            format.report = Some(Report {
                severity,
                file: self.source.file_name(span).to_string(),
                line: self.source.line_col(span).0 as u32,
            });
        }
        Ok(stmt)
    }

    fn push_printf(&mut self, text: String, args: Vec<TypedExpr>, span: Span) -> TypedStmt {
        self.formats.push(FormatInfo {
            text,
            args: args.iter().map(|a| a.ty).collect(),
            report: None,
        });
        TypedStmt::Printf {
            format: self.formats.len() - 1,
            args,
            span,
        }
    }

    // If a kernel value has an enum type, returns it with a type that shows it
    // as its name in the enum, for `%s`. Returns `None` for anything else.
    #[inline(never)]
    fn enum_name(&mut self, arg: &ast::Expr) -> Result<Option<TypedExpr>, Diagnostic> {
        let Some(place) = self.kernel_place(arg)? else {
            return Ok(None);
        };
        let btf = self.btf(arg.span)?;
        let crate::btf::Kind::Enum { values, .. } = btf.kind(btf.resolve(place.ty)) else {
            return Ok(None);
        };
        let names: EnumNames = btf
            .enum_values(*values)
            .iter()
            .map(|v| (v.value, btf.name(v.name).to_string()))
            .collect();
        let typed = self.expr(arg)?;
        let index = match self.enums.iter().position(|e| *e == names) {
            Some(index) => index,
            None => {
                self.enums.push(names);
                self.enums.len() - 1
            }
        };
        Ok(Some(TypedExpr {
            ty: Type::Formatted(Formatted::Enum {
                names: index as u32,
            }),
            ..typed
        }))
    }

    // Checks `print(value)`. This becomes a `printf` of one value and a
    // newline, with the conversion that fits its type.
    #[inline(never)]
    fn print_value(&mut self, arg: &ast::Expr, span: Span) -> Result<TypedStmt, Diagnostic> {
        let typed = match self.enum_name(arg)? {
            Some(named) => named,
            None => self.expr(arg)?,
        };
        let conversion = match typed.ty {
            Type::Int { signed: true } => "%d",
            Type::Int { signed: false } => "%u",
            Type::Bytes { address: false, .. } | Type::Prefix { .. } => "%r",
            Type::Stack { .. } => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    typed.span,
                    format!(
                        "{} can only be a map key, as in `@[{}] = count()`",
                        typed.ty.describe(),
                        typed.ty.name()
                    ),
                ));
            }
            Type::Str { .. }
            | Type::Formatted(_)
            | Type::UserSymbol
            | Type::Joined
            | Type::Bytes { address: true, .. }
            | Type::Tuple(_) => "%s",
        };
        Ok(self.push_printf(format!("{conversion}\n"), vec![typed], span))
    }

    // Evaluates an argument that must be a constant, such as the step of
    // `lhist()`.
    fn constant(&mut self, expr: &ast::Expr, what: &str) -> Result<i64, Diagnostic> {
        let typed = self.int_expr(expr, what)?;
        if !is_constant(&typed) {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                expr.span,
                format!("{what} must be a constant"),
            ));
        }
        Ok(evaluate::evaluate(&typed, &[]) as i64)
    }

    // Reads the shape of `llhist(x, factor, low, high, steps)` from the four
    // constants after the value.
    fn llhist(&mut self, signed: bool, limits: &[ast::Expr]) -> Result<MapValue, Diagnostic> {
        let [factor, low, high, steps] = limits else {
            unreachable!("llhist has four limits")
        };
        let factor_value = self.constant(factor, "`llhist()`'s factor")?;
        let low_value = self.constant(low, "`llhist()`'s lowest power")?;
        let high_value = self.constant(high, "`llhist()`'s highest power")?;
        let steps_value = self.constant(steps, "`llhist()`'s buckets per power")?;
        let refuse =
            |span: Span, message: String| Err(Diagnostic::new(Code::TypeMismatch, span, message));
        if factor_value < 2 {
            return refuse(
                factor.span,
                "`llhist()`'s factor must be at least 2".to_string(),
            );
        }
        if low_value < 0 || low_value > high_value {
            return refuse(
                low.span.to(high.span),
                "`llhist()`'s powers must be 0 or more, the lowest first".to_string(),
            );
        }
        if steps_value < 1 {
            return refuse(
                steps.span,
                "`llhist()` needs at least 1 bucket per power".to_string(),
            );
        }
        let (factor_value, steps_value) = (factor_value as u64, steps_value as u64);
        let power = |p: i64| {
            u32::try_from(p + 1)
                .ok()
                .and_then(|p| factor_value.checked_pow(p))
        };
        if power(high_value).is_none_or(|top| top > i64::MAX as u64) {
            return refuse(
                high.span,
                format!(
                    "{factor_value} to the power {} doesn't fit a 64-bit integer",
                    high_value + 1
                ),
            );
        }
        let first = power(low_value).expect("below the highest power");
        if first % steps_value != 0 {
            return refuse(
                steps.span,
                format!(
                    "`llhist()`'s buckets per power must divide {first}, {factor_value} to the power {}, so every bucket is a whole number wide",
                    low_value + 1
                ),
            );
        }
        let log = LogLinear {
            factor: factor_value,
            low: low_value as u32,
            high: high_value as u32,
            steps: steps_value,
        };
        let buckets = log.bounds().len() as u64 + 1;
        if buckets > MAX_LHIST_BUCKETS {
            return refuse(
                steps.span,
                format!(
                    "`llhist()` would have {buckets} buckets, more than {MAX_LHIST_BUCKETS}; use fewer powers or fewer buckets per power"
                ),
            );
        }
        Ok(MapValue::Llhist { signed, log })
    }

    // Reads the shape of `tseries(x, interval, intervals, keeps)` from the
    // arguments after the value.
    fn tseries(&mut self, signed: bool, limits: &[ast::Expr]) -> Result<MapValue, Diagnostic> {
        let (interval, intervals) = (&limits[0], &limits[1]);
        let interval_value = self.constant(interval, "`tseries()`'s interval")?;
        if interval_value < MIN_SERIES_INTERVAL {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                interval.span,
                "`tseries()`'s interval must be at least 1ms",
            )
            .with_note("a plain number is nanoseconds; write `100ms` or `1s`"));
        }
        let intervals_value = self.constant(intervals, "`tseries()`'s number of intervals")?;
        if !(1..=MAX_LHIST_BUCKETS as i64).contains(&intervals_value) {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                intervals.span,
                format!("`tseries()` keeps from 1 to {MAX_LHIST_BUCKETS} intervals"),
            ));
        }
        let keeps = match limits.get(2) {
            None => SeriesValue::Last,
            Some(expr) => {
                let named = SeriesValue::ALL
                    .into_iter()
                    .find(|k| matches!(&expr.kind, ExprKind::Str(text) if text == k.name()));
                named.ok_or_else(|| {
                    Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        "`tseries()` keeps the \"last\", \"sum\", \"min\" or \"max\" of each interval",
                    )
                })?
            }
        };
        Ok(MapValue::Tseries {
            signed,
            interval: interval_value as u64,
            intervals: intervals_value as u32,
            keeps,
        })
    }

    // Checks `printa(format, @map)`, which prints a line for each entry. The
    // arguments of the format are the parts of the key and the value. The
    // value is shown by `%@`, or by the last conversion if there is no `%@`.
    fn printa(&mut self, args: &[ast::Expr], span: Span) -> Result<TypedStmt, Diagnostic> {
        let usage = "`printa()` takes a format and a map, as in `printa(\"%-16s %@d\\n\", @calls)`";
        let [first, map_arg] = args else {
            return Err(Diagnostic::new(Code::WrongArgCount, span, usage));
        };
        let ExprKind::Str(text) = &first.kind else {
            return Err(Diagnostic::new(
                Code::InvalidFormat,
                first.span,
                "the format must be a string literal, such as \"%s %@d\\n\"",
            ));
        };
        let ExprKind::Map { name, keys } = &map_arg.kind else {
            return Err(Diagnostic::new(Code::TypeMismatch, map_arg.span, usage));
        };
        if !keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                map_arg.span,
                "`printa()` takes a whole map, without a key",
            ));
        }
        let Some(index) = self.maps.iter().position(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                map_arg.span,
                format!("unknown map `{}`", map_name(name)),
            )
            .with_note("a map exists once a probe assigns to it, as in `@name = count()`"));
        };
        let info = &self.maps[index];
        let value = match info.value {
            MapValue::Count => Type::U64,
            MapValue::Sum { signed }
            | MapValue::Min { signed }
            | MapValue::Max { signed }
            | MapValue::Avg { signed }
            | MapValue::Value { signed } => Type::Int { signed },
            MapValue::Str { len } => Type::Str { len },
            MapValue::Tuple(elements) => Type::Tuple(elements),
            other => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    map_arg.span,
                    format!(
                        "`printa()` shows one number per entry, but `{}` holds {}; `print()` shows it",
                        info.display_name(),
                        other.name()
                    ),
                ));
            }
        };
        let parsed = format::parse(text)
            .map_err(|err| Diagnostic::new(Code::InvalidFormat, first.span, err.message))?;
        let conversions: Vec<_> = parsed.conversions().collect();
        let marked: Vec<usize> = (0..conversions.len())
            .filter(|&i| conversions[i].value)
            .collect();
        if marked.len() > 1 {
            return Err(Diagnostic::new(
                Code::InvalidFormat,
                first.span,
                "only one conversion can show the value with `%@`",
            ));
        }
        let mut types = info.key.clone();
        if conversions.len() != types.len() + 1 {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                first.span,
                format!(
                    "the format has {} conversion{}, but `{}` has {} key part{} and a value",
                    conversions.len(),
                    if conversions.len() == 1 { "" } else { "s" },
                    info.display_name(),
                    types.len(),
                    if types.len() == 1 { "" } else { "s" },
                ),
            ));
        }
        let value_at = marked.first().copied().unwrap_or(types.len());
        types.insert(value_at, value);
        for (i, (ty, conversion)) in types.iter().zip(&conversions).enumerate() {
            if let Type::Stack { .. } = ty {
                return Err(unsupported(
                    first.span,
                    "a stack can't be shown by a format; `print()` shows it",
                ));
            }
            if let Some(wanted) = unfit(conversion.kind, *ty) {
                let what = if i == value_at {
                    "the value".to_string()
                } else {
                    format!("key part {}", i + 1 - usize::from(i > value_at))
                };
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    first.span,
                    format!(
                        "conversion {} needs {wanted}, but {what} is {}",
                        i + 1,
                        ty.describe()
                    ),
                ));
            }
        }
        self.formats.push(FormatInfo {
            text: text.clone(),
            args: types,
            report: None,
        });
        Ok(TypedStmt::Printa {
            map: MapId(index),
            format: self.formats.len() - 1,
            value_at,
            span,
        })
    }

    // Checks `print(@map)`, `clear(@map)` and the like. The script must also
    // update the map somewhere.
    fn map_action(
        &mut self,
        action: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let (arg, top) = match (action, args) {
            ("print" | "trunc" | "normalize", [arg, top]) => (arg, Some(top)),
            ("normalize", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`normalize()` takes a map and what to divide its values by, as in `normalize(@bytes, 1024)`",
                ));
            }
            (_, [arg]) => (arg, None),
            ("trunc", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`trunc()` takes a map, and how many of its largest entries to keep, as in `trunc(@name, 10)`",
                ));
            }
            ("print", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`print()` takes a value, or a map and how many of its largest entries to show, as in `print(@name)` or `print(@name, 10)`",
                ));
            }
            _ => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    format!("`{action}()` takes one map, as in `{action}(@name)`"),
                ));
            }
        };
        if let ExprKind::Call { name, args } = &arg.kind
            && name == "open"
            && action == "print"
        {
            return self.print_open(args, span);
        }
        let whole_map = matches!(&arg.kind, ExprKind::Map { keys, .. } if keys.is_empty());
        if action == "print" && top.is_none() && !whole_map {
            return self.print_value(arg, span);
        }
        let ExprKind::Map { name, keys } = &arg.kind else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                format!("`{action}()` takes a map, as in `{action}(@name)`"),
            ));
        };
        if !keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                format!("`{action}()` takes a whole map, without a key"),
            ));
        }
        let Some(index) = self.maps.iter().position(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                arg.span,
                format!("unknown map `{}`", map_name(name)),
            )
            .with_note("a map exists once a probe assigns to it, as in `@name = count()`"));
        };
        let map = MapId(index);
        let top = match top {
            Some(top) => {
                let what = match action {
                    "print" => "how many entries `print()` shows",
                    "normalize" => "what `normalize()` divides by",
                    _ => "how many entries `trunc()` keeps",
                };
                let typed = self.int_expr(top, what)?;
                let count = is_constant(&typed).then(|| evaluate::evaluate(&typed, &[]) as i64);
                let Some(count @ 1..) = count else {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        top.span,
                        format!("{what} must be a constant above 0"),
                    ));
                };
                Some(count as u64)
            }
            None => None,
        };
        // Strings and tuples can't be ranked by size, divided or set to zero.
        if matches!(
            self.maps[map.0].value,
            MapValue::Str { .. } | MapValue::Tuple(_)
        ) && matches!(action, "zero" | "trunc" | "normalize")
            && !(action == "trunc" && top.is_none())
        {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                args[0].span,
                format!(
                    "`{}` holds {}s, so `{action}()` can't work on it",
                    self.maps[map.0].display_name(),
                    aggregate_name(self.maps[map.0].value)
                ),
            ));
        }
        let keep = match (action, top) {
            ("print", _) => return Ok(TypedStmt::Print { map, top, span }),
            ("normalize", Some(by)) => {
                if self.maps[map.0].value.is_hist() {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        args[0].span,
                        format!(
                            "`{}` is a histogram, whose counts can't be divided",
                            self.maps[map.0].display_name()
                        ),
                    ));
                }
                return Ok(TypedStmt::Normalize { map, by, span });
            }
            ("zero", _) => Keep::Keys,
            ("normalize", None) => unreachable!("normalize() always has a divisor"),
            (_, Some(top)) => Keep::Largest(top),
            (_, None) => Keep::Nothing,
        };
        Ok(TypedStmt::Clear { map, keep, span })
    }

    // Checks `delete(@map[keys])`.
    fn delete(&mut self, args: &[ast::Expr], span: Span) -> Result<TypedStmt, Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`delete()` takes one map entry, as in `delete(@name[key])`",
            ));
        };
        let ExprKind::Map { name, keys } = &arg.kind else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                "`delete()` takes a map entry, as in `delete(@name[key])`",
            ));
        };
        if self.context.in_userspace() {
            return Err(unsupported(
                span,
                "`delete()` can only be used in probes so far",
            ));
        }
        let value = match self.maps.iter().find(|m| &m.name == name) {
            Some(existing) => existing.value,
            // The map is assigned further down. An earlier pass has found it,
            // or a later one will.
            None => match self.later_map(name) {
                Some(later) => later.value,
                None => {
                    let error = Diagnostic::new(
                        Code::UnknownName,
                        arg.span,
                        format!("unknown map `{}`", map_name(name)),
                    )
                    .with_note("no probe assigns to it, as in `@name[key] = count()`");
                    self.defer(error);
                    return Ok(TypedStmt::Delete {
                        map: MapId(usize::MAX),
                        keys: Vec::new(),
                        span,
                    });
                }
            },
        };
        let keys = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        // Check the key against the map's key types, as for an update.
        let map = self.map(name, &keys, value, arg.span, arg.span)?;
        self.maps[map.0].deleted = true;
        Ok(TypedStmt::Delete { map, keys, span })
    }

    // Checks `args.NAME[i]` for an array in a tracepoint, which reads one
    // element from the record.
    fn tracepoint_element(
        &mut self,
        base: &ast::Expr,
        index: &ast::Expr,
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let ExprKind::Field {
            base: args,
            field,
            arrow: false,
        } = &base.kind
        else {
            return Err(unsupported(
                span,
                "only arrays and kernel pointers can be indexed, such as `args.args[1]` or `args.file->f_path`",
            ));
        };
        let (found, _) = self.arg(args, field, base.span)?;
        let (len, elem, signed) = match found.kind {
            FieldKind::Array { len, elem, signed } => (len, elem, signed),
            FieldKind::CharArray { len } => (len, 1, false),
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    base.span,
                    format!("`args.{field}` is `{}`, which isn't an array", found.c_type),
                ));
            }
        };
        let i = match self.index(index)? {
            places::Index::Constant(i) => i,
            // Read this through the address of the context, because the
            // verifier refuses a load from the context at an offset that it
            // doesn't know.
            places::Index::Runtime(index) => {
                let context = TypedExpr {
                    kind: TypedExprKind::Context,
                    ty: Type::U64,
                    span,
                };
                let base = places::offset_by(context, found.offset);
                let ptr = places::element_address(base, index, elem, Some(len));
                return Ok((
                    TypedExprKind::Load {
                        ptr: Box::new(ptr),
                        offset: 0,
                        size: elem,
                        user: false,
                    },
                    Type::Int { signed },
                ));
            }
        };
        if i >= u64::from(len) {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                index.span,
                format!("`args.{field}` has {len} elements, so the index must be below {len}"),
            ));
        }
        Ok((
            TypedExprKind::Arg {
                offset: found.offset + i as u32 * elem,
                size: elem,
            },
            Type::Int { signed },
        ))
    }

    // Finds `args.name` in the probes of the block. All of them must have it,
    // at the same place and with the same type. Also returns whether pointers
    // are to user memory, which is the case if every probe is a syscall
    // tracepoint.
    fn arg(
        &self,
        base: &ast::Expr,
        name: &str,
        span: Span,
    ) -> Result<(Field, Option<bool>), Diagnostic> {
        if !matches!(&base.kind, ExprKind::Ident(b) if b == "args") {
            return Err(unsupported(span, "only `args` has fields so far"));
        }
        if self.context.in_userspace() {
            return Err(Diagnostic::new(
                Code::Unsupported,
                span,
                "`args` describes the traced event, so BEGIN, END and interval blocks don't have it",
            ));
        }
        let mut found: Option<(Field, &ProbeArgs)> = None;
        for probe in &self.probes {
            let what = &probe.what;
            let fields = probe.fields.as_ref().map_err(|reason| {
                Diagnostic::new(
                    Code::ProbeUnverified,
                    span,
                    format!("can't read the arguments of {what}: {reason}"),
                )
            })?;
            let Some(field) = fields.iter().find(|f| f.name == name) else {
                let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
                return Err(Diagnostic::new(
                    Code::UnknownName,
                    span,
                    format!("{what} has no argument `{name}`"),
                )
                .with_note(if names.is_empty() {
                    "it has no arguments".to_string()
                } else {
                    format!("its arguments are {}", names.join(", "))
                }));
            };
            if let FieldKind::Unsupported(what) = field.kind {
                return Err(unsupported(
                    span,
                    format!(
                        "`args.{name}` is `{}`, and {what} aren't supported yet",
                        field.c_type
                    ),
                ));
            }
            let btf = self.btf(span).ok();
            let resolved = |ty: Option<u32>| ty.map(|t| btf.map_or(t, |b| b.resolve(t)));
            match &found {
                Some((first, first_probe))
                    if (first.offset, &first.kind, resolved(first.btf_type))
                        != (field.offset, &field.kind, resolved(field.btf_type)) =>
                {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        span,
                        format!("`args.{name}` differs between the probes of this block"),
                    )
                    .with_note(format!(
                        "it is `{}` at offset {} in `{}`, but `{}` at offset {} in `{}`",
                        first.c_type,
                        first.offset,
                        first_probe.label,
                        field.c_type,
                        field.offset,
                        probe.label,
                    )));
                }
                Some(_) => {}
                None => found = Some((field.clone(), probe)),
            }
        }
        let (field, _) = found.expect("a kernel block has at least one probe");
        let user = self.probes.iter().filter(|p| p.user_memory).count();
        let user = if user == self.probes.len() {
            Some(true)
        } else if user == 0 {
            Some(false)
        } else {
            None
        };
        Ok((field, user))
    }

    // Checks `str(args.ptr)` or `str(args.ptr, len)`. The pointer must come
    // directly from an argument, because that tells us which memory it points
    // to. For system calls this is user memory, and for other tracepoints it
    // is kernel memory.
    fn read_str(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        // `str($1)` is the argument as a string.
        if let [arg] = args
            && let ExprKind::Var(name) = &arg.kind
            && is_script_arg(name)
            && name != "#"
        {
            let text = self.param(name, arg.span)?.to_string();
            let typed = self.expr(&ast::Expr {
                kind: ExprKind::Str(text),
                span: arg.span,
            })?;
            return Ok((typed.kind, typed.ty));
        }
        let (ptr, len) = match args {
            [ptr] => (ptr, None),
            [ptr, len] => (ptr, Some(len)),
            _ => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`str()` takes a pointer and an optional length, as in `str(args.filename)`",
                ));
            }
        };
        let len = match len {
            None => DEFAULT_STR_LEN,
            Some(ast::Expr {
                kind: ExprKind::Int(n),
                ..
            }) if (1..=MAX_STR_LEN as u64).contains(n) => *n as usize,
            Some(other) => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    other.span,
                    format!("the length must be a number from 1 to {MAX_STR_LEN}"),
                ));
            }
        };
        let (ptr, user) = self.pointer(ptr, "str")?;
        Ok((
            TypedExprKind::ReadStr {
                ptr: Box::new(ptr),
                user,
            },
            Type::Str { len },
        ))
    }

    // Checks `buf(x)` or `buf(x, n)` for an array or struct, or `buf(ptr, n)`
    // for memory. The result has all of the bytes, including NULs.
    fn buf(&mut self, args: &[ast::Expr], span: Span) -> Result<(TypedExprKind, Type), Diagnostic> {
        let (arg, len, requested) = match args {
            [arg] => (arg, None, None),
            [arg, len] => (arg, Some(len), None),
            [arg, len, max] => (
                arg,
                Some(max),
                Some(self.int_expr(len, "the buffer length")?),
            ),
            _ => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "use `buf(array)`, `buf(ptr, length)` or `buf(ptr, runtime_length, max)`",
                ));
            }
        };
        let len = match len {
            None => None,
            Some(ast::Expr {
                kind: ExprKind::Int(n),
                ..
            }) if (1..=MAX_BUF_LEN as u64).contains(n) => Some(*n as usize),
            Some(other) => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    other.span,
                    format!("the length must be a number from 1 to {MAX_BUF_LEN}"),
                ));
            }
        };
        let bytes = |from, len| {
            if let Some(requested) = requested {
                let (ptr, user) = match from {
                    BytesFrom::Memory { ptr, user } => (ptr, user),
                    BytesFrom::Context { offset } => {
                        let context = TypedExpr {
                            kind: TypedExprKind::Context,
                            ty: Type::U64,
                            span,
                        };
                        (Box::new(places::offset_by(context, offset)), false)
                    }
                };
                return Ok((
                    TypedExprKind::ReadPrefix {
                        ptr,
                        user,
                        len: Box::new(requested),
                    },
                    Type::Prefix { max: len },
                ));
            }
            Ok((
                TypedExprKind::ReadBytes(from),
                Type::Bytes {
                    len,
                    address: false,
                },
            ))
        };
        match (self.bytes_of(arg, "buf")?, len) {
            (ByteSource::Bytes { from, len: whole }, len) => {
                let len = len.unwrap_or(whole);
                if len > whole || len > MAX_BUF_LEN {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        arg.span,
                        format!(
                            "`buf()` reads at most {} bytes of this, since it is {whole} bytes long",
                            whole.min(MAX_BUF_LEN)
                        ),
                    ));
                }
                bytes(from, len)
            }
            (ByteSource::Value(_), None) => Err(Diagnostic::new(
                Code::WrongArgCount,
                arg.span,
                "`buf()` of a pointer needs a length, as in `buf(args.buf, 16)`",
            )),
            (ByteSource::Value(_), Some(len)) => {
                let (ptr, user) = self.pointer(arg, "buf")?;
                bytes(
                    BytesFrom::Memory {
                        ptr: Box::new(ptr),
                        user,
                    },
                    len,
                )
            }
        }
    }

    // Returns where to copy the bytes of `expr` from, if it is an array or
    // struct. That can be an array field of a tracepoint, or a place in memory
    // with a kernel type. For anything else, returns its value.
    fn bytes_of(&mut self, expr: &ast::Expr, function: &str) -> Result<ByteSource, Diagnostic> {
        use crate::btf::Kind;
        if let Some(place) = self.kernel_place(expr)? {
            let btf = self.btf(expr.span)?;
            let user = place.user;
            let ty = btf.resolve(place.ty);
            if matches!(
                btf.kind(ty),
                Kind::Array { .. } | Kind::Struct(_) | Kind::Union(_)
            ) {
                self.refuse_reads_in_userspace(expr.span)?;
                let len = btf.size(ty).unwrap_or(0) as usize;
                let places::Location::Memory { ptr, offset } = place.place else {
                    return Err(unsupported(
                        expr.span,
                        format!("`{function}()` can't read a struct passed by value"),
                    ));
                };
                return Ok(ByteSource::Bytes {
                    from: BytesFrom::Memory {
                        ptr: Box::new(places::offset_by(ptr, offset)),
                        user,
                    },
                    len,
                });
            }
        }
        if let ExprKind::Field {
            base,
            field,
            arrow: false,
        } = &expr.kind
            && matches!(&base.kind, ExprKind::Ident(b) if b == "args")
            && !self.context.in_userspace()
            && let Ok((found, _)) = self.arg(base, field, expr.span)
            && let FieldKind::Array { len, elem, .. } = found.kind
        {
            return Ok(ByteSource::Bytes {
                from: BytesFrom::Context {
                    offset: found.offset,
                },
                len: (len * elem) as usize,
            });
        }
        let typed = self.expr(expr)?;
        Ok(match typed.kind {
            TypedExprKind::CharArrayArg { offset, len } => ByteSource::Bytes {
                from: BytesFrom::Context { offset },
                len: len as usize,
            },
            _ => ByteSource::Value(typed),
        })
    }

    // Returns the pointer that `function()` reads through, and whether it
    // points to user memory. Pointers from `syscalls:*` tracepoints and user
    // probes do. Pointers from kernel functions and other tracepoints point to
    // kernel memory.
    fn pointer(
        &mut self,
        ptr: &ast::Expr,
        function: &str,
    ) -> Result<(TypedExpr, bool), Diagnostic> {
        self.refuse_reads_in_userspace(ptr.span)?;
        // When copying bytes that start partway into a buffer, use the same
        // kind of memory as for the pointer to the buffer.
        if function == "buf"
            && let ExprKind::Binary {
                op: BinaryOp::Add,
                lhs,
                rhs,
            } = &ptr.kind
        {
            let (base, user) = self.pointer(lhs, function)?;
            let offset = self.int_expr(rhs, "a byte offset")?;
            return Ok((places::element_address(base, offset, 1, None), user));
        }
        // `uptr(p)` and `kptr(p)` say which memory an address is in. The
        // addresses from `uaddr()` and `kaddr()` are always in user and kernel
        // memory.
        if let ExprKind::Call { name, args } = &ptr.kind
            && let Some(user) = places::address_space_of(name)
        {
            let (kind, ty) = self.host_function(name, args, ptr.span)?;
            let value = TypedExpr {
                kind,
                ty,
                span: ptr.span,
            };
            return Ok((value, user));
        }
        // A value with a kernel type, such as an argument of a kernel function
        // or a member reached through one, is in kernel memory, unless
        // `uptr()` was used to reach it.
        if let Some(place) = self.kernel_place(ptr)? {
            let btf = self.btf(ptr.span)?;
            if !matches!(
                btf.kind(btf.resolve(place.ty)),
                crate::btf::Kind::Ptr { .. }
            ) {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    ptr.span,
                    format!(
                        "`{function}()` needs a pointer, but this is `{}`",
                        btf.describe(place.ty)
                    ),
                ));
            }
            let user = place.user;
            return Ok((place.load(8, ptr.span), user));
        }
        let (found, user, field) = match &ptr.kind {
            ExprKind::Field { base, field, .. } => {
                let (found, user) = self.arg(base, field, ptr.span)?;
                (found, user, format!("args.{field}"))
            }
            ExprKind::Ident(name) if name == "retval" => {
                let found = self.retval_field(ptr.span)?;
                let user = self.probes.iter().all(|p| p.user_memory).then_some(true);
                // The `retval` of a uretprobe is an integer in scripts, but it
                // can be used as a pointer here.
                let found = Field {
                    kind: FieldKind::Pointer,
                    ..found
                };
                (found, user, "retval".to_string())
            }
            _ => {
                return Err(unsupported(
                    ptr.span,
                    format!(
                        "`{function}()` only reads pointer arguments such as `args.filename` so far"
                    ),
                )
                .with_note("for any other address, say whose memory it is in with `uptr(...)` or `kptr(...)`"));
            }
        };
        if found.kind != FieldKind::Pointer {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                ptr.span,
                format!(
                    "`{function}()` needs a pointer, but `{field}` is `{}`",
                    found.c_type
                ),
            ));
        }
        let Some(user) = user else {
            return Err(Diagnostic::new(
                Code::Unsupported,
                ptr.span,
                format!("`{function}()` can't tell user pointers from kernel ones when a block mixes syscall and other tracepoints"),
            )
            .with_note("split the probes into separate blocks, or say which with `uptr(...)` or `kptr(...)`"));
        };
        let ptr = TypedExpr {
            kind: field_value(&found).0,
            ty: Type::U64,
            span: ptr.span,
        };
        Ok((ptr, user))
    }

    // Sets the kind and size of each declared map. This runs after every use
    // of the maps has been checked.
    fn apply_map_decls(&mut self, decls: &[ast::MapDecl]) -> Result<(), Diagnostic> {
        for decl in decls {
            let name = map_name(&decl.name);
            let refuse = |code, message: String| Diagnostic::new(code, decl.span, message);
            let Some(map) = self.maps.iter_mut().find(|m| m.name == decl.name) else {
                self.warnings.push(Diagnostic::warning(
                    Code::UnusedMap,
                    decl.span,
                    format!("`{name}` is declared but never used, so it isn't made"),
                ));
                continue;
            };
            let used = format!(
                "it is first used on {}",
                self.source.place(map.span, decl.span)
            );
            if map.key.is_empty() {
                return Err(refuse(
                    Code::Unsupported,
                    format!("`{name}` has no key, so it holds one value and can't be sized"),
                )
                .with_note(used));
            }
            let per_cpu = !map.value.is_assigned();
            if decl.kind.is_per_cpu() != per_cpu {
                return Err(refuse(
                    Code::MapValueMismatch,
                    if per_cpu {
                        format!(
                            "`{name}` holds {}, which each CPU keeps apart, so it can't be a `{}`",
                            map.value.name(),
                            decl.kind.name()
                        )
                    } else {
                        format!(
                            "`{name}` holds assigned values, which all CPUs share, so it can't be a `{}`",
                            decl.kind.name()
                        )
                    },
                )
                .with_note(format!(
                    "declare it with `{}({})`",
                    decl.kind.with_per_cpu(per_cpu).name(),
                    decl.entries
                ))
                .with_note(used));
            }
            // The frames of stacks are stored in a separate map. Nothing
            // removes them from it when keys are evicted, so it would fill up.
            if decl.kind.is_lru() && map.key.iter().any(|t| matches!(t, Type::Stack { .. })) {
                return Err(refuse(
                    Code::Unsupported,
                    format!("`{name}` has a stack in its key, so it can't evict entries"),
                )
                .with_note(format!(
                    "declare it with `{}({})`",
                    if per_cpu { "percpuhash" } else { "hash" },
                    decl.entries
                )));
            }
            map.declared = Some((decl.kind, decl.entries));
        }
        Ok(())
    }

    // Finds the map called `name`, or adds it. The first use of a map decides
    // the types of its key, and every later use must match them. There are two
    // exceptions: an integer becomes signed if any use of it is signed, and a
    // string becomes as long as its longest use.
    fn map(
        &mut self,
        name: &Option<String>,
        keys: &[TypedExpr],
        value: MapValue,
        span: Span,
        value_span: Span,
    ) -> Result<MapId, Diagnostic> {
        if let Some(refused) = keys
            .iter()
            .find(|k| matches!(k.ty, Type::Joined | Type::Tuple(_)))
        {
            self.refuse_stack(refused)?;
        }
        // The time is different for each event. A formatted time in a key
        // would therefore create an entry for every event, many of which would
        // look the same.
        if let Some(time) = keys
            .iter()
            .find(|k| matches!(k.ty, Type::Formatted(Formatted::Time { .. })))
        {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                time.span,
                "`strftime()` can't be a map key, since every event's time differs; it is for `printf`",
            )
            .with_note("to count by second, key by `nsecs / 1000000000`"));
        }
        let key: Vec<Type> = keys.iter().map(|k| k.ty).collect();
        if let Some(index) = self.maps.iter().position(|m| &m.name == name) {
            let existing = &self.maps[index];
            let Some(unified) = unify_key(&existing.key, &key) else {
                let place = self.source.place(existing.span, span);
                return Err(Diagnostic::new(
                    Code::MapKeyMismatch,
                    span,
                    format!(
                        "`{}` is used with a different key than before",
                        existing.display_name()
                    ),
                )
                .with_note(format!(
                    "here the key is {}, but on {place} it is {}",
                    describe_key(&key),
                    describe_key(&existing.key),
                )));
            };
            let Some(unified_value) = existing.value.unify(value) else {
                let place = self.source.place(existing.span, value_span);
                return Err(Diagnostic::new(
                    Code::MapValueMismatch,
                    value_span,
                    format!(
                        "`{}` holds {} values, so it can't take {} here",
                        existing.display_name(),
                        aggregate_name(existing.value),
                        aggregate_name(value),
                    ),
                )
                .with_note(format!("its values were set by {place}")));
            };
            self.maps[index].key = unified;
            self.maps[index].value = unified_value;
            return Ok(MapId(index));
        }
        self.maps.push(MapInfo {
            name: name.clone(),
            key,
            value,
            span,
            deleted: false,
            declared: None,
        });
        Ok(MapId(self.maps.len() - 1))
    }

    // Checks `pid(init)` or `pid(curr_ns)`, and the same for `tid`. These are
    // IDs in the initial PID namespace, like plain `pid`, or in scry's own.
    #[inline(never)]
    fn id_in_namespace(
        &self,
        name: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let namespace = match args {
            [arg] => match &arg.kind {
                ExprKind::Ident(ns) if ns == "init" || ns == "curr_ns" => ns.as_str(),
                _ => "",
            },
            _ => "",
        };
        let builtin = match (name, namespace) {
            ("pid", "init") => Builtin::Pid,
            ("tid", "init") => Builtin::Tid,
            ("pid", "curr_ns") => Builtin::NsPid,
            ("tid", "curr_ns") => Builtin::NsTid,
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!(
                        "`{name}()` takes `init` or `curr_ns`, the PID namespace to give the ID in"
                    ),
                ));
            }
        };
        if self.context.in_userspace() {
            return Err(Diagnostic::new(
                Code::Unsupported,
                span,
                format!(
                    "`{name}` describes the traced event, so BEGIN, END and interval blocks don't have it"
                ),
            ));
        }
        Ok((TypedExprKind::Builtin(builtin), Type::U64))
    }

    // Checks `bswap(x)`, which reverses the bytes of `x`. The number of bytes
    // comes from the type of `x`: the size of a cast, tracepoint field or
    // kernel member, and 8 for anything else.
    #[inline(never)]
    fn bswap(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`bswap()` takes one integer",
            ));
        };
        let operand = self.int_expr(arg, "`bswap()`'s argument")?;
        let width = match (&arg.kind, &operand.kind) {
            (
                ExprKind::Cast {
                    to: ast::CastType::Int { size, .. },
                    ..
                },
                _,
            ) => *size,
            (_, TypedExprKind::Arg { size, .. } | TypedExprKind::Load { size, .. }) => *size,
            _ => 8,
        };
        let ty = Type::Int { signed: false };
        if width == 1 {
            return Ok((operand.kind, ty));
        }
        Ok((
            TypedExprKind::Swap {
                operand: Box::new(operand),
                width,
            },
            ty,
        ))
    }

    // Checks `sizeof(struct NAME)`, `sizeof(u32)` or `sizeof(EXPR)`. The size
    // of a struct or kernel value comes from the kernel's types.
    #[inline(never)]
    fn size_of(&mut self, args: &[ast::Expr], span: Span) -> Result<u64, Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`sizeof()` takes a type or a value, as in `sizeof(struct file)`",
            ));
        };
        if let ExprKind::StructType(name) = &arg.kind {
            let btf = self.btf(arg.span)?;
            let id = btf
                .struct_id(name)
                .ok_or_else(|| no_struct(name, arg.span))?;
            return Ok(btf.size(id).unwrap_or(0).into());
        }
        if let ExprKind::Ident(name) = &arg.kind
            && let Some(ast::CastType::Int { size, .. }) = ast::CastType::int(name)
        {
            return Ok(size.into());
        }
        if let Some(place) = self.kernel_place(arg)? {
            let btf = self.btf(arg.span)?;
            return Ok(btf.size(btf.resolve(place.ty)).unwrap_or(0).into());
        }
        let typed = self.expr(arg)?;
        Ok(match typed.ty {
            Type::Str { len } => len as u64,
            ty => ty.size().into(),
        })
    }

    // Checks `offsetof(struct NAME, member)`, which is the offset of a member
    // in bytes. The member can be inside others, as in
    // `offsetof(struct sock, __sk_common.skc_daddr)`.
    #[inline(never)]
    fn offset_of(&self, args: &[ast::Expr], span: Span) -> Result<u64, Diagnostic> {
        let wrong = || {
            Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`offsetof()` takes a struct and a member, as in `offsetof(struct file, f_pos)`",
            )
        };
        let [struct_type, member] = args else {
            return Err(wrong());
        };
        let ExprKind::StructType(name) = &struct_type.kind else {
            return Err(wrong());
        };
        // The names in `a.b.c`, outermost first.
        let mut path = Vec::new();
        let mut at = member;
        loop {
            match &at.kind {
                ExprKind::Field {
                    base,
                    field,
                    arrow: false,
                } => {
                    path.push(field.as_str());
                    at = base;
                }
                ExprKind::Ident(field) => {
                    path.push(field.as_str());
                    break;
                }
                _ => {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        at.span,
                        "expected a member's name, or names joined by `.`",
                    ));
                }
            }
        }
        path.reverse();
        let btf = self.btf(span)?;
        let mut ty = btf
            .struct_id(name)
            .ok_or_else(|| no_struct(name, struct_type.span))?;
        let mut bits = 0;
        let mut within = format!("struct {name}");
        for field in path {
            let Some(found) = btf.member(ty, field) else {
                return Err(Diagnostic::new(
                    Code::UnknownName,
                    member.span,
                    format!("`{within}` has no member `{field}`"),
                ));
            };
            if found.bitfield_size != 0 {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    member.span,
                    format!("`{field}` is a bitfield, which has no byte offset"),
                ));
            }
            bits += found.bit_offset;
            ty = found.ty;
            within = btf.describe(ty);
        }
        Ok((bits / 8).into())
    }

    // Returns how many CPUs the target could have, for `ncpus`. This is
    // separate from `expr` to keep that function's frame small, because it
    // recurses for every level of an expression.
    #[inline(never)]
    fn ncpus(&self, span: Span) -> Result<u64, Diagnostic> {
        self.target.possible_cpus().map_err(|why| {
            Diagnostic::new(
                Code::ProbeUnverified,
                span,
                format!("can't count the CPUs for `ncpus`: {why}"),
            )
        })
    }

    // Returns the script argument `$N`, or an error if it wasn't given.
    fn param(&self, name: &str, span: Span) -> Result<&str, Diagnostic> {
        param(self.params, name, span)
    }

    // Returns `$N` as an integer, or the number of arguments for `$#`.
    fn param_int(&self, name: &str, span: Span) -> Result<i64, Diagnostic> {
        if name == "#" {
            return Ok(self.params.len() as i64);
        }
        let text = self.param(name, span)?;
        parse_int_param(text).ok_or_else(|| {
            Diagnostic::new(
                Code::TypeMismatch,
                span,
                format!("`${name}` is {text:?}, which isn't an integer"),
            )
            .with_note(format!("`str(${name})` gives it as a string"))
        })
    }

    // Checks `$name = value`, or an assignment such as `$name += value`, which
    // means `$name = $name + value`.
    fn set_var(
        &mut self,
        name: &str,
        span: Span,
        op: AssignOp,
        value: &ast::Expr,
        stmt_span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        if is_script_arg(name) {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                format!("`${name}` is a script argument, which can't be set"),
            ));
        }
        let value = match op.binary() {
            None => self.expr(value)?,
            Some(op) => {
                let lhs = ast::Expr {
                    kind: ExprKind::Var(name.to_string()),
                    span,
                };
                self.expr(&ast::Expr {
                    kind: ExprKind::Binary {
                        op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(value.clone()),
                    },
                    span: stmt_span,
                })?
            }
        };
        if !matches!(value.ty, Type::Tuple(_)) {
            self.refuse_stack(&value)?;
        }
        let size = value.ty.size();
        let var = match self.vars.iter().position(|v| v.name == name) {
            Some(id) => {
                let existing = &mut self.vars[id];
                // A tuple variable has a single layout, which is wide enough
                // for every tuple assigned to it.
                let tuples =
                    matches!(existing.ty, Type::Tuple(_)) || matches!(value.ty, Type::Tuple(_));
                let widened = existing.ty.widen(value.ty);
                if existing.ty.is_int() != value.ty.is_int() || (tuples && widened.is_none()) {
                    let place = self.source.place(existing.span, value.span);
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        value.span,
                        format!(
                            "`${}` holds {}, so it can't be set to {}",
                            shown_var(name),
                            existing.ty.describe(),
                            value.ty.describe()
                        ),
                    )
                    .with_note(format!("it was first set on {place}")));
                }
                // All passes of the loop share one body, in which the variable
                // has a single length.
                if self.in_loop && id < self.loop_vars && strings::appends_to(&value, id) {
                    return Err(unsupported(
                        value.span,
                        format!("`${}` would get longer with each pass of this loop", shown_var(name)),
                    )
                    .with_note("only a loop with constant bounds, of few enough passes to unroll, can build up a string"));
                }
                existing.ty = if tuples {
                    widened.expect("checked above")
                } else {
                    value.ty
                };
                existing.widest = existing.widest.widen(existing.ty).unwrap_or(existing.ty);
                existing.size = existing.size.max(existing.ty.size());
                existing.set = true;
                id
            }
            None => {
                self.vars.push(VarInfo {
                    name: name.to_string(),
                    set: true,
                    ty: value.ty,
                    widest: value.ty,
                    size,
                    span,
                });
                self.vars.len() - 1
            }
        };
        self.check_var_bytes(span)?;
        Ok(TypedStmt::Let {
            var,
            value,
            span: stmt_span,
        })
    }

    fn check_var_bytes(&self, span: Span) -> Result<(), Diagnostic> {
        let total: u32 = self.vars.iter().map(|v| v.size).sum();
        if total > MAX_VAR_BYTES {
            return Err(Diagnostic::new(
                Code::TooManyVariables,
                span,
                format!(
                    "this block's scratch variables take {total} bytes, over the limit of {MAX_VAR_BYTES}"
                ),
            )
            .with_note("integers take 8 bytes, strings their length, and tuples the sum of their elements"));
        }
        Ok(())
    }

    fn int_expr(&mut self, expr: &ast::Expr, what: &str) -> Result<TypedExpr, Diagnostic> {
        let typed = self.expr(expr)?;
        self.require_int(typed, what)
    }

    // Returns an error for a stack. Stacks can only be used in map keys,
    // because only userspace can name their frames.
    fn refuse_stack(&self, typed: &TypedExpr) -> Result<(), Diagnostic> {
        match typed.ty {
            Type::Tuple(_) => Err(Diagnostic::new(
                Code::TypeMismatch,
                typed.span,
                format!(
                    "{} can only be assigned to a variable or a map, shown with `printf`'s `%s`, or have an element taken, as in `$t.0`",
                    typed.ty.describe()
                ),
            )),
            Type::Formatted(_) | Type::UserSymbol => Err(Diagnostic::new(
                Code::TypeMismatch,
                typed.span,
                format!(
                    "{} is shown as text, so it can only be a map key or a `printf` `%s` argument",
                    typed.ty.describe(),
                ),
            )),
            Type::Joined => Err(Diagnostic::new(
                Code::TypeMismatch,
                typed.span,
                "`join()` can only be a `printf` `%s` argument",
            )),
            Type::Prefix { .. } => Err(Diagnostic::new(
                Code::TypeMismatch,
                typed.span,
                "a buffer can only be a map key or a `printf` `%r` argument",
            )),
            Type::Bytes { address, .. } => Err(Diagnostic::new(
                Code::TypeMismatch,
                typed.span,
                format!(
                    "{} can only be a map key or a `printf` `{}` argument",
                    typed.ty.describe(),
                    if address { "%s" } else { "%r" }
                ),
            )),
            Type::Stack { .. } => Err(Diagnostic::new(
                Code::TypeMismatch,
                typed.span,
                format!(
                    "{} can only be a map key, as in `@[{}] = count()`",
                    typed.ty.describe(),
                    typed.ty.name()
                ),
            )),
            _ => Ok(()),
        }
    }

    fn require_int(&self, typed: TypedExpr, what: &str) -> Result<TypedExpr, Diagnostic> {
        if !typed.ty.is_int() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                typed.span,
                format!(
                    "{what} must be an integer, but this is {}",
                    typed.ty.describe()
                ),
            ));
        }
        Ok(typed)
    }

    fn kglobal(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        if !self.context.in_userspace() {
            return Err(unsupported(
                span,
                "`kglobal()` runs in BEGIN, END and interval blocks",
            ));
        }
        let [global, index] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                r#"`kglobal()` takes a name and index, as in `kglobal("avenrun", 0)`"#,
            ));
        };
        if !matches!(&global.kind, ExprKind::Str(name) if name == "avenrun") {
            return Err(unsupported(
                global.span,
                "`kglobal()` only exposes `avenrun`",
            ));
        }
        let ExprKind::Int(i @ 0..=2) = index.kind else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                index.span,
                "the avenrun index must be 0, 1 or 2",
            ));
        };
        Ok((TypedExprKind::Avenrun(i as usize), Type::U64))
    }

    fn symbol_name(
        &mut self,
        name: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                format!("`{name}()` takes one integer"),
            ));
        };
        let ty = if name == "syscall" {
            Type::Formatted(Formatted::Syscall)
        } else if self.context.in_userspace() {
            return Err(unsupported(span, "`usym()` needs a probe's process ID"));
        } else {
            Type::UserSymbol
        };
        let value = self.int_expr(arg, &format!("the argument of `{name}()`"))?;
        Ok((value.kind, ty))
    }

    fn expr(&mut self, expr: &ast::Expr) -> Result<TypedExpr, Diagnostic> {
        let (kind, ty) = match &expr.kind {
            // Literals are signed, unless they only fit in an unsigned
            // integer.
            ExprKind::Int(value) => (
                TypedExprKind::Int(*value),
                Type::Int {
                    signed: *value <= i64::MAX as u64,
                },
            ),
            ExprKind::Ident(name) if name == "args" => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    expr.span,
                    "`args` needs a field, as in `args.fd`",
                ));
            }
            ExprKind::Field {
                base,
                field,
                arrow: false,
            } if open_start_of(base, &self.pairs).is_some() => {
                self.open_start(base, Some(field), expr.span)?
            }
            ExprKind::Index { base, .. } if open_start_of(expr, &self.pairs).is_some() => {
                let ExprKind::Ident(name) = &base.kind else {
                    unreachable!("checked above")
                };
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    expr.span,
                    format!("an open start of `{name}` needs a part, such as `.ns`"),
                )
                .with_note(format!(
                    "`has_key({})` says whether there is one",
                    self.source.text_at(expr.span).unwrap_or("")
                )));
            }
            ExprKind::Field {
                base,
                field,
                arrow: false,
            } if self.pair_field(base, field, expr.span).is_some() => self
                .pair_field(base, field, expr.span)
                .expect("checked above")?,
            ExprKind::Field {
                base,
                field,
                arrow: false,
            } if matches!(base.kind, ExprKind::Map { .. } | ExprKind::Var(_))
                && let Some(stat) = self.stat(base, field, expr.span)? =>
            {
                stat
            }
            ExprKind::Field { .. } if self.kernel_place(expr)?.is_some() => {
                let place = self.kernel_place(expr)?.expect("checked above");
                self.finish_place(place, expr.span)?
            }
            ExprKind::Field { base, field, arrow } => {
                if !matches!(&base.kind, ExprKind::Ident(b) if b == "args") {
                    let what = self.source.text_at(base.span).unwrap_or("this").to_string();
                    return Err(unsupported(
                        expr.span,
                        format!("`{what}` has no kernel type, so it has no members to read"),
                    )
                    .with_note("members can be read from `args`, `retval`, `curtask`, a cast such as `(struct file *)ptr`, and kept pointers"));
                }
                if *arrow {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        "`args` isn't a pointer; use `args.NAME`",
                    ));
                }
                let (found, _) = self.arg(base, field, expr.span)?;
                if let FieldKind::Array { len, .. } = found.kind {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        format!(
                            "`args.{field}` is an array of {len}: index it, as in `args.{field}[0]`, or copy it with `buf()`"
                        ),
                    ));
                }
                field_value(&found)
            }
            ExprKind::Index { .. } if self.kernel_place(expr)?.is_some() => {
                let place = self.kernel_place(expr)?.expect("checked above");
                self.finish_place(place, expr.span)?
            }
            ExprKind::Index { base, index } => match &index[..] {
                [index] => self.tracepoint_element(base, index, expr.span)?,
                _ => return Err(places::one_index(expr.span)),
            },
            ExprKind::Call { name, args } if name == "user_field" => {
                self.user_field(args, expr.span)?
            }
            ExprKind::Call { name, args } if name == "str" => self.read_str(args, expr.span)?,
            ExprKind::Call { name, args } if name == "has_key" => self.has_key(args, expr.span)?,
            ExprKind::Call { name, args } if name == "strncmp" => self.strncmp(args, expr.span)?,
            ExprKind::Call { name, args } if strings::STRING_FUNCTIONS.contains(&name.as_str()) => {
                self.string_function(name, args, expr.span)?
            }
            ExprKind::Call { name, args } if name == "getopt" => self.getopt(args, expr.span)?,
            ExprKind::Call { name, args } if name == "path" => self.path(args, expr.span)?,
            ExprKind::Call { name, args } if name == "socket_cookie" => {
                self.socket_cookie(args, expr.span)?
            }
            ExprKind::Call { name, args } if name == "join" => {
                let [ptr] = args.as_slice() else {
                    return Err(Diagnostic::new(
                        Code::WrongArgCount,
                        expr.span,
                        "`join()` takes an array of string pointers, as in `join(args.argv)`",
                    ));
                };
                let (ptr, user) = self.pointer(ptr, "join")?;
                (
                    TypedExprKind::Join {
                        ptr: Box::new(ptr),
                        user,
                    },
                    Type::Joined,
                )
            }
            ExprKind::Call { name, args } if name == "buf" => {
                let (kind, ty) = self.buf(args, expr.span)?;
                return Ok(TypedExpr {
                    kind,
                    ty,
                    span: expr.span,
                });
            }
            ExprKind::Call { name, args } if name == "syscall" || name == "usym" => {
                self.symbol_name(name, args, expr.span)?
            }
            ExprKind::Call { name, args } if host::HOST_FUNCTIONS.contains(&name.as_str()) => {
                self.host_function(name, args, expr.span)?
            }
            ExprKind::Call { name, args } if name == "ntop" => {
                let [arg] = args.as_slice() else {
                    return Err(Diagnostic::new(
                        Code::WrongArgCount,
                        expr.span,
                        "`ntop()` takes an address as the kernel keeps it, as in `ntop(sk->__sk_common.skc_daddr)` or `ntop(args.daddr_v6)`",
                    ));
                };
                let address = match self.bytes_of(arg, "ntop")? {
                    // An array or struct, such as `u8 daddr_v6[16]` or a
                    // `struct in6_addr`, which userspace shows as text.
                    ByteSource::Bytes {
                        from,
                        len: len @ (4 | 16),
                    } => {
                        return Ok(TypedExpr {
                            kind: TypedExprKind::ReadBytes(from),
                            ty: Type::Bytes { len, address: true },
                            span: expr.span,
                        });
                    }
                    ByteSource::Bytes { len, .. } => {
                        return Err(Diagnostic::new(
                            Code::TypeMismatch,
                            arg.span,
                            format!(
                                "`ntop()` takes a 4-byte IPv4 or 16-byte IPv6 address, but this is {len} bytes"
                            ),
                        ));
                    }
                    ByteSource::Value(typed) => {
                        self.require_int(typed, "the argument of `ntop()`")?
                    }
                };
                // The 32 bits of the address, which userspace shows as text.
                let span = address.span;
                (
                    TypedExprKind::Binary {
                        op: BinaryOp::BitAnd,
                        lhs: Box::new(address),
                        rhs: Box::new(TypedExpr {
                            kind: TypedExprKind::Int(0xffff_ffff),
                            ty: Type::U64,
                            span,
                        }),
                    },
                    Type::Formatted(Formatted::Ipv4),
                )
            }
            ExprKind::Call { name, args } if name == "strftime" => {
                let [format, time] = args.as_slice() else {
                    return Err(Diagnostic::new(
                        Code::WrongArgCount,
                        expr.span,
                        "`strftime()` takes a format and a time from `nsecs`, as in `strftime(\"%H:%M:%S\", nsecs)`",
                    ));
                };
                let ExprKind::Str(text) = &format.kind else {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        format.span,
                        "`strftime()`'s format must be a string literal",
                    ));
                };
                crate::timefmt::check(text).map_err(|message| {
                    Diagnostic::new(Code::InvalidFormat, format.span, message)
                })?;
                let time = self.int_expr(time, "`strftime()`'s time")?;
                let index = match self.time_formats.iter().position(|f| f == text) {
                    Some(index) => index,
                    None => {
                        self.time_formats.push(text.clone());
                        self.time_formats.len() - 1
                    }
                };
                (
                    time.kind,
                    Type::Formatted(Formatted::Time {
                        format: index as u32,
                    }),
                )
            }
            ExprKind::Call { name, args } if name == "kglobal" => self.kglobal(args, expr.span)?,
            ExprKind::Call { name, args } if name == "len" => self.map_len(args, expr.span)?,
            ExprKind::Call { name, args } if name == "bswap" => self.bswap(args, expr.span)?,
            ExprKind::Call { name, args } if name == "sizeof" => (
                TypedExprKind::Int(self.size_of(args, expr.span)?),
                Type::U64,
            ),
            ExprKind::Call { name, args } if name == "offsetof" => (
                TypedExprKind::Int(self.offset_of(args, expr.span)?),
                Type::U64,
            ),
            ExprKind::Call { name, args } if name == "pton" => {
                (TypedExprKind::Int(pton(args, expr.span)?), Type::U64)
            }
            ExprKind::Call { name, .. } if name == "container_of" || name == "is_err" => {
                return Err(misplaced_type(expr));
            }
            ExprKind::StructType(_) => return Err(misplaced_type(expr)),
            ExprKind::Call { name, args } if name == "pid" || name == "tid" => {
                self.id_in_namespace(name, args, expr.span)?
            }
            ExprKind::Ident(name) if name == "retval" => self.retval(expr.span)?,
            ExprKind::Cast {
                to: ast::CastType::Int { size, signed },
                operand,
            } => {
                let operand = self.int_expr(operand, "what is cast")?;
                let typed = int_cast(operand, *size, *signed);
                (typed.kind, typed.ty)
            }
            ExprKind::Cast {
                to: ast::CastType::Struct(_),
                ..
            } => {
                let place = self
                    .kernel_place(expr)?
                    .expect("struct casts are kernel places");
                self.finish_place(place, expr.span)?
            }
            ExprKind::Ident(name)
                if name == "curtask" || TASK_BUILTINS.iter().any(|(n, _)| n == name) =>
            {
                let place = self
                    .kernel_place(expr)?
                    .expect("curtask and the builtins read through it are kernel places");
                self.finish_place(place, expr.span)?
            }
            ExprKind::Ident(name) if name == "ncpus" => {
                (TypedExprKind::Int(self.ncpus(expr.span)?), Type::U64)
            }
            ExprKind::Ident(name) => {
                let Some(&(_, builtin, ty)) = BUILTINS.iter().find(|(n, ..)| n == name) else {
                    if LATER_BUILTINS.contains(&name.as_str()) {
                        return Err(unsupported(
                            expr.span,
                            format!("`{name}` isn't supported yet"),
                        ));
                    }
                    return Err(Diagnostic::new(
                        Code::UnknownName,
                        expr.span,
                        format!("unknown name `{name}`"),
                    )
                    .with_note("the builtins are pid, tid, ppid, uid, gid, comm, pcomm, leader_comm, leader_tid, cpu, ncpus, numaid, cgroup, nsecs, elapsed, jiffies, rand, probe, func, retval, curtask, kstack and ustack"));
                };
                // The runtime sets the time in userspace blocks when it runs
                // them.
                let timeless = matches!(
                    builtin,
                    Builtin::Probe | Builtin::Nsecs | Builtin::Elapsed | Builtin::Cpid
                );
                if self.context.in_userspace() && !timeless {
                    return Err(Diagnostic::new(
                        Code::Unsupported,
                        expr.span,
                        format!(
                            "`{name}` describes the traced event, so BEGIN, END and interval blocks don't have it"
                        ),
                    ));
                }
                if builtin == Builtin::Jiffies && !self.target.has_jiffies64() {
                    return Err(unsupported(
                        expr.span,
                        "`jiffies` needs Linux 5.10 or later, where probes can read it",
                    ));
                }
                (TypedExprKind::Builtin(builtin), ty)
            }
            ExprKind::Unary { op, operand } => {
                let operand = self.int_expr(operand, "the operand")?;
                // Negating a value makes it signed, so `-pid` is negative. `!`
                // gives 0 or 1, and `~` doesn't change whether the value is
                // signed.
                let ty = match op {
                    UnaryOp::Neg | UnaryOp::Not => Type::I64,
                    UnaryOp::BitNot => operand.ty,
                };
                (
                    TypedExprKind::Unary {
                        op: *op,
                        operand: Box::new(operand),
                    },
                    ty,
                )
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let what = format!("each side of `{}`", op.as_str());
                let (lhs, rhs) = if let BinaryOp::Eq | BinaryOp::Ne = op {
                    // Equality also compares strings.
                    let (lhs, rhs) = (self.expr(lhs)?, self.expr(rhs)?);
                    self.refuse_stack(&lhs)?;
                    self.refuse_stack(&rhs)?;
                    if lhs.ty.is_int() != rhs.ty.is_int() {
                        return Err(Diagnostic::new(
                            Code::TypeMismatch,
                            expr.span,
                            format!(
                                "`{}` can't compare {} with {}",
                                op.as_str(),
                                lhs.ty.describe(),
                                rhs.ty.describe()
                            ),
                        ));
                    }
                    (lhs, rhs)
                } else {
                    let lhs = self.expr(lhs)?;
                    if !lhs.ty.is_int() && op.is_comparison() {
                        return Err(Diagnostic::new(
                            Code::TypeMismatch,
                            expr.span,
                            "strings can only be compared with `==` and `!=`",
                        ));
                    }
                    let lhs = self.require_int(lhs, &what)?;
                    (lhs, self.int_expr(rhs, &what)?)
                };
                let ty = if lhs.ty.is_int() {
                    binary_type(*op, lhs.ty, rhs.ty)
                } else {
                    Type::I64
                };
                (
                    TypedExprKind::Binary {
                        op: *op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    ty,
                )
            }
            ExprKind::Call { name, .. } if AGGREGATES.contains(&name.as_str()) => {
                return Err(aggregate_outside_assignment(name, expr.span));
            }
            ExprKind::Call { name, .. } if STATEMENTS.contains(&name.as_str()) => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    expr.span,
                    format!("`{name}()` gives no value, so it must be a statement of its own"),
                ));
            }
            ExprKind::Call { name, .. } => {
                return Err(Diagnostic::new(
                    Code::UnknownFunction,
                    expr.span,
                    format!("unknown function `{name}()`"),
                )
                .with_note(format!("the functions are {}", FUNCTIONS.join(", "))));
            }
            ExprKind::Str(text) => {
                if text.contains('\0') {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        "strings can't contain `\\0`",
                    ));
                }
                let len = text.len() + 1;
                if len > MAX_STR_LEN {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        format!(
                            "this string takes {len} bytes with its NUL, over the limit of {MAX_STR_LEN}"
                        ),
                    ));
                }
                (
                    TypedExprKind::Str(text.as_bytes().to_vec()),
                    Type::Str { len },
                )
            }
            ExprKind::Tuple(items) => {
                if items.len() > MAX_TUPLE_LEN {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        format!(
                            "this tuple has {} elements, over the limit of {MAX_TUPLE_LEN}",
                            items.len()
                        ),
                    ));
                }
                let items = items
                    .iter()
                    .map(|item| self.expr(item))
                    .collect::<Result<Vec<_>, _>>()?;
                if let Some(item) = items
                    .iter()
                    .find(|i| !matches!(i.ty, Type::Int { .. } | Type::Str { .. }))
                {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        item.span,
                        format!(
                            "a tuple can only hold integers and strings, but this is {}",
                            item.ty.describe()
                        ),
                    ));
                }
                let types: Vec<Type> = items.iter().map(|i| i.ty).collect();
                (TypedExprKind::Tuple(items), Type::tuple(&types))
            }
            ExprKind::TupleElement { base, index } => {
                let tuple = self.expr(base)?;
                let Type::Tuple(elements) = tuple.ty else {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        format!(
                            "`.{index}` takes an element of a tuple, but this is {}",
                            tuple.ty.describe()
                        ),
                    ));
                };
                let Some(&ty) = usize::try_from(*index).ok().and_then(|i| elements.get(i)) else {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        format!(
                            "this tuple has {} elements, so there is no `.{index}`",
                            elements.len()
                        ),
                    )
                    .with_note("elements count from 0"));
                };
                let index = *index as usize;
                if let TypedExprKind::Tuple(mut items) = tuple.kind {
                    return Ok(items.swap_remove(index));
                }
                (
                    TypedExprKind::Element {
                        tuple: Box::new(tuple),
                        index,
                    },
                    ty,
                )
            }
            ExprKind::Cond {
                cond,
                then,
                otherwise,
            } => {
                let cond = self.int_expr(cond, "a condition")?;
                let then = self.expr(then)?;
                let otherwise = self.expr(otherwise)?;
                self.refuse_stack(&then)?;
                self.refuse_stack(&otherwise)?;
                let ty = match (then.ty, otherwise.ty) {
                    (Type::Int { signed: a }, Type::Int { signed: b }) => {
                        Type::Int { signed: a || b }
                    }
                    (Type::Str { len: a }, Type::Str { len: b }) => Type::Str { len: a.max(b) },
                    (a, b) => {
                        return Err(Diagnostic::new(
                            Code::TypeMismatch,
                            then.span.to(otherwise.span),
                            format!(
                                "the two values of `?:` must both be integers or both be strings, but these are {} and {}",
                                a.describe(),
                                b.describe()
                            ),
                        ));
                    }
                };
                (
                    TypedExprKind::Cond {
                        cond: Box::new(cond),
                        then: Box::new(then),
                        otherwise: Box::new(otherwise),
                    },
                    ty,
                )
            }
            ExprKind::Var(name) if is_script_arg(name) => {
                let value = self.param_int(name, expr.span)?;
                return self
                    .expr(&ast::Expr {
                        kind: ExprKind::Int(value as u64),
                        span: expr.span,
                    })
                    .map(|mut typed| {
                        // Negative arguments are signed. Others are treated
                        // like literals.
                        typed.ty = Type::I64;
                        typed
                    });
            }
            ExprKind::Var(name) if self.counters.iter().any(|(c, _)| c == name) => {
                let counter = self
                    .counters
                    .iter()
                    .rev()
                    .find(|(c, _)| c == name)
                    .map(|(_, v)| *v)
                    .expect("checked above");
                match counter {
                    LoopCounter::Constant(value) => (TypedExprKind::Int(value), Type::I64),
                    LoopCounter::Var(id, ty) => (TypedExprKind::Var(id), ty),
                    LoopCounter::Stats(..) => {
                        let var = shown_var(name);
                        return Err(unsupported(
                            expr.span,
                            format!(
                                "`${var}` holds `stats()` values, which aren't one number; read one with `${var}.count`, `${var}.avg` or `${var}.total`"
                            ),
                        ));
                    }
                }
            }
            ExprKind::Var(name) => match self.vars.iter().position(|v| v.name == *name) {
                Some(id) if !self.vars[id].set => {
                    return Err(Diagnostic::new(
                        Code::UnsetVariable,
                        expr.span,
                        format!("`${}` might not be set here", shown_var(name)),
                    )
                    .with_note(
                        "an `if` above sets it on one side only; set it before the `if` too",
                    ));
                }
                Some(id) => (TypedExprKind::Var(id), self.vars[id].ty),
                None => {
                    return Err(Diagnostic::new(
                        Code::UnsetVariable,
                        expr.span,
                        format!("`${}` is used before it is set", shown_var(name)),
                    )
                    .with_note("scratch variables start unset each time their block runs"));
                }
            },
            ExprKind::Map { name, keys } => self.read_map(name, keys, expr.span)?,
        };
        Ok(TypedExpr {
            kind,
            ty,
            span: expr.span,
        })
    }
}

/// Whether a binary operation on integers of these types compares, divides or
/// shifts them as signed.
pub fn operation_is_signed(op: BinaryOp, lhs: Type, rhs: Type) -> bool {
    match op {
        // Whether a shift is signed depends only on the value being shifted.
        BinaryOp::Shl | BinaryOp::Shr => lhs.is_signed(),
        _ => lhs.is_signed() || rhs.is_signed(),
    }
}

// Returns the type of the result of a binary operation. Comparisons, `&&` and
// `||` give 0 or 1, which is signed like any small literal. The result of any
// other operation is signed if the operation is.
fn binary_type(op: BinaryOp, lhs: Type, rhs: Type) -> Type {
    use BinaryOp::*;
    match op {
        Eq | Ne | Lt | Le | Gt | Ge | And | Or => Type::I64,
        _ => Type::Int {
            signed: operation_is_signed(op, lhs, rhs),
        },
    }
}

fn unsupported(span: Span, message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(Code::Unsupported, span, message)
}

// The functions whose results can only be stored in a map.
const AGGREGATES: [&str; 10] = [
    "count", "sum", "min", "max", "avg", "stats", "hist", "lhist", "llhist", "tseries",
];

/// The most buckets that an `lhist()` can have between its smallest and
/// largest values.
pub const MAX_LHIST_BUCKETS: u64 = 1000;

/// The shortest interval of a `tseries()`, in nanoseconds. Times are shown
/// with milliseconds.
const MIN_SERIES_INTERVAL: i64 = 1_000_000;

// Whether an expression always has the same value, which is the case for
// literals, script arguments and operations on them.
fn is_constant(expr: &TypedExpr) -> bool {
    match &expr.kind {
        TypedExprKind::Int(_) => true,
        TypedExprKind::Unary { operand, .. } | TypedExprKind::Swap { operand, .. } => {
            is_constant(operand)
        }
        TypedExprKind::Binary { lhs, rhs, .. } => is_constant(lhs) && is_constant(rhs),
        TypedExprKind::Cond {
            cond,
            then,
            otherwise,
        } => is_constant(cond) && is_constant(then) && is_constant(otherwise),
        _ => false,
    }
}

fn aggregate_outside_assignment(name: &str, span: Span) -> Diagnostic {
    let example = if name == "count" { "" } else { "x" };
    Diagnostic::new(
        Code::Unsupported,
        span,
        format!("`{name}()` can only be assigned to a map, as in `@[comm] = {name}({example})`"),
    )
}

// Returns only the name of the function, such as `sum()`, for messages.
fn aggregate_name(value: MapValue) -> &'static str {
    match value {
        MapValue::Count => "`count()`",
        MapValue::Sum { .. } => "`sum()`",
        MapValue::Min { .. } => "`min()`",
        MapValue::Max { .. } => "`max()`",
        MapValue::Avg { .. } => "`avg()`",
        MapValue::Stats { .. } => "`stats()`",
        MapValue::Hist { .. } => "`hist()`",
        MapValue::Lhist { .. } => "`lhist()`",
        MapValue::Llhist { .. } => "`llhist()`",
        MapValue::Tseries { .. } => "`tseries()`",
        MapValue::Value { .. } => "assigned",
        MapValue::Str { .. } => "string",
        MapValue::Tuple(_) => "tuple",
    }
}

/// A map's name as written in a script: `@`, `@name` or `self->name`.
pub fn map_name(name: &Option<String>) -> String {
    if ast::is_thread_map(name) {
        return name.clone().unwrap_or_default();
    }
    format!("@{}", name.as_deref().unwrap_or(""))
}

// Combines the key types of two uses of a map or pair. An integer is signed if
// either use is, and a string has the longer length. Shorter strings are
// padded with zeros in the key, so they still match the same text. Returns
// `None` if the types don't match.
pub(super) fn unify_key(a: &[Type], b: &[Type]) -> Option<Vec<Type>> {
    if a.len() != b.len() {
        return None;
    }
    a.iter()
        .zip(b)
        .map(|(a, b)| match (a, b) {
            (Type::Str { len: x }, Type::Str { len: y }) => Some(Type::Str { len: *x.max(y) }),
            _ => a.unify(*b),
        })
        .collect()
}

fn describe_key(key: &[Type]) -> String {
    match key {
        [] => "empty".to_string(),
        [one] => one.describe(),
        many => {
            let parts: Vec<_> = many.iter().map(|t| t.describe()).collect();
            format!("({})", parts.join(", "))
        }
    }
}

#[cfg(test)]
mod tests;
